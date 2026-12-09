// 文件职责：提供 SQM/CAKE 流量整形状态探测、按需安装、原子应用/回滚/清理与看门狗/开机自愈核心编排引擎。
package sqm

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/logger"
	"slices"
	"strings"
	"time"
)

const (
	defaultStateDir    = "/etc/singctl/sqm-state"
	stateFileName      = "state.json"
	minInstallDiskMB   = 4
	minInstallAvailRAM = 16 * 1024 * 1024
)

var (
	ErrUnsupported    = errors.New("SQM/CAKE management is only supported on Linux/OpenWrt")
	ErrHardwareDenied = errors.New("insufficient disk or memory for SQM packages")
)

type Deps struct {
	GOOS         string
	IsOpenWrt    func() bool
	LookPath     func(file string) (string, error)
	RunCmd       func(ctx context.Context, name string, args ...string) ([]byte, error)
	Statfs       func(path string) (sysinfo.DiskSpace, error)
	ReadMemInfo  func() (sysinfo.MemInfo, error)
	WANIfFn      func() string
	CPUCount     func() int
	ModuleLoaded func(mod string) bool
	StateDir     string
	ProbeFunc    func(ctx context.Context, opts ProbeOptions) (BufferbloatReport, error)
}

type QuickSummary struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Interface string `json:"interface,omitempty"`
}

type StatusReport struct {
	Supported        bool               `json:"supported"`
	Enabled          bool               `json:"enabled"`
	Installed        bool               `json:"installed"`
	CakeModuleReady  bool               `json:"cakeModuleReady"`
	Active           bool               `json:"active"`
	IngressActive    bool               `json:"ingressActive"`
	Interface        string             `json:"interface,omitempty"`
	PackageManager   string             `json:"packageManager,omitempty"`
	CPUCount         int                `json:"cpuCount"`
	HardwareEligible bool               `json:"hardwareEligible"`
	HardwareWarning  string             `json:"hardwareWarning,omitempty"`
	Config           config.SQMConfig   `json:"config"`
	EgressStats      *TCQueueStats      `json:"egressStats,omitempty"`
	IngressStats     *TCQueueStats      `json:"ingressStats,omitempty"`
	LastProbe        *BufferbloatReport `json:"lastProbe,omitempty"`
	Warnings         []string           `json:"warnings,omitempty"`
}

type ApplyResult struct {
	OK       bool         `json:"ok"`
	Message  string       `json:"message"`
	Warnings []string     `json:"warnings,omitempty"`
	Status   StatusReport `json:"status"`
}

type persistedSQMState struct {
	Managed       bool               `json:"managed"`
	Interface     string             `json:"interface,omitempty"`
	IngressActive bool               `json:"ingressActive,omitempty"`
	LastProbe     *BufferbloatReport `json:"lastProbe,omitempty"`
}

type Service struct{ deps Deps }

func NewService(deps Deps) *Service { return &Service{deps: deps} }

func (s *Service) effectiveGOOS() string {
	if s != nil && strings.TrimSpace(s.deps.GOOS) != "" {
		return strings.TrimSpace(s.deps.GOOS)
	}
	return runtime.GOOS
}

func (s *Service) QuickSupported() bool { return s.effectiveGOOS() == "linux" }

func (s *Service) isOpenWrt() bool {
	if s != nil && s.deps.IsOpenWrt != nil {
		return s.deps.IsOpenWrt()
	}
	return sysinfo.IsOpenWrt()
}

func (s *Service) lookPath(file string) (string, error) {
	if s != nil && s.deps.LookPath != nil {
		return s.deps.LookPath(file)
	}
	return exec.LookPath(file)
}

func (s *Service) hasCommand(file string) bool {
	p, err := s.lookPath(file)
	return err == nil && strings.TrimSpace(p) != ""
}

func (s *Service) runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s != nil && s.deps.RunCmd != nil {
		return s.deps.RunCmd(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if name == "apt-get" {
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	}
	return cmd.CombinedOutput()
}

func (s *Service) stateDir() string {
	if s != nil && strings.TrimSpace(s.deps.StateDir) != "" {
		return strings.TrimSpace(s.deps.StateDir)
	}
	return defaultStateDir
}

func (s *Service) stateFilePath() string { return filepath.Join(s.stateDir(), stateFileName) }

func (s *Service) loadState() persistedSQMState {
	raw, err := os.ReadFile(s.stateFilePath())
	if err != nil {
		return persistedSQMState{}
	}
	var st persistedSQMState
	if json.Unmarshal(raw, &st) != nil {
		return persistedSQMState{}
	}
	return st
}

func (s *Service) saveState(st persistedSQMState) error {
	dir := s.stateDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsx.WriteAtomic0600(s.stateFilePath(), append(b, '\n'))
}

func (s *Service) isModuleLoaded(mod string) bool {
	if s != nil && s.deps.ModuleLoaded != nil {
		return s.deps.ModuleLoaded(mod)
	}
	raw, err := os.ReadFile("/proc/modules")
	if err == nil && strings.Contains(string(raw), mod+" ") {
		return true
	}
	if _, err := os.Stat("/sys/module/" + mod); err == nil {
		return true
	}
	return false
}

func (s *Service) cpuCount() int {
	if s != nil && s.deps.CPUCount != nil && s.deps.CPUCount() > 0 {
		return s.deps.CPUCount()
	}
	return runtime.NumCPU()
}

func (s *Service) checkHardwareGuard(alreadyInstalled bool) error {
	if alreadyInstalled {
		return nil
	}
	statFn := sysinfo.Statfs
	if s != nil && s.deps.Statfs != nil {
		statFn = s.deps.Statfs
	}
	diskPath := "/"
	if s.isOpenWrt() {
		diskPath = "/overlay"
	}
	if ds, err := statFn(diskPath); err == nil && ds.AvailBytes > 0 {
		if availMB := ds.AvailBytes / (1024 * 1024); availMB < minInstallDiskMB {
			return fmt.Errorf("%w: %s 剩余空间不足（%d MB < %d MB）", ErrHardwareDenied, diskPath, availMB, minInstallDiskMB)
		}
	}
	memFn := sysinfo.ReadMemInfo
	if s != nil && s.deps.ReadMemInfo != nil {
		memFn = s.deps.ReadMemInfo
	}
	if mi, err := memFn(); err == nil && mi.AvailableBytes > 0 && mi.AvailableBytes < minInstallAvailRAM {
		return fmt.Errorf("%w: 可用内存不足（%d MB < 16 MB）", ErrHardwareDenied, mi.AvailableBytes/(1024*1024))
	}
	return nil
}

func (s *Service) QuickStatus(cfg config.SQMConfig) QuickSummary {
	if !s.QuickSupported() {
		return QuickSummary{Supported: false, Enabled: cfg.Enabled}
	}
	st := s.loadState()
	iface := cmp.Or(strings.TrimSpace(cfg.Interface), st.Interface)
	return QuickSummary{
		Supported: true,
		Enabled:   cfg.Enabled,
		Installed: s.hasCommand("tc"),
		Active:    cfg.Enabled && st.Managed && iface != "",
		Interface: iface,
	}
}

func (s *Service) queryQueueStats(ctx context.Context, iface string) *TCQueueStats {
	if iface == "" || !s.hasCommand("tc") {
		return nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := s.runCmd(qCtx, "tc", "-j", "-s", "qdisc", "show", "dev", iface)
	if err != nil {
		out, err = s.runCmd(qCtx, "tc", "-s", "qdisc", "show", "dev", iface)
		if err != nil {
			return nil
		}
	}
	parsed, pErr := ParseTCStats(string(out))
	if pErr != nil {
		return nil
	}
	return &parsed
}

func (s *Service) Status(ctx context.Context, cfg config.SQMConfig) StatusReport {
	ctx = cmp.Or(ctx, context.Background())
	st := s.loadState()
	iface := cmp.Or(strings.TrimSpace(cfg.Interface), s.detectDefaultWANInterface(ctx), st.Interface)
	report := StatusReport{
		Supported:        s.QuickSupported(),
		Enabled:          cfg.Enabled,
		Interface:        iface,
		PackageManager:   s.detectPackageManager(),
		CPUCount:         s.cpuCount(),
		HardwareEligible: true,
		Config:           cfg,
		LastProbe:        st.LastProbe,
	}
	if !report.Supported {
		return report
	}
	report.Installed = s.hasCommand("tc")
	report.CakeModuleReady = s.isModuleLoaded("sch_cake")
	if hwErr := s.checkHardwareGuard(report.Installed); hwErr != nil {
		report.HardwareEligible = false
		report.HardwareWarning = hwErr.Error()
	}
	if !report.Installed || iface == "" {
		return report
	}
	if eg := s.queryQueueStats(ctx, iface); eg != nil {
		report.EgressStats = eg
		report.Active = true
	}
	if ig := s.queryQueueStats(ctx, ifbDeviceName); ig != nil {
		report.IngressStats = ig
		report.IngressActive = true
	}
	return report
}

func (s *Service) Apply(ctx context.Context, cfg config.SQMConfig) (ApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() {
		return ApplyResult{}, ErrUnsupported
	}
	if !cfg.Enabled {
		return s.Disable(ctx, cfg.Interface)
	}
	if err := ValidateConfig(cfg); err != nil {
		return ApplyResult{}, err
	}
	iface := strings.TrimSpace(cfg.Interface)
	if iface == "" {
		iface = s.detectDefaultWANInterface(ctx)
	}
	cleanIface, err := ValidateInterface(iface)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("未探测到有效的 WAN 出口网卡: %w", err)
	}
	cfg.Interface = cleanIface

	needIFB := cfg.DownloadKbps > 0
	installed := s.hasCommand("tc") && s.isModuleLoaded("sch_cake")
	if !installed || (needIFB && !s.isModuleLoaded("ifb")) {
		if hwErr := s.checkHardwareGuard(installed); hwErr != nil {
			return ApplyResult{}, hwErr
		}
		if err := s.installSQMPackages(ctx, needIFB); err != nil {
			if !s.hasCommand("tc") {
				return ApplyResult{}, err
			}
			logger.Warn("[SQM] 软件包安装告警（将继续尝试配置 tc）: %v", err)
		}
	}

	var warnings []string
	if err := s.applyQdiscs(ctx, cfg, &warnings); err != nil {
		return ApplyResult{}, err
	}

	st := s.loadState()
	st.Managed, st.Interface, st.IngressActive = true, cleanIface, cfg.DownloadKbps > 0
	if err := s.saveState(st); err != nil {
		logger.Warn("[SQM] 保存状态失败: %v", err)
	}
	status := s.Status(ctx, cfg)
	status.Warnings = slices.Clone(warnings)
	return ApplyResult{
		OK:       true,
		Message:  fmt.Sprintf("已在 %s 启用 CAKE 智能队列（上行 %d kbps%s）", cleanIface, cfg.UploadKbps, formatIngressNote(cfg.DownloadKbps)),
		Warnings: warnings,
		Status:   status,
	}, nil
}

func (s *Service) applyQdiscs(ctx context.Context, cfg config.SQMConfig, warnings *[]string) error {
	cleanIface := cfg.Interface
	if s.hasCommand("modprobe") {
		_, _ = s.runCmd(ctx, "modprobe", "sch_cake")
	}
	if cfg.UploadKbps > 0 {
		if out, err := s.runCmd(ctx, "tc", BuildCakeEgressArgs(cfg)...); err != nil {
			return fmt.Errorf("应用 CAKE 上行整形失败 (%s): %w (%s)", cleanIface, err, strings.TrimSpace(string(out)))
		}
	} else {
		_, _ = s.runCmd(ctx, "tc", "qdisc", "del", "dev", cleanIface, "root")
	}
	if cfg.DownloadKbps > 0 {
		if err := s.applyIngressIFB(ctx, cfg); err != nil {
			if cfg.UploadKbps > 0 {
				*warnings = append(*warnings, "下行 IFB 整形挂载失败（已保留上行 CAKE）："+err.Error())
			} else {
				_, _ = s.runCmd(ctx, "tc", "qdisc", "del", "dev", cleanIface, "root")
				return err
			}
		}
	} else {
		s.cleanupIngressIFB(ctx, cleanIface)
	}
	return nil
}

func (s *Service) applyIngressIFB(ctx context.Context, cfg config.SQMConfig) error {
	if s.hasCommand("modprobe") {
		_, _ = s.runCmd(ctx, "modprobe", "ifb", "numifbs=1")
		_, _ = s.runCmd(ctx, "modprobe", "act_mirred")
	}
	s.cleanupIngressIFB(ctx, cfg.Interface)
	if out, err := s.runCmd(ctx, "ip", "link", "add", "name", ifbDeviceName, "type", "ifb"); err != nil {
		return fmt.Errorf("创建虚拟镜像口 %s 失败: %w (%s)", ifbDeviceName, err, strings.TrimSpace(string(out)))
	}
	if _, err := s.runCmd(ctx, "ip", "link", "set", "dev", ifbDeviceName, "up"); err != nil {
		s.cleanupIngressIFB(ctx, cfg.Interface)
		return fmt.Errorf("拉起 %s 失败: %w", ifbDeviceName, err)
	}
	if out, err := s.runCmd(ctx, "tc", BuildCakeIngressArgs(cfg.Interface, ifbDeviceName, cfg)...); err != nil {
		s.cleanupIngressIFB(ctx, cfg.Interface)
		return fmt.Errorf("配置 %s 下行 CAKE 失败: %w (%s)", ifbDeviceName, err, strings.TrimSpace(string(out)))
	}
	if _, err := s.runCmd(ctx, "tc", "qdisc", "replace", "dev", cfg.Interface, "handle", "ffff:", "ingress"); err != nil {
		s.cleanupIngressIFB(ctx, cfg.Interface)
		return fmt.Errorf("挂载 %s ingress 钩子失败: %w", cfg.Interface, err)
	}
	if out, err := s.runCmd(ctx, "tc", "filter", "replace", "dev", cfg.Interface, "parent", "ffff:",
		"matchall", "action", "mirred", "egress", "redirect", "dev", ifbDeviceName); err != nil {
		s.cleanupIngressIFB(ctx, cfg.Interface)
		return fmt.Errorf("重定向下行流量至 %s 失败: %w (%s)", ifbDeviceName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Service) cleanupIngressIFB(ctx context.Context, wanIface string) {
	if wanIface != "" && s.hasCommand("tc") {
		_, _ = s.runCmd(ctx, "tc", "qdisc", "del", "dev", wanIface, "ingress")
	}
	if s.hasCommand("ip") {
		_, _ = s.runCmd(ctx, "ip", "link", "del", "dev", ifbDeviceName)
	}
}

func (s *Service) Disable(ctx context.Context, explicitIface string) (ApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() {
		return ApplyResult{}, ErrUnsupported
	}
	st := s.loadState()
	iface := cmp.Or(strings.TrimSpace(explicitIface), strings.TrimSpace(st.Interface), s.detectDefaultWANInterface(ctx))
	if iface != "" && s.hasCommand("tc") {
		_, _ = s.runCmd(ctx, "tc", "qdisc", "del", "dev", iface, "root")
	}
	s.cleanupIngressIFB(ctx, iface)

	st.Managed, st.IngressActive = false, false
	_ = s.saveState(st)
	status := s.Status(ctx, config.SQMConfig{Enabled: false})
	return ApplyResult{
		OK:      true,
		Message: "已停用 SQM/CAKE 队列并恢复接口默认 FIFO 调度",
		Status:  status,
	}, nil
}

// EnsureRuntime 幂等巡检并在开启 SQM 且接口队列丢失（如重启或 PPPoE 断线重拨）时自动恢复。
func (s *Service) EnsureRuntime(ctx context.Context, cfg config.SQMConfig) (bool, []string) {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() || !cfg.Enabled || !s.hasCommand("tc") {
		return false, nil
	}
	if ValidateConfig(cfg) != nil {
		return false, nil
	}
	iface := cmp.Or(strings.TrimSpace(cfg.Interface), s.detectDefaultWANInterface(ctx))
	cleanIface, err := ValidateInterface(iface)
	if err != nil {
		return false, nil
	}
	needEgress := cfg.UploadKbps > 0 && s.queryQueueStats(ctx, cleanIface) == nil
	needIngress := cfg.DownloadKbps > 0 && s.queryQueueStats(ctx, ifbDeviceName) == nil
	if !needEgress && !needIngress {
		return false, nil
	}
	cfg.Interface = cleanIface
	var warns []string
	if err := s.applyQdiscs(ctx, cfg, &warns); err != nil {
		return false, []string{err.Error()}
	}
	st := s.loadState()
	st.Managed, st.Interface, st.IngressActive = true, cleanIface, cfg.DownloadKbps > 0
	_ = s.saveState(st)
	return true, warns
}

func (s *Service) Probe(ctx context.Context, cfg config.SQMConfig, extra ...ProbeOptions) (BufferbloatReport, error) {
	ctx = cmp.Or(ctx, context.Background())
	var opts ProbeOptions
	if len(extra) > 0 {
		opts = extra[0]
	}
	wanIface := cmp.Or(strings.TrimSpace(opts.WANInterface), strings.TrimSpace(cfg.Interface), s.detectDefaultWANInterface(ctx))
	probeFn := ProbeBufferbloat
	if s != nil && s.deps.ProbeFunc != nil {
		probeFn = s.deps.ProbeFunc
	}
	opts.WANInterface = wanIface
	if opts.CPUCount <= 0 {
		opts.CPUCount = s.cpuCount()
	}
	rep, err := probeFn(ctx, opts)
	if err != nil {
		return BufferbloatReport{}, err
	}
	st := s.loadState()
	st.LastProbe = &rep
	_ = s.saveState(st)
	return rep, nil
}

func formatIngressNote(downKbps int) string {
	if downKbps > 0 {
		return fmt.Sprintf("，下行 %d kbps", downKbps)
	}
	return "，下行不限速"
}
