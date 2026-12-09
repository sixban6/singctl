// 文件职责：提供 Chrony 高精度授时服务安装、配置校验与下发、原生时钟服务无损切换/还原与实时精度查询。
package ntp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultStateDir    = "/etc/singctl/ntp-state"
	minInstallDiskMB   = 6
	minInstallAvailRAM = 24 * 1024 * 1024
)

var (
	ErrUnsupported    = errors.New("ntp management is only supported on Linux/OpenWrt")
	ErrNotRunning     = errors.New("chrony service is not running")
	ErrHardwareDenied = errors.New("insufficient disk or memory for chrony")

	verCacheMu sync.RWMutex
	verCache   = make(map[string]chronyVersionEntry)
)

type chronyVersionEntry struct {
	fingerprint string
	version     string
	supportsNTS bool
}

type Deps struct {
	GOOS              string
	IsOpenWrt         func() bool
	LookPath          func(file string) (string, error)
	RunCmd            func(ctx context.Context, name string, args ...string) ([]byte, error)
	ServiceMgr        servicemgr.Manager
	ReadFile          func(path string) ([]byte, error)
	WriteFile         func(path string, data []byte, perm uint32) error
	Statfs            func(path string) (sysinfo.DiskSpace, error)
	ReadMemInfo       func() (sysinfo.MemInfo, error)
	ProcRoot          string
	StateDir          string
	ChronyConfPath    string
	ChronyServiceName string
	DriftFile         string
	ClockProbeFunc    func(ctx context.Context, servers []string, timeout time.Duration) (ClockProbeResult, error)
	LANIPFunc         func() string
	NowFunc           func() time.Time
}

type QuickSummary struct {
	Supported bool `json:"supported"`
	Enabled   bool `json:"enabled"`
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
}

type StatusReport struct {
	Supported         bool              `json:"supported"`
	Enabled           bool              `json:"enabled"`
	Installed         bool              `json:"installed"`
	Running           bool              `json:"running"`
	Synchronized      bool              `json:"synchronized"`
	Version           string            `json:"version,omitempty"`
	SupportsNTS       bool              `json:"supportsNts"`
	PackageManager    string            `json:"packageManager,omitempty"`
	ServiceName       string            `json:"serviceName,omitempty"`
	ConfigPath        string            `json:"configPath,omitempty"`
	PrevService       string            `json:"prevService,omitempty"`
	ActiveSystemClock string            `json:"activeSystemClock,omitempty"`
	LANIP             string            `json:"lanIp,omitempty"`
	HardwareEligible  bool              `json:"hardwareEligible"`
	HardwareWarning   string            `json:"hardwareWarning,omitempty"`
	Config            config.NTPConfig  `json:"config"`
	Tracking          *TrackingInfo     `json:"tracking,omitempty"`
	Sources           []SourceInfo      `json:"sources,omitempty"`
	SyncedSources     int               `json:"syncedSources"`
	TotalSources      int               `json:"totalSources"`
	RejectedSources   int               `json:"rejectedSources"`
	ConsensusReached  bool              `json:"consensusReached"`
	LastProbe         *ClockProbeResult `json:"lastProbe,omitempty"`
	Warnings          []string          `json:"warnings,omitempty"`
}

type ApplyResult struct {
	OK       bool         `json:"ok"`
	Message  string       `json:"message"`
	Warnings []string     `json:"warnings,omitempty"`
	Status   StatusReport `json:"status"`
}

type Service struct{ deps Deps }

func NewService(deps Deps) *Service { return &Service{deps: deps} }

func (s *Service) effectiveGOOS() string {
	if s != nil && strings.TrimSpace(s.deps.GOOS) != "" {
		return strings.TrimSpace(s.deps.GOOS)
	}
	return runtime.GOOS
}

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

func (s *Service) readFile(path string) ([]byte, error) {
	if s != nil && s.deps.ReadFile != nil {
		return s.deps.ReadFile(path)
	}
	return os.ReadFile(path)
}

func (s *Service) writeFile(path string, data []byte, perm uint32) error {
	if s != nil && s.deps.WriteFile != nil {
		return s.deps.WriteFile(path, data, perm)
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, os.FileMode(perm))
}

func (s *Service) stateDir() string {
	if s != nil && strings.TrimSpace(s.deps.StateDir) != "" {
		return strings.TrimSpace(s.deps.StateDir)
	}
	return defaultStateDir
}

func (s *Service) activeServiceMgr() servicemgr.Manager {
	if s != nil && s.deps.ServiceMgr != nil {
		return s.deps.ServiceMgr
	}
	return servicemgr.Detect(nil)
}

func (s *Service) resolveChronyServiceName() string {
	if s != nil && strings.TrimSpace(s.deps.ChronyServiceName) != "" {
		return strings.TrimSpace(s.deps.ChronyServiceName)
	}
	if s.isOpenWrt() {
		return "chronyd"
	}
	if _, err := os.Stat("/etc/systemd/system/chronyd.service"); err == nil {
		return "chronyd"
	}
	if _, err := os.Stat("/lib/systemd/system/chronyd.service"); err == nil {
		return "chronyd"
	}
	if _, err := os.Stat("/usr/lib/systemd/system/chronyd.service"); err == nil {
		return "chronyd"
	}
	if _, err := os.Stat("/etc/init.d/chronyd"); err == nil {
		return "chronyd"
	}
	return "chrony"
}

func (s *Service) resolveChronyConfPath() string {
	if s != nil && strings.TrimSpace(s.deps.ChronyConfPath) != "" {
		return strings.TrimSpace(s.deps.ChronyConfPath)
	}
	for _, cand := range []string{"/etc/chrony/chrony.conf", "/etc/chrony.conf"} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if s.isOpenWrt() || sysinfo.IsDebian() {
		return "/etc/chrony/chrony.conf"
	}
	return "/etc/chrony.conf"
}

func (s *Service) resolveDriftFile() string {
	if s != nil && strings.TrimSpace(s.deps.DriftFile) != "" {
		return strings.TrimSpace(s.deps.DriftFile)
	}
	if s.isOpenWrt() {
		return "/var/run/chrony/drift"
	}
	return "/var/lib/chrony/drift"
}

func (s *Service) lanIP() string {
	if s != nil && s.deps.LANIPFunc != nil {
		return strings.TrimSpace(s.deps.LANIPFunc())
	}
	return strings.TrimSpace(netx.LocalLANIPv4())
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
		return fmt.Errorf("%w: 可用内存不足（%d MB < 24 MB）", ErrHardwareDenied, mi.AvailableBytes/(1024*1024))
	}
	return nil
}

func (s *Service) QuickSupported() bool {
	return s.effectiveGOOS() == "linux"
}

func (s *Service) isChronydQuickRunning() bool {
	if s.deps.ServiceMgr != nil {
		return s.deps.ServiceMgr.IsActive(context.Background(), s.resolveChronyServiceName())
	}
	if strings.TrimSpace(s.deps.ProcRoot) == "" && proc.PgrepMatch("chronyd") {
		return true
	}
	for _, pidPath := range []string{"/var/run/chrony/chronyd.pid", "/run/chrony/chronyd.pid"} {
		if _, err := os.Stat(pidPath); err == nil {
			return true
		}
	}
	return false
}

func (s *Service) QuickStatus(cfg config.NTPConfig) QuickSummary {
	supported := s.QuickSupported()
	if !supported {
		return QuickSummary{Supported: false, Enabled: cfg.Enabled}
	}
	installed := s.hasCommand("chronyd")
	running := installed && s.isChronydQuickRunning()
	return QuickSummary{Supported: true, Enabled: cfg.Enabled, Installed: installed, Running: running}
}

func (s *Service) inspectChronyVersion(ctx context.Context, binPath string) (version string, supportsNTS bool) {
	if strings.TrimSpace(binPath) == "" {
		return "", false
	}
	if s.deps.RunCmd == nil {
		if info, err := os.Stat(binPath); err == nil && !info.IsDir() {
			fp := fmt.Sprintf("%d|%d", info.ModTime().UnixNano(), info.Size())
			verCacheMu.RLock()
			if ent, ok := verCache[binPath]; ok && ent.fingerprint == fp {
				verCacheMu.RUnlock()
				return ent.version, ent.supportsNTS
			}
			verCacheMu.RUnlock()
			out, err := s.runCmd(ctx, binPath, "--version")
			if err != nil {
				return "", false
			}
			ver, nts := parseChronyVersionOutput(string(out))
			verCacheMu.Lock()
			verCache[binPath] = chronyVersionEntry{fingerprint: fp, version: ver, supportsNTS: nts}
			verCacheMu.Unlock()
			return ver, nts
		}
	}
	out, err := s.runCmd(ctx, binPath, "--version")
	if err != nil {
		return "", false
	}
	return parseChronyVersionOutput(string(out))
}

func parseChronyVersionOutput(raw string) (version string, supportsNTS bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	supportsNTS = strings.Contains(trimmed, "+NTS")
	if idx := strings.Index(trimmed, "version "); idx >= 0 {
		rest := trimmed[idx+len("version "):]
		if fields := strings.Fields(rest); len(fields) > 0 {
			return fields[0], supportsNTS
		}
	}
	return strings.Split(trimmed, "\n")[0], supportsNTS
}

func (s *Service) Status(ctx context.Context, cfg config.NTPConfig) StatusReport {
	ctx = cmp.Or(ctx, context.Background())
	supported := s.QuickSupported()
	st := s.loadState()
	report := StatusReport{
		Supported:        supported,
		Enabled:          cfg.Enabled,
		PackageManager:   s.detectPackageManager(),
		ServiceName:      s.resolveChronyServiceName(),
		ConfigPath:       s.resolveChronyConfPath(),
		PrevService:      st.PrevService,
		LANIP:            s.lanIP(),
		HardwareEligible: true,
		Config:           cfg,
	}
	if !supported {
		return report
	}
	binPath, err := s.lookPath("chronyd")
	report.Installed = err == nil && strings.TrimSpace(binPath) != ""
	if hwErr := s.checkHardwareGuard(report.Installed); hwErr != nil {
		report.HardwareEligible = false
		report.HardwareWarning = hwErr.Error()
	}
	report.ActiveSystemClock = s.detectActiveConflictClock(ctx)
	if !report.Installed {
		return report
	}
	vCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	report.Version, report.SupportsNTS = s.inspectChronyVersion(vCtx, binPath)
	report.Running = s.activeServiceMgr().IsActive(ctx, report.ServiceName) || s.isChronydQuickRunning()
	if !report.Running || !s.hasCommand("chronyc") {
		return report
	}

	cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
	defer cCancel()
	if trOut, trErr := s.runCmd(cCtx, "chronyc", "-c", "tracking"); trErr == nil {
		if parsed, pErr := ParseTrackingCSV(string(trOut)); pErr == nil {
			report.Tracking = &parsed
			report.Synchronized = parsed.Synchronized
		}
	}
	if srcOut, srcErr := s.runCmd(cCtx, "chronyc", "-c", "-n", "sources"); srcErr == nil {
		srcs := ParseSourcesCSV(string(srcOut))
		report.Sources = srcs
		report.TotalSources = len(srcs)
		for _, item := range srcs {
			switch item.State {
			case "*", "+":
				report.SyncedSources++
			case "x", "~":
				report.RejectedSources++
			}
		}
		report.ConsensusReached = report.SyncedSources >= cfg.EffectiveMinSources()
	}
	return report
}

func (s *Service) preflightChronyConfig(ctx context.Context, rendered string) error {
	tmpFile, err := os.CreateTemp("", "singctl-chrony-*.conf")
	if err != nil {
		return fmt.Errorf("create temp chrony.conf: %w", err)
	}
	tmpPath := tmpFile.Name()
	_, wErr := tmpFile.WriteString(rendered)
	_ = tmpFile.Close()
	_ = os.Chmod(tmpPath, 0644)
	defer os.Remove(tmpPath)
	if wErr != nil {
		return wErr
	}
	pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := s.runCmd(pCtx, "chronyd", "-p", "-f", tmpPath)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "unrecognized option") || strings.Contains(strings.ToLower(msg), "invalid option") {
			return nil
		}
		return fmt.Errorf("chronyd 配置语法预检失败: %w (%s)", err, msg)
	}
	return nil
}

func (s *Service) Apply(ctx context.Context, cfg config.NTPConfig) (ApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() {
		return ApplyResult{}, ErrUnsupported
	}
	if !cfg.Enabled {
		return s.Disable(ctx)
	}
	if err := ValidateConfig(cfg); err != nil {
		return ApplyResult{}, err
	}

	binPath, err := s.lookPath("chronyd")
	installed := err == nil && strings.TrimSpace(binPath) != ""
	var supportsNTS bool
	if installed {
		_, supportsNTS = s.inspectChronyVersion(ctx, binPath)
	}
	if !installed || (cfg.EnableNTS && !supportsNTS && (s.detectPackageManager() == "apk" || s.detectPackageManager() == "opkg")) {
		if hwErr := s.checkHardwareGuard(installed); hwErr != nil {
			return ApplyResult{}, hwErr
		}
		if !installed || cfg.EnableNTS {
			if iErr := s.installChronyPackage(ctx, cfg.EnableNTS); iErr != nil {
				if !installed {
					return ApplyResult{}, iErr
				}
			}
			binPath, _ = s.lookPath("chronyd")
			_, supportsNTS = s.inspectChronyVersion(ctx, binPath)
		}
	}

	driftFile := s.resolveDriftFile()
	driftDir := filepath.Dir(driftFile)
	if err := os.MkdirAll(driftDir, 0755); err != nil {
		return ApplyResult{}, fmt.Errorf("create drift dir %s: %w", driftDir, err)
	}
	if s.deps.RunCmd == nil {
		ensureChronyDirOwner(driftDir)
	}
	if s.isOpenWrt() {
		_ = os.MkdirAll("/var/run/chrony", 0750)
		if s.deps.RunCmd == nil {
			ensureChronyDirOwner("/var/run/chrony")
		}
	}

	rendered, warnings, err := RenderChronyConf(cfg, RenderOptions{SupportsNTS: supportsNTS, DriftFile: driftFile})
	if err != nil {
		return ApplyResult{}, err
	}
	if err := s.preflightChronyConfig(ctx, rendered); err != nil {
		return ApplyResult{}, err
	}

	confPath := s.resolveChronyConfPath()
	svcName := s.resolveChronyServiceName()
	st := s.loadState()
	st.Managed, st.ChronyService, st.ChronyConfPath = true, svcName, confPath
	s.backupOriginalChronyConf(confPath)
	s.quiesceConflictingClockServices(ctx, &st)

	if err := s.writeFile(confPath, []byte(rendered), 0644); err != nil {
		s.restorePreviousClockService(ctx, st)
		return ApplyResult{}, fmt.Errorf("写入 Chrony 配置 %s 失败: %w", confPath, err)
	}

	mgr := s.activeServiceMgr()
	_ = mgr.Enable(ctx, svcName)
	if err := mgr.Restart(ctx, svcName); err != nil {
		s.restoreOriginalChronyConf(confPath)
		_ = mgr.Disable(ctx, svcName)
		s.restorePreviousClockService(ctx, st)
		return ApplyResult{}, fmt.Errorf("启动 Chrony 服务 (%s) 失败（已回滚原时钟服务）: %w", svcName, err)
	}

	lanIP := s.lanIP()
	warnings = append(warnings, s.syncDHCPOption42(ctx, cfg.DHCPOption42 && cfg.EffectiveServeLAN(), lanIP, &st)...)
	warnings = append(warnings, s.syncLANIntercept(ctx, cfg.InterceptLAN && cfg.EffectiveServeLAN(), lanIP, &st)...)
	if err := s.saveState(st); err != nil {
		logger.Warn("[NTP] 保存 NTP 状态文件失败: %v", err)
	}

	status := s.Status(ctx, cfg)
	status.Warnings = slices.Clone(warnings)
	return ApplyResult{
		OK:       true,
		Message:  fmt.Sprintf("已启用 Chrony 多源滤波授时（%s 档，%d 个授时源）", cfg.EffectiveProfile(), len(cfg.EffectiveServers())),
		Warnings: warnings,
		Status:   status,
	}, nil
}

func (s *Service) Disable(ctx context.Context) (ApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() {
		return ApplyResult{}, ErrUnsupported
	}
	st := s.loadState()
	confPath := cmp.Or(strings.TrimSpace(st.ChronyConfPath), s.resolveChronyConfPath())
	svcName := cmp.Or(strings.TrimSpace(st.ChronyService), s.resolveChronyServiceName())

	var warnings []string
	s.cleanupLANIntercept(ctx)
	warnings = append(warnings, s.syncDHCPOption42(ctx, false, "", &st)...)

	mgr := s.activeServiceMgr()
	_ = mgr.Stop(ctx, svcName)
	_ = mgr.Disable(ctx, svcName)

	s.restoreOriginalChronyConf(confPath)
	restoredSvc := s.restorePreviousClockService(ctx, st)

	st.Managed, st.RedirectBackend, st.DHCPOption42Val = false, "", ""
	_ = s.saveState(st)

	msg := "已停用 Chrony 高精度授时并清理局域网重定向规则"
	if restoredSvc != "" {
		msg += "（已自动恢复原系统时钟服务 " + restoredSvc + "）"
	}
	status := s.Status(ctx, config.NTPConfig{Enabled: false})
	status.Warnings = slices.Clone(warnings)
	return ApplyResult{OK: true, Message: msg, Warnings: warnings, Status: status}, nil
}

func (s *Service) ForceSync(ctx context.Context) error {
	ctx = cmp.Or(ctx, context.Background())
	if !s.QuickSupported() {
		return ErrUnsupported
	}
	if !s.hasCommand("chronyc") {
		return ErrNotRunning
	}
	svcName := s.resolveChronyServiceName()
	if !s.activeServiceMgr().IsActive(ctx, svcName) && !s.isChronydQuickRunning() {
		return ErrNotRunning
	}
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := s.runCmd(cCtx, "chronyc", "makestep")
	if err != nil {
		return fmt.Errorf("执行 chronyc makestep 失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Service) ProbeClock(ctx context.Context, cfg config.NTPConfig) (ClockProbeResult, error) {
	fn := ProbeClockOffset
	if s != nil && s.deps.ClockProbeFunc != nil {
		fn = s.deps.ClockProbeFunc
	}
	return fn(ctx, cfg.EffectiveServers(), defaultSNTPTimeout)
}

func ensureChronyDirOwner(dir string) {
	for _, userName := range []string{"chrony", "_chrony"} {
		u, err := user.Lookup(userName)
		if err != nil {
			continue
		}
		uid, uErr := strconv.Atoi(u.Uid)
		gid, gErr := strconv.Atoi(u.Gid)
		if uErr == nil && gErr == nil {
			_ = os.Chown(dir, uid, gid)
		}
		return
	}
}
