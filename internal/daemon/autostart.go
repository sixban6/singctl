// 文件职责：实现路由器开机自启动与掉电恢复（singctl-autostart procd/systemd 单元生成、状态探测、防注入对账及 boot-init 自愈拉起）。
package daemon

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/proc"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
)

const (
	// AutoStartServiceName 是跨平台开机自启动与掉电恢复服务的托管单元名。
	AutoStartServiceName = "singctl-autostart"
	// AutoStartProcdOrder 是 OpenWrt procd 启动顺序编号（99 确保在网络与依赖服务之后启动）。
	AutoStartProcdOrder = 99
	// DefaultBootInitLog 记录路由器冷启掉电恢复执行轨迹（0600，容量封顶 256 KiB）。
	DefaultBootInitLog = "/tmp/singctl-autostart.log"

	defaultBootNetWaitTimeout  = 15 * time.Second
	defaultBootNetPollInterval = 1 * time.Second
	defaultBootRetryAttempts   = 3
	defaultBootRetryDelay      = 3 * time.Second
	unsafeAutoStartPathChars   = " \t\r\n\x00;|&$`'\"\\<>(){}*?!"

	procdUnitTemplate = "#!/bin/sh /etc/rc.common\n\nSTART=%d\nUSE_PROCD=1\n\nstart_service() {\n    ulimit -n 65536 2>/dev/null || ulimit -n 32768 2>/dev/null || true\n    \"%s\" --config \"%s\" dm boot-init >/dev/null 2>&1 || true\n}\n"
	systemdUnitTmpl   = "[Unit]\nDescription=SingCtl Boot Autostart and Power-Loss Recovery\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nLimitNOFILE=65536\nExecStart=\"%s\" --config \"%s\" dm boot-init --worker\nRemainAfterExit=yes\n\n[Install]\nWantedBy=multi-user.target\n"
)

// AutoStartStatus 描述路由器开机自启动与掉电恢复的当前受控状态。
type AutoStartStatus struct {
	Supported        bool   `json:"supported"`
	Enabled          bool   `json:"enabled"`
	ConfigEnabled    bool   `json:"configEnabled"`
	ServiceInstalled bool   `json:"serviceInstalled"`
	ServiceEnabled   bool   `json:"serviceEnabled"`
	ServiceName      string `json:"serviceName"`
	InitSystem       string `json:"initSystem"`
	UnitPath         string `json:"unitPath"`
	Mode             string `json:"mode"`
	LowMemory        bool   `json:"lowMemory"`
	Summary          string `json:"summary"`
}

// AutoStartDeps 显式注入开机自启动状态探测与对账所需的宿主平台依赖。
type AutoStartDeps struct {
	GOOS           string
	ConfigPath     string
	ExecutablePath string
	ProcdInitDir   string
	SystemdUnitDir string
	RcCommonPath   string
	SystemdRunDir  string
	ServiceMgr     servicemgr.Manager
	ReadMemInfo    func() (sysinfo.MemInfo, error)
}

// BootInitDeps 显式注入开机掉电恢复执行器 (`singctl dm boot-init --worker`) 的探测与拉起依赖。
type BootInitDeps struct {
	ConfigPath             string
	ExecutablePath         string
	SingBoxConfigPath      string
	WaitNetworkReady       func(ctx context.Context) error
	SingBoxConfigExists    func() bool
	IsSingBoxRunning       func() bool
	IsDaemonRunning        func() bool
	IsStandaloneWebRunning func() bool
	IsLowMemory            func() bool
	StartSingBox           func(ctx context.Context) error
	StartDaemon            func(ctx context.Context) error
	StartWeb               func(ctx context.Context) error
	RetryAttempts          int
	RetryDelay             time.Duration
}

type initHostDescriptor struct {
	unitSuffix string
	newMgr     func(dir string) servicemgr.Manager
}

var initHostDescriptors = map[string]initHostDescriptor{
	"procd":   {unitSuffix: "", newMgr: func(dir string) servicemgr.Manager { return servicemgr.NewProcd(nil, dir) }},
	"systemd": {unitSuffix: ".service", newMgr: func(dir string) servicemgr.Manager { return servicemgr.NewSystemdWithDir(nil, dir) }},
}

func ctxOrBg(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func validateAutoStartAbsPath(label, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", fmt.Errorf("%s 不能为空", label)
	}
	if !strings.HasPrefix(v, "/") {
		return "", fmt.Errorf("%s 必须为绝对路径: %q", label, v)
	}
	if strings.ContainsAny(v, unsafeAutoStartPathChars) {
		return "", fmt.Errorf("%s 包含非法空白或命令注入字符: %q", label, v)
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return "", fmt.Errorf("%s 包含非法控制字符", label)
		}
	}
	return filepath.Clean(v), nil
}

// BuildAutoStartUnitSpec 构造 OpenWrt procd (START=99) 与 Linux systemd 开机自启单元规格。
func BuildAutoStartUnitSpec(exePath, cfgPath string) (servicemgr.UnitSpec, error) {
	exe, err := validateAutoStartAbsPath("executable path", exePath)
	if err != nil {
		return servicemgr.UnitSpec{}, err
	}
	cfg, err := validateAutoStartAbsPath("config path", cfgPath)
	if err != nil {
		return servicemgr.UnitSpec{}, err
	}
	return servicemgr.UnitSpec{
		Name:        AutoStartServiceName,
		ProcdPath:   "/etc/init.d/" + AutoStartServiceName,
		ProcdBody:   fmt.Sprintf(procdUnitTemplate, AutoStartProcdOrder, exe, cfg),
		SystemdPath: "/etc/systemd/system/" + AutoStartServiceName + ".service",
		SystemdBody: fmt.Sprintf(systemdUnitTmpl, exe, cfg),
		BootOnly:    true,
	}, nil
}

func pathExists(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func detectAutoStartInitKind(deps AutoStartDeps, goos, rcCommon, systemdRun string) string {
	switch {
	case strings.TrimSpace(deps.ProcdInitDir) != "" || pathExists(rcCommon):
		return "procd"
	case strings.TrimSpace(deps.SystemdUnitDir) != "" || pathExists(systemdRun):
		return "systemd"
	case deps.ServiceMgr != nil && deps.ServiceMgr.Kind() == servicemgr.InitProcd:
		return "procd"
	case deps.ServiceMgr != nil && deps.ServiceMgr.Kind() == servicemgr.InitSystemd:
		return "systemd"
	case goos == "linux" && servicemgr.IsOpenWrt():
		return "procd"
	case goos == "linux":
		return "systemd"
	default:
		return "unsupported"
	}
}

func resolveAutoStartHost(deps AutoStartDeps) (initKind, unitPath string, mgr servicemgr.Manager, supported bool) {
	goos := cmp.Or(strings.TrimSpace(deps.GOOS), runtime.GOOS)
	procdDir := cmp.Or(strings.TrimSpace(deps.ProcdInitDir), "/etc/init.d")
	systemdDir := cmp.Or(strings.TrimSpace(deps.SystemdUnitDir), "/etc/systemd/system")
	rcCommon := cmp.Or(strings.TrimSpace(deps.RcCommonPath), "/etc/rc.common")
	systemdRun := cmp.Or(strings.TrimSpace(deps.SystemdRunDir), "/run/systemd/system")

	if deps.ServiceMgr != nil && deps.ServiceMgr.Kind() == servicemgr.InitUnknown {
		return "unsupported", "", deps.ServiceMgr, false
	}
	kind := detectAutoStartInitKind(deps, goos, rcCommon, systemdRun)
	desc, ok := initHostDescriptors[kind]
	if !ok || (deps.ServiceMgr == nil && goos != "linux") {
		if deps.ServiceMgr != nil {
			return "unsupported", "", deps.ServiceMgr, false
		}
		return "unsupported", "", servicemgr.NewNoop(), false
	}

	dir := systemdDir
	if kind == "procd" {
		dir = procdDir
	}
	unitPath = filepath.Join(dir, AutoStartServiceName+desc.unitSuffix)
	if deps.ServiceMgr != nil {
		return kind, unitPath, deps.ServiceMgr, true
	}
	return kind, unitPath, desc.newMgr(dir), true
}

func resolveAutoStartLowMemory(cfg *config.Config, deps AutoStartDeps) bool {
	if cfg != nil {
		switch strings.ToLower(strings.TrimSpace(string(cfg.LowMemory))) {
		case "on", "true", "yes", "1":
			return true
		case "off", "false", "no", "0":
			return false
		}
	}
	if deps.ReadMemInfo != nil {
		mi, _ := deps.ReadMemInfo()
		return ShouldEnableUnifiedDaemon(mi, "")
	}
	return IsLowMemoryDevice()
}

func formatAutoStartSummary(st AutoStartStatus) string {
	switch {
	case !st.Supported:
		return "当前宿主机环境不支持 procd/systemd 开机自启服务管理"
	case !st.ConfigEnabled:
		return "已在配置中关闭开机自启动与掉电恢复"
	case st.Enabled && st.LowMemory:
		return "已启用（低内存单进程合体模式：掉电重启后自动恢复 sing-box 与内嵌 WebUI）"
	case st.Enabled:
		return "已启用（标准模式：掉电重启后自动恢复 sing-box、看门狗与 WebUI）"
	case st.ServiceInstalled:
		return "服务脚本已存在但尚未激活 rc.d/systemd 开机启动"
	default:
		return "配置允许开机自启，等待写入系统启动服务脚本"
	}
}

// InspectAutoStartStatus 返回当前路由器开机自启动的配置状态与底层服务托管状态。
func InspectAutoStartStatus(ctx context.Context, cfg *config.Config, deps AutoStartDeps) AutoStartStatus {
	ctx = ctxOrBg(ctx)
	initKind, unitPath, mgr, supported := resolveAutoStartHost(deps)
	configEnabled := cfg == nil || cfg.Watchdog.IsAutoStartEnabled()
	lowMem := resolveAutoStartLowMemory(cfg, deps)
	mode := "standard"
	if lowMem {
		mode = "unified_low_memory"
	}

	var serviceEnabled, serviceInstalled bool
	if supported {
		serviceEnabled = mgr != nil && mgr.IsEnabled(ctx, AutoStartServiceName)
		serviceInstalled = (unitPath != "" && pathExists(unitPath)) || serviceEnabled || (mgr != nil && mgr.IsActive(ctx, AutoStartServiceName))
	} else {
		unitPath = ""
	}

	st := AutoStartStatus{
		Supported:        supported,
		Enabled:          supported && configEnabled && serviceEnabled,
		ConfigEnabled:    configEnabled,
		ServiceInstalled: serviceInstalled,
		ServiceEnabled:   serviceEnabled,
		ServiceName:      AutoStartServiceName,
		InitSystem:       initKind,
		UnitPath:         unitPath,
		Mode:             mode,
		LowMemory:        lowMem,
	}
	st.Summary = formatAutoStartSummary(st)
	return st
}

func resolveAutoStartExecAndConfig(deps AutoStartDeps) (string, string, error) {
	exePath := strings.TrimSpace(deps.ExecutablePath)
	if exePath == "" {
		resolved, err := updater.ResolveExecutablePath()
		if err != nil {
			return "", "", fmt.Errorf("resolve singctl executable: %w", err)
		}
		exePath = resolved
	}
	cfgPath := cmp.Or(strings.TrimSpace(deps.ConfigPath), "/etc/singctl/singctl.yaml")
	if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	return exePath, cfgPath, nil
}

// ReconcileAutoStart 根据 enabled 布尔值在宿主 init 系统中安装启用或彻底禁用移除 singctl-autostart。
func ReconcileAutoStart(ctx context.Context, cfg *config.Config, enabled bool, deps AutoStartDeps) (AutoStartStatus, error) {
	ctx = ctxOrBg(ctx)
	if cfg != nil {
		cfg.Watchdog.SetAutoStart(enabled)
	}
	initKind, unitPath, mgr, supported := resolveAutoStartHost(deps)
	if !supported || mgr == nil {
		return InspectAutoStartStatus(ctx, cfg, deps), nil
	}

	assignUnitPath := func(spec *servicemgr.UnitSpec) {
		if initKind == "procd" && unitPath != "" {
			spec.ProcdPath = unitPath
		} else if initKind == "systemd" && unitPath != "" {
			spec.SystemdPath = unitPath
		}
	}

	if !enabled {
		spec := servicemgr.UnitSpec{Name: AutoStartServiceName, BootOnly: true}
		assignUnitPath(&spec)
		if err := mgr.RemoveUnit(ctx, spec); err != nil {
			return AutoStartStatus{}, fmt.Errorf("remove %s: %w", AutoStartServiceName, err)
		}
		return InspectAutoStartStatus(ctx, cfg, deps), nil
	}

	exePath, cfgPath, err := resolveAutoStartExecAndConfig(deps)
	if err != nil {
		return AutoStartStatus{}, err
	}
	built, err := BuildAutoStartUnitSpec(exePath, cfgPath)
	if err != nil {
		return AutoStartStatus{}, err
	}
	assignUnitPath(&built)
	if err := mgr.InstallUnit(ctx, built); err != nil {
		return AutoStartStatus{}, fmt.Errorf("install %s: %w", AutoStartServiceName, err)
	}
	if err := mgr.Enable(ctx, AutoStartServiceName); err != nil {
		return AutoStartStatus{}, fmt.Errorf("enable %s: %w", AutoStartServiceName, err)
	}
	return InspectAutoStartStatus(ctx, cfg, deps), nil
}

// EnsureAutoStartFromConfig 在 Linux 服务启动时幂等对账系统自启脚本，仅在状态漂移时执行写入或清理。
func EnsureAutoStartFromConfig(ctx context.Context, cfg *config.Config, configPath string) {
	if runtime.GOOS != "linux" {
		return
	}
	ctx = ctxOrBg(ctx)
	deps := AutoStartDeps{ConfigPath: configPath}
	st := InspectAutoStartStatus(ctx, cfg, deps)
	if !st.Supported {
		return
	}
	desired := cfg == nil || cfg.Watchdog.IsAutoStartEnabled()
	if desired == (st.ServiceInstalled && st.ServiceEnabled) && (desired || (!st.ServiceInstalled && !st.ServiceEnabled)) {
		return
	}
	if _, err := ReconcileAutoStart(ctx, cfg, desired, deps); err != nil {
		logger.Warn("[AutoStart] 自动对账 %s 失败: %v", AutoStartServiceName, err)
		return
	}
	if desired {
		logger.Info("[AutoStart] 已自动启用开机自启动与掉电恢复 (%s · %s)", st.InitSystem, st.UnitPath)
	}
}

func defaultWaitNetworkReady(ctx context.Context) error {
	deadline := time.Now().Add(defaultBootNetWaitTimeout)
	for !hasNonLoopbackIPv4OrV6Up() && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(defaultBootNetPollInterval):
		}
	}
	return nil
}

func hasNonLoopbackIPv4OrV6Up() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				return true
			}
		}
	}
	return false
}

type bootProbes struct {
	sbCfgExists  bool
	isSBRunning  func() bool
	isDMRunning  func() bool
	isWebRunning func() bool
	lowMem       bool
}

func resolveBootProbes(deps BootInitDeps) bootProbes {
	sbCfgPath := cmp.Or(strings.TrimSpace(deps.SingBoxConfigPath), constant.SingBoxConfigFile)
	p := bootProbes{
		sbCfgExists:  pathExists(sbCfgPath),
		isSBRunning:  IsSingBoxRunning,
		isDMRunning:  IsDaemonRunning,
		isWebRunning: func() bool { return false },
		lowMem:       IsLowMemoryDevice(),
	}
	if deps.SingBoxConfigExists != nil {
		p.sbCfgExists = deps.SingBoxConfigExists()
	}
	if deps.IsSingBoxRunning != nil {
		p.isSBRunning = deps.IsSingBoxRunning
	}
	if deps.IsDaemonRunning != nil {
		p.isDMRunning = deps.IsDaemonRunning
	}
	if deps.IsStandaloneWebRunning != nil {
		p.isWebRunning = deps.IsStandaloneWebRunning
	}
	if deps.IsLowMemory != nil {
		p.lowMem = deps.IsLowMemory()
	}
	return p
}

func needsDaemonWithoutSingBox(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return cfg.Tailscale.P2PAssist.Enabled || (cfg.HomeDomain.IsEnabled() && len(cfg.HomeDomain.Devices) > 0)
}

// IsBootInitSatisfied 快速判断当前节点的服务运行态是否已满足自启动要求（已运行时 1ms 返回 true，零开销）。
func IsBootInitSatisfied(cfg *config.Config, deps BootInitDeps) bool {
	if cfg != nil && !cfg.Watchdog.IsAutoStartEnabled() {
		return true
	}
	p := resolveBootProbes(deps)
	if (cfg == nil || cfg.NeedsSingBox()) && p.sbCfgExists {
		return p.isSBRunning() && p.isDMRunning() && (p.lowMem || p.isWebRunning())
	}
	if p.lowMem {
		return p.isDMRunning()
	}
	if needsDaemonWithoutSingBox(cfg) && !p.isDMRunning() {
		return false
	}
	return p.isWebRunning()
}

func startSingBoxWithRetry(ctx context.Context, deps BootInitDeps) error {
	if deps.StartSingBox == nil {
		return nil
	}
	attempts := cmp.Or(deps.RetryAttempts, defaultBootRetryAttempts)
	retryDelay := cmp.Or(deps.RetryDelay, defaultBootRetryDelay)
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := deps.StartSingBox(ctx); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if attempt < attempts {
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}

// RunBootInit 执行路由器冷启/掉电后的幂等恢复序列。
func RunBootInit(ctx context.Context, cfg *config.Config, deps BootInitDeps) error {
	ctx = ctxOrBg(ctx)
	if (cfg != nil && !cfg.Watchdog.IsAutoStartEnabled()) || IsBootInitSatisfied(cfg, deps) {
		return nil
	}
	waitNet := defaultWaitNetworkReady
	if deps.WaitNetworkReady != nil {
		waitNet = deps.WaitNetworkReady
	}
	if err := waitNet(ctx); err != nil && ctx.Err() != nil {
		return err
	}

	p := resolveBootProbes(deps)
	reconcileMainRouterVLANState(ctx, cfg)

	if !((cfg == nil || cfg.NeedsSingBox()) && p.sbCfgExists) {
		if p.lowMem {
			if !p.isDMRunning() && deps.StartDaemon != nil {
				return deps.StartDaemon(ctx)
			}
			return nil
		}
		var dmErr error
		if needsDaemonWithoutSingBox(cfg) && !p.isDMRunning() && deps.StartDaemon != nil {
			dmErr = deps.StartDaemon(ctx)
		}
		if !p.isWebRunning() && deps.StartWeb != nil {
			if wErr := deps.StartWeb(ctx); wErr != nil {
				return wErr
			}
		}
		return dmErr
	}

	var sbErr error
	if !p.isSBRunning() || !p.isDMRunning() {
		sbErr = startSingBoxWithRetry(ctx, deps)
		if sbErr != nil && !p.isDMRunning() && deps.StartDaemon != nil {
			_ = deps.StartDaemon(ctx)
		}
	}
	if !p.lowMem && !p.isWebRunning() && deps.StartWeb != nil {
		if wErr := deps.StartWeb(ctx); wErr != nil && sbErr == nil {
			sbErr = wErr
		}
	}
	return sbErr
}

// SpawnDetachedBootInitWorker 分离拉起后台 `--worker` 子进程执行冷启恢复，保证 rc.common/procd 毫秒级返回不卡住开机序列。
func SpawnDetachedBootInitWorker(exePath, cfgPath, logPath string) error {
	resolvedExe := strings.TrimSpace(exePath)
	if resolvedExe == "" {
		exe, err := updater.ResolveExecutablePath()
		if err != nil {
			return fmt.Errorf("resolve singctl executable: %w", err)
		}
		resolvedExe = exe
	}
	args := make([]string, 0, 5)
	if cleanCfg := strings.TrimSpace(cfgPath); cleanCfg != "" {
		args = append(args, "--config", cleanCfg)
	}
	args = append(args, "dm", "boot-init", "--worker")

	// Intentional detached background subprocess so OpenWrt procd boot does not block on network settle.
	_, _, _ = proc.RaiseNoFileLimit(proc.DefaultNoFileLimit)
	cmd := exec.Command(resolvedExe, args...)
	cmd.Env = os.Environ()
	proc.SetDetachedAttr(cmd)

	devNull := os.DevNull
	if runtime.GOOS == "windows" {
		devNull = "NUL"
	}
	if nullFile, err := os.OpenFile(devNull, os.O_RDONLY, 0); err == nil {
		cmd.Stdin = nullFile
		defer nullFile.Close()
	}
	if logFile, err := fsx.OpenCappedAppendFile(cmp.Or(strings.TrimSpace(logPath), DefaultBootInitLog), MaxLowMemDaemonLogBytes, 0600); err == nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		defer logFile.Close()
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn boot-init worker: %w", err)
	}
	_ = cmd.Process.Release()
	return nil
}
