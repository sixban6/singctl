// 文件职责：以声明式流水线编排核心组件金丝雀升级与自动回滚、证书/WARP 修复、系统安全补丁与残留动态库热重载。
package heal

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/firewall"
	"singctl/internal/notify"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
	"slices"
	"strings"
	"time"
)

func healServiceMgr() servicemgr.Manager { return servicemgr.NewSystemd(nil) }

var healRunMu = make(chan struct{}, 1)

type BinaryHealthProbe func(ctx context.Context, h *CoreHealer, binPath string, wasActive bool) error
type CoreHealerDeps struct {
	ServiceMgr       servicemgr.Manager
	LocateBinaryFn   func(candidates []string, name string) string
	UpgradeCompFn    func(id string, cfg *config.Config) (updated bool, newVersion string, err error)
	ProbeOverride    map[string]BinaryHealthProbe
	ResolveSelfExeFn func() (string, error)
	SelfUpgradeFn    func(mirror, cfgPath, currentVer string) error
	RestartWebFn     func(async bool)
}
type binaryCanarySpec struct {
	componentID, unitName, binName                   string
	binCandidates                                    []string
	upgradeErrFormat, probeFailFormat, successFormat string
	requireBackupOnErr                               bool
	healthProbe                                      BinaryHealthProbe
}
type CoreHealer struct{ deps CoreHealerDeps }

func NewCoreHealer(deps CoreHealerDeps) *CoreHealer { return &CoreHealer{deps: deps} }

var builtinCanarySpecs = map[string]binaryCanarySpec{
	"singbox": {
		componentID: "singbox", unitName: "sing-box", binName: "sing-box",
		binCandidates: []string{"/usr/local/bin/sing-box", "/usr/bin/sing-box"}, requireBackupOnErr: true,
		upgradeErrFormat: "sing-box 升级异常，已自动回滚至 v%s: %v", probeFailFormat: "sing-box 新版健康自检未通过 (%v)，已秒级回滚至 v%s",
		successFormat: "sing-box 核心已安全升级 (v%s → v%s) 并通过健康校验",
		healthProbe: func(ctx context.Context, _ *CoreHealer, binPath string, wasActive bool) error {
			return verifyBinaryAndService(ctx, binPath, constant.SingBoxConfigFile, "config check failed", "sing-box", wasActive, "check", "-c", constant.SingBoxConfigFile)
		},
	},
	"caddy": {
		componentID: "caddy", unitName: "caddy", binName: "caddy",
		binCandidates: []string{"/usr/bin/caddy", "/usr/local/bin/caddy"}, requireBackupOnErr: true,
		upgradeErrFormat: "Caddy 升级异常，已自动回滚至 v%s: %v", probeFailFormat: "Caddy 新版网关校验未通过 (%v)，已秒级回滚至 v%s",
		successFormat: "Caddy 网关已安全升级 (v%s → v%s) 并通过配置与存活验证",
		healthProbe: func(ctx context.Context, _ *CoreHealer, binPath string, wasActive bool) error {
			const caddyFile = "/etc/caddy/Caddyfile"
			return verifyBinaryAndService(ctx, binPath, caddyFile, "Caddyfile validate failed", "caddy", wasActive, "validate", "--config", caddyFile, "--adapter", "caddyfile")
		},
	},
	"warp": {
		componentID: "warp", unitName: "wireproxy", binName: "wireproxy",
		binCandidates:    []string{"/usr/local/bin/wireproxy", "/usr/bin/wireproxy"},
		upgradeErrFormat: "WARP 升级失败，已保护性回滚: %v", probeFailFormat: "WARP 新版进程未就绪，已自动回滚至稳定版",
		successFormat: "WARP (wireproxy) 已平滑升级至 v%s",
		healthProbe: func(ctx context.Context, h *CoreHealer, _ string, wasActive bool) error {
			if !wasActive || waitUntilActive(ctx, 12*time.Second, func() bool { return h.isActive(ctx, "wireproxy") }) {
				return nil
			}
			if ctx.Err() != nil {
				return fmt.Errorf("wireproxy health probe cancelled")
			}
			return fmt.Errorf("wireproxy service failed to become active")
		},
	},
}

func (h *CoreHealer) serviceMgr() servicemgr.Manager {
	if h != nil && h.deps.ServiceMgr != nil {
		return h.deps.ServiceMgr
	}
	return healServiceMgr()
}
func (h *CoreHealer) isActive(ctx context.Context, unit string) bool {
	if h != nil && h.deps.ServiceMgr != nil {
		return h.deps.ServiceMgr.IsActive(ctx, unit)
	}
	return isServiceActive(unit)
}
func (h *CoreHealer) locate(candidates []string, name string) string {
	if h != nil && h.deps.LocateBinaryFn != nil {
		return h.deps.LocateBinaryFn(candidates, name)
	}
	return locateBinary(candidates, name)
}
func (h *CoreHealer) upgradeComponent(id string, cfg *config.Config) (bool, string, error) {
	if h != nil && h.deps.UpgradeCompFn != nil {
		return h.deps.UpgradeCompFn(id, cfg)
	}
	comp, err := deploy.ServerRegistry().Resolve(id)
	if err != nil {
		return false, "", err
	}
	up, ok := comp.(component.Upgradable)
	if !ok {
		return false, "", fmt.Errorf("component %s does not support upgrades", id)
	}
	info, err := up.Upgrade(cfg)
	if err != nil || info == nil {
		return false, "", err
	}
	return info.Updated, info.NewVersion, nil
}

// HealComponent 对单个核心组件执行安全升级与异常自动回滚。
func (h *CoreHealer) HealComponent(ctx context.Context, cfg *config.Config, cfgPath string, comp ComponentCheck, asyncWebRestart bool) LayerActionDetail {
	if comp.Name == "singctl" {
		return h.healSingCtl(ctx, cfg, cfgPath, comp, asyncWebRestart)
	}
	if spec, ok := builtinCanarySpecs[comp.Name]; ok {
		return h.runBinaryCanaryUpgrade(ctx, cfg, comp, spec)
	}
	return LayerActionDetail{Layer: "core", Target: comp.Name, Success: true, Message: "无需变更"}
}
func (h *CoreHealer) rollbackBinary(ctx context.Context, bakPath, binPath, unit string, restart bool) {
	if bakPath == "" {
		return
	}
	_ = restoreBinary(bakPath, binPath)
	if restart {
		_ = h.serviceMgr().Restart(ctx, unit)
	}
}
func (h *CoreHealer) runBinaryCanaryUpgrade(ctx context.Context, cfg *config.Config, comp ComponentCheck, spec binaryCanarySpec) LayerActionDetail {
	binPath := h.locate(spec.binCandidates, spec.binName)
	bakPath := backupBinary(binPath)
	defer func() {
		if bakPath != "" {
			_ = os.Remove(bakPath)
		}
	}()
	wasActive := h.isActive(ctx, spec.unitName)
	updated, newVer, err := h.upgradeComponent(spec.componentID, cfg)
	if err != nil {
		h.rollbackBinary(ctx, bakPath, binPath, spec.unitName, wasActive)
		if spec.requireBackupOnErr && bakPath == "" {
			return LayerActionDetail{Layer: "core", Target: spec.componentID, Message: err.Error()}
		}
		msg := fmt.Sprintf(spec.upgradeErrFormat, err)
		if spec.requireBackupOnErr {
			msg = fmt.Sprintf(spec.upgradeErrFormat, comp.CurrentVersion, err)
		}
		return LayerActionDetail{Layer: "core", Target: spec.componentID, RolledBack: bakPath != "", Message: msg}
	}
	probe := spec.healthProbe
	if h != nil && h.deps.ProbeOverride != nil {
		if custom, ok := h.deps.ProbeOverride[spec.componentID]; ok {
			probe = custom
		}
	}
	if probe != nil {
		if probeErr := probe(ctx, h, binPath, wasActive); probeErr != nil {
			h.rollbackBinary(ctx, bakPath, binPath, spec.unitName, wasActive)
			msg := spec.probeFailFormat
			if spec.requireBackupOnErr {
				msg = fmt.Sprintf(spec.probeFailFormat, probeErr, comp.CurrentVersion)
			}
			return LayerActionDetail{Layer: "core", Target: spec.componentID, RolledBack: true, Message: msg}
		}
	}
	resolvedVer := cmp.Or(newVer, comp.LatestVersion)
	successMsg := fmt.Sprintf(spec.successFormat, resolvedVer)
	if spec.requireBackupOnErr {
		successMsg = fmt.Sprintf(spec.successFormat, comp.CurrentVersion, resolvedVer)
	}
	return LayerActionDetail{Layer: "core", Target: spec.componentID, Success: true, Updated: updated, Message: successMsg}
}
func (h *CoreHealer) healSingCtl(ctx context.Context, cfg *config.Config, cfgPath string, comp ComponentCheck, asyncWebRestart bool) LayerActionDetail {
	mirror, resolveExe := "", updater.ResolveExecutablePath
	if cfg != nil {
		mirror = cfg.GitHub.MirrorURL
	}
	if h != nil && h.deps.ResolveSelfExeFn != nil {
		resolveExe = h.deps.ResolveSelfExeFn
	}
	exePath, _ := resolveExe()
	bakPath := backupBinary(exePath)
	defer func() {
		if bakPath != "" {
			_ = os.Remove(bakPath)
		}
	}()
	var upErr error
	if h != nil && h.deps.SelfUpgradeFn != nil {
		upErr = h.deps.SelfUpgradeFn(mirror, cfgPath, comp.CurrentVersion)
	} else {
		upErr = updater.New(mirror, "").UpdateSelf(cfgPath, comp.CurrentVersion)
	}
	if upErr != nil {
		if bakPath != "" {
			_ = restoreBinary(bakPath, exePath)
		}
		return LayerActionDetail{Layer: "core", Target: "singctl", Message: fmt.Sprintf("SingCtl 自升级未完成: %v", upErr)}
	}
	if h.isActive(ctx, "singctl-sub") {
		_ = h.serviceMgr().Restart(ctx, "singctl-sub")
	}
	if h != nil && h.deps.RestartWebFn != nil {
		h.deps.RestartWebFn(asyncWebRestart)
	} else {
		restartWebDaemonSafely(asyncWebRestart)
	}
	return LayerActionDetail{Layer: "core", Target: "singctl", Success: true, Updated: true, Message: fmt.Sprintf("SingCtl 与 SubHub 已通过 SHA-256 校验并平滑升级 (v%s → v%s)", comp.CurrentVersion, comp.LatestVersion)}
}

// Deps 定义自愈流水线各阶段的可注入协作者（未设置字段自动回退至生产默认实现）。
type Deps struct {
	Scan              func(ctx context.Context, cfgPath, currentVer string) StatusReport
	LoadConfig        func(path string) (*config.Config, error)
	CoreHealer        *CoreHealer
	SyncHysteria2Cert func(cfg *config.Config) (bool, string, error)
	SyncWarpConfig    func() (bool, string, error)
	ReconcileFirewall func(ctx context.Context, cfg *config.Config, singctlUpdated bool) (firewall.ReconcileResult, error)
	SyncFail2ban      func(ctx context.Context, cfg *config.Config) (firewall.Fail2banSyncResult, error)
	NotifyEmit        func(ev notify.Event)
	ServiceMgr        servicemgr.Manager
	HasBinary         func(name string) bool
	IsOpenWrt         func() bool
	GOOS              string
	RunCmd            func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
	ScanStaleServices func() []string
	VerifySSHD        func() bool
	RestartWebDaemon  func(async bool)
	TriggerReboot     func()
}

func fillDeps(d Deps) Deps {
	if d.Scan == nil {
		d.Scan = Scan
	}
	if d.LoadConfig == nil {
		d.LoadConfig = config.Load
	}
	if d.SyncHysteria2Cert == nil {
		d.SyncHysteria2Cert = deploy.SyncHysteria2CertIfNeeded
	}
	if d.SyncWarpConfig == nil {
		d.SyncWarpConfig = deploy.SyncWarpConfigIfNeeded
	}
	if d.ServiceMgr == nil {
		d.ServiceMgr = healServiceMgr()
	}
	if d.HasBinary == nil {
		d.HasBinary = hasBinary
	}
	if d.IsOpenWrt == nil {
		d.IsOpenWrt = isOpenWrtSystem
	}
	d.GOOS = cmp.Or(strings.TrimSpace(d.GOOS), runtime.GOOS)
	if d.RunCmd == nil {
		d.RunCmd = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			if len(env) > 0 {
				cmd.Env = append(os.Environ(), env...)
			}
			return cmd.CombinedOutput()
		}
	}
	if d.ScanStaleServices == nil {
		d.ScanStaleServices = ScanStaleSharedLibraryServices
	}
	if d.VerifySSHD == nil {
		d.VerifySSHD = func() bool {
			sshdBin := locateBinary([]string{"/usr/sbin/sshd", "/sbin/sshd"}, "sshd")
			return sshdBin == "" || exec.Command(sshdBin, "-t").Run() == nil
		}
	}
	if d.RestartWebDaemon == nil {
		d.RestartWebDaemon = restartWebDaemonSafely
	}
	if d.TriggerReboot == nil {
		d.TriggerReboot = func() {
			_ = exec.Command("sh", "-c", "nohup sh -c 'sleep 3 && (systemctl reboot || reboot)' >/dev/null 2>&1 &").Start()
		}
	}
	if d.CoreHealer == nil {
		d.CoreHealer = NewCoreHealer(CoreHealerDeps{ServiceMgr: d.ServiceMgr, RestartWebFn: d.RestartWebDaemon})
	}
	return d
}

type healRunState struct {
	opts                         RunOptions
	deps                         Deps
	cfgPath, effectiveSingctlVer string
	cfg                          *config.Config
	initial                      StatusReport
	actions                      []LayerActionDetail
	allOK, singctlUpdated        bool
	updatedCount, rollbackCount  int
}

func (st *healRunState) recordAction(act LayerActionDetail) {
	st.actions = append(st.actions, act)
	if !act.Success {
		st.allOK = false
	}
	if act.Updated {
		st.updatedCount++
	}
	if act.RolledBack {
		st.rollbackCount++
	}
}
func (st *healRunState) recordSync(target, errPrefix string, healed bool, msg string, err error) {
	if err != nil {
		st.recordAction(LayerActionDetail{Layer: "core", Target: target, Message: errPrefix + ": " + err.Error()})
	} else if healed {
		st.recordAction(LayerActionDetail{Layer: "core", Target: target, Success: true, Updated: true, Message: msg})
	}
}

var defaultHealPipeline = []struct {
	applies func(*healRunState) bool
	run     func(context.Context, *healRunState)
}{
	{run: func(ctx context.Context, st *healRunState) {
		for _, comp := range st.initial.Core.Components {
			if !comp.Installed || !comp.HasUpdate {
				continue
			}
			act := st.deps.CoreHealer.HealComponent(ctx, st.cfg, st.cfgPath, comp, st.opts.AsyncWebRestart)
			st.recordAction(act)
			if act.Updated && comp.Name == "singctl" {
				st.singctlUpdated = true
				if comp.LatestVersion != "" {
					st.effectiveSingctlVer = comp.LatestVersion
				}
			}
		}
	}},
	{run: func(_ context.Context, st *healRunState) {
		healed, msg, err := st.deps.SyncHysteria2Cert(st.cfg)
		st.recordSync("hysteria2-cert", "Hysteria2 证书同步异常", healed, msg, err)
	}},
	{run: func(_ context.Context, st *healRunState) {
		healed, msg, err := st.deps.SyncWarpConfig()
		st.recordSync("warp-tunnel", "WARP 隧道自愈异常", healed, msg, err)
	}},
	{applies: func(st *healRunState) bool { return st.deps.GOOS == "linux" }, run: stepHealFirewallLayer},
	{applies: func(st *healRunState) bool { return st.deps.GOOS == "linux" && !st.deps.IsOpenWrt() }, run: stepHealFail2banLayer},
	{applies: func(st *healRunState) bool { return st.deps.GOOS == "linux" }, run: stepHealOSLayer},
}

func Run(ctx context.Context, opts RunOptions) (RunResult, error) {
	return RunWithDeps(ctx, opts, Deps{})
}
func RunWithDeps(ctx context.Context, opts RunOptions, deps Deps) (RunResult, error) {
	resolved, cfgPath := fillDeps(deps), strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		if _, err := os.Stat("/etc/singctl/singctl.yaml"); err == nil {
			cfgPath = "/etc/singctl/singctl.yaml"
		}
	}
	if opts.CheckOnly {
		report := resolved.Scan(ctx, cfgPath, opts.CurrentSingctlVer)
		return RunResult{Execution: HealHistoryItem{Timestamp: report.CheckedAt, Trigger: cmp.Or(opts.Trigger, "manual"), Success: true, Summary: report.PostureLabel, RebootRequired: report.Kernel.RebootRequired}, Status: report}, nil
	}
	select {
	case healRunMu <- struct{}{}:
		defer func() { <-healRunMu }()
	default:
		return RunResult{}, fmt.Errorf("当前已有安全自愈任务正在运行，请稍候重试")
	}
	start := time.Now()
	var cfg *config.Config
	if cfgPath != "" {
		cfg, _ = resolved.LoadConfig(cfgPath)
	}
	st := &healRunState{opts: opts, deps: resolved, cfgPath: cfgPath, cfg: cfg, initial: resolved.Scan(ctx, cfgPath, opts.CurrentSingctlVer), effectiveSingctlVer: opts.CurrentSingctlVer, allOK: true}
	for _, step := range defaultHealPipeline {
		if step.applies == nil || step.applies(st) {
			step.run(ctx, st)
		}
	}
	finalReport := st.deps.Scan(ctx, st.cfgPath, st.effectiveSingctlVer)
	if st.opts.AsyncWebRestart && len(finalReport.OS.StaleServices) > 0 {
		finalReport.OS.StaleServices = slices.DeleteFunc(finalReport.OS.StaleServices, func(s string) bool { return s == "singctl-ui" })
		finalReport.OS.Healthy = finalReport.OS.SecurityCount == 0 && len(finalReport.OS.StaleServices) == 0
		finalReport.Posture, finalReport.PostureLabel = evaluatePosture(finalReport.Core, finalReport.OS, finalReport.Kernel)
	}
	willReboot := finalReport.Kernel.RebootRequired && st.opts.AllowReboot && st.deps.GOOS == "linux" && !st.deps.IsOpenWrt()
	if willReboot {
		st.recordAction(LayerActionDetail{Layer: "kernel", Target: "kernel-reboot", Success: true, Updated: true, Message: "将在 3 秒后平滑重启以加载新安全内核 (" + cmp.Or(finalReport.Kernel.InstalledKernel, "reboot-required") + ")"})
	} else if finalReport.Kernel.RebootRequired {
		st.recordAction(LayerActionDetail{Layer: "kernel", Target: "kernel-pending", Success: true, Message: cmp.Or(finalReport.Kernel.RebootReason, "存在待重启生效的内核补丁（已保留当前会话不断联，可在维护窗口执行滚动重启）")})
	}
	hist := HealHistoryItem{
		Timestamp: time.Now().Format(time.RFC3339), Trigger: cmp.Or(strings.TrimSpace(opts.Trigger), "manual"),
		Success: st.allOK, DurationMs: time.Since(start).Milliseconds(), Summary: formatHealSummary(st, willReboot),
		Actions: st.actions, RebootRequired: finalReport.Kernel.RebootRequired && !willReboot,
	}
	_ = RecordExecution(cfgPath, hist, &finalReport)
	finalReport.History = append([]HealHistoryItem{hist}, finalReport.History...)
	if len(finalReport.History) > 30 {
		finalReport.History = finalReport.History[:30]
	}
	if willReboot {
		resolved.TriggerReboot()
	}
	return RunResult{Execution: hist, Status: finalReport}, nil
}
func stepHealOSLayer(ctx context.Context, st *healRunState) {
	if st.deps.IsOpenWrt() {
		st.recordAction(LayerActionDetail{Layer: "os", Target: "openwrt-guard", Success: true, Message: "OpenWrt 闪存防变砖保护生效：跳过全量 opkg upgrade，仅维护核心二进制"})
		return
	}
	switch {
	case st.deps.HasBinary("apt-get"):
		if act, ok := healAptSecurity(ctx, st.deps); ok {
			st.recordAction(act)
		}
	case st.deps.HasBinary("dnf"):
		if act, ok := healDnfSecurity(ctx, st.deps); ok {
			st.recordAction(act)
		}
	}
	if act, ok := reloadStaleLibServices(ctx, st.deps, st.opts.AsyncWebRestart); ok {
		st.recordAction(act)
	}
}
func runCmdTimed(ctx context.Context, deps Deps, timeout time.Duration, env []string, name string, args ...string) ([]byte, error) {
	cCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return deps.RunCmd(cCtx, env, name, args...)
}
func healAptSecurity(ctx context.Context, deps Deps) (LayerActionDetail, bool) {
	_, _ = runCmdTimed(ctx, deps, 90*time.Second, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "update", "-qq")
	simOut, simErr := runCmdTimed(ctx, deps, 20*time.Second, []string{"LC_ALL=C"}, "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade")
	if simErr != nil {
		return LayerActionDetail{}, false
	}
	secPkgs := ParseAptSimulateSecurityUpdates(string(simOut))
	if len(secPkgs) == 0 {
		return LayerActionDetail{}, false
	}
	args := append([]string{"install", "--only-upgrade", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "--"}, secPkgs...)
	out, iErr := runCmdTimed(ctx, deps, 4*time.Minute, []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "APT_LISTCHANGES_FRONTEND=none"}, "apt-get", args...)
	if iErr != nil {
		return LayerActionDetail{Layer: "os", Target: "apt-security", Message: fmt.Sprintf("APT 安全补丁安装异常: %v (%s)", iErr, truncateText(string(out), 160))}, true
	}
	deps.VerifySSHD()
	preview := strings.Join(secPkgs[:min(5, len(secPkgs))], ", ")
	if len(secPkgs) > 5 {
		preview += fmt.Sprintf(" 等 %d 个包", len(secPkgs))
	}
	return LayerActionDetail{Layer: "os", Target: "apt-security", Success: true, Updated: true, Message: fmt.Sprintf("已无感安装 %d 个系统安全补丁 (%s)，保留全部自定义配置", len(secPkgs), preview)}, true
}
func healDnfSecurity(ctx context.Context, deps Deps) (LayerActionDetail, bool) {
	chkOut, _ := runCmdTimed(ctx, deps, 20*time.Second, nil, "dnf", "check-update", "--security", "-q")
	secPkgs := ParseDnfSecurityCheckUpdate(string(chkOut))
	if len(secPkgs) == 0 {
		return LayerActionDetail{}, false
	}
	if out, err := runCmdTimed(ctx, deps, 4*time.Minute, nil, "dnf", "update", "--security", "-y"); err != nil {
		return LayerActionDetail{Layer: "os", Target: "dnf-security", Message: fmt.Sprintf("DNF 安全更新异常: %v (%s)", err, truncateText(string(out), 160))}, true
	}
	deps.VerifySSHD()
	return LayerActionDetail{Layer: "os", Target: "dnf-security", Success: true, Updated: true, Message: fmt.Sprintf("已安装 %d 个 RHEL/DNF 安全更新", len(secPkgs))}, true
}
func reloadStaleLibServices(ctx context.Context, deps Deps, asyncWebRestart bool) (LayerActionDetail, bool) {
	stale := deps.ScanStaleServices()
	if len(stale) == 0 {
		return LayerActionDetail{}, false
	}
	var reloaded []string
	for _, svc := range stale {
		switch svc {
		case "sshd":
			if deps.VerifySSHD() {
				if deps.ServiceMgr.Reload(ctx, "sshd") != nil {
					_ = deps.ServiceMgr.Reload(ctx, "ssh")
				}
				reloaded = append(reloaded, "sshd")
			}
		case "caddy":
			_ = deps.ServiceMgr.ReloadOrRestart(ctx, "caddy")
			reloaded = append(reloaded, "caddy")
		case "singctl-ui":
			deps.RestartWebDaemon(asyncWebRestart)
			reloaded = append(reloaded, "singctl-ui")
		default:
			if deps.ServiceMgr.Restart(ctx, svc) == nil {
				reloaded = append(reloaded, svc)
			}
		}
	}
	if len(reloaded) == 0 {
		return LayerActionDetail{}, false
	}
	return LayerActionDetail{Layer: "os", Target: "stale-libs", Success: true, Updated: true, Message: "检测到内存残留旧版动态库 (.so)，已平滑热重载服务: " + strings.Join(reloaded, ", ")}, true
}
func formatHealSummary(st *healRunState, willReboot bool) string {
	switch {
	case st.rollbackCount > 0:
		return fmt.Sprintf("自愈完成：更新 %d 项，触发 %d 项异常自动回滚保护（服务未中断）", st.updatedCount, st.rollbackCount)
	case st.updatedCount > 0 && !st.allOK:
		return fmt.Sprintf("已修复 %d 项安全更新，但部分组件更新遇到异常，请查看明细", st.updatedCount)
	case st.updatedCount > 0 && willReboot:
		return fmt.Sprintf("成功修复 %d 项安全更新，节点即将平滑重启加载新内核", st.updatedCount)
	case st.updatedCount > 0:
		return fmt.Sprintf("成功静默修复 %d 项安全更新，核心代理全程零中断", st.updatedCount)
	case !st.allOK:
		return "部分安全检查或更新步骤遇到异常，请查看明细"
	default:
		return "全栈已是最新安全基线，无需变更"
	}
}
func verifyBinaryAndService(ctx context.Context, binPath, cfgPath, errLabel, unitName string, expectActive bool, args ...string) error {
	if binPath != "" {
		if _, err := os.Stat(cfgPath); err == nil {
			if out, cErr := exec.Command(binPath, args...).CombinedOutput(); cErr != nil {
				return fmt.Errorf("%s: %s", errLabel, truncateText(string(out), 120))
			}
		}
	}
	if expectActive && !waitUntilActive(ctx, 15*time.Second, func() bool { return isServiceActive(unitName) }) {
		return fmt.Errorf("%s systemd service failed to reach active state within 15s", unitName)
	}
	return nil
}
func isServiceActive(unit string) bool {
	return hasBinary("systemctl") && healServiceMgr().IsActive(context.Background(), unit)
}
func waitUntilActive(ctx context.Context, timeout time.Duration, checkFn func() bool) bool {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		if checkFn() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return checkFn()
}
func restartWebDaemonSafely(async bool) {
	if isServiceActive("singctl-ui") {
		if async {
			_ = exec.Command("sh", "-c", "sleep 2 && systemctl restart singctl-ui >/dev/null 2>&1").Start()
		} else {
			_ = healServiceMgr().Restart(context.Background(), "singctl-ui")
		}
		return
	}
	if _, err := os.Stat("/tmp/singctl-serverweb.pid"); err == nil {
		if binPath := locateBinary([]string{"/usr/local/bin/singctl", "/usr/bin/singctl"}, "singctl"); binPath != "" {
			if async {
				_ = exec.Command("sh", "-c", fmt.Sprintf("sleep 2 && %s sr ui restart >/dev/null 2>&1", binPath)).Start()
			} else {
				_ = exec.Command(binPath, "sr", "ui", "restart").Run()
			}
		}
	}
}
func locateBinary(candidates []string, name string) string {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	p, _ := exec.LookPath(name)
	return p
}
func copyFile0755(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}
func backupBinary(src string) string {
	if strings.TrimSpace(src) == "" {
		return ""
	}
	bak := src + ".heal.bak"
	if copyFile0755(src, bak) != nil {
		return ""
	}
	return bak
}
func restoreBinary(bak, dst string) error {
	if bak == "" || dst == "" {
		return fmt.Errorf("empty path")
	}
	tmp := dst + ".heal.restore"
	if err := copyFile0755(bak, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
func truncateText(s string, maxLen int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " | ")
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
