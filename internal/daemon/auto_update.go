// 文件职责：实现客户端核心组件（sing-box / AdGuard Home / Tailscale / SingCtl）的声明式定时自动更新编排与冷却状态机。
package daemon

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"singctl/internal/adguard"
	"singctl/internal/common/fsx"
	"singctl/internal/common/semver"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/tailscale"
	"singctl/internal/updater"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	AutoUpdateComponentSingCtl       = "singctl"
	AutoUpdateComponentSingBox       = "singbox"
	AutoUpdateComponentAdGuard       = "adguard_home"
	AutoUpdateComponentTailscale     = "tailscale"
	defaultAutoUpdateFailureCooldown = 2 * time.Hour
	autoUpdateTickerInterval         = 30 * time.Minute
)

type AutoUpdateCheckResult struct {
	Component      string `json:"component"`
	Installed      bool   `json:"installed"`
	Updated        bool   `json:"updated"`
	Skipped        bool   `json:"skipped,omitempty"`
	CurrentVersion string `json:"currentVersion,omitempty"`
	LatestVersion  string `json:"latestVersion,omitempty"`
	Message        string `json:"message,omitempty"`
}
type AutoUpdateComponentState struct {
	LastCheckedAt  string `json:"lastCheckedAt,omitempty"`
	LastUpdatedAt  string `json:"lastUpdatedAt,omitempty"`
	CurrentVersion string `json:"currentVersion,omitempty"`
	LatestVersion  string `json:"latestVersion,omitempty"`
	Status         string `json:"status,omitempty"`
	Message        string `json:"message,omitempty"`
	LastError      string `json:"lastError,omitempty"`
}
type AutoUpdateTarget interface {
	ID() string
	DisplayName() string
	Enabled(cfg *config.Config) bool
	Run(ctx context.Context, cfg *config.Config) (AutoUpdateCheckResult, error)
}
type AutoUpdaterOptions struct {
	Targets         []AutoUpdateTarget
	Now             func() time.Time
	StateStore      *StateStore
	FailureCooldown time.Duration
	OnEvent         func(WatchdogEventRecord)
}
type autoUpdateTrack struct {
	lastChecked, lastFailed time.Time
	failed                  bool
}
type ComponentAutoUpdater struct {
	targets         []AutoUpdateTarget
	nowFn           func() time.Time
	stateStore      *StateStore
	failureCooldown time.Duration
	onEvent         func(WatchdogEventRecord)
	running         atomic.Bool
	mu              sync.Mutex
	tracks          map[string]autoUpdateTrack
}

func NewComponentAutoUpdater(opts AutoUpdaterOptions) *ComponentAutoUpdater {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ComponentAutoUpdater{
		targets: opts.Targets, nowFn: nowFn, stateStore: opts.StateStore,
		failureCooldown: cmp.Or(max(opts.FailureCooldown, 0), defaultAutoUpdateFailureCooldown),
		onEvent:         opts.OnEvent, tracks: make(map[string]autoUpdateTrack, len(opts.Targets)),
	}
}
func (u *ComponentAutoUpdater) shouldRunTarget(id string, now time.Time, interval time.Duration, force bool) bool {
	if force {
		return true
	}
	u.mu.Lock()
	tr, ok := u.tracks[id]
	u.mu.Unlock()
	if !ok {
		return true
	}
	if tr.failed {
		return now.Sub(tr.lastFailed) >= u.failureCooldown
	}
	return now.Sub(tr.lastChecked) >= interval
}
func (u *ComponentAutoUpdater) markTarget(id string, now time.Time, failed bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	tr := u.tracks[id]
	tr.lastChecked, tr.failed, tr.lastFailed = now, failed, time.Time{}
	if failed {
		tr.lastFailed = now
	}
	u.tracks[id] = tr
}
func (u *ComponentAutoUpdater) persistTargetState(id string, st AutoUpdateComponentState) {
	if u.stateStore == nil {
		return
	}
	u.stateStore.Update(func(snap *DaemonRuntimeSnapshot) {
		if snap.AutoUpdate == nil {
			snap.AutoUpdate = make(map[string]AutoUpdateComponentState)
		}
		st.LastUpdatedAt = cmp.Or(st.LastUpdatedAt, snap.AutoUpdate[id].LastUpdatedAt)
		snap.AutoUpdate[id] = st
	})
}
func (u *ComponentAutoUpdater) emitEvent(ev WatchdogEventRecord) {
	if u.onEvent != nil {
		u.onEvent(ev)
	} else if u.stateStore != nil {
		u.stateStore.AppendEvent(ev)
	}
}
func (u *ComponentAutoUpdater) RunOnce(ctx context.Context, cfg *config.Config, force bool) []AutoUpdateCheckResult {
	if u == nil || cfg == nil || !cfg.Watchdog.AutoUpdate.AnyEnabled() || !u.running.CompareAndSwap(false, true) {
		return nil
	}
	defer u.running.Store(false)
	interval := cfg.Watchdog.AutoUpdate.EffectiveInterval()
	var results []AutoUpdateCheckResult
	for _, target := range u.targets {
		if target == nil || !target.Enabled(cfg) {
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			break
		}
		id := target.ID()
		if !u.shouldRunTarget(id, u.nowFn(), interval, force) {
			continue
		}
		res, err := target.Run(ctx, cfg)
		res.Component = cmp.Or(res.Component, id)
		checkedAt := u.nowFn()
		checkedStr := checkedAt.Format(time.DateTime)
		if err != nil {
			u.markTarget(id, checkedAt, true)
			u.persistTargetState(id, AutoUpdateComponentState{LastCheckedAt: checkedStr, CurrentVersion: res.CurrentVersion, LatestVersion: res.LatestVersion, Status: "failed", Message: cmp.Or(res.Message, err.Error()), LastError: err.Error()})
			logger.Warn("[AutoUpdate] %s 自动更新失败: %v", target.DisplayName(), err)
			u.emitEvent(WatchdogEventRecord{Time: checkedStr, Action: "AUTO_UPDATE", Healthy: false, Summary: fmt.Sprintf("%s 自动更新失败: %s", target.DisplayName(), err.Error())})
			results = append(results, res)
			continue
		}
		u.markTarget(id, checkedAt, false)
		status, updatedAt := "up_to_date", ""
		if res.Updated {
			status, updatedAt = "updated", checkedStr
			summary := cmp.Or(res.Message, fmt.Sprintf("%s 已自动更新至 %s", target.DisplayName(), res.LatestVersion))
			logger.Success("[AutoUpdate] %s", summary)
			u.emitEvent(WatchdogEventRecord{Time: checkedStr, Action: "AUTO_UPDATE", Healthy: true, Summary: summary})
		} else if res.Skipped {
			status = "skipped"
		}
		u.persistTargetState(id, AutoUpdateComponentState{LastCheckedAt: checkedStr, LastUpdatedAt: updatedAt, CurrentVersion: res.CurrentVersion, LatestVersion: res.LatestVersion, Status: status, Message: res.Message})
		results = append(results, res)
	}
	return results
}
func (d *Daemon) maybeRunAutoUpdateAsync(force bool) {
	if d == nil || d.autoUpdater == nil {
		return
	}
	if cfg := d.currentConfig(); cfg != nil && cfg.Watchdog.AutoUpdate.AnyEnabled() {
		cfgSnap := cfg.Clone()
		go func() {
			ctx, cancel := context.WithTimeout(d.ctx, 10*time.Minute)
			defer cancel()
			d.autoUpdater.RunOnce(ctx, cfgSnap, force)
		}()
	}
}
func DefaultAutoUpdateTargets(d *Daemon) []AutoUpdateTarget {
	return []AutoUpdateTarget{
		funcAutoUpdateTarget{
			AutoUpdateComponentSingBox, "sing-box", func(c *config.Config) bool {
				return c != nil && c.Watchdog.AutoUpdate.SingBox
			}, d.runSingBoxAutoUpdate},
		funcAutoUpdateTarget{
			AutoUpdateComponentAdGuard, "AdGuard Home", func(c *config.Config) bool {
				return c != nil && c.Watchdog.AutoUpdate.AdGuardHome
			}, d.runAdGuardAutoUpdate},
		funcAutoUpdateTarget{
			AutoUpdateComponentTailscale, "Tailscale", func(c *config.Config) bool {
				return c != nil && c.Watchdog.AutoUpdate.Tailscale
			}, runTailscaleAutoUpdate},
		funcAutoUpdateTarget{
			AutoUpdateComponentSingCtl, "SingCtl", func(c *config.Config) bool {
				return c != nil && c.Watchdog.AutoUpdate.SingCtl
			}, d.runSingCtlAutoUpdate},
	}
}

type funcAutoUpdateTarget struct {
	id, name string
	enabled  func(*config.Config) bool
	run      func(context.Context, *config.Config) (AutoUpdateCheckResult, error)
}

func (f funcAutoUpdateTarget) ID() string {
	return f.id
}
func (f funcAutoUpdateTarget) DisplayName() string {
	return f.name
}
func (f funcAutoUpdateTarget) Enabled(cfg *config.Config) bool {
	return f.enabled(cfg)
}
func (f funcAutoUpdateTarget) Run(ctx context.Context, cfg *config.Config) (AutoUpdateCheckResult, error) {
	return f.run(ctx, cfg)
}
func skipAutoRes(comp string, installed bool, cur, latest, msg string) AutoUpdateCheckResult {
	return AutoUpdateCheckResult{
		Component: comp, Installed: installed, Skipped: true, CurrentVersion: cur, LatestVersion: latest, Message: msg}
}
func upToDateRes(comp, cur, latest string) AutoUpdateCheckResult {
	return AutoUpdateCheckResult{
		Component: comp, Installed: true, CurrentVersion: cur, LatestVersion: latest, Message: fmt.Sprintf("已是最新版本 (%s)", cur)}
}
func updatedRes(comp, cur, latest, msg string) AutoUpdateCheckResult {
	return AutoUpdateCheckResult{
		Component: comp, Installed: true, Updated: true, CurrentVersion: latest, LatestVersion: latest, Message: msg}
}
func failedAutoRes(comp, cur, latest string) AutoUpdateCheckResult {
	return AutoUpdateCheckResult{
		Component: comp, Installed: true, CurrentVersion: cur, LatestVersion: latest}
}
func validateAutoUpdateVersions(displayName, curVer, latestVer string) error {
	if strings.TrimSpace(curVer) == "" {
		return fmt.Errorf("%s 当前版本号为空，拒绝执行盲目重装", displayName)
	}
	if strings.TrimSpace(latestVer) == "" {
		return fmt.Errorf("%s 最新版本号为空，拒绝执行更新", displayName)
	}
	return nil
}
func (d *Daemon) runSingBoxAutoUpdate(_ context.Context, cfg *config.Config) (AutoUpdateCheckResult, error) {
	if !cfg.NeedsSingBox() {
		return skipAutoRes(AutoUpdateComponentSingBox, false, "", "", "当前处于托管模式（免运行本机 sing-box），已跳过"), nil
	}
	binPath := constant.SingBoxInstallDir
	if _, err := os.Stat(binPath); err != nil {
		looked, lErr := exec.LookPath("sing-box")
		if lErr != nil {
			return skipAutoRes(AutoUpdateComponentSingBox, false, "", "", "未安装 sing-box，已跳过"), nil
		}
		binPath = looked
	}
	sb := singbox.New(cfg)
	curVer, latestVer, upToDate, err := sb.CheckUpdate()
	if err != nil {
		return failedAutoRes(AutoUpdateComponentSingBox, curVer, ""), err
	}
	if err := validateAutoUpdateVersions("sing-box", curVer, latestVer); err != nil {
		return failedAutoRes(AutoUpdateComponentSingBox, curVer, latestVer), err
	}
	if upToDate {
		return upToDateRes(AutoUpdateComponentSingBox, curVer, latestVer), nil
	}
	wasRunning, bakPath, hasBackup := IsSingBoxRunning(), binPath+".auto-update.bak", false
	if raw, rErr := os.ReadFile(binPath); rErr == nil && len(raw) > 0 && os.WriteFile(bakPath, raw, 0700) == nil {
		hasBackup = true
		defer os.Remove(bakPath)
	}
	if err := sb.Update(); err != nil {
		return failedAutoRes(AutoUpdateComponentSingBox, curVer, latestVer), err
	}
	if wasRunning {
		rollback := func(cause error) error {
			if hasBackup && fsx.InstallOrReplace(bakPath, binPath) == nil {
				_ = sb.Start()
			}
			return cause
		}
		if d != nil {
			d.lifecycleMu.Lock()
			d.reloading.Store(true)
			defer func() {
				d.reloading.Store(false)
				d.lifecycleMu.Unlock()
			}()
		}
		if vErr := sb.ValidateConfig(); vErr != nil {
			return failedAutoRes(AutoUpdateComponentSingBox, curVer, latestVer), rollback(fmt.Errorf("新版配置预检失败并已回滚: %w", vErr))
		}
		_ = sb.Stop()
		if sErr := sb.Start(); sErr != nil {
			return failedAutoRes(AutoUpdateComponentSingBox, curVer, latestVer), rollback(fmt.Errorf("新版启动失败并已回滚: %w", sErr))
		}
	}
	return updatedRes(AutoUpdateComponentSingBox, curVer, latestVer, fmt.Sprintf("已自动更新 %s → %s 并平滑切换", cmp.Or(curVer, "旧版"), latestVer)), nil
}
func (d *Daemon) runAdGuardAutoUpdate(ctx context.Context, cfg *config.Config) (AutoUpdateCheckResult, error) {
	if cfg != nil {
		if !cfg.DNS.IsEnabled() {
			return skipAutoRes(AutoUpdateComponentAdGuard, false, "", "", "本地 DNS 已禁用，跳过 AdGuard Home 自动更新"), nil
		}
		if cfg.DNS.GetEngine() == constant.DNSEngineSmartDNS {
			return skipAutoRes(AutoUpdateComponentAdGuard, false, "", "", "当前 DNS 引擎为 SmartDNS，跳过 AdGuard Home 自动更新"), nil
		}
	}
	cfgPath := ""
	var mgr *adguard.Manager
	if d != nil {
		cfgPath = d.configPath
		if d.dnsDeps != nil && d.dnsDeps.AdGuardManager != nil {
			mgr = d.dnsDeps.AdGuardManager
		}
	}
	if mgr == nil {
		if !adguard.IsInstalled() {
			return skipAutoRes(AutoUpdateComponentAdGuard, false, "", "", "未安装 AdGuard Home，已跳过"), nil
		}
		mgr = adguard.NewManager(cfg.Clone(), cfgPath)
	}
	curVer, latestVer, upToDate, err := mgr.CheckLatestVersion(ctx)
	if err != nil {
		return failedAutoRes(AutoUpdateComponentAdGuard, curVer, ""), err
	}
	if curVer == "" && latestVer == "" && !upToDate {
		return skipAutoRes(AutoUpdateComponentAdGuard, false, "", "", "未安装 AdGuard Home，已跳过"), nil
	}
	if err := validateAutoUpdateVersions("AdGuard Home", curVer, latestVer); err != nil {
		return failedAutoRes(AutoUpdateComponentAdGuard, curVer, latestVer), err
	}
	if upToDate {
		return upToDateRes(AutoUpdateComponentAdGuard, curVer, latestVer), nil
	}
	if _, err := mgr.Install(adguard.InstallOptions{
		Context: ctx, ConfigPath: cfgPath, NonInteractive: true, ForceDownload: true, SkipAccessSummary: true}); err != nil {
		return failedAutoRes(AutoUpdateComponentAdGuard, curVer, latestVer), err
	}
	return updatedRes(AutoUpdateComponentAdGuard, curVer, latestVer, fmt.Sprintf("已自动更新 %s → %s 并平滑重启", cmp.Or(curVer, "旧版"), latestVer)), nil
}
func runTailscaleAutoUpdate(ctx context.Context, cfg *config.Config) (AutoUpdateCheckResult, error) {
	if _, err := exec.LookPath("tailscale"); err != nil {
		return skipAutoRes(AutoUpdateComponentTailscale, false, "", "", "未安装 Tailscale，已跳过"), nil
	}
	ts := tailscale.New(cfg.GitHub.MirrorURL, &cfg.Tailscale)
	pre, err := ts.PreflightUpgrade(ctx, tailscale.UpgradeOptions{})
	if err != nil {
		return failedAutoRes(AutoUpdateComponentTailscale, "", ""), err
	}
	if !pre.Supported {
		return skipAutoRes(AutoUpdateComponentTailscale, true, pre.CurrentVersion, "", cmp.Or(pre.UnsupportedReason, "当前平台不支持 Tailscale 自动升级")), nil
	}
	if len(pre.BlockedReasons) > 0 {
		return skipAutoRes(AutoUpdateComponentTailscale, true, pre.CurrentVersion, pre.LatestVersion, "安全预检拦截: "+strings.Join(pre.BlockedReasons, "；")), nil
	}
	if err := validateAutoUpdateVersions("Tailscale", pre.CurrentVersion, pre.LatestVersion); err != nil {
		return failedAutoRes(AutoUpdateComponentTailscale, pre.CurrentVersion, pre.LatestVersion), err
	}
	if pre.UpToDate {
		return upToDateRes(AutoUpdateComponentTailscale, pre.CurrentVersion, pre.LatestVersion), nil
	}
	if err := ts.SafeUpdate(ctx, tailscale.UpgradeOptions{
		Wait: true}); err != nil {
		return failedAutoRes(AutoUpdateComponentTailscale, pre.CurrentVersion, pre.LatestVersion), err
	}
	return updatedRes(AutoUpdateComponentTailscale, pre.CurrentVersion, pre.LatestVersion, fmt.Sprintf("已自动更新 %s → %s 并切换生效", cmp.Or(pre.CurrentVersion, "旧版"), pre.LatestVersion)), nil
}
func (d *Daemon) runSingCtlAutoUpdate(ctx context.Context, cfg *config.Config) (AutoUpdateCheckResult, error) {
	var curVer, cfgPath string
	if d != nil {
		curVer, cfgPath = strings.TrimSpace(d.version), d.configPath
	}
	normCur := semver.Normalize(curVer)
	if normCur == "" || normCur == "dev" {
		return skipAutoRes(AutoUpdateComponentSingCtl, true, curVer, "", "开发版跳过自动更新"), nil
	}
	up := updater.New(cfg.GitHub.MirrorURL, constant.GitHubRepoURL)
	latestVer, upToDate, err := up.CheckLatest(ctx, curVer)
	if err != nil {
		return failedAutoRes(AutoUpdateComponentSingCtl, curVer, ""), err
	}
	if strings.TrimSpace(latestVer) == "" {
		return failedAutoRes(AutoUpdateComponentSingCtl, curVer, ""), fmt.Errorf("SingCtl 最新版本号为空，拒绝执行更新")
	}
	if upToDate {
		return AutoUpdateCheckResult{
			Component: AutoUpdateComponentSingCtl, Installed: true, CurrentVersion: curVer, LatestVersion: "v" + latestVer, Message: fmt.Sprintf("已是最新版本 (v%s)", normCur)}, nil
	}
	if err := up.UpdateSelf(cfgPath, curVer); err != nil {
		return failedAutoRes(AutoUpdateComponentSingCtl, curVer, "v"+latestVer), err
	}
	scheduleDetachedSingCtlHandoff(cfgPath)
	return updatedRes(AutoUpdateComponentSingCtl, curVer, "v"+latestVer, fmt.Sprintf("已自动更新 v%s → v%s，正在平滑切换重启", normCur, latestVer)), nil
}

// BuildDetachedHandoffCmd 构造脱离父守护进程会话与控制流、且已剥离 SINGCTL_DAEMONIZED 的平滑自重启命令。
func BuildDetachedHandoffCmd(exePath, cfgPath string, parentEnv []string) *exec.Cmd {
	args := []string{"dm", "restart"}
	if strings.TrimSpace(cfgPath) != "" {
		args = []string{"--config", cfgPath, "dm", "restart"}
	}
	cmd := exec.Command(exePath, args...)
	cmd.Env = BuildCleanSubprocessEnv(parentEnv)
	detachExecCmd(cmd)
	return cmd
}
func scheduleDetachedSingCtlHandoff(cfgPath string) {
	exePath, err := updater.ResolveExecutablePath()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	go func() {
		time.Sleep(2 * time.Second)
		if mgr := servicemgr.Detect(nil); mgr != nil {
			rCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if mgr.IsActive(rCtx, "singctl-web") {
				_ = mgr.Restart(rCtx, "singctl-web")
			}
			cancel()
		}
		if err := BuildDetachedHandoffCmd(exePath, cfgPath, os.Environ()).Start(); err != nil {
			logger.Warn("[AutoUpdate] 脱离重启 singctl dm 失败: %v", err)
		}
	}()
}
