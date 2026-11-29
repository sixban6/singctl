// 文件职责：探测 sing-box 进程与内部 DNS 健康度，并执行上游订阅节点静默轮询检测、预检与 0600 原子切换回滚。
package daemon

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/doctor"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"time"
)

var defaultClashClient = clashapi.NewClient(clashapi.Options{RequestTimeout: 5 * time.Second})

type MonitorOptions struct {
	ProcessRunningFn func() bool
	ClashEndpoints   []string
	ClashSecret      string
}
type MonitorCheckOptions struct{ CheckProcess, CheckDNS bool }
type Monitor struct {
	config           *config.Config
	clash            *clashapi.Client
	processRunningFn func() bool
	clashEndpoints   []string
	clashSecret      string
}

func NewMonitor(cfg *config.Config) *Monitor {
	return NewMonitorWithOptions(cfg, MonitorOptions{})
}
func NewMonitorWithOptions(cfg *config.Config, opts MonitorOptions) *Monitor {
	return &Monitor{
		config: cfg, clash: defaultClashClient, processRunningFn: opts.ProcessRunningFn, clashEndpoints: opts.ClashEndpoints, clashSecret: opts.ClashSecret}
}

type HealthCheckResult struct {
	Healthy               bool
	CheckTime             time.Time
	FailedReason, Details string
	DNSOK                 bool
	LatencyMs             int
}

func (m *Monitor) CheckHealth() HealthCheckResult {
	return m.CheckHealthWithOptions(MonitorCheckOptions{
		CheckProcess: true, CheckDNS: true})
}
func (m *Monitor) CheckHealthWithOptions(opts MonitorCheckOptions) HealthCheckResult {
	res := HealthCheckResult{
		Healthy: true, CheckTime: time.Now()}
	if m != nil && m.config != nil && !m.config.NeedsSingBox() {
		res.DNSOK = true
		switch {
		case !m.config.Gateway.IsSingBoxEnabled():
			res.Details = "sing-box 已手动停用（守护进程与 WebUI 保持在线）"
		case m.config.IsDelegatedMode():
			res.Details = "旁路由托管模式运行中（本机免运行 sing-box）"
		default:
			res.Details = "当前模式无需运行 sing-box"
		}
		return res
	}
	if !opts.CheckProcess && !opts.CheckDNS {
		res.DNSOK, res.Details = true, "sing-box 进程与内部 DNS 自动守护已关闭"
		return res
	}
	procRunning := IsSingBoxRunning()
	if m != nil && m.processRunningFn != nil {
		procRunning = m.processRunningFn()
	}
	if opts.CheckProcess && !procRunning {
		res.Healthy, res.FailedReason, res.Details = false, "sing-box process not running", "sing-box 进程未运行"
		return res
	}
	if !opts.CheckDNS {
		res.DNSOK, res.Details = true, "sing-box 进程运行正常（内部 DNS 假死自愈已关闭）"
		return res
	}
	if !opts.CheckProcess && !procRunning {
		res.DNSOK, res.Details = true, "sing-box 未运行（进程崩溃拉起已关闭，跳过内部 DNS 探测）"
		return res
	}
	res.DNSOK, res.LatencyMs, res.Details = m.CheckDNSHealthWithLatency()
	if !res.DNSOK {
		res.Healthy, res.FailedReason = false, "dns_stuck"
	}
	return res
}
func (m *Monitor) CheckDNSHealthWithLatency() (ok bool, latencyMs int, detail string) {
	cli, endpoints, secret := defaultClashClient, singbox.ClashAPIEndpoints(), singbox.ClashAPISecret()
	if m != nil {
		cli = cmp.Or(m.clash, cli)
		if len(m.clashEndpoints) > 0 {
			endpoints = m.clashEndpoints
		}
		secret = cmp.Or(m.clashSecret, secret)
	}
	return cli.QueryDNSAcross(context.Background(), endpoints, secret, nil)
}
func CheckDNSHealthAgainstEndpoints(endpoints []string, secret string) (bool, int, string) {
	return defaultClashClient.QueryDNSAcross(context.Background(), endpoints, secret, nil)
}

type MonitorStatus struct {
	ProcessRunning, DaemonRunning bool
	CheckTime                     time.Time
}

func (m *Monitor) GetStatus() MonitorStatus {
	var lastCheck time.Time
	if snap := LoadRuntimeSnapshot(); snap.LastHealthAt != "" {
		if t, err := time.ParseInLocation(time.DateTime, snap.LastHealthAt, time.Local); err == nil {
			lastCheck = t
		}
	}
	return MonitorStatus{
		ProcessRunning: IsSingBoxRunning(), DaemonRunning: IsDaemonRunning(), CheckTime: lastCheck}
}
func (d *Daemon) ShouldRunSubSync(cfg *config.Config) bool {
	return cfg != nil && cfg.Watchdog.IsSubSyncEnabled() && cfg.HasRealSubs() && cfg.EffectiveWorkMode() == config.WorkModeProxy && !doctor.IsServerEnvironment(cfg)
}
func (d *Daemon) maybeSyncSubscriptionsAsync() {
	cfg := d.currentConfig()
	if !d.ShouldRunSubSync(cfg) || d.subSyncRunning.Load() {
		return
	}
	syncInterval := cmp.Or(time.Duration(max(cfg.Watchdog.SubSyncInterval, 0))*time.Second, 10*time.Minute)
	d.subSyncMu.Lock()
	if !d.lastSubSyncCheckAt.IsZero() && time.Since(d.lastSubSyncCheckAt) < syncInterval {
		d.subSyncMu.Unlock()
		return
	}
	d.lastSubSyncCheckAt = time.Now()
	d.subSyncMu.Unlock()
	if !d.subSyncRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.subSyncRunning.Store(false)
		d.syncSubscriptionsIfChanged()
	}()
}

type subSyncCandidate struct {
	pureBaseJSON, candidateJSON, baseSnap string
	oldCount, newCount, preservedChanges  int
	changed                               bool
}

func (d *Daemon) syncSubscriptionsIfChanged() {
	cfg := d.currentConfig()
	if !d.ShouldRunSubSync(cfg) {
		return
	}
	cfgPath := constant.SingBoxConfigFile
	currentBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return
	}
	cand, ok := d.buildSubSyncCandidate(cfg, cfgPath, currentBytes)
	if !ok || !cand.changed {
		return
	}
	logger.Info("[SubSync] Detected subscription node change (%d -> %d proxy outbounds), pre-validating new config...", cand.oldCount, cand.newCount)
	tmpPath, out, err := d.PreValidateSubSyncConfig(cfgPath, cand.candidateJSON)
	if err != nil {
		d.recordSubSyncFailure(time.Now(), cand.oldCount, "新配置预检未通过(已拦截)", "订阅同步预检失败", "拉取的新配置未通过 sing-box check 语法校验，已拦截并保留原配置。",
			"[SubSync] Pre-validation (sing-box check) failed, aborting sync: %v (%s)", err, string(out))
		return
	}
	d.executeAtomicSubSyncSwap(cfg, cfgPath, currentBytes, tmpPath, cand)
}
func (d *Daemon) recordSubSyncFailure(now time.Time, oldCount int, status, title, body, logFmt string, logArgs ...any) {
	logger.Warn(logFmt, logArgs...)
	recordSubSyncStatus(now, oldCount, status)
	d.subSyncFailed.Store(true)
	d.recordSubOrNodeFailEvent("sub_sync", notify.SeverityWarn, false, title, body)
}
func (d *Daemon) buildSubSyncCandidate(cfg *config.Config, cfgPath string, currentBytes []byte) (subSyncCandidate, bool) {
	oldHash, oldCount, err := singbox.ProxyOutboundsFingerprint(string(currentBytes))
	if err != nil {
		return subSyncCandidate{}, false
	}
	gen := singbox.NewConfigGenerator(cfg)
	gen.SetSilent(true)
	freshJSON, err := gen.Generate()
	now := time.Now()
	if err != nil {
		masked := singbox.MaskSensitiveText(err.Error())
		d.recordSubSyncFailure(now, oldCount, "拉取失败(保留原配置)", "订阅自动更新失败", "拉取上游订阅失败（已保留原配置）: "+masked, "[SubSync] Upstream subscription poll failed (keeping active config): %s", masked)
		return subSyncCandidate{}, false
	}
	if _, cnt, err := singbox.ProxyOutboundsFingerprint(freshJSON); err != nil || cnt == 0 {
		d.recordSubSyncFailure(now, oldCount, "返回空节点(已忽略)", "订阅返回空节点", "上游订阅返回 0 个有效代理节点，已忽略并保留原配置。", "[SubSync] Upstream subscription returned 0 valid proxy outbounds, ignoring")
		return subSyncCandidate{}, false
	}
	pureBaseJSON := freshJSON
	if localized, _, locErr := singbox.LocalizeRuleSets(freshJSON, singbox.LocalizeOptions{
		MirrorURL: cfg.GitHub.MirrorURL, CacheTTL: singbox.DefaultRuleSetCacheTTL, OfflineFirst: true, Silent: true}); locErr == nil {
		pureBaseJSON = localized
	}
	baseSnap, _ := singbox.LoadBaseSnapshot(cfgPath)
	candidateJSON, preservedChanges := pureBaseJSON, 0
	if cfg.Watchdog.ShouldPreserveManualConfig() {
		if merged, cnt, mErr := singbox.MergeManualConfig(baseSnap, string(currentBytes), pureBaseJSON); mErr == nil {
			candidateJSON, preservedChanges = merged, cnt
		}
	}
	newHash, newCount, err := singbox.ProxyOutboundsFingerprint(candidateJSON)
	if err != nil || newCount == 0 {
		return subSyncCandidate{}, false
	}
	if newHash == oldHash {
		if baseSnap == "" {
			_ = singbox.SaveBaseSnapshot(cfgPath, pureBaseJSON)
		}
		recordSubSyncStatus(now, newCount, fmt.Sprintf("指纹一致 (%d 节点)", newCount))
		return subSyncCandidate{
			oldCount: oldCount, newCount: newCount}, true
	}
	return subSyncCandidate{
		pureBaseJSON, candidateJSON, baseSnap, oldCount, newCount, preservedChanges, true}, true
}
func (d *Daemon) executeAtomicSubSyncSwap(cfg *config.Config, cfgPath string, currentBytes []byte, tmpPath string, cand subSyncCandidate) {
	d.lifecycleMu.Lock()
	d.reloading.Store(true)
	defer func() {
		d.reloading.Store(false)
		d.lifecycleMu.Unlock()
	}()
	savedSelections, sb, mon := singbox.SnapshotClashSelections(), singbox.New(cfg), NewMonitor(cfg)
	bakPath := cfgPath + ".subsync.bak"
	_ = fsx.WriteAtomic0600(bakPath, currentBytes)
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		_ = os.Remove(tmpPath)
		logger.Warn("[SubSync] Atomic config swap failed: %v", err)
		return
	}
	if err := sb.Stop(); err != nil {
		logger.Warn("[SubSync] Stop sing-box returned error: %v", err)
	}
	select {
	case <-time.After(2 * time.Second):
	case <-d.ctx.Done():
		return
	}
	startErr, healthy := sb.Start(), false
	for i := 0; startErr == nil && i < 3; i++ {
		if mon.CheckHealth().Healthy {
			healthy = true
			break
		}
		time.Sleep(2 * time.Second)
	}
	now := time.Now()
	if startErr != nil || !healthy {
		d.subSyncFailed.Store(true)
		d.recordSubOrNodeFailEvent("sub_sync", notify.SeverityCritical, false, "订阅热切换健康校验失败已回滚", "新订阅配置重载后健康校验未通过，守护进程已自动回滚至上一份有效配置。")
		logger.Error("[SubSync] Reload failed health verification, rolling back previous config...")
		_ = os.Rename(bakPath, cfgPath)
		_ = sb.Stop()
		time.Sleep(2 * time.Second)
		_ = sb.Start()
		recordSubSyncStatus(now, cand.oldCount, "健康校验失败已回滚")
		LogWatchdogEvent(WatchdogEvent{Time: now, Action: "SUB_SYNC", CheckResult: HealthCheckResult{Healthy: false, CheckTime: now, FailedReason: "subsync_health_failed", Details: "重载后健康校验未通过，已自动回滚旧配置"}, RestartResult: "rolled back to previous config"})
		return
	}
	if d.subSyncFailed.Swap(false) {
		d.recordSubOrNodeFailEvent("sub_sync", notify.SeverityInfo, true, "订阅自动同步已恢复正常", fmt.Sprintf("已成功同步 %d 个代理节点。", cand.newCount))
	}
	_ = singbox.SaveBaseSnapshot(cfgPath, cand.pureBaseJSON)
	singbox.RestoreClashSelections(savedSelections)
	if cand.preservedChanges > 0 {
		logger.Success("[SubSync] Subscription nodes auto-synced (%d -> %d outbounds, preserved %d manual config edits)", cand.oldCount, cand.newCount, cand.preservedChanges)
	} else {
		logger.Success("[SubSync] Subscription nodes auto-synced seamlessly (%d -> %d outbounds)", cand.oldCount, cand.newCount)
	}
	recordSubSyncStatus(now, cand.newCount, fmt.Sprintf("已无感同步 (%d → %d 节点)", cand.oldCount, cand.newCount))
	LogWatchdogEvent(WatchdogEvent{Time: now, Action: "SUB_SYNC", CheckResult: HealthCheckResult{Healthy: true, CheckTime: now, Details: fmt.Sprintf("节点数 %d -> %d", cand.oldCount, cand.newCount)}, RestartResult: fmt.Sprintf("synced %d -> %d outbounds", cand.oldCount, cand.newCount)})
}
func recordSubSyncStatus(at time.Time, nodeCount int, result string) {
	nowStr := at.Format(time.DateTime)
	UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) {
		snap.LastSubSyncAt, snap.LastSubSyncNodeCt, snap.LastSubSyncResult = nowStr, nodeCount, result
	})
}
