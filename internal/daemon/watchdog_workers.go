// 文件职责：实现守护进程后台异步巡检子任务、sing-box 自愈重启、关键看门狗事件落盘及日志安全截断。
package daemon

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/audit"
	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/singbox"
	"singctl/internal/tailscale"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	MaxDaemonLogBytes       = 512 * 1024
	MaxLowMemDaemonLogBytes = 256 * 1024
	MaxSingBoxLogBytes      = 16 * 1024 * 1024
)

type WatchdogEvent struct {
	Time          time.Time
	Action        string
	CheckResult   HealthCheckResult
	RestartResult string
}

func IsKeyWatchdogLogLine(line string) bool {
	return slices.ContainsFunc([]string{
		"[WATCHDOG]", "[GroupFailover]", "[SubSync]", "[RuleSet]", "[Watchdog]", "Daemon ", "[WARN]", "[ERROR]"}, func(p string) bool {
		return strings.Contains(line, p)
	})
}
func IsLegacyDaemonSpamLine(line string) bool {
	return strings.Contains(line, "Platform for singgen:") || strings.Contains(line, "已将 sing-box dns_local 指向本地 AdGuard Home")
}
func LogWatchdogEvent(event WatchdogEvent) {
	p, ts := defaultStateStore.effectivePaths(), cmp.Or(event.Time, time.Now())
	if os.MkdirAll(filepath.Dir(p.LogFile), 0755) == nil {
		if f, err := openAppendLog0600(p.LogFile); err == nil {
			fmt.Fprintf(f, "[%s] [WATCHDOG] action=%s healthy=%v reason=%s detail=%s restart_result=%s\n",
				ts.Format(time.DateTime), event.Action, event.CheckResult.Healthy, event.CheckResult.FailedReason, event.CheckResult.Details, event.RestartResult)
			_ = f.Close()
		}
	}
	summary := strings.TrimSpace(event.RestartResult)
	if summary == "" || summary == "-" {
		summary = cmp.Or(strings.TrimSpace(event.CheckResult.Details), strings.TrimSpace(event.CheckResult.FailedReason))
	}
	defaultStateStore.AppendEvent(WatchdogEventRecord{Time: ts.Format(time.DateTime), Action: event.Action, Healthy: event.CheckResult.Healthy, Summary: summary})
}
func CleanAndTrimDaemonLog(logPath string, maxBytes int64) (bool, error) {
	maxBytes = cmp.Or(max(maxBytes, 0), int64(MaxDaemonLogBytes))
	info, err := os.Stat(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		return false, err
	}
	if !bytes.Contains(data, []byte("Platform for singgen:")) && !bytes.Contains(data, []byte("已将 sing-box dns_local 指向本地 AdGuard Home")) {
		_ = os.Chmod(logPath, 0600)
		return info.Size() > maxBytes && fsx.CapFileTail(logPath, maxBytes) == nil, nil
	}
	var kept []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if line != "" && !IsLegacyDaemonSpamLine(line) {
			kept = append(kept, line)
		}
	}
	cleaned := strings.Join(kept, "\n")
	if cleaned != "" {
		cleaned += "\n"
	}
	if keepTarget := max(int(maxBytes/2), 4096); int64(len(cleaned)) > maxBytes && len(cleaned) > keepTarget {
		tail := cleaned[len(cleaned)-keepTarget:]
		if nl := strings.IndexByte(tail, '\n'); nl >= 0 && nl+1 < len(tail) {
			tail = tail[nl+1:]
		}
		cleaned = tail
	}
	return fsx.WriteAtomic0600(logPath, []byte(cleaned)) == nil, nil
}
func TrimLogInPlace(logPath string, maxBytes int64) (bool, error) {
	if strings.TrimSpace(logPath) == "" {
		return false, nil
	}
	maxBytes = cmp.Or(max(maxBytes, 0), int64(MaxSingBoxLogBytes))
	info, err := os.Stat(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Size() <= maxBytes {
		_ = os.Chmod(logPath, 0600)
		return false, nil
	}
	f, err := os.OpenFile(logPath, os.O_RDWR, 0600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	keepTarget := max(maxBytes/4, 4096)
	offset := max(info.Size()-keepTarget, 0)
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return false, err
	}
	tail, err := io.ReadAll(io.LimitReader(f, keepTarget+4096))
	if err != nil {
		return false, err
	}
	if offset > 0 {
		if nl := bytes.IndexByte(tail, '\n'); nl >= 0 && nl+1 < len(tail) {
			tail = tail[nl+1:]
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	written, err := f.Write(tail)
	if err != nil {
		return false, err
	}
	if err := f.Truncate(int64(written)); err != nil {
		return false, err
	}
	_ = f.Chmod(0600)
	return true, nil
}
func (d *Daemon) recordHealthResult(res HealthCheckResult) {
	at := cmp.Or(res.CheckTime, time.Now())
	UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) {
		snap.LastHealthAt, snap.LastHealthOK, snap.LastHealthDetail, snap.LastHealthDelayMs = at.Format(time.DateTime), res.Healthy, res.Details, res.LatencyMs
	})
}
func (d *Daemon) runAsyncBounded(flag *atomic.Bool, timeout time.Duration, fn func(context.Context)) {
	if !flag.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer flag.Store(false)
		ctx, cancel := context.WithTimeout(d.ctx, timeout)
		defer cancel()
		fn(ctx)
	}()
}
func (d *Daemon) maybeSampleDeviceAuditAsync() {
	cfg, collector := d.currentConfig(), d.auditCollector
	if collector == nil {
		collector = audit.NewCollector(cfg)
		d.auditCollector = collector
	}
	d.runAsyncBounded(&d.auditSampling, 3*time.Second, func(ctx context.Context) {
		collector.UpdateConfig(cfg)
		if collector.SampleActiveConnectionsDebounced(ctx, d.AuditStateSaveInterval()) {
			d.maybeObserveAuditAlerts(ctx, cfg, collector)
			d.maybeSyncDriftPoliciesAsync(false)
		}
	})
}
func (d *Daemon) maybeReconcileAuditThrottlesAsync(force bool) {
	if runtime.GOOS != "linux" {
		return
	}
	if cfg := d.currentConfig(); cfg != nil && (force || len(cfg.Audit.Throttles) > 0) {
		d.runAsyncBounded(&d.throttleReconciling, 6*time.Second, func(ctx context.Context) {
			if res := audit.ApplyThrottleRules(ctx, cfg); !res.Applied && len(cfg.Audit.Throttles) > 0 && res.Message != "" {
				logger.Warn("[Audit-Throttle] 同步内核限速表异常: %s", res.Message)
			}
		})
	}
}
func (d *Daemon) ReconcileTailscaleSNATOnce(ctx context.Context) {
	if d == nil {
		return
	}
	isOW := sysinfo.IsOpenWrt
	if d.isOpenWrtFn != nil {
		isOW = d.isOpenWrtFn
	}
	if !isOW() {
		return
	}
	cfg := d.currentConfig()
	if cfg == nil {
		return
	}
	roleMode := strings.ToLower(strings.TrimSpace(cfg.Tailscale.P2PAssist.RoleMode))
	advertiseRole := roleMode != "client" && roleMode != "exit"
	wantSNAT := advertiseRole && cfg.Tailscale.EffectiveSNATSubnetRoutes(cfg.Gateway.Mode)
	subnetsCSV := ""
	if wantSNAT {
		subnetsCSV = strings.TrimSpace(cfg.Tailscale.Subnets)
		if subnetsCSV == "" && d.syncSubnetSNAT == nil && runtime.GOOS == "linux" {
			_, e1 := os.Stat("/var/run/tailscale/tailscaled.sock")
			_, e2 := os.Stat("/run/tailscale/tailscaled.sock")
			if e1 == nil || e2 == nil {
				if bin := tailscale.FindInstalledTailscaleBin(); bin != "" {
					subnetsCSV = strings.TrimSpace(tailscale.QueryBackendStatus(ctx, bin, nil).LiveSubnets)
				}
			}
		}
	}
	syncFn := tailscale.SyncSubnetSNAT
	if d.syncSubnetSNAT != nil {
		syncFn = d.syncSubnetSNAT
	}
	if err := syncFn(ctx, tailscale.SubnetSNATOptions{
		Enabled:    wantSNAT && subnetsCSV != "",
		SubnetsCSV: subnetsCSV,
		IsOpenWrt:  true,
	}); err != nil {
		logger.Warn("[Tailscale-SNAT] 同步 OpenWrt 子网回程 SNAT 规则表失败: %v", err)
	}
}
func (d *Daemon) maybeReconcileTailscaleSNATAsync() {
	if runtime.GOOS != "linux" && d.syncSubnetSNAT == nil {
		return
	}
	d.runAsyncBounded(&d.tsSNATReconciling, 8*time.Second, func(ctx context.Context) { d.ReconcileTailscaleSNATOnce(ctx) })
}
func (d *Daemon) ReconcileTailscaleExitNodeNAT66Once(ctx context.Context) {
	if d == nil {
		return
	}
	isOW := sysinfo.IsOpenWrt
	if d.isOpenWrtFn != nil {
		isOW = d.isOpenWrtFn
	}
	if !isOW() {
		return
	}
	cfg := d.currentConfig()
	if cfg == nil {
		return
	}
	roleMode := strings.ToLower(strings.TrimSpace(cfg.Tailscale.P2PAssist.RoleMode))
	wantExit6 := tailscale.IsExitNodeRole(roleMode)
	if roleMode == "" {
		if d.tsLiveExitNodeFn != nil {
			wantExit6 = d.tsLiveExitNodeFn(ctx)
		} else if d.syncExitNodeNAT66 == nil && runtime.GOOS == "linux" && isTailscaleRunningNowOnHost() {
			if bin := tailscale.FindInstalledTailscaleBin(); bin != "" {
				wantExit6 = tailscale.IsExitNodeRole(tailscale.QueryBackendStatus(ctx, bin, nil).Mode)
			}
		}
	}
	syncFn := tailscale.SyncExitNodeNAT66
	if d.syncExitNodeNAT66 != nil {
		syncFn = d.syncExitNodeNAT66
	}
	if err := syncFn(ctx, tailscale.ExitNodeNAT66Options{
		Enabled:   wantExit6,
		IsOpenWrt: true,
	}); err != nil {
		logger.Warn("[Tailscale-Exit6] 同步 OpenWrt 出口节点 IPv6 NAT66 伪装规则失败: %v", err)
	}
}
func (d *Daemon) maybeReconcileTailscaleExitNodeNAT66Async() {
	if runtime.GOOS != "linux" && d.syncExitNodeNAT66 == nil {
		return
	}
	d.runAsyncBounded(&d.tsExit6Reconciling, 8*time.Second, func(ctx context.Context) { d.ReconcileTailscaleExitNodeNAT66Once(ctx) })
}
func isTailscaleActiveOrEnabledOnHost() bool {
	if _, err := os.Stat("/var/run/tailscale/tailscaled.sock"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/tailscale/tailscaled.sock"); err == nil {
		return true
	}
	matches, err := filepath.Glob("/etc/rc.d/S[0-9][0-9]tailscale")
	return err == nil && len(matches) > 0
}
func (d *Daemon) ReconcileTailscaleDropbearSSHOnce(ctx context.Context) {
	if d == nil {
		return
	}
	isOW := sysinfo.IsOpenWrt
	if d.isOpenWrtFn != nil {
		isOW = d.isOpenWrtFn
	}
	if !isOW() {
		return
	}
	tsActive := isTailscaleActiveOrEnabledOnHost
	if d.tsActiveFn != nil {
		tsActive = d.tsActiveFn
	}
	if !tsActive() {
		return
	}
	syncFn := tailscale.SyncTailscaleDropbearSSH
	if d.syncDropbearSSH != nil {
		syncFn = d.syncDropbearSSH
	}
	if res, err := syncFn(ctx, tailscale.DropbearSSHOptions{
		Enabled:   true,
		IsOpenWrt: true,
	}); err != nil {
		logger.Warn("[Tailscale-SSH] 同步 OpenWrt 应急 Dropbear SSH 监听失败（非致命）: %v", err)
	} else if res.Changed {
		logger.Info("[Tailscale-SSH] 已自动同步仅绑定 tailscale0 的应急 Dropbear SSH 监听: action=%s port=%d", res.Action, res.Port)
	}
}
func (d *Daemon) maybeReconcileTailscaleDropbearSSHAsync() {
	if runtime.GOOS != "linux" && d.syncDropbearSSH == nil {
		return
	}
	d.runAsyncBounded(&d.tsDropbearReconciling, 8*time.Second, func(ctx context.Context) { d.ReconcileTailscaleDropbearSSHOnce(ctx) })
}

func isTailscaleRunningNowOnHost() bool {
	if _, err := os.Stat("/var/run/tailscale/tailscaled.sock"); err == nil {
		return true
	}
	_, err := os.Stat("/run/tailscale/tailscaled.sock")
	return err == nil
}

// ReconcileTailscaleUjailOnce 在 OpenWrt 且 tailscaled 处于运行态时幂等对账 Layer 3 ujail 沙盒（默认启用，显式关闭时还原，绝不误拉已停止的 tailscaled）。
func (d *Daemon) ReconcileTailscaleUjailOnce(ctx context.Context) {
	if d == nil {
		return
	}
	isOW := sysinfo.IsOpenWrt
	if d.isOpenWrtFn != nil {
		isOW = d.isOpenWrtFn
	}
	if !isOW() {
		return
	}
	tsRunning := isTailscaleRunningNowOnHost
	if d.tsRunningFn != nil {
		tsRunning = d.tsRunningFn
	}
	if !tsRunning() {
		return
	}
	ujailAvail := tailscale.IsUjailAvailable
	if d.tsUjailAvailFn != nil {
		ujailAvail = d.tsUjailAvailFn
	}
	var wantEnable bool
	if !ujailAvail() {
		hasMarker := func() bool { return tailscale.HasUjailSandboxMarker("") }
		if d.tsUjailMarkerFn != nil {
			hasMarker = d.tsUjailMarkerFn
		}
		if !hasMarker() {
			return
		}
		wantEnable = false
	} else {
		cfg := d.currentConfig()
		wantEnable = cfg == nil || cfg.Tailscale.P2PAssist.EffectiveSandboxUjail()
	}
	syncFn := func(c context.Context, enable bool) (bool, error) {
		return tailscale.ApplyUjailSandbox(c, enable, tailscale.UjailOptions{})
	}
	if d.syncTailscaleUjail != nil {
		syncFn = d.syncTailscaleUjail
	}
	if changed, err := syncFn(ctx, wantEnable); err != nil {
		logger.Warn("[Tailscale-Ujail] 同步 Layer 3 ujail 沙盒隔离失败（已自动回滚保持运行）: %v", err)
	} else if changed {
		logger.Info("[Tailscale-Ujail] 已自动同步 OpenWrt Tailscale Layer 3 ujail 沙盒隔离: enabled=%v", wantEnable)
	}
}

func (d *Daemon) maybeReconcileTailscaleUjailAsync() {
	if runtime.GOOS != "linux" && d.syncTailscaleUjail == nil {
		return
	}
	d.runAsyncBounded(&d.tsUjailReconciling, 20*time.Second, func(ctx context.Context) { d.ReconcileTailscaleUjailOnce(ctx) })
}

func (d *Daemon) ReconcileTailscaleP2POnce(ctx context.Context, force bool) {
	if d == nil || d.p2pCtrl == nil {
		return
	}
	cfg := d.currentConfig()
	if cfg == nil {
		return
	}
	p2pCfg := cfg.Tailscale.P2PAssist
	if !p2pCfg.Enabled && !d.p2pLastActive.Load() && !force {
		return
	}
	res, err := d.p2pCtrl.Reconcile(ctx, p2pCfg)
	if err != nil {
		if errors.Is(err, tailscale.ErrNFTUnavailable) || errors.Is(err, exec.ErrNotFound) {
			logger.Warn("[Tailscale-P2P] 当前宿主机未检测到 nftables (nft)，已跳过 fw4 P2P 防线并进入 30 分钟静默退避: %v", err)
		} else {
			logger.Warn("[Tailscale-P2P] Reconcile error: %v", err)
		}
	}
	d.p2pLastActive.Store(res.Enabled)
	var peerParts []string
	for _, k := range slices.Sorted(maps.Keys(res.PeerStates)) {
		ps := res.PeerStates[k]
		peerParts = append(peerParts, fmt.Sprintf("%s=%s:%d:%s", k, ps.LastResult, ps.ConsecutiveFails, ps.LastUpgradeAt))
	}
	summaryKey := fmt.Sprintf("%v|%s|%v|%v|%s|%d|%s|%s", res.Enabled, res.ApplyMode, res.DownstreamV4Active, res.DownstreamV6Active, res.DownstreamV4Reason, res.OpenPinholes, res.LastError, strings.Join(peerParts, ","))
	d.p2pSnapMu.Lock()
	changed := d.p2pLastSnapSummary != summaryKey || res.OpenPinholes > 0
	if changed {
		d.p2pLastSnapSummary = summaryKey
	}
	d.p2pSnapMu.Unlock()
	if changed {
		snapCopy := res
		d.effectiveStateStore().Update(func(snap *DaemonRuntimeSnapshot) { snap.TailscaleP2P = &snapCopy })
	}
}
func (d *Daemon) maybeReconcileTailscaleP2PAsync(force bool) {
	if runtime.GOOS != "linux" || d.p2pCtrl == nil {
		return
	}
	if cfg := d.currentConfig(); cfg != nil && (cfg.Tailscale.P2PAssist.Enabled || d.p2pLastActive.Load() || force) {
		d.runAsyncBounded(&d.p2pReconciling, 8*time.Second, func(ctx context.Context) { d.ReconcileTailscaleP2POnce(ctx, force) })
	}
}
func (d *Daemon) ShouldRunRuleSetRefresh(cfg *config.Config) bool {
	return cfg == nil || cfg.Watchdog.Guards.IsRuleSetRefreshEnabled()
}
func (d *Daemon) maybeRefreshRuleSetsAsync() {
	cfg := d.currentConfig()
	if !d.ShouldRunRuleSetRefresh(cfg) || d.ruleSetRefreshing.Load() {
		return
	}
	d.ruleSetMu.Lock()
	inCooldown := !d.lastRuleSetFailedAt.IsZero() && time.Since(d.lastRuleSetFailedAt) < ruleSetRetryCooldown
	d.ruleSetMu.Unlock()
	if inCooldown {
		return
	}
	mirrorURL := ""
	if cfg != nil {
		mirrorURL = cfg.GitHub.MirrorURL
	}
	opts := singbox.LocalizeOptions{
		MirrorURL: mirrorURL, CacheTTL: singbox.DefaultRuleSetCacheTTL, Workers: 2, Silent: true}
	if !singbox.NeedsCacheRefresh(constant.SingBoxConfigFile, opts) || !d.ruleSetRefreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.ruleSetRefreshing.Store(false)
		_, stats, err := singbox.RefreshConfigCache(constant.SingBoxConfigFile, opts)
		nowStr := time.Now().Format(time.DateTime)
		if err != nil || stats.Aborted {
			d.ruleSetMu.Lock()
			d.lastRuleSetFailedAt = time.Now()
			d.ruleSetMu.Unlock()
			if err != nil {
				logger.Warn("[RuleSet] Background silent refresh failed: %v", err)
			}
			UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) {
				snap.LastRuleSetAt, snap.LastRuleSetResult = nowStr, "静默刷新推迟重试"
			})
			return
		}
		d.ruleSetMu.Lock()
		d.lastRuleSetFailedAt = time.Time{}
		d.ruleSetMu.Unlock()
		summary := fmt.Sprintf("已更新 %d 个 / 缓存就绪 %d 个", stats.Refreshed+stats.Localized, stats.Cached)
		UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) { snap.LastRuleSetAt, snap.LastRuleSetResult = nowStr, summary })
		if stats.Refreshed > 0 || stats.Localized > 0 {
			logger.Info("[RuleSet] Background silent refresh completed: refreshed=%d, localized=%d, cached=%d", stats.Refreshed, stats.Localized, stats.Cached)
			AppendRuntimeEvent(WatchdogEventRecord{Time: nowStr, Action: "RULESET_REFRESH", Healthy: true, Summary: summary})
		}
	}()
}
func watchdogCheckOpts(cfg *config.Config) MonitorCheckOptions {
	return MonitorCheckOptions{
		CheckProcess: cfg == nil || cfg.Watchdog.Guards.IsSingBoxProcessEnabled(), CheckDNS: cfg == nil || cfg.Watchdog.Guards.IsSingBoxDNSEnabled()}
}
func (d *Daemon) runWatchdogCheck() {
	if d.reloading.Load() {
		return
	}
	d.GuardTailscaleOOMOnce()
	d.CheckHostResourcesOnce()
	d.GuardLocalDNSOnce(d.ctx)
	d.GuardNTPRedirectOnce(d.ctx)
	d.GuardSQMOnce(d.ctx)
	d.GuardStandaloneWebUIOnce(d.ctx)
	cfg := d.currentConfig()
	result1 := NewMonitor(cfg).CheckHealthWithOptions(watchdogCheckOpts(cfg))
	d.recordHealthResult(result1)
	if result1.Healthy {
		if d.watchdogUnhealthy.Swap(false) {
			d.RecordWatchdogHealEvent(true, "recovered", result1.Details)
		}
		if (cfg == nil || cfg.NeedsSingBox()) && IsSingBoxRunning() {
			d.maybeRefreshRuleSetsAsync()
			d.maybeSyncSubscriptionsAsync()
		}
		return
	}
	confirmWait := 30
	if cfg != nil && cfg.Watchdog.ConfirmWait > 0 {
		confirmWait = cfg.Watchdog.ConfirmWait
	}
	logger.Warn("[Watchdog] Health check failed (round 1): %s - %s, waiting %ds for confirmation...", result1.FailedReason, result1.Details, confirmWait)
	LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "DETECT", CheckResult: result1, RestartResult: "-"})
	select {
	case <-time.After(time.Duration(confirmWait) * time.Second):
	case <-d.ctx.Done():
		return
	}
	if d.reloading.Load() {
		return
	}
	latestCfg := d.currentConfig()
	result2 := NewMonitor(latestCfg).CheckHealthWithOptions(watchdogCheckOpts(latestCfg))
	d.recordHealthResult(result2)
	if result2.Healthy {
		logger.Info("[Watchdog] Health recovered on confirmation check, no action needed")
		return
	}
	logger.Warn("[Watchdog] Health check confirmed unhealthy (round 2): %s - %s, preparing restart...", result2.FailedReason, result2.Details)
	LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "CONFIRM", CheckResult: result2, RestartResult: "-"})
	d.watchdogUnhealthy.Store(true)
	d.RecordWatchdogHealEvent(false, result2.FailedReason, result2.Details)
	d.doRestart(result2, result2.FailedReason)
}
func (d *Daemon) doRestart(checkResult HealthCheckResult, reason string) {
	if !d.limiter.CanRestart() {
		logger.Error("[Watchdog] Restart limit exceeded (%d restarts in last hour), skipping auto-restart", d.limiter.GetMaxRestarts())
		LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "RESTART_BLOCKED", CheckResult: checkResult, RestartResult: "rate limited"})
		return
	}
	if delay := d.limiter.GetRestartDelay(); delay > 0 {
		logger.Warn("[Watchdog] Backing off %s before restart (%d restarts in last hour)...", delay, d.limiter.GetRestartCount())
		select {
		case <-time.After(delay):
		case <-d.ctx.Done():
			return
		}
		if !d.limiter.CanRestart() {
			logger.Error("[Watchdog] Restart limit exceeded after backoff, skipping auto-restart")
			LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "RESTART_BLOCKED", CheckResult: checkResult, RestartResult: "rate limited after backoff"})
			return
		}
	}
	d.lifecycleMu.Lock()
	d.reloading.Store(true)
	defer func() {
		d.reloading.Store(false)
		d.lifecycleMu.Unlock()
	}()
	cfg := d.currentConfig()
	sb := singbox.New(cfg)
	if err := sb.ValidateConfig(); err != nil {
		logger.Warn("[Watchdog] Current config invalid (%v), attempting pre-generation before restart...", err)
		if genErr := sb.GenerateConfig(); genErr != nil {
			logger.Error("[Watchdog] Pre-generation failed (%s), aborting destructive stop", singbox.MaskSensitiveText(genErr.Error()))
			LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "RESTART", CheckResult: checkResult, RestartResult: "aborted: invalid config"})
			return
		}
	}
	logger.Warn("[Watchdog] Executing full restart: stop → start (reason: %s)", reason)
	if err := sb.Stop(); err != nil {
		logger.Error("[Watchdog] Stop failed: %v", err)
		LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "RESTART", CheckResult: checkResult, RestartResult: fmt.Sprintf("stop failed: %v", err)})
		return
	}
	select {
	case <-time.After(2 * time.Second):
	case <-d.ctx.Done():
		return
	}
	if err := sb.Start(); err != nil {
		logger.Error("[Watchdog] Start failed: %v", err)
		LogWatchdogEvent(WatchdogEvent{Time: time.Now(), Action: "RESTART", CheckResult: checkResult, RestartResult: fmt.Sprintf("start failed: %v", err)})
		return
	}
	d.limiter.RecordRestart()
	now := time.Now()
	logger.Success("[Watchdog] sing-box restarted successfully (reason: %s)", reason)
	resAfter := NewMonitor(cfg).CheckHealth()
	d.recordHealthResult(resAfter)
	if resAfter.Healthy {
		d.watchdogUnhealthy.Store(false)
		d.RecordWatchdogHealEvent(true, reason, fmt.Sprintf("sing-box 已自动重启恢复健康 (原因: %s)", reason))
	}
	LogWatchdogEvent(WatchdogEvent{Time: now, Action: "RESTART", CheckResult: HealthCheckResult{Healthy: resAfter.Healthy, CheckTime: now, Details: fmt.Sprintf("已自动重启恢复 (触发原因: %s)", reason)}, RestartResult: "success"})
}
