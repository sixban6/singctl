// 文件职责：实现守护进程主动告警分发、OOM 免疫、宿主机资源预警、审计高危观察及 WebUI 保活自愈（合体模式+独立模式）。
package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/audit"
	"singctl/internal/common/execx"
	"singctl/internal/common/proc"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"singctl/internal/updater"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	resourceDiskWarnUsedPct        = 88
	resourceDiskCritUsedPct        = 92
	resourceDiskCritAvailBytes     = 8 * 1024 * 1024
	resourceMemCritAvailBytes      = 48 * 1024 * 1024
	maxTrackedLANMACs              = 512
	defaultAuditAlertScanInterval  = 60 * time.Second
	standaloneWebStateName         = "singctl-web.pid"
	standaloneWebServiceName       = "singctl-web"
	defaultStandaloneWebConfirm    = 5 * time.Second
	defaultEmbeddedWebRetryBase    = 2 * time.Second
	defaultStandaloneHTTPTimeout   = 3 * time.Second
	defaultStandaloneRestartTimout = 20 * time.Second
)

type resourceGuardState struct {
	mu                              sync.Mutex
	diskAlertActive, memAlertActive bool
	diskAlertKey                    string
}
type auditNotifyGuard struct {
	mu            sync.Mutex
	seeded        bool
	knownMACs     map[string]struct{}
	knownMACOrder []string
	lastScanAt    time.Time
}

func (g *auditNotifyGuard) recordMACLocked(mac string) {
	if _, exists := g.knownMACs[mac]; exists {
		return
	}
	if len(g.knownMACOrder) >= maxTrackedLANMACs {
		delete(g.knownMACs, g.knownMACOrder[0])
		copy(g.knownMACOrder, g.knownMACOrder[1:])
		g.knownMACOrder = g.knownMACOrder[:len(g.knownMACOrder)-1]
	}
	g.knownMACs[mac], g.knownMACOrder = struct{}{}, append(g.knownMACOrder, mac)
}
func (d *Daemon) Notifier() *notify.Dispatcher {
	if d == nil {
		return nil
	}
	return d.notifier
}
func (d *Daemon) emitNotify(ev notify.Event) {
	if d != nil && d.notifier != nil {
		d.notifier.Emit(ev)
	}
}
func (d *Daemon) GuardTailscaleOOMOnce() bool {
	if d == nil {
		return false
	}
	cfg := d.currentConfig()
	if cfg == nil || !cfg.SafeCommit.IsProtectTailscaleOOM() || (d.protectOOMFn == nil && strings.TrimSpace(d.oomProcRoot) == "" && runtime.GOOS != "linux") {
		return false
	}
	protectFn := d.protectOOMFn
	if protectFn == nil {
		protectFn = safecommit.ProtectTailscaledOOM
	}
	st, err := protectFn(d.oomProcRoot)
	if err != nil {
		if !errors.Is(err, safecommit.ErrTailscaledNotFound) {
			logger.Warn("[Watchdog] 维护 tailscaled OOM 免疫保护失败: %v", err)
		}
		return false
	}
	if !st.Protected {
		return false
	}
	d.oomGuardMu.Lock()
	changedPID := st.PID > 0 && st.PID != d.lastOOMProtectedPID
	if changedPID {
		d.lastOOMProtectedPID = st.PID
	}
	d.oomGuardMu.Unlock()
	if changedPID {
		logger.Info("[Watchdog] 已为 tailscaled (PID %d) 锁定 OOM 免疫保护 (oom_score_adj=%d)", st.PID, st.ScoreAdj)
	}
	return true
}
func (d *Daemon) CheckHostResourcesOnce() {
	if d == nil || d.resourceGuard == nil {
		return
	}
	if cfg := d.currentConfig(); cfg != nil && !cfg.Watchdog.Guards.IsResourceGuardEnabled() {
		return
	}
	var tel sysinfo.HostTelemetry
	if d.telemetryDeps != nil {
		tel = sysinfo.CollectHostTelemetryWithDeps(d.cpuSampler, *d.telemetryDeps)
	} else {
		tel = sysinfo.CollectHostTelemetry(d.cpuSampler)
	}
	d.evaluateDiskResource(tel.Disk)
	if tel.Mem.TotalBytes > 0 {
		availMiB, totalMiB := float64(tel.Mem.AvailBytes)/(1024*1024), float64(tel.Mem.TotalBytes)/(1024*1024)
		d.transitionAlert(&d.resourceGuard.memAlertActive, nil, tel.Mem.AvailBytes < resourceMemCritAvailBytes, "mem:avail", notify.SeverityCritical,
			"宿主机可用内存告急", fmt.Sprintf("当前 MemAvailable 仅剩 %.1f MiB / %.1f MiB（阈值 48 MiB），存在 OOM 风险。", availMiB, totalMiB),
			"宿主机可用内存已恢复", fmt.Sprintf("当前 MemAvailable 已恢复至 %.1f MiB / %.1f MiB。", availMiB, totalMiB))
	}
}
func (d *Daemon) transitionAlert(active *bool, keyStore *string, breached bool, dedupKey string, sev notify.Severity, alertTitle, alertBody, recoverTitle, recoverBody string) {
	d.resourceGuard.mu.Lock()
	wasActive, prevKey := *active, dedupKey
	if keyStore != nil {
		prevKey = cmp.Or(*keyStore, dedupKey)
	}
	if breached {
		*active = true
		if keyStore != nil {
			*keyStore = dedupKey
		}
	} else if wasActive {
		*active = false
	}
	d.resourceGuard.mu.Unlock()
	if breached {
		d.emitNotify(notify.Event{Type: notify.EventResourceGuard, Severity: sev, DedupKey: dedupKey, Title: alertTitle, Body: alertBody})
	} else if wasActive {
		d.emitNotify(notify.Event{Type: notify.EventResourceGuard, Severity: notify.SeverityInfo, DedupKey: prevKey, Title: recoverTitle, Body: recoverBody, Resolved: true})
	}
}
func (d *Daemon) evaluateDiskResource(disk sysinfo.DiskTelemetry) {
	if disk.TotalBytes == 0 {
		return
	}
	mount, breached, sev := cmp.Or(strings.TrimSpace(disk.MountPath), "/"), disk.UsedPercent >= resourceDiskWarnUsedPct || disk.AvailBytes < resourceDiskCritAvailBytes, notify.SeverityWarn
	if disk.UsedPercent >= resourceDiskCritUsedPct || disk.AvailBytes < resourceDiskCritAvailBytes {
		sev = notify.SeverityCritical
	}
	availMiB := float64(disk.AvailBytes) / (1024 * 1024)
	d.transitionAlert(&d.resourceGuard.diskAlertActive, &d.resourceGuard.diskAlertKey, breached, "disk:"+mount, sev,
		fmt.Sprintf("存储空间告急 (%s)", mount), fmt.Sprintf("%s 已用 %d%%，剩余 %.1f MiB，请及时清理日志或缓存防止升级/写入失败。", mount, disk.UsedPercent, availMiB),
		fmt.Sprintf("存储空间已恢复 (%s)", mount), fmt.Sprintf("%s 当前已用 %d%%，剩余 %.1f MiB，已退出告急阈值。", mount, disk.UsedPercent, availMiB))
}
func (d *Daemon) RecordWatchdogHealEvent(recovered bool, reason, detail string) {
	if d == nil {
		return
	}
	body := cmp.Or(strings.TrimSpace(detail), strings.TrimSpace(reason), "sing-box 状态变化")
	if recovered {
		d.emitNotify(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityInfo, DedupKey: "singbox:health", Title: "sing-box 已自愈恢复健康", Body: body, Resolved: true})
		return
	}
	title := "sing-box 异常触发看门狗自愈"
	if r := strings.TrimSpace(reason); r != "" {
		title = fmt.Sprintf("sing-box 异常自愈 (%s)", r)
	}
	d.emitNotify(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityCritical, DedupKey: "singbox:health", Title: title, Body: body})
}
func (d *Daemon) recordSubOrNodeFailEvent(dedupKey string, severity notify.Severity, resolved bool, title, body string) {
	if d != nil {
		d.emitNotify(notify.Event{Type: notify.EventSubOrNodeFail, Severity: severity, DedupKey: dedupKey, Title: title, Body: body, Resolved: resolved})
	}
}
func (d *Daemon) ObserveAuditReport(report *audit.Report) {
	if d == nil || d.auditGuard == nil || report == nil || !report.Reachable {
		return
	}
	var newDevices []audit.DeviceSummary
	if len(report.Devices) > 0 {
		d.auditGuard.mu.Lock()
		for _, dev := range report.Devices {
			if mac := strings.ToLower(strings.TrimSpace(dev.DeviceMAC)); mac != "" {
				_, seen := d.auditGuard.knownMACs[mac]
				d.auditGuard.recordMACLocked(mac)
				if d.auditGuard.seeded && !seen {
					newDevices = append(newDevices, dev)
				}
			}
		}
		d.auditGuard.seeded = true
		d.auditGuard.mu.Unlock()
	}
	for _, dev := range newDevices {
		mac := strings.ToLower(strings.TrimSpace(dev.DeviceMAC))
		d.emitNotify(notify.Event{
			Type: notify.EventNewDevice, Severity: notify.SeverityInfo, DedupKey: "mac:" + mac,
			Title: fmt.Sprintf("发现新局域网设备: %s", cmp.Or(strings.TrimSpace(dev.DeviceName), strings.TrimSpace(dev.DeviceIP), mac)),
			Body:  fmt.Sprintf("IP: %s | MAC: %s", cmp.Or(strings.TrimSpace(dev.DeviceIP), "-"), mac),
		})
	}
	for _, flow := range report.Flows {
		target := strings.TrimSpace(flow.Target)
		if flow.Threat != audit.ThreatHighRisk || flow.State != audit.EnforcementObserved || target == "" {
			continue
		}
		devLabel := cmp.Or(strings.TrimSpace(flow.DeviceName), strings.TrimSpace(flow.DeviceIP), "未知设备")
		body := fmt.Sprintf("设备 %s (%s) 访问 %s，风险评分 %d。", devLabel, flow.DeviceIP, target, flow.RiskScore)
		if r := strings.Join(flow.Reasons, "；"); r != "" {
			body += " 原因: " + r
		}
		d.emitNotify(notify.Event{
			Type: notify.EventAuditHighRisk, Severity: notify.SeverityWarn,
			DedupKey: fmt.Sprintf("risk:%s:%s", strings.TrimSpace(flow.DeviceIP), target),
			Title:    fmt.Sprintf("审计高危告警: %s -> %s", devLabel, target), Body: body,
		})
	}
}
func (d *Daemon) maybeObserveAuditAlerts(ctx context.Context, cfg *config.Config, collector *audit.Collector) {
	if d == nil || d.auditGuard == nil || cfg == nil || collector == nil || !cfg.Notify.Enabled {
		return
	}
	evs := cfg.Notify.EffectiveEvents()
	if !evs.AuditHighRisk && !evs.NewDevice {
		return
	}
	now := time.Now()
	d.auditGuard.mu.Lock()
	due := d.auditGuard.lastScanAt.IsZero() || now.Sub(d.auditGuard.lastScanAt) >= defaultAuditAlertScanInterval
	if due {
		d.auditGuard.lastScanAt = now
	}
	d.auditGuard.mu.Unlock()
	if due {
		d.ObserveAuditReport(collector.CollectWithConfig(ctx, cfg, audit.CollectOptions{Limit: 50}))
	}
}

type WebStateSnapshot struct {
	Pid        int    `json:"pid"`
	Listen     string `json:"listen"`
	ConfigPath string `json:"config_path,omitempty"`
	Password   string `json:"password,omitempty"`
	Embedded   bool   `json:"embedded,omitempty"`
	ManagedBy  string `json:"managed_by,omitempty"`
}
type WebUIGuardDeps struct {
	StateFilePath                  string
	ConfirmWait, EmbeddedRetryBase time.Duration
	ProcessMatches                 func(pid int) bool
	ProbeHTTP                      func(ctx context.Context, listen string) error
	RestartStandalone              func(ctx context.Context, st WebStateSnapshot) error
	NowFunc                        func() time.Time
}
type webuiHourlyLimiter struct {
	mu          sync.Mutex
	maxRestarts int
	times       []time.Time
}

func newWebUIHourlyLimiter(maxRestarts int) *webuiHourlyLimiter {
	return &webuiHourlyLimiter{maxRestarts: cmp.Or(max(maxRestarts, 0), DefaultMaxRestarts)}
}
func (l *webuiHourlyLimiter) setMax(maxRestarts int) {
	if l != nil {
		l.mu.Lock()
		l.maxRestarts = cmp.Or(max(maxRestarts, 0), DefaultMaxRestarts)
		l.mu.Unlock()
	}
}
func (l *webuiHourlyLimiter) allowAndRecord(now time.Time) (bool, int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff, kept := now.Add(-time.Hour), l.times[:0]
	for _, t := range l.times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	l.times = kept
	if len(l.times) >= l.maxRestarts {
		return false, len(l.times), l.maxRestarts
	}
	l.times = append(l.times, now)
	return true, len(l.times), l.maxRestarts
}
func defaultStandaloneWebStatePath() string {
	return cmp.Or(strings.TrimSpace(os.Getenv("SINGCTL_WEB_STATE_PATH")), filepath.Join(defaultTempDir(), standaloneWebStateName))
}
func readStandaloneWebState(path string) (WebStateSnapshot, bool) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil || len(raw) == 0 {
		return WebStateSnapshot{}, false
	}
	var st WebStateSnapshot
	if json.Unmarshal(raw, &st) != nil || (st.Pid <= 0 && strings.TrimSpace(st.ManagedBy) == "") {
		return WebStateSnapshot{}, false
	}
	return st, true
}
func standaloneWebProcMatches(pid int) bool {
	if !proc.IsAlive(pid) {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	cmd := proc.ReadCmdline(pid)
	return slices.Contains(cmd, "web") || slices.Contains(cmd, "w")
}

var standaloneHTTPClient = &http.Client{Timeout: defaultStandaloneHTTPTimeout}

func defaultProbeLoopbackHTTP(ctx context.Context, listen string) error {
	probeCtx, cancel := context.WithTimeout(ctx, defaultStandaloneHTTPTimeout)
	defer cancel()
	probeURL := "http://127.0.0.1:8090/"
	if host, port, err := net.SplitHostPort(strings.TrimSpace(listen)); err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
			host = "127.0.0.1"
		}
		probeURL = "http://" + net.JoinHostPort(host, port) + "/"
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	resp, err := standaloneHTTPClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 100 && resp.StatusCode < 600 {
		return nil
	}
	return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
}
func defaultRestartStandaloneWebUI(ctx context.Context, st WebStateSnapshot) error {
	runCtx, cancel := context.WithTimeout(ctx, defaultStandaloneRestartTimout)
	defer cancel()
	switch strings.ToLower(strings.TrimSpace(st.ManagedBy)) {
	case string(servicemgr.InitProcd):
		return servicemgr.NewProcd(nil, "").Restart(runCtx, standaloneWebServiceName)
	case string(servicemgr.InitSystemd):
		return servicemgr.NewSystemd(nil).Restart(runCtx, standaloneWebServiceName)
	}
	if st.Pid > 0 && standaloneWebProcMatches(st.Pid) {
		_ = proc.TerminateGracefully(st.Pid, 4*time.Second, 2*time.Second)
	}
	_ = os.Remove(defaultStandaloneWebStatePath())
	exePath, err := updater.ResolveExecutablePath()
	if err != nil || strings.TrimSpace(exePath) == "" {
		exePath = os.Args[0]
	}
	listen := strings.TrimSpace(st.Listen)
	if strings.HasPrefix(listen, "[::]:") {
		listen = ":" + strings.TrimPrefix(listen, "[::]:")
	}
	var args []string
	if cfgPath := strings.TrimSpace(st.ConfigPath); cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	args = append(args, "web", "start", "-l", cmp.Or(listen, ":8090"))
	cmd := exec.CommandContext(runCtx, exePath, args...)
	cmd.Env = execx.CleanEnv([]string{"SINGCTL_WEB_BACKGROUND", "SINGCTL_WEB_READY_FD", EnvDaemonized, EnvFromWebUI, EnvDeferWebHandoff}, "SINGCTL_WEB_PASSWORD="+st.Password)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
func (d *Daemon) tryAcquireWebUIRestart(cfg *config.Config) (bool, int, int) {
	if d.webuiLimiter == nil {
		maxR := DefaultMaxRestarts
		if cfg != nil && cfg.Watchdog.MaxRestarts > 0 {
			maxR = cfg.Watchdog.MaxRestarts
		}
		d.webuiLimiter = newWebUIHourlyLimiter(maxR)
	} else if cfg != nil {
		d.webuiLimiter.setMax(cfg.Watchdog.MaxRestarts)
	}
	now := time.Now()
	if d != nil && d.webuiGuardDeps != nil && d.webuiGuardDeps.NowFunc != nil {
		now = d.webuiGuardDeps.NowFunc()
	}
	return d.webuiLimiter.allowAndRecord(now)
}
func (d *Daemon) recordWebHealthEvent(action string, healthy bool, sev notify.Severity, title, msg string, resolved bool) {
	d.effectiveStateStore().AppendEvent(WatchdogEventRecord{Action: action, Healthy: healthy, Summary: msg})
	d.emitNotify(notify.Event{Type: notify.EventWatchdogHeal, Severity: sev, DedupKey: "webui:health", Title: title, Body: msg, Resolved: resolved})
}
func (d *Daemon) runEmbeddedWebSupervisor(svcCtx context.Context, svcFn func(context.Context, *config.Store) error, store *config.Store) {
	retryBase := defaultEmbeddedWebRetryBase
	if d.webuiGuardDeps != nil && d.webuiGuardDeps.EmbeddedRetryBase > 0 {
		retryBase = d.webuiGuardDeps.EmbeddedRetryBase
	}
	for failures := 0; ; {
		err := func() (rErr error) {
			defer func() {
				if r := recover(); r != nil {
					rErr = fmt.Errorf("panic: %v", r)
				}
			}()
			return svcFn(svcCtx, store)
		}()
		if svcCtx.Err() != nil {
			return
		}
		d.clearWebEmbeddedState()
		cfg := d.currentConfig()
		if cfg != nil && !cfg.Watchdog.Guards.IsWebUIGuardEnabled() {
			if err != nil {
				logger.Warn("[WebUI-Guard] 内嵌 WebUI 异常退出 (%v)，但 WebUI 保活开关已关闭，保持静默", err)
			}
			return
		}
		reason := "异常退出"
		if err != nil {
			reason = err.Error()
		}
		allowed, cnt, maxAllowed := d.tryAcquireWebUIRestart(cfg)
		if !allowed {
			msg := fmt.Sprintf("内嵌 WebUI 1 小时内重启已达上限 (%d/%d)，已熔断停止自动拉起（最近原因: %s）", cnt, maxAllowed, reason)
			logger.Error("[WebUI-Guard] %s", msg)
			d.recordWebHealthEvent("WEBUI_RESTART_BLOCKED", false, notify.SeverityCritical, "内嵌 WebUI 自愈重启触发熔断", msg, false)
			return
		}
		failures++
		d.webuiRecoveredPending.Store(true)
		delay := retryBase << min(failures-1, 3)
		crashMsg := fmt.Sprintf("内嵌 WebUI 异常中断 (%s)，%s 后自动退避重启（第 %d/%d 次）", reason, delay, cnt, maxAllowed)
		logger.Warn("[WebUI-Guard] %s", crashMsg)
		d.recordWebHealthEvent("WEBUI_CRASH", false, notify.SeverityWarn, "内嵌 WebUI 异常中断正在自愈重启", crashMsg, false)
		timer := time.NewTimer(delay)
		select {
		case <-svcCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if latest := d.currentConfig(); latest != nil && !latest.Watchdog.Guards.IsWebUIGuardEnabled() {
			return
		}
	}
}
func (d *Daemon) GuardStandaloneWebUIOnce(ctx context.Context) bool {
	if d == nil || d.embeddedService != nil {
		return false
	}
	cfg := d.currentConfig()
	if cfg != nil && !cfg.Watchdog.Guards.IsWebUIGuardEnabled() {
		return false
	}
	ctx, statePath, confirmWait := cmp.Or(ctx, cmp.Or(d.ctx, context.Background())), defaultStandaloneWebStatePath(), defaultStandaloneWebConfirm
	procMatchFn, probeHTTPFn, restartFn := standaloneWebProcMatches, defaultProbeLoopbackHTTP, defaultRestartStandaloneWebUI
	if gd := d.webuiGuardDeps; gd != nil {
		statePath = cmp.Or(strings.TrimSpace(gd.StateFilePath), statePath)
		confirmWait = cmp.Or(gd.ConfirmWait, confirmWait)
		if gd.ProcessMatches != nil {
			procMatchFn = gd.ProcessMatches
		}
		if gd.ProbeHTTP != nil {
			probeHTTPFn = gd.ProbeHTTP
		}
		if gd.RestartStandalone != nil {
			restartFn = gd.RestartStandalone
		}
	}
	st, ok := readStandaloneWebState(statePath)
	if !ok {
		return false
	}
	checkAlive := func(cur WebStateSnapshot) (bool, string) {
		if cur.Pid > 0 && !procMatchFn(cur.Pid) {
			return false, fmt.Sprintf("WebUI 进程 (PID %d) 已退出", cur.Pid)
		}
		if err := probeHTTPFn(ctx, cur.Listen); err != nil {
			return false, fmt.Sprintf("WebUI 本地监听 (%s) 无响应: %v", cmp.Or(cur.Listen, ":8090"), err)
		}
		return true, ""
	}
	if healthy1, reason1 := checkAlive(st); healthy1 {
		if d.webuiUnhealthy.Swap(false) {
			d.recordWebHealthEvent("WEBUI_RECOVERED", true, notify.SeverityInfo, "WebUI 面板已恢复在线", fmt.Sprintf("独立 WebUI (%s) 已恢复正常响应", cmp.Or(st.Listen, ":8090")), true)
		}
		return false
	} else {
		logger.Warn("[WebUI-Guard] 检测到独立 WebUI 异常: %s，等待 %s 二次确认...", reason1, confirmWait)
	}
	timer := time.NewTimer(confirmWait)
	select {
	case <-ctx.Done():
		timer.Stop()
		return false
	case <-timer.C:
	}
	if latest := d.currentConfig(); latest != nil && !latest.Watchdog.Guards.IsWebUIGuardEnabled() {
		return false
	}
	st2, ok2 := readStandaloneWebState(statePath)
	if !ok2 {
		logger.Info("[WebUI-Guard] 状态文件已移除（用户主动停止或正在重启），取消自动拉起")
		return false
	}
	healthy2, reason2 := checkAlive(st2)
	if healthy2 {
		return false
	}
	allowed, cnt, maxAllowed := d.tryAcquireWebUIRestart(cfg)
	if !allowed {
		msg := fmt.Sprintf("独立 WebUI 1 小时内重启已达上限 (%d/%d)，跳过自动拉起 (%s)", cnt, maxAllowed, reason2)
		logger.Error("[WebUI-Guard] %s", msg)
		d.effectiveStateStore().AppendEvent(WatchdogEventRecord{Action: "WEBUI_RESTART_BLOCKED", Healthy: false, Summary: msg})
		return false
	}
	if err := restartFn(ctx, st2); err != nil {
		msg := fmt.Sprintf("自动拉起独立 WebUI 失败 (%s): %v", reason2, err)
		logger.Error("[WebUI-Guard] %s", msg)
		d.webuiUnhealthy.Store(true)
		d.effectiveStateStore().AppendEvent(WatchdogEventRecord{Action: "WEBUI_CRASH", Healthy: false, Summary: msg})
		return false
	}
	msg := fmt.Sprintf("独立 WebUI 已自动重启恢复（原因: %s，1h 内第 %d/%d 次）", reason2, cnt, maxAllowed)
	logger.Success("[WebUI-Guard] %s", msg)
	d.webuiUnhealthy.Store(false)
	d.recordWebHealthEvent("WEBUI_RESTART", true, notify.SeverityWarn, "WebUI 异常已自动拉起恢复", msg, false)
	return true
}
