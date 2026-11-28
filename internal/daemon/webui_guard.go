// 文件职责：实现客户端 WebUI 保活自愈（单进程合体模式协程 panic 隔离与退避拉起 + 独立后台模式状态与回环 HTTP 探活自愈）。
package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/common/proc"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
)

const (
	standaloneWebStateName         = "singctl-web.pid"
	standaloneWebServiceName       = "singctl-web"
	defaultStandaloneWebConfirm    = 5 * time.Second
	defaultEmbeddedWebRetryBase    = 2 * time.Second
	defaultStandaloneHTTPTimeout   = 3 * time.Second
	defaultStandaloneRestartTimout = 20 * time.Second
)

// WebStateSnapshot 描述独立后台 WebUI 状态文件（/tmp/singctl-web.pid）的只读快照。
type WebStateSnapshot struct {
	Pid        int    `json:"pid"`
	Listen     string `json:"listen"`
	ConfigPath string `json:"config_path,omitempty"`
	Password   string `json:"password,omitempty"`
	Embedded   bool   `json:"embedded,omitempty"`
	ManagedBy  string `json:"managed_by,omitempty"`
}

// WebUIGuardDeps 显式注入 WebUI 保活与自愈巡检依赖（nil 字段自动回退生产实现）。
type WebUIGuardDeps struct {
	StateFilePath     string
	ConfirmWait       time.Duration
	EmbeddedRetryBase time.Duration
	ProcessMatches    func(pid int) bool
	ProbeHTTP         func(ctx context.Context, listen string) error
	RestartStandalone func(ctx context.Context, st WebStateSnapshot) error
	NowFunc           func() time.Time
}

type webuiHourlyLimiter struct {
	mu          sync.Mutex
	maxRestarts int
	times       []time.Time
}

func newWebUIHourlyLimiter(maxRestarts int) *webuiHourlyLimiter {
	if maxRestarts <= 0 {
		maxRestarts = DefaultMaxRestarts
	}
	return &webuiHourlyLimiter{maxRestarts: maxRestarts}
}

func (l *webuiHourlyLimiter) setMax(maxRestarts int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if maxRestarts > 0 {
		l.maxRestarts = maxRestarts
	} else {
		l.maxRestarts = DefaultMaxRestarts
	}
}

func (l *webuiHourlyLimiter) allowAndRecord(now time.Time) (allowed bool, count int, maxAllowed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-time.Hour)
	kept := l.times[:0]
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
	if v := strings.TrimSpace(os.Getenv("SINGCTL_WEB_STATE_PATH")); v != "" {
		return v
	}
	return filepath.Join(defaultTempDir(), standaloneWebStateName)
}

func readStandaloneWebState(path string) (WebStateSnapshot, bool) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil || len(raw) == 0 {
		return WebStateSnapshot{}, false
	}
	var st WebStateSnapshot
	if err := json.Unmarshal(raw, &st); err != nil {
		return WebStateSnapshot{}, false
	}
	if st.Pid <= 0 && strings.TrimSpace(st.ManagedBy) == "" {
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
	for _, a := range proc.ReadCmdline(pid) {
		if a == "web" || a == "w" {
			return true
		}
	}
	return false
}

func loopbackURLForListen(listen string) string {
	clean := strings.TrimSpace(listen)
	if clean == "" {
		return "http://127.0.0.1:8090/"
	}
	host, port, err := net.SplitHostPort(clean)
	if err != nil {
		return "http://127.0.0.1:8090/"
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/"
}

var standaloneHTTPClient = &http.Client{Timeout: defaultStandaloneHTTPTimeout}

func defaultProbeLoopbackHTTP(ctx context.Context, listen string) error {
	probeCtx, cancel := context.WithTimeout(ctx, defaultStandaloneHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, loopbackURLForListen(listen), nil)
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
	listen = cmp.Or(listen, ":8090")

	args := make([]string, 0, 6)
	if cfgPath := strings.TrimSpace(st.ConfigPath); cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	args = append(args, "web", "start", "-l", listen)

	cmd := exec.CommandContext(runCtx, exePath, args...)
	extra := []string{"SINGCTL_WEB_PASSWORD="}
	if st.Password != "" {
		extra = []string{"SINGCTL_WEB_PASSWORD=" + st.Password}
	}
	cmd.Env = execx.CleanEnv([]string{
		"SINGCTL_WEB_BACKGROUND",
		"SINGCTL_WEB_READY_FD",
		EnvDaemonized,
		EnvFromWebUI,
		EnvDeferWebHandoff,
	}, extra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (d *Daemon) effectiveWebUIGuardNow() time.Time {
	if d != nil && d.webuiGuardDeps != nil && d.webuiGuardDeps.NowFunc != nil {
		return d.webuiGuardDeps.NowFunc()
	}
	return time.Now()
}

func (d *Daemon) ensureWebUILimiter() *webuiHourlyLimiter {
	if d.webuiLimiter != nil {
		return d.webuiLimiter
	}
	maxR := DefaultMaxRestarts
	if cfg := d.currentConfig(); cfg != nil && cfg.Watchdog.MaxRestarts > 0 {
		maxR = cfg.Watchdog.MaxRestarts
	}
	d.webuiLimiter = newWebUIHourlyLimiter(maxR)
	return d.webuiLimiter
}

func (d *Daemon) runEmbeddedWebAttempt(svcCtx context.Context, svcFn func(context.Context, *config.Store) error, store *config.Store) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return svcFn(svcCtx, store)
}

func (d *Daemon) runEmbeddedWebSupervisor(svcCtx context.Context, svcFn func(context.Context, *config.Store) error, store *config.Store) {
	retryBase := defaultEmbeddedWebRetryBase
	if d.webuiGuardDeps != nil && d.webuiGuardDeps.EmbeddedRetryBase > 0 {
		retryBase = d.webuiGuardDeps.EmbeddedRetryBase
	}
	consecutiveFailures := 0

	for {
		err := d.runEmbeddedWebAttempt(svcCtx, svcFn, store)
		if svcCtx.Err() != nil {
			return
		}

		// 立即清空内嵌状态文件，避免前端/CLI 误判仍在监听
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

		limiter := d.ensureWebUILimiter()
		if cfg != nil {
			limiter.setMax(cfg.Watchdog.MaxRestarts)
		}
		allowed, cnt, maxAllowed := limiter.allowAndRecord(d.effectiveWebUIGuardNow())
		if !allowed {
			msg := fmt.Sprintf("内嵌 WebUI 1 小时内重启已达上限 (%d/%d)，已熔断停止自动拉起（最近原因: %s）", cnt, maxAllowed, reason)
			logger.Error("[WebUI-Guard] %s", msg)
			d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
				Action:  "WEBUI_RESTART_BLOCKED",
				Healthy: false,
				Summary: msg,
			})
			d.emitNotify(notify.Event{
				Type:     notify.EventWatchdogHeal,
				Severity: notify.SeverityCritical,
				DedupKey: "webui:health",
				Title:    "内嵌 WebUI 自愈重启触发熔断",
				Body:     msg,
				Resolved: false,
			})
			return
		}

		consecutiveFailures++
		d.webuiRecoveredPending.Store(true)
		shift := min(consecutiveFailures-1, 3)
		delay := retryBase << shift
		crashMsg := fmt.Sprintf("内嵌 WebUI 异常中断 (%s)，%s 后自动退避重启（第 %d/%d 次）", reason, delay, cnt, maxAllowed)
		logger.Warn("[WebUI-Guard] %s", crashMsg)
		d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
			Action:  "WEBUI_CRASH",
			Healthy: false,
			Summary: crashMsg,
		})
		d.emitNotify(notify.Event{
			Type:     notify.EventWatchdogHeal,
			Severity: notify.SeverityWarn,
			DedupKey: "webui:health",
			Title:    "内嵌 WebUI 异常中断正在自愈重启",
			Body:     crashMsg,
			Resolved: false,
		})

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

// GuardStandaloneWebUIOnce 检查独立后台运行的客户端 WebUI（非单进程合体模式）；若意外退出或 HTTP 假死则二次确认后拉起。
// 返回 true 表示本轮实际执行了一次拉起重启。
func (d *Daemon) GuardStandaloneWebUIOnce(ctx context.Context) bool {
	if d == nil || d.embeddedService != nil {
		return false
	}
	cfg := d.currentConfig()
	if cfg != nil && !cfg.Watchdog.Guards.IsWebUIGuardEnabled() {
		return false
	}
	if ctx == nil {
		ctx = d.ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}

	statePath := defaultStandaloneWebStatePath()
	confirmWait := defaultStandaloneWebConfirm
	procMatchFn := standaloneWebProcMatches
	probeHTTPFn := defaultProbeLoopbackHTTP
	restartFn := defaultRestartStandaloneWebUI

	if d.webuiGuardDeps != nil {
		if strings.TrimSpace(d.webuiGuardDeps.StateFilePath) != "" {
			statePath = strings.TrimSpace(d.webuiGuardDeps.StateFilePath)
		}
		if d.webuiGuardDeps.ConfirmWait > 0 {
			confirmWait = d.webuiGuardDeps.ConfirmWait
		}
		if d.webuiGuardDeps.ProcessMatches != nil {
			procMatchFn = d.webuiGuardDeps.ProcessMatches
		}
		if d.webuiGuardDeps.ProbeHTTP != nil {
			probeHTTPFn = d.webuiGuardDeps.ProbeHTTP
		}
		if d.webuiGuardDeps.RestartStandalone != nil {
			restartFn = d.webuiGuardDeps.RestartStandalone
		}
	}

	st, ok := readStandaloneWebState(statePath)
	if !ok {
		return false
	}

	checkAliveAndHTTP := func(cur WebStateSnapshot) (bool, string) {
		if cur.Pid > 0 && !procMatchFn(cur.Pid) {
			return false, fmt.Sprintf("WebUI 进程 (PID %d) 已退出", cur.Pid)
		}
		if err := probeHTTPFn(ctx, cur.Listen); err != nil {
			return false, fmt.Sprintf("WebUI 本地监听 (%s) 无响应: %v", cmp.Or(cur.Listen, ":8090"), err)
		}
		return true, ""
	}

	healthy1, reason1 := checkAliveAndHTTP(st)
	if healthy1 {
		if d.webuiUnhealthy.Swap(false) {
			msg := fmt.Sprintf("独立 WebUI (%s) 已恢复正常响应", cmp.Or(st.Listen, ":8090"))
			d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
				Action:  "WEBUI_RECOVERED",
				Healthy: true,
				Summary: msg,
			})
			d.emitNotify(notify.Event{
				Type:     notify.EventWatchdogHeal,
				Severity: notify.SeverityInfo,
				DedupKey: "webui:health",
				Title:    "WebUI 面板已恢复在线",
				Body:     msg,
				Resolved: true,
			})
		}
		return false
	}

	logger.Warn("[WebUI-Guard] 检测到独立 WebUI 异常: %s，等待 %s 二次确认...", reason1, confirmWait)
	timer := time.NewTimer(confirmWait)
	select {
	case <-ctx.Done():
		timer.Stop()
		return false
	case <-timer.C:
	}

	// 二次确认：若状态文件被手动 `singctl web stop` 删除或开关被关闭，立即放弃拉起
	if latest := d.currentConfig(); latest != nil && !latest.Watchdog.Guards.IsWebUIGuardEnabled() {
		return false
	}
	st2, ok2 := readStandaloneWebState(statePath)
	if !ok2 {
		logger.Info("[WebUI-Guard] 状态文件已移除（用户主动停止或正在重启），取消自动拉起")
		return false
	}
	healthy2, reason2 := checkAliveAndHTTP(st2)
	if healthy2 {
		return false
	}

	limiter := d.ensureWebUILimiter()
	if cfg != nil {
		limiter.setMax(cfg.Watchdog.MaxRestarts)
	}
	allowed, cnt, maxAllowed := limiter.allowAndRecord(d.effectiveWebUIGuardNow())
	if !allowed {
		msg := fmt.Sprintf("独立 WebUI 1 小时内重启已达上限 (%d/%d)，跳过自动拉起 (%s)", cnt, maxAllowed, reason2)
		logger.Error("[WebUI-Guard] %s", msg)
		d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
			Action:  "WEBUI_RESTART_BLOCKED",
			Healthy: false,
			Summary: msg,
		})
		return false
	}

	if err := restartFn(ctx, st2); err != nil {
		msg := fmt.Sprintf("自动拉起独立 WebUI 失败 (%s): %v", reason2, err)
		logger.Error("[WebUI-Guard] %s", msg)
		d.webuiUnhealthy.Store(true)
		d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
			Action:  "WEBUI_CRASH",
			Healthy: false,
			Summary: msg,
		})
		return false
	}

	msg := fmt.Sprintf("独立 WebUI 已自动重启恢复（原因: %s，1h 内第 %d/%d 次）", reason2, cnt, maxAllowed)
	logger.Success("[WebUI-Guard] %s", msg)
	d.webuiUnhealthy.Store(false)
	d.effectiveStateStore().AppendEvent(WatchdogEventRecord{
		Action:  "WEBUI_RESTART",
		Healthy: true,
		Summary: msg,
	})
	d.emitNotify(notify.Event{
		Type:     notify.EventWatchdogHeal,
		Severity: notify.SeverityWarn,
		DedupKey: "webui:health",
		Title:    "WebUI 异常已自动拉起恢复",
		Body:     msg,
		Resolved: false,
	})
	return true
}
