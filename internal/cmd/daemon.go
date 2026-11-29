// 文件职责：提供看门狗守护进程 (`singctl daemon` / `singctl dm`) 的启停、平滑重启、状态与日志查看子命令。
package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/updater"
	"singctl/internal/webui"

	"github.com/spf13/cobra"
)

const (
	defaultWebHandoffTimeout      = 12 * time.Second
	defaultWebHandoffPollInterval = 100 * time.Millisecond
)

// DaemonStartDeps 显式注入守护进程启动时的宿主内存探测、环境变量、交接策略与路径覆盖（零全局状态篡改）。
type DaemonStartDeps struct {
	ReadMemInfo                            func() (sysinfo.MemInfo, error)
	UnifiedEnvValue                        *string
	WebListen, WebPassword                 string
	Paths                                  daemon.Paths
	SkipSignalSetup                        bool
	OnWebReady                             func(listenAddr string)
	DeferWebHandoff                        *bool
	IsStandaloneWebRunning                 func() bool
	StopStandaloneWeb                      func() (bool, error)
	WebHandoffTimeout, WebHandoffPollInterval time.Duration
}

// BuildUnifiedDaemon 装配守护进程实例；当命中低内存设备或 SINGCTL_UNIFIED_DAEMON=1 时自动内嵌共享 config.Store 的 WebUI。
func BuildUnifiedDaemon(cfg *config.Config, configPath, ver string, deps DaemonStartDeps) (*daemon.Daemon, bool) {
	readMem := deps.ReadMemInfo
	if readMem == nil {
		readMem = sysinfo.ReadMemInfo
	}
	mi, _ := readMem()
	envVal := os.Getenv(daemon.EnvUnifiedDaemon)
	if deps.UnifiedEnvValue != nil {
		envVal = *deps.UnifiedEnvValue
	}
	if !daemon.ShouldEnableUnifiedDaemon(mi, envVal) {
		if deps.Paths == (daemon.Paths{}) && !deps.SkipSignalSetup {
			return daemon.NewDaemonWithMeta(cfg, configPath, ver), false
		}
		return daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
			ConfigPath: configPath, Version: ver, Paths: deps.Paths, SkipSignalSetup: deps.SkipSignalSetup,
		}), false
	}

	listen := cmp.Or(strings.TrimSpace(deps.WebListen), strings.TrimSpace(os.Getenv("SINGCTL_WEB_LISTEN")))
	password := cmp.Or(deps.WebPassword, webui.ResolveWebPassword("", configPath))
	isolatedTest := strings.TrimSpace(deps.Paths.WebEmbeddedFile) != ""
	if !isolatedTest {
		if prevSt, err := webui.ReadWebState(); err == nil {
			listen = cmp.Or(listen, strings.TrimSpace(prevSt.Listen))
			password = cmp.Or(password, prevSt.Password)
		}
	}
	listen = webui.NormalizeLegacyWildcardListen(cmp.Or(listen, ":8090"))
	lowMem := true

	var d *daemon.Daemon
	d = daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
		ConfigPath: configPath, Version: ver, Paths: deps.Paths, SkipSignalSetup: deps.SkipSignalSetup,
		WebEmbeddedListen: listen, LowMemoryMode: &lowMem,
		EmbeddedService: func(ctx context.Context, cfgStore *config.Store) error {
			srv := webui.New(webui.Options{
				ConfigPath: configPath, ConfigStore: cfgStore, AuditCollector: d.AuditCollector(),
				SmartDNSStatsRing: d.SmartDNSStatsRing(), SmartDNSTailer: d.SmartDNSTailer(),
				NotifyDispatcher: d.Notifier(), LowMemoryMode: &lowMem, EmbeddedInDaemon: true,
				Listen: listen, Password: password, Version: ver, SkipAdGuardProbeForTest: deps.SkipSignalSetup,
				OnReady: func(actualAddr string) {
					d.RecordWebEmbeddedListen(actualAddr)
					if deps.OnWebReady != nil {
						deps.OnWebReady(actualAddr)
					}
				},
			})
			return serveEmbeddedWebWithHandoff(ctx, srv, deps, isolatedTest)
		},
	})
	return d, true
}

func shouldDeferWebHandoff(deps DaemonStartDeps) bool {
	if deps.DeferWebHandoff != nil {
		return *deps.DeferWebHandoff
	}
	return os.Getenv(daemon.EnvDeferWebHandoff) == "1" || os.Getenv(daemon.EnvFromWebUI) == "1"
}

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, syscall.EADDRINUSE) || strings.Contains(msg, "address already in use") || strings.Contains(msg, "only one usage of each socket address")
}

func serveEmbeddedWebWithHandoff(ctx context.Context, srv *webui.Server, deps DaemonStartDeps, isolatedTest bool) error {
	if isolatedTest && deps.IsStandaloneWebRunning == nil && deps.StopStandaloneWeb == nil {
		return srv.ServeContext(ctx)
	}
	isStandalone := deps.IsStandaloneWebRunning
	if isStandalone == nil {
		isStandalone = webui.IsStandaloneWebRunning
	}
	stopStandalone := deps.StopStandaloneWeb
	if stopStandalone == nil {
		stopStandalone = webui.StopWeb
	}
	if !shouldDeferWebHandoff(deps) {
		_, _ = stopStandalone()
		return srv.ServeContext(ctx)
	}
	timeout := cmp.Or(deps.WebHandoffTimeout, defaultWebHandoffTimeout)
	pollInterval := cmp.Or(deps.WebHandoffPollInterval, defaultWebHandoffPollInterval)
	deadline, stoppedFallback := time.Now().Add(timeout), false

	if isStandalone() {
		logger.Info("[Daemon] 检测到由独立 WebUI 触发单进程合体，礼貌等待其推流结束并主动让渡端口（最长 %v）...", timeout)
		ticker := time.NewTicker(pollInterval)
		for isStandalone() {
			if !time.Now().Before(deadline) {
				logger.Warn("[Daemon] 等待独立 WebUI 优雅让渡端口超时（%v），执行兜底停止接管", timeout)
				_, _ = stopStandalone()
				stoppedFallback = true
				break
			}
			select {
			case <-ctx.Done():
				ticker.Stop()
				return ctx.Err()
			case <-ticker.C:
			}
		}
		ticker.Stop()
	}

	for {
		err := srv.ServeContext(ctx)
		if err == nil || ctx.Err() != nil || !isAddrInUseError(err) {
			return err
		}
		if time.Now().Before(deadline) {
			timer := time.NewTimer(pollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if !stoppedFallback {
			logger.Warn("[Daemon] 内嵌 WebUI 绑定端口仍被占用且超过交接等待上限（%v），执行兜底停止后重试", timeout)
			_, _ = stopStandalone()
			stoppedFallback = true
			continue
		}
		return err
	}
}

// NewDaemonCommand creates the daemon command with subcommands.
func NewDaemonCommand(version ...string) *cobra.Command {
	ver := "dev"
	if len(version) > 0 && strings.TrimSpace(version[0]) != "" {
		ver = strings.TrimSpace(version[0])
	}
	return parentCmd("daemon", []string{"dm"}, "看门狗: 守护singbox(简写singctl dm)",
		"管理 singctl 守护进程，自动监控自愈 sing-box、策略组自动故障切换与订阅无感热同步",
		cfgLeaf("start", nil, "启动守护进程 / Start the daemon", "", nil, func(_ *cobra.Command, cfg *config.Config, configPath string, _ []string) error {
			d, unified := BuildUnifiedDaemon(cfg, configPath, ver, DaemonStartDeps{})
			if unified && os.Getenv("SINGCTL_DAEMONIZED") != "1" {
				logger.Info("检测到低内存设备，已启用单进程合体模式 (守护进程内嵌 WebUI)")
			}
			return d.Start()
		}),
		newCmd("stop", nil, "停止守护进程 / Stop the daemon", nil, func(*cobra.Command, []string) error {
			if !daemon.IsDaemonRunning() {
				logger.Warn("Daemon is not running")
				return nil
			}
			if err := daemon.StopDaemon(); err != nil {
				return fmt.Errorf("failed to stop daemon: %w", err)
			}
			logger.Success("Daemon stopped successfully")
			return nil
		}),
		newCmd("restart", nil, "平滑重启守护进程(不中断 sing-box) / Restart the daemon seamlessly", nil, func(cmd *cobra.Command, _ []string) error {
			if err := daemon.RestartDaemon(resolveConfigFlag(cmd, "")); err != nil {
				return fmt.Errorf("failed to restart daemon: %w", err)
			}
			logger.Success("Daemon restarted seamlessly")
			return nil
		}),
		newDaemonStatusCommand(),
		newDaemonLogsCommand(),
		newDaemonBootInitCommand(),
	)
}

func newDaemonStatusCommand() *cobra.Command {
	return cfgLeaf("status", nil, "查看守护进程状态 / Show daemon status", "", nil, func(_ *cobra.Command, cfg *config.Config, _ string, _ []string) error {
		status, snap := daemon.NewMonitor(cfg).GetStatus(), daemon.LoadRuntimeSnapshot()
		logger.Info("Daemon Status:")
		if status.DaemonRunning {
			verTag := ""
			if snap.DaemonVersion != "" {
				verTag = " (" + snap.DaemonVersion + ")"
			}
			if daemon.IsDaemonBinaryStale() {
				verTag += " [待重启应用新版本]"
			}
			logger.Info("├─ Daemon: Running ✓%s", verTag)
		} else {
			logger.Info("├─ Daemon: Stopped ✗")
		}
		logger.Info("├─ SingBox: %s", pickStr(status.ProcessRunning, "Running ✓", "Stopped ✗"))
		if emb, ok := daemon.ReadWebEmbeddedState(); ok {
			logger.Info("├─ WebUI: Embedded ✓ (%s, 低内存单进程合体模式)", emb.Listen)
		} else if status.DaemonRunning && snap.WebEmbedded {
			logger.Info("├─ WebUI: Embedded ✓ (%s, 低内存单进程合体模式)", cmp.Or(snap.WebEmbeddedListen, ":8090"))
		}
		enGuards, totGuards, offGuards := cfg.WatchdogGuardCounts()
		if len(offGuards) > 0 {
			logger.Info("├─ Guards: %d/%d enabled (off: %s)", enGuards, totGuards, strings.Join(offGuards, ", "))
		} else {
			logger.Info("├─ Guards: %d/%d enabled", enGuards, totGuards)
		}
		foCfg := cfg.Watchdog.Failover
		if !foCfg.IsEnabled() {
			logger.Info("├─ Group failover: Disabled")
		} else if len(snap.ActiveFailovers) > 0 {
			parts := make([]string, 0, len(snap.ActiveFailovers))
			for _, a := range snap.ActiveFailovers {
				parts = append(parts, fmt.Sprintf("%s(%s->%s)", a.Group, a.Origin, a.Current))
			}
			logger.Info("├─ Group failover: Enabled (接管中: %s)", strings.Join(parts, ", "))
		} else {
			logger.Info("├─ Group failover: Enabled (%d groups watched, all primary healthy)", len(foCfg.EffectiveGroups()))
		}
		if snap.LastHealthAt != "" {
			detail := ""
			if snap.LastHealthDetail != "" {
				detail = " (" + snap.LastHealthDetail + ")"
			}
			logger.Info("├─ Last check: %s%s", snap.LastHealthAt, detail)
		}
		limiter := daemon.NewRestartLimiterFromState(cfg.Watchdog.MaxRestarts)
		logger.Info("├─ Restarts: %d/%d (last hour)", limiter.GetRestartCount(), limiter.GetMaxRestarts())
		logger.Info("├─ Total restarts: %d", limiter.GetTotalRestarts())
		logger.Info("└─ Daemon log: %s", daemon.GetDaemonLogPath())
		return nil
	})
}

func IsKeyWatchdogLogLine(line string) bool { return daemon.IsKeyWatchdogLogLine(line) }

func newDaemonLogsCommand() *cobra.Command {
	var tail int
	var follow, eventsOnly bool
	cmd := newCmd("logs", nil, "查看守护进程日志 / Show daemon logs", nil, func(cmd *cobra.Command, _ []string) error {
		logPath := daemon.GetDaemonLogPath()
		if _, err := os.Stat(logPath); os.IsNotExist(err) {
			logger.Warn("Log file does not exist: %s\nStart the daemon to generate logs: singctl daemon start", logPath)
			return nil
		}
		content, err := os.ReadFile(logPath)
		if err != nil {
			return fmt.Errorf("failed to read log file: %w", err)
		}
		var nonEmpty []string
		for line := range strings.SplitSeq(string(content), "\n") {
			if strings.TrimSpace(line) != "" && (!eventsOnly || IsKeyWatchdogLogLine(line)) {
				nonEmpty = append(nonEmpty, line)
			}
		}
		if tail > 0 && len(nonEmpty) > tail {
			nonEmpty = nonEmpty[len(nonEmpty)-tail:]
		}
		for _, line := range nonEmpty {
			fmt.Println(line)
		}
		if follow {
			return followFile(cmd.Context(), logPath, int64(len(content)))
		}
		return nil
	})
	cmd.Flags().IntVarP(&tail, "tail", "n", 100, "Number of lines to show from the end of the log")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Follow log output (like tail -f)")
	cmd.Flags().BoolVarP(&eventsOnly, "events", "e", false, "Only show watchdog/failover/sync key events")
	return cmd
}

func followFile(ctx context.Context, path string, offset int64) error {
	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("failed to open log file: %w", err)
		}
		info, sErr := f.Stat()
		if sErr == nil {
			if info.Size() < offset {
				offset = 0
			}
			if info.Size() > offset {
				if _, seekErr := f.Seek(offset, io.SeekStart); seekErr != nil {
					f.Close()
					return fmt.Errorf("failed to seek log file: %w", seekErr)
				}
				if _, cErr := io.Copy(os.Stdout, f); cErr != nil {
					f.Close()
					return fmt.Errorf("failed to read log file: %w", cErr)
				}
				offset = info.Size()
			}
		}
		f.Close()
		if sErr != nil {
			return fmt.Errorf("failed to stat log file: %w", sErr)
		}
	}
}

func newDaemonBootInitCommand() *cobra.Command {
	var worker bool
	cmd := cfgLeaf("boot-init", nil, "开机自启动与掉电恢复（内部命令） / Boot autostart recovery (internal)", "", nil, func(cmd *cobra.Command, cfg *config.Config, configPath string, _ []string) error {
		exePath, _ := updater.ResolveExecutablePath()
		runSub := func(ctx context.Context, subArgs ...string) error {
			resolvedExe := cmp.Or(strings.TrimSpace(exePath), os.Args[0])
			var args []string
			if cleanCfg := strings.TrimSpace(configPath); cleanCfg != "" {
				args = append(args, "--config", cleanCfg)
			}
			runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			c := exec.CommandContext(runCtx, resolvedExe, append(args, subArgs...)...)
			c.Env, c.Stdout, c.Stderr = os.Environ(), os.Stdout, os.Stderr
			return c.Run()
		}
		deps := daemon.BootInitDeps{
			ConfigPath: configPath, ExecutablePath: exePath, IsStandaloneWebRunning: webui.IsStandaloneWebRunning,
			IsLowMemory: func() bool {
				switch strings.ToLower(strings.TrimSpace(string(cfg.LowMemory))) {
				case "on", "true", "yes", "1":
					return true
				case "off", "false", "no", "0":
					return false
				default:
					return daemon.IsLowMemoryDevice()
				}
			},
			StartSingBox: func(ctx context.Context) error { return runSub(ctx, "sb", "start") },
			StartDaemon:  func(ctx context.Context) error { return runSub(ctx, "dm", "start") },
			StartWeb:     func(ctx context.Context) error { return runSub(ctx, "web", "start") },
		}
		if !worker {
			if daemon.IsBootInitSatisfied(cfg, deps) {
				return nil
			}
			return daemon.SpawnDetachedBootInitWorker(exePath, configPath, daemon.DefaultBootInitLog)
		}
		logger.Info("[AutoStart] 执行路由器开机自启恢复流程 (config=%s)...", configPath)
		if err := daemon.RunBootInit(cmd.Context(), cfg, deps); err != nil {
			logger.Warn("[AutoStart] 开机恢复未完全成功: %v", err)
			return err
		}
		logger.Success("[AutoStart] 路由器开机自启恢复完成")
		return nil
	})
	cmd.Hidden = true
	cmd.Flags().BoolVar(&worker, "worker", false, "内部异步恢复执行器标志")
	return cmd
}
