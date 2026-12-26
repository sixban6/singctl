// 文件职责：实现客户端看门狗守护进程核心编排（生命周期托管、配置热重载与多维轮询调度循环）。
package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"singctl/internal/audit"
	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/lifecycle"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/ntp"
	"singctl/internal/safecommit"
	"singctl/internal/smartdns"
	"singctl/internal/sqm"
	"singctl/internal/tailscale"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	EnvDaemonized                         = "SINGCTL_DAEMONIZED"
	readyFd                               = 3
	ruleSetRetryCooldown                  = 30 * time.Minute
	p2pDirectEventInterval                = 2 * time.Hour
	defaultAuditSampleInterval            = 15 * time.Second
	defaultAuditStateSaveInterval         = 60 * time.Second
	defaultAuditIPCStateSaveInterval      = 10 * time.Minute
	defaultAuditThrottleReconcileInterval = 10 * time.Minute
)

// P2PEventGate 对高频重复的 TS_P2P_DIRECT_OK 成功事件按节点执行时间窗去重，保留告警与手动测试事件。
type P2PEventGate struct {
	mu       sync.Mutex
	lastSent map[string]time.Time
}

func NewP2PEventGate() *P2PEventGate {
	return &P2PEventGate{lastSent: make(map[string]time.Time)}
}
func (g *P2PEventGate) ShouldAppendRuntimeEvent(action, summary string, now time.Time) bool {
	if action != "TS_P2P_DIRECT_OK" {
		return true
	}
	peerKey := "default"
	if fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(summary), "节点"))); len(fields) > 0 {
		peerKey = fields[0]
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.lastSent == nil {
		g.lastSent = make(map[string]time.Time)
	}
	if last, ok := g.lastSent[peerKey]; ok && now.Sub(last) < p2pDirectEventInterval {
		return false
	}
	g.lastSent[peerKey] = now
	return true
}

// DaemonOptions 显式配置守护进程的运行参数与测试注入替身。
type DaemonOptions struct {
	ConfigPath, Version, SubSyncBinOverride, WebEmbeddedListen, OOMProcRoot string
	Paths                                                                   Paths
	SkipSignalSetup                                                         bool
	PidWriter, PidRemover                                                   func() error
	SubSyncCheckTimeout                                                     time.Duration
	EmbeddedService                                                         func(ctx context.Context, cfgStore *config.Store) error
	LowMemoryMode                                                           *bool
	P2PController                                                           *tailscale.P2PAssistController
	AuditCollector                                                          *audit.Collector
	AuditIPCSocketPath                                                      string
	DisableAuditIPC                                                         bool
	DriftPolicyDeps                                                         *DriftPolicyDeps
	DNSDeps                                                                 *localdns.EngineDeps
	NotifyDispatcher                                                        *notify.Dispatcher
	NotifyDeps                                                              notify.DispatcherDeps
	TelemetryDeps                                                           *sysinfo.TelemetryDeps
	ProtectOOMFunc                                                          func(procRoot string) (safecommit.OOMShieldStatus, error)
	AutoUpdater                                                             *ComponentAutoUpdater
	WebUIGuardDeps                                                          *WebUIGuardDeps
	NTPService                                                              *ntp.Service
	SQMService                                                              *sqm.Service
	SyncSubnetSNAT                                                          func(ctx context.Context, opts tailscale.SubnetSNATOptions) error
	SyncExitNodeNAT66                                                       func(ctx context.Context, opts tailscale.ExitNodeNAT66Options) error
	SyncDropbearSSH                                                         func(ctx context.Context, opts tailscale.DropbearSSHOptions) (tailscale.DropbearSSHResult, error)
	SyncTailscaleUjail                                                      func(ctx context.Context, enable bool) (bool, error)
	TailscaleActiveForTest                                                  func() bool
	TailscaleRunningForTest                                                 func() bool
	TailscaleLiveExitNodeForTest                                            func(ctx context.Context) bool
	TailscaleUjailAvailForTest                                              func() bool
	TailscaleUjailMarkerForTest                                             func() bool
	IsOpenWrtForTest                                                        func() bool
}

// Daemon 守护进程。
type Daemon struct {
	cfgStore                                                                                                 *config.Store
	configPath, version, subSyncBinOverride, p2pLastSnapSummary, logPathOverride, webLogOverride             string
	webEmbeddedFile, webEmbeddedListen, oomProcRoot                                                          string
	limiter                                                                                                  *RestartLimiter
	ctx                                                                                                      context.Context
	cancel                                                                                                   context.CancelFunc
	logMu, lifecycleMu, ruleSetMu, subSyncMu, p2pSnapMu, webEmbeddedMu, oomGuardMu                           sync.Mutex
	logFile                                                                                                  *os.File
	reloading, ruleSetRefreshing, subSyncRunning, subSyncFailed, failoverRunning, sideGuardRunning           atomic.Bool
	auditSampling, throttleReconciling, p2pReconciling, p2pLastActive, tsSNATReconciling, tsExit6Reconciling, tsDropbearReconciling, tsUjailReconciling, homeDomainReconciling, dnsTickRunning atomic.Bool
	driftPolicySyncing, watchdogUnhealthy, webuiUnhealthy, webuiRecoveredPending                             atomic.Bool
	reloadCh                                                                                                 chan struct{}
	lastRuleSetFailedAt, lastSubSyncCheckAt, lastDriftPolicySyncAt                                           time.Time
	driftPolicyMu, driftSyncRunMu                                                                            sync.Mutex
	subSyncCheckTimeout                                                                                      time.Duration
	failover                                                                                                 *GroupFailoverState
	sideRouterGuard                                                                                          *SideRouterFailoverGuard
	auditCollector                                                                                           *audit.Collector
	auditIPCServer                                                                                           *audit.IPCServer
	driftPolicyDeps                                                                                          *DriftPolicyDeps
	p2pCtrl                                                                                                  *tailscale.P2PAssistController
	homeDomainWorker                                                                                         *HomeDomainWorker
	embeddedService                                                                                          func(ctx context.Context, cfgStore *config.Store) error
	lowMemory, skipSignalSetup, ownsNotifier                                                                 bool
	stateStore                                                                                               *StateStore
	pidWriter, pidRemover                                                                                    func() error
	dnsDeps                                                                                                  *localdns.EngineDeps
	dnsSmartStats                                                                                            *localdns.StatsRing
	smartDNSTailer                                                                                           *smartdns.AuditLogTailer
	notifier                                                                                                 *notify.Dispatcher
	cpuSampler                                                                                               *sysinfo.CPUSampler
	telemetryDeps                                                                                            *sysinfo.TelemetryDeps
	resourceGuard                                                                                            *resourceGuardState
	auditGuard                                                                                               *auditNotifyGuard
	protectOOMFn                                                                                             func(procRoot string) (safecommit.OOMShieldStatus, error)
	lastOOMProtectedPID                                                                                      int
	autoUpdater                                                                                              *ComponentAutoUpdater
	webuiGuardDeps                                                                                           *WebUIGuardDeps
	webuiLimiter                                                                                             *webuiHourlyLimiter
	ntpSvc                                                                                                   *ntp.Service
	sqmSvc                                                                                                   *sqm.Service
	syncSubnetSNAT                                                                                           func(ctx context.Context, opts tailscale.SubnetSNATOptions) error
	syncExitNodeNAT66                                                                                        func(ctx context.Context, opts tailscale.ExitNodeNAT66Options) error
	syncDropbearSSH                                                                                          func(ctx context.Context, opts tailscale.DropbearSSHOptions) (tailscale.DropbearSSHResult, error)
	syncTailscaleUjail                                                                                       func(ctx context.Context, enable bool) (bool, error)
	tsActiveFn                                                                                               func() bool
	tsRunningFn                                                                                              func() bool
	tsLiveExitNodeFn                                                                                         func(ctx context.Context) bool
	tsUjailAvailFn                                                                                           func() bool
	tsUjailMarkerFn                                                                                          func() bool
	isOpenWrtFn                                                                                              func() bool
}

// NewDaemonWithMeta 创建带配置文件路径（支持热重载）与版本号标识的守护进程。
func NewDaemonWithMeta(cfg *config.Config, configPath, version string) *Daemon {
	return NewDaemonWithOptions(cfg, DaemonOptions{ConfigPath: configPath, Version: version})
}

// NewDaemonWithOptions 使用显式选项创建守护进程实例。
func NewDaemonWithOptions(cfg *config.Config, opts DaemonOptions) *Daemon {
	if cfg == nil {
		cfg = &config.Config{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	stateStore := defaultStateStore
	if strings.TrimSpace(opts.Paths.StateFile) != "" || strings.TrimSpace(opts.Paths.LogFile) != "" || strings.TrimSpace(opts.Paths.PidFile) != "" {
		stateStore = NewStateStore(opts.Paths)
	}
	lowMem := IsLowMemoryDevice() || opts.EmbeddedService != nil
	if opts.LowMemoryMode != nil {
		lowMem = *opts.LowMemoryMode
	}
	failover := NewGroupFailoverState()
	failover.SingBoxConfigPath, failover.EnableWANGate = constant.SingBoxConfigFile, true
	failover.ApplyConfig(cfg.EffectiveFailoverConfig())
	failover.RestoreSnapshot(stateStore.Load().ActiveFailovers)
	cfgStore := config.NewStore(opts.ConfigPath, config.WithInitialConfig(cfg), config.WithLoader(func(p string) (*config.Config, error) {
		loaded, err := config.Load(p)
		if err != nil {
			logger.Warn("[Watchdog] Hot-reload config failed (keeping active config): %v", err)
		}
		return loaded, err
	}))
	p2pCtrl := opts.P2PController
	if p2pCtrl == nil {
		eventGate := NewP2PEventGate()
		p2pCtrl = &tailscale.P2PAssistController{
			BaseCtx: ctx,
			FW4:     &tailscale.FW4Manager{},
			DefaultLANCIDR: func() string {
				if c := cfgStore.Get(); c != nil {
					if rm := strings.ToLower(strings.TrimSpace(c.Tailscale.P2PAssist.RoleMode)); rm == "client" || rm == "exit" {
						return ""
					}
					if s := strings.TrimSpace(c.Tailscale.Subnets); s != "" {
						return s
					}
				}
				s, _ := netx.GetLANSubnet()
				return s
			},
			OnEvent: func(action string, healthy bool, summary string) {
				logger.Info("[Tailscale-P2P] %s: %s", action, summary)
				if eventGate.ShouldAppendRuntimeEvent(action, summary, time.Now()) {
					stateStore.AppendEvent(WatchdogEventRecord{Action: action, Healthy: healthy, Summary: summary})
				}
			},
		}
	}
	auditLogPath := constant.SmartDNSAuditLogPath
	if opts.DNSDeps != nil && strings.TrimSpace(opts.DNSDeps.SmartDNSAuditLogPath) != "" {
		auditLogPath = strings.TrimSpace(opts.DNSDeps.SmartDNSAuditLogPath)
	}
	sdStats, sdTailer := localdns.NewStatsRing(lowMem), smartdns.NewAuditLogTailer(auditLogPath)
	if opts.DNSDeps != nil {
		if opts.DNSDeps.SmartDNSStats != nil {
			sdStats = opts.DNSDeps.SmartDNSStats
		}
		if opts.DNSDeps.SmartDNSTailer != nil {
			sdTailer = opts.DNSDeps.SmartDNSTailer
		}
	}
	notifier, ownsNotifier := opts.NotifyDispatcher, false
	if notifier == nil {
		notifier, ownsNotifier = notify.NewDispatcher(notify.OptionsFromConfig(cfg.Notify), opts.NotifyDeps), true
	}
	cpuSampler := sysinfo.NewCPUSampler()
	cpuSampler.Prime()
	pidWriter, pidRemover := opts.PidWriter, opts.PidRemover
	if pidPath := strings.TrimSpace(opts.Paths.PidFile); pidPath != "" {
		if pidWriter == nil {
			pidWriter = func() error { return WritePidFileAt(pidPath) }
		}
		if pidRemover == nil {
			pidRemover = func() error { return RemovePidFileAt(pidPath) }
		}
	}
	audCollector := opts.AuditCollector
	if audCollector == nil {
		audCollector = audit.NewCollectorWithOptions(cfg, audit.CollectorOptions{LowMemory: &lowMem})
	}
	d := &Daemon{
		cfgStore: cfgStore, configPath: opts.ConfigPath, version: cmp.Or(strings.TrimSpace(opts.Version), "dev"),
		limiter: NewRestartLimiterFromState(cfg.Watchdog.MaxRestarts), ctx: ctx, cancel: cancel,
		reloadCh: make(chan struct{}, 1), lastSubSyncCheckAt: time.Now(),
		subSyncCheckTimeout: opts.SubSyncCheckTimeout, subSyncBinOverride: opts.SubSyncBinOverride, failover: failover,
		sideRouterGuard: NewSideRouterFailoverGuard(SideRouterGuardDeps{
			OnEvent: func(action string, healthy bool, summary string) {
				stateStore.AppendEvent(WatchdogEventRecord{Action: action, Healthy: healthy, Summary: summary})
			},
		}),
		auditCollector:    audCollector,
		driftPolicyDeps:   opts.DriftPolicyDeps,
		p2pCtrl:           p2pCtrl,
		ntpSvc:            opts.NTPService,
		sqmSvc:            opts.SQMService,
		logPathOverride:   strings.TrimSpace(opts.Paths.LogFile),
		webLogOverride:    strings.TrimSpace(opts.Paths.WebLogFile),
		webEmbeddedFile:   strings.TrimSpace(opts.Paths.WebEmbeddedFile),
		webEmbeddedListen: strings.TrimSpace(opts.WebEmbeddedListen),
		embeddedService:   opts.EmbeddedService, lowMemory: lowMem, stateStore: stateStore,
		skipSignalSetup: opts.SkipSignalSetup, pidWriter: pidWriter, pidRemover: pidRemover,
		dnsDeps: opts.DNSDeps, dnsSmartStats: sdStats, smartDNSTailer: sdTailer,
		notifier: notifier, ownsNotifier: ownsNotifier, cpuSampler: cpuSampler,
		telemetryDeps: opts.TelemetryDeps, resourceGuard: &resourceGuardState{}, auditGuard: &auditNotifyGuard{knownMACs: make(map[string]struct{})},
		oomProcRoot: strings.TrimSpace(opts.OOMProcRoot), protectOOMFn: opts.ProtectOOMFunc,
		webuiGuardDeps: opts.WebUIGuardDeps, webuiLimiter: newWebUIHourlyLimiter(cfg.Watchdog.MaxRestarts),
		syncSubnetSNAT: opts.SyncSubnetSNAT, syncExitNodeNAT66: opts.SyncExitNodeNAT66, syncDropbearSSH: opts.SyncDropbearSSH, syncTailscaleUjail: opts.SyncTailscaleUjail,
		tsActiveFn: opts.TailscaleActiveForTest, tsRunningFn: opts.TailscaleRunningForTest, tsLiveExitNodeFn: opts.TailscaleLiveExitNodeForTest, tsUjailAvailFn: opts.TailscaleUjailAvailForTest, tsUjailMarkerFn: opts.TailscaleUjailMarkerForTest, isOpenWrtFn: opts.IsOpenWrtForTest,
	}
	failover.OnNotify = d.emitNotify
	d.autoUpdater = opts.AutoUpdater
	if d.autoUpdater == nil {
		d.autoUpdater = NewComponentAutoUpdater(AutoUpdaterOptions{Targets: DefaultAutoUpdateTargets(d), StateStore: stateStore})
	}
	if !opts.DisableAuditIPC {
		ipcSockPath := strings.TrimSpace(opts.AuditIPCSocketPath)
		if ipcSockPath == "" && !opts.SkipSignalSetup {
			ipcSockPath = audit.DefaultIPCSocketPath()
		}
		if ipcSockPath != "" {
			d.auditIPCServer = audit.NewIPCServer(ipcSockPath, d.auditCollector, d.currentConfig, func() {
				_, fresh := d.reloadConfigIfChanged(true)
				if d.auditCollector != nil {
					d.auditCollector.UpdateConfig(fresh)
				}
			})
		}
	}
	return d
}
func (d *Daemon) SmartDNSStatsRing() *localdns.StatsRing {
	if d == nil {
		return nil
	}
	return d.dnsSmartStats
}
func (d *Daemon) SmartDNSTailer() *smartdns.AuditLogTailer {
	if d == nil {
		return nil
	}
	return d.smartDNSTailer
}
func (d *Daemon) ConfigStore() *config.Store {
	if d == nil {
		return nil
	}
	return d.cfgStore
}
func (d *Daemon) AuditCollector() *audit.Collector {
	if d == nil {
		return nil
	}
	return d.auditCollector
}
func (d *Daemon) AuditIPCServerRunning() bool {
	return d != nil && d.auditIPCServer != nil && d.auditIPCServer.Running()
}
func (d *Daemon) AuditStateSaveInterval() time.Duration {
	if d.AuditIPCServerRunning() {
		return defaultAuditIPCStateSaveInterval
	}
	return defaultAuditStateSaveInterval
}
func (d *Daemon) HasOpenLogFile() bool {
	if d == nil {
		return false
	}
	d.logMu.Lock()
	defer d.logMu.Unlock()
	return d.logFile != nil
}
func (d *Daemon) effectiveStateStore() *StateStore {
	if d != nil && d.stateStore != nil {
		return d.stateStore
	}
	return defaultStateStore
}
func (d *Daemon) effectiveWebEmbeddedPath() string {
	if d == nil {
		return GetWebEmbeddedPath()
	}
	return cmp.Or(d.webEmbeddedFile, GetWebEmbeddedPath())
}

// RecordWebEmbeddedListen 记录并广播内嵌 WebUI 实际绑定的监听地址到状态快照与标记文件。
func (d *Daemon) RecordWebEmbeddedListen(listen string) {
	clean := strings.TrimSpace(listen)
	if d == nil || clean == "" {
		return
	}
	d.webEmbeddedMu.Lock()
	d.webEmbeddedListen = clean
	embPath, cfgPath := d.effectiveWebEmbeddedPath(), d.configPath
	d.webEmbeddedMu.Unlock()
	_ = WriteWebEmbeddedStateAt(embPath, WebEmbeddedState{Pid: os.Getpid(), Listen: clean, ConfigPath: cfgPath, StartedAt: time.Now().Format(time.DateTime)})
	d.effectiveStateStore().Update(func(snap *DaemonRuntimeSnapshot) { snap.WebEmbedded, snap.WebEmbeddedListen = true, clean })
	if d.webuiRecoveredPending.Swap(false) {
		msg := fmt.Sprintf("内嵌 WebUI (%s) 已自动重启恢复在线", clean)
		logger.Success("[WebUI-Guard] %s", msg)
		d.recordWebHealthEvent("WEBUI_RECOVERED", true, notify.SeverityInfo, "内嵌 WebUI 已自动恢复在线", msg, true)
	}
}
func (d *Daemon) clearWebEmbeddedState() {
	if d == nil {
		return
	}
	d.webEmbeddedMu.Lock()
	embPath := d.effectiveWebEmbeddedPath()
	d.webEmbeddedMu.Unlock()
	_ = RemoveWebEmbeddedFileAt(embPath)
	d.effectiveStateStore().Update(func(snap *DaemonRuntimeSnapshot) { snap.WebEmbedded, snap.WebEmbeddedListen = false, "" })
}
func (d *Daemon) RotateLogsNow() {
	if d != nil {
		d.maybeRotateLogFile()
	}
}
func (d *Daemon) currentConfig() *config.Config {
	_, cfg := d.reloadConfigIfChanged(false)
	return cfg
}
func (d *Daemon) reloadConfigIfChanged(force bool) (bool, *config.Config) {
	if d.cfgStore == nil {
		return false, &config.Config{}
	}
	reloaded, freshCfg := d.cfgStore.ReloadIfChanged(force)
	if !reloaded || freshCfg == nil {
		return false, freshCfg
	}
	if d.limiter != nil {
		d.limiter.SetMaxRestarts(freshCfg.Watchdog.MaxRestarts)
	}
	if d.webuiLimiter != nil {
		d.webuiLimiter.setMax(freshCfg.Watchdog.MaxRestarts)
	}
	if d.failover != nil {
		d.failover.ApplyConfig(freshCfg.EffectiveFailoverConfig())
	}
	if d.p2pCtrl != nil {
		d.p2pCtrl.ResetNFTUnavailableBackoff()
	}
	if d.notifier != nil {
		d.notifier.UpdateOptions(notify.OptionsFromConfig(freshCfg.Notify))
	}
	return true, freshCfg
}

// Start 启动守护进程。
func (d *Daemon) Start() error {
	_, _, _ = proc.RaiseNoFileLimit(proc.DefaultNoFileLimit)
	if os.Getenv(EnvDaemonized) == "1" {
		_ = os.Unsetenv(EnvDaemonized)
		lc := d.BuildForegroundLifecycle()
		if err := lc.Start(d.ctx); err != nil {
			notifyParentReady(false)
			logger.Error("failed to start daemon foreground lifecycle: %v", err)
			return err
		}
		defer func() { _ = lc.Close() }()
		notifyParentReady(true)
		return d.monitorLoop()
	}
	if err := AcquirePidLock(); err != nil {
		if errors.Is(err, ErrDaemonAlreadyRunning) {
			logger.Error("daemon already running")
		}
		return err
	}
	return d.spawn()
}

// BuildForegroundLifecycle 构建守护进程前台运行时的三阶段确定性生命周期编排组。
func (d *Daemon) BuildForegroundLifecycle() *lifecycle.Group {
	pidWrite, pidRemove := d.pidWriter, d.pidRemover
	if pidWrite == nil {
		pidWrite = WritePidFile
	}
	if pidRemove == nil {
		pidRemove = RemovePidFile
	}
	g := lifecycle.NewGroup()
	g.Add(
		lifecycle.FuncService{
			ServiceName: "daemon-log",
			OnInit:      func(context.Context) error { return d.setupLogFile() },
			OnClose: func() error {
				if d.logPathOverride == "" {
					logger.Info("Daemon stopped")
				}
				d.logMu.Lock()
				if d.logFile != nil {
					_ = d.logFile.Close()
					d.logFile = nil
				}
				d.logMu.Unlock()
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "pid-file",
			OnInit:      func(context.Context) error { return pidWrite() },
			OnClose:     func() error { return pidRemove() },
		},
		lifecycle.FuncService{
			ServiceName: "runtime-signals", OnStart: func(context.Context) error {
				if d.skipSignalSetup {
					return nil
				}
				sigChan := make(chan os.Signal, 1)
				signal.Notify(sigChan, syscall.SIGTERM, syscall.SIGINT)
				go func() {
					sig := <-sigChan
					logger.Info("Received signal %v, shutting down daemon...", sig)
					d.cancel()
				}()
				installReloadSignal(func() {
					select {
					case d.reloadCh <- struct{}{}:
					default:
					}
				})
				cfg, startedAt, ver := d.currentConfig(), time.Now().Format(time.DateTime), d.version
				d.effectiveStateStore().Update(func(snap *DaemonRuntimeSnapshot) { snap.DaemonVersion, snap.StartedAt = ver, startedAt })
				logger.Success("Daemon started successfully (version=%s, pid=%d, check every %ds)", ver, os.Getpid(), cfg.Watchdog.Interval)
				return nil
			},
			OnClose: func() error {
				if d.cancel != nil {
					d.cancel()
				}
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "daemon-notifier",
			OnStart: func(context.Context) error {
				if d.notifier != nil && d.ownsNotifier {
					d.notifier.Start(d.ctx)
				}
				return nil
			},
			OnClose: func() error {
				if d.notifier != nil && d.ownsNotifier {
					d.notifier.Close()
				}
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "audit-collector",
			OnClose: func() error {
				if d.auditCollector != nil {
					d.auditCollector.Flush()
				}
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "audit-ipc",
			OnStart: func(context.Context) error {
				if d.auditIPCServer == nil {
					return nil
				}
				if err := d.auditIPCServer.Start(d.ctx); err != nil {
					logger.Warn("[Audit-IPC] 启动 Unix Socket 审计服务失败 (%s)，已降级为本地落盘模式: %v", d.auditIPCServer.SocketPath(), err)
				}
				return nil
			},
			OnClose: func() error {
				if d.auditIPCServer == nil {
					return nil
				}
				closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				return d.auditIPCServer.Close(closeCtx)
			},
		},
	)
	if d.embeddedService != nil {
		var (
			embCancel    context.CancelFunc
			embStopAfter func() bool
			embDone      chan struct{}
		)
		g.Add(lifecycle.FuncService{
			ServiceName: "embedded-webui",
			OnStart: func(startCtx context.Context) error {
				svcCtx, cancel := context.WithCancel(d.ctx)
				embCancel = cancel
				if startCtx != nil {
					embStopAfter = context.AfterFunc(startCtx, cancel)
				}
				embDone = make(chan struct{})
				d.webEmbeddedMu.Lock()
				initListen := d.webEmbeddedListen
				d.webEmbeddedMu.Unlock()
				if initListen != "" {
					d.RecordWebEmbeddedListen(initListen)
				}
				svcFn, store := d.embeddedService, d.cfgStore
				go func() {
					defer close(embDone)
					d.runEmbeddedWebSupervisor(svcCtx, svcFn, store)
				}()
				return nil
			},
			OnClose: func() error {
				if embStopAfter != nil {
					embStopAfter()
				}
				if embCancel != nil {
					embCancel()
				}
				if embDone != nil {
					select {
					case <-embDone:
					case <-time.After(4 * time.Second):
					}
				}
				d.clearWebEmbeddedState()
				return nil
			},
		})
	}
	runAfterDelay := func(ctx context.Context, delay time.Duration, fn func(context.Context)) {
		if d.skipSignalSetup {
			return
		}
		go func() {
			select {
			case <-d.ctx.Done():
				return
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			tCtx, cancel := context.WithTimeout(d.ctx, 15*time.Second)
			defer cancel()
			fn(tCtx)
		}()
	}
	g.Add(
		lifecycle.FuncService{
			ServiceName: "post-start-init",
			OnPostStart: func(ctx context.Context) error {
				runAfterDelay(ctx, time.Second, func(sCtx context.Context) {
					if applied, err := audit.NewEnforcer(d.currentConfig(), d.configPath).EnsureDefaultPCDNBlock(sCtx); err != nil {
						logger.Warn("[Audit] 自动同步内置防 PCDN 规则集失败: %v", err)
					} else if applied {
						logger.Info("[Audit] 已自动启用内置默认防 PCDN 规则集并热重载 sing-box")
					}
				})
				runAfterDelay(ctx, 3*time.Second, func(tCtx context.Context) {
					ReconcileLowMemHostDefault(tCtx, d.embeddedService != nil)
					EnsureAutoStartFromConfig(tCtx, d.currentConfig(), d.configPath)
					reconcileMainRouterVLANState(tCtx, d.currentConfig())
					d.GuardNTPRedirectOnce(tCtx)
					d.GuardSQMOnce(tCtx)
				})
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "home-domain-dns", OnStart: func(context.Context) error {
				if d.skipSignalSetup {
					return nil
				}
				worker := d.ensureHomeDomainWorker()
				go func() {
					select {
					case <-d.ctx.Done():
						return
					case <-time.After(time.Second):
					}
					rCtx, cancel := context.WithTimeout(d.ctx, 12*time.Second)
					_ = worker.Reconcile(rCtx, d.currentConfig())
					cancel()
					ticker := time.NewTicker(60 * time.Second)
					defer ticker.Stop()
					for {
						select {
						case <-d.ctx.Done():
							return
						case <-ticker.C:
							tCtx, tCancel := context.WithTimeout(d.ctx, 12*time.Second)
							worker.ReconcileDHCP(tCtx)
							_ = worker.Reconcile(tCtx, d.currentConfig())
							tCancel()
						}
					}
				}()
				return nil
			},
			OnClose: func() error {
				if d.homeDomainWorker != nil {
					return d.homeDomainWorker.Close()
				}
				return nil
			},
		},
	)
	return g
}
func calcIntervals(cfg *config.Config) (time.Duration, time.Duration) {
	wdInt, foInt := 3*time.Minute, defaultGroupFailoverInterval
	if cfg != nil {
		if cfg.Watchdog.Interval > 0 {
			wdInt = time.Duration(max(15, cfg.Watchdog.Interval)) * time.Second
		}
		foInt = cfg.Watchdog.Failover.EffectivePatrolInterval()
	}
	return wdInt, foInt
}

// P2PReconcileInterval 计算 Tailscale P2P 防线巡检间隔：存在 JIT 节点时 3 秒敏捷探测，否则降频至 60 秒低耗对账。
func P2PReconcileInterval(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Tailscale.P2PAssist.Enabled {
		for _, peer := range cfg.Tailscale.P2PAssist.Peers {
			if peer.JITEnabled {
				return 3 * time.Second
			}
		}
	}
	return 60 * time.Second
}

type managedTicker struct {
	ticker   *time.Ticker
	running  bool
	interval time.Duration
	syncFn   func(cfg *config.Config, foInterval time.Duration, p2pLastActive bool) (bool, time.Duration)
}

func (m *managedTicker) sync(cfg *config.Config, foInterval time.Duration, p2pLastActive bool) {
	want, period := m.syncFn(cfg, foInterval, p2pLastActive)
	if want && (!m.running || m.interval != period) {
		m.ticker.Reset(period)
		m.interval, m.running = period, true
	} else if !want && m.running {
		m.ticker.Stop()
		m.running = false
	}
}
func (d *Daemon) monitorLoop() error {
	cfg := d.currentConfig()
	curWDInterval, curFOInterval := calcIntervals(cfg)
	p2pInitInterval := P2PReconcileInterval(cfg)
	watchdogTicker, failoverTicker, p2pAssistTicker := time.NewTicker(curWDInterval), time.NewTicker(curFOInterval), time.NewTicker(p2pInitInterval)
	auditSampleTicker, throttleReconcileTicker, autoUpdateTicker := time.NewTicker(defaultAuditSampleInterval), time.NewTicker(defaultAuditThrottleReconcileInterval), time.NewTicker(autoUpdateTickerInterval)
	initHealthTimer, initFailoverTimer, initRefreshTimer := time.NewTimer(2*time.Second), time.NewTimer(8*time.Second), time.NewTimer(30*time.Second)
	managed := []*managedTicker{
		{failoverTicker, true, curFOInterval, func(c *config.Config, fo time.Duration, _ bool) (bool, time.Duration) {
			return c == nil || c.Watchdog.Failover.IsEnabled(), fo
		}},
		{p2pAssistTicker, true, p2pInitInterval, func(c *config.Config, _ time.Duration, active bool) (bool, time.Duration) {
			return active || (c != nil && c.Tailscale.P2PAssist.Enabled), P2PReconcileInterval(c)
		}},
		{throttleReconcileTicker, true, defaultAuditThrottleReconcileInterval, func(c *config.Config, _ time.Duration, _ bool) (bool, time.Duration) {
			return c != nil && len(c.Audit.Throttles) > 0, defaultAuditThrottleReconcileInterval
		}},
		{autoUpdateTicker, true, autoUpdateTickerInterval, func(c *config.Config, _ time.Duration, _ bool) (bool, time.Duration) {
			return c != nil && c.Watchdog.AutoUpdate.AnyEnabled(), autoUpdateTickerInterval
		}},
	}
	syncOptTickers := func(c *config.Config) {
		active := d.p2pLastActive.Load()
		for _, m := range managed {
			m.sync(c, curFOInterval, active)
		}
	}
	syncOptTickers(cfg)
	defer func() {
		if d.auditCollector != nil {
			d.auditCollector.Flush()
		}
		for _, t := range []*time.Ticker{watchdogTicker, failoverTicker, p2pAssistTicker, auditSampleTicker, throttleReconcileTicker, autoUpdateTicker} {
			t.Stop()
		}
		for _, tm := range []*time.Timer{initHealthTimer, initFailoverTimer, initRefreshTimer} {
			tm.Stop()
		}
	}()
	logger.Info("Daemon watchdog started (check interval: %s, group failover: %v / %s)", curWDInterval, cfg.Watchdog.Failover.IsEnabled(), curFOInterval)
	applyHotReload := func(force bool) {
		reloaded, latest := d.reloadConfigIfChanged(force)
		if !reloaded || latest == nil {
			return
		}
		newWD, newFO := calcIntervals(latest)
		if newWD != curWDInterval {
			curWDInterval = newWD
			watchdogTicker.Reset(curWDInterval)
		}
		curFOInterval = newFO
		if !latest.Watchdog.Failover.IsEnabled() {
			UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) { snap.ActiveFailovers = nil })
		}
		syncOptTickers(latest)
		enGuards, totGuards, _ := latest.WatchdogGuardCounts()
		logger.Info("[Watchdog] Config hot-reloaded (interval=%s, failover=%v/%s, sub_sync=%v/%ds, guards=%d/%d)",
			curWDInterval, latest.Watchdog.Failover.IsEnabled(), curFOInterval, latest.Watchdog.IsSubSyncEnabled(), latest.Watchdog.SubSyncInterval, enGuards, totGuards)
	}
	for {
		select {
		case <-d.ctx.Done():
			return nil
		case <-d.reloadCh:
			applyHotReload(true)
			if d.p2pCtrl != nil {
				d.p2pCtrl.ResetNFTUnavailableBackoff()
			}
			d.maybePatrolGroupFailoverAsync()
			d.maybeReconcileTailscaleP2PAsync(true)
			d.maybeReconcileTailscaleSNATAsync()
			d.maybeReconcileTailscaleExitNodeNAT66Async()
			d.maybeReconcileTailscaleDropbearSSHAsync()
			d.maybeReconcileTailscaleUjailAsync()
			d.maybeReconcileAuditThrottlesAsync(true)
			d.maybeSyncDriftPoliciesAsync(true)
			if !d.skipSignalSetup && d.homeDomainWorker != nil {
				d.runAsyncBounded(&d.homeDomainReconciling, 12*time.Second, func(ctx context.Context) { _ = d.homeDomainWorker.Reconcile(ctx, d.currentConfig()) })
			}
		case <-initHealthTimer.C:
			d.GuardTailscaleOOMOnce()
			d.recordHealthResult(NewMonitor(d.currentConfig()).CheckHealth())
			d.maybeReconcileTailscaleP2PAsync(true)
			d.maybeReconcileTailscaleSNATAsync()
			d.maybeReconcileTailscaleExitNodeNAT66Async()
			d.maybeReconcileTailscaleDropbearSSHAsync()
			d.maybeReconcileTailscaleUjailAsync()
			d.maybeReconcileAuditThrottlesAsync(true)
			d.maybeSyncDriftPoliciesAsync(true)
		case <-p2pAssistTicker.C:
			d.maybeReconcileTailscaleP2PAsync(false)
			syncOptTickers(d.currentConfig())
		case <-auditSampleTicker.C:
			d.maybeSampleDeviceAuditAsync()
			d.maybeTickLocalDNSAuditAndExpiryAsync()
			if runtime.GOOS == "linux" && d.sideRouterGuard != nil {
				if cfg := d.currentConfig(); cfg != nil && !cfg.Gateway.IsSideRouter() && strings.TrimSpace(cfg.Gateway.SideRouterIP) != "" {
					d.runAsyncBounded(&d.sideGuardRunning, 3*time.Second, func(ctx context.Context) { d.sideRouterGuard.EvaluateOnce(ctx, cfg) })
				}
			}
		case <-throttleReconcileTicker.C:
			d.maybeReconcileAuditThrottlesAsync(false)
		case <-autoUpdateTicker.C:
			d.maybeRunAutoUpdateAsync(false)
		case <-initFailoverTimer.C:
			applyHotReload(false)
			d.maybePatrolGroupFailoverAsync()
		case <-failoverTicker.C:
			applyHotReload(false)
			d.maybePatrolGroupFailoverAsync()
		case <-initRefreshTimer.C:
			if curCfg := d.currentConfig(); d.ShouldRunRuleSetRefresh(curCfg) && (curCfg == nil || curCfg.NeedsSingBox()) && IsSingBoxRunning() {
				d.maybeRefreshRuleSetsAsync()
			}
		case <-watchdogTicker.C:
			applyHotReload(false)
			d.maybeRotateLogFile()
			d.runWatchdogCheck()
		}
	}
}
