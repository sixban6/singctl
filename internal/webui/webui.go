// 文件职责：提供客户端 Web 管理服务实例初始化、路由装配、config.Store 快照读写、闲置内存回收与生命周期托管。
package webui

import (
	"cmp"
	"context"
	"embed"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/audit"
	"singctl/internal/common/execx"
	"singctl/internal/common/httpx"
	"singctl/internal/common/swrcache"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/doctor"
	"singctl/internal/gateway"
	"singctl/internal/lanhttps"
	"singctl/internal/lifecycle"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/netdiag"
	"singctl/internal/netdiag/dohprobe"
	"singctl/internal/notify"
	"singctl/internal/ntp"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"singctl/internal/singbox/clashapi"
	"singctl/internal/smartdns"
	"singctl/internal/sqm"
	"singctl/internal/tailscale"
	"singctl/internal/vlan"
	"singctl/internal/wifiopt"
)

// SessionCookieName 持久化 Cookie 键名，用于 Safari/PWA 独立沙盒免密免登。
const SessionCookieName = "singctl_session"

const (
	DefaultIdleScavengeThreshold     = 3 * time.Minute
	UltraLowMemIdleScavengeThreshold = 60 * time.Second
	DefaultIdleScavengeCheckInterval = 30 * time.Second
	defaultWebProbeTimeout           = execx.DefaultProbeTimeout
	defaultWebRestartTimeout         = 25 * time.Second
)

//go:embed static
var staticFS embed.FS

// HostCapabilities 描述当前宿主机支持的可选网络与底盘模块（零子进程快速判定）。
type HostCapabilities struct {
	Firewall bool `json:"firewall"`
	Vlan     bool `json:"vlan"`
	Wifi     bool `json:"wifi"`
	Chassis  bool `json:"chassis"`
	NTP      bool `json:"ntp"`
	SQM      bool `json:"sqm"`
	LANHTTPS bool `json:"lanHttps"`
}

// Options Web 服务显式配置与测试依赖注入选项。
type Options struct {
	ConfigPath                         string
	SingBoxConfigPath                  string
	SingBoxWorkConfigPath              string
	AdGuardBinPath                     string
	AdGuardConfigPath                  string
	AdGuardMemInfoForTest              func() sysinfo.MemInfo
	SmartDNSBinPath                    string
	SmartDNSConfigPath                 string
	SmartDNSRulesDir                   string
	SmartDNSAuditLogPath               string
	DiskSpaceForTest                   func(path string) (sysinfo.DiskSpace, error)
	LocalDNSServiceMgr                 servicemgr.Manager
	DNSProbeUpstreamForTest            func(ctx context.Context, upstreams []string, domain string, timeout time.Duration) []adguard.UpstreamProbeItem
	LocalDNSProbeDNSForTest            func(addr string, timeout time.Duration) error
	LocalDNSProbeResForTest            func(addr, domain string, timeout time.Duration) ([]string, time.Duration, error)
	LocalDNSSyncSingBoxDNSLocalForTest func(ctx context.Context, sbCfgPath, workPath string, useExternal bool, dnsPort int) (bool, error)
	SmartDNSStatsRing                  *localdns.StatsRing
	SmartDNSTailer                     *smartdns.AuditLogTailer
	ExecutablePath                     string
	SingBoxLookPath                    func(file string) (string, error)
	IOSGenerator                       func(cfg *config.Config) (string, error)
	AuditCollector                     *audit.Collector
	AuditIPCSocketPath                 string
	DisableAuditIPC                    bool
	AuditLimiter                       *AuditRateLimiter
	AppCatalogStoreForTest             *audit.AppCatalogStore
	SkipAdGuardProbeForTest            bool
	GatewayProberForTest               func() gateway.TopologyInfo
	FlowOffloadProberForTest           func(ctx context.Context) gateway.FlowOffloadStatus
	FlowOffloadApplyForTest            func(ctx context.Context, enable bool) (gateway.FlowOffloadApplyResult, error)
	ModemDepsForTest                   *gateway.ModemDeps
	ModemProxyOptionsForTest           *gateway.ModemProxyOptions
	ModemConsolePort                   *int
	SingBoxRunningForTest              func() bool
	WorkModeApplyForTest               func(ctx context.Context, cfg *config.Config, targetMode string) (bool, string, error)
	DNSLeakRunnerForTest               func(ctx context.Context, opts netdiag.DNSLeakTestOptions) *netdiag.DNSLeakReport
	BrowserDoHForTest                  *BrowserDoHTestHooks
	TailscaleP2PForTest                *TailscaleP2PTestHooks
	TailscaleUpgradeForTest            *TailscaleUpgradeTestHooks
	HomeDomainForTest                  *HomeDomainTestHooks
	Listen                             string
	AllowPublicListen                  bool
	ListenInterfacesForTest            func() ([]PrivateBindInterface, error)
	PrivateListenReconcileInterval     time.Duration
	PrivateListenDialerForTest         func(network, address string) (net.Listener, error)
	Password                           string
	NoService                          bool
	ClearPassword                      bool
	Version                            string
	OnReady                            func(listenAddr string)
	ConfigStore                        *config.Store
	LowMemoryMode                      *bool
	EmbeddedInDaemon                   bool
	UnifiedHandoffCheck                func() bool
	HandoffShutdownDelay               time.Duration
	IdleThreshold                      time.Duration
	IdleCheckInterval                  time.Duration
	NowFunc                            func() time.Time
	ScavengeFunc                       func()
	CPUSampler                         *sysinfo.CPUSampler
	TelemetryDeps                      *sysinfo.TelemetryDeps
	SafeCommitStateDir                 string
	SafeCommitProcRoot                 string
	SafeCommitSpawnWatcher             func(token string) (int, error)
	SafeCommitKillWatcher              func(pid int) error
	SafeCommitRollbackOps              *safecommit.RollbackOps
	SafeCommitBaselineForTest          func() (sbRunning bool, fwActive bool)
	NotifyDispatcher                   *notify.Dispatcher
	NotifyHTTPClient                   *http.Client
	DoctorEnvForTest                   func(cfg *config.Config) *doctor.Env
	DoctorRunner                       *doctor.Runner
	VLANServiceForTest                 *vlan.Service
	VLANAsyncReloadDelayForTest        *time.Duration
	WifiOptServiceForTest              *wifiopt.Service
	WifiAsyncReloadDelayForTest        *time.Duration
	NTPServiceForTest                  *ntp.Service
	SQMServiceForTest                  *sqm.Service
	LANHTTPSServiceForTest             *lanhttps.Service
	HostCapabilitiesForTest            *HostCapabilities
	AutoStartServiceMgr                servicemgr.Manager
	AutoStartProcdDir                  string
}

// Server 客户端 Web 管理服务。
type Server struct {
	opts                       Options
	Mux                        *http.ServeMux
	actionBusy                 atomic.Bool
	iosMu                      sync.Mutex
	iosCacheKey, iosCacheVal   string
	statusCache                *swrcache.Bounded[map[string]any]
	auditCache                 *swrcache.Bounded[*audit.Report]
	profileOverviewCaches      map[audit.DeviceProfileRange]*swrcache.Bounded[*audit.HouseProfileOverview]
	wifiCache                  *swrcache.Bounded[*wifiopt.Overview]
	ntpCache                   *swrcache.Bounded[*ntp.StatusReport]
	sqmCache                   *swrcache.Bounded[*sqm.StatusReport]
	hostCapCache               *swrcache.Bounded[HostCapabilities]
	cfgMu                      sync.Mutex
	cfgStore                   *config.Store
	passwordPtr                atomic.Pointer[string]
	auditLimiter               *AuditRateLimiter
	auditColMu                 sync.Mutex
	auditCollector             *audit.Collector
	auditIPC                   *audit.IPCClient
	loginLimiter               *httpx.LoginLimiter
	clash                      *clashapi.Client
	dohProber                  *dohprobe.Prober
	smartDNSStatsRing          *localdns.StatsRing
	smartDNSTailer             *smartdns.AuditLogTailer
	cpuSampler                 *sysinfo.CPUSampler
	notifier                   *notify.Dispatcher
	ownsNotifier               bool
	safeCommitMu               sync.Mutex
	safeCommitMgr              *safecommit.Manager
	vlanApplyMu, wifiApplyMu   sync.Mutex
	ntpApplyMu, sqmApplyMu     sync.Mutex
	lanHTTPSMu, lanHTTPSApplyMu sync.Mutex
	lanHTTPSDNSWarns            []string
	wifiOptSvc                 *wifiopt.Service
	ntpSvc                     *ntp.Service
	sqmSvc                     *sqm.Service
	lanHTTPSSvc                *lanhttps.Service
	trafficMu                  sync.Mutex
	trafficState               SbTrafficResponse
	trafficSampledAt           time.Time
	trafficLastReqAt           time.Time
	trafficRunning             bool
	trafficMemUnsupportedUntil time.Time
	tsP2PMu                    sync.Mutex
	tsP2PCtrl                  *tailscale.P2PAssistController
	tsP2PFallbackBusy          atomic.Bool
	tsP2PFallbackActive        atomic.Bool
	modemProxy                 *gateway.ModemProxyManager
	modemVaultMu               sync.Mutex
	lastReqUnixNano            atomic.Int64
	activeEpoch                atomic.Uint64
	scavengedEpoch             atomic.Uint64
	shutdownOnce               sync.Once
	shutdownCh                 chan struct{}
	shutdownReq                atomic.Bool
}

// New 创建客户端 Web 服务并完成全部路由与领域组件装配。
func New(opts Options) *Server {
	sbCfgPath := cmp.Or(strings.TrimSpace(opts.SingBoxConfigPath), constant.SingBoxConfigFile)
	clashCli := clashapi.NewClient(clashapi.Options{ConfigPath: sbCfgPath})
	audCollector := opts.AuditCollector
	var audIPC *audit.IPCClient
	if !opts.DisableAuditIPC {
		ipcPath := strings.TrimSpace(opts.AuditIPCSocketPath)
		if ipcPath == "" && audCollector == nil && !opts.EmbeddedInDaemon && !opts.SkipAdGuardProbeForTest {
			ipcPath = audit.DefaultIPCSocketPath()
		}
		if ipcPath != "" {
			audIPC = audit.NewIPCClient(ipcPath)
		}
	}
	audLimiter := opts.AuditLimiter
	if audLimiter == nil {
		audLimiter = NewAuditRateLimiter()
	}
	cfgStore := opts.ConfigStore
	if cfgStore == nil {
		cfgStore = config.NewStore(opts.ConfigPath)
	}
	lowMemRing := opts.LowMemoryMode != nil && *opts.LowMemoryMode
	sdRing := opts.SmartDNSStatsRing
	if sdRing == nil {
		sdRing = localdns.NewStatsRing(lowMemRing)
	}
	sdTailer := opts.SmartDNSTailer
	if sdTailer == nil {
		sdTailer = smartdns.NewAuditLogTailer(cmp.Or(strings.TrimSpace(opts.SmartDNSAuditLogPath), constant.SmartDNSAuditLogPath))
	}
	cpuSampler := opts.CPUSampler
	if cpuSampler == nil {
		cpuSampler = sysinfo.NewCPUSampler()
	}
	cpuSampler.Prime()
	wifiOptSvc := opts.WifiOptServiceForTest
	if wifiOptSvc == nil {
		wifiOptSvc = wifiopt.NewService(wifiopt.Env{})
	}
	ntpSvc := opts.NTPServiceForTest
	if ntpSvc == nil {
		ntpSvc = ntp.NewService(ntp.Deps{})
	}
	sqmSvc := opts.SQMServiceForTest
	if sqmSvc == nil {
		sqmSvc = sqm.NewService(sqm.Deps{})
	}
	s := &Server{
		opts: opts, Mux: http.NewServeMux(), cfgStore: cfgStore,
		auditLimiter: audLimiter, auditCollector: audCollector, auditIPC: audIPC,
		loginLimiter: httpx.NewLoginLimiter(8, 5*time.Minute, 5*time.Minute),
		clash:        clashCli, smartDNSStatsRing: sdRing, smartDNSTailer: sdTailer,
		cpuSampler: cpuSampler, wifiOptSvc: wifiOptSvc, ntpSvc: ntpSvc, sqmSvc: sqmSvc, shutdownCh: make(chan struct{}),
	}
	initPW := opts.Password
	s.passwordPtr.Store(&initPW)
	s.statusCache = swrcache.NewBounded(3*time.Second, 2500*time.Millisecond, func(ctx context.Context) (map[string]any, error) {
		return s.collectStatusSnapshot(ctx), nil
	})
	s.auditCache = swrcache.NewBounded(1500*time.Millisecond, 3500*time.Millisecond, s.collectDefaultAuditReport)
	profileRanges := audit.AllProfileRanges()
	s.profileOverviewCaches = make(map[audit.DeviceProfileRange]*swrcache.Bounded[*audit.HouseProfileOverview], len(profileRanges))
	for _, rng := range profileRanges {
		s.profileOverviewCaches[rng] = swrcache.NewBounded(3*time.Second, 3500*time.Millisecond, s.makeProfileOverviewLoader(rng))
	}
	s.wifiCache = swrcache.NewBounded(3*time.Second, 2500*time.Millisecond, s.wifiOverviewLoader)
	s.ntpCache = swrcache.NewBounded(2*time.Second, 2500*time.Millisecond, s.ntpStatusLoader)
	s.sqmCache = swrcache.NewBounded(2*time.Second, 2500*time.Millisecond, s.sqmStatusLoader)
	s.hostCapCache = swrcache.NewBounded(60*time.Second, 2*time.Second, func(ctx context.Context) (HostCapabilities, error) {
		return s.probeHostCapabilities(ctx, false), nil
	})
	if opts.NotifyDispatcher != nil {
		s.notifier = opts.NotifyDispatcher
	} else {
		s.notifier = notify.NewDispatcher(notify.OptionsFromConfig(s.readConfigOrEmpty().Notify), notify.DispatcherDeps{
			HTTPClient: opts.NotifyHTTPClient, NowFunc: opts.NowFunc,
		})
		s.ownsNotifier = true
	}
	s.lastReqUnixNano.Store(s.now().UnixNano())
	s.activeEpoch.Store(1)
	s.dohProber = newBrowserDoHProber(opts.BrowserDoHForTest, clashCli)
	var proxyOpts gateway.ModemProxyOptions
	if opts.ModemProxyOptionsForTest != nil {
		proxyOpts = *opts.ModemProxyOptionsForTest
	}
	if proxyOpts.Authorizer == nil {
		proxyOpts.Authorizer = s.authorized
	}
	s.modemProxy = gateway.NewModemProxyManager(proxyOpts)
	staticContent, _ := fs.Sub(staticFS, "static")
	s.Mux.Handle("/", s.authOnly(NewStaticHandler(staticContent)))
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.Mux.HandleFunc("GET /api/auth/check", s.handleAuthCheck)
	s.Mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	s.Mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.Mux.HandleFunc("GET /api/gen/ios", s.guardIOSDownload(s.handleIOSConfig))
	s.Mux.HandleFunc("GET /api/gen/ios/{$}", s.guardIOSDownload(s.handleIOSConfig))

	for _, rt := range []struct {
		pat string
		h   http.HandlerFunc
	}{
		{"PUT /api/auth/password", s.handleAuthPasswordPut},
		{"GET /api/status", handleJSON(s.handleStatus)},
		{"GET /api/health", handleJSON(s.handleHealth)},
		{"GET /api/config", handleJSON(s.handleConfigGet)},
		{"PUT /api/config", handleJSONBody(false, s.handleConfigPut)},
		{"GET /api/config/raw", handleJSON(s.handleConfigRawGet)},
		{"PUT /api/config/raw", handleJSONBody(false, s.handleConfigRawPut)},
		{"GET /api/cache", handleJSON(s.handleCache)},
		{"GET /api/logs", handleJSON(s.handleLogs)},
		{"POST /api/logs/clear", handleJSON(s.handleLogsClear)},
		{"POST /api/backup/export", handleJSONBodyLimit(4096, "无效的请求格式", s.handleClientBackupExport)},
		{"POST /api/backup/restore", handleJSONBodyLimit(maxClientBackupUploadSize, "无效的请求或备份文件超过 16MB 上限", s.handleClientBackupRestore)},
		{"GET /api/session/url", handleJSON(s.handleSessionURL)},
		{"GET /api/gen/ios/url", handleJSON(s.handleIOSConfigURL)},
		{"GET /api/sbconfig", handleJSON(s.handleSbConfigGet)},
		{"PUT /api/sbconfig", handleJSONBody(false, s.handleSbConfigPut)},
		{"PUT /api/sbconfig/preserve", handleJSONBody(false, s.handleSbConfigPreservePut)},
		{"POST /api/sbconfig/restore", handleJSONBody(false, s.handleSbConfigRestore)},
		{"PUT /api/sb/subs", handleJSONBody(false, s.handleSbSubsPut)},
		{"GET /api/traffic-routing", handleJSON(s.handleTrafficRoutingGet)},
		{"PUT /api/traffic-routing", handleJSONBody(false, s.handleTrafficRoutingPut)},
		{"GET /api/groups", handleJSON(s.handleGroupsGet)},
		{"POST /api/groups/preview", handleJSONBody(false, s.handleGroupsPreviewPost)},
		{"PUT /api/groups", handleJSONBody(false, s.handleGroupsPut)},
		{"GET /api/gateway", handleJSON(s.handleGatewayGet)},
		{"PUT /api/gateway", handleJSONBody(false, s.handleGatewayPut)},
		{"POST /api/gateway", handleJSONBody(false, s.handleGatewayPut)},
		{"PUT /api/gateway/flow-offload", handleJSONBody(false, s.handleGatewayFlowOffloadPut)},
		{"GET /api/modem/status", handleJSON(s.handleModemStatusGet)},
		{"PUT /api/modem/config", handleJSONBody(false, s.handleModemConfigPut)},
		{"PUT /api/modem/bridge", handleJSONBody(false, s.handleModemBridgePut)},
		{"PUT /api/modem/credentials", handleJSONBody(false, s.handleModemCredentialsPut)},
		{"POST /api/modem/credentials/use", handleJSONBody(false, s.handleModemCredentialsUsePost)},
		{"POST /api/modem/console/open", handleJSONBody(false, s.handleModemConsoleOpenPost)},
		{"POST /api/modem/console/close", handleJSON(s.handleModemConsoleClosePost)},
		{"POST /api/dns/leak-test", handleJSONBody(true, s.handleDNSLeakTestPost)},
		{"POST /api/dns/browser-doh", handleJSON(s.handleBrowserDoHCheckPost)},
		{"GET /api/tailscale/config", handleJSON(s.handleTailscaleConfigGet)},
		{"PUT /api/tailscale/config", handleJSONBody(false, s.handleTailscaleConfigPut)},
		{"GET /api/tailscale/mesh", handleJSON(s.handleTailscaleMeshGet)},
		{"PUT /api/tailscale/mesh", handleJSONBody(false, s.handleTailscaleMeshPut)},
		{"GET /api/tailscale/p2p", handleJSON(s.handleTailscaleP2PGet)},
		{"PUT /api/tailscale/p2p", handleJSONBody(false, s.handleTailscaleP2PPut)},
		{"POST /api/tailscale/p2p/poke", handleJSONBody(false, s.handleTailscaleP2PPokePost)},
		{"PUT /api/system/mirror", handleJSONBody(false, s.handleSystemMirrorPut)},
		{"GET /api/system/autostart", handleJSON(s.handleAutoStartGet)},
		{"PUT /api/system/autostart", handleJSONBody(false, s.handleAutoStartPut)},
		{"GET /api/system/auto-update", handleJSON(s.handleAutoUpdateGet)},
		{"PUT /api/system/auto-update", handleJSONBody(false, s.handleAutoUpdatePut)},
		{"GET /api/tailscale/upgrade/preflight", handleJSON(s.handleTailscaleUpgradePreflightGet)},
		{"GET /api/tailscale/upgrade/status", handleJSON(s.handleTailscaleUpgradeStatusGet)},
		{"GET /api/home-domain", handleJSON(s.handleHomeDomainGet)},
		{"PUT /api/home-domain/settings", handleJSONBody(false, s.handleHomeDomainSettingsPut)},
		{"POST /api/home-domain/devices", handleJSONBody(false, s.handleHomeDomainDeviceUpsertPost)},
		{"DELETE /api/home-domain/devices/{alias}", handleJSON(s.handleHomeDomainDeviceDelete)},
		{"POST /api/home-domain/verify", handleJSON(s.handleHomeDomainVerifyPost)},
		{"GET /api/watchdog", handleJSON(s.handleWatchdogGet)},
		{"PUT /api/watchdog/config", handleJSONBody(false, s.handleWatchdogConfigPut)},
		{"POST /api/watchdog/patrol", handleJSON(s.handleWatchdogPatrolPost)},
		{"GET /api/dns/overview", handleJSON(s.handleDNSOverviewGet)},
		{"GET /api/dns/credentials", handleJSON(s.handleDNSCredentialsGet)},
		{"POST /api/dns/credentials/reset", handleJSON(s.handleDNSCredentialsResetPost)},
		{"GET /api/dns/config-preview", handleJSON(s.handleDNSConfigPreviewGet)},
		{"POST /api/dns/engine", handleJSONBody(false, s.handleDNSEngineSwitchPost)},
		{"POST /api/dns/switch-engine", handleJSONBody(false, s.handleDNSEngineSwitchPost)},
		{"POST /api/dns/protection", handleJSONBody(false, s.handleDNSProtectionPost)},
		{"POST /api/dns/cache/clear", handleJSON(s.handleDNSCacheClearPost)},
		{"POST /api/dns/probe", handleJSON(s.handleDNSProbePost)},
		{"POST /api/dns/upstreams", handleJSONBody(false, s.handleDNSUpstreamsPost)},
		{"POST /api/dns/whitelist", handleJSONBody(false, s.handleDNSWhitelistPost)},
		{"POST /api/dns/rewrites", handleJSONBody(false, s.handleDNSRewritesPost)},
		{"POST /api/dns/filters", handleJSONBody(false, s.handleDNSFiltersPost)},
		{"GET /api/dns/bypass-guard", handleJSON(s.handleDNSBypassGuardGet)},
		{"POST /api/dns/bypass-guard", handleJSONBody(false, s.handleDNSBypassGuardPost)},
		{"GET /api/adguard", handleJSON(s.handleDNSOverviewGet)},
		{"GET /api/adguard/overview", handleJSON(s.handleDNSOverviewGet)},
		{"GET /api/adguard/credentials", handleJSON(s.handleDNSCredentialsGet)},
		{"POST /api/adguard/credentials/reset", handleJSON(s.handleDNSCredentialsResetPost)},
		{"POST /api/adguard/protection", handleJSONBody(false, s.handleDNSProtectionPost)},
		{"POST /api/adguard/cache/clear", handleJSON(s.handleDNSCacheClearPost)},
		{"POST /api/adguard/probe", handleJSON(s.handleDNSProbePost)},
		{"POST /api/adguard/upstreams", handleJSONBody(false, s.handleDNSUpstreamsPost)},
		{"POST /api/adguard/whitelist", handleJSONBody(false, s.handleDNSWhitelistPost)},
		{"POST /api/adguard/rewrites", handleJSONBody(false, s.handleDNSRewritesPost)},
		{"POST /api/adguard/filters", handleJSONBody(false, s.handleDNSFiltersPost)},
		{"GET /api/audit", s.handleAuditGet},
		{"GET /api/audit/device-profile", handleJSON(s.handleAuditDeviceProfileGet)},
		{"DELETE /api/audit/device-profile", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditDeviceProfileDelete)},
		{"POST /api/audit/device-profile/ai", handleAuditBody(func(r *http.Request) error {
			return s.auditGuardErr(r, "write", 60, "请求过于频繁，请稍后再试")
		}, 16*1024, s.handleAuditDeviceProfileAIPost)},
		{"GET /api/audit/profiles/overview", handleJSON(s.handleAuditProfilesOverviewGet)},
		{"POST /api/audit/profiles/merge", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditProfileMergePost)},
		{"POST /api/audit/profiles/split", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditProfileSplitPost)},
		{"POST /api/audit/profiles/merge-config", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditProfileMergeConfigPost)},
		{"GET /api/audit/profiles/persons", handleJSON(s.handleAuditProfilePersonsGet)},
		{"POST /api/audit/profiles/persons", handleAuditBody(s.auditWritePrep, 16*1024, s.handleAuditProfilePersonUpsertPost)},
		{"POST /api/audit/profiles/persons/link", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditProfilePersonLinkPost)},
		{"DELETE /api/audit/profiles/persons", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditProfilePersonDelete)},
		{"GET /api/audit/app-catalog", handleJSON(s.handleAuditAppCatalogGet)},
		{"POST /api/audit/app-catalog", handleAuditBody(s.auditWritePrep, 32*1024, s.handleAuditAppCatalogPost)},
		{"DELETE /api/audit/app-catalog", handleAuditBody(s.auditWritePrep, 16*1024, s.handleAuditAppCatalogDelete)},
		{"GET /api/audit/ai-config", handleJSON(s.handleAuditAIConfigGet)},
		{"POST /api/audit/ai-config", handleAuditBody(s.auditWritePrep, httpx.DefaultMaxBodyBytes, s.handleAuditAIConfigPost)},
		{"POST /api/audit/ai-models", handleJSON(s.handleAuditAIModelsPost)},
		{"POST /api/audit/ai-review", handleAuditBody(func(r *http.Request) error {
			return s.auditGuardErr(r, "ai", 300, "AI 研判请求过于频繁，请稍后再试")
		}, httpx.DefaultMaxBodyBytes, s.handleAuditAIReviewPost)},
		{"POST /api/audit/block", handleAuditBody(s.auditWritePrep, httpx.DefaultMaxBodyBytes, s.handleAuditBlock)},
		{"POST /api/audit/block-batch", handleAuditBody(func(r *http.Request) error {
			return s.auditGuardErr(r, "write", 60, "操作过于频繁，请稍后再试")
		}, httpx.DefaultMaxBodyBytes, s.handleAuditBlockBatch)},
		{"POST /api/audit/unblock", handleAuditBody(s.auditWritePrep, httpx.DefaultMaxBodyBytes, s.handleAuditUnblock)},
		{"POST /api/audit/pcdn-block", handleAuditBody(s.auditWritePrep, httpx.DefaultMaxBodyBytes, s.handleAuditPCDNBlock)},
		{"POST /api/audit/throttle", handleAuditBody(s.auditWritePrep, 64*1024, s.handleAuditThrottle)},
		{"POST /api/audit/whitelist", handleAuditBody(s.auditWritePrep, httpx.DefaultMaxBodyBytes, s.handleAuditWhitelist)},
		{"POST /api/audit/close-connections", handleAuditBody(s.auditWritePrep, 64*1024, s.handleAuditCloseConnections)},
		{"POST /api/audit/device-access", handleAuditBody(s.auditWritePrep, 4096, s.handleAuditDeviceAccess)},
		{"POST /api/audit/route-rule", handleAuditBody(s.auditWritePrep, 64*1024, s.handleAuditRouteRuleUpsert)},
		{"DELETE /api/audit/route-rule", handleAuditBody(s.auditWritePrep, 64*1024, s.handleAuditRouteRuleDelete)},
		{"GET /api/firewall/overview", handleJSON(s.handleFirewallOverviewGet)},
		{"GET /api/firewall/logs", handleJSON(s.handleFirewallLogsGet)},
		{"POST /api/firewall/apply", handleJSONBody(true, s.handleFirewallApplyPost)},
		{"POST /api/firewall/disable", handleJSON(s.handleFirewallDisablePost)},
		{"POST /api/firewall/ban", handleJSONBody(false, s.handleFirewallBanPost)},
		{"POST /api/firewall/unban", handleJSONBody(false, s.handleFirewallUnbanPost)},
		{"POST /api/firewall/clear-dynamic", handleJSONBody(true, s.handleFirewallClearDynamicPost)},
		{"POST /api/firewall/whitelist", handleJSONBody(false, s.handleFirewallWhitelistPost)},
		{"GET /api/sb/proxies", handleJSON(s.handleSbProxiesGet)},
		{"PUT /api/sb/proxies/switch", handleJSONBody(false, s.handleSbProxySwitchPut)},
		{"POST /api/sb/proxies/delay", handleJSONBody(false, s.handleSbProxyDelayPost)},
		{"PUT /api/sb/mode", handleJSONBody(false, s.handleSbModePut)},
		{"GET /api/sb/traffic", handleJSON(s.handleSbTrafficGet)},
		{"GET /api/safe-commit/status", handleJSON(s.handleSafeCommitStatusGet)},
		{"POST /api/safe-commit/arm", handleJSONBody(true, s.handleSafeCommitArmPost)},
		{"POST /api/safe-commit/confirm", handleJSONBody(true, s.handleSafeCommitConfirmPost)},
		{"POST /api/safe-commit/rollback", handleJSONBody(true, s.handleSafeCommitRollbackPost)},
		{"POST /api/safe-commit/oom-protect", handleJSONBody(true, s.handleSafeCommitOOMProtectPost)},
		{"PUT /api/safe-commit/config", handleJSONBody(false, s.handleSafeCommitConfigPut)},
		{"GET /api/notify/config", handleJSON(s.handleNotifyConfigGet)},
		{"PUT /api/notify/config", handleJSON(s.handleNotifyConfigPut)},
		{"POST /api/notify/test", handleJSONBody(true, s.handleNotifyTestPost)},
		{"GET /api/doctor/run", handleJSON(s.handleDoctorRun)},
		{"POST /api/doctor/run", handleJSON(s.handleDoctorRun)},
		{"POST /api/doctor/fix", handleJSONBody(false, s.handleDoctorFixPost)},
		{"GET /api/vlan/overview", handleJSON(s.handleVLANOverviewGet)},
		{"GET /api/vlan/segment/{id}/wifi-secret", s.handleVLANWifiSecretGet},
		{"POST /api/vlan/preview", handleJSONBody(false, s.handleVLANPreviewPost)},
		{"POST /api/vlan/apply", s.handleVLANApplyPost},
		{"POST /api/vlan/delete/preview", handleJSONBody(true, s.handleVLANDeletePreviewPost)},
		{"DELETE /api/vlan/segment/{id}", s.handleVLANDelete},
		{"GET /api/chassis", handleJSON(s.handleChassisGet)},
		{"POST /api/chassis", handleJSONBody(true, s.handleWifiChassisPost)},
		{"GET /api/wifi/overview", handleJSON(s.handleWifiOverviewGet)},
		{"POST /api/wifi/scan", handleJSON(s.handleWifiScanPost)},
		{"POST /api/wifi/retest", handleJSON(s.handleWifiRetestPost)},
		{"POST /api/wifi/apply", s.handleWifiApplyPost},
		{"POST /api/wifi/chassis", handleJSONBody(true, s.handleWifiChassisPost)},
		{"GET /api/ntp/status", handleJSON(s.handleNTPStatusGet)},
		{"PUT /api/ntp/config", handleJSONBody(false, s.handleNTPConfigPut)},
		{"POST /api/ntp/sync", handleJSONBody(true, s.handleNTPSyncPost)},
		{"POST /api/ntp/probe", handleJSONBody(true, s.handleNTPProbePost)},
		{"GET /api/sqm/status", handleJSON(s.handleSQMStatusGet)},
		{"PUT /api/sqm", handleJSONBody(false, s.handleSQMConfigPut)},
		{"POST /api/sqm/probe", handleJSONBody(true, s.handleSQMProbePost)},
		{"GET /api/lan-https", handleJSON(s.handleLANHTTPSStatusGet)},
		{"PUT /api/lan-https", handleJSONBody(false, s.handleLANHTTPSConfigPut)},
		{"DELETE /api/lan-https/routes/{host}", handleJSON(s.handleLANHTTPSRouteDelete)},
		{"POST /api/lan-https/routes/restore", handleJSONBody(true, s.handleLANHTTPSRestoreAutoPost)},
		{"POST /api/lan-https/cf-zones", handleJSONBody(true, s.handleLANHTTPSCFZonesPost)},
		{"POST /api/lan-https/renew", handleJSONBody(true, s.handleLANHTTPSRenewPost)},
		{"GET /api/lan-https/ca.crt", s.handleLANHTTPSCACertGet},
		{"GET /api/lan-https/ca.mobileconfig", s.handleLANHTTPSAppleProfileGet},
		{"POST /api/action", s.handleAction},
	} {
		s.Mux.HandleFunc(rt.pat, s.guard(rt.h))
	}
}

func (s *Server) ConfigStore() *config.Store                  { return s.cfgStore }
func (s *Server) AuditCollector() *audit.Collector            { return s.activeAuditCollector(s.readConfigOrEmpty()) }
func (s *Server) AuditLimiter() *AuditRateLimiter             { return s.auditLimiter }
func (s *Server) LoadConfigSnapshot() (*config.Config, error) { return s.loadConfigSnapshot() }
func (s *Server) ReadConfigOrEmpty() *config.Config           { return s.readConfigOrEmpty() }
func (s *Server) SaveConfig(cfg *config.Config) error         { return s.saveConfig(cfg) }

func (s *Server) loadConfigSnapshot() (*config.Config, error) {
	if s.cfgStore == nil {
		return config.Load(configPathFor(s))
	}
	return s.cfgStore.LoadLatest()
}

func (s *Server) readConfigOrEmpty() *config.Config {
	if cfg, err := s.loadConfigSnapshot(); err == nil && cfg != nil {
		return cfg
	}
	if s.cfgStore != nil && s.cfgStore.Revision() > 0 {
		return s.cfgStore.Get()
	}
	return &config.Config{}
}

func (s *Server) loadMutableConfig() *config.Config {
	cfgPath := configPathFor(s)
	var cp *config.Config
	if snap, err := s.loadConfigSnapshot(); err == nil && snap != nil {
		cp = snap.Clone()
	} else if s.cfgStore != nil && s.cfgStore.Revision() > 0 {
		cp = s.cfgStore.GetClone()
	} else {
		cp = &config.Config{}
	}
	if cp.SourcePath() == "" && cfgPath != "" {
		cp.SetSourcePath(cfgPath)
	}
	return cp
}

func (s *Server) saveConfig(cfg *config.Config) error {
	if err := config.Save(configPathFor(s), cfg); err != nil {
		return err
	}
	if s.cfgStore != nil {
		s.cfgStore.Set(cfg)
	}
	s.invalidateStatusCache()
	s.notifyAuditConfigReload(context.Background())
	return nil
}

func (s *Server) invalidateConfigStore() {
	if s.cfgStore != nil {
		s.cfgStore.Invalidate()
	}
	s.invalidateStatusCache()
	s.notifyAuditConfigReload(context.Background())
}

func (s *Server) invalidateStatusCache() {
	for _, inv := range []interface{ Invalidate() }{s.statusCache, s.auditCache, s.hostCapCache, s.ntpCache, s.sqmCache} {
		if inv != nil {
			inv.Invalidate()
		}
	}
	for _, cache := range s.profileOverviewCaches {
		if cache != nil {
			cache.Invalidate()
		}
	}
}

func (s *Server) buildLifecycle(bgCtx context.Context, cancelBg context.CancelFunc) *lifecycle.Group {
	g := lifecycle.NewGroup(lifecycle.WithCloseTimeout(5 * time.Second))
	var ntpSyncCancel, sqmSyncCancel, httpsBootCancel context.CancelFunc
	var ntpSyncDone, sqmSyncDone, httpsBootDone chan struct{}
	g.Add(
		lifecycle.FuncService{ServiceName: "webui-runtime", OnClose: func() error {
			if cancelBg != nil {
				cancelBg()
			}
			if s.auditIPC != nil {
				s.auditIPC.Close()
			}
			return nil
		}},
		lifecycle.FuncService{ServiceName: "webui-idle-scavenger", OnStart: func(context.Context) error {
			go s.runIdleScavengerLoop(bgCtx)
			return nil
		}},
		lifecycle.FuncService{ServiceName: "webui-dns-telemetry", OnStart: func(context.Context) error {
			go s.runDNSTelemetryLoop(bgCtx)
			return nil
		}},
		lifecycle.FuncService{
			ServiceName: "webui-notifier",
			OnStart: func(context.Context) error {
				if s.notifier != nil && s.ownsNotifier {
					s.notifier.Start(bgCtx)
				}
				return nil
			},
			OnClose: func() error {
				if s.notifier != nil && s.ownsNotifier {
					s.notifier.Close()
				}
				return nil
			},
		},
		lifecycle.FuncService{ServiceName: "webui-pcdn-boot-sync", OnPostStart: func(context.Context) error {
			go s.ensureDefaultPCDNBlockWithContext(bgCtx)
			return nil
		}},
		lifecycle.FuncService{
			ServiceName: "webui-ntp-redirect-sync",
			OnPostStart: func(context.Context) error {
				syncCtx, cancel := context.WithCancel(bgCtx)
				ch := make(chan struct{})
				ntpSyncCancel, ntpSyncDone = cancel, ch
				go func() {
					defer close(ch)
					defer cancel()
					s.ensureNTPRedirectWithContext(syncCtx)
				}()
				return nil
			},
			OnClose: func() error {
				if ntpSyncCancel != nil {
					ntpSyncCancel()
				}
				if ntpSyncDone != nil {
					<-ntpSyncDone
				}
				return nil
			},
		},
		lifecycle.FuncService{ServiceName: "webui-tailscale-p2p-fallback", OnPostStart: func(context.Context) error {
			testFallback := s.opts.TailscaleP2PForTest != nil && s.opts.TailscaleP2PForTest.FallbackInterval > 0
			if !s.opts.EmbeddedInDaemon && ((runtime.GOOS == "linux" && s.opts.TailscaleP2PForTest == nil) || testFallback) {
				go func() {
					s.runTailscaleP2PFallbackOnce(bgCtx)
					ticker := time.NewTicker(s.tailscaleP2PFallbackInterval())
					defer ticker.Stop()
					for {
						select {
						case <-bgCtx.Done():
							return
						case <-ticker.C:
							s.runTailscaleP2PFallbackOnce(bgCtx)
						}
					}
				}()
			}
			return nil
		}},
		lifecycle.FuncService{ServiceName: "webui-modem-proxy", OnClose: func() error {
			if s.modemProxy != nil {
				return s.modemProxy.Close()
			}
			return nil
		}},
		lifecycle.FuncService{ServiceName: "webui-sqm-boot-sync",
			OnPostStart: func(context.Context) error {
				syncCtx, cancel := context.WithCancel(bgCtx)
				ch := make(chan struct{})
				sqmSyncCancel, sqmSyncDone = cancel, ch
				go func() { defer close(ch); defer cancel(); s.ensureSQMRuntimeWithContext(syncCtx) }()
				return nil
			},
			OnClose: func() error {
				if sqmSyncCancel != nil {
					sqmSyncCancel()
				}
				if sqmSyncDone != nil {
					<-sqmSyncDone
				}
				return nil
			},
		},
		lifecycle.FuncService{ServiceName: "webui-lanhttps-proxy",
			OnPostStart: func(context.Context) error {
				httpsBootCancel, httpsBootDone = s.startLANHTTPSBootLifecycle(bgCtx)
				return nil
			},
			OnClose: func() error { s.closeLANHTTPS(httpsBootCancel, httpsBootDone, nil); return nil },
		},
	)
	return g
}

// RequestShutdown 幂等、并发安全地请求当前 WebUI 服务优雅停止 HTTP 监听并释放端口。
func (s *Server) RequestShutdown() {
	if s == nil {
		return
	}
	s.shutdownReq.Store(true)
	s.shutdownOnce.Do(func() {
		if s.shutdownCh != nil {
			close(s.shutdownCh)
		}
	})
}

func (s *Server) ShutdownRequested() bool { return s != nil && s.shutdownReq.Load() }

// ServeContext 启动客户端 Web 面板与受控后台生命周期编排组。
func (s *Server) ServeContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.shutdownReq.Load() {
		if !s.opts.EmbeddedInDaemon {
			removeOwnWebStateFile()
		}
		return nil
	}
	s.opts.Listen = NormalizeLegacyWildcardListen(s.opts.Listen)
	allowPublic := s.allowPublicListen()
	if !allowPublic {
		if port, isWildcard := IsWildcardListenAddr(s.opts.Listen); isWildcard {
			return s.servePrivatePool(ctx, port)
		}
	}
	listenFn := s.opts.PrivateListenDialerForTest
	if listenFn == nil {
		listenFn = net.Listen
	}
	ln, err := listenFn("tcp", s.opts.Listen)
	if err != nil && strings.HasPrefix(s.opts.Listen, ":") {
		ln, err = listenFn("tcp4", "0.0.0.0"+s.opts.Listen)
	}
	if err != nil {
		return err
	}
	actualAddr := ln.Addr().String()
	if strings.TrimSpace(s.opts.Listen) == "" || strings.HasSuffix(strings.TrimSpace(s.opts.Listen), ":0") {
		s.opts.Listen = actualAddr
	}
	bgCtx, cancelBg := context.WithCancel(ctx)
	lc := s.buildLifecycle(bgCtx, cancelBg)
	if err := lc.Start(bgCtx); err != nil {
		cancelBg()
		_ = ln.Close()
		return err
	}
	defer func() { cancelBg(); _ = lc.Close() }()
	if s.opts.OnReady != nil {
		s.opts.OnReady(actualAddr)
	}
	s.printBannerAddrs(FormatListenURLs(ln.Addr().String()), !allowPublic)
	handler := s.Handler()
	if !allowPublic {
		handler = WrapPrivateSourceGuard(handler)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-ctx.Done():
		case <-s.shutdownCh:
		case <-serveDone:
			return
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) && (ctx.Err() != nil || s.shutdownReq.Load()) {
		if s.shutdownReq.Load() && !s.opts.EmbeddedInDaemon {
			removeOwnWebStateFile()
		}
		return nil
	}
	return err
}

func (s *Server) ListenAndServe() error { return s.ServeContext(context.Background()) }

func (s *Server) ensureDefaultPCDNBlockWithContext(ctx context.Context) {
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	if ctx.Err() != nil || daemon.IsDaemonRunning() || strings.TrimSpace(s.opts.ConfigPath) == "" {
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if applied, err := s.newAuditEnforcer(cfg).EnsureDefaultPCDNBlock(runCtx); err != nil {
		logger.Warn("[Audit] WebUI 启动同步内置防 PCDN 规则集失败: %v", err)
	} else if applied {
		s.invalidateConfigStore()
		logger.Info("[Audit] 已通过 WebUI 启动自检启用内置防 PCDN 规则集并热重载 sing-box")
	}
}

func (s *Server) printBannerAddrs(addrs []string, privateOnly bool) {
	if privateOnly {
		logger.Success("SingCtl WebUI 已启动（内网隔离模式：仅监听回环/局域网/Tailscale 地址，拒绝公网来源）")
	} else {
		logger.Success("SingCtl WebUI 已启动")
	}
	for _, a := range addrs {
		logger.Info("  ➜  http://%s", a)
	}
	if s.currentPassword() == "" {
		logger.Warn("  ⚠  未设置访问口令,请确保仅暴露在可信内网(建议 --password 或 SINGCTL_WEB_PASSWORD)")
	}
}

func lanIPv4() string {
	ifaces, err := SystemPrivateBindInterfaces()
	if err != nil {
		return ""
	}
	for _, ip := range SelectPrivateBindAddrs(ifaces) {
		if ip.Is4() && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return ""
}

func OutputWebCmdTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	return execx.Output(context.Background(), timeout, name, args...)
}

func RunWebCmdTimeout(timeout time.Duration, env []string, stdout, stderr *os.File, name string, args ...string) error {
	return execx.RunIO(context.Background(), timeout, env, nil, stdout, stderr, name, args...)
}

func runWebCmdTimeout(timeout time.Duration, env []string, stdout, stderr *os.File, name string, args ...string) error {
	return RunWebCmdTimeout(timeout, env, stdout, stderr, name, args...)
}

// ComputeDefaultIdleScavengeThreshold 按宿主机总物理内存自适应返回冷态物理内存归还阈值。
func ComputeDefaultIdleScavengeThreshold(totalRAMBytes uint64) time.Duration {
	if sysinfo.IsUltraLowMemoryRAM(totalRAMBytes) {
		return UltraLowMemIdleScavengeThreshold
	}
	return DefaultIdleScavengeThreshold
}

func (s *Server) now() time.Time {
	if s != nil && s.opts.NowFunc != nil {
		return s.opts.NowFunc()
	}
	return time.Now()
}

func (s *Server) effectiveIdleThreshold() time.Duration {
	if s != nil && s.opts.IdleThreshold > 0 {
		return s.opts.IdleThreshold
	}
	return ComputeDefaultIdleScavengeThreshold(sysinfo.TotalRAMBytes())
}

func (s *Server) effectiveIdleCheckInterval() time.Duration {
	if s != nil && s.opts.IdleCheckInterval > 0 {
		return s.opts.IdleCheckInterval
	}
	return DefaultIdleScavengeCheckInterval
}

func (s *Server) isLowMemoryMode() bool {
	if s != nil && s.opts.LowMemoryMode != nil {
		return *s.opts.LowMemoryMode
	}
	return daemon.IsLowMemoryDevice()
}

func (s *Server) scavengeMemory() {
	if s != nil && s.opts.ScavengeFunc != nil {
		s.opts.ScavengeFunc()
		return
	}
	runtime.GC()
	debug.FreeOSMemory()
}

func (s *Server) RecordRequestActivity() {
	if s != nil {
		s.lastReqUnixNano.Store(s.now().UnixNano())
		s.activeEpoch.Add(1)
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.RecordRequestActivity()
		s.Mux.ServeHTTP(w, r)
	})
}

// MaybeScavengeIdle 检查当前是否已连续闲置 >= 阈值且本活跃周期尚未回收；满足时执行一次物理内存归还并标记已回收。
func (s *Server) MaybeScavengeIdle() bool {
	if s == nil {
		return false
	}
	epoch := s.activeEpoch.Load()
	prevScav := s.scavengedEpoch.Load()
	lastNano := s.lastReqUnixNano.Load()
	if epoch == 0 || prevScav == epoch || lastNano <= 0 || s.now().Sub(time.Unix(0, lastNano)) < s.effectiveIdleThreshold() {
		return false
	}
	if !s.scavengedEpoch.CompareAndSwap(prevScav, epoch) || s.activeEpoch.Load() != epoch {
		return false
	}
	s.scavengeMemory()
	return true
}

func (s *Server) runIdleScavengerLoop(ctx context.Context) {
	ticker := time.NewTicker(s.effectiveIdleCheckInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.MaybeScavengeIdle()
			if s.isLowMemoryMode() && WebLogPathOverride == "" {
				_, _ = TrimWebLog(WebLogPath(), MaxLowMemWebLogBytes)
			}
		}
	}
}
