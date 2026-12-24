// 文件职责：组装服务端 Web 管理面板薄控制面、路由表装配、确定性三阶段生命周期、配置事务与共享辅助原语。
package serverweb

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/common/socktune"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/heal"
	"singctl/internal/lifecycle"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/sniff"
	"singctl/internal/subhub"
	"singctl/internal/telemetry"
)

const sessionCookieName = "singctl_server_session"

// Options 服务端 Web 界面配置。
type Options struct {
	ConfigPath        string
	ConfigStore       *config.Store
	SingBoxConfigPath string
	SubStoreDir       string
	FleetFilePath     string
	BanFilePath       string
	AuditFilePath     string
	Listen            string
	Username          string
	Password          string
	Version           string
	OnReady           func(listenAddr string)
}

// Deps 定义控制面测试可替换协作者依赖（未设置字段自动回退生产默认实现）。
type Deps struct {
	CmdRunner                     execx.Runner
	ServiceConfigPaths            map[string]string
	SingBoxBin                    string
	ConfigLoader                  func(string) (*config.Config, error)
	StatusProber                  func() map[string]ServiceProbeSnapshot
	HealScanner                   func(ctx context.Context, configPath, currentVer string) heal.StatusReport
	WarpApplyDeps                 *deploy.LiveWarpApplyDeps
	WarpDaemonProbe               func(forceRefresh bool) WarpDaemonStatus
	WarpPortChecker               func() bool
	WarpExitFetcher               func(timeout time.Duration) (ip, loc, traceRaw string, ok bool)
	WarpRotateIdentity            func(previousIP string) (string, string, error)
	WarpWatchdogDeps              *WarpWatchdogDeps
	SockTuneEnv                   *socktune.Env
	CaddyAsyncRestartDelayForTest *time.Duration
	DerpDeps                      *deploy.DerpDeps
	ConnDeps                      *ConnDeps
	LocalAuthReader               func(context.Context) (string, error)
}

// SessionRecord 记录管理员会话创建时间与最后活跃时间。
type SessionRecord struct {
	Created time.Time
	Last    time.Time
}

const (
	sessionIdleTTL     = 2 * time.Hour
	sessionAbsoluteTTL = 12 * time.Hour
	MaxActiveSessions  = 50
)

// Server 服务端 Web 薄控制面实例。
type Server struct {
	opts               Options
	Mux                *http.ServeMux
	cfgStore           *config.Store
	subStore           *subhub.Store
	telemetry          *telemetry.Collector
	fleet              *fleet.Manager
	limiter            *IPLimiter
	audit              *AuditManager
	geo                *IPGeoResolver
	sniff              *SniffTracker
	warp               *warpRuntime
	derp               *deploy.DerpManager
	connCluster        *fleet.ConnClusterCoordinator
	connCaches         *connCaches
	caches             *statusCaches
	deps               Deps
	cliToken           string
	mu                 sync.RWMutex
	passwordPendingAck bool
	gatewayToken       string
	SessionsMu         sync.Mutex
	Sessions           map[string]SessionRecord
}

// New 创建服务端 Web 实例并完成领域协作者装配与路由注册。
func New(opts Options) *Server {
	pendingAck, gatewayToken := false, ""
	var initialCfg *config.Config
	if opts.ConfigPath != "" {
		if cfg, err := config.Load(opts.ConfigPath); err == nil && cfg != nil {
			if cfg.Server.EnsureWebAdminCredentials() {
				_ = config.Save(opts.ConfigPath, cfg)
			}
			initialCfg = cfg
			opts.Username = cmp.Or(opts.Username, cfg.Server.GetWebAdminUsername())
			opts.Password = cmp.Or(opts.Password, cfg.Server.GetWebAdminPassword())
			if opts.Listen == "" || opts.Listen == DefaultListenAddr {
				opts.Listen = fmt.Sprintf("127.0.0.1:%d", cfg.Server.GetWebAdminPort())
			}
			pendingAck = cfg.Server.WebAdmin.PasswordPendingAck
			gatewayToken = config.DeriveGatewayToken(cfg.Server.GetWebAdminPath())
		}
	}
	opts.Listen = cmp.Or(opts.Listen, DefaultListenAddr)
	opts.Username = cmp.Or(opts.Username, "singctl")

	banFile := resolveBanFilePath(opts)
	if banFile != "" {
		CleanupStaleServerWebTmpFiles(filepath.Dir(banFile))
	}
	subStore := subhub.NewStore(opts.SubStoreDir, "")
	fleetFile := cmp.Or(opts.FleetFilePath, fleet.ResolveFleetFilePath(opts.ConfigPath))
	fleetMgr := fleet.NewManager(fleet.NewStore(fleetFile), subStore)
	if opts.ConfigPath != "" {
		fleetMgr.ConfigPath = opts.ConfigPath
	}
	fleetMgr.Pool = fleet.NewSSHPool()

	limiter := NewIPLimiter(3, 10*time.Minute, 15*time.Minute, banFile)
	geo := NewIPGeoResolver(resolveStateFilePath("", opts.ConfigPath, ".serverweb_geo_cache.json"))
	sniffTracker := NewSniffTracker(geo, limiter, resolveStateFilePath("", opts.ConfigPath, ".serverweb_sniff.json"))
	wireSniffRemoteProvider(sniffTracker, fleetMgr)

	cfgStore := opts.ConfigStore
	if cfgStore == nil {
		cfgStore = config.NewStore(opts.ConfigPath, config.WithInitialConfig(initialCfg))
	} else if initialCfg != nil && cfgStore.Revision() == 0 {
		cfgStore.Set(initialCfg)
	}

	s := &Server{
		opts:               opts,
		Mux:                http.NewServeMux(),
		cfgStore:           cfgStore,
		subStore:           subStore,
		telemetry:          telemetry.NewCollector(opts.SingBoxConfigPath),
		fleet:              fleetMgr,
		limiter:            limiter,
		audit:              NewAuditManager(resolveStateFilePath(opts.AuditFilePath, opts.ConfigPath, ".serverweb_audit.json")),
		geo:                geo,
		sniff:              sniffTracker,
		cliToken:           ensureCLIToken(ResolveCLITokenPath(opts.ConfigPath)),
		passwordPendingAck: pendingAck,
		gatewayToken:       gatewayToken,
		Sessions:           make(map[string]SessionRecord),
	}
	s.caches = newStatusCaches(s)
	s.warp = newWarpRuntime(s)
	s.connCluster = fleet.NewConnClusterCoordinator(fleetMgr)
	s.connCaches = newConnCaches(s)
	s.wireSlowScanEngine(initialCfg)
	if initialCfg != nil {
		s.updateConfigCache(initialCfg)
	}
	s.mountStaticRoutes()
	s.registerRoutes()
	return s
}

func (s *Server) mountStaticRoutes() {
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			applyServerWebBaseSecurityHeaders(w)
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			}
			next.ServeHTTP(w, r)
		})
	}
	if staticContent, err := fs.Sub(staticFS, "static"); err == nil {
		_, hasPlain := fs.Stat(staticContent, "index.html")
		_, hasGzip := fs.Stat(staticContent, "index.html.gz")
		if hasPlain == nil || hasGzip == nil {
			s.Mux.Handle("/", wrap(httpx.NewStaticHandler(staticContent)))
			return
		}
	}
	s.Mux.Handle("/", wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><head><meta charset="utf-8"><title>SingCtl Lite</title><script src="/assets/lite-notice.js"></script></head><body>SingCtl -lite 客户端精简构建未内嵌服务端 Web 管理静态资源，服务端请安装标准完整版。</body></html>`))
		case "/assets/lite-notice.js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			_, _ = w.Write([]byte("// singctl lite build: server web static bundle omitted\n"))
		default:
			http.NotFound(w, r)
		}
	})))
}

func wireSniffRemoteProvider(tracker *SniffTracker, fleetMgr *fleet.Manager) {
	if tracker == nil || fleetMgr == nil {
		return
	}
	tracker.SetRemoteProvider(&sniff.RemoteProvider{
		TelemetryAddr: telemetry.DefaultControllerAddr,
		Revision: func() uint64 {
			if fleetMgr.Store == nil {
				return 0
			}
			return fleetMgr.Store.Revision()
		},
		ListTargets: func() ([]sniff.RemoteTarget, error) {
			if fleetMgr.Store == nil {
				return nil, nil
			}
			nodes, err := fleetMgr.Store.List()
			if err != nil {
				return nil, err
			}
			out := make([]sniff.RemoteTarget, 0, len(nodes))
			for _, n := range nodes {
				out = append(out, sniff.RemoteTarget{
					ID: n.ID, Name: cmp.Or(n.Name, n.ID), Host: cmp.Or(n.Host, n.Domain),
					Enabled: n.Enabled, Online: n.Online,
				})
			}
			return out, nil
		},
		Exec: func(ctx context.Context, target sniff.RemoteTarget, script string) (string, int, error) {
			if fleetMgr.Store == nil {
				return "", 0, errors.New("fleet store unavailable")
			}
			node, ok, err := fleetMgr.Store.Get(target.ID)
			if err != nil || !ok {
				return "", 0, fmt.Errorf("fleet node %q not found", target.ID)
			}
			runner := fleetMgr.Runner
			if runner == nil && fleetMgr.Pool != nil {
				runner = fleetMgr.Pool.Run
			} else if runner == nil {
				runner = fleet.DefaultSSHRunner
			}
			return runner(ctx, node, script)
		},
	})
}

// SetDeps 按非零字段增量注入测试协作者（并发安全）。
func (s *Server) SetDeps(d Deps) {
	s.mu.Lock()
	if d.CmdRunner != nil {
		s.deps.CmdRunner = d.CmdRunner
	}
	if d.ServiceConfigPaths != nil {
		s.deps.ServiceConfigPaths = maps.Clone(d.ServiceConfigPaths)
	}
	if d.SingBoxBin != "" {
		s.deps.SingBoxBin = d.SingBoxBin
	}
	if d.ConfigLoader != nil {
		s.deps.ConfigLoader = d.ConfigLoader
	}
	if d.StatusProber != nil {
		s.deps.StatusProber = d.StatusProber
	}
	if d.HealScanner != nil {
		s.deps.HealScanner = d.HealScanner
	}
	if d.WarpApplyDeps != nil {
		s.deps.WarpApplyDeps = d.WarpApplyDeps
	}
	if d.WarpRotateIdentity != nil {
		s.deps.WarpRotateIdentity = d.WarpRotateIdentity
	}
	if d.SockTuneEnv != nil {
		s.deps.SockTuneEnv = d.SockTuneEnv
	}
	if d.CaddyAsyncRestartDelayForTest != nil {
		s.deps.CaddyAsyncRestartDelayForTest = d.CaddyAsyncRestartDelayForTest
	}
	if d.DerpDeps != nil {
		s.deps.DerpDeps = d.DerpDeps
		s.derp = nil
	}
	if d.ConnDeps != nil {
		s.deps.ConnDeps = d.ConnDeps
		if s.connCaches != nil && s.connCaches.localSnap != nil {
			s.connCaches.localSnap.Invalidate()
		}
	}
	if d.LocalAuthReader != nil {
		s.deps.LocalAuthReader = d.LocalAuthReader
	}
	s.mu.Unlock()
	if s.warp != nil {
		if d.WarpDaemonProbe != nil {
			s.warp.prober.DaemonProbe = d.WarpDaemonProbe
		}
		if d.WarpPortChecker != nil {
			s.warp.prober.PortChecker = d.WarpPortChecker
		}
		if d.WarpExitFetcher != nil {
			s.warp.prober.ExitFetcher = d.WarpExitFetcher
		}
		if d.WarpWatchdogDeps != nil {
			s.warp.watchdog.SetDeps(d.WarpWatchdogDeps)
		}
	}
}

func (s *Server) snapshotDeps() Deps {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.deps
}

func (s *Server) FleetManager() *fleet.Manager { return s.fleet }
func (s *Server) SubStore() *subhub.Store      { return s.subStore }
func (s *Server) SniffTracker() *SniffTracker  { return s.sniff }
func (s *Server) GeoResolver() *IPGeoResolver  { return s.geo }
func (s *Server) Limiter() *IPLimiter          { return s.limiter }
func (s *Server) AuditManager() *AuditManager  { return s.audit }
func (s *Server) CLIToken() string             { return s.cliToken }

// SeedStatusCaches 预置组件版本与证书健康快照缓存（供测试隔离外部子进程调用）。
func (s *Server) SeedStatusCaches(versions map[string]string, certs []CertHealth) {
	if s.caches == nil {
		return
	}
	if versions != nil {
		s.caches.versions.Set(maps.Clone(versions))
	}
	if certs != nil {
		s.caches.certs.Set(slices.Clone(certs))
	}
}

// SeedHealCache 预置安全自愈状态缓存与采集时间。
func (s *Server) SeedHealCache(rep *heal.StatusReport, fetchedAt time.Time) {
	if s.caches != nil && s.caches.heal != nil && rep != nil {
		s.caches.heal.set(rep, fetchedAt)
	}
}

// SeedWarpExitCache 预置本地 WARP 出口 IP 与地区缓存。
func (s *Server) SeedWarpExitCache(ip, loc string, at time.Time) {
	if s.warp != nil && s.warp.prober != nil {
		s.warp.prober.SetCachedExit(ip, loc, at)
	}
}

const serverWebCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

func applyServerWebBaseSecurityHeaders(w http.ResponseWriter) {
	httpx.ApplySecurityHeaders(w, serverWebCSP, false, false)
}

func applySecurityResponseHeaders(w http.ResponseWriter) {
	httpx.ApplySecurityHeaders(w, serverWebCSP, false, true)
}

func (s *Server) registerRoutes() {
	routes := []struct {
		pat string
		h   http.HandlerFunc
	}{
		{"GET /api/server/status", s.handle(s.handleStatus)},
		{"GET /api/server/nodes", s.handle(s.handleNodes)},
		{"GET /api/server/telemetry/snapshot", s.handle(s.handleTelemetrySnapshot)},
		{"GET /api/server/telemetry/stream", s.handleTelemetrySSE},
		{"POST /api/server/telemetry/enable", s.handle(s.handleEnableTelemetry)},
		{"GET /api/server/subscriptions", s.handle(s.handleSubscriptions)},
		{"POST /api/server/subscriptions/sources", handleBody(false, "", s.handleUpsertSubscriptionSource)},
		{"POST /api/server/subscriptions/sources/refresh", s.handleRefreshSubscriptionSources},
		{"DELETE /api/server/subscriptions/sources", handleBody(true, "", s.handleDeleteSubscriptionSource)},
		{"POST /api/server/subscriptions/rotate-key", s.handle(s.handleRotateSubscriptionKey)},
		{"GET /api/server/subscriptions/preview", s.handle(s.handlePreviewSubscription)},
		{"GET /api/server/subscriptions/audit", s.handle(s.handleListSubscriptionAccessLogs)},
		{"DELETE /api/server/subscriptions/audit", s.handle(s.handleClearSubscriptionAccessLogs)},
		{"GET /api/server/fleet", s.handle(s.handleFleetList)},
		{"POST /api/server/fleet/probe", handleBody(true, "", s.handleFleetProbe)},
		{"GET /api/server/fleet/defaults", s.handle(s.handleFleetDefaults)},
		{"POST /api/server/fleet/preview-bootstrap", handleBody(false, "", s.handleFleetPreviewBootstrap)},
		{"POST /api/server/fleet/nodes", handleBody(false, "", s.handleFleetUpsertNode)},
		{"DELETE /api/server/fleet/nodes", handleBody(true, "", s.handleFleetDeleteNode)},
		{"POST /api/server/fleet/action", handleBody(false, "无效的 JSON 请求", s.handleFleetAction)},
		{"POST /api/server/fleet/bootstrap", handleBody(false, "", s.handleFleetBootstrap)},
		{"POST /api/server/action", handleBody(false, "无效的 JSON 请求", s.handleAction)},
		{"POST /api/server/service/action", handleBody(false, "无效的 JSON 请求", s.handleServiceAction)},
		{"GET /api/server/service/check-update", s.handle(s.handleCheckServiceUpdate)},
		{"POST /api/server/service/upgrade", handleBody(false, "缺少升级目标服务名称", s.handleUpgradeService)},
		{"GET /api/server/service/logs", s.handle(s.handleServiceLogs)},
		{"GET /api/server/service/config", s.handle(s.handleServiceConfig)},
		{"PUT /api/server/service/config", handleBody(false, "无效的请求格式", s.handleUpdateServiceConfig)},
		{"GET /api/server/logs/stream", s.handleLogsSSE},
		{"GET /api/server/net/return", s.handle(s.handleNetReturn)},
		{"POST /api/server/net/return", s.handle(s.handleNetReturn)},
		{"POST /api/server/bbr", s.handle(s.handleEnableBBR)},
		{"GET /api/server/socket-tune", s.handle(s.handleGetSocketTune)},
		{"POST /api/server/socket-tune", s.handleApplySocketTune},
		{"GET /api/server/derp", s.handle(s.handleGetDerp)},
		{"PUT /api/server/derp", handleBody(false, "无效的 JSON 请求格式", s.handleUpdateDerp)},
		{"POST /api/server/derp/renew", handleBody(true, "", func(r *http.Request, _ struct{}) (any, error) { return s.handleRenewDerpCert(r) })},
		{"GET /api/server/warp/diagnose", s.handle(s.handleWarpDiagnose)},
		{"GET /api/server/warp/routing", s.handle(s.handleGetWarpRouting)},
		{"PUT /api/server/warp/routing", handleBody(false, "无效的 JSON 请求格式", s.handleUpdateWarpRouting)},
		{"POST /api/server/warp/quick-switch", handleBody(false, "请提供要切换的目标域名或 IP/CIDR", s.handleQuickSwitchWarp)},
		{"GET /api/server/warp/connections", s.handle(s.handleGetWarpConnections)},
		{"POST /api/server/warp/action", handleBody(false, "无效的 JSON 请求", s.handleWarpAction)},
		{"POST /api/server/path/regenerate", s.handle(s.handleRegeneratePath)},
		{"POST /api/server/mask-site/regenerate", s.handle(s.handleRegenerateMaskSite)},
		{"PUT /api/server/sni", handleBody(false, "SNI 域名不能为空", s.handleUpdateSNI)},
		{"PUT /api/server/cf-token", handleBody(false, "Cloudflare Token 不能为空", s.handleUpdateCFToken)},
		{"PUT /api/server/credentials", s.handleUpdateCredentials},
		{"POST /api/server/credentials/ack", handleBody(true, "", s.handleAckCredentials)},
		{"GET /api/server/session/url", s.handle(s.handleSessionURL)},
		{"GET /api/server/bans", s.handle(s.handleListBans)},
		{"POST /api/server/unban", handleBody(true, "", s.handleUnban)},
		{"GET /api/server/security/sniffers", s.handle(s.handleGetSniffers)},
		{"POST /api/server/security/block", handleBody(false, "请提供要封禁的 IP 地址或 /24 网段", s.handleBlockSniffer)},
		{"POST /api/server/security/unblock", handleBody(true, "", s.handleUnban)},
		{"GET /api/server/certs", s.handle(s.handleInspectCerts)},
		{"POST /api/server/backup/export", httpx.HandleBodyWithPrep(applySecurityResponseHeaders, 4096, false, "无效的请求格式", s.handleBackupExport)},
		{"POST /api/server/backup/restore", handleBody(false, "无效的请求或备份文件超过 4MB 上限", s.handleBackupRestore)},
		{"GET /api/server/audit-logs", s.handle(s.handleListAuditLogs)},
		{"GET /api/server/doctor", s.handle(s.handleDoctor)},
		{"GET /api/server/diagnose/unlock", s.handle(s.handleUnlockDiagnose)},
		{"GET /api/server/camouflage/defaults", s.handle(s.handleCamouflageDefaults)},
		{"POST /api/server/camouflage/probe", handleBody(true, "", s.handleCamouflageProbe)},
		{"GET /api/server/heal/status", s.handle(s.handleHealStatus)},
		{"POST /api/server/heal/run", handleBody(true, "", s.handleHealRun)},
		{"PUT /api/server/heal/policy", handleBody(false, "", s.handleHealPolicy)},
	}
	for _, rt := range routes {
		s.Mux.HandleFunc(rt.pat, s.guard(rt.h))
	}
	s.Mux.HandleFunc("POST /api/server/login", s.handleLogin)
	s.Mux.HandleFunc("POST /api/server/logout", s.handleLogout)
	s.registerConnectionRoutes()
}

func (s *Server) ListenAndServe() error { return s.ServeContext(context.Background()) }

func (s *Server) buildLifecycle(patrolCtx context.Context, cancelPatrol context.CancelFunc) *lifecycle.Group {
	g := lifecycle.NewGroup()
	var slowScanDone <-chan struct{}
	g.Add(
		lifecycle.FuncService{
			ServiceName: "persistence",
			OnClose: func() error {
				if s.audit != nil {
					s.audit.Flush()
				}
				if s.limiter != nil {
					s.limiter.Close()
				}
				if s.sniff != nil {
					s.sniff.Flush()
				}
				if s.geo != nil {
					s.geo.Flush()
				}
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "ssh-pool",
			OnClose: func() error {
				return s.fleet.Close()
			},
		},
		lifecycle.FuncService{
			ServiceName: "fleet-patrol",
			OnStart: func(context.Context) error {
				s.fleet.StartBackgroundPatrol(patrolCtx, fleet.DefaultPatrolInterval)
				return nil
			},
			OnClose: func() error {
				if cancelPatrol != nil {
					cancelPatrol()
				}
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "ssh-slowscan-patrol",
			OnStart: func(context.Context) error {
				slowScanDone = s.startSlowScanPatrol(patrolCtx, slowScanPatrolInterval)
				return nil
			},
			OnClose: func() error {
				if cancelPatrol != nil {
					cancelPatrol()
				}
				if slowScanDone != nil {
					select {
					case <-slowScanDone:
					case <-time.After(2 * time.Second):
					}
				}
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "warp-watchdog",
			OnStart: func(context.Context) error {
				s.warp.watchdog.Start(patrolCtx, deploy.DefaultWarpWatchdogInterval)
				return nil
			},
		},
		lifecycle.FuncService{
			ServiceName: "heal-boot-scan",
			OnPostStart: func(context.Context) error {
				tryRunSingleFlight(&s.caches.heal.refreshing, 45*time.Second, func(bgCtx context.Context) {
					s.runHealScanSync(bgCtx)
				})
				if s.caches != nil && s.caches.firewall != nil {
					go func() {
						fCtx, cancel := context.WithTimeout(patrolCtx, 2*time.Second)
						defer cancel()
						_, _ = s.caches.firewall.Get(fCtx)
					}()
				}
				if s.connCaches != nil && s.connCaches.localSnap != nil {
					go func() {
						cCtx, cancel := context.WithTimeout(patrolCtx, 2*time.Second)
						defer cancel()
						_, _ = s.connCaches.localSnap.Get(cCtx)
					}()
				}
				return nil
			},
		},
	)
	return g
}

// ServeContext 启动服务端 HTTP 面板与后台巡检编排组，并在 ctx 取消时优雅关闭及逆序刷盘。
func (s *Server) ServeContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(s.GetPassword()) == "" {
		return fmt.Errorf("服务端管理密码为空，拒绝启动。请在配置 web_admin.password 中设置密码")
	}
	ln, err := net.Listen("tcp", s.opts.Listen)
	if err != nil {
		return err
	}
	if s.opts.OnReady != nil {
		s.opts.OnReady(ln.Addr().String())
	}
	logger.Success("SingCtl 服务端管理面板已启动")
	logger.Info("  ➜  http://%s", ln.Addr().String())

	patrolCtx, cancelPatrol := context.WithCancel(ctx)
	lc := s.buildLifecycle(patrolCtx, cancelPatrol)
	if err := lc.Start(patrolCtx); err != nil {
		cancelPatrol()
		_ = ln.Close()
		return err
	}
	defer func() {
		cancelPatrol()
		_ = lc.Close()
	}()

	srv := &http.Server{Handler: s.Mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-ctx.Done():
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = srv.Shutdown(shutCtx)
			shutCancel()
		case <-serveDone:
		}
	}()

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *Server) invalidateStatusCaches() {
	if s.caches == nil {
		return
	}
	s.caches.serviceProbes.Invalidate()
	s.caches.versions.Invalidate()
	s.caches.certs.Invalidate()
	if s.caches.firewall != nil {
		s.caches.firewall.Invalidate()
	}
	if s.connCaches != nil && s.connCaches.localSnap != nil {
		s.connCaches.localSnap.Invalidate()
	}
}

func (s *Server) loadConfigSnapshot() (*config.Config, error) {
	if loader := s.snapshotDeps().ConfigLoader; loader != nil {
		return loader(s.opts.ConfigPath)
	}
	if s.cfgStore != nil {
		return s.cfgStore.LoadLatest()
	}
	return config.Load(s.opts.ConfigPath)
}

func (s *Server) readConfigOrNil() *config.Config {
	if cfg, err := s.loadConfigSnapshot(); err == nil && cfg != nil {
		return cfg
	}
	if s.cfgStore != nil && s.cfgStore.Revision() > 0 {
		return s.cfgStore.Get()
	}
	return nil
}

func (s *Server) requireConfig() (*config.Config, error) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil && s.cfgStore != nil && s.cfgStore.Revision() > 0 {
		return s.cfgStore.Get(), nil
	}
	if err != nil || cfg == nil {
		msg := "empty config"
		if err != nil {
			msg = err.Error()
		}
		return nil, httpx.Internal("加载配置失败: " + msg)
	}
	return cfg, nil
}

func (s *Server) loadMutableConfig() (*config.Config, error) {
	snap, err := s.loadConfigSnapshot()
	if err != nil || snap == nil {
		if err == nil {
			err = fmt.Errorf("empty config")
		}
		return nil, err
	}
	return snap.Clone(), nil
}

func (s *Server) saveConfig(cfg *config.Config) error {
	if err := config.Save(s.opts.ConfigPath, cfg); err != nil {
		return err
	}
	s.updateConfigCache(cfg)
	return nil
}

func (s *Server) updateConfigCache(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if s.cfgStore != nil && s.cfgStore.Get() != cfg {
		s.cfgStore.Set(cfg)
	}
	if s.caches != nil && s.caches.config != nil {
		s.caches.config.Set(cachedConfigBundle{cfg: cfg, subAdminURL: s.resolveSubstoreAdminURLFast(cfg)})
	}
}

// InvalidateConfigCache 主动失效配置 SWR 缓存与底层 config.Store 指纹。
func (s *Server) InvalidateConfigCache() {
	if s.caches != nil && s.caches.config != nil {
		s.caches.config.Invalidate()
	}
	if s.cfgStore != nil {
		s.cfgStore.Invalidate()
	}
}

func (s *Server) mutateConfig(saveErrPrefix string, fn func(cfg *config.Config) error) (*config.Config, error) {
	cfg, err := s.loadMutableConfig()
	if err != nil {
		return nil, httpx.Internal("加载配置失败")
	}
	if err := fn(cfg); err != nil {
		return nil, err
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal(cmp.Or(saveErrPrefix, "保存配置失败: ") + err.Error())
	}
	return cfg, nil
}

func (s *Server) activeCmdRunner() execx.Runner {
	if s != nil {
		return execx.Active(s.snapshotDeps().CmdRunner)
	}
	return execx.DefaultRunner{}
}

func (s *Server) serviceMgr() servicemgr.Manager {
	return servicemgr.NewSystemd(s.activeCmdRunner())
}

func (s *Server) resolveServiceConfigPath(service, fallback string) string {
	if s != nil {
		if paths := s.snapshotDeps().ServiceConfigPaths; paths != nil {
			if override := strings.TrimSpace(paths[service]); override != "" {
				return override
			}
		}
	}
	return fallback
}

func (s *Server) canRunSystemctl() bool {
	if s != nil && s.snapshotDeps().CmdRunner != nil {
		return true
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	applySecurityResponseHeaders(w)
	httpx.WriteJSON(w, status, v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	applySecurityResponseHeaders(w)
	httpx.WriteError(w, httpx.NewStatusError(status, msg, nil))
}

func (s *Server) handle(fn func(*http.Request) (any, error)) http.HandlerFunc {
	return httpx.HandleWithPrep(applySecurityResponseHeaders, fn)
}

func handleBody[Req any](allowEmpty bool, badReqMsg string, fn func(*http.Request, Req) (any, error)) http.HandlerFunc {
	return httpx.HandleBodyWithPrep(applySecurityResponseHeaders, httpx.DefaultMaxBodyBytes, allowEmpty, badReqMsg, fn)
}

func getRootDiskUsage() (usedStr, totalStr, pctStr string, ok bool) {
	ds, err := sysinfo.Statfs("/")
	if err != nil || ds.TotalBytes == 0 {
		return "", "", "", false
	}
	return sysinfo.FormatDiskBytes(ds.UsedBytes), sysinfo.FormatDiskBytes(ds.TotalBytes), fmt.Sprintf("%d%%", ds.UsedPercent), true
}

const (
	defaultPersistFastWait  = 25 * time.Millisecond
	defaultPersistFlushWait = 500 * time.Millisecond
)

func tryRunSingleFlight(flag *atomic.Bool, timeout time.Duration, fn func(context.Context)) {
	fsx.TrySingleFlight(flag, timeout, fn)
}

type asyncSnapshotWriter struct{ *fsx.AsyncSnapshotWriter }

func newAsyncSnapshotWriter(filePath string, writeFn func(string, []byte) error) *asyncSnapshotWriter {
	if writeFn == nil {
		writeFn = writeAtomicFile0600
	}
	return &asyncSnapshotWriter{AsyncSnapshotWriter: fsx.NewAsyncSnapshotWriter(filePath, writeFn)}
}

func writeAtomicFile0600(filePath string, data []byte) error {
	if strings.TrimSpace(filePath) == "" {
		return nil
	}
	return fsx.WriteAtomic0600(filePath, data)
}

// CleanupStaleServerWebTmpFiles 清理异常中断遗留的过期 .serverweb_*.tmp 临时文件。
func CleanupStaleServerWebTmpFiles(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".serverweb_*.tmp"))
	if err != nil {
		return
	}
	now := time.Now()
	for _, p := range matches {
		st, sErr := os.Stat(p)
		if sErr != nil || st.IsDir() {
			continue
		}
		if age := now.Sub(st.ModTime()); age > 2*time.Minute || (st.Size() == 0 && age > 10*time.Second) {
			_ = os.Remove(p)
		}
	}
}
