// 文件职责：承载服务端总览状态聚合、有界单飞缓存、实时遥测快照/SSE 与 Socket 缓冲调优接口。
package serverweb

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/common/socktune"
	"singctl/internal/common/swrcache"
	"singctl/internal/common/sysinfo"
	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/firewall"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/sniff"
	"singctl/internal/subhub"
	"singctl/internal/telemetry"
)

const (
	statusCmdTimeout              = 1200 * time.Millisecond
	statusSelectMaxWait           = 600 * time.Millisecond
	firewallQuickMaxWait          = 150 * time.Millisecond
	configSelectMaxWait           = 150 * time.Millisecond
	configCacheTTL                = 5 * time.Second
	serviceProbeCacheTTL          = 5 * time.Second
	serviceVersionCacheTTL        = 5 * time.Minute
	certProbeCacheTTL             = 3 * time.Minute
	rootDiskMetricsCacheTTL       = 15 * time.Second
	defaultCaddyAsyncRestartDelay = 600 * time.Millisecond
)

// ServiceProbeSnapshot 描述单个受管服务的运行状态、PID 与可读运行时长。
type ServiceProbeSnapshot struct {
	Running bool
	PID     string
	Uptime  string
}

type cachedConfigBundle struct {
	cfg         *config.Config
	subAdminURL string
}

type diskUsageSnapshot struct {
	used, total, percent string
	ok                   bool
}

type sseFrameCache struct {
	mu          sync.Mutex
	cachedAt    time.Time
	cachedFrame []byte
}

type statusCaches struct {
	config        *swrcache.Bounded[cachedConfigBundle]
	serviceProbes *swrcache.Bounded[map[string]ServiceProbeSnapshot]
	versions      *swrcache.Bounded[map[string]string]
	certs         *swrcache.Bounded[[]CertHealth]
	disk          *swrcache.Bounded[diskUsageSnapshot]
	firewall      *swrcache.Bounded[firewall.QuickStatus]
	heal          *healCacheState
	sse           *sseFrameCache
	subWarmup     atomic.Bool
}

func newStatusCaches(s *Server) *statusCaches {
	c := &statusCaches{heal: &healCacheState{}, sse: &sseFrameCache{}}
	c.config = swrcache.NewBounded(configCacheTTL, configSelectMaxWait, func(context.Context) (cachedConfigBundle, error) {
		if strings.TrimSpace(s.opts.ConfigPath) == "" {
			if s.cfgStore != nil && s.cfgStore.Revision() > 0 {
				cfg := s.cfgStore.Get()
				return cachedConfigBundle{cfg: cfg, subAdminURL: s.resolveSubstoreAdminURLFast(cfg)}, nil
			}
			return cachedConfigBundle{cfg: &config.Config{}}, nil
		}
		loaded, err := s.loadConfigSnapshot()
		if err != nil || loaded == nil {
			return cachedConfigBundle{}, cmp.Or(err, errors.New("empty config"))
		}
		if s.cfgStore != nil && s.cfgStore.Get() != loaded {
			s.cfgStore.Set(loaded)
		}
		return cachedConfigBundle{cfg: loaded, subAdminURL: s.resolveSubstoreAdminURLFast(loaded)}, nil
	})
	c.serviceProbes = swrcache.NewBounded(serviceProbeCacheTTL, statusSelectMaxWait, func(context.Context) (map[string]ServiceProbeSnapshot, error) {
		var probes map[string]ServiceProbeSnapshot
		if prober := s.snapshotDeps().StatusProber; prober != nil {
			probes = prober()
		} else {
			probes = s.probeSystemdServicesBatch("caddy", "sing-box", "singctl-sub", "wireproxy")
		}
		if len(probes) == 0 {
			return nil, errors.New("empty service probes")
		}
		return maps.Clone(probes), nil
	})
	c.versions = swrcache.NewBounded(serviceVersionCacheTTL, statusSelectMaxWait, func(context.Context) (map[string]string, error) {
		return collectInstalledComponentVersions(), nil
	})
	c.certs = swrcache.NewBounded(certProbeCacheTTL, 500*time.Millisecond, func(context.Context) ([]CertHealth, error) {
		return deploy.InspectServerCerts(s.readConfigOrNil()), nil
	})
	c.disk = swrcache.NewBounded(rootDiskMetricsCacheTTL, configSelectMaxWait, func(context.Context) (diskUsageSnapshot, error) {
		u, t, p, ok := getRootDiskUsage()
		if !ok {
			return diskUsageSnapshot{}, errors.New("root statfs unavailable")
		}
		return diskUsageSnapshot{used: u, total: t, percent: p, ok: true}, nil
	})
	c.firewall = swrcache.NewBounded(serviceProbeCacheTTL, firewallQuickMaxWait, func(ctx context.Context) (firewall.QuickStatus, error) {
		return firewall.InspectQuickStatusWith(ctx, s.serviceMgr()), nil
	})
	return c
}

func collectInstalledComponentVersions() map[string]string {
	var targets []component.Component
	for _, comp := range deploy.ServerRegistry().All() {
		if _, ok := comp.(component.Versioned); ok {
			targets = append(targets, comp)
		}
	}
	resCh := make(chan struct{ id, ver string }, len(targets))
	var wg sync.WaitGroup
	for _, comp := range targets {
		verComp, id := comp.(component.Versioned), comp.ID()
		wg.Go(func() {
			ch := make(chan string, 1)
			go func() { ch <- verComp.InstalledVersion() }()
			t := time.NewTimer(1500 * time.Millisecond)
			defer t.Stop()
			v := ""
			select {
			case v = <-ch:
			case <-t.C:
			}
			resCh <- struct{ id, ver string }{id, v}
		})
	}
	wg.Wait()
	close(resCh)
	res := make(map[string]string, len(targets))
	for e := range resCh {
		res[e.id] = e.ver
	}
	return res
}

func probeLoopbackTCP(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, cmp.Or(timeout, 100*time.Millisecond))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Server) resolveSubstoreAdminURLFast(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if u, err := deploy.NewSubstore(cfg, "").GetAdminURL(); err == nil {
		return u
	}
	return ""
}

func (s *Server) fallbackConfigBundle() cachedConfigBundle {
	if s.cfgStore != nil && s.cfgStore.Revision() > 0 {
		cfg := s.cfgStore.Get()
		return cachedConfigBundle{cfg: cfg, subAdminURL: s.resolveSubstoreAdminURLFast(cfg)}
	}
	return cachedConfigBundle{cfg: &config.Config{}}
}

func (s *Server) loadConfigBounded(maxWait time.Duration) (*config.Config, error) {
	bundle, err := s.caches.config.GetWithFallback(context.Background(), cmp.Or(maxWait, configSelectMaxWait), s.fallbackConfigBundle())
	if bundle.cfg == nil {
		return &config.Config{}, err
	}
	return bundle.cfg, nil
}

func (s *Server) getConfigSnapshot(maxWait time.Duration) (*config.Config, string) {
	bundle, _ := s.caches.config.GetWithFallback(context.Background(), cmp.Or(maxWait, configSelectMaxWait), s.fallbackConfigBundle())
	cfg := bundle.cfg
	if cfg == nil {
		cfg = &config.Config{}
	}
	return cfg, cmp.Or(bundle.subAdminURL, s.resolveSubstoreAdminURLFast(cfg))
}

func convertProbeMap(parsed map[string]servicemgr.UnitStatus) map[string]ServiceProbeSnapshot {
	out := make(map[string]ServiceProbeSnapshot, len(parsed))
	for unit, st := range parsed {
		uptime := ""
		if v := strings.TrimSpace(st.ActiveEnterTimestamp); v != "" && v != "n/a" {
			if t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", v); err == nil {
				uptime = time.Since(t).Round(time.Second).String()
			} else {
				uptime = v
			}
		}
		out[unit] = ServiceProbeSnapshot{Running: st.Running, PID: st.PID, Uptime: uptime}
	}
	return out
}

// ParseSystemdShowBatchOutput 解析 `systemctl show` 批量输出并转换为面板服务探针结构。
func ParseSystemdShowBatchOutput(raw string) map[string]ServiceProbeSnapshot {
	return convertProbeMap(servicemgr.ParseSystemdShowBatch(raw))
}

func (s *Server) probeSystemdServicesBatch(units ...string) map[string]ServiceProbeSnapshot {
	return convertProbeMap(servicemgr.NewSystemd(s.activeCmdRunner()).ShowUnitsBatch(context.Background(), statusCmdTimeout, units...))
}

func (s *Server) getCachedServiceProbes() map[string]ServiceProbeSnapshot {
	if probes, _ := s.caches.serviceProbes.GetWithFallback(context.Background(), statusSelectMaxWait, nil); len(probes) > 0 {
		return maps.Clone(probes)
	}
	return map[string]ServiceProbeSnapshot{
		"caddy":       {Running: probeLoopbackTCP("127.0.0.1:443", 80*time.Millisecond)},
		"sing-box":    {Running: probeLoopbackTCP(telemetry.DefaultControllerAddr, 80*time.Millisecond)},
		"singctl-sub": {Running: probeLoopbackTCP(subhub.DefaultListenAddr, 80*time.Millisecond)},
		"wireproxy":   {Running: probeLoopbackTCP("127.0.0.1:40000", 80*time.Millisecond)},
	}
}

func (s *Server) getCachedCerts() []CertHealth {
	certs, _ := s.caches.certs.GetWithFallback(context.Background(), 500*time.Millisecond, []CertHealth{})
	if certs == nil {
		return []CertHealth{}
	}
	return slices.Clone(certs)
}

func (s *Server) handleStatus(_ *http.Request) (any, error) {
	cfg, substoreAdminURL := s.getConfigSnapshot(configSelectMaxWait)
	subDomain := cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain())
	adminPath := cfg.Server.GetWebAdminPath()
	httpsURL := ""
	if subDomain != "" && adminPath != "" {
		httpsURL = fmt.Sprintf("https://%s%s/", subDomain, adminPath)
	}

	var probes map[string]ServiceProbeSnapshot
	var vers map[string]string
	var sysMetrics map[string]any
	var certs []CertHealth
	var fwStatus firewall.QuickStatus
	var wg sync.WaitGroup
	wg.Go(func() { probes = s.getCachedServiceProbes() })
	wg.Go(func() {
		vers, _ = s.caches.versions.GetWithFallback(context.Background(), statusSelectMaxWait, map[string]string{})
	})
	wg.Go(func() { sysMetrics = s.getSystemMetricsBounded() })
	wg.Go(func() { certs = s.getCachedCerts() })
	wg.Go(func() {
		if s.caches != nil && s.caches.firewall != nil {
			fwStatus, _ = s.caches.firewall.GetWithFallback(context.Background(), firewallQuickMaxWait, firewall.QuickStatus{})
		}
	})
	wg.Wait()

	caddyP, sbP, subP, warpP := probes["caddy"], probes["sing-box"], probes["singctl-sub"], probes["wireproxy"]
	status := map[string]any{
		"version":     s.opts.Version,
		"authEnabled": s.GetPassword() != "",
		"system":      sysMetrics,
		"admin": map[string]any{
			"username": s.GetUsername(), "path": adminPath, "httpsUrl": httpsURL, "port": cfg.Server.GetWebAdminPort(),
		},
		"services": map[string]any{
			"caddy":   map[string]any{"running": caddyP.Running, "version": vers["caddy"], "pid": caddyP.PID, "uptime": caddyP.Uptime},
			"singbox": map[string]any{"running": sbP.Running, "version": vers["singbox"], "pid": sbP.PID, "uptime": sbP.Uptime},
			"subhub":  map[string]any{"running": subP.Running || probeLoopbackTCP(subhub.DefaultListenAddr, 80*time.Millisecond), "version": vers["subhub"], "pid": subP.PID, "uptime": subP.Uptime, "engine": "native-go"},
			"warp":    map[string]any{"running": warpP.Running, "version": vers["warp"], "pid": warpP.PID, "socksPort": 40000},
			"derp":    s.derpManager().QuickSummary(context.Background(), cfg, probes["derper"].Running),
		},
		"config": map[string]any{
			"nodeDomain": cfg.Server.GetNodeDomain(), "substoreDomain": cfg.Server.GetSubstoreDomain(),
			"substoreAdminUrl": substoreAdminURL, "nodeTag": cfg.Server.NodeTag,
			"sni": cfg.Server.Sni, "hasCFToken": cfg.Server.CFDNSKey != "",
		},
		"certs":    certs,
		"firewall": fwStatus,
	}
	if s.audit != nil {
		status["auditLogs"] = s.buildEnrichedAuditLogs()
	}
	if s.pendingAck() && !config.IsHashedPassword(s.GetPassword()) {
		status["initialCredentials"] = map[string]any{
			"pending": true, "username": s.GetUsername(), "password": s.GetPassword(),
		}
	}
	return status, nil
}

func (s *Server) handleNodes(_ *http.Request) (any, error) {
	cfg, err := s.requireConfig()
	if err != nil {
		return nil, err
	}
	sbs, err := deploy.NewSingBoxServer(cfg)
	if err != nil {
		return nil, httpx.Internal("初始化服务端实例失败: " + err.Error())
	}
	_ = sbs.LoadExistingCredentials()
	adminURL, _ := deploy.NewSubstore(cfg, "").GetAdminURL()
	return map[string]any{
		"hy2":      map[string]any{"link": sbs.ShareLinkHy2, "port": sbs.Hy2Port(), "protocol": "hysteria2", "domain": cfg.Server.GetNodeDomain()},
		"vless":    map[string]any{"link": sbs.ShareLinkVless, "port": sbs.VlessPort(), "protocol": "vless", "sni": cfg.Server.Sni},
		"substore": map[string]any{"adminUrl": adminURL},
	}, nil
}

func (s *Server) getSystemMetricsBounded() map[string]any {
	m := map[string]any{"bbr": isBBREnabled(), "uptime": getSystemUptime()}
	if mi, err := sysinfo.ReadMemInfo(); err == nil && mi.TotalBytes > 0 {
		used := mi.TotalBytes - min(mi.AvailableBytes, mi.TotalBytes)
		m["memTotalMB"], m["memUsedMB"] = mi.TotalBytes/(1024*1024), used/(1024*1024)
		m["memUsagePercent"] = fmt.Sprintf("%.1f%%", float64(used)/float64(mi.TotalBytes)*100)
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(data)); len(f) >= 3 {
			m["loadAvg"], m["load1"], m["load5"], m["load15"] = fmt.Sprintf("%s, %s, %s", f[0], f[1], f[2]), f[0], f[1], f[2]
		}
	}
	m["socketTune"] = socktune.Inspect(socktune.ProfileServer, s.sockTuneEnv())
	if d, _ := s.caches.disk.GetWithFallback(context.Background(), configSelectMaxWait, diskUsageSnapshot{}); d.ok {
		m["diskUsed"], m["diskTotal"], m["diskPercent"] = d.used, d.total, d.percent
	}
	return m
}

func getSystemUptime() string {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return ""
	}
	if f := strings.Fields(string(data)); len(f) > 0 {
		secs, _ := strconv.ParseFloat(f[0], 64)
		return (time.Duration(secs) * time.Second).Round(time.Minute).String()
	}
	return ""
}

func checkServiceRunning(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), statusCmdTimeout)
	defer cancel()
	return servicemgr.NewSystemd(nil).IsActive(ctx, name)
}

func isBBREnabled() bool {
	data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	return err == nil && strings.Contains(strings.TrimSpace(string(data)), "bbr")
}

// EnrichedTelemetrySnapshot 在控制面边界组合底层遥测快照与嗅探态势摘要。
type EnrichedTelemetrySnapshot struct {
	telemetry.Snapshot
	Sniffing *sniff.Summary `json:"sniffing,omitempty"`
}

func (s *Server) markRequestClientTrusted(r *http.Request) {
	if s.sniff == nil {
		return
	}
	if ip := s.getClientIPAndSeedGeo(r); ip != "" && ip != "loopback-direct" {
		s.sniff.MarkTrustedClientIPs(ip)
	}
}

func (s *Server) collectEnrichedTelemetry(r *http.Request) EnrichedTelemetrySnapshot {
	snap := s.telemetry.Collect(r.Context())
	out := EnrichedTelemetrySnapshot{Snapshot: snap}
	if s.sniff != nil {
		s.markRequestClientTrusted(r)
		summary := s.sniff.Snapshot(r.Context(), snap.ActiveClientIPs...)
		out.Sniffing = &summary
	}
	return out
}

func (s *Server) handleTelemetrySnapshot(r *http.Request) (any, error) {
	return s.collectEnrichedTelemetry(r), nil
}

func startServerSSE(w http.ResponseWriter, noStore bool) (http.Flusher, bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return nil, false
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	if noStore {
		w.Header().Set("Cache-Control", "no-cache, no-store")
		w.Header().Set("X-Accel-Buffering", "no")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	return flusher, true
}

func (s *Server) handleTelemetrySSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := startServerSSE(w, true)
	if !ok {
		return
	}

	sendFrame := func() bool {
		s.markRequestClientTrusted(r)
		s.caches.sse.mu.Lock()
		raw := s.caches.sse.cachedFrame
		fresh := len(raw) > 0 && time.Since(s.caches.sse.cachedAt) < 900*time.Millisecond
		if !fresh {
			if b, err := json.Marshal(s.collectEnrichedTelemetry(r)); err == nil {
				raw = b
				s.caches.sse.cachedFrame, s.caches.sse.cachedAt = b, time.Now()
			} else {
				s.caches.sse.mu.Unlock()
				return false
			}
		}
		s.caches.sse.mu.Unlock()
		if _, err := fmt.Fprintf(w, "data: %s\n\n", raw); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !sendFrame() {
		return
	}
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !sendFrame() {
				return
			}
		}
	}
}

func (s *Server) handleEnableTelemetry(r *http.Request) (any, error) {
	changed, addr, _, err := telemetry.EnsureConfigTelemetry(s.opts.SingBoxConfigPath)
	if err != nil {
		return nil, httpx.Internal("启用实时流量遥测失败: " + err.Error())
	}
	if changed {
		if runErr := s.serviceMgr().Restart(context.Background(), "sing-box"); runErr != nil {
			return nil, httpx.Internal("已写入遥测配置，但重启 sing-box 失败: " + runErr.Error())
		}
		time.Sleep(350 * time.Millisecond)
	}
	s.recordAudit(r, fmt.Sprintf("启用 sing-box 本地回环流量遥测 (%s)", addr))
	return map[string]any{
		"message": "实时流量与分流遥测已无损开启（未变更任何节点密码与密钥）",
		"changed": changed, "snapshot": s.telemetry.Collect(r.Context()),
	}, nil
}

func (s *Server) sockTuneEnv() socktune.Env {
	if s != nil {
		if env := s.snapshotDeps().SockTuneEnv; env != nil {
			return *env
		}
	}
	return socktune.Env{}
}

func (s *Server) handleGetSocketTune(_ *http.Request) (any, error) {
	return socktune.Inspect(socktune.ProfileServer, s.sockTuneEnv()), nil
}

func (s *Server) handleApplySocketTune(w http.ResponseWriter, r *http.Request) {
	type reqBody struct {
		DefaultPreset string `json:"defaultPreset"`
		RmemMax       int    `json:"rmemMax"`
		WmemMax       int    `json:"wmemMax"`
		RmemDefault   int    `json:"rmemDefault"`
		WmemDefault   int    `json:"wmemDefault"`
		EnableBBR     *bool  `json:"enableBbr"`
		RestartCaddy  *bool  `json:"restartCaddy"`
	}
	body, ok := httpx.DecodeBody[reqBody](w, r, httpx.DefaultMaxBodyBytes, true, "Socket 缓冲调优请求格式无效", applySecurityResponseHeaders)
	if !ok {
		return
	}
	res, err := socktune.Apply(r.Context(), socktune.ProfileServer, socktune.ApplyRequest{
		DefaultPreset: body.DefaultPreset, RmemMax: body.RmemMax, WmemMax: body.WmemMax,
		RmemDefault: body.RmemDefault, WmemDefault: body.WmemDefault, EnableBBR: body.EnableBBR,
	}, s.sockTuneEnv())
	if err != nil {
		if errors.Is(err, socktune.ErrInvalidRequest) || errors.Is(err, socktune.ErrUnsupported) || errors.Is(err, socktune.ErrReadOnlyKernel) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
		} else {
			writeJSONError(w, http.StatusInternalServerError, "应用 Socket 缓冲优化失败: "+err.Error())
		}
		return
	}
	wantRestart := body.RestartCaddy == nil || *body.RestartCaddy
	asyncCaddy := wantRestart && (res.DefaultBufferChanged || (body.RestartCaddy != nil && *body.RestartCaddy))
	msg := "QUIC/UDP Socket 缓冲与 BBR/FQ 优化已成功写入并生效"
	if asyncCaddy {
		msg = "优化参数已立即生效，Caddy 将在 1 秒内平滑重载以更新 UDP 默认缓冲"
	}
	s.invalidateStatusCaches()
	s.recordAudit(r, fmt.Sprintf("优化服务端 QUIC/UDP Socket 缓冲 [%s]", strings.Join(res.Actions, "; ")))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": res.OK, "message": msg, "actions": res.Actions, "warnings": res.Warnings,
		"defaultBufferChanged": res.DefaultBufferChanged, "restartRecommended": res.RestartRecommended,
		"asyncCaddyRestart": asyncCaddy, "status": res.Status,
	})
	if asyncCaddy {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		delay := defaultCaddyAsyncRestartDelay
		if d := s.snapshotDeps().CaddyAsyncRestartDelayForTest; d != nil && *d > 0 {
			delay = *d
		}
		bgCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 25*time.Second)
		mgr := s.serviceMgr()
		go func() {
			defer cancel()
			t := time.NewTimer(delay)
			defer t.Stop()
			select {
			case <-bgCtx.Done():
				return
			case <-t.C:
			}
			if err := mgr.Restart(bgCtx, "caddy"); err != nil {
				logger.Warn("[SockTune] 异步重载 Caddy 失败: %v", err)
			}
			s.invalidateStatusCaches()
		}()
	}
}
