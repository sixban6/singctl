// 文件职责：提供服务端连接全景透视（代理隧道+宿主机Socket+统一封禁与白名单）、SSE实时推送及Ban-FIRST->ss-K管控API。
package serverweb

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/common/swrcache"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/firewall"
	"singctl/internal/fleet"
	"singctl/internal/netdiag"
	"singctl/internal/telemetry"
)

// ConnDeps 定义连接与封禁控制面可替换协作者依赖（测试注入零副作用）。
type ConnDeps struct {
	SocketProvider           netdiag.HostSocketProvider
	Terminator               netdiag.SocketTerminator
	ProxyFetcher             func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error)
	ProxyCloser              func(ctx context.Context, id string, filter *telemetry.CloseFilter) (int, int, error)
	BanApplyFn               func(ctx context.Context, target, ttl string, permanent bool) error
	UnbanApplyFn             func(ctx context.Context, target string, includeCustomForever bool) error
	WhitelistApplyFn         func(ctx context.Context, target string, add bool) error
	Fail2banSocketPath       string
	DisableDefaultSystemSync bool
}

const (
	connSnapshotTTL        = 2 * time.Second
	connSnapshotMaxWait    = 180 * time.Millisecond
	connSSEMinInterval     = 1500 * time.Millisecond
	maxActiveConnSSEClient = 8
)

type connCaches struct {
	localSnap *swrcache.Bounded[deploy.NodeConnectionsSnapshot]
	sseCount  atomic.Int32
	sseMu     sync.Mutex
	sseFrame  []byte
	sseAt     time.Time
}

func newConnCaches(s *Server) *connCaches {
	return &connCaches{
		localSnap: swrcache.NewBounded(connSnapshotTTL, connSnapshotMaxWait, func(ctx context.Context) (deploy.NodeConnectionsSnapshot, error) {
			return s.collectLocalConnectionsSnapshot(ctx, "all"), nil
		}),
	}
}

func (s *Server) registerConnectionRoutes() {
	routes := []struct {
		pat string
		h   http.HandlerFunc
	}{
		{"GET /api/server/connections/snapshot", s.handle(s.handleGetConnectionsSnapshot)},
		{"GET /api/server/connections/stream", s.handleConnectionsSSE},
		{"POST /api/server/connections/proxy/close", handleBody(false, "无效的断开请求格式", s.handleCloseProxyConnections)},
		{"POST /api/server/connections/host/kill", handleBody(false, "无效的连接终止请求格式", s.handleKillHostConnections)},
		{"POST /api/server/connections/ban", handleBody(false, "无效的封禁请求格式", s.handleBanConnectionTarget)},
		{"POST /api/server/connections/unban", handleBody(true, "", s.handleUnbanConnectionTarget)},
		{"POST /api/server/connections/whitelist", handleBody(false, "无效的白名单请求格式", s.handleAddWhitelistTarget)},
		{"DELETE /api/server/connections/whitelist", handleBody(false, "无效的白名单删除请求格式", s.handleRemoveWhitelistTarget)},
	}
	for _, rt := range routes {
		s.Mux.HandleFunc(rt.pat, s.guard(rt.h))
	}
}

func (s *Server) snapshotConnDeps() ConnDeps {
	d := s.snapshotDeps()
	if d.ConnDeps == nil {
		return ConnDeps{}
	}
	return *d.ConnDeps
}

func (s *Server) buildAntiLockoutCtx(r *http.Request, cfg *config.Config) firewall.AntiLockoutContext {
	var fleetHosts []string
	if s.fleet != nil && s.fleet.Store != nil {
		if nodes, err := s.fleet.Store.ListPublic(); err == nil {
			for _, n := range nodes {
				if h := strings.TrimSpace(n.Host); h != "" {
					fleetHosts = append(fleetHosts, h)
				}
			}
		}
	}
	var masters []string
	if fields := strings.Fields(strings.TrimSpace(os.Getenv("SSH_CONNECTION"))); len(fields) >= 1 {
		masters = append(masters, fields[0])
	}
	var adminIP string
	if r != nil {
		adminIP = s.getClientIPAndSeedGeo(r)
		if adminIP == "loopback-direct" {
			adminIP = "127.0.0.1"
		}
	}
	return firewall.AntiLockoutContext{
		AdminIP:   adminIP,
		MasterIPs: masters,
		FleetIPs:  fleetHosts,
		Config:    cfg,
	}
}

func (s *Server) collectLocalConnectionsSnapshot(ctx context.Context, view string) deploy.NodeConnectionsSnapshot {
	cd := s.snapshotConnDeps()
	cfg := s.readConfigOrNil()
	opts := deploy.LocalConnCLIOptions{
		ConfigPath:         s.opts.ConfigPath,
		SingBoxConfigPath:  s.opts.SingBoxConfigPath,
		Collector:          s.telemetry,
		SocketProvider:     cd.SocketProvider,
		Terminator:         cd.Terminator,
		ProxyFetcher:       cd.ProxyFetcher,
		Fail2banSocketPath: cd.Fail2banSocketPath,
		AntiLockCtx:        firewall.AntiLockoutContext{Config: cfg},
	}
	snap := deploy.BuildLocalNodeConnectionsSnapshot(ctx, view, opts)
	snap.Bans = s.mergeWebUIBans(snap.Bans)
	snap.KPI.ActiveBans = len(snap.Bans)
	if s.connCluster != nil {
		snap.Capabilities.RemoteRPC = len(s.connCluster.ListEnabledNodes()) > 0
	}
	return snap
}

func (s *Server) mergeWebUIBans(bans []deploy.UnifiedBanRecord) []deploy.UnifiedBanRecord {
	if s.limiter == nil {
		return bans
	}
	existing := make(map[string]int, len(bans))
	for i := range bans {
		existing[bans[i].Target] = i
	}
	for _, d := range s.limiter.ListBanDetails() {
		rem := max(int64(d.Remaining.Seconds()), 1)
		if idx, ok := existing[d.IP]; ok {
			if !slices.Contains(bans[idx].Sources, "webui:429") {
				bans[idx].Sources = append(bans[idx].Sources, "webui:429")
			}
			continue
		}
		isV6 := false
		if addr, err := netip.ParseAddr(strings.TrimSpace(d.IP)); err == nil {
			isV6 = addr.Is6()
		}
		bans = append(bans, deploy.UnifiedBanRecord{
			Target:     d.IP,
			Scope:      "webui_429",
			Sources:    []string{"webui:429"},
			ExpiresSec: rem,
			Reason:     cmp.Or(d.Reason, d.SourceLabel),
			IsIPv6:     isV6,
		})
	}
	return bans
}

func (s *Server) buildEnrichedConnectionPayload(ctx context.Context, nodeID, view string, forceRefresh bool) (map[string]any, error) {
	targetNode := cmp.Or(strings.TrimSpace(nodeID), "local")
	var snap deploy.NodeConnectionsSnapshot
	if targetNode == "local" {
		if forceRefresh || s.connCaches == nil {
			snap = s.collectLocalConnectionsSnapshot(ctx, view)
		} else if got, err := s.connCaches.localSnap.Get(ctx); err == nil {
			snap = got
		} else {
			snap = s.collectLocalConnectionsSnapshot(ctx, view)
		}
	} else {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队连接调度器未初始化")
		}
		if _, ok := s.connCluster.FindEnabledNode(targetNode); !ok {
			return nil, httpx.NotFound(fmt.Sprintf("未找到已启用的节点 %q", targetNode))
		}
		remoteSnap, err := s.connCluster.GetNodeSnapshot(ctx, targetNode, forceRefresh)
		if err != nil {
			return nil, httpx.BadRequest("获取子节点连接快照失败: " + err.Error())
		}
		snap = remoteSnap
	}

	geoMap := s.collectNonBlockingGeoMap(snap)
	fleetMeta := s.listConnectionFleetNodes()
	return map[string]any{
		"node":         targetNode,
		"capabilities": snap.Capabilities,
		"kpi":          snap.KPI,
		"proxy":        snap.Proxy,
		"host":         snap.Host,
		"bans":         snap.Bans,
		"whitelist":    snap.Whitelist,
		"fetchedAt":    snap.FetchedAt,
		"geoMap":       geoMap,
		"fleetNodes":   fleetMeta,
	}, nil
}

func (s *Server) collectNonBlockingGeoMap(snap deploy.NodeConnectionsSnapshot) map[string]IPGeoInfo {
	if s.geo == nil {
		return map[string]IPGeoInfo{}
	}
	seen := make(map[string]struct{}, 64)
	var ips []string
	addIP := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.Contains(trimmed, "/") {
			return
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			ips = append(ips, trimmed)
		}
	}
	for _, h := range snap.Host.Items {
		addIP(h.PeerIP)
	}
	for _, p := range snap.Proxy.Items {
		addIP(p.DestIP)
		addIP(p.SourceIP)
	}
	for _, b := range snap.Bans {
		addIP(b.Target)
	}
	if len(ips) == 0 {
		return map[string]IPGeoInfo{}
	}
	return s.geo.ResolveCachedOrEnqueue(ips)
}

func (s *Server) listConnectionFleetNodes() []map[string]any {
	if s.connCluster == nil {
		return []map[string]any{}
	}
	nodes := s.connCluster.ListEnabledNodes()
	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, map[string]any{
			"id":      n.ID,
			"name":    cmp.Or(n.Name, n.ID),
			"host":    n.Host,
			"online":  n.Online,
			"domain":  n.Domain,
			"fwDrift": n.FirewallDrifted,
		})
	}
	return out
}

func (s *Server) handleGetConnectionsSnapshot(r *http.Request) (any, error) {
	q := r.URL.Query()
	node := cmp.Or(strings.TrimSpace(q.Get("node")), "local")
	view := cmp.Or(strings.TrimSpace(q.Get("view")), "all")
	force := q.Get("refresh") == "1"
	payload, err := s.buildEnrichedConnectionPayload(r.Context(), node, view, force)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func (s *Server) handleConnectionsSSE(w http.ResponseWriter, r *http.Request) {
	if s.connCaches != nil && s.connCaches.sseCount.Add(1) > maxActiveConnSSEClient {
		s.connCaches.sseCount.Add(-1)
		writeJSONError(w, http.StatusTooManyRequests, "实时连接流并发已达上限，请稍后再试")
		return
	}
	if s.connCaches != nil {
		defer s.connCaches.sseCount.Add(-1)
	}
	flusher, ok := startServerSSE(w, true)
	if !ok {
		return
	}
	node := cmp.Or(strings.TrimSpace(r.URL.Query().Get("node")), "local")
	sendFrame := func() bool {
		s.markRequestClientTrusted(r)
		if node == "local" && s.connCaches != nil {
			s.connCaches.sseMu.Lock()
			raw := s.connCaches.sseFrame
			fresh := len(raw) > 0 && time.Since(s.connCaches.sseAt) < connSSEMinInterval
			if !fresh {
				if payload, err := s.buildEnrichedConnectionPayload(r.Context(), "local", "all", false); err == nil {
					if b, mErr := json.Marshal(payload); mErr == nil {
						raw = b
						s.connCaches.sseFrame, s.connCaches.sseAt = b, time.Now()
					}
				}
			}
			s.connCaches.sseMu.Unlock()
			if len(raw) == 0 {
				return false
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", raw); err != nil {
				return false
			}
			flusher.Flush()
			return true
		}
		payload, err := s.buildEnrichedConnectionPayload(r.Context(), node, "all", false)
		if err != nil {
			return false
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !sendFrame() {
		return
	}
	ticker := time.NewTicker(2500 * time.Millisecond)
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

func (s *Server) invalidateConnectionCaches(node string) {
	if s.connCaches != nil {
		if s.connCaches.localSnap != nil {
			s.connCaches.localSnap.Invalidate()
		}
		s.connCaches.sseMu.Lock()
		s.connCaches.sseFrame = nil
		s.connCaches.sseAt = time.Time{}
		s.connCaches.sseMu.Unlock()
	}
	if s.connCluster != nil {
		s.connCluster.InvalidateNode(node)
	}
	s.invalidateStatusCaches()
}

func (s *Server) handleCloseProxyConnections(r *http.Request, body struct {
	Node   string                 `json:"node"`
	ID     string                 `json:"id"`
	Filter *telemetry.CloseFilter `json:"filter"`
}) (any, error) {
	node := cmp.Or(strings.TrimSpace(body.Node), "local")
	filter := telemetry.CloseFilter{Mode: "id", ID: strings.TrimSpace(body.ID)}
	if body.Filter != nil {
		filter = *body.Filter
		if filter.Mode == "" {
			if filter.ID != "" {
				filter.Mode = "id"
			} else if len(filter.IDs) > 0 {
				filter.Mode = "ids"
			} else {
				filter.Mode = "filter"
			}
		}
	}
	if filter.Mode == "id" && filter.ID == "" && len(filter.IDs) == 0 {
		return nil, httpx.BadRequest("请提供要断开的连接 ID 或过滤条件")
	}
	if node != "local" {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队调度器不可用")
		}
		out, err := s.connCluster.ExecNodeAction(r.Context(), node, "close-proxy", filter)
		if err != nil {
			return nil, httpx.BadRequest("子节点断开代理连接失败: " + err.Error())
		}
		s.invalidateConnectionCaches(node)
		s.recordAudit(r, fmt.Sprintf("断开节点 [%s] 代理连接 [模式=%s]", node, filter.Mode))
		return decodeRemoteJSONOrMsg(out, "已发送代理连接断开指令"), nil
	}
	var closed, failed int
	var err error
	if cd := s.snapshotConnDeps(); cd.ProxyCloser != nil {
		var passFilter *telemetry.CloseFilter
		if filter.Mode != "id" || filter.ID == "" {
			cp := filter
			passFilter = &cp
		}
		closed, failed, err = cd.ProxyCloser(r.Context(), filter.ID, passFilter)
	} else {
		if s.telemetry == nil {
			return nil, httpx.Internal("遥测采集器未初始化")
		}
		closed, failed, err = s.telemetry.CloseConnections(r.Context(), filter)
	}
	if err != nil {
		return nil, httpx.BadRequest("断开代理连接失败: " + err.Error())
	}
	s.invalidateConnectionCaches("local")
	s.recordAudit(r, fmt.Sprintf("断开本机代理连接 [模式=%s, 成功=%d, 失败=%d]", filter.Mode, closed, failed))
	return map[string]any{"ok": true, "closed": closed, "failed": failed, "message": fmt.Sprintf("已断开 %d 条代理连接", closed)}, nil
}

func (s *Server) handleKillHostConnections(r *http.Request, body deploy.ConnKillHostReq) (any, error) {
	node := cmp.Or(strings.TrimSpace(body.Node), "local")
	peerIP := strings.TrimSpace(body.PeerIP)
	if peerIP == "" {
		return nil, httpx.BadRequest("peerIp 不能为空")
	}
	cfg := s.readConfigOrNil()
	guard := s.buildAntiLockoutCtx(r, cfg)
	permBan := body.AlsoBan != nil && body.AlsoBan.Enabled && strings.EqualFold(strings.TrimSpace(body.AlsoBan.TTL), "forever")
	if err := firewall.AntiLockoutCheck(peerIP, permBan, guard); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if node != "local" {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队调度器不可用")
		}
		out, err := s.connCluster.ExecNodeAction(r.Context(), node, "kill-host", body)
		if err != nil {
			return nil, httpx.BadRequest("远端终止主机连接失败: " + err.Error())
		}
		s.invalidateConnectionCaches(node)
		s.recordAudit(r, fmt.Sprintf("踢断节点 [%s] 主机会话 [%s]", node, peerIP))
		return decodeRemoteJSONOrMsg(out, "已终止远端主机连接"), nil
	}

	banned := false
	if body.AlsoBan != nil && body.AlsoBan.Enabled {
		ttl := cmp.Or(strings.TrimSpace(body.AlsoBan.TTL), "7d")
		if err := s.applyLocalBanWithConfig(r.Context(), peerIP, ttl, guard); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		banned = true
	}

	term := s.resolveTerminator()
	killed := 0
	if strings.EqualFold(strings.TrimSpace(body.Mode), "socket") {
		if err := term.KillSocket(r.Context(), netdiag.KillSocketSpec{
			Proto: body.Proto, LocalIP: body.LocalIP, LocalPort: body.LocalPort, PeerIP: peerIP, PeerPort: body.PeerPort,
		}); err != nil {
			return nil, httpx.BadRequest("终止 Socket 失败: " + err.Error())
		}
		killed = 1
	} else {
		cnt, err := term.KillPeer(r.Context(), peerIP)
		if err != nil {
			return nil, httpx.BadRequest("终止对端连接失败: " + err.Error())
		}
		killed = cnt
	}

	s.invalidateConnectionCaches("local")
	s.recordAudit(r, fmt.Sprintf("踢断本机主机连接 [%s] (强杀=%d, 同步拉黑=%v)", peerIP, killed, banned))
	resp := map[string]any{
		"ok":            true,
		"killedSockets": killed,
		"banned":        banned,
		"message":       fmt.Sprintf("已对 %s 执行终止操作", peerIP),
	}
	if strings.EqualFold(strings.TrimSpace(body.Proto), "udp") {
		resp["udpWarning"] = "UDP 为无连接协议，已同步写入拦截规则并清理句柄；若未配置 conntrack，零星报文可能需等待会话过期"
	}
	return resp, nil
}

func (s *Server) resolveTerminator() netdiag.SocketTerminator {
	if cd := s.snapshotConnDeps(); cd.Terminator != nil {
		return cd.Terminator
	}
	return netdiag.DefaultSocketTerminator()
}

func (s *Server) applyLocalBanWithConfig(ctx context.Context, rawTarget, ttl string, guard firewall.AntiLockoutContext) error {
	_, perm, err := firewall.ParseBanTTL(ttl)
	if err != nil {
		return err
	}
	if err := firewall.AntiLockoutCheck(rawTarget, perm, guard); err != nil {
		return err
	}
	norm, _, vErr := firewall.ValidateBanTarget(rawTarget, cmp.Or(strings.TrimSpace(ttl), "forever"), guard.AdminIP, guard.Config)
	if vErr != nil {
		return vErr
	}

	cd := s.snapshotConnDeps()
	fallbackApplied := false
	if cd.BanApplyFn != nil {
		if err := cd.BanApplyFn(ctx, norm, ttl, perm); err != nil {
			return err
		}
	} else if !cd.DisableDefaultSystemSync {
		res, err := firewall.AddBanWithTTL(ctx, norm, ttl, guard.AdminIP, guard.Config)
		if err != nil {
			return err
		}
		norm, fallbackApplied = res.Target, res.FallbackApplied
	}

	if perm && !fallbackApplied {
		updated, err := s.mutateConfig("保存永久封禁配置失败", func(cfg *config.Config) error {
			if !slices.Contains(cfg.Firewall.ExtraForeverBan, norm) {
				cfg.Firewall.ExtraForeverBan = append(cfg.Firewall.ExtraForeverBan, norm)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if cd.BanApplyFn == nil && !cd.DisableDefaultSystemSync {
			_ = firewall.SyncDiskRuleset(ctx, updated, guard.AdminIP)
		}
	}
	return nil
}

func (s *Server) handleBanConnectionTarget(r *http.Request, body struct {
	Node       string `json:"node"`
	Target     string `json:"target"`
	TTL        string `json:"ttl"`
	Scope      string `json:"scope"`
	KillActive bool   `json:"killActive"`
	Reason     string `json:"reason"`
}) (any, error) {
	ttl := cmp.Or(strings.TrimSpace(body.TTL), "7d")
	scope := cmp.Or(strings.TrimSpace(body.Scope), "local")
	node := cmp.Or(strings.TrimSpace(body.Node), "local")
	guard := s.buildAntiLockoutCtx(r, s.readConfigOrNil())

	if scope == "cluster" || node == "all" {
		if err := s.applyLocalBanWithConfig(r.Context(), body.Target, ttl, guard); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		killed := 0
		if body.KillActive {
			if addr, err := netip.ParseAddr(strings.TrimSpace(body.Target)); err == nil {
				killed, _ = s.resolveTerminator().KillPeer(r.Context(), addr.Unmap().String())
			}
		}
		var results []fleet.ConnClusterOpItem
		if s.connCluster != nil {
			results = s.connCluster.BroadcastAction(r.Context(), "ban", deploy.ConnBanReq{
				Target: body.Target, TTL: ttl, Scope: "local", KillActive: body.KillActive, Reason: body.Reason,
			})
		}
		s.invalidateConnectionCaches("all")
		s.recordAudit(r, fmt.Sprintf("全舰队封禁目标 [%s] (TTL=%s, 子节点=%d)", body.Target, ttl, len(results)))
		return map[string]any{"ok": true, "target": body.Target, "ttl": ttl, "killedSockets": killed, "results": results, "message": fmt.Sprintf("已对本机及 %d 台子节点下发封禁", len(results))}, nil
	}
	if node != "local" {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队调度器不可用")
		}
		out, err := s.connCluster.ExecNodeAction(r.Context(), node, "ban", deploy.ConnBanReq{
			Target: body.Target, TTL: ttl, KillActive: body.KillActive, Reason: body.Reason,
		})
		if err != nil {
			return nil, httpx.BadRequest("子节点封禁失败: " + err.Error())
		}
		s.invalidateConnectionCaches(node)
		s.recordAudit(r, fmt.Sprintf("封禁节点 [%s] 目标 [%s] (TTL=%s)", node, body.Target, ttl))
		return decodeRemoteJSONOrMsg(out, "远端封禁已生效"), nil
	}

	if err := s.applyLocalBanWithConfig(r.Context(), body.Target, ttl, guard); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	killed := 0
	if body.KillActive {
		if addr, err := netip.ParseAddr(strings.TrimSpace(body.Target)); err == nil {
			killed, _ = s.resolveTerminator().KillPeer(r.Context(), addr.Unmap().String())
		}
	}
	s.invalidateConnectionCaches("local")
	s.recordAudit(r, fmt.Sprintf("封禁目标 [%s] (TTL=%s, 踢断连接=%d)", body.Target, ttl, killed))
	return map[string]any{"ok": true, "target": body.Target, "ttl": ttl, "killedSockets": killed, "message": fmt.Sprintf("已封禁 %s (%s)", body.Target, ttl)}, nil
}

func (s *Server) applyLocalUnban(ctx context.Context, target, scope string, includeCustomForever bool) error {
	cd := s.snapshotConnDeps()
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return fmt.Errorf("解封目标不能为空")
	}
	if cd.UnbanApplyFn != nil {
		if err := cd.UnbanApplyFn(ctx, trimmed, includeCustomForever); err != nil {
			return err
		}
	} else if !cd.DisableDefaultSystemSync {
		if trimmed == "all" || trimmed == "*" {
			if err := firewall.ClearDynamicBansLive("all"); err != nil {
				return err
			}
			if firewall.IsFail2banSocketPresent(cd.Fail2banSocketPath) {
				_ = exec.CommandContext(ctx, "fail2ban-client", "unban", "--all").Run()
			}
			if includeCustomForever {
				if cfg := s.readConfigOrNil(); cfg != nil {
					for _, old := range cfg.Firewall.ExtraForeverBan {
						_ = firewall.RemoveBanLive(old, "forever")
					}
				}
			}
		} else {
			if err := firewall.RemoveBanLive(trimmed, scope); err != nil {
				return err
			}
			if firewall.IsFail2banSocketPresent(cd.Fail2banSocketPath) {
				_ = exec.CommandContext(ctx, "fail2ban-client", "unban", trimmed).Run()
			}
		}
	}

	if s.limiter != nil {
		if trimmed == "all" || trimmed == "*" {
			for _, d := range s.limiter.ListBanDetails() {
				s.limiter.Unban(d.IP)
			}
		} else {
			s.limiter.Unban(trimmed)
		}
	}
	if s.sniff != nil && !cd.DisableDefaultSystemSync && cd.UnbanApplyFn == nil {
		_, _, _ = s.sniff.UnblockTargetForNode(ctx, trimmed, "local")
	}

	if (trimmed == "all" || trimmed == "*") && !includeCustomForever {
		return nil
	}
	updated, err := s.mutateConfig("更新永久封禁配置失败", func(cfg *config.Config) error {
		if trimmed == "all" || trimmed == "*" {
			cfg.Firewall.ExtraForeverBan = nil
			return nil
		}
		cfg.Firewall.ExtraForeverBan = slices.DeleteFunc(cfg.Firewall.ExtraForeverBan, func(v string) bool {
			return strings.TrimSpace(v) == trimmed
		})
		return nil
	})
	if err == nil && cd.UnbanApplyFn == nil && !cd.DisableDefaultSystemSync {
		_ = firewall.SyncDiskRuleset(ctx, updated, "")
	}
	return err
}

func (s *Server) handleUnbanConnectionTarget(r *http.Request, body struct {
	Node                 string `json:"node"`
	Target               string `json:"target"`
	Scope                string `json:"scope"`
	IncludeCustomForever bool   `json:"includeCustomForever"`
}) (any, error) {
	target := cmp.Or(strings.TrimSpace(body.Target), "all")
	scope := strings.TrimSpace(body.Scope)
	node := cmp.Or(strings.TrimSpace(body.Node), "local")

	if scope == "cluster" || node == "all" {
		if err := s.applyLocalUnban(r.Context(), target, scope, body.IncludeCustomForever); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		var results []fleet.ConnClusterOpItem
		if s.connCluster != nil {
			results = s.connCluster.BroadcastAction(r.Context(), "unban", deploy.ConnUnbanReq{
				Target: target, Scope: scope, IncludeCustomForever: body.IncludeCustomForever,
			})
		}
		s.invalidateConnectionCaches("all")
		s.recordAudit(r, fmt.Sprintf("全舰队解除封禁 [%s] (子节点=%d)", target, len(results)))
		return map[string]any{"ok": true, "target": target, "results": results, "message": fmt.Sprintf("已对本机及 %d 台子节点执行解封", len(results))}, nil
	}
	if node != "local" {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队调度器不可用")
		}
		out, err := s.connCluster.ExecNodeAction(r.Context(), node, "unban", deploy.ConnUnbanReq{
			Target: target, Scope: scope, IncludeCustomForever: body.IncludeCustomForever,
		})
		if err != nil {
			return nil, httpx.BadRequest("子节点解封失败: " + err.Error())
		}
		s.invalidateConnectionCaches(node)
		s.recordAudit(r, fmt.Sprintf("解除节点 [%s] 封禁 [%s]", node, target))
		return decodeRemoteJSONOrMsg(out, "远端解封已生效"), nil
	}
	if err := s.applyLocalUnban(r.Context(), target, scope, body.IncludeCustomForever); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.invalidateConnectionCaches("local")
	s.recordAudit(r, fmt.Sprintf("解除本机封禁 [%s]", target))
	return map[string]any{"ok": true, "target": target, "message": fmt.Sprintf("已解除 %s 封禁", target)}, nil
}

func (s *Server) handleAddWhitelistTarget(r *http.Request, body deploy.ConnWhitelistReq) (any, error) {
	return s.handleWhitelistMutation(r, body, true)
}

func (s *Server) handleRemoveWhitelistTarget(r *http.Request, body deploy.ConnWhitelistReq) (any, error) {
	return s.handleWhitelistMutation(r, body, false)
}

func (s *Server) handleWhitelistMutation(r *http.Request, body deploy.ConnWhitelistReq, add bool) (any, error) {
	norm, isV6, err := firewall.ValidateWhitelistTarget(body.Target)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if !add && firewall.IsBuiltinWhitelist(norm) {
		return nil, httpx.BadRequest(fmt.Sprintf("禁止移除系统内置安全白名单 (%s)", norm))
	}
	scope := cmp.Or(strings.TrimSpace(body.Scope), "local")
	node := cmp.Or(strings.TrimSpace(r.URL.Query().Get("node")), "local")
	actionWord := "add"
	if !add {
		actionWord = "remove"
	}

	applyLocal := func() error {
		updated, mErr := s.mutateConfig("保存白名单配置失败", func(cfg *config.Config) error {
			if add {
				if !slices.Contains(cfg.Firewall.Whitelist, norm) {
					cfg.Firewall.Whitelist = append(cfg.Firewall.Whitelist, norm)
				}
			} else {
				cfg.Firewall.Whitelist = slices.DeleteFunc(cfg.Firewall.Whitelist, func(v string) bool {
					return strings.TrimSpace(v) == norm
				})
			}
			return nil
		})
		if mErr != nil {
			return mErr
		}
		cd := s.snapshotConnDeps()
		if cd.WhitelistApplyFn != nil {
			return cd.WhitelistApplyFn(r.Context(), norm, add)
		}
		if cd.DisableDefaultSystemSync {
			return nil
		}
		_, _ = firewall.SyncWhitelistElementLive(norm, isV6, add)
		_ = firewall.SyncDiskRuleset(r.Context(), updated, s.getClientIPAndSeedGeo(r))
		_, _ = firewall.SyncFail2banIfNeeded(r.Context(), updated)
		return nil
	}

	if scope == "cluster" || node == "all" {
		if err := applyLocal(); err != nil {
			return nil, httpx.Internal(err.Error())
		}
		var results []fleet.ConnClusterOpItem
		if s.connCluster != nil {
			results = s.connCluster.BroadcastAction(r.Context(), "whitelist", deploy.ConnWhitelistReq{Action: actionWord, Target: norm})
		}
		s.invalidateConnectionCaches("all")
		s.recordAudit(r, fmt.Sprintf("全舰队更新白名单 [%s: %s] (子节点=%d)", actionWord, norm, len(results)))
		return map[string]any{"ok": true, "target": norm, "added": add, "results": results, "message": fmt.Sprintf("全舰队白名单已更新 (%s)", norm)}, nil
	}
	if node != "local" {
		if s.connCluster == nil {
			return nil, httpx.Internal("舰队调度器不可用")
		}
		out, err := s.connCluster.ExecNodeAction(r.Context(), node, "whitelist", deploy.ConnWhitelistReq{Action: actionWord, Target: norm})
		if err != nil {
			return nil, httpx.BadRequest("子节点更新白名单失败: " + err.Error())
		}
		s.invalidateConnectionCaches(node)
		s.recordAudit(r, fmt.Sprintf("更新节点 [%s] 白名单 [%s: %s]", node, actionWord, norm))
		return decodeRemoteJSONOrMsg(out, "远端白名单已更新"), nil
	}
	if err := applyLocal(); err != nil {
		return nil, httpx.Internal(err.Error())
	}
	s.invalidateConnectionCaches("local")
	s.recordAudit(r, fmt.Sprintf("更新本机白名单 [%s: %s]", actionWord, norm))
	return map[string]any{"ok": true, "target": norm, "added": add, "message": fmt.Sprintf("白名单已更新 (%s)", norm)}, nil
}

func decodeRemoteJSONOrMsg(raw []byte, fallbackMsg string) map[string]any {
	var parsed map[string]any
	if len(raw) > 0 && json.Unmarshal(raw, &parsed) == nil && parsed != nil {
		if _, ok := parsed["message"]; !ok {
			parsed["message"] = fallbackMsg
		}
		return parsed
	}
	return map[string]any{"ok": true, "message": fallbackMsg}
}
