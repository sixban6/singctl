// 文件职责：提供多节点舰队管理、SubHub 订阅聚合与三层安全自愈中心 HTTP 控制接口。
package serverweb

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/heal"
	"singctl/internal/logger"
	"singctl/internal/subhub"
)

// ───────────────────────── Fleet ─────────────────────────

func buildFleetSummary(nodes []fleet.Node) map[string]any {
	online, totalSynced, scoreSum, scoredNodes, lastProbeAt := 0, 0, 0, 0, ""
	for _, n := range nodes {
		if n.Online {
			online++
		}
		totalSynced += n.SyncedNodes
		if n.DoctorScore > 0 {
			scoreSum += n.DoctorScore
			scoredNodes++
		}
		if n.LastProbeAt > lastProbeAt {
			lastProbeAt = n.LastProbeAt
		}
	}
	avgScore := 0
	if scoredNodes > 0 {
		avgScore = scoreSum / scoredNodes
	}
	return map[string]any{
		"total": len(nodes), "online": online, "totalSyncedEndpoints": totalSynced,
		"avgDoctorScore": avgScore, "lastProbeAt": lastProbeAt,
		"patrolIntervalSec": int(fleet.DefaultPatrolInterval.Seconds()),
	}
}

func (s *Server) handleFleetList(r *http.Request) (any, error) {
	if r.URL.Query().Get("probe") == "1" {
		_, _ = s.fleet.ProbeNodes(r.Context(), nil)
	}
	nodes, err := s.fleet.Store.ListPublic()
	if err != nil {
		return nil, httpx.Internal("读取节点舰队列表失败: " + err.Error())
	}
	return map[string]any{"nodes": nodes, "summary": buildFleetSummary(nodes)}, nil
}

func (s *Server) handleFleetDefaults(r *http.Request) (any, error) {
	return s.fleet.GetBootstrapDefaults(r.Context()), nil
}

func (s *Server) handleFleetProbe(r *http.Request, body struct {
	IDs []string `json:"ids"`
}) (any, error) {
	results, err := s.fleet.ProbeNodes(r.Context(), body.IDs)
	if err != nil {
		return nil, httpx.Internal("HTTPS 探活失败: " + err.Error())
	}
	nodes, _ := s.fleet.Store.ListPublic()
	return map[string]any{"results": results, "nodes": nodes, "summary": buildFleetSummary(nodes)}, nil
}

func (s *Server) handleFleetUpsertNode(r *http.Request, body struct {
	fleet.UpsertInput
	AutoSync bool `json:"autoSync"`
}) (any, error) {
	node, err := s.fleet.Store.Upsert(body.UpsertInput)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.recordAudit(r, fmt.Sprintf("保存舰队子节点 [%s (%s)]", node.Name, node.ID))
	var syncResult *fleet.NodeActionResult
	if body.AutoSync {
		res := s.fleet.SyncNode(r.Context(), node.ID)
		syncResult = &res
		if updated, exists, _ := s.fleet.Store.Get(node.ID); exists {
			node = updated
		}
	}
	msg := "子节点已保存"
	if syncResult != nil {
		if syncResult.Success {
			msg = syncResult.Message
		} else {
			msg = "子节点已保存，但首次连接同步未通过: " + syncResult.Message
		}
	}
	return map[string]any{"message": msg, "node": node.PublicView(), "syncResult": syncResult}, nil
}

func (s *Server) handleFleetPreviewBootstrap(r *http.Request, body fleet.BootstrapInput) (any, error) {
	plan, err := s.fleet.PreviewBootstrapNode(r.Context(), body)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	return plan, nil
}

func (s *Server) handleFleetDeleteNode(r *http.Request, body struct {
	ID      string `json:"id"`
	KeepDNS bool   `json:"keepDns"`
}) (any, error) {
	id := cmp.Or(strings.TrimSpace(r.URL.Query().Get("id")), strings.TrimSpace(body.ID))
	keepDNS := r.URL.Query().Get("keepDns") == "true" || r.URL.Query().Get("keep_dns") == "true" || body.KeepDNS
	if id == "" {
		return nil, httpx.BadRequest("缺少子节点代号 (id)")
	}
	dnsDeleted, err := s.fleet.RemoveNodeWithOptions(r.Context(), id, keepDNS)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	msg := "子节点及关联聚合节点已成功移除"
	if dnsDeleted {
		msg = "子节点、关联聚合节点及自动创建的 Cloudflare DNS 记录已同步清理"
	}
	s.recordAudit(r, fmt.Sprintf("移除舰队子节点 [%s] (DNS同步清理=%v)", id, dnsDeleted))
	return map[string]any{"message": msg, "dnsDeleted": dnsDeleted}, nil
}

func (s *Server) handleFleetAction(r *http.Request, body struct {
	Action string   `json:"action"`
	IDs    []string `json:"ids"`
}) (any, error) {
	action := strings.ToLower(strings.TrimSpace(body.Action))
	switch action {
	case "sync", "probe", "doctor", "reset", "update", "fw-sync":
	default:
		return nil, httpx.BadRequest("不支持的舰队操作: " + action)
	}
	results, err := s.fleet.RunAcross(r.Context(), action, body.IDs)
	if err != nil {
		return nil, httpx.Internal(err.Error())
	}
	okCount := 0
	for _, res := range results {
		if res.Success {
			okCount++
		}
	}
	s.recordAudit(r, fmt.Sprintf("执行舰队批量操作 [%s] (%d/%d 成功)", action, okCount, len(results)))
	return map[string]any{
		"message": fmt.Sprintf("舰队批量指令 [%s] 执行完成 (%d/%d 成功)", action, okCount, len(results)),
		"results": results,
	}, nil
}

func (s *Server) handleFleetBootstrap(r *http.Request, body fleet.BootstrapInput) (any, error) {
	res, err := s.fleet.BootstrapNode(r.Context(), body)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.recordAudit(r, fmt.Sprintf("自动化初始化并纳管新节点 [%s (%s)]", res.Name, res.ID))
	return map[string]any{"message": res.Message, "result": res}, nil
}

// ───────────────────────── Subscriptions ─────────────────────────

func (s *Server) handleSubscriptions(r *http.Request) (any, error) {
	cfg, err := s.requireConfig()
	if err != nil {
		return nil, err
	}
	hy2Link, vlessLink, hy2Port, vlessPort := deploy.InspectExistingShareLinks(cfg, s.opts.SingBoxConfigPath)
	sbt := deploy.NewSubstore(cfg, "")
	adminURL, _ := sbt.GetAdminURL()
	ssKey, err := s.subStore.GetKey()
	if err != nil || ssKey == "" {
		ssKey, _ = sbt.GetSubstoreKey()
	}
	if ssKey == "" {
		ssKey, _ = s.subStore.EnsureKey()
	}
	subDomain := cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain())
	rawSubURL := fmt.Sprintf("https://%s/download/collection/all", subDomain)
	if ssKey != "" {
		rawSubURL = fmt.Sprintf("https://%s/%s/download/collection/all", subDomain, ssKey)
	}
	if r.URL.Query().Get("refresh") == "1" {
		wCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		s.subStore.WarmupUncachedSources(wCtx)
		cancel()
	} else {
		tryRunSingleFlight(&s.caches.subWarmup, 15*time.Second, func(bgCtx context.Context) {
			s.subStore.WarmupUncachedSources(bgCtx)
		})
	}
	sources, err := s.subStore.ListSources()
	if err != nil || sources == nil {
		sources = []subhub.SourceItem{}
	}
	return map[string]any{
		"engine": "native-go", "substoreKey": ssKey, "substoreAdminUrl": adminURL, "subscriptionUrl": rawSubURL,
		"importLinks": map[string]string{
			"shadowrocket": "sub://" + base64.StdEncoding.EncodeToString([]byte(rawSubURL+"?target=Shadowrocket")),
			"clash":        "clash://install-config?url=" + url.QueryEscape(rawSubURL+"?target=ClashMeta"),
			"singbox":      "sing-box://import-remote-profile?url=" + url.QueryEscape(rawSubURL+"?target=Sing-Box"),
			"surge":        "surge:///install-config?url=" + url.QueryEscape(rawSubURL+"?target=Surge"),
			"loon":         "loon://import?url=" + url.QueryEscape(rawSubURL+"?target=Loon"),
		},
		"sources": sources,
		"nodes": map[string]any{
			"hy2":   map[string]any{"link": hy2Link, "domain": cfg.Server.GetNodeDomain(), "port": hy2Port},
			"vless": map[string]any{"link": vlessLink, "sni": cfg.Server.Sni, "port": vlessPort},
		},
	}, nil
}

func (s *Server) handleUpsertSubscriptionSource(r *http.Request, in subhub.SourceUpsertInput) (any, error) {
	item, err := s.subStore.UpsertSource(r.Context(), in)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.recordAudit(r, fmt.Sprintf("保存聚合订阅源 [%s (%s)]", item.DisplayName, item.Source))
	return map[string]any{"message": "订阅源已保存并实时加入聚合节点池", "source": item}, nil
}

func (s *Server) handleDeleteSubscriptionSource(r *http.Request, body struct {
	Name string `json:"name"`
}) (any, error) {
	name := cmp.Or(strings.TrimSpace(r.URL.Query().Get("name")), strings.TrimSpace(body.Name))
	if err := s.subStore.DeleteSource(name); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.recordAudit(r, fmt.Sprintf("删除聚合订阅源 [%s]", name))
	return map[string]string{"message": "订阅源已成功移除"}, nil
}

func (s *Server) handleRefreshSubscriptionSources(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" && r.Body != nil {
		body, ok := httpx.DecodeBody[struct {
			Name string `json:"name"`
		}](w, r, httpx.DefaultMaxBodyBytes, true, "", applySecurityResponseHeaders)
		if !ok {
			return
		}
		name = strings.TrimSpace(body.Name)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	sources, err := s.subStore.RefreshSources(ctx, name)
	if name != "" && err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "刷新远程订阅源失败: " + err.Error(), "sources": sources})
		return
	}
	if name != "" {
		s.recordAudit(r, fmt.Sprintf("手动刷新远程订阅源 [%s]", name))
	} else {
		s.recordAudit(r, "手动刷新全部远程订阅源")
	}
	msg, warnMsg := "远程订阅源已刷新并同步最新节点", ""
	if err != nil {
		warnMsg = err.Error()
		msg = "部分远程订阅源刷新存在告警: " + err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": msg, "warning": warnMsg, "sources": sources})
}

func (s *Server) handleRotateSubscriptionKey(r *http.Request) (any, error) {
	newKey, err := s.subStore.RotateKey()
	if err != nil {
		return nil, httpx.Internal("轮换订阅密钥失败: " + err.Error())
	}
	s.InvalidateConfigCache()
	cfg := s.readConfigOrNil()
	if cfg != nil {
		if err := deploy.SyncCaddyfile(cfg); err != nil {
			logger.Warn("轮换订阅密钥后同步 Caddyfile 警告: %v", err)
		}
	}
	newSubURL := ""
	if cfg != nil {
		if subDomain := cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain()); subDomain != "" {
			newSubURL = fmt.Sprintf("https://%s/%s/download/collection/all", subDomain, newKey)
		}
	}
	s.recordAudit(r, "轮换客户端聚合订阅访问密钥")
	return map[string]any{
		"message": "订阅访问密钥已成功轮换，旧订阅链接已立即失效", "substoreKey": newKey, "subscriptionUrl": newSubURL,
	}, nil
}

func (s *Server) handlePreviewSubscription(r *http.Request) (any, error) {
	qTarget := cmp.Or(strings.TrimSpace(r.URL.Query().Get("target")), "ClashMeta")
	bundle, err := s.subStore.ResolveCollection(r.Context(), "all")
	if err != nil {
		return nil, httpx.BadRequest("解析聚合节点池失败: " + err.Error())
	}
	renderOpts := subhub.RenderOptions{
		Target:   subhub.DetectTarget(qTarget, r.URL.Query().Get("raw"), ""),
		Platform: r.URL.Query().Get("platform"),
	}
	if cfg := s.readConfigOrNil(); cfg != nil {
		renderOpts.MirrorURL, renderOpts.UpMbps, renderOpts.DownMbps = cfg.GitHub.MirrorURL, cfg.Hy2.Up, cfg.Hy2.Down
		if subDomain := cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain()); subDomain != "" {
			if key, kErr := s.subStore.GetKey(); kErr == nil && key != "" {
				renderOpts.RequestURL = fmt.Sprintf("https://%s/%s/download/collection/all?target=%s", subDomain, key, qTarget)
			}
		}
	}
	res, err := subhub.RenderBundle(r.Context(), bundle, renderOpts)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	return map[string]any{
		"target": string(res.Format), "filename": res.Filename, "contentType": res.ContentType,
		"nodeCount": len(bundle.Nodes), "content": string(res.Body),
	}, nil
}

func (s *Server) handleListSubscriptionAccessLogs(_ *http.Request) (any, error) {
	logs, err := s.subStore.ListAccessLogs()
	if err != nil {
		return nil, httpx.Internal("读取订阅拉取审计失败: " + err.Error())
	}
	enriched := make([]subhub.AccessLogEntry, len(logs))
	for i, item := range logs {
		if s.geo != nil && item.IP != "" {
			if item.CountryCode != "" {
				s.geo.SeedCountry(item.IP, item.CountryCode)
			}
			geo := s.geo.Resolve(item.IP)
			item.Geo = cmp.Or(geo.Geo, item.Geo)
			item.Flag = cmp.Or(geo.Flag, item.Flag)
			item.CountryCode = cmp.Or(item.CountryCode, geo.CountryCode)
		} else if item.CountryCode != "" && item.Flag == "" {
			item.Flag = CountryCodeToFlag(item.CountryCode)
		}
		enriched[i] = item
	}
	bannedIPs := make([]string, 0)
	if s.limiter != nil {
		for ip := range s.limiter.ListBans() {
			bannedIPs = append(bannedIPs, ip)
		}
	}
	return map[string]any{
		"logs": enriched, "riskSummary": subhub.EvaluateAccessRisk(enriched), "bannedIps": bannedIPs,
	}, nil
}

func (s *Server) handleClearSubscriptionAccessLogs(r *http.Request) (any, error) {
	if err := s.subStore.ClearAccessLogs(); err != nil {
		return nil, httpx.Internal("清空订阅访问记录失败: " + err.Error())
	}
	s.recordAudit(r, "清空客户端订阅拉取审计日志")
	return map[string]string{"message": "订阅访问记录已清空"}, nil
}

// ───────────────────────── Heal ─────────────────────────

const healStatusCacheTTL = 3 * time.Minute

type healCacheState struct {
	cacheMu, scanMu sync.Mutex
	cached          *heal.StatusReport
	cachedAt        time.Time
	refreshing      atomic.Bool
}

func (h *healCacheState) set(rep *heal.StatusReport, at time.Time) {
	if h != nil && rep != nil {
		cp := *rep
		h.cacheMu.Lock()
		h.cached, h.cachedAt = &cp, at
		h.cacheMu.Unlock()
	}
}

func (s *Server) storeHealStatusCache(rep *heal.StatusReport) {
	if s.caches != nil && s.caches.heal != nil {
		s.caches.heal.set(rep, time.Now())
	}
}

func (s *Server) runHealScanSync(ctx context.Context) heal.StatusReport {
	s.caches.heal.scanMu.Lock()
	defer s.caches.heal.scanMu.Unlock()
	scanFn := s.snapshotDeps().HealScanner
	if scanFn == nil {
		scanFn = heal.Scan
	}
	rep := scanFn(ctx, s.opts.ConfigPath, s.opts.Version)
	s.storeHealStatusCache(&rep)
	return rep
}

func (s *Server) handleHealStatus(r *http.Request) (any, error) {
	force := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	if !force {
		s.caches.heal.cacheMu.Lock()
		if s.caches.heal.cached != nil {
			rep := *s.caches.heal.cached
			fresh := time.Since(s.caches.heal.cachedAt) < healStatusCacheTTL
			s.caches.heal.cacheMu.Unlock()
			if !fresh {
				tryRunSingleFlight(&s.caches.heal.refreshing, 45*time.Second, func(bgCtx context.Context) {
					s.runHealScanSync(bgCtx)
				})
			}
			return rep, nil
		}
		s.caches.heal.cacheMu.Unlock()
	}
	return s.runHealScanSync(r.Context()), nil
}

func (s *Server) handleHealPolicy(r *http.Request, body struct {
	AutoHealEnabled bool   `json:"autoHealEnabled"`
	Schedule        string `json:"schedule"`
	AutoReboot      bool   `json:"autoReboot"`
	ApplyToFleet    bool   `json:"applyToFleet"`
}) (any, error) {
	policy := heal.HealPolicy{
		AutoHealEnabled: body.AutoHealEnabled,
		Schedule:        cmp.Or(strings.TrimSpace(body.Schedule), heal.DefaultPolicy().Schedule),
		AutoReboot:      body.AutoReboot,
	}
	timerSt, err := heal.ApplyPolicy(s.opts.ConfigPath, policy)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	var fleetMsg string
	if body.ApplyToFleet && policy.AutoHealEnabled {
		if fRep, fErr := s.fleet.HealFleet(r.Context(), fleet.FleetHealOptions{
			CheckOnly: true, EnableTimers: true, Schedule: policy.Schedule,
		}); fErr == nil && fRep.TotalNodes > 0 {
			fleetMsg = fmt.Sprintf("（已同步下发定时策略至 %d 台舰队子节点）", fRep.TotalNodes)
		}
	}
	stateWord := "关闭"
	if policy.AutoHealEnabled {
		stateWord = "开启 (" + policy.Schedule + ")"
	}
	s.recordAudit(r, fmt.Sprintf("更新自动安全自愈策略: %s%s", stateWord, fleetMsg))
	rep := heal.Scan(r.Context(), s.opts.ConfigPath, s.opts.Version)
	rep.Timer = timerSt
	s.storeHealStatusCache(&rep)
	return map[string]any{"message": fmt.Sprintf("自动安全自愈守护已%s%s", stateWord, fleetMsg), "status": rep}, nil
}

func (s *Server) handleHealRun(r *http.Request, body struct {
	Scope        string   `json:"scope"`
	CheckOnly    bool     `json:"checkOnly"`
	AllowReboot  bool     `json:"allowReboot"`
	EnableTimers bool     `json:"enableTimers"`
	TargetIDs    []string `json:"targetIds"`
}) (any, error) {
	scope := cmp.Or(strings.ToLower(strings.TrimSpace(body.Scope)), "local")
	execCtx := r.Context()
	if !body.CheckOnly {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
		defer cancel()
	}
	if scope == "fleet" {
		fleetRep, err := s.fleet.HealFleet(execCtx, fleet.FleetHealOptions{
			CheckOnly: body.CheckOnly, AllowReboot: body.AllowReboot,
			EnableTimers: body.EnableTimers, TargetIDs: body.TargetIDs,
		})
		if err != nil {
			return nil, httpx.Internal("舰队安全自愈执行失败: " + err.Error())
		}
		localRes, _ := heal.Run(execCtx, heal.RunOptions{
			ConfigPath: s.opts.ConfigPath, CurrentSingctlVer: s.opts.Version,
			CheckOnly: body.CheckOnly, Trigger: "fleet", AsyncWebRestart: true,
		})
		s.storeHealStatusCache(&localRes.Status)
		if !body.CheckOnly {
			s.invalidateStatusCaches()
		}
		s.recordAudit(r, fmt.Sprintf("执行全舰队三层安全自愈 (子节点=%d, 滚动重启=%d, 熔断=%v)",
			fleetRep.TotalNodes, fleetRep.RebootedNodes, fleetRep.CircuitBreakerHit))
		msg := fmt.Sprintf("全舰队安全自愈完成：%d/%d 子节点健康，主控: %s",
			fleetRep.HealthyNodes, fleetRep.TotalNodes, localRes.Execution.Summary)
		if fleetRep.CircuitBreakerHit {
			msg = fleetRep.CircuitBreakerNote
		}
		return map[string]any{
			"message": msg, "scope": "fleet", "fleetReport": fleetRep,
			"execution": localRes.Execution, "status": localRes.Status,
		}, nil
	}
	res, err := heal.Run(r.Context(), heal.RunOptions{
		ConfigPath: s.opts.ConfigPath, CurrentSingctlVer: s.opts.Version,
		CheckOnly: body.CheckOnly, AllowReboot: body.AllowReboot, Trigger: "manual", AsyncWebRestart: true,
	})
	if err != nil {
		return nil, httpx.Conflict(err.Error())
	}
	s.storeHealStatusCache(&res.Status)
	if !body.CheckOnly {
		s.invalidateStatusCaches()
		s.recordAudit(r, "执行本机三层安全自愈: "+res.Execution.Summary)
	}
	return map[string]any{
		"message": res.Execution.Summary, "scope": "local", "execution": res.Execution, "status": res.Status,
	}, nil
}
