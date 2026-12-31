// 文件职责：提供局域网设备行为审计报告、单设备画像、AI 研判、双层拉黑/限速与快捷分流规则接口。
package webui

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/audit"
	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/singbox"
)

type AuditRateLimiter struct {
	mu      sync.Mutex
	windows map[string]*ipWindow
}

type ipWindow struct {
	count   int
	resetAt time.Time
}

func NewAuditRateLimiter() *AuditRateLimiter {
	return &AuditRateLimiter{windows: make(map[string]*ipWindow)}
}

func (l *AuditRateLimiter) Allow(r *http.Request, scope string, maxPerMin int) bool {
	if l == nil {
		return true
	}
	ua := strings.ToLower(strings.TrimSpace(r.Header.Get("User-Agent")))
	for _, bot := range []string{"sqlmap", "nikto", "masscan", "zgrab", "nmap", "nuclei", "dirbuster", "gobuster", "scrapy", "petalbot", "bytespider", "semrushbot", "ahrefsbot"} {
		if strings.Contains(ua, bot) {
			return false
		}
	}
	key := scope + "|" + httpx.RemoteHost(r)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.windows) > 512 {
		for k, v := range l.windows {
			if now.After(v.resetAt) {
				delete(l.windows, k)
			}
		}
	}
	if win, ok := l.windows[key]; ok && !now.After(win.resetAt) {
		win.count++
		return win.count <= maxPerMin
	}
	l.windows[key] = &ipWindow{count: 1, resetAt: now.Add(time.Minute)}
	return true
}

func (s *Server) auditGuardErr(r *http.Request, scope string, limit int, msg string) error {
	if s.auditLimiter.Allow(r, scope, limit) {
		return nil
	}
	return httpx.RateLimited(msg)
}

func (s *Server) collectDefaultAuditReport(ctx context.Context) (*audit.Report, error) {
	cfg := s.readConfigOrEmpty()
	return s.collectAuditReport(ctx, cfg, audit.CollectOptions{Limit: -1, SortBy: "active"}), nil
}

func (s *Server) makeProfileOverviewLoader(rng audit.DeviceProfileRange) func(context.Context) (*audit.HouseProfileOverview, error) {
	return func(ctx context.Context) (*audit.HouseProfileOverview, error) {
		cfg := s.readConfigOrEmpty()
		return s.buildHouseOverview(ctx, cfg, rng), nil
	}
}

func (s *Server) invalidateAuditCache() {
	if s.auditCache != nil {
		s.auditCache.Invalidate()
	}
	for _, cache := range s.profileOverviewCaches {
		if cache != nil {
			cache.Invalidate()
		}
	}
}

func (s *Server) activeAppCatalogStore() *audit.AppCatalogStore {
	if s.opts.AppCatalogStoreForTest != nil {
		return s.opts.AppCatalogStoreForTest
	}
	return audit.DefaultAppCatalogStore()
}

func (s *Server) activeAuditCollector(cfg *config.Config) *audit.Collector {
	s.auditColMu.Lock()
	defer s.auditColMu.Unlock()
	if s.auditCollector == nil {
		s.auditCollector = audit.NewCollector(cfg)
	}
	return s.auditCollector
}

func (s *Server) newAuditEnforcer(cfg *config.Config) *audit.Enforcer {
	enforcer := audit.NewEnforcer(cfg, s.opts.ConfigPath)
	if strings.TrimSpace(s.opts.SingBoxConfigPath) != "" || strings.TrimSpace(s.opts.SingBoxWorkConfigPath) != "" || strings.TrimSpace(s.opts.AdGuardConfigPath) != "" {
		enforcer.SetStoragePaths(s.opts.SingBoxConfigPath, s.opts.SingBoxWorkConfigPath, s.opts.AdGuardConfigPath)
	}
	return enforcer
}

func (s *Server) handleAuditGet(w http.ResponseWriter, r *http.Request) {
	if err := s.auditGuardErr(r, "read", 180, "请求过于频繁或触发反爬虫保护，请稍后再试"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	cfg, q := s.readConfigOrEmpty(), r.URL.Query()
	exportFormat := strings.ToLower(strings.TrimSpace(q.Get("format")))
	limit := -1
	if exportFormat == "" {
		if n, err := strconv.Atoi(strings.TrimSpace(q.Get("limit"))); err == nil && n > 0 {
			limit = n
		}
	}
	opts := audit.CollectOptions{
		DeviceFilter: strings.TrimSpace(q.Get("device")),
		OnlySuspect:  q.Get("suspicious") == "1" || q.Get("suspicious") == "true",
		EnableAI:     q.Get("ai") == "1" || q.Get("ai") == "true" || exportFormat != "",
		CallerIP:     httpx.RemoteHost(r), Limit: limit,
		SortBy:  strings.ToLower(strings.TrimSpace(q.Get("sort"))),
		SortAsc: strings.EqualFold(strings.TrimSpace(q.Get("dir")), "asc"),
	}
	var rep *audit.Report
	isDefQuery := q.Get("fresh") != "1" && exportFormat == "" && opts.DeviceFilter == "" && !opts.OnlySuspect && !opts.EnableAI && opts.Limit == -1 && !opts.SortAsc && (opts.SortBy == "" || opts.SortBy == "active")
	if s.auditCache != nil && isDefQuery {
		if cached, err := s.auditCache.Get(r.Context()); err == nil && cached != nil {
			rep = cached
		}
	}
	if rep == nil {
		rep = s.collectAuditReport(r.Context(), cfg, opts)
	}
	ts := time.Now().Format("20060102-150405")
	switch exportFormat {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="singctl-audit-`+ts+`.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = rep.WriteCSV(w)
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="singctl-audit-`+ts+`.json"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	default:
		httpx.WriteJSON(w, http.StatusOK, rep)
	}
}

func (s *Server) finishAuditMutation(res any) (any, error) {
	s.invalidateConfigStore()
	s.invalidateIOSCache()
	_ = daemon.NotifyReload()
	return res, nil
}

func (s *Server) auditWritePrep(r *http.Request) error {
	return s.auditGuardErr(r, "write", 120, "操作过于频繁，请稍后再试")
}

func (s *Server) runAuditEnforce(useSnap bool, fn func(*audit.Enforcer) (any, error)) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	var cfg *config.Config
	if useSnap {
		snap, err := s.loadConfigSnapshot()
		if err != nil || snap == nil {
			return nil, httpx.BadRequest("加载配置文件失败")
		}
		cfg = snap.Clone()
	} else {
		cfg = s.loadMutableConfig()
	}
	res, err := fn(s.newAuditEnforcer(cfg))
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	return s.finishAuditMutation(res)
}

func (s *Server) handleAuditBlock(r *http.Request, req struct {
	Target   string `json:"target"`
	SourceIP string `json:"sourceIp"`
	Reason   string `json:"reason"`
}) (any, error) {
	if strings.TrimSpace(req.Target) == "" {
		return nil, httpx.BadRequest("target 不能为空")
	}
	return s.runAuditEnforce(false, func(e *audit.Enforcer) (any, error) {
		return e.Block(r.Context(), req.Target, req.SourceIP, req.Reason)
	})
}

func (s *Server) handleAuditBlockBatch(r *http.Request, req struct {
	Items []audit.BlockBatchItem `json:"items"`
}) (any, error) {
	if len(req.Items) == 0 {
		return nil, httpx.BadRequest("items 不能为空")
	}
	if len(req.Items) > 100 {
		return nil, httpx.BadRequest("单次批量拉黑最多支持 100 条目标")
	}
	return s.runAuditEnforce(false, func(e *audit.Enforcer) (any, error) { return e.BlockBatch(r.Context(), req.Items) })
}

func (s *Server) handleAuditUnblock(r *http.Request, req struct {
	Target   string `json:"target"`
	SourceIP string `json:"sourceIp"`
}) (any, error) {
	if strings.TrimSpace(req.Target) == "" {
		return nil, httpx.BadRequest("target 不能为空")
	}
	return s.runAuditEnforce(true, func(e *audit.Enforcer) (any, error) { return e.Unblock(r.Context(), req.Target, req.SourceIP) })
}

func (s *Server) handleAuditPCDNBlock(r *http.Request, req struct {
	Enabled bool `json:"enabled"`
}) (any, error) {
	return s.runAuditEnforce(false, func(e *audit.Enforcer) (any, error) {
		res, err := e.SetPCDNBlock(r.Context(), req.Enabled)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ok": true, "pcdnBlockEnabled": req.Enabled, "target": res.Target,
			"configSaved": res.ConfigSaved, "singboxSynced": res.SingBoxSynced,
			"killedConnections": res.KilledConnections, "message": res.Message,
		}, nil
	})
}

func (s *Server) handleAuditWhitelist(r *http.Request, req struct {
	Action string `json:"action"`
	Target string `json:"target"`
}) (any, error) {
	if strings.TrimSpace(req.Target) == "" {
		return nil, httpx.BadRequest("target 不能为空")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	oldManaged := singbox.EffectiveAdBlockWhitelist(cfg)
	enforcer := audit.NewEnforcer(cfg, s.opts.ConfigPath)
	var normalized, msgPrefix string
	var err error
	var allow bool
	switch strings.ToLower(cmp.Or(strings.TrimSpace(req.Action), "add")) {
	case "add":
		normalized, err = enforcer.WhitelistAdd(req.Target)
		allow, msgPrefix = true, "已将 "+normalized+" 加入审计信任白名单 (自动豁免告警)"
	case "remove", "delete", "rm":
		normalized, err = enforcer.WhitelistRemove(req.Target)
		allow, msgPrefix = false, "已将 "+normalized+" 移出审计信任白名单"
	default:
		return nil, httpx.BadRequest("不支持的 action 参数 (支持 add / remove)")
	}
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.invalidateConfigStore()
	if dom, valid := singbox.NormalizeWhitelistDomain(normalized); valid {
		if eng := s.newDNSRegistry(cfg).ActiveEngine(); eng != nil && eng.IsInstalled() {
			if wErr := eng.SetWhitelist(r.Context(), dom, allow); wErr != nil {
				logger.Warn("[Audit] 同步审计白名单至本地 DNS 引擎失败 (%s): %v", dom, wErr)
			}
		}
		if sErr := s.syncSingBoxAdBlockWhitelist(r.Context(), oldManaged, singbox.EffectiveAdBlockWhitelist(cfg)); sErr != nil {
			logger.Warn("[Audit] 热同步审计白名单至 sing-box 失败 (%s): %v", dom, sErr)
		}
		_ = daemon.NotifyReload()
	}
	return map[string]any{"ok": true, "target": normalized, "whitelist": cfg.Audit.Whitelist, "message": msgPrefix}, nil
}

type auditAIConfigPayload struct {
	BaseURL         string `json:"baseUrl"`
	APIKey          string `json:"apiKey"`
	Model           string `json:"model"`
	SuggestedLANURL string `json:"suggestedLanUrl,omitempty"`
}

func (s *Server) handleAuditAIConfigGet(r *http.Request) (any, error) {
	cfg := s.readConfigOrEmpty()
	suggested := "http://127.0.0.1:3425/v1"
	if ip := net.ParseIP(httpx.RemoteHost(r)); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
		suggested = "http://" + net.JoinHostPort(ip.String(), "3425") + "/v1"
	}
	return auditAIConfigPayload{
		BaseURL: strings.TrimSpace(cfg.Audit.AI.Endpoint), APIKey: strings.TrimSpace(cfg.Audit.AI.APIKey),
		Model: cmp.Or(strings.TrimSpace(cfg.Audit.AI.Model), "antigravity/gemini-3.8-flash"), SuggestedLANURL: suggested,
	}, nil
}

func (s *Server) handleAuditAIConfigPost(_ *http.Request, req auditAIConfigPayload) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	cfg.Audit.AI.Endpoint = strings.TrimSpace(req.BaseURL)
	cfg.Audit.AI.APIKey = strings.TrimSpace(req.APIKey)
	cfg.Audit.AI.Model = cmp.Or(strings.TrimSpace(req.Model), "antigravity/gemini-3.8-flash")
	cfg.Audit.AI.Enabled = cfg.Audit.AI.Endpoint != "" || cfg.Audit.AI.APIKey != ""
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存 AI 网关配置失败: " + err.Error())
	}
	return map[string]any{"ok": true, "message": "AI 网关配置已保存生效", "model": cfg.Audit.AI.Model}, nil
}

func (s *Server) handleAuditAIModelsPost(r *http.Request) (any, error) {
	if err := s.auditWritePrep(r); err != nil {
		return nil, err
	}
	var req struct {
		BaseURL string `json:"baseUrl"`
		APIKey  string `json:"apiKey"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	cfg := s.readConfigOrEmpty()
	baseURL, apiKey := strings.TrimSpace(req.BaseURL), strings.TrimSpace(req.APIKey)
	if apiKey == "" && (baseURL == "" || baseURL == strings.TrimSpace(cfg.Audit.AI.Endpoint)) {
		apiKey = strings.TrimSpace(cfg.Audit.AI.APIKey)
	}
	models, resolvedURL, fetchErr := audit.NewAdvisor(config.AuditAIConfig{Enabled: true, Endpoint: baseURL, APIKey: apiKey}).FetchAvailableModels(r.Context(), httpx.RemoteHost(r))
	if fetchErr != nil || len(models) == 0 {
		errMsg := "未能自动获取模型列表，请手动填写模型名称"
		if fetchErr != nil {
			errMsg = fetchErr.Error()
		}
		return map[string]any{"ok": false, "models": []string{}, "error": errMsg}, nil
	}
	return map[string]any{"ok": true, "models": models, "resolvedUrl": resolvedURL}, nil
}

func (s *Server) handleAuditAIReviewPost(r *http.Request, req struct {
	Flows []audit.FlowRecord `json:"flows"`
	Force bool               `json:"force,omitempty"`
}) (any, error) {
	results, usedRemote := audit.NewAdvisor(s.readConfigOrEmpty().Audit.AI).ReviewFlowBatch(r.Context(), req.Flows, httpx.RemoteHost(r), req.Force)
	s.invalidateAuditCache()
	return map[string]any{"ok": true, "usedRemote": usedRemote, "results": results}, nil
}

func (s *Server) handleAuditCloseConnections(r *http.Request, req audit.CloseConnectionsRequest) (any, error) {
	if !req.All && len(req.ConnIDs) == 0 && strings.TrimSpace(req.Target) == "" {
		return nil, httpx.BadRequest("请指定要断开的连接 ID、目标域名或 all=true")
	}
	res, err := s.closeAuditConnections(r.Context(), nil, req)
	if err != nil {
		return nil, httpx.BadGateway("断开活跃连接失败: " + err.Error())
	}
	s.invalidateAuditCache()
	msg := "已触发断开所有活跃连接，后续请求将重新选路"
	if !res.All {
		if res.Closed > 0 {
			msg = "已断开 " + strconv.Itoa(res.Closed) + " 条活跃连接"
		} else {
			msg = "相关连接已自然结束或关闭"
		}
	}
	return map[string]any{"ok": true, "closed": res.Closed, "all": res.All, "message": msg}, nil
}

func (s *Server) handleAuditThrottle(r *http.Request, req struct {
	Target   string `json:"target"`
	Port     int    `json:"port"`
	RateKBps int    `json:"rateKbps"`
	Comment  string `json:"comment"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	normTarget, _, err := audit.NormalizeThrottleTarget(cfg, req.Target, req.Port)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	action, msg := "throttled", ""
	if req.RateKBps <= 0 {
		action = "removed"
		removed := audit.RemoveThrottleRule(cfg, normTarget, req.Port) || (req.Port > 0 && audit.RemoveThrottleRule(cfg, normTarget, 0))
		if removed {
			msg = "已解除 " + normTarget + " 的上行限速"
		} else {
			msg = normTarget + " 当前未启用上行限速"
		}
	} else {
		rule, err := audit.UpsertThrottleRule(cfg, config.AuditThrottleRule{Target: normTarget, Port: req.Port, RateKBps: req.RateKBps, Comment: strings.TrimSpace(req.Comment)})
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		portSuffix := ""
		if rule.Port > 0 {
			portSuffix = ":" + strconv.Itoa(rule.Port)
		}
		msg = "已设置 " + rule.Target + portSuffix + " 上行限速 " + strconv.Itoa(rule.RateKBps) + " KB/s（不断网）"
	}
	if strings.TrimSpace(s.opts.ConfigPath) != "" {
		if saveErr := s.saveConfig(cfg); saveErr != nil {
			return nil, httpx.Internal("保存配置失败: " + saveErr.Error())
		}
	}
	applyRes := audit.ApplyThrottleRules(r.Context(), cfg)
	if applyRes.Message != "" {
		msg += "；" + applyRes.Message
	}
	_ = daemon.NotifyReload()
	return map[string]any{
		"ok": true, "action": action, "target": normTarget, "port": req.Port,
		"rateKbps": req.RateKBps, "throttles": cfg.Audit.Throttles, "applyResult": applyRes, "message": msg,
	}, nil
}

func (s *Server) handleAuditDeviceAccess(r *http.Request, req struct {
	DeviceIP      string `json:"deviceIp"`
	AllowOverseas *bool  `json:"allowOverseas"`
}) (any, error) {
	if req.AllowOverseas == nil {
		return nil, httpx.BadRequest("请求参数无效：缺少 deviceIp 或 allowOverseas 布尔开关")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	res, err := s.newAuditEnforcer(cfg).SetDeviceOverseasAccess(r.Context(), req.DeviceIP, *req.AllowOverseas)
	if err != nil {
		if res != nil && res.ConfigSaved && s.cfgStore != nil {
			s.cfgStore.Set(cfg)
		} else {
			s.invalidateConfigStore()
		}
		return nil, httpx.BadRequest(err.Error())
	}
	if s.cfgStore != nil {
		s.cfgStore.Set(cfg)
	}
	s.invalidateAuditCache()
	s.notifyAuditConfigReload(r.Context())
	s.invalidateIOSCache()
	_ = daemon.NotifyReload()
	return res, nil
}

func parseProfileRange(raw string) audit.DeviceProfileRange {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(audit.ProfileRangeToday):
		return audit.ProfileRangeToday
	case string(audit.ProfileRangeYesterday):
		return audit.ProfileRangeYesterday
	case string(audit.ProfileRange7d):
		return audit.ProfileRange7d
	case string(audit.ProfileRange14d):
		return audit.ProfileRange14d
	case string(audit.ProfileRange30d):
		return audit.ProfileRange30d
	case string(audit.ProfileRange90d):
		return audit.ProfileRange90d
	default:
		return audit.ProfileRange24h
	}
}

func (s *Server) handleAuditDeviceProfileGet(r *http.Request) (any, error) {
	if err := s.auditGuardErr(r, "read", 180, "请求过于频繁或触发反爬虫保护，请稍后再试"); err != nil {
		return nil, err
	}
	q := r.URL.Query()
	rawIP := strings.TrimSpace(q.Get("ip"))
	if net.ParseIP(rawIP) == nil {
		return nil, httpx.BadRequest("请提供有效的局域网设备 IP (?ip=...)")
	}
	cfg := s.readConfigOrEmpty()
	return s.buildDeviceProfile(r.Context(), cfg, rawIP, parseProfileRange(q.Get("range"))), nil
}

func (s *Server) handleAuditDeviceProfileDelete(r *http.Request, req struct {
	DeviceIP string `json:"deviceIp"`
}) (any, error) {
	rawIP := strings.TrimSpace(req.DeviceIP)
	if net.ParseIP(rawIP) == nil {
		return nil, httpx.BadRequest("请提供有效的局域网设备 IP")
	}
	cfg := s.readConfigOrEmpty()
	cleared := s.clearDeviceProfile(r.Context(), cfg, rawIP)
	s.invalidateAuditCache()
	msg := "该设备暂无历史画像记录"
	if cleared {
		msg = "已清除该设备的画像与全部历史归档记录"
	}
	return map[string]any{"ok": true, "cleared": cleared, "deviceIp": rawIP, "message": msg}, nil
}

func (s *Server) handleAuditDeviceProfileAIPost(r *http.Request, req struct {
	DeviceIP string `json:"deviceIp"`
	Range    string `json:"range,omitempty"`
	Force    bool   `json:"force,omitempty"`
}) (any, error) {
	rawIP := strings.TrimSpace(req.DeviceIP)
	if net.ParseIP(rawIP) == nil {
		return nil, httpx.BadRequest("请提供有效的局域网设备 IP")
	}
	cfg := s.readConfigOrEmpty()
	prof := s.buildDeviceProfile(r.Context(), cfg, rawIP, parseProfileRange(req.Range))
	return audit.NewAdvisor(cfg.Audit.AI).SummarizeDeviceProfileWithOptions(r.Context(), prof, httpx.RemoteHost(r), req.Force), nil
}

func (s *Server) handleAuditProfilesOverviewGet(r *http.Request) (any, error) {
	if err := s.auditGuardErr(r, "read", 180, "请求过于频繁或触发反爬虫保护，请稍后再试"); err != nil {
		return nil, err
	}
	q := r.URL.Query()
	rng := parseProfileRange(q.Get("range"))
	if q.Get("fresh") != "1" {
		if cache := s.profileOverviewCaches[rng]; cache != nil {
			if cached, err := cache.Get(r.Context()); err == nil && cached != nil {
				return cached, nil
			}
		}
	}
	cfg := s.readConfigOrEmpty()
	return s.buildHouseOverview(r.Context(), cfg, rng), nil
}

func (s *Server) handleAuditProfileMergePost(r *http.Request, req struct {
	PrimaryIP string `json:"primaryIp"`
	AliasIP   string `json:"aliasIp"`
}) (any, error) {
	cfg := s.readConfigOrEmpty()
	if err := s.mergeDeviceIdentities(r.Context(), cfg, req.PrimaryIP, req.AliasIP); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.invalidateAuditCache()
	policySummary := s.syncDriftPoliciesAfterAction(r.Context())
	msg := "已合并两台设备的行为画像与历史趋势"
	if policySummary != "" {
		msg += "；" + policySummary
	}
	return map[string]any{
		"ok":            true,
		"primaryIp":     strings.TrimSpace(req.PrimaryIP),
		"aliasIp":       strings.TrimSpace(req.AliasIP),
		"policySummary": policySummary,
		"message":       msg,
	}, nil
}

func (s *Server) handleAuditProfileSplitPost(r *http.Request, req struct {
	IPA string `json:"ipA"`
	IPB string `json:"ipB,omitempty"`
}) (any, error) {
	addrA, errA := netip.ParseAddr(strings.TrimSpace(req.IPA))
	if errA != nil || !addrA.Unmap().Is4() {
		return nil, httpx.BadRequest("请提供有效的局域网 IPv4 地址 (ipA)")
	}
	if b := strings.TrimSpace(req.IPB); b != "" {
		addrB, errB := netip.ParseAddr(b)
		if errB != nil || !addrB.Unmap().Is4() {
			return nil, httpx.BadRequest("请提供有效的局域网 IPv4 地址 (ipB)")
		}
	}
	cfg := s.readConfigOrEmpty()
	ok := s.splitDeviceIdentities(r.Context(), cfg, req.IPA, req.IPB)
	s.invalidateAuditCache()
	policySummary := s.syncDriftPoliciesAfterAction(r.Context())
	msg := "已拆开设备关联并加入防重复合并保护"
	if policySummary != "" {
		msg += "；" + policySummary
	}
	return map[string]any{"ok": ok, "policySummary": policySummary, "message": msg}, nil
}

func (s *Server) handleAuditProfileMergeConfigPost(r *http.Request, req struct {
	Enabled         bool  `json:"enabled"`
	AutoThreshold   int   `json:"autoThreshold"`
	PolicyFollow    *bool `json:"policyFollow,omitempty"`
	PolicyThreshold *int  `json:"policyThreshold,omitempty"`
}) (any, error) {
	if req.AutoThreshold != 0 && (req.AutoThreshold < config.MinProfileMergeThreshold || req.AutoThreshold > config.MaxProfileMergeThreshold) {
		return nil, httpx.BadRequest(fmt.Sprintf("自动合并置信度阈值需在 %d%% ~ %d%% 之间", config.MinProfileMergeThreshold, config.MaxProfileMergeThreshold))
	}
	if req.PolicyThreshold != nil && *req.PolicyThreshold != 0 && (*req.PolicyThreshold < config.MinProfilePolicyThreshold || *req.PolicyThreshold > config.MaxProfilePolicyThreshold) {
		return nil, httpx.BadRequest(fmt.Sprintf("策略自动跟随置信度门槛需在 %d%% ~ %d%% 之间", config.MinProfilePolicyThreshold, config.MaxProfilePolicyThreshold))
	}
	cfg := s.readConfigOrEmpty().Clone()
	cfg.Audit.ProfileMerge.SetEnabled(req.Enabled)
	cfg.Audit.ProfileMerge.AutoThreshold = req.AutoThreshold
	if req.PolicyFollow != nil {
		cfg.Audit.ProfileMerge.SetPolicyFollow(*req.PolicyFollow)
	}
	if req.PolicyThreshold != nil {
		cfg.Audit.ProfileMerge.PolicyThreshold = *req.PolicyThreshold
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, err
	}
	s.invalidateAuditCache()
	policySummary := s.syncDriftPoliciesAfterAction(r.Context())
	msg := "跨 IP 自动合并策略已更新"
	if policySummary != "" {
		msg += "；" + policySummary
	}
	return map[string]any{
		"ok":              true,
		"enabled":         cfg.Audit.ProfileMerge.IsEnabled(),
		"autoThreshold":   cfg.Audit.ProfileMerge.EffectiveAutoThreshold(),
		"policyFollow":    cfg.Audit.ProfileMerge.IsPolicyFollowEnabled(),
		"policyThreshold": cfg.Audit.ProfileMerge.EffectivePolicyThreshold(),
		"policySummary":   policySummary,
		"message":         msg,
	}, nil
}

func (s *Server) handleAuditAppCatalogGet(r *http.Request) (any, error) {
	if err := s.auditGuardErr(r, "read", 180, "请求过于频繁或触发反爬虫保护，请稍后再试"); err != nil {
		return nil, err
	}
	return s.activeAppCatalogStore().ExportCatalogView(), nil
}

func (s *Server) handleAuditAppCatalogPost(r *http.Request, req audit.AppCatalogUpsertRequest) (any, error) {
	res, err := s.activeAppCatalogStore().UpsertOverrideItem(req)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	cfg := s.readConfigOrEmpty()
	s.reclassifyProfiles(r.Context(), cfg)
	s.invalidateAuditCache()
	return res, nil
}

func (s *Server) handleAuditAppCatalogDelete(r *http.Request, req struct {
	Name   string `json:"name"`
	Suffix string `json:"suffix,omitempty"`
}) (any, error) {
	res, err := s.activeAppCatalogStore().RemoveOverrideItem(req.Name, req.Suffix)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	cfg := s.readConfigOrEmpty()
	s.reclassifyProfiles(r.Context(), cfg)
	s.invalidateAuditCache()
	return res, nil
}

var (
	tsRouteCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	tsRouteULA6  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func validateRouteRuleSafety(rule config.TrafficCustomRule) error {
	if audit.IsProtectedBootstrapDomain(rule.Target) {
		return errors.New("受核心防断网基础设施保护，禁止修改此域名出口")
	}
	if rule.MatchType == config.TrafficMatchIPCIDR {
		pfx, err := netip.ParsePrefix(rule.Target)
		if err != nil {
			return errors.New("无效的 IP/CIDR 目标")
		}
		addr := pfx.Addr().Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || tsRouteCGNAT.Overlaps(pfx) || tsRouteULA6.Overlaps(pfx) {
			return errors.New("禁止对内网、环回、组网隧道或保留地址段覆盖分流出口")
		}
		for _, protIP := range audit.ProtectedBootstrapIPs {
			if pAddr, pErr := netip.ParseAddr(protIP); pErr == nil && pfx.Contains(pAddr.Unmap()) {
				return errors.New("受核心引导 DNS 基础设施保护，禁止修改 " + protIP + " 出口")
			}
		}
	}
	return nil
}

func (s *Server) validateRouteOutboundAgainstLiveSB(outbound string) (string, error) {
	rawSBBytes, sbErr := os.ReadFile(s.sbConfigPath())
	rawSB := string(rawSBBytes)
	if sbErr != nil || strings.TrimSpace(rawSB) == "" {
		return outbound, nil
	}
	groups, directTag := singbox.InspectClientRoutingOutbounds(rawSB)
	if strings.EqualFold(outbound, config.TrafficOutboundDirect) || (directTag != "" && strings.EqualFold(outbound, directTag)) {
		return config.TrafficOutboundDirect, nil
	}
	for _, g := range groups {
		if g.Tag == outbound {
			return outbound, nil
		}
	}
	return "", errors.New("当前 sing-box 配置中不存在策略组: " + outbound)
}

func (s *Server) closeSwitchedConnections(ctx context.Context, cfg *config.Config, target, matchType, sourceIP, connTarget string, closeFlag *bool) int {
	if closeFlag != nil && !*closeFlag {
		return 0
	}
	matchSuffix, closedTotal := matchType == config.TrafficMatchDomainSuffix, 0
	if res, err := s.closeAuditConnections(ctx, cfg, audit.CloseConnectionsRequest{Target: target, MatchSuffix: matchSuffix, DeviceIP: sourceIP}); err == nil {
		closedTotal += res.Closed
	}
	ct := strings.TrimSpace(connTarget)
	if ct != "" && !strings.EqualFold(ct, target) && !(matchSuffix && strings.HasSuffix(strings.ToLower(strings.TrimSuffix(ct, ".")), "."+strings.ToLower(target))) {
		if res2, err := s.closeAuditConnections(ctx, cfg, audit.CloseConnectionsRequest{Target: ct, DeviceIP: sourceIP}); err == nil {
			closedTotal += res2.Closed
		}
	}
	return closedTotal
}

type routeRuleTxTarget struct {
	target, matchType, sourceIP string
	changed                     bool
}

func (s *Server) finishRouteRuleTx(ctx context.Context, saveErrPrefix string, liveGuard bool, connTarget string, closeFlag *bool, mutate func(*config.Config) (routeRuleTxTarget, error)) (cfg *config.Config, res routeRuleTxTarget, applied bool, closedCount int, liveJSON string, err error) {
	var prevRules []config.TrafficCustomRule
	cfg, err = s.updateConfigTx(configTxOptions{
		InvalidateIOS: true, SaveErrPrefix: saveErrPrefix,
		LiveApply: func(cfg *config.Config) error {
			if liveGuard && !res.changed {
				rawSBBytes, _ := os.ReadFile(s.sbConfigPath())
				liveJSON = string(rawSBBytes)
				return nil
			}
			var applyErr error
			applied, liveJSON, applyErr = s.compileAndApplyTrafficRouting(ctx, prevRules, cfg)
			return applyErr
		},
	}, func(cfg *config.Config) error {
		prevRules = slices.Clone(cfg.TrafficRouting.Rules)
		var mErr error
		if res, mErr = mutate(cfg); mErr != nil {
			return mErr
		}
		cfg.TrafficRouting = cfg.TrafficRouting.Normalized()
		return nil
	})
	if err != nil {
		return
	}
	if res.changed {
		closedCount = s.closeSwitchedConnections(ctx, cfg, res.target, res.matchType, res.sourceIP, connTarget, closeFlag)
		s.invalidateAuditCache()
		_ = daemon.NotifyReload()
	}
	return
}

func (s *Server) handleAuditRouteRuleUpsert(r *http.Request, req struct {
	Target           string `json:"target"`
	MatchType        string `json:"matchType,omitempty"`
	Outbound         string `json:"outbound"`
	SourceIP         string `json:"sourceIp,omitempty"`
	Note             string `json:"note,omitempty"`
	ConnTarget       string `json:"connTarget,omitempty"`
	CloseConnections *bool  `json:"closeConnections,omitempty"`
}) (any, error) {
	cand, err := config.NormalizeTrafficCustomRule(config.TrafficCustomRule{
		Target: req.Target, MatchType: req.MatchType, Outbound: req.Outbound, SourceIP: req.SourceIP, Note: req.Note,
	})
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if err := validateRouteRuleSafety(cand); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	var savedRule config.TrafficCustomRule
	cfg, _, applied, closedCount, liveJSON, txErr := s.finishRouteRuleTx(r.Context(), "保存自定义分流规则失败: ", false, req.ConnTarget, req.CloseConnections, func(cfg *config.Config) (routeRuleTxTarget, error) {
		canonOut, obErr := s.validateRouteOutboundAgainstLiveSB(cand.Outbound)
		if obErr != nil {
			return routeRuleTxTarget{}, httpx.BadRequest(obErr.Error())
		}
		cand.Outbound = canonOut
		var uErr error
		if savedRule, uErr = cfg.TrafficRouting.UpsertRule(cand); uErr != nil {
			return routeRuleTxTarget{}, httpx.BadRequest(uErr.Error())
		}
		return routeRuleTxTarget{target: savedRule.Target, matchType: savedRule.MatchType, sourceIP: savedRule.SourceIP, changed: true}, nil
	})
	if txErr != nil {
		return nil, txErr
	}
	report := singbox.BuildClientRoutingReport(cfg, liveJSON)
	destLabel := savedRule.Outbound
	if destLabel == config.TrafficOutboundDirect && report.DirectTag != "" {
		destLabel = "直连 (" + report.DirectTag + ")"
	}
	suffix := "，已保存（将在下次生成配置时生效）"
	if applied {
		suffix = "，并已热重载生效"
	}
	return map[string]any{
		"ok": true, "applied": applied, "closedConnections": closedCount, "rule": savedRule,
		"rules": report.CustomRules, "report": report, "message": "已固定 " + savedRule.Target + " → " + destLabel + suffix,
	}, nil
}

func (s *Server) handleAuditRouteRuleDelete(r *http.Request, req struct {
	Target           string `json:"target"`
	MatchType        string `json:"matchType,omitempty"`
	SourceIP         string `json:"sourceIp,omitempty"`
	CloseConnections *bool  `json:"closeConnections,omitempty"`
}) (any, error) {
	normCand, err := config.NormalizeTrafficCustomRule(config.TrafficCustomRule{
		Target: req.Target, MatchType: req.MatchType, Outbound: config.TrafficOutboundDirect, SourceIP: req.SourceIP,
	})
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	cfg, res, applied, closedCount, liveJSON, txErr := s.finishRouteRuleTx(r.Context(), "删除自定义分流规则失败: ", true, "", req.CloseConnections,
		func(cfg *config.Config) (routeRuleTxTarget, error) {
			return routeRuleTxTarget{
				target: normCand.Target, matchType: normCand.MatchType, sourceIP: normCand.SourceIP,
				changed: cfg.TrafficRouting.RemoveRule(normCand.Target, normCand.MatchType, normCand.SourceIP),
			}, nil
		})
	if txErr != nil {
		return nil, txErr
	}
	report := singbox.BuildClientRoutingReport(cfg, liveJSON)
	msg := "未找到匹配的自定义出口规则"
	if res.changed {
		msg = "已恢复 " + normCand.Target + " 默认分流"
	}
	return map[string]any{
		"ok": true, "removed": res.changed, "applied": applied, "closedConnections": closedCount,
		"rules": report.CustomRules, "report": report, "message": msg,
	}, nil
}
