// 文件职责：定义服务端 WARP 内置分流预设声明表、路由规则无损编译注入、预期出站推导与两阶段热重载及回滚。
package deploy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"slices"
	"strings"
	"time"
)

// ErrWarpTunnelUnavailable 当配置需要走 WARP 出口但本地 127.0.0.1:40000 隧道不可用时返回（防黑洞保护）
var ErrWarpTunnelUnavailable = errors.New("WARP 本地隧道 (127.0.0.1:40000) 未启动或未就绪，已拦截切换以防断网")

// WarpPresetDef 描述内置 WARP 分流场景预设。
type WarpPresetDef struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Group          string   `json:"group"`      // ai | streaming | social
	GroupLabel     string   `json:"groupLabel"` // 分组显示名称
	Description    string   `json:"description"`
	DomainsSummary string   `json:"domainsSummary"`
	DefaultEnabled bool     `json:"defaultEnabled"`
	RuleSets       []string `json:"ruleSets,omitempty"`
	DomainSuffixes []string `json:"domainSuffixes,omitempty"`
}

// WarpPresetState 包含预设元信息及当前是否走 WARP。
type WarpPresetState struct {
	WarpPresetDef
	Enabled bool `json:"enabled"`
}

var warpPresetRegistry = []WarpPresetDef{
	{ID: "openai", Name: "OpenAI / ChatGPT", Group: "ai", GroupLabel: "AI 大模型",
		Description: "避免机房 IP 被 Cloudflare / OpenAI 风控拦截或降智", DomainsSummary: "rule-openai + chatgpt.com / oaistatic.com / oaiusercontent.com",
		RuleSets: []string{"rule-openai"}, DomainSuffixes: []string{"chatgpt.com", "oaistatic.com", "oaiusercontent.com"}},
	{ID: "anthropic", Name: "Claude (Anthropic)", Group: "ai", GroupLabel: "AI 大模型",
		Description: "改善 Claude Web 与 API 地区/机房 IP 封号风险", DomainsSummary: "rule-anthropic + claude.ai / anthropic.com",
		RuleSets: []string{"rule-anthropic"}, DomainSuffixes: []string{"claude.ai", "anthropic.com"}},
	{ID: "gemini", Name: "Google Gemini / AI Studio", Group: "ai", GroupLabel: "AI 大模型",
		Description: "独立分流 Gemini 对话与 AI Studio 接口", DomainsSummary: "rule-gemini + gemini.google.com / aistudio.google.com",
		RuleSets: []string{"rule-gemini"}, DomainSuffixes: []string{"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"}},
	{ID: "perplexity", Name: "Perplexity & Cursor", Group: "ai", GroupLabel: "AI 大模型",
		Description: "Perplexity 检索与 Cursor AI 编程客户端服务分流", DomainsSummary: "perplexity.ai / pplx.ai / cursor.sh / cursor.com",
		DomainSuffixes: []string{"perplexity.ai", "pplx.ai", "cursor.sh", "cursor.com"}},
	{ID: "missav", Name: "MissAV（含镜像与视频流 CDN）", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "同步覆盖 MissAV 主站、自动跳转镜像站及 HLS 视频/封面 CDN", DomainsSummary: "missav.ws / .ai / .com / .live + surrit.com / nineyu.com",
		DomainSuffixes: []string{"missav.ws", "missav.ai", "missav.com", "missav.live", "surrit.com", "nineyu.com"}},
	{ID: "netflix", Name: "Netflix", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "解锁非自制剧区域限制与 Fast 测速", DomainsSummary: "rule-netflix + netflix.com / nflxvideo.net / fast.com",
		RuleSets: []string{"rule-netflix"}, DomainSuffixes: []string{"netflix.com", "nflxvideo.net", "fast.com"}},
	{ID: "disney", Name: "Disney+", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "解锁 Disney+ 影视库访问", DomainsSummary: "rule-disney + disneyplus.com / bamgrid.com",
		RuleSets: []string{"rule-disney"}, DomainSuffixes: []string{"disneyplus.com", "bamgrid.com"}},
	{ID: "youtube", Name: "YouTube（免送中/免弹登录）", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "解决部分 VPS IP 被判送中或强迫登录看视频的问题", DomainsSummary: "rule-youtube",
		RuleSets: []string{"rule-youtube"}},
	{ID: "tiktok", Name: "TikTok", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "国际版短视频分流", DomainsSummary: "rule-tiktok + tiktok.com / tiktokv.com / byteoversea.com",
		RuleSets: []string{"rule-tiktok"}, DomainSuffixes: []string{"tiktok.com", "tiktokv.com", "byteoversea.com"}},
	{ID: "spotify", Name: "Spotify", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "音乐流媒体与音频 CDN 分流", DomainsSummary: "rule-spotify + spotify.com / scdn.co",
		RuleSets: []string{"rule-spotify"}, DomainSuffixes: []string{"spotify.com", "scdn.co"}},
	{ID: "porn", Name: "成人站点合集 (Geosite Porn)", Group: "streaming", GroupLabel: "流媒体与成人内容",
		Description: "全量 Geosite 成人站群规则集走 WARP 出口", DomainsSummary: "rule-porn (category-porn.srs)",
		RuleSets: []string{"rule-porn"}},
	{ID: "reddit", Name: "Reddit", Group: "social", GroupLabel: "社交与防风控",
		Description: "默认开启 WARP：绕过机房 IP 对 Reddit 匿名浏览的封锁", DomainsSummary: "rule-reddit",
		DefaultEnabled: true, RuleSets: []string{"rule-reddit"}},
	{ID: "hk_edu", Name: "香港高校网站群（八大及全部 .edu.hk）", Group: "social", GroupLabel: "社交与防风控",
		Description: "默认开启 WARP：避免美西等机房直出 IP 被港大/中大/科大等校方防火墙与 WAF 动态拒连", DomainsSummary: "edu.hk / hku.hk / ust.hk / eduhk.hk / hksyu.edu / hkapa.edu",
		DefaultEnabled: true,
		DomainSuffixes: []string{"edu.hk", "hku.hk", "ust.hk", "eduhk.hk", "hksyu.edu", "hkapa.edu"}},
	{ID: "x", Name: "X (Twitter)", Group: "social", GroupLabel: "社交与防风控",
		Description: "缓解敏感内容/登录风控与媒体图床加载受限", DomainsSummary: "rule-x + x.com / twitter.com / twimg.com",
		RuleSets: []string{"rule-x"}, DomainSuffixes: []string{"x.com", "twitter.com", "twimg.com"}},
	{ID: "google", Name: "Google 搜索（防弹人机验证）", Group: "social", GroupLabel: "社交与防风控",
		Description: "解决脏机房 IP 频繁弹出 Google reCAPTCHA 验证码的问题", DomainsSummary: "rule-google-domain + rule-google-ip",
		RuleSets: []string{"rule-google-domain", "rule-google-ip"}},
	{ID: "github", Name: "GitHub", Group: "social", GroupLabel: "社交与防风控",
		Description: "独立分流 GitHub 网页、Raw 与 Release 资产访问", DomainsSummary: "rule-github",
		RuleSets: []string{"rule-github"}},
}

func BuildPresetStateList(wr config.WarpRoutingConfig) []WarpPresetState {
	out := make([]WarpPresetState, 0, len(warpPresetRegistry))
	for _, p := range warpPresetRegistry {
		def := p
		def.RuleSets, def.DomainSuffixes = slices.Clone(p.RuleSets), slices.Clone(p.DomainSuffixes)
		out = append(out, WarpPresetState{WarpPresetDef: def, Enabled: wr.IsPresetEnabled(p.ID, p.DefaultEnabled)})
	}
	return out
}
func FindPresetByHost(host string) (WarpPresetDef, bool) {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if h == "" {
		return WarpPresetDef{}, false
	}
	for _, p := range warpPresetRegistry {
		if slices.ContainsFunc(p.DomainSuffixes, func(s string) bool { return config.MatchDomainRule(s, h) }) {
			return p, true
		}
	}
	return WarpPresetDef{}, false
}
func NeedsWarpTunnel(wr config.WarpRoutingConfig) bool {
	switch wr.NormalizedMode() {
	case config.WarpModeBypass:
		return false
	case config.WarpModeGlobalWarp:
		return true
	}
	return len(wr.WarpDomains) > 0 || len(wr.WarpCIDRs) > 0 || slices.ContainsFunc(warpPresetRegistry, func(p WarpPresetDef) bool { return wr.IsPresetEnabled(p.ID, p.DefaultEnabled) })
}
func CheckWarpSocksPort() bool {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:40000", 1500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

var baseRuleSetTags = []string{
	"rule-github", "rule-youtube", "rule-google-domain", "rule-openai",
	"rule-anthropic", "rule-x", "rule-porn", "rule-google-ip", "rule-reddit",
}
var optionalRuleSetURLs = map[string]string{
	"rule-gemini":  "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/google-gemini.srs",
	"rule-netflix": "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/netflix.srs",
	"rule-disney":  "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/disney.srs",
	"rule-tiktok":  "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/tiktok.srs",
	"rule-spotify": "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/spotify.srs",
}
var ProtectedDNSResolverCIDRs = []string{
	"8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32", "1.0.0.1/32", "9.9.9.9/32", "223.5.5.5/32", "119.29.29.29/32",
}

func CollectServerProtectedDomains(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return normalizeProtectedDomains([]string{cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain()})
}
func normalizeProtectedDomains(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		cleaned, err := config.CleanWarpDomainRule(raw)
		if err != nil || strings.HasPrefix(cleaned, "full:") || strings.HasPrefix(cleaned, "keyword:") {
			continue
		}
		cleaned = strings.TrimPrefix(cleaned, "domain:")
		if cleaned != "" && net.ParseIP(cleaned) == nil && !slices.Contains(out, cleaned) {
			out = append(out, cleaned)
		}
	}
	return out
}
func ApplyWarpRoutingToServerConfigJSON(rawJSON []byte, rawWR config.WarpRoutingConfig) ([]byte, error) {
	return ApplyWarpRoutingWithProtectedDomains(rawJSON, rawWR, nil)
}
func ApplyWarpRoutingWithProtectedDomains(rawJSON []byte, rawWR config.WarpRoutingConfig, protectedDomains []string) ([]byte, error) {
	wr, err := config.NormalizeWarpRouting(rawWR)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		return nil, fmt.Errorf("解析 sing-box config.json 失败: %w", err)
	}
	if doc == nil {
		return nil, errors.New("sing-box config.json 内容为空")
	}
	ensureWarpAndDCOutbounds(doc)
	routeMap, _ := doc["route"].(map[string]any)
	if routeMap == nil {
		routeMap = make(map[string]any)
	}
	ensureServerDirectHTTPClient(doc, routeMap)
	mode := wr.NormalizedMode()
	var warpRuleSets, warpPresetSuffixes []string
	neededOptional := make(map[string]bool)
	if mode != config.WarpModeBypass {
		for _, p := range warpPresetRegistry {
			if !wr.IsPresetEnabled(p.ID, p.DefaultEnabled) {
				continue
			}
			for _, rs := range p.RuleSets {
				if !slices.Contains(warpRuleSets, rs) {
					warpRuleSets = append(warpRuleSets, rs)
				}
				if _, isOpt := optionalRuleSetURLs[rs]; isOpt {
					neededOptional[rs] = true
				}
			}
			for _, sfx := range p.DomainSuffixes {
				if !slices.Contains(warpPresetSuffixes, sfx) {
					warpPresetSuffixes = append(warpPresetSuffixes, sfx)
				}
			}
		}
	}
	existingRuleSets := extractSliceOfMaps(routeMap["rule_set"])
	updatedRuleSets := make([]map[string]any, 0, len(existingRuleSets)+len(neededOptional))
	presentTags := make(map[string]bool)
	for _, item := range existingRuleSets {
		tag, _ := item["tag"].(string)
		if _, isOpt := optionalRuleSetURLs[tag]; isOpt && !neededOptional[tag] {
			continue
		}
		delete(item, "download_detour")
		if tag != "" {
			presentTags[tag] = true
		}
		updatedRuleSets = append(updatedRuleSets, item)
	}
	for _, p := range warpPresetRegistry {
		for _, rs := range p.RuleSets {
			if neededOptional[rs] && !presentTags[rs] {
				updatedRuleSets = append(updatedRuleSets, map[string]any{"tag": rs, "type": "remote", "format": "binary", "url": optionalRuleSetURLs[rs]})
				presentTags[rs] = true
			}
		}
	}
	if len(updatedRuleSets) > 0 {
		routeMap["rule_set"] = updatedRuleSets
	}
	newRules := extractBaseProtectionRules(extractSliceOfMaps(routeMap["rules"]))
	newRules = append(newRules, map[string]any{"ip_cidr": slices.Clone(ProtectedDNSResolverCIDRs), "port": []int{53, 443, 853}, "outbound": "DC"})
	if cleanProtected := normalizeProtectedDomains(protectedDomains); len(cleanProtected) > 0 {
		newRules = append(newRules, map[string]any{"domain_suffix": cleanProtected, "outbound": "DC"})
	}
	var remainingDirectRuleSets []string
	for _, baseTag := range baseRuleSetTags {
		if presentTags[baseTag] && !slices.Contains(warpRuleSets, baseTag) {
			remainingDirectRuleSets = append(remainingDirectRuleSets, baseTag)
		}
	}
	appendRule := func(r map[string]any) {
		if r != nil {
			newRules = append(newRules, r)
		}
	}
	appendSliceRule := func(key string, vals []string, outbound string) {
		if len(vals) > 0 {
			newRules = append(newRules, map[string]any{key: vals, "outbound": outbound})
		}
	}
	routeMap["final"] = "DC"
	if mode == config.WarpModeBypass {
		appendSliceRule("rule_set", remainingDirectRuleSets, "DC")
	} else {
		appendRule(buildDomainRouteRule(wr.DirectDomains, "DC"))
		appendSliceRule("ip_cidr", slices.Clone(wr.DirectCIDRs), "DC")
		appendRule(buildDomainRouteRule(wr.WarpDomains, "WARP"))
		appendSliceRule("ip_cidr", slices.Clone(wr.WarpCIDRs), "WARP")
		appendSliceRule("rule_set", warpRuleSets, "WARP")
		appendSliceRule("domain_suffix", warpPresetSuffixes, "WARP")
		if mode == config.WarpModeSplit {
			appendSliceRule("rule_set", remainingDirectRuleSets, "DC")
		}
		if mode == config.WarpModeGlobalWarp {
			routeMap["final"] = "WARP"
		}
	}
	routeMap["rules"] = newRules
	doc["route"] = routeMap
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("序列化 sing-box config.json 失败: %w", err)
	}
	return append(out, '\n'), nil
}
func ensureWarpAndDCOutbounds(doc map[string]any) {
	outbounds := extractSliceOfMaps(doc["outbounds"])
	hasTag := func(tag string) bool {
		return slices.ContainsFunc(outbounds, func(ob map[string]any) bool { return ob["tag"] == tag })
	}
	if !hasTag("DC") {
		outbounds = append(outbounds, map[string]any{"tag": "DC", "type": "direct"})
	}
	if !hasTag("WARP") {
		outbounds = append(outbounds, map[string]any{"tag": "WARP", "type": "socks", "server": "127.0.0.1", "server_port": 40000})
	}
	if len(outbounds) > 0 {
		doc["outbounds"] = outbounds
	}
}
func ensureServerDirectHTTPClient(doc, routeMap map[string]any) {
	httpClients := extractSliceOfMaps(doc["http_clients"])
	hasDirectHC := false
	for _, hc := range httpClients {
		if hc["tag"] == "hc-direct" {
			hasDirectHC = true
			if detour, _ := hc["detour"].(string); strings.EqualFold(strings.TrimSpace(detour), "DC") || strings.EqualFold(strings.TrimSpace(detour), "direct") {
				delete(hc, "detour")
			}
		}
	}
	if !hasDirectHC {
		httpClients = append(httpClients, map[string]any{"tag": "hc-direct"})
	}
	doc["http_clients"] = httpClients
	if dhc, _ := routeMap["default_http_client"].(string); strings.TrimSpace(dhc) == "" {
		routeMap["default_http_client"] = "hc-direct"
	}
}
func extractSliceOfMaps(v any) []map[string]any {
	if mSlice, ok := v.([]map[string]any); ok {
		return mSlice
	}
	rawSlice, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(rawSlice))
	for _, item := range rawSlice {
		if m, ok := item.(map[string]any); ok && m != nil {
			out = append(out, m)
		}
	}
	return out
}
func extractBaseProtectionRules(existing []map[string]any) []map[string]any {
	var base []map[string]any
	var hasSniff, hasHijack, hasPrivateReject bool
	for _, r := range existing {
		action, _ := r["action"].(string)
		ipPriv, _ := r["ip_is_private"].(bool)
		switch {
		case action == "sniff":
			hasSniff, base = true, append(base, r)
		case action == "hijack-dns":
			hasHijack, base = true, append(base, r)
		case ipPriv && action == "reject":
			hasPrivateReject, base = true, append(base, r)
		}
	}
	if !hasSniff {
		base = append([]map[string]any{{"action": "sniff", "timeout": "1s"}}, base...)
	}
	if !hasHijack {
		base = append(base, map[string]any{"action": "hijack-dns", "mode": "or", "type": "logical", "rules": []map[string]any{{"port": 53}, {"protocol": "dns"}}})
	}
	if !hasPrivateReject {
		base = append(base, map[string]any{"ip_is_private": true, "action": "reject"})
	}
	return base
}
func buildDomainRouteRule(rules []string, outbound string) map[string]any {
	if len(rules) == 0 {
		return nil
	}
	var suffixes, exacts, keywords []string
	for _, item := range rules {
		switch {
		case strings.HasPrefix(item, "full:"):
			exacts = append(exacts, strings.TrimPrefix(item, "full:"))
		case strings.HasPrefix(item, "keyword:"):
			keywords = append(keywords, strings.TrimPrefix(item, "keyword:"))
		default:
			suffixes = append(suffixes, strings.TrimPrefix(item, "domain:"))
		}
	}
	if len(suffixes) == 0 && len(exacts) == 0 && len(keywords) == 0 {
		return nil
	}
	m := map[string]any{"outbound": outbound}
	for _, kv := range []struct {
		k string
		v []string
	}{{"domain_suffix", suffixes}, {"domain", exacts}, {"domain_keyword", keywords}} {
		if len(kv.v) > 0 {
			m[kv.k] = kv.v
		}
	}
	return m
}
func ExpectedTargetOutbound(wr config.WarpRoutingConfig, host, dstIP, ruleTag string, protectedDomains ...string) string {
	matchDom := func(rules []string) bool {
		return slices.ContainsFunc(rules, func(r string) bool { return config.MatchDomainRule(r, host) })
	}
	matchCIDR := func(rules []string) bool {
		return slices.ContainsFunc(rules, func(r string) bool { return config.MatchCIDRRule(r, dstIP) })
	}
	if matchCIDR(ProtectedDNSResolverCIDRs) || matchDom(normalizeProtectedDomains(protectedDomains)) {
		return "Direct"
	}
	mode := wr.NormalizedMode()
	if mode == config.WarpModeBypass || matchDom(wr.DirectDomains) || matchCIDR(wr.DirectCIDRs) {
		return "Direct"
	}
	if matchDom(wr.WarpDomains) || matchCIDR(wr.WarpCIDRs) {
		return "WARP"
	}
	lowerRule := strings.ToLower(ruleTag)
	for _, p := range warpPresetRegistry {
		if matchDom(p.DomainSuffixes) || (lowerRule != "" && slices.ContainsFunc(p.RuleSets, func(rs string) bool { return strings.Contains(lowerRule, strings.ToLower(rs)) })) {
			if wr.IsPresetEnabled(p.ID, p.DefaultEnabled) || mode == config.WarpModeGlobalWarp {
				return "WARP"
			}
			return "Direct"
		}
	}
	if mode == config.WarpModeGlobalWarp {
		return "WARP"
	}
	return "Direct"
}

type LiveWarpApplyDeps struct {
	ProtectedDomains []string
	CheckWarpPort    func() bool
	ValidateConfig   func(tmpPath string) error
	IsServiceActive  func() bool
	ReloadService    func(wasActive bool) error
	RestoreService   func(wasActive bool) error
}

func ApplyLiveWarpRouting(singboxConfigPath string, rawWR config.WarpRoutingConfig, deps *LiveWarpApplyDeps) (bool, error) {
	cfgPath := cmp.Or(strings.TrimSpace(singboxConfigPath), constant.SingBoxConfigFile)
	wr, err := config.NormalizeWarpRouting(rawWR)
	if err != nil {
		return false, err
	}
	d := LiveWarpApplyDeps{CheckWarpPort: CheckWarpSocksPort, ValidateConfig: defaultValidateSingBoxConfig, IsServiceActive: defaultIsSingBoxActive, ReloadService: defaultReloadSingBoxService, RestoreService: defaultRestoreSingBoxService}
	if deps != nil {
		d.ProtectedDomains = deps.ProtectedDomains
		if deps.CheckWarpPort != nil {
			d.CheckWarpPort = deps.CheckWarpPort
		}
		if deps.ValidateConfig != nil {
			d.ValidateConfig = deps.ValidateConfig
		}
		if deps.IsServiceActive != nil {
			d.IsServiceActive = deps.IsServiceActive
		}
		if deps.ReloadService != nil {
			d.ReloadService = deps.ReloadService
		}
		if deps.RestoreService != nil {
			d.RestoreService = deps.RestoreService
		}
	}
	if NeedsWarpTunnel(wr) && !d.CheckWarpPort() {
		return false, ErrWarpTunnelUnavailable
	}
	oldBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return false, fmt.Errorf("读取 %s 失败: %w", cfgPath, err)
	}
	newBytes, err := ApplyWarpRoutingWithProtectedDomains(oldBytes, wr, d.ProtectedDomains)
	if err != nil {
		return false, err
	}
	if bytes.Equal(bytes.TrimSpace(oldBytes), bytes.TrimSpace(newBytes)) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0755); err != nil {
		return false, fmt.Errorf("创建配置目录失败: %w", err)
	}
	tmpPath := fmt.Sprintf("%s.%d.warp.tmp", cfgPath, time.Now().UnixNano())
	if err := fsx.WriteAtomic0600(tmpPath, newBytes); err != nil {
		return false, fmt.Errorf("写入临时配置失败: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := d.ValidateConfig(tmpPath); err != nil {
		return false, fmt.Errorf("sing-box 配置预检未通过（已拦截写入防断网）: %w", err)
	}
	bakPath := fmt.Sprintf("%s.%d.warp.bak", cfgPath, time.Now().UnixNano())
	if fsx.WriteAtomic0600(bakPath, oldBytes) == nil {
		pruneBackupsByGlob(cfgPath+".*.warp.bak", 3)
	}
	wasActive := d.IsServiceActive()
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		return false, fmt.Errorf("原子替换 %s 失败: %w", cfgPath, err)
	}
	cleanupTmp = false
	_ = os.Chmod(cfgPath, 0600)
	if err := d.ReloadService(wasActive); err != nil {
		_ = fsx.WriteAtomic0600(cfgPath, oldBytes)
		_ = d.RestoreService(wasActive)
		return false, fmt.Errorf("sing-box 热重载失败，已自动回滚至原配置确保不断连: %w", err)
	}
	return true, nil
}
func defaultValidateSingBoxConfig(tmpPath string) error {
	bin := locateFirstBin("sing-box", constant.SingBoxInstallDir, "/usr/bin/sing-box")
	if bin == "" {
		if _, statErr := os.Stat(constant.SingBoxConfigFile); os.IsNotExist(statErr) {
			return nil
		}
		return fmt.Errorf("未找到 sing-box 可执行文件: %w", os.ErrNotExist)
	}
	if out, err := exec.Command(bin, "check", "-c", tmpPath).CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
func defaultIsSingBoxActive() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return serviceMgr().IsActive(context.Background(), "sing-box")
}
func defaultReloadSingBoxService(wasActive bool) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	ctx, mgr := context.Background(), serviceMgr()
	if !wasActive {
		return mgr.Restart(ctx, "sing-box")
	}
	if mgr.Reload(ctx, "sing-box") != nil {
		if rErr := mgr.Restart(ctx, "sing-box"); rErr != nil {
			return rErr
		}
	}
	for range 5 {
		if defaultIsSingBoxActive() {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("reload 后 sing-box 未处于 active 状态")
}
func defaultRestoreSingBoxService(wasActive bool) error {
	if _, err := exec.LookPath("systemctl"); err != nil || !wasActive {
		return nil
	}
	return serviceMgr().Restart(context.Background(), "sing-box")
}
