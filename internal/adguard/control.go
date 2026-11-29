// 文件职责：提供 AdGuard Home Web Control API、五路 Overview 快照聚合、去广告过滤/白名单/重写写操作与审计拦截规则同步。
package adguard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"

	"gopkg.in/yaml.v3"
)

const (
	managedBlockStartMarker = "! >>> singctl-audit-blocklist start >>>"
	managedBlockEndMarker   = "! <<< singctl-audit-blocklist end <<<"
)

var (
	validRewriteDomainRe     = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$`)
	adguardControlHTTPClient = &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{MaxIdleConns: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second}}
)

type FilterPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Desc        string `json:"desc"`
	URL         string `json:"url"`
	Recommended bool   `json:"recommended"`
}
type PresetStatus struct {
	FilterPreset
	Installed  bool `json:"installed"`
	Enabled    bool `json:"enabled"`
	RulesCount int  `json:"rulesCount"`
}
type DomainStatItem struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}
type ControlStats struct {
	NumDNSQueries       int64            `json:"numDnsQueries"`
	NumBlockedFiltering int64            `json:"numBlockedFiltering"`
	BlockedPercent      float64          `json:"blockedPercent"`
	AvgProcessingMs     float64          `json:"avgProcessingMs"`
	TopBlockedDomains   []DomainStatItem `json:"topBlockedDomains"`
	TopQueriedDomains   []DomainStatItem `json:"topQueriedDomains"`
}
type FilterItem struct {
	ID          int64  `json:"id"`
	Enabled     bool   `json:"enabled"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	RulesCount  int    `json:"rulesCount"`
	LastUpdated string `json:"lastUpdated,omitempty"`
}
type RewriteEntry struct {
	Domain string `json:"domain" yaml:"domain"`
	Answer string `json:"answer" yaml:"answer"`
}
type OverviewSnapshot struct {
	Supported                    bool                 `json:"supported"`
	Installed                    bool                 `json:"installed"`
	Enabled                      bool                 `json:"enabled"`
	Running                      bool                 `json:"running"`
	DNSHealthy                   bool                 `json:"dnsHealthy"`
	WebHealthy                   bool                 `json:"webHealthy"`
	SingBoxLinked                bool                 `json:"singboxLinked"`
	IsOpenWrt                    bool                 `json:"isOpenWrt"`
	LowMemoryBlocked             bool                 `json:"lowMemoryBlocked,omitempty"`
	LowMemoryWarning             string               `json:"lowMemoryWarning,omitempty"`
	Version                      string               `json:"version"`
	DNSAddr                      string               `json:"dnsAddr"`
	WebAddr                      string               `json:"webAddr"`
	WebURL                       string               `json:"webUrl"`
	Username                     string               `json:"username"`
	HasPassword                  bool                 `json:"hasPassword"`
	ProtectionEnabled            bool                 `json:"protectionEnabled"`
	ProtectionDisabledDurationMs int64                `json:"protectionDisabledDurationMs,omitempty"`
	ProtectionDisabledUntil      string               `json:"protectionDisabledUntil,omitempty"`
	UpstreamLatencyMs            int64                `json:"upstreamLatencyMs,omitempty"`
	UpstreamMode                 string               `json:"upstreamMode"`
	UpstreamModeLabel            string               `json:"upstreamModeLabel"`
	Upstreams                    []UpstreamServerInfo `json:"upstreams"`
	UpstreamPresets              []UpstreamPreset     `json:"upstreamPresets"`
	Stats                        ControlStats         `json:"stats"`
	Filters                      []FilterItem         `json:"filters"`
	TotalRulesCount              int                  `json:"totalRulesCount"`
	Presets                      []PresetStatus       `json:"presets"`
	WhitelistedDomains           []string             `json:"whitelistedDomains"`
	AutoWhitelistedSubs          []string             `json:"autoWhitelistedSubs"`
	AuditManagedCount            int                  `json:"auditManagedCount"`
	Rewrites                     []RewriteEntry       `json:"rewrites"`
}

func CuratedFilterPresets() []FilterPreset {
	return []FilterPreset{
		{ID: "adguard-base", Name: "AdGuard DNS 官方基础规则", Desc: "官方综合去广告与防追踪基准规则，极低误杀，首次安装默认开启", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", Recommended: true},
		{ID: "anti-ad", Name: "Anti-AD 中文增强过滤", Desc: "针对国内智能电视、视频贴片与常见 App 隐私追踪行为深度优化", URL: "https://anti-ad.net/easylist.txt", Recommended: true},
		{ID: "hagezi-light", Name: "HaGeZi Light 轻量安全精选", Desc: "小内存软路由友好，覆盖常见恶意域名、钓鱼与核心追踪器", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"},
		{ID: "adguard-cname", Name: "AdGuard CNAME 伪装追踪拦截", Desc: "精准识别并阻断伪装成一阶子域名的第三方数据采集追踪器", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_64.txt"},
	}
}
func (m *Manager) controlRequest(ctx context.Context, method, apiPath string, reqBody, out any) (int, error) {
	webAddr := ReadCurrentHTTPAddress(m.aghConfigFile)
	if webAddr == "" {
		return 0, errors.New("AdGuard Home 管理监听地址未就绪")
	}
	user, pass := m.cfg.DNS.GetUsername(), m.cfg.DNS.GetPassword()
	if pass == "" {
		return 0, errors.New("未找到 AdGuard Home 明文凭据，请点击「重置管理密码」同步凭据")
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, "http://"+webAddr+apiPath, bodyReader)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(user, pass)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := adguardControlHTTPClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("AdGuard API %s 返回 %d: %s", apiPath, resp.StatusCode, cmp.Or(strings.TrimSpace(string(respBytes)), resp.Status))
	}
	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, fmt.Errorf("解析 AdGuard API %s 响应失败: %w", apiPath, err)
		}
	}
	return resp.StatusCode, nil
}
func (m *Manager) postControl(ctx context.Context, apiPath string, body any) error {
	_, err := m.controlRequest(ctx, http.MethodPost, apiPath, body, nil)
	return err
}

type aghFilterRaw struct {
	ID          int64  `json:"id" yaml:"id"`
	Enabled     bool   `json:"enabled" yaml:"enabled"`
	URL         string `json:"url" yaml:"url"`
	Name        string `json:"name" yaml:"name"`
	RulesCount  int    `json:"rules_count"`
	LastUpdated string `json:"last_updated"`
}

func applyFilterSnapshot(snap *OverviewSnapshot, raw []aghFilterRaw, userRules, autoSubs []string, countEnabled bool) {
	items := make([]FilterItem, 0, len(raw))
	for _, f := range raw {
		items = append(items, FilterItem{ID: f.ID, Enabled: f.Enabled, Name: f.Name, URL: f.URL, RulesCount: f.RulesCount, LastUpdated: f.LastUpdated})
		if countEnabled && f.Enabled {
			snap.TotalRulesCount += f.RulesCount
		}
	}
	snap.Filters, snap.Presets = items, buildPresetStatuses(items)
	snap.WhitelistedDomains, snap.AuditManagedCount = parseUserRulesSummary(userRules, autoSubs)
}
func (m *Manager) Overview(ctx context.Context, singboxLinked bool) *OverviewSnapshot {
	st, lowMemWarn := m.Status(), m.LowMemoryGuardWarning()
	autoSubs := []string{}
	if m.cfg != nil {
		for _, s := range m.cfg.Subs {
			if h, ok := parseSubHost(s.URL); ok && !slices.Contains(autoSubs, h) {
				autoSubs = append(autoSubs, h)
			}
		}
	}
	snap := &OverviewSnapshot{
		Supported: IsSupportedPlatform(), Installed: st.Installed, Enabled: m.cfg.DNS.IsEnabled(),
		Running: st.Running, DNSHealthy: st.DNSHealthy, WebHealthy: st.WebHealthy, SingBoxLinked: singboxLinked,
		IsOpenWrt: sysinfo.IsOpenWrt(), LowMemoryBlocked: lowMemWarn != "", LowMemoryWarning: lowMemWarn,
		Version: st.Version, DNSAddr: st.DNSAddr, WebAddr: st.WebAddr, WebURL: st.WebURL, Username: st.Username, HasPassword: st.Password != "", ProtectionEnabled: true,
		UpstreamMode: "parallel", UpstreamModeLabel: UpstreamModeDescription("parallel"), Upstreams: []UpstreamServerInfo{}, UpstreamPresets: CuratedUpstreamPresets(),
		Filters: []FilterItem{}, Presets: buildPresetStatuses(nil), WhitelistedDomains: []string{}, AutoWhitelistedSubs: autoSubs, Rewrites: []RewriteEntry{},
		Stats: ControlStats{TopBlockedDomains: []DomainStatItem{}, TopQueriedDomains: []DomainStatItem{}},
	}
	if !st.Installed {
		return snap
	}
	apiOK := false
	if st.WebHealthy && st.Password != "" {
		var (
			statusResp struct {
				Version                    string `json:"version"`
				ProtectionEnabled          bool   `json:"protection_enabled"`
				ProtectionDisabledDuration int64  `json:"protection_disabled_duration"`
				ProtectionDisabledUntil    string `json:"protection_disabled_until"`
			}
			statsResp struct {
				NumDNSQueries       int64              `json:"num_dns_queries"`
				NumBlockedFiltering int64              `json:"num_blocked_filtering"`
				AvgProcessingTime   float64            `json:"avg_processing_time"`
				TopBlockedDomains   []map[string]int64 `json:"top_blocked_domains"`
				TopQueriedDomains   []map[string]int64 `json:"top_queried_domains"`
			}
			filterResp struct {
				Filters   []aghFilterRaw `json:"filters"`
				UserRules []string       `json:"user_rules"`
			}
			dnsInfo struct {
				UpstreamDNS  []string `json:"upstream_dns"`
				UpstreamMode string   `json:"upstream_mode"`
			}
			rewrites                                           []RewriteEntry
			statusErr, statsErr, filterErr, rewriteErr, dnsErr error
			wg                                                 sync.WaitGroup
		)
		for _, job := range []struct {
			path   string
			out    any
			errOut *error
		}{
			{"/control/status", &statusResp, &statusErr}, {"/control/stats", &statsResp, &statsErr},
			{"/control/filtering/status", &filterResp, &filterErr}, {"/control/rewrite/list", &rewrites, &rewriteErr}, {"/control/dns_info", &dnsInfo, &dnsErr},
		} {
			wg.Go(func() { _, *job.errOut = m.controlRequest(ctx, http.MethodGet, job.path, nil, job.out) })
		}
		wg.Wait()
		if statusErr == nil {
			apiOK, snap.Version = true, cmp.Or(statusResp.Version, snap.Version)
			snap.ProtectionEnabled, snap.ProtectionDisabledDurationMs, snap.ProtectionDisabledUntil = statusResp.ProtectionEnabled, statusResp.ProtectionDisabledDuration, statusResp.ProtectionDisabledUntil
		}
		if statsErr == nil {
			snap.Stats.NumDNSQueries, snap.Stats.NumBlockedFiltering = statsResp.NumDNSQueries, statsResp.NumBlockedFiltering
			if statsResp.NumDNSQueries > 0 {
				snap.Stats.BlockedPercent = math.Round((float64(statsResp.NumBlockedFiltering)/float64(statsResp.NumDNSQueries))*1000) / 10
			}
			snap.Stats.AvgProcessingMs = math.Round(statsResp.AvgProcessingTime*10000) / 10
			snap.Stats.TopBlockedDomains, snap.Stats.TopQueriedDomains = flattenStatMapSlice(statsResp.TopBlockedDomains, 12), flattenStatMapSlice(statsResp.TopQueriedDomains, 8)
		}
		if filterErr == nil {
			applyFilterSnapshot(snap, filterResp.Filters, filterResp.UserRules, autoSubs, true)
		}
		if rewriteErr == nil && rewrites != nil {
			snap.Rewrites = rewrites
		}
		if dnsErr == nil {
			mode := NormalizeUpstreamMode(dnsInfo.UpstreamMode)
			snap.UpstreamMode, snap.UpstreamModeLabel, snap.Upstreams = mode, UpstreamModeDescription(mode), describeUpstreams(filterNonCommentUpstreams(dnsInfo.UpstreamDNS))
		}
	}
	if !apiOK {
		m.populateSnapshotFromYAML(snap, autoSubs)
	}
	if len(snap.Upstreams) == 0 {
		list, mode := readUpstreamsFromYAML(m.aghConfigFile)
		if len(list) == 0 {
			list = DefaultUpstreams()
		}
		snap.UpstreamMode, snap.UpstreamModeLabel, snap.Upstreams = mode, UpstreamModeDescription(mode), describeUpstreams(list)
	}
	return snap
}
func (m *Manager) populateSnapshotFromYAML(snap *OverviewSnapshot, autoSubs []string) {
	doc, ok := readYAMLDoc[struct {
		Filters   []aghFilterRaw `yaml:"filters"`
		UserRules []string       `yaml:"user_rules"`
		Filtering struct {
			ProtectionEnabled bool           `yaml:"protection_enabled"`
			Rewrites          []RewriteEntry `yaml:"rewrites"`
		} `yaml:"filtering"`
	}](m.aghConfigFile)
	if !ok {
		return
	}
	snap.ProtectionEnabled = doc.Filtering.ProtectionEnabled
	applyFilterSnapshot(snap, doc.Filters, doc.UserRules, autoSubs, false)
	if doc.Filtering.Rewrites != nil {
		snap.Rewrites = doc.Filtering.Rewrites
	}
}
func flattenStatMapSlice(raw []map[string]int64, limit int) []DomainStatItem {
	out := make([]DomainStatItem, 0, min(len(raw), limit))
	for _, m := range raw {
		for k, v := range m {
			if domain := strings.TrimSpace(k); domain != "" {
				out = append(out, DomainStatItem{Domain: domain, Count: v})
			}
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}
func buildPresetStatuses(installed []FilterItem) []PresetStatus {
	presets, byURL := CuratedFilterPresets(), make(map[string]FilterItem, len(installed))
	for _, f := range installed {
		byURL[strings.TrimSpace(f.URL)] = f
	}
	out := make([]PresetStatus, 0, len(presets))
	for _, p := range presets {
		ps := PresetStatus{FilterPreset: p}
		if hit, ok := byURL[p.URL]; ok {
			ps.Installed, ps.Enabled, ps.RulesCount = true, hit.Enabled, hit.RulesCount
		}
		out = append(out, ps)
	}
	return out
}
func parseSubHost(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "", false
	}
	h := strings.Trim(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	return h, h != "" && net.ParseIP(h) == nil && h != "localhost"
}
func forEachUserRule(lines []string, onUnmanaged func(raw, trimmed string), onManaged func(trimmed string)) {
	inManaged := false
	for _, line := range lines {
		switch trimmed := strings.TrimSpace(line); trimmed {
		case managedBlockStartMarker:
			inManaged = true
		case managedBlockEndMarker:
			inManaged = false
		default:
			if inManaged && onManaged != nil {
				onManaged(trimmed)
			} else if !inManaged && onUnmanaged != nil {
				onUnmanaged(line, trimmed)
			}
		}
	}
}
func parseUserRulesSummary(rules, autoSubHosts []string) (whitelisted []string, auditCount int) {
	autoSet := make(map[string]struct{}, len(autoSubHosts))
	for _, h := range autoSubHosts {
		autoSet[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	seenWL, whitelisted := make(map[string]struct{}), []string{}
	forEachUserRule(rules, func(_, trimmed string) {
		if domain := parseWhitelistDomainRule(trimmed); domain != "" {
			if _, isAuto := autoSet[domain]; !isAuto {
				if _, dup := seenWL[domain]; !dup {
					seenWL[domain], whitelisted = struct{}{}, append(whitelisted, domain)
				}
			}
		}
	}, func(trimmed string) {
		if trimmed != "" && !strings.HasPrefix(trimmed, "!") {
			auditCount++
		}
	})
	return whitelisted, auditCount
}
func parseWhitelistDomainRule(rule string) string {
	rest, ok := strings.CutPrefix(rule, "@@||")
	if !ok {
		return ""
	}
	if idx := strings.IndexAny(rest, "^$"); idx >= 0 {
		rest = rest[:idx]
	}
	return normalizeAdGuardTarget(rest)
}
func (m *Manager) SetProtection(ctx context.Context, enabled bool, durationMinutes int) error {
	payload := map[string]any{"enabled": enabled}
	if !enabled && durationMinutes > 0 {
		payload["duration"] = int64(durationMinutes) * 60 * 1000
	}
	status, err := m.controlRequest(ctx, http.MethodPost, "/control/protection", payload, nil)
	if err != nil && status == http.StatusNotFound {
		return m.postControl(ctx, "/control/dns_config", map[string]any{"protection_enabled": enabled})
	}
	return err
}
func (m *Manager) ClearCache(ctx context.Context) error {
	return m.postControl(ctx, "/control/cache_clear", nil)
}
func (m *Manager) updateUserRulesHTTP(ctx context.Context, fn func([]string) ([]string, bool)) error {
	var filterResp struct {
		UserRules []string `json:"user_rules"`
	}
	if _, err := m.controlRequest(ctx, http.MethodGet, "/control/filtering/status", nil, &filterResp); err != nil {
		return err
	}
	if updated, shouldSet := fn(filterResp.UserRules); shouldSet {
		return m.postControl(ctx, "/control/filtering/set_rules", map[string]any{"rules": updated})
	}
	return nil
}
func (m *Manager) updateUserRules(ctx context.Context, fn func([]string) []string, skipIfEqual bool) error {
	if err := m.updateUserRulesHTTP(ctx, func(existing []string) ([]string, bool) {
		updated := fn(existing)
		return updated, !skipIfEqual || !slices.Equal(updated, existing)
	}); err == nil {
		return nil
	}
	_, err := mutateUserRulesFile(m.aghConfigFile, fn)
	return err
}
func (m *Manager) SetDomainWhitelist(ctx context.Context, rawDomain string, allow bool) error {
	domain := normalizeAdGuardTarget(rawDomain)
	if domain == "" || !validRewriteDomainRe.MatchString(domain) {
		return errors.New("请输入合法的域名（如 example.com）")
	}
	targetRule := fmt.Sprintf("@@||%s^$important", domain)
	return m.updateUserRules(ctx, func(existing []string) []string {
		out, found := make([]string, 0, len(existing)+1), false
		for _, line := range existing {
			if parseWhitelistDomainRule(strings.TrimSpace(line)) == domain {
				if allow && !found {
					out, found = append(out, targetRule), true
				}
				continue
			}
			out = append(out, line)
		}
		if allow && !found {
			if idx := slices.IndexFunc(out, func(s string) bool { return strings.TrimSpace(s) == managedBlockStartMarker }); idx >= 0 {
				return slices.Insert(out, idx, targetRule)
			}
			return append(out, targetRule)
		}
		return out
	}, false)
}
func (m *Manager) effectiveSafeWhitelistDomains() []string {
	blocked := make(map[string]struct{})
	if m.cfg != nil {
		for _, b := range m.cfg.CustomRules.Block {
			if dom := normalizeAdGuardTarget(b.Target); strings.TrimSpace(b.SourceIP) == "" && dom != "" {
				blocked[dom] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(constant.DefaultAdBlockSafeDomains)+8)
	for _, d := range constant.DefaultAdBlockSafeDomains {
		if norm := normalizeAdGuardTarget(d); norm != "" {
			if _, isBlocked := blocked[norm]; !isBlocked {
				out = append(out, norm)
			}
		}
	}
	if m.cfg != nil {
		out = append(out, m.cfg.DNS.Whitelist...)
	}
	return out
}
func (m *Manager) SyncSubscriptionWhitelist(ctx context.Context, subURLs []string) error {
	if _, statErr := os.Stat(m.aghConfigFile); os.IsNotExist(statErr) && !m.isBinaryPresent() {
		return nil
	}
	subRules := extractSubWhitelistRules(subURLs, m.effectiveSafeWhitelistDomains()...)
	if len(subRules) == 0 {
		return nil
	}
	return m.updateUserRules(ctx, func(existing []string) []string {
		existingSet := make(map[string]struct{}, len(existing))
		for _, line := range existing {
			existingSet[strings.TrimSpace(line)] = struct{}{}
		}
		out := slices.Clone(existing)
		for _, r := range subRules {
			if _, ok := existingSet[r]; !ok {
				out = slices.Insert(out, 0, r)
			}
		}
		return out
	}, true)
}
func (m *Manager) AddRewrite(ctx context.Context, domain, answer string) error {
	d, a := strings.ToLower(strings.TrimSpace(domain)), strings.TrimSpace(answer)
	if d == "" || !validRewriteDomainRe.MatchString(d) {
		return errors.New("域名格式不合法（支持如 nas.lan 或 *.home）")
	}
	if a == "" || strings.ContainsAny(a, " \t\r\n") {
		return errors.New("解析目标不能为空（填写内网 IP、CNAME 域名或 A/AAAA）")
	}
	return m.postControl(ctx, "/control/rewrite/add", RewriteEntry{Domain: d, Answer: a})
}
func (m *Manager) DeleteRewrite(ctx context.Context, domain, answer string) error {
	d, a := strings.TrimSpace(domain), strings.TrimSpace(answer)
	if d == "" || a == "" {
		return errors.New("域名与目标记录不能为空")
	}
	return m.postControl(ctx, "/control/rewrite/delete", RewriteEntry{Domain: d, Answer: a})
}
func ValidateFilterURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || (strings.ToLower(u.Scheme) != "https" && strings.ToLower(u.Scheme) != "http") || strings.TrimSpace(u.Hostname()) == "" {
		return "", errors.New("规则订阅地址必须为有效的 http:// 或 https:// URL")
	}
	return trimmed, nil
}
func (m *Manager) SetFilterState(ctx context.Context, rawURL, name string, enabled bool) error {
	cleanURL, err := ValidateFilterURL(rawURL)
	if err != nil {
		return err
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		if idx := slices.IndexFunc(CuratedFilterPresets(), func(p FilterPreset) bool { return p.URL == cleanURL }); idx >= 0 {
			cleanName = CuratedFilterPresets()[idx].Name
		} else if u, pErr := url.Parse(cleanURL); pErr == nil && u.Host != "" {
			cleanName = u.Host
		} else {
			cleanName = "Custom Filter"
		}
	}
	var filterResp struct {
		Filters []aghFilterRaw `json:"filters"`
	}
	if _, err := m.controlRequest(ctx, http.MethodGet, "/control/filtering/status", nil, &filterResp); err != nil {
		return err
	}
	if idx := slices.IndexFunc(filterResp.Filters, func(f aghFilterRaw) bool { return strings.TrimSpace(f.URL) == cleanURL }); idx >= 0 {
		return m.postControl(ctx, "/control/filtering/set_url", map[string]any{"url": cleanURL, "data": map[string]any{"name": cmp.Or(strings.TrimSpace(filterResp.Filters[idx].Name), cleanName), "url": cleanURL, "enabled": enabled}, "whitelist": false})
	}
	if !enabled {
		return nil
	}
	return m.postControl(ctx, "/control/filtering/add_url", map[string]any{"name": cleanName, "url": cleanURL, "whitelist": false})
}
func (m *Manager) RemoveFilter(ctx context.Context, rawURL string) error {
	cleanURL, err := ValidateFilterURL(rawURL)
	if err != nil {
		return err
	}
	return m.postControl(ctx, "/control/filtering/remove_url", map[string]any{"url": cleanURL, "whitelist": false})
}
func (m *Manager) RefreshFilters(ctx context.Context) error {
	return m.postControl(ctx, "/control/filtering/refresh", map[string]any{"whitelist": false})
}
func FormatAdGuardBlockRule(b config.BlockRule) string {
	raw := strings.TrimSpace(b.Target)
	if strings.HasPrefix(strings.ToLower(raw), "ruleset:") {
		return ""
	}
	target := normalizeAdGuardTarget(raw)
	if target == "" {
		return ""
	}
	if clientIP := normalizeAdGuardClientIP(b.SourceIP); clientIP != "" {
		return fmt.Sprintf("||%s^$client=%s,important", target, clientIP)
	}
	return fmt.Sprintf("||%s^$important", target)
}
func parseCIDROrSingleIP(s string) (string, bool) {
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil || ipNet == nil {
		return "", false
	}
	if ones, bits := ipNet.Mask.Size(); ones == bits && ip != nil {
		return ip.String(), true
	}
	return ipNet.String(), true
}
func normalizeAdGuardTarget(raw string) string {
	s := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "||"), "^")
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	if cidrOrIP, ok := parseCIDROrSingleIP(s); ok {
		return cidrOrIP
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.Trim(s, "[]"), "*."), ".")))
}
func normalizeAdGuardClientIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if cidrOrIP, ok := parseCIDROrSingleIP(s); ok {
		return cidrOrIP
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}
func MergeManagedUserRules(existing []string, blocks []config.BlockRule) []string {
	var managed []string
	seen := make(map[string]struct{}, len(blocks))
	for _, b := range blocks {
		if rule := FormatAdGuardBlockRule(b); rule != "" {
			if _, ok := seen[rule]; !ok {
				seen[rule], managed = struct{}{}, append(managed, rule)
			}
		}
	}
	cleaned := make([]string, 0, len(existing)+len(managed)+2)
	forEachUserRule(existing, func(line, trimmed string) {
		if _, dup := seen[trimmed]; !dup {
			cleaned = append(cleaned, line)
		}
	}, nil)
	if len(managed) == 0 {
		return cleaned
	}
	return append(append(append(cleaned, managedBlockStartMarker), managed...), managedBlockEndMarker)
}
func mutateUserRulesFile(configPath string, fn func([]string) []string) (bool, error) {
	return mutateYAMLFile(configPath, func(doc *yaml.Node) bool {
		existing := extractYAMLStringSlice(doc, "user_rules")
		updated := fn(existing)
		if slices.Equal(existing, updated) {
			return false
		}
		setYAMLStringSlice(doc, "user_rules", updated)
		return true
	})
}
func SyncUserBlockRulesYAML(configPath string, blocks []config.BlockRule) (bool, error) {
	return mutateUserRulesFile(cmp.Or(strings.TrimSpace(configPath), constant.AdGuardConfigFile), func(existing []string) []string { return MergeManagedUserRules(existing, blocks) })
}
func (m *Manager) SyncBlockRules(ctx context.Context, blocks []config.BlockRule) (applied bool, mode string, err error) {
	if m == nil {
		return false, "skipped", nil
	}
	if _, statErr := os.Stat(m.aghConfigFile); os.IsNotExist(statErr) && !m.isBinaryPresent() {
		return false, "not_installed", nil
	}
	if err := m.updateUserRulesHTTP(ctx, func(existing []string) ([]string, bool) { return MergeManagedUserRules(existing, blocks), true }); err == nil {
		return true, "hot_api", nil
	}
	if _, statErr := os.Stat(m.aghConfigFile); statErr == nil {
		changed, yamlErr := SyncUserBlockRulesYAML(m.aghConfigFile, blocks)
		if yamlErr != nil {
			return false, "yaml_error", yamlErr
		}
		if changed && isProcessRunning() {
			_ = m.Restart()
		}
		return true, "yaml_file", nil
	}
	return false, "not_configured", nil
}
