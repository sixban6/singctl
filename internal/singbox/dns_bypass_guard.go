// 文件职责：实现声明式四层防 DNS 绕过拦截引擎（L1 DoT/DoQ、L2 国内外公共 DoH、L3 云厂商 HTTPDNS SDK、L4 大厂 App 自建 HTTPDNS）。
package singbox

import (
	"net/netip"
	"singctl/internal/config"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

type DNSBypassAppGroupMeta struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Desc           string   `json:"desc"`
	Risk           string   `json:"risk"`
	DefaultEnabled bool     `json:"defaultEnabled"`
	Enabled        bool     `json:"enabled"`
	Domains        []string `json:"domains"`
	IPs            []string `json:"ips,omitempty"`
}
type DNSBypassLayerMeta struct {
	ID             string   `json:"id"`
	Level          string   `json:"level"`
	Name           string   `json:"name"`
	Desc           string   `json:"desc"`
	Ports          []uint16 `json:"ports"`
	Risk           string   `json:"risk"`
	DefaultEnabled bool     `json:"defaultEnabled"`
	Enabled        bool     `json:"enabled"`
	IPCount        int      `json:"ipCount"`
	DomainCount    int      `json:"domainCount"`
}
type DNSBypassGuardSnapshot struct {
	Enabled         bool                    `json:"enabled"`
	Layers          []DNSBypassLayerMeta    `json:"layers"`
	AppGroups       []DNSBypassAppGroupMeta `json:"appGroups"`
	ExemptSourceIPs []string                `json:"exemptSourceIps"`
	ActiveRuleCount int                     `json:"activeRuleCount"`
}

var (
	publicDoHIPCIDRs = []string{
		"223.5.5.5/32", "223.6.6.6/32", "119.29.29.29/32", "119.28.28.28/32", "120.53.53.53/32", "1.12.12.12/32",
		"114.114.114.114/32", "114.114.115.115/32", "180.76.76.76/32", "180.184.1.1/32", "180.184.2.2/32",
		"2400:3200::1/128", "2400:3200:baba::1/128", "2402:4e00::/128", "2402:4e00:1::/128", "240c::6666/128", "240c::6644/128",
		"1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",
		"94.140.14.14/32", "94.140.15.15/32", "208.67.222.222/32", "208.67.220.220/32",
		"2606:4700:4700::1111/128", "2606:4700:4700::1001/128", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
		"2620:fe::fe/128", "2620:fe::9/128",
	}
	publicDoHDomains  = []string{"dns.alidns.com", "doh.pub", "dns.pub", "sm2.doh.pub", "dot.pub", "doh.360.cn", "dns.360.cn", "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "dns.nextdns.io", "dns.adguard-dns.com", "dns.adguard.com", "doh.opendns.com"}
	sdkHTTPDNSIPCIDRs = []string{"203.107.1.0/24", "119.29.29.29/32", "119.28.28.28/32", "180.76.76.76/32", "180.76.76.112/32", "180.184.1.1/32", "180.184.2.2/32"}
	sdkHTTPDNSDomains = []string{
		"httpdns.alicdn.com", "httpdns-api.aliyuncs.com", "httpdns.aliyuncs.com", "httpdns-sc.aliyuncs.com",
		"resolvers-cn.httpdns.aliyuncs.com", "httpdns.qcloud.com", "httpdns.baidubce.com", "httpsdns.baidu.com",
		"httpdns.volcengineapi.com", "dig.bdurl.net", "httpdns.platform.dbankcloud.com", "httpdns.platform.dbankcloud.cn",
	}
	appHTTPDNSGroupCatalog = []DNSBypassAppGroupMeta{
		{ID: "bilibili", Name: "B 站 (Bilibili)", Desc: "拦截 B 站自建视频/API HTTPDNS，回退网关 DNS 统一审计与去广告", Risk: "medium", DefaultEnabled: true, Domains: []string{"httpdns.bilivideo.com", "httpdns.biliapi.net"}},
		{ID: "bytedance", Name: "字节 / 抖音系", Desc: "拦截字节自建 HTTPDNS（不触碰 tnc* 业务配置接口）", Risk: "medium", DefaultEnabled: true, Domains: []string{"httpdns.bytedance.com"}},
		{ID: "jd", Name: "京东 (JD)", Desc: "拦截京东内置 HTTPDNS 调度", Risk: "medium", DefaultEnabled: true, Domains: []string{"dns.jd.com"}},
		{ID: "netease", Name: "网易系", Desc: "拦截网易云音乐/新闻等通用 HTTPDNS", Risk: "medium", DefaultEnabled: true, Domains: []string{"httpdns.n.netease.com"}},
		{ID: "meituan", Name: "美团 / 点评", Desc: "拦截美团/点评自建 HTTPDNS 域名及专用 VIP 直连 IP（不触碰共享业务 API VIP）", Risk: "medium", DefaultEnabled: true,
			Domains: []string{"httpdns.meituan.com", "httpdnsvip.meituan.com", "httpdnsmultiapi.meituan.com", "httpdnsmultiapivip.meituan.com"},
			IPs:     []string{"103.37.155.60/32", "103.37.152.97/32", "103.37.152.224/32", "203.76.217.49/32", "2405:1480:2000:3::5/128"}},
		{ID: "ctrip", Name: "携程", Desc: "拦截携程自建 HTTPDNS", Risk: "medium", DefaultEnabled: true, Domains: []string{"httpdns.ctrip.com"}},
		{ID: "oem", Name: "华为 / OV / 小米", Desc: "拦截手机厂商应用 HTTPDNS（刻意保留小米系统推送不误杀）", Risk: "medium", DefaultEnabled: true,
			Domains: []string{"httpdns.c.cdnhwc2.com", "httpdns.push.oppomobile.com", "httpdns.vivo.com.cn", "httpdns.music.xiaomi.com"}},
		{ID: "wechat", Name: "微信专有调度 (高风险)", Desc: "拦截微信内置 HTTPDNS；高误伤风险：可能导致搜一搜表情加载慢或裂图，默认关闭", Risk: "high", DefaultEnabled: false,
			Domains: []string{"dns.weixin.qq.com", "dns.weixin.qq.com.cn", "aedns.weixin.qq.com"}},
	}
	managedBypassAllCIDRSet   = makeBypassCatalogSet(false, publicDoHIPCIDRs, sdkHTTPDNSIPCIDRs)
	managedBypassAllDomainSet = makeBypassCatalogSet(true, publicDoHDomains, sdkHTTPDNSDomains)
)

func makeBypassCatalogSet(domains bool, lists ...[]string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, list := range lists {
		for _, s := range list {
			set[s] = struct{}{}
		}
	}
	for _, g := range appHTTPDNSGroupCatalog {
		src := g.IPs
		if domains {
			src = g.Domains
		}
		for _, s := range src {
			set[s] = struct{}{}
		}
	}
	return set
}
func WeChatProprietaryHTTPDNSDomains() []string {
	for _, g := range appHTTPDNSGroupCatalog {
		if g.ID == "wechat" {
			return slices.Clone(g.Domains)
		}
	}
	return nil
}
func IsWeChatHTTPDNSRejectActive(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	bg := cfg.DNS.BypassGuard
	return bg.IsEnabled() && bg.LayerAppHTTPDNS() && bg.IsAppGroupEnabled("wechat")
}
func buildWhitelistDomainSet(cfg *config.Config) map[string]struct{} {
	set := make(map[string]struct{})
	if cfg == nil {
		return set
	}
	for _, list := range [][]string{cfg.DNS.Whitelist, cfg.Audit.Whitelist} {
		for _, raw := range list {
			if dom, ok := NormalizeWhitelistDomain(raw); ok {
				set[dom] = struct{}{}
			}
		}
	}
	return set
}
func filterNonWhitelistedDomains(domains []string, wl map[string]struct{}) []string {
	if len(domains) == 0 {
		return nil
	}
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if _, exempt := wl[strings.ToLower(strings.TrimSpace(d))]; !exempt {
			out = append(out, d)
		}
	}
	return out
}
func normalizeExemptCIDRsSafe(raw []string) []string {
	if norm, err := config.NormalizeExemptSourceIPs(raw); err == nil {
		return norm
	}
	var out []string
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil && p.Bits() > 0 {
				out = append(out, p.Masked().String())
			}
		} else if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() && !a.IsUnspecified() {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
		}
	}
	return out
}
func wrapWithExemptSourceIPs(rule sboption.RouteRule, exemptCIDRs []string) sboption.RouteRule {
	if len(exemptCIDRs) == 0 {
		return rule
	}
	base := rule.Clone()
	action := base.Action
	base.Action = ""
	return sboption.RouteRule{Type: "logical", Mode: "and", Action: action, Rules: []sboption.RouteRule{base, {Invert: new(true), SourceIPCIDR: sboption.ListOf(exemptCIDRs...)}}}
}
func buildDNSBypassRouteRules(cfg *config.Config) []sboption.RouteRule {
	var bg config.DNSBypassGuardConfig
	if cfg != nil {
		bg = cfg.DNS.BypassGuard
	}
	if !bg.IsEnabled() {
		return nil
	}
	wl, exemptRaw := buildWhitelistDomainSet(cfg), slices.Clone(bg.ExemptSourceIPs)
	if cfg != nil && !cfg.Gateway.IsSideRouter() {
		if sideIP := strings.TrimSpace(cfg.Gateway.SideRouterIP); sideIP != "" {
			exemptRaw = append(exemptRaw, sideIP)
		}
	}
	exempt := normalizeExemptCIDRsSafe(exemptRaw)
	var rules []sboption.RouteRule
	appendRejectPair := func(ips, domains []string, ports ...uint16) {
		portList := sboption.ListOf(ports...)
		if len(ips) > 0 {
			rules = append(rules, wrapWithExemptSourceIPs(sboption.RouteRule{Action: "reject", IPCIDR: sboption.ListOf(ips...), Port: portList}, exempt))
		}
		if doms := filterNonWhitelistedDomains(domains, wl); len(doms) > 0 {
			rules = append(rules, wrapWithExemptSourceIPs(sboption.RouteRule{Action: "reject", Domain: sboption.ListOf(doms...), Port: portList}, exempt))
		}
	}
	if bg.LayerDoTDoQ() {
		rules = append(rules, wrapWithExemptSourceIPs(sboption.RouteRule{Action: "reject", Port: sboption.ScalarOf[uint16](853)}, exempt))
	}
	if bg.LayerPublicDoH() {
		appendRejectPair(publicDoHIPCIDRs, publicDoHDomains, 443, 853)
	}
	if bg.LayerSDKHTTPDNS() {
		appendRejectPair(sdkHTTPDNSIPCIDRs, sdkHTTPDNSDomains, 80, 443)
	}
	if bg.LayerAppHTTPDNS() {
		var appDomains, appIPs []string
		for _, grp := range appHTTPDNSGroupCatalog {
			if bg.IsAppGroupEnabled(grp.ID) {
				appDomains, appIPs = append(appDomains, grp.Domains...), append(appIPs, grp.IPs...)
			}
		}
		appendRejectPair(appIPs, appDomains, 80, 443)
	}
	return rules
}
func allInSet(items []string, set map[string]struct{}) bool {
	if len(items) == 0 {
		return false
	}
	for _, s := range items {
		if _, ok := set[s]; !ok {
			return false
		}
	}
	return true
}
func isPortPairExact(ports []uint16, a, b uint16) bool {
	return len(ports) == 2 && ((ports[0] == a && ports[1] == b) || (ports[0] == b && ports[1] == a))
}
func isPureInvertSourceIPRouteRule(r sboption.RouteRule) bool {
	return r.Invert != nil && *r.Invert && r.Type == "" && r.Action == "" && !r.SourceIPCIDR.IsEmpty() && len(r.Extra) == 0 &&
		r.RuleSet.IsEmpty() && r.Domain.IsEmpty() && r.DomainSuffix.IsEmpty() && r.DomainKeyword.IsEmpty() &&
		r.DomainRegex.IsEmpty() && r.IPCIDR.IsEmpty() && r.Network.IsEmpty() && r.Protocol.IsEmpty() &&
		r.Port.IsEmpty() && r.PortRange.IsEmpty() && r.IPIsPrivate == nil && r.ClashMode == ""
}
func isManagedBypassBaseMatcher(r sboption.RouteRule) bool {
	if r.Type != "" || r.Outbound != "" || r.Invert != nil || len(r.Extra) > 0 ||
		!r.SourceIPCIDR.IsEmpty() || !r.RuleSet.IsEmpty() || !r.DomainSuffix.IsEmpty() ||
		!r.DomainKeyword.IsEmpty() || !r.DomainRegex.IsEmpty() || !r.Network.IsEmpty() ||
		!r.Protocol.IsEmpty() || !r.PortRange.IsEmpty() || r.IPIsPrivate != nil || r.ClashMode != "" {
		return false
	}
	ports := r.Port.Slice()
	if slices.Equal(ports, []uint16{853}) && r.IPCIDR.IsEmpty() && r.Domain.IsEmpty() {
		return true
	}
	if isPortPairExact(ports, 443, 853) || isPortPairExact(ports, 80, 443) {
		return (!r.IPCIDR.IsEmpty() && r.Domain.IsEmpty() && allInSet(r.IPCIDR.Slice(), managedBypassAllCIDRSet)) ||
			(!r.Domain.IsEmpty() && r.IPCIDR.IsEmpty() && allInSet(r.Domain.Slice(), managedBypassAllDomainSet))
	}
	return false
}
func IsManagedLayeredDNSBypassRouteRule(r sboption.RouteRule) bool {
	if r.Action != "reject" {
		return false
	}
	if sboption.IsManagedDNSBypassRejectRouteRule(r, cnPublicDoHIPCIDRs, cnPublicDoHDomains) {
		return true
	}
	if r.Type == "" {
		return isManagedBypassBaseMatcher(r)
	}
	return r.Type == "logical" && r.Mode == "and" && len(r.Rules) == 2 &&
		r.Rules[0].Action == "" && isManagedBypassBaseMatcher(r.Rules[0]) && isPureInvertSourceIPRouteRule(r.Rules[1])
}
func ApplyDNSBypassGuardToDoc(doc *sboption.Document, cfg *config.Config) bool {
	if doc == nil || doc.Route == nil {
		return false
	}
	cleaned, removed := make([]sboption.RouteRule, 0, len(doc.Route.Rules)), 0
	for _, r := range doc.Route.Rules {
		if IsManagedLayeredDNSBypassRouteRule(r) {
			removed++
			continue
		}
		cleaned = append(cleaned, r)
	}
	desired := buildDNSBypassRouteRules(cfg)
	if removed == 0 && len(desired) == 0 {
		return false
	}
	nextRules := slices.Insert(slices.Clone(cleaned), sboption.DNSBypassRejectInsertIndex(cleaned), desired...)
	if len(nextRules) == len(doc.Route.Rules) {
		if b1, e1 := (&sboption.Document{Route: &sboption.RouteOptions{Rules: doc.Route.Rules}}).MarshalCompact(); e1 == nil {
			if b2, e2 := (&sboption.Document{Route: &sboption.RouteOptions{Rules: nextRules}}).MarshalCompact(); e2 == nil && b1 == b2 {
				return false
			}
		}
	}
	doc.Route.Rules = nextRules
	return true
}
func ApplyDNSBypassGuardToConfigJSON(rawJSON string, cfg *config.Config) (string, bool, error) {
	return patchDocumentJSON(rawJSON, marshalPretty, true, "", func(doc *sboption.Document) (bool, error) { return ApplyDNSBypassGuardToDoc(doc, cfg), nil })
}
func InspectDNSBypassGuardStatus(cfg *config.Config) DNSBypassGuardSnapshot {
	var bg config.DNSBypassGuardConfig
	if cfg != nil {
		bg = cfg.DNS.BypassGuard
	}
	groups := make([]DNSBypassAppGroupMeta, 0, len(appHTTPDNSGroupCatalog))
	var enabledAppDomains, enabledAppIPs int
	for _, g := range appHTTPDNSGroupCatalog {
		item := g
		item.Domains, item.IPs, item.Enabled = slices.Clone(g.Domains), slices.Clone(g.IPs), bg.IsAppGroupEnabled(g.ID)
		if item.Enabled {
			enabledAppDomains += len(item.Domains)
			enabledAppIPs += len(item.IPs)
		}
		groups = append(groups, item)
	}
	layers := []DNSBypassLayerMeta{
		{ID: "dot_doq", Level: "L1", Name: "DoT / DoQ 专用端口层", Desc: "拦截全量 TCP/UDP 853 加密 DNS 专用端口，逼退系统自动私人 DNS 回落至网关 :53", Ports: []uint16{853}, Risk: "low", DefaultEnabled: true, Enabled: bg.LayerDoTDoQ()},
		{ID: "public_doh", Level: "L2", Name: "国内外公共 DoH 层", Desc: "拦截阿里/腾讯/114/百度/火山/360 与 Cloudflare/Google/Quad9/NextDNS/AdGuard 等公共 DoH", Ports: []uint16{443, 853}, Risk: "low", DefaultEnabled: true, Enabled: bg.LayerPublicDoH(), IPCount: len(publicDoHIPCIDRs), DomainCount: len(publicDoHDomains)},
		{ID: "sdk_httpdns", Level: "L3", Name: "云厂商通用 HTTPDNS SDK 层", Desc: "补齐 80/443 双端口，拦截阿里云 (203.107.1.0/24)、腾讯云、百度/火山/华为云通用 HTTPDNS SDK", Ports: []uint16{80, 443}, Risk: "low", DefaultEnabled: true, Enabled: bg.LayerSDKHTTPDNS(), IPCount: len(sdkHTTPDNSIPCIDRs), DomainCount: len(sdkHTTPDNSDomains)},
		{ID: "app_httpdns", Level: "L4", Name: "大厂 App 自建 HTTPDNS 层", Desc: "默认关闭（按需手动开启）：按 App 家族细粒度勾选拦截 B 站、字节、京东、网易、美团、携程、手机厂商及微信专有 HTTPDNS，避免封锁过死影响体验", Ports: []uint16{80, 443}, Risk: "medium", DefaultEnabled: false, Enabled: bg.LayerAppHTTPDNS(), IPCount: enabledAppIPs, DomainCount: enabledAppDomains},
	}
	exempt := slices.Clone(bg.ExemptSourceIPs)
	if exempt == nil {
		exempt = []string{}
	}
	return DNSBypassGuardSnapshot{Enabled: bg.IsEnabled(), Layers: layers, AppGroups: groups, ExemptSourceIPs: exempt, ActiveRuleCount: len(buildDNSBypassRouteRules(cfg))}
}
