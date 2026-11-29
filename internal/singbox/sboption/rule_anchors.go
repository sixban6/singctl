// 文件职责：提供类型化的 sing-box 路由与 DNS 规则谓词及确定性锚点插入定位器，消除手写下标扫描与字典长度盲猜。
package sboption

import (
	"slices"
	"strings"
)

func IsSniffRouteRule(r RouteRule) bool {
	return strings.EqualFold(strings.TrimSpace(r.Action), "sniff")
}
func IsHijackDNSRouteRule(r RouteRule) bool {
	return strings.EqualFold(strings.TrimSpace(r.Action), "hijack-dns")
}
func IsPrivateIPRouteRule(r RouteRule) bool { return r.IPIsPrivate != nil }

func routeRuleHasAnyRuleSetTag(r RouteRule, targets ...string) bool {
	return slices.ContainsFunc(r.RuleSet.Slice(), func(tag string) bool { return slices.Contains(targets, tag) }) ||
		(r.Type == "logical" && r.Mode == "and" && slices.ContainsFunc(r.Rules, func(sub RouteRule) bool { return routeRuleHasAnyRuleSetTag(sub, targets...) }))
}

func IsAdBlockRouteRule(r RouteRule) bool {
	return strings.EqualFold(strings.TrimSpace(r.Action), "reject") && routeRuleHasAnyRuleSetTag(r, "geosite-ad1", "geosite-ad2")
}

func IsRegionSplitRouteRule(r RouteRule) bool {
	return routeRuleHasAnyRuleSetTag(RouteRule{RuleSet: r.RuleSet}, "geosite-cn", "geosite-geolocation-!cn", "geoip-cn")
}

func lastMatchingRouteIndex(rules []RouteRule, match func(RouteRule) bool) int {
	idx := 0
	for i, r := range rules {
		if match(r) {
			idx = i + 1
		}
	}
	return idx
}

func BlockRouteInsertIndex(rules []RouteRule) int {
	return lastMatchingRouteIndex(rules, func(r RouteRule) bool {
		return IsSniffRouteRule(r) || IsHijackDNSRouteRule(r) || IsPrivateIPRouteRule(r) || strings.TrimSpace(r.ClashMode) != ""
	})
}

func DNSBypassRejectInsertIndex(rules []RouteRule) int {
	return lastMatchingRouteIndex(rules, func(r RouteRule) bool {
		return (r.IPIsPrivate != nil && *r.IPIsPrivate) || IsHijackDNSRouteRule(r) || IsSniffRouteRule(r)
	})
}

func CustomRouteInsertIndex(rules []RouteRule) int {
	privateIdx := -1
	for i, r := range rules {
		if IsPrivateIPRouteRule(r) && privateIdx < 0 {
			privateIdx = i + 1
		}
		if routeRuleHasAnyRuleSetTag(r, "geosite-ad1") {
			return i
		}
	}
	if privateIdx >= 0 {
		return privateIdx
	}
	return len(rules)
}

func TrafficRouteInsertIndex(rules []RouteRule) int {
	if i := slices.IndexFunc(rules, IsAdBlockRouteRule); i >= 0 {
		return i + 1
	}
	if i := slices.IndexFunc(rules, IsRegionSplitRouteRule); i >= 0 {
		return i
	}
	return lastMatchingRouteIndex(rules, func(r RouteRule) bool {
		act := strings.ToLower(strings.TrimSpace(r.Action))
		return act == "sniff" || act == "hijack-dns" || act == "reject" || strings.TrimSpace(r.ClashMode) != "" || IsPrivateIPRouteRule(r)
	})
}

func IsCatchAllUDPDirectRouteRule(r RouteRule, isDirect func(string) bool) bool {
	act := strings.TrimSpace(r.Action)
	return (act == "" || act == "route") &&
		slices.Equal(trimMapSlice(r.Network.Slice(), strings.ToLower), []string{"udp"}) &&
		isDirect != nil && isDirect(r.Outbound) &&
		slices.Contains(r.PortRange.Slice(), "1024:65535") &&
		r.Domain.IsEmpty() && r.DomainSuffix.IsEmpty() && r.RuleSet.IsEmpty() && r.IPCIDR.IsEmpty()
}

func STUNRejectInsertIndex(rules []RouteRule, isDirect func(string) bool) int {
	afterGeoIPCN := -1
	for i, r := range rules {
		if IsCatchAllUDPDirectRouteRule(r, isDirect) {
			return i
		}
		if act := strings.TrimSpace(r.Action); (act == "" || act == "route") && isDirect != nil && isDirect(r.Outbound) {
			if rs := r.RuleSet.Slice(); slices.Contains(rs, "geoip-cn") || slices.Contains(rs, "geoip-private") {
				afterGeoIPCN = i + 1
			}
		}
	}
	if afterGeoIPCN >= 0 {
		return afterGeoIPCN
	}
	return len(rules)
}

func CustomDNSInsertIndex(rules []DNSRule) int {
	idx := 0
	for i, r := range rules {
		if strings.TrimSpace(r.ClashMode) != "" || strings.TrimSpace(r.Server) == "dns_tailscale" {
			idx = i + 1
		}
	}
	return idx
}

func TrafficDNSInsertIndex(rules []DNSRule) int {
	if i := BeforeGeositeCNDNSInsertIndex(rules); i < len(rules) {
		return i
	}
	idx := 0
	for i, r := range rules {
		if strings.TrimSpace(r.ClashMode) != "" || strings.EqualFold(strings.TrimSpace(r.Action), "reject") {
			idx = i + 1
		}
	}
	return idx
}

func BeforeGeositeCNDNSInsertIndex(rules []DNSRule) int {
	for i, r := range rules {
		if rs := r.RuleSet.Slice(); slices.Contains(rs, "geosite-cn") || slices.Contains(rs, "geosite-geolocation-!cn") {
			return i
		}
	}
	return len(rules)
}

func hasOnlyRouteMatchers(r RouteRule, allowed ...string) bool {
	if len(r.Extra) > 0 || r.Type != "" || r.Mode != "" || len(r.Rules) > 0 || r.Outbound != "" {
		return false
	}
	for _, c := range []struct {
		key     string
		present bool
	}{
		{"clash_mode", r.ClashMode != ""}, {"invert", r.Invert != nil}, {"ip_is_private", r.IPIsPrivate != nil},
		{"network", !r.Network.IsEmpty()}, {"protocol", !r.Protocol.IsEmpty()}, {"port", !r.Port.IsEmpty()},
		{"port_range", !r.PortRange.IsEmpty()}, {"rule_set", !r.RuleSet.IsEmpty()}, {"domain", !r.Domain.IsEmpty()},
		{"domain_suffix", !r.DomainSuffix.IsEmpty()}, {"domain_keyword", !r.DomainKeyword.IsEmpty()},
		{"domain_regex", !r.DomainRegex.IsEmpty()}, {"ip_cidr", !r.IPCIDR.IsEmpty()}, {"source_ip_cidr", !r.SourceIPCIDR.IsEmpty()},
	} {
		if c.present && !slices.Contains(allowed, c.key) {
			return false
		}
	}
	return true
}

func IsManagedDNSBypassRejectRouteRule(r RouteRule, dohCIDRs, dohDomains []string) bool {
	if r.Action != "reject" {
		return false
	}
	ports := r.Port.Slice()
	if slices.Equal(ports, []uint16{853}) && hasOnlyRouteMatchers(r, "port") {
		return true
	}
	return len(ports) == 2 && ((ports[0] == 443 && ports[1] == 853) || (ports[0] == 853 && ports[1] == 443)) &&
		((slices.Equal(r.IPCIDR.Slice(), dohCIDRs) && hasOnlyRouteMatchers(r, "port", "ip_cidr")) ||
			(slices.Equal(r.Domain.Slice(), dohDomains) && hasOnlyRouteMatchers(r, "port", "domain")))
}

func IsManagedSTUNRejectRouteRule(r RouteRule) bool {
	return r.Action == "reject" && ((slices.Equal(r.Protocol.Slice(), []string{"stun"}) && hasOnlyRouteMatchers(r, "protocol")) ||
		(slices.Equal(r.Network.Slice(), []string{"udp"}) &&
			((slices.Equal(r.Port.Slice(), []uint16{3478, 3479, 5349}) && hasOnlyRouteMatchers(r, "network", "port")) ||
				(slices.Equal(r.PortRange.Slice(), []string{"19302:19309"}) && hasOnlyRouteMatchers(r, "network", "port_range")))))
}

func IsManagedIPv6RejectRouteRule(r RouteRule) bool {
	if r.Action != "reject" {
		return false
	}
	if slices.Equal(r.IPCIDR.Slice(), []string{"::/0"}) {
		return true
	}
	return r.Type == "logical" && r.Mode == "and" && len(r.Rules) == 2 &&
		r.Rules[1].Action == "" && slices.Equal(r.Rules[1].IPCIDR.Slice(), []string{"::/0"}) && hasOnlyRouteMatchers(r.Rules[1], "ip_cidr")
}

func IsManagedAAAASuppressDNSRule(r DNSRule) bool {
	if r.Action != "predefined" || !strings.EqualFold(r.Rcode, "NOERROR") || !r.Answer.IsEmpty() || r.Invert != nil {
		return false
	}
	qts := trimMapSlice(r.QueryType.Slice(), strings.ToUpper)
	return (len(qts) == 1 && qts[0] == "AAAA") || (len(qts) == 2 && ((qts[0] == "AAAA" && qts[1] == "HTTPS") || (qts[0] == "HTTPS" && qts[1] == "AAAA")))
}

func IsManagedCNDirectDNSRule(r DNSRule, extraCNRuleSets []string) bool {
	if r.Server != "dns_local" || r.Action != "" || r.ClashMode != "" || r.Type != "" || len(r.Rules) > 0 || len(r.Extra) > 0 ||
		r.Strategy != "" || r.DisableCache != nil || r.RewriteTTL != nil || r.Rcode != "" || !r.Answer.IsEmpty() || r.Invert != nil ||
		!r.Domain.IsEmpty() || !r.DomainSuffix.IsEmpty() || !r.DomainKeyword.IsEmpty() || !r.DomainRegex.IsEmpty() ||
		!r.SourceIPCIDR.IsEmpty() || !r.QueryType.IsEmpty() {
		return false
	}
	tags := r.RuleSet.Slice()
	return len(tags) > 0 && !slices.ContainsFunc(tags, func(tag string) bool { return !slices.Contains(extraCNRuleSets, tag) })
}

func IsManagedPrivatePTRDNSRule(r DNSRule, ptrSuffixes []string, dnsSDKeyword string) (isSuffix, isKeyword bool) {
	if r.Action != "predefined" || !strings.EqualFold(r.Rcode, "NXDOMAIN") {
		return false, false
	}
	return slices.Equal(r.DomainSuffix.Slice(), ptrSuffixes), slices.Equal(r.DomainKeyword.Slice(), []string{dnsSDKeyword})
}

func trimMapSlice(in []string, fn func(string) string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = fn(strings.TrimSpace(s))
	}
	return out
}
