// 文件职责：将客户端网关 IPv6 分流模式（off / cn_only / full）幂等编译至 *sboption.Document 的 DNS 与路由防泄漏规则。
package singbox

import (
	"fmt"
	"singctl/internal/config"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

var (
	cnExtraDirectRuleSets = []string{"geosite-private", "geosite-bank-cn", "geosite-jd", "geosite-ali", "geosite-baidu", "geosite-bytedance", "geosite-pdd", "geosite-bili", "geosite-meituan", "geosite-ctrip", "geosite-tencent", "geosite-ctm_cn"}
	cnPublicDoHIPCIDRs    = []string{"223.5.5.5/32", "223.6.6.6/32", "119.29.29.29/32", "119.28.28.28/32", "120.53.53.53/32", "1.12.12.12/32", "114.114.114.114/32", "114.114.115.115/32", "180.76.76.76/32", "2400:3200::1/128", "2400:3200:baba::1/128", "2402:4e00::/128", "2402:4e00:1::/128", "240c::6666/128", "240c::6644/128"}
	cnPublicDoHDomains    = []string{"dns.alidns.com", "doh.pub", "dns.pub", "sm2.doh.pub", "dot.pub", "doh.360.cn", "dns.360.cn"}
)

func ApplyIPv6ModeToConfigJSON(rawJSON, ipv6Mode string) (string, error) {
	if _, ok := config.NormalizeGatewayIPv6Mode(ipv6Mode); !ok && strings.TrimSpace(rawJSON) != "" {
		return "", fmt.Errorf("无效的 IPv6 模式 %q（仅支持 off / cn_only / full）", ipv6Mode)
	}
	out, _, err := patchDocumentJSON(rawJSON, marshalPretty, true, "ipv6 mode: parse config JSON", func(doc *sboption.Document) (bool, error) {
		if doc.DNS == nil {
			return false, nil
		}
		return true, applyIPv6ModeToDoc(doc, ipv6Mode)
	})
	return out, err
}
func applyIPv6ModeToDoc(doc *sboption.Document, ipv6Mode string) error {
	mode, ok := config.NormalizeGatewayIPv6Mode(ipv6Mode)
	if !ok {
		return fmt.Errorf("无效的 IPv6 模式 %q（仅支持 off / cn_only / full）", ipv6Mode)
	}
	if doc == nil || doc.DNS == nil {
		return nil
	}
	cleanedDNS, cnClientSubnet := make([]sboption.DNSRule, 0, len(doc.DNS.Rules)), ""
	for _, r := range doc.DNS.Rules {
		if cnClientSubnet == "" && slices.Contains(r.RuleSet.Slice(), "geosite-cn") && r.ClientSubnet != "" {
			cnClientSubnet = r.ClientSubnet
		}
		if !sboption.IsManagedAAAASuppressDNSRule(r) && !sboption.IsManagedCNDirectDNSRule(r, cnExtraDirectRuleSets) {
			cleanedDNS = append(cleanedDNS, r)
		}
	}
	if mode == config.GatewayIPv6Off {
		doc.DNS.Strategy, doc.DNS.Rules = "ipv4_only", cleanedDNS
	} else {
		doc.DNS.Strategy = "prefer_ipv4"
		declaredRuleSets, referencedDNSTags := collectDefinedRuleSetTags(doc.Route), make(map[string]bool)
		collectReferencedDNSRuleSets(cleanedDNS, referencedDNSTags)
		var missingCNTags []string
		for _, tag := range cnExtraDirectRuleSets {
			if declaredRuleSets[tag] && !referencedDNSTags[tag] {
				missingCNTags = append(missingCNTags, tag)
			}
		}
		withDirectCN := cleanedDNS
		if len(missingCNTags) > 0 {
			extraRule := sboption.DNSRule{RuleSet: sboption.ListOf(missingCNTags...), Server: "dns_local", ClientSubnet: cnClientSubnet}
			withDirectCN = slices.Insert(slices.Clone(cleanedDNS), sboption.BeforeGeositeCNDNSInsertIndex(cleanedDNS), extraRule)
		}
		if mode == config.GatewayIPv6Full {
			doc.DNS.Rules = withDirectCN
		} else {
			finalDNS := make([]sboption.DNSRule, 0, len(withDirectCN)*2+1)
			for _, r := range withDirectCN {
				if r.Server == "dns_proxy" && r.QueryType.IsEmpty() && (r.Action == "" || r.Action == "route") {
					finalDNS = append(finalDNS, cloneDNSRuleForAAAASuppress(r))
				}
				finalDNS = append(finalDNS, r)
			}
			doc.DNS.Rules = append(finalDNS, sboption.DNSRule{QueryType: sboption.ListOf("AAAA", "HTTPS"), Action: "predefined", Rcode: "NOERROR"})
		}
	}
	applyIPv6ModeToRouteRulesInDoc(doc.Route, mode)
	return nil
}
func cloneDNSRuleForAAAASuppress(src sboption.DNSRule) sboption.DNSRule {
	twin := src.Clone()
	twin.Server, twin.ClientSubnet, twin.Strategy, twin.DisableCache, twin.RewriteTTL = "", "", "", nil, nil
	twin.QueryType, twin.Action, twin.Rcode = sboption.ListOf("AAAA", "HTTPS"), "predefined", "NOERROR"
	return twin
}
func applyIPv6ModeToRouteRulesInDoc(route *sboption.RouteOptions, mode string) {
	if route == nil || len(route.Rules) == 0 {
		return
	}
	cleaned := slices.DeleteFunc(slices.Clone(route.Rules), func(r sboption.RouteRule) bool {
		return sboption.IsManagedSTUNRejectRouteRule(r) || sboption.IsManagedIPv6RejectRouteRule(r)
	})
	if mode == config.GatewayIPv6Off {
		route.Rules = cleaned
		return
	}
	stunRejectRules := []sboption.RouteRule{{Action: "reject", Protocol: sboption.ScalarOf("stun")}, {Action: "reject", Network: sboption.ScalarOf("udp"), Port: sboption.ListOf[uint16](3478, 3479, 5349)}, {Action: "reject", Network: sboption.ScalarOf("udp"), PortRange: sboption.ListOf("19302:19309")}}
	withLeaksBlocked := slices.Insert(slices.Clone(cleaned), sboption.STUNRejectInsertIndex(cleaned, isDirectOrLocalOutbound), stunRejectRules...)
	if mode == config.GatewayIPv6Full {
		route.Rules = withLeaksBlocked
		return
	}
	finalRules := make([]sboption.RouteRule, 0, len(withLeaksBlocked)*2+1)
	for _, r := range withLeaksBlocked {
		if isProxyRouteRule(r) {
			matcher := r.Clone()
			matcher.Action, matcher.Outbound = "", ""
			finalRules = append(finalRules, sboption.RouteRule{Type: "logical", Mode: "and", Action: "reject", Rules: []sboption.RouteRule{matcher, {IPCIDR: sboption.ListOf("::/0")}}})
		}
		finalRules = append(finalRules, r)
	}
	if finalOut := strings.TrimSpace(route.Final); finalOut != "" && !isDirectOrLocalOutbound(finalOut) {
		finalRules = append(finalRules, sboption.RouteRule{Action: "reject", IPCIDR: sboption.ListOf("::/0")})
	}
	route.Rules = finalRules
}
func isProxyRouteRule(r sboption.RouteRule) bool {
	if (r.Action != "" && r.Action != "route") || strings.TrimSpace(r.Outbound) == "" || isDirectOrLocalOutbound(r.Outbound) || !r.IPCIDR.IsEmpty() {
		return false
	}
	return len(r.Extra) > 0 || len(r.Rules) > 0 || r.ClashMode != "" || r.IPIsPrivate != nil ||
		!r.Network.IsEmpty() || !r.Protocol.IsEmpty() || !r.Port.IsEmpty() || !r.PortRange.IsEmpty() ||
		!r.RuleSet.IsEmpty() || !r.Domain.IsEmpty() || !r.DomainSuffix.IsEmpty() ||
		!r.DomainKeyword.IsEmpty() || !r.DomainRegex.IsEmpty() || !r.SourceIPCIDR.IsEmpty()
}
func isDirectOrLocalOutbound(out string) bool {
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "#dc", "direct", "block", "dns-out":
		return true
	}
	return false
}
