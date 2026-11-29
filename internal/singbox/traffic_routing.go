// 文件职责：生成客户端智能分流诊断报告，并在 *sboption.Document 上精准注入或无损剥离托管预设与自定义定向分流/DNS 规则。
package singbox

import (
	"cmp"
	"fmt"
	"net/netip"
	"singctl/internal/config"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

func BuildClientRoutingReport(cfg *config.Config, rawConfigJSON string) ClientRoutingReport {
	var tr config.TrafficRoutingConfig
	if cfg != nil {
		tr = cfg.TrafficRouting.Normalized()
	}
	groups, directTag := InspectClientRoutingOutbounds(rawConfigJSON)
	groupTags := make([]string, len(groups))
	for i, g := range groups {
		groupTags[i] = g.Tag
	}
	items := make([]ClientRoutingPresetState, 0, len(clientRoutingPresets))
	var enabledCount, customCount int
	for _, p := range clientRoutingPresets {
		defOutbound := ResolvePresetDefaultOutbound(p.PreferVPS, p.PreferAuto, groupTags)
		enabled, selectedGroup := tr.PresetState(p.ID, p.DefaultOn, defOutbound)
		if !slices.Contains(groupTags, selectedGroup) {
			selectedGroup = defOutbound
		}
		effectiveDest := selectedGroup
		if !enabled {
			effectiveDest = directTag
		} else {
			enabledCount++
		}
		ov := tr.Presets[p.ID]
		customized := (ov.Enabled != nil && *ov.Enabled != p.DefaultOn) || (ov.Outbound != "" && ov.Outbound != defOutbound)
		if customized {
			customCount++
		}
		items = append(items, ClientRoutingPresetState{
			ID: p.ID, Name: p.Name, Category: p.Category, CategoryLabel: p.CategoryLabel,
			Description: p.Description, DomainsSummary: p.DomainsSummary, DefaultOn: p.DefaultOn,
			DefaultOutbound: defOutbound, Enabled: enabled, SelectedGroup: selectedGroup,
			EffectiveDest: effectiveDest, Customized: customized,
		})
	}
	return ClientRoutingReport{Groups: groups, DirectTag: directTag, Categories: resolveCategoriesForGroups(groupTags, directTag), Items: items, CustomRules: slices.Clone(tr.Rules), EnabledCount: enabledCount, CustomCount: customCount + len(tr.Rules), TotalCount: len(items), HasConfig: strings.TrimSpace(rawConfigJSON) != ""}
}
func resolveCategoriesForGroups(groupTags []string, directTag string) []TrafficCategoryInfo {
	cats, directTag := ClientRoutingCategories(), cmp.Or(directTag, "#DC")
	aiDest, commonDest := ResolvePresetDefaultOutbound(true, false, groupTags), ResolvePresetDefaultOutbound(false, false, groupTags)
	for i := range cats {
		switch cats[i].ID {
		case "ai":
			cats[i].DefaultDest = aiDest
			if aiDest != "#VPS" {
				cats[i].Description = fmt.Sprintf("OpenAI、Claude、Gemini 等 AI 服务，当前无 #VPS 自建组，默认自动走 %s 分组独立选线", aiDest)
			}
		case "streaming", "gaming", "social":
			cats[i].DefaultDest = commonDest
			if commonDest != "Proxy" {
				cats[i].Description = strings.ReplaceAll(cats[i].Description, "默认走 Proxy", "默认走 "+commonDest)
			}
		case "office":
			cats[i].DefaultDest = "直连 " + directTag
			if directTag != "#DC" {
				cats[i].Description = strings.ReplaceAll(cats[i].Description, "#DC", directTag)
			}
		}
	}
	return cats
}
func ApplyTrafficRoutingToConfigJSON(rawJSON string, tr config.TrafficRoutingConfig, cr config.CustomRulesConfig) (string, error) {
	return ApplyTrafficRoutingWithPrevRules(rawJSON, nil, tr, cr)
}
func ApplyTrafficRoutingWithPrevRules(rawJSON string, prevRules []config.TrafficCustomRule, tr config.TrafficRoutingConfig, cr config.CustomRulesConfig) (string, error) {
	return applyTrafficRoutingWithPrevForPlatform(rawJSON, prevRules, tr, cr, "")
}
func ApplyTrafficRoutingForPlatform(rawJSON string, tr config.TrafficRoutingConfig, cr config.CustomRulesConfig, platform string) (string, error) {
	return applyTrafficRoutingWithPrevForPlatform(rawJSON, nil, tr, cr, platform)
}
func applyTrafficRoutingWithPrevForPlatform(rawJSON string, prevRules []config.TrafficCustomRule, tr config.TrafficRoutingConfig, cr config.CustomRulesConfig, platform string) (string, error) {
	out, _, err := patchDocumentJSON(rawJSON, marshalPretty, true, "解析 sing-box config.json 失败", func(doc *sboption.Document) (bool, error) {
		applyTrafficRoutingWithPrevToDoc(doc, prevRules, tr, cr, platform)
		return true, nil
	})
	return out, err
}
func applyTrafficRoutingToDoc(doc *sboption.Document, tr config.TrafficRoutingConfig, cr config.CustomRulesConfig, platform string) {
	applyTrafficRoutingWithPrevToDoc(doc, nil, tr, cr, platform)
}
func applyTrafficRoutingWithPrevToDoc(doc *sboption.Document, prevRules []config.TrafficCustomRule, tr config.TrafficRoutingConfig, cr config.CustomRulesConfig, platform string) {
	if doc == nil {
		return
	}
	if doc.Route == nil {
		doc.Route = &sboption.RouteOptions{}
	}
	groups, directTag := inspectOutboundsFromDoc(doc)
	groupTags := make([]string, len(groups))
	for i, g := range groups {
		groupTags[i] = g.Tag
	}
	normTR := tr.Normalized()
	preserveNativeHoK := shouldPreserveNativeHoK(normTR, groupTags, doc.Route.Rules)
	definedRuleSets := collectDefinedRuleSetTags(doc.Route)
	managedSuffixes, managedRuleSets := collectManagedSignatures(preserveNativeHoK)
	customRouteSet := buildCustomRuleSignatures(cr)
	isIOS := strings.EqualFold(strings.TrimSpace(platform), PlatformIOS)
	var proxyDNS, directDNS string
	if doc.DNS != nil {
		proxyDNS, directDNS = resolveClientDNSTags(doc.DNS)
	}
	customSig := buildCustomTrafficRuleSignatures(prevRules, normTR.Rules, groupTags, directTag, proxyDNS, directDNS, isIOS)
	strippedRoute := stripManagedRouteRules(doc.Route.Rules, managedSuffixes, managedRuleSets, customRouteSet)
	strippedRoute = stripCustomTrafficGeneric(strippedRoute, customSig.routeJSONs, customRouteSet.routeJSONs)
	allRoutes := append(compileCustomTrafficRouteRules(normTR.Rules, groupTags, directTag, isIOS),
		compileManagedRouteRules(normTR, groupTags, directTag, definedRuleSets, preserveNativeHoK)...)
	doc.Route.Rules = slices.Insert(strippedRoute, sboption.TrafficRouteInsertIndex(strippedRoute), allRoutes...)
	if doc.DNS != nil && (proxyDNS != "" || directDNS != "") {
		skipEnabledGeositeDNS := isIOS && proxyDNS != "" && strings.TrimSpace(doc.DNS.Final) == proxyDNS
		strippedDNS := stripManagedDNSRules(doc.DNS.Rules, managedSuffixes, managedRuleSets, customRouteSet)
		strippedDNS = stripCustomTrafficGeneric(strippedDNS, customSig.dnsJSONs, customRouteSet.dnsJSONs)
		allDNS := append(compileCustomTrafficDNSRules(normTR.Rules, groupTags, directTag, proxyDNS, directDNS, isIOS),
			compileManagedDNSRules(normTR, proxyDNS, directDNS, definedRuleSets, preserveNativeHoK, skipEnabledGeositeDNS)...)
		doc.DNS.Rules = slices.Insert(strippedDNS, sboption.TrafficDNSInsertIndex(strippedDNS), allDNS...)
	}
}
func collectDefinedRuleSetTags(route *sboption.RouteOptions) map[string]bool {
	out := make(map[string]bool)
	if route != nil {
		for _, rs := range route.RuleSet {
			if tag := strings.TrimSpace(rs.Tag); tag != "" {
				out[tag] = true
			}
		}
	}
	return out
}
func shouldPreserveNativeHoK(tr config.TrafficRoutingConfig, groupTags []string, existingRouteRules []sboption.RouteRule) bool {
	defOut := ResolvePresetDefaultOutbound(false, true, groupTags)
	if enabled, out := tr.PresetState("hok", true, defOut); !enabled || (out != "" && out != defOut) {
		return false
	}
	return slices.ContainsFunc(existingRouteRules, func(r sboption.RouteRule) bool {
		return slices.Equal(r.RuleSet.Slice(), []string{"geosite-hok"}) && r.Outbound == defOut
	})
}
func collectManagedSignatures(preserveNativeHoK bool) (suffixes, ruleSets map[string]bool) {
	suffixes, ruleSets = make(map[string]bool), make(map[string]bool)
	for _, p := range clientRoutingPresets {
		if preserveNativeHoK && p.ID == "hok" {
			continue
		}
		for _, d := range p.DomainSuffixes {
			suffixes[strings.ToLower(strings.TrimSpace(d))] = true
		}
		for _, rs := range p.RuleSets {
			ruleSets[strings.ToLower(strings.TrimSpace(rs))] = true
		}
	}
	return suffixes, ruleSets
}
func isManagedSuffix(raw string, managed map[string]bool) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return managed[s] || (managed["sgameglobal.com"] && (s == "sgameglobal.com" || strings.HasSuffix(s, ".sgameglobal.com")))
}

type customSignature struct{ routeJSONs, dnsJSONs map[string]bool }

func addCanonicalSigs[T any](items []T, dst map[string]bool) {
	for _, it := range items {
		if c, err := sboption.CanonicalJSON(it); err == nil {
			dst[c] = true
		}
	}
}
func buildCustomRuleSignatures(cr config.CustomRulesConfig) customSignature {
	sig := customSignature{make(map[string]bool, len(cr.Route)), make(map[string]bool, len(cr.DNS))}
	addCanonicalSigs(cr.Route, sig.routeJSONs)
	addCanonicalSigs(cr.DNS, sig.dnsJSONs)
	return sig
}
func isProtectedRule(rule any, known map[string]bool) bool {
	if len(known) == 0 {
		return false
	}
	c, err := sboption.CanonicalJSON(rule)
	return err == nil && known[c]
}
func isPureTrafficRouteRule(r sboption.RouteRule) bool {
	act := strings.ToLower(strings.TrimSpace(r.Action))
	return (act == "" || act == "route") && len(r.Extra) == 0 && r.Type == "" && r.Mode == "" && len(r.Rules) == 0 &&
		r.ClashMode == "" && r.IPIsPrivate == nil && r.Network.IsEmpty() && r.Protocol.IsEmpty() &&
		r.Port.IsEmpty() && r.PortRange.IsEmpty() && r.Domain.IsEmpty() && r.DomainKeyword.IsEmpty() &&
		r.DomainRegex.IsEmpty() && r.IPCIDR.IsEmpty() && r.SourceIPCIDR.IsEmpty()
}
func isPureTrafficDNSRule(r sboption.DNSRule) bool {
	act := strings.ToLower(strings.TrimSpace(r.Action))
	return (act == "" || act == "route") && len(r.Extra) == 0 && r.Type == "" && r.Mode == "" && len(r.Rules) == 0 &&
		r.ClashMode == "" && r.Rcode == "" && r.Strategy == "" && r.DisableCache == nil && r.RewriteTTL == nil &&
		r.Domain.IsEmpty() && r.DomainKeyword.IsEmpty() && r.DomainRegex.IsEmpty() &&
		r.SourceIPCIDR.IsEmpty() && r.QueryType.IsEmpty()
}
func stripManagedListables(dsIn, rsIn sboption.Listable[string], suffixes, ruleSets map[string]bool) (keep, changed bool, dsOut, rsOut sboption.Listable[string]) {
	filter := func(in sboption.Listable[string], drop func(string) bool) (sboption.Listable[string], bool, bool) {
		if in.IsEmpty() {
			return in, false, false
		}
		out := slices.DeleteFunc(slices.Clone(in.Slice()), drop)
		chg := len(out) != in.Len()
		if len(out) > 0 {
			return sboption.Listable[string]{Items: out, Scalar: in.Scalar}, true, chg
		}
		return sboption.Listable[string]{}, false, chg
	}
	dsOut, hasDS, chgDS := filter(dsIn, func(s string) bool { return isManagedSuffix(s, suffixes) })
	rsOut, hasRS, chgRS := filter(rsIn, func(s string) bool { return ruleSets[strings.ToLower(strings.TrimSpace(s))] })
	if changed = chgDS || chgRS; !changed {
		return true, false, dsIn, rsIn
	}
	return hasDS || hasRS, true, dsOut, rsOut
}
func stripManagedRulesGeneric[R any](rules []R, suffixes, ruleSets, protected map[string]bool,
	isPure func(R) bool, getLists func(R) (sboption.Listable[string], sboption.Listable[string]),
	cloneSet func(R, sboption.Listable[string], sboption.Listable[string]) R) []R {
	out := make([]R, 0, len(rules))
	for _, r := range rules {
		if !isPure(r) || isProtectedRule(r, protected) {
			out = append(out, r)
			continue
		}
		dsIn, rsIn := getLists(r)
		keep, changed, dsOut, rsOut := stripManagedListables(dsIn, rsIn, suffixes, ruleSets)
		if !keep {
			continue
		}
		if changed {
			r = cloneSet(r, dsOut, rsOut)
		}
		out = append(out, r)
	}
	return out
}
func stripManagedRouteRules(rules []sboption.RouteRule, suffixes, ruleSets map[string]bool, crSig customSignature) []sboption.RouteRule {
	return stripManagedRulesGeneric(rules, suffixes, ruleSets, crSig.routeJSONs, isPureTrafficRouteRule,
		func(r sboption.RouteRule) (sboption.Listable[string], sboption.Listable[string]) {
			return r.DomainSuffix, r.RuleSet
		},
		func(r sboption.RouteRule, ds, rs sboption.Listable[string]) sboption.RouteRule {
			cp := r.Clone()
			cp.DomainSuffix, cp.RuleSet = ds, rs
			return cp
		})
}
func stripManagedDNSRules(rules []sboption.DNSRule, suffixes, ruleSets map[string]bool, crSig customSignature) []sboption.DNSRule {
	return stripManagedRulesGeneric(rules, suffixes, ruleSets, crSig.dnsJSONs, isPureTrafficDNSRule,
		func(r sboption.DNSRule) (sboption.Listable[string], sboption.Listable[string]) {
			return r.DomainSuffix, r.RuleSet
		},
		func(r sboption.DNSRule, ds, rs sboption.Listable[string]) sboption.DNSRule {
			cp := r.Clone()
			cp.DomainSuffix, cp.RuleSet = ds, rs
			return cp
		})
}

type compiledMatcherRule struct {
	isRuleSet bool
	values    []string
	target    string
}

func compileStagedManagedRules[R any](preserveNativeHoK bool, resolve func(TrafficPresetDef) (target string, ruleSets []string), build func(isRuleSet bool, values []string, target string) R) []R {
	var staged []compiledMatcherRule
	add := func(isRuleSet bool, values []string, target string) {
		if len(values) == 0 || target == "" {
			return
		}
		if n := len(staged); n > 0 && staged[n-1].isRuleSet == isRuleSet && staged[n-1].target == target {
			for _, v := range values {
				if !slices.Contains(staged[n-1].values, v) {
					staged[n-1].values = append(staged[n-1].values, v)
				}
			}
			return
		}
		staged = append(staged, compiledMatcherRule{isRuleSet: isRuleSet, values: slices.Clone(values), target: target})
	}
	for _, p := range clientRoutingPresets {
		if preserveNativeHoK && p.ID == "hok" {
			continue
		}
		target, rs := resolve(p)
		add(false, p.DomainSuffixes, target)
		add(true, rs, target)
	}
	out := make([]R, 0, len(staged))
	for _, s := range staged {
		out = append(out, build(s.isRuleSet, s.values, s.target))
	}
	return out
}
func compileManagedRouteRules(tr config.TrafficRoutingConfig, groupTags []string, directTag string, definedRuleSets map[string]bool, preserveNativeHoK bool) []sboption.RouteRule {
	return compileStagedManagedRules(preserveNativeHoK, func(p TrafficPresetDef) (string, []string) {
		defOutbound := ResolvePresetDefaultOutbound(p.PreferVPS, p.PreferAuto, groupTags)
		enabled, target := tr.PresetState(p.ID, p.DefaultOn, defOutbound)
		if !slices.Contains(groupTags, target) {
			target = defOutbound
		}
		if !enabled {
			target = directTag
		}
		return target, filterExistingRuleSets(p.RuleSets, definedRuleSets, false)
	}, func(isRuleSet bool, values []string, target string) sboption.RouteRule {
		rule := sboption.RouteRule{Action: "route", Outbound: target}
		if isRuleSet {
			rule.RuleSet = sboption.ListOf(values...)
		} else {
			rule.DomainSuffix = sboption.ListOf(values...)
		}
		return rule
	})
}
func compileManagedDNSRules(tr config.TrafficRoutingConfig, proxyDNS, directDNS string, definedRuleSets map[string]bool, preserveNativeHoK, skipEnabledGeosite bool) []sboption.DNSRule {
	return compileStagedManagedRules(preserveNativeHoK, func(p TrafficPresetDef) (string, []string) {
		enabled, _ := tr.PresetState(p.ID, p.DefaultOn, "")
		target := proxyDNS
		if !enabled {
			target = directDNS
		}
		if target == "" || (skipEnabledGeosite && enabled) {
			return target, nil
		}
		return target, filterExistingRuleSets(p.RuleSets, definedRuleSets, true)
	}, func(isRuleSet bool, values []string, target string) sboption.DNSRule {
		rule := sboption.DNSRule{Server: target}
		if isRuleSet {
			rule.RuleSet = sboption.ListOf(values...)
		} else {
			rule.DomainSuffix = sboption.ListOf(values...)
		}
		return rule
	})
}
func filterExistingRuleSets(tags []string, defined map[string]bool, dnsDomainOnly bool) []string {
	if len(defined) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		if !(dnsDomainOnly && strings.HasPrefix(strings.ToLower(tag), "geoip-")) && defined[tag] {
			out = append(out, tag)
		}
	}
	return out
}
func resolveClientDNSTags(dns *sboption.DNSOptions) (proxyTag, directTag string) {
	if dns == nil {
		return "", ""
	}
	allTags := make([]string, 0, len(dns.Servers))
	for _, srv := range dns.Servers {
		if tag := strings.TrimSpace(srv.Tag); tag != "" {
			allTags = append(allTags, tag)
		}
	}
	firstMatch := func(cands ...string) string {
		for _, c := range cands {
			if slices.Contains(allTags, c) {
				return c
			}
		}
		return ""
	}
	directTag, proxyTag = firstMatch("dns_local", "local", "direct"), firstMatch("dns_proxy", "remote", "dns_remote")
	if proxyTag == "" {
		if f := strings.TrimSpace(dns.Final); f != "" && f != directTag {
			proxyTag = f
		}
	}
	return proxyTag, directTag
}
func formatCustomSourceIPCIDR(rawIP string) (string, bool) {
	s := strings.TrimSpace(rawIP)
	if s == "" {
		return "", false
	}
	if pfx, err := netip.ParsePrefix(s); err == nil && pfx.IsSingleIP() {
		u := pfx.Addr().Unmap()
		return netip.PrefixFrom(u, u.BitLen()).String(), true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		u := addr.Unmap()
		return netip.PrefixFrom(u, u.BitLen()).String(), true
	}
	return "", false
}
func resolveCustomRuleOutbound(outbound string, groupTags []string, directTag string) (string, bool, bool) {
	ob, effDirect := strings.TrimSpace(outbound), cmp.Or(strings.TrimSpace(directTag), "#DC")
	if ob == "" {
		return "", false, false
	}
	if strings.EqualFold(ob, config.TrafficOutboundDirect) || ob == effDirect {
		return effDirect, true, true
	}
	if slices.Contains(groupTags, ob) {
		return ob, false, true
	}
	return "", false, false
}
func orderCustomTrafficRules(rules []config.TrafficCustomRule) []config.TrafficCustomRule {
	if len(rules) == 0 {
		return nil
	}
	normalized := make([]config.TrafficCustomRule, 0, len(rules))
	for _, raw := range rules {
		if nr, err := config.NormalizeTrafficCustomRule(raw); err == nil {
			normalized = append(normalized, nr)
		}
	}
	matchRank := func(mt string) int {
		if r, ok := map[string]int{config.TrafficMatchDomain: 0, config.TrafficMatchDomainSuffix: 1, config.TrafficMatchIPCIDR: 2}[mt]; ok {
			return r
		}
		return 3
	}
	slices.SortStableFunc(normalized, func(a, b config.TrafficCustomRule) int {
		aS, bS := 1, 1
		if a.SourceIP != "" {
			aS = 0
		}
		if b.SourceIP != "" {
			bS = 0
		}
		if c := cmp.Compare(aS, bS); c != 0 {
			return c
		}
		return cmp.Compare(matchRank(a.MatchType), matchRank(b.MatchType))
	})
	return normalized
}
func iterOrderedCustomTrafficRules(rules []config.TrafficCustomRule, groupTags []string, directTag string, isIOS bool, fn func(nr config.TrafficCustomRule, targetOutbound string, isDirect bool, srcCIDR string)) {
	for _, nr := range orderCustomTrafficRules(rules) {
		if isIOS && nr.SourceIP != "" {
			continue
		}
		targetOutbound, isDirect, ok := resolveCustomRuleOutbound(nr.Outbound, groupTags, directTag)
		if !ok {
			continue
		}
		srcCIDR, _ := formatCustomSourceIPCIDR(nr.SourceIP)
		fn(nr, targetOutbound, isDirect, srcCIDR)
	}
}
func compileCustomTrafficRouteRules(rules []config.TrafficCustomRule, groupTags []string, directTag string, isIOS bool) []sboption.RouteRule {
	var out []sboption.RouteRule
	iterOrderedCustomTrafficRules(rules, groupTags, directTag, isIOS, func(nr config.TrafficCustomRule, targetOutbound string, _ bool, srcCIDR string) {
		rule := sboption.RouteRule{Action: "route", Outbound: targetOutbound}
		switch nr.MatchType {
		case config.TrafficMatchDomain:
			rule.Domain = sboption.ListOf(nr.Target)
		case config.TrafficMatchDomainSuffix:
			rule.DomainSuffix = sboption.ListOf(nr.Target)
		case config.TrafficMatchIPCIDR:
			rule.IPCIDR = sboption.ListOf(nr.Target)
		default:
			return
		}
		if srcCIDR != "" {
			rule.SourceIPCIDR = sboption.ListOf(srcCIDR)
		}
		out = append(out, rule)
	})
	return out
}
func compileCustomTrafficDNSRules(rules []config.TrafficCustomRule, groupTags []string, directTag, proxyDNS, directDNS string, isIOS bool) []sboption.DNSRule {
	var out []sboption.DNSRule
	iterOrderedCustomTrafficRules(rules, groupTags, directTag, isIOS, func(nr config.TrafficCustomRule, _ string, isDirect bool, srcCIDR string) {
		if nr.MatchType != config.TrafficMatchDomain && nr.MatchType != config.TrafficMatchDomainSuffix {
			return
		}
		server := proxyDNS
		if isDirect {
			server = directDNS
		}
		if strings.TrimSpace(server) == "" {
			return
		}
		rule := sboption.DNSRule{Server: server}
		if nr.MatchType == config.TrafficMatchDomain {
			rule.Domain = sboption.ListOf(nr.Target)
		} else {
			rule.DomainSuffix = sboption.ListOf(nr.Target)
		}
		if srcCIDR != "" {
			rule.SourceIPCIDR = sboption.ListOf(srcCIDR)
		}
		out = append(out, rule)
	})
	return out
}
func buildCustomTrafficRuleSignatures(prevRules, curRules []config.TrafficCustomRule, groupTags []string, directTag, proxyDNS, directDNS string, isIOS bool) customSignature {
	sig := customSignature{make(map[string]bool), make(map[string]bool)}
	for _, list := range [][]config.TrafficCustomRule{prevRules, curRules} {
		for _, r := range compileCustomTrafficRouteRules(list, groupTags, directTag, isIOS) {
			if c, err := sboption.CanonicalJSON(r); err == nil {
				sig.routeJSONs[c] = true
			}
		}
		for _, d := range compileCustomTrafficDNSRules(list, groupTags, directTag, proxyDNS, directDNS, isIOS) {
			if c, err := sboption.CanonicalJSON(d); err == nil {
				sig.dnsJSONs[c] = true
			}
		}
	}
	return sig
}
func stripCustomTrafficGeneric[R any](rules []R, sig, crMap map[string]bool) []R {
	if len(sig) == 0 {
		return rules
	}
	out := make([]R, 0, len(rules))
	for _, r := range rules {
		if !isProtectedRule(r, crMap) && isProtectedRule(r, sig) {
			continue
		}
		out = append(out, r)
	}
	return out
}
