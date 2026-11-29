// 文件职责：维护去广告规则集（geosite-ad1/ad2）反选放行白名单的编译阶段注入与在线差量热同步。
package singbox

import (
	"net"
	"net/url"
	"regexp"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

var adBlockWhitelistDomainRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

func NormalizeWhitelistDomain(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\x00;'\"`\\") {
		return "", false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "@@"), "||")
	if idx := strings.IndexByte(s, '^'); idx >= 0 {
		s = s[:idx]
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		if _, ipNet, err := net.ParseCIDR(s); err == nil && ipNet != nil {
			return "", false
		}
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	s = strings.Trim(strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.Trim(s, "[]"), "*."))), ".")
	if s == "" || len(s) > 253 || s == "localhost" || net.ParseIP(s) != nil || strings.Contains(s, "..") || !adBlockWhitelistDomainRe.MatchString(s) {
		return "", false
	}
	return s, true
}
func EffectiveAdBlockWhitelist(cfg *config.Config) []string {
	explicitlyBlocked, wechatBlocked := make(map[string]struct{}), make(map[string]struct{})
	if cfg != nil {
		for _, b := range cfg.CustomRules.Block {
			if strings.TrimSpace(b.SourceIP) == "" {
				if norm, isIP := NormalizeBlockTarget(b.Target); !isIP && norm != "" && !strings.HasPrefix(norm, "ruleset:") {
					explicitlyBlocked[norm] = struct{}{}
				}
			}
		}
	}
	if IsWeChatHTTPDNSRejectActive(cfg) {
		for _, wd := range WeChatProprietaryHTTPDNSDomains() {
			if dom, ok := NormalizeWhitelistDomain(wd); ok {
				wechatBlocked[dom] = struct{}{}
			}
		}
	}
	seen := make(map[string]struct{}, len(constant.DefaultAdBlockSafeDomains)+8)
	for _, safeDom := range constant.DefaultAdBlockSafeDomains {
		if dom, ok := NormalizeWhitelistDomain(safeDom); ok {
			if _, blk := explicitlyBlocked[dom]; !blk {
				if _, wx := wechatBlocked[dom]; !wx {
					seen[dom] = struct{}{}
				}
			}
		}
	}
	if cfg != nil {
		for _, list := range [][]string{cfg.DNS.Whitelist, cfg.Audit.Whitelist, ExtractSubscriptionDomains(cfg)} {
			for _, item := range list {
				if dom, ok := NormalizeWhitelistDomain(item); ok {
					seen[dom] = struct{}{}
				}
			}
		}
	}
	return sortedDomainSet(seen)
}
func toNormalizedDomainSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, raw := range items {
		if dom, ok := NormalizeWhitelistDomain(raw); ok {
			set[dom] = struct{}{}
		}
	}
	return set
}
func sortedDomainSet(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for dom := range set {
		out = append(out, dom)
	}
	slices.Sort(out)
	return out
}
func ruleSetTagsHaveAdBlock(tags []string) bool {
	return slices.Contains(tags, "geosite-ad1") || slices.Contains(tags, "geosite-ad2")
}
func mergeInvertSuffixList(existing []string, oldSet, newSet map[string]struct{}) []string {
	merged := make(map[string]struct{}, len(existing)+len(newSet))
	for _, raw := range existing {
		dom, ok := NormalizeWhitelistDomain(raw)
		if !ok {
			if t := strings.TrimSpace(raw); t != "" {
				merged[t] = struct{}{}
			}
			continue
		}
		if _, wasOld := oldSet[dom]; wasOld {
			if _, keep := newSet[dom]; keep {
				merged[dom] = struct{}{}
			}
			continue
		}
		merged[dom] = struct{}{}
	}
	for dom := range newSet {
		merged[dom] = struct{}{}
	}
	return sortedDomainSet(merged)
}

type adRuleView[R any] struct {
	action       func(R) string
	setAction    func(*R, string)
	typ, mode    func(R) string
	ruleSet      func(R) sboption.Listable[string]
	invert       func(R) *bool
	domainSuffix func(R) sboption.Listable[string]
	setDomSuffix func(*R, sboption.Listable[string])
	subRules     func(R) []R
	setSubRules  func(*R, []R)
	isPureInvert func(R) bool
	clone        func(R) R
	makeLogical  func(action string, rules []R) R
	makeInvRule  func(domains []string) R
}

func syncGenericAdBlockRule[R any](r R, oldSet, newSet map[string]struct{}, v adRuleView[R]) (R, bool) {
	if !strings.EqualFold(strings.TrimSpace(v.action(r)), "reject") {
		return r, false
	}
	if v.typ(r) == "" && ruleSetTagsHaveAdBlock(v.ruleSet(r).Slice()) {
		if len(newSet) == 0 {
			return r, false
		}
		base := v.clone(r)
		v.setAction(&base, "")
		return v.makeLogical(v.action(r), []R{base, v.makeInvRule(sortedDomainSet(newSet))}), true
	}
	if v.typ(r) != "logical" || v.mode(r) != "and" || len(v.subRules(r)) == 0 {
		return r, false
	}
	hasAdSub, invIdx := false, -1
	for i, sub := range v.subRules(r) {
		if ruleSetTagsHaveAdBlock(v.ruleSet(sub).Slice()) {
			hasAdSub = true
		}
		if inv := v.invert(sub); invIdx < 0 && inv != nil && *inv && (!v.domainSuffix(sub).IsEmpty() || v.isPureInvert(sub)) {
			invIdx = i
		}
	}
	if !hasAdSub {
		return r, false
	}
	out := v.clone(r)
	subs := v.subRules(out)
	if invIdx >= 0 {
		prev := v.domainSuffix(subs[invIdx]).Slice()
		merged := mergeInvertSuffixList(prev, oldSet, newSet)
		if len(merged) == 0 && v.isPureInvert(subs[invIdx]) {
			subs = slices.Delete(subs, invIdx, invIdx+1)
			v.setSubRules(&out, subs)
			if len(subs) == 1 && v.typ(subs[0]) == "" {
				unwrapped := v.clone(subs[0])
				v.setAction(&unwrapped, v.action(out))
				return unwrapped, true
			}
			return out, true
		}
		if slices.Equal(prev, merged) {
			return r, false
		}
		v.setDomSuffix(&subs[invIdx], sboption.ListOf(merged...))
		v.setSubRules(&out, subs)
		return out, true
	}
	if len(newSet) == 0 {
		return r, false
	}
	v.setSubRules(&out, append(subs, v.makeInvRule(sortedDomainSet(newSet))))
	return out, true
}

var (
	dnsAdRuleView = adRuleView[sboption.DNSRule]{
		action: func(r sboption.DNSRule) string { return r.Action }, setAction: func(r *sboption.DNSRule, a string) { r.Action = a },
		typ: func(r sboption.DNSRule) string { return r.Type }, mode: func(r sboption.DNSRule) string { return r.Mode },
		ruleSet: func(r sboption.DNSRule) sboption.Listable[string] { return r.RuleSet }, invert: func(r sboption.DNSRule) *bool { return r.Invert },
		domainSuffix: func(r sboption.DNSRule) sboption.Listable[string] { return r.DomainSuffix }, setDomSuffix: func(r *sboption.DNSRule, l sboption.Listable[string]) { r.DomainSuffix = l },
		subRules: func(r sboption.DNSRule) []sboption.DNSRule { return r.Rules }, setSubRules: func(r *sboption.DNSRule, s []sboption.DNSRule) { r.Rules = s },
		clone: func(r sboption.DNSRule) sboption.DNSRule { return r.Clone() },
		isPureInvert: func(r sboption.DNSRule) bool {
			return r.Invert != nil && *r.Invert && r.Type == "" && r.Action == "" && len(r.Extra) == 0 && r.RuleSet.IsEmpty() && r.Domain.IsEmpty() && r.DomainKeyword.IsEmpty() && r.DomainRegex.IsEmpty() && r.SourceIPCIDR.IsEmpty() && r.QueryType.IsEmpty() && r.ClashMode == ""
		},
		makeLogical: func(action string, rules []sboption.DNSRule) sboption.DNSRule {
			return sboption.DNSRule{Type: "logical", Mode: "and", Action: action, Rules: rules}
		},
		makeInvRule: func(domains []string) sboption.DNSRule {
			return sboption.DNSRule{Invert: new(true), DomainSuffix: sboption.ListOf(domains...)}
		},
	}
	routeAdRuleView = adRuleView[sboption.RouteRule]{
		action: func(r sboption.RouteRule) string { return r.Action }, setAction: func(r *sboption.RouteRule, a string) { r.Action = a },
		typ: func(r sboption.RouteRule) string { return r.Type }, mode: func(r sboption.RouteRule) string { return r.Mode },
		ruleSet: func(r sboption.RouteRule) sboption.Listable[string] { return r.RuleSet }, invert: func(r sboption.RouteRule) *bool { return r.Invert },
		domainSuffix: func(r sboption.RouteRule) sboption.Listable[string] { return r.DomainSuffix }, setDomSuffix: func(r *sboption.RouteRule, l sboption.Listable[string]) { r.DomainSuffix = l },
		subRules: func(r sboption.RouteRule) []sboption.RouteRule { return r.Rules }, setSubRules: func(r *sboption.RouteRule, s []sboption.RouteRule) { r.Rules = s },
		clone: func(r sboption.RouteRule) sboption.RouteRule { return r.Clone() },
		isPureInvert: func(r sboption.RouteRule) bool {
			return r.Invert != nil && *r.Invert && r.Type == "" && r.Action == "" && len(r.Extra) == 0 && r.RuleSet.IsEmpty() && r.Domain.IsEmpty() && r.DomainKeyword.IsEmpty() && r.DomainRegex.IsEmpty() && r.IPCIDR.IsEmpty() && r.SourceIPCIDR.IsEmpty() && r.Network.IsEmpty() && r.Protocol.IsEmpty() && r.Port.IsEmpty() && r.PortRange.IsEmpty() && r.IPIsPrivate == nil && r.ClashMode == ""
		},
		makeLogical: func(action string, rules []sboption.RouteRule) sboption.RouteRule {
			return sboption.RouteRule{Type: "logical", Mode: "and", Action: action, Rules: rules}
		},
		makeInvRule: func(domains []string) sboption.RouteRule {
			return sboption.RouteRule{Invert: new(true), DomainSuffix: sboption.ListOf(domains...)}
		},
	}
)

func ApplyAdBlockWhitelistToDoc(doc *sboption.Document, oldManaged, newManaged []string) bool {
	if doc == nil {
		return false
	}
	oldSet, newSet, changed := toNormalizedDomainSet(oldManaged), toNormalizedDomainSet(newManaged), false
	if doc.DNS != nil {
		for i := range doc.DNS.Rules {
			if updated, ok := syncGenericAdBlockRule(doc.DNS.Rules[i], oldSet, newSet, dnsAdRuleView); ok {
				doc.DNS.Rules[i], changed = updated, true
			}
		}
	}
	if doc.Route != nil {
		for i := range doc.Route.Rules {
			if updated, ok := syncGenericAdBlockRule(doc.Route.Rules[i], oldSet, newSet, routeAdRuleView); ok {
				doc.Route.Rules[i], changed = updated, true
			}
		}
	}
	return changed
}
func SyncAdBlockWhitelistInConfigJSON(rawJSON string, oldManaged, newManaged []string) (string, bool, error) {
	return patchDocumentJSON(rawJSON, marshalPretty, false, "", func(doc *sboption.Document) (bool, error) {
		return ApplyAdBlockWhitelistToDoc(doc, oldManaged, newManaged), nil
	})
}
