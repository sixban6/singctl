// 文件职责：承载 iOS SFI 客户端专属沙盒兼容性裁剪、GitHub 镜像前缀剥离、50MB 内存红线规则集筛选及静态兼容校验。
package singbox

import (
	"fmt"
	"singctl/internal/constant"
	"singctl/internal/singbox/sboption"
	"slices"
	"strconv"
	"strings"
)

func AdaptIOSConfig(rawJSON, mirrorURL string) (string, error) {
	return AdaptIOSConfigForVersion(rawJSON, mirrorURL, constant.SingBoxTargetTemplateVersion)
}
func AdaptIOSConfigForVersion(rawJSON, mirrorURL, singBoxVer string) (string, error) {
	out, _, err := patchDocumentJSON(rawJSON, marshalCompact, true, "ios adapt: parse config JSON", func(doc *sboption.Document) (bool, error) {
		adaptIOSConfigInDoc(doc, mirrorURL, singBoxVer)
		return true, nil
	})
	return out, err
}
func adaptIOSConfigInDoc(doc *sboption.Document, mirrorURL, singBoxVer string) {
	if doc == nil {
		return
	}
	sanitizeLegacyTransportProtocolInDoc(doc)
	isLegacy := isLegacySingBoxPre114(singBoxVer)
	doc.Services = nil
	if isLegacy {
		doc.HTTPClients = nil
	}
	if doc.Experimental != nil {
		if ca := doc.Experimental.ClashAPI; ca != nil {
			ca.ExternalUI, ca.ExternalUIDownloadURL, ca.ExternalUIDownloadDetour = "", "", ""
		}
		if cf := doc.Experimental.CacheFile; cf != nil {
			doc.Experimental.CacheFile = &sboption.CacheFileOptions{Enabled: new(cf.Enabled == nil || *cf.Enabled)}
		}
	}
	if doc.DNS != nil {
		doc.DNS.Optimistic = nil
		if doc.DNS.DisableCache != nil && *doc.DNS.DisableCache {
			doc.DNS.IndependentCache = nil
		}
		if doc.DNS.Rules != nil {
			doc.DNS.Rules = stripRuleSetTagFromDNSRules(doc.DNS.Rules, "geosite-ad2")
		}
	}
	if doc.Route == nil {
		doc.HTTPClients = nil
		return
	}
	doc.Route.DefaultMark = 0
	if isLegacy {
		doc.Route.DefaultHTTPClient = ""
	}
	if doc.Route.Rules != nil {
		doc.Route.Rules = stripRuleSetTagFromRouteRules(doc.Route.Rules, "geosite-ad2")
	}
	referenced := make(map[string]bool)
	collectReferencedRouteRuleSets(doc.Route.Rules, referenced)
	if doc.DNS != nil {
		collectReferencedDNSRuleSets(doc.DNS.Rules, referenced)
	}
	hasRemoteRS, preferredDetour := false, pickPreferredIOSDetour(doc.Outbounds)
	if doc.Route.RuleSet != nil {
		keptRS := make([]sboption.RuleSet, 0, len(doc.Route.RuleSet))
		for _, rs := range doc.Route.RuleSet {
			tag := strings.TrimSpace(rs.Tag)
			if tag == "geosite-ad2" || (len(referenced) > 0 && tag != "" && !referenced[tag]) {
				continue
			}
			cp := rs.Clone()
			if cp.Type == "remote" || strings.TrimSpace(cp.URL) != "" {
				hasRemoteRS = true
				if cleanedURL := stripMirrorPrefix(cp.URL, mirrorURL); cleanedURL != "" {
					cp.URL = cleanedURL
				}
				cp.HTTPClient, cp.DownloadDetour = "", ""
				if isLegacy && preferredDetour != "" {
					cp.DownloadDetour = preferredDetour
				}
			}
			keptRS = append(keptRS, cp)
		}
		doc.Route.RuleSet = keptRS
	}
	if !isLegacy {
		if !hasRemoteRS {
			doc.HTTPClients, doc.Route.DefaultHTTPClient = nil, ""
		} else if preferredDetour != "" && !isEmptyDirectOutboundTag(doc.Outbounds, preferredDetour) {
			doc.HTTPClients, doc.Route.DefaultHTTPClient = []sboption.HTTPClient{{Tag: "hc-proxy", Detour: preferredDetour}}, "hc-proxy"
		} else {
			doc.HTTPClients, doc.Route.DefaultHTTPClient = []sboption.HTTPClient{{Tag: "hc-direct"}}, "hc-direct"
		}
	}
}
func isLegacySingBoxPre114(ver string) bool {
	s := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(ver), "vV"))
	parts := strings.Split(s, ".")
	if s == "" || len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minorPart := parts[1]
	if idx := strings.IndexAny(minorPart, "-+_ "); idx >= 0 {
		minorPart = minorPart[:idx]
	}
	minor, err2 := strconv.Atoi(minorPart)
	return err1 == nil && err2 == nil && (major < 1 || (major == 1 && minor < 14))
}
func isEmptyDirectOutboundTag(outbounds []sboption.Outbound, targetTag string) bool {
	if targetTag == "" {
		return true
	}
	for _, ob := range outbounds {
		if strings.TrimSpace(ob.Tag) == targetTag {
			return strings.EqualFold(strings.TrimSpace(ob.Type), "direct") && ob.Server == "" && ob.ServerPort == 0 && len(ob.Extra) == 0
		}
	}
	return false
}
func stripRuleSetTagGeneric[R any](rules []R, dropTag string,
	inspect func(R) (typ, mode string, subs []R, rs sboption.Listable[string]),
	rebuild func(R, []R, sboption.Listable[string], bool, bool) R) []R {
	out := make([]R, 0, len(rules))
	for _, r := range rules {
		typ, mode, subs, rs := inspect(r)
		var nextSubs []R
		if subs != nil {
			nextSubs = stripRuleSetTagGeneric(subs, dropTag, inspect, rebuild)
			if len(nextSubs) == 0 || (typ == "logical" && mode == "and" && len(nextSubs) < len(subs)) {
				continue
			}
		}
		var nextRS sboption.Listable[string]
		setRS := false
		if !rs.IsEmpty() && slices.Contains(rs.Slice(), dropTag) {
			filtered := slices.DeleteFunc(slices.Clone(rs.Slice()), func(t string) bool { return t == dropTag })
			if len(filtered) == 0 {
				continue
			}
			nextRS, setRS = sboption.Listable[string]{Items: filtered, Scalar: rs.Scalar}, true
		}
		out = append(out, rebuild(r, nextSubs, nextRS, subs != nil, setRS))
	}
	return out
}
func stripRuleSetTagFromRouteRules(rules []sboption.RouteRule, dropTag string) []sboption.RouteRule {
	return stripRuleSetTagGeneric(rules, dropTag,
		func(r sboption.RouteRule) (string, string, []sboption.RouteRule, sboption.Listable[string]) {
			return r.Type, r.Mode, r.Rules, r.RuleSet
		},
		func(r sboption.RouteRule, subs []sboption.RouteRule, rs sboption.Listable[string], setSubs, setRS bool) sboption.RouteRule {
			cp := r.Clone()
			if setSubs {
				cp.Rules = subs
			}
			if setRS {
				cp.RuleSet = rs
			}
			return cp
		})
}
func stripRuleSetTagFromDNSRules(rules []sboption.DNSRule, dropTag string) []sboption.DNSRule {
	return stripRuleSetTagGeneric(rules, dropTag,
		func(r sboption.DNSRule) (string, string, []sboption.DNSRule, sboption.Listable[string]) {
			return r.Type, r.Mode, r.Rules, r.RuleSet
		},
		func(r sboption.DNSRule, subs []sboption.DNSRule, rs sboption.Listable[string], setSubs, setRS bool) sboption.DNSRule {
			cp := r.Clone()
			if setSubs {
				cp.Rules = subs
			}
			if setRS {
				cp.RuleSet = rs
			}
			return cp
		})
}
func collectReferencedRuleSetsGeneric[R any](rules []R, out map[string]bool, inspect func(R) ([]string, []R)) {
	for _, r := range rules {
		tags, subs := inspect(r)
		for _, tag := range tags {
			out[tag] = true
		}
		if len(subs) > 0 {
			collectReferencedRuleSetsGeneric(subs, out, inspect)
		}
	}
}
func collectReferencedRouteRuleSets(rules []sboption.RouteRule, out map[string]bool) {
	collectReferencedRuleSetsGeneric(rules, out, func(r sboption.RouteRule) ([]string, []sboption.RouteRule) { return r.RuleSet.Slice(), r.Rules })
}
func collectReferencedDNSRuleSets(rules []sboption.DNSRule, out map[string]bool) {
	collectReferencedRuleSetsGeneric(rules, out, func(r sboption.DNSRule) ([]string, []sboption.DNSRule) { return r.RuleSet.Slice(), r.Rules })
}
func pickPreferredIOSDetour(outbounds []sboption.Outbound) string {
	var tags []string
	firstGroup := ""
	for _, ob := range outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			continue
		}
		tags = append(tags, tag)
		if typ := strings.ToLower(strings.TrimSpace(ob.Type)); firstGroup == "" && (typ == "selector" || typ == "urltest" || typ == "fallback") {
			firstGroup = tag
		}
	}
	for _, c := range []string{"Proxy", "#Auto"} {
		if slices.Contains(tags, c) {
			return c
		}
	}
	if firstGroup != "" {
		return firstGroup
	}
	if slices.Contains(tags, "#DC") {
		return "#DC"
	}
	return ""
}
func stripMirrorPrefix(rawURL, mirrorURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	if m := strings.TrimRight(strings.TrimSpace(mirrorURL), "/"); m != "" {
		for _, pfx := range []string{m + "/", m} {
			if rest, ok := strings.CutPrefix(u, pfx); ok && (strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://")) {
				u = rest
				break
			}
		}
	}
	for _, marker := range []string{"/https://", "/http://"} {
		if schemeIdx := strings.Index(u, "://"); schemeIdx >= 0 {
			searchFrom := schemeIdx + 3
			if relIdx := strings.Index(u[searchFrom:], marker); relIdx >= 0 {
				if !strings.ContainsAny(u[:searchFrom+relIdx], "?#") {
					return strings.TrimPrefix(u[searchFrom+relIdx:], "/")
				}
			}
		}
	}
	return u
}
func CheckIOSCompatibility(jsonStr string) error {
	doc, err := sboption.ParseDocument([]byte(jsonStr))
	if err != nil {
		return fmt.Errorf("ios check: invalid JSON: %w", err)
	}
	if doc.Route != nil && doc.Route.DefaultMark != 0 {
		return fmt.Errorf("ios check: route.default_mark (%d) 在 iOS SFI 沙盒中不受支持", doc.Route.DefaultMark)
	}
	if doc.Experimental != nil {
		if ca := doc.Experimental.ClashAPI; ca != nil && strings.TrimSpace(ca.ExternalUI) != "" {
			return fmt.Errorf("ios check: clash_api.external_ui (%q) 指向沙盒外路径，iOS SFI 无法读取", strings.TrimSpace(ca.ExternalUI))
		}
		if cf := doc.Experimental.CacheFile; cf != nil && strings.TrimSpace(cf.Path) != "" {
			return fmt.Errorf("ios check: cache_file.path (%q) 指向沙盒外路径，iOS SFI 无法读取", strings.TrimSpace(cf.Path))
		}
	}
	if len(doc.Services) > 0 {
		return fmt.Errorf("ios check: services 字段在 iOS SFI 中不兼容（包含 %d 项）", len(doc.Services))
	}
	if doc.Route != nil {
		for _, rs := range doc.Route.RuleSet {
			if rs.Type == "local" || strings.TrimSpace(rs.Path) != "" {
				return fmt.Errorf("ios check: 规则集 %q 使用了 type=local 或本地 path, iPhone 沙盒无法读取本地路径, 请用 --platform ios 重新生成(自动保留远程规则集)", rs.Tag)
			}
		}
	}
	return nil
}
