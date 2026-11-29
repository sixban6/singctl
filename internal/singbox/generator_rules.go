// 文件职责：负责自定义规则与审计黑名单向 sing-box 强类型配置树（*sboption.Document）的编译、锚点注入与在线幂等同步。
package singbox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"singctl/internal/config"
	log "singctl/internal/logger"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

func hasAnyCustomRules(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return len(EffectiveBlockRules(cfg)) > 0 || len(cfg.Audit.DirectDevices) > 0 ||
		len(cfg.CustomRules.Outbounds) > 0 || len(cfg.CustomRules.DNS) > 0 || len(cfg.CustomRules.Route) > 0
}
func (g *ConfigGenerator) InjectCustomRulesForPlatform(rawJSON, platform string) (string, error) {
	if g == nil || !hasAnyCustomRules(g.config) {
		return rawJSON, nil
	}
	doc, err := sboption.ParseDocument([]byte(rawJSON))
	if err != nil {
		return "", fmt.Errorf("failed to parse config JSON for custom rules: %w", err)
	}
	if err := applyCustomRulesToDoc(g.config, doc, platform); err != nil {
		return "", err
	}
	out, err := doc.MarshalCompact()
	if err != nil {
		return "", fmt.Errorf("failed to marshal config JSON with custom rules: %w", err)
	}
	return out, nil
}
func applyCustomRulesToDoc(cfg *config.Config, doc *sboption.Document, platform string) error {
	if cfg == nil || doc == nil {
		return nil
	}
	blocks, isIOS := EffectiveBlockRules(cfg), strings.EqualFold(strings.TrimSpace(platform), PlatformIOS)
	if len(cfg.CustomRules.Outbounds) > 0 {
		if err := applyCustomOutboundRulesInDoc(doc, cfg.CustomRules.Outbounds); err != nil {
			return err
		}
	}
	if !isIOS {
		for _, b := range blocks {
			if IsBuiltinPCDNTarget(b.Target) {
				_, _, _ = EnsureBuiltinPCDNRuleSetFile(context.Background(), RuleSetCacheDir())
				break
			}
		}
	} else if len(blocks) > 0 {
		filtered := make([]config.BlockRule, 0, len(blocks))
		for _, b := range blocks {
			if strings.TrimSpace(b.SourceIP) != "" {
				continue
			}
			if norm, _ := NormalizeBlockTarget(b.Target); strings.HasPrefix(norm, "ruleset:") && strings.TrimSpace(b.RuleSetURL) == "" && !IsBuiltinPCDNTarget(norm) {
				continue
			}
			filtered = append(filtered, b)
		}
		blocks = filtered
	}
	syncBlockRuleSetDefinitionsInDoc(doc, nil, blocks, !isIOS)
	blockDNS, blockRoute := compileTypedBlockRules(blocks)
	customDNS, err := parseCustomRuleMaps("dns", cfg.CustomRules.DNS, sboption.ParseDNSRuleMap)
	if err != nil {
		return err
	}
	if allDNS := append(blockDNS, customDNS...); len(allDNS) > 0 && doc.DNS != nil {
		doc.DNS.Rules = slices.Insert(doc.DNS.Rules, sboption.CustomDNSInsertIndex(doc.DNS.Rules), allDNS...)
	}
	if len(cfg.CustomRules.Route) > 0 && doc.Route != nil {
		customRoute, rErr := parseCustomRuleMaps("route", cfg.CustomRules.Route, sboption.ParseRouteRuleMap)
		if rErr != nil {
			return rErr
		}
		doc.Route.Rules = slices.Insert(doc.Route.Rules, sboption.CustomRouteInsertIndex(doc.Route.Rules), customRoute...)
	}
	if len(blockRoute) > 0 && doc.Route != nil {
		doc.Route.Rules = slices.Insert(doc.Route.Rules, sboption.BlockRouteInsertIndex(doc.Route.Rules), blockRoute...)
	}
	ApplyDirectDevicesToDoc(doc, cfg.Audit.DirectDevices, platform)
	return nil
}
func parseCustomRuleMaps[T any](kind string, items []map[string]any, fn func(map[string]any) (T, error)) ([]T, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]T, 0, len(items))
	for i, m := range items {
		r, err := fn(m)
		if err != nil {
			return nil, fmt.Errorf("custom_rules.%s[%d]: %w", kind, i, err)
		}
		out = append(out, r)
	}
	return out, nil
}
func toLowerASCIIFast(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c >= 'A' && c <= 'Z') || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// NormalizeBlockTarget 规范化拉黑目标（去除协议头、端口、首尾通配符与空格），并判定其是否为 IP/CIDR。
func NormalizeBlockTarget(raw string) (cleaned string, isIPOrCIDR bool) {
	s := strings.TrimSpace(raw)
	if len(s) >= 8 && strings.EqualFold(s[:8], "ruleset:") {
		tag := SanitizeRuleSetTag(s[8:])
		if tag == "" {
			return "", false
		}
		if IsBuiltinPCDNTag(tag) {
			tag = BuiltinPCDNRuleSetTag
		}
		return "ruleset:" + tag, false
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "||"), "^")
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().String(), true
		}
		s = s[:idx]
	}
	if strings.IndexByte(s, ':') >= 0 {
		if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
			s = h
		}
	}
	s = toLowerASCIIFast(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.Trim(s, "[]"), "*."), ".")))
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return addr.String() + "/32", true
		}
		return addr.String() + "/128", true
	}
	return s, false
}

// NormalizeSourceIPCIDR 将可选的内网源设备 IP 规范化为 CIDR 表达式（如 192.0.2.55 -> 192.0.2.55/32）。
func NormalizeSourceIPCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.IndexByte(s, '/') >= 0 {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().String()
		}
	}
	if strings.IndexByte(s, ':') >= 0 {
		if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
			s = h
		}
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return addr.String() + "/32"
		}
		return addr.String() + "/128"
	}
	return ""
}
func SanitizeRuleSetTag(raw string) string {
	raw = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".srs"), ".json")
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' || r == ' ' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}
func compileTypedBlockRules(blocks []config.BlockRule) (dnsRules []sboption.DNSRule, routeRules []sboption.RouteRule) {
	if len(blocks) == 0 {
		return nil, nil
	}
	type groupBucket struct {
		sourceCIDR                 string
		ruleSets, domains, ipCIDRs []string
	}
	var groups []*groupBucket
	bySource := make(map[string]*groupBucket)
	appendUniq := func(s *[]string, v string) {
		if v != "" && !slices.Contains(*s, v) {
			*s = append(*s, v)
		}
	}
	for _, b := range blocks {
		target, isIP := NormalizeBlockTarget(b.Target)
		if target == "" {
			continue
		}
		srcCIDR := NormalizeSourceIPCIDR(b.SourceIP)
		bucket := bySource[srcCIDR]
		if bucket == nil {
			bucket = &groupBucket{sourceCIDR: srcCIDR}
			bySource[srcCIDR], groups = bucket, append(groups, bucket)
		}
		if tag, ok := strings.CutPrefix(target, "ruleset:"); ok {
			appendUniq(&bucket.ruleSets, tag)
		} else if isIP {
			appendUniq(&bucket.ipCIDRs, target)
		} else {
			appendUniq(&bucket.domains, target)
		}
	}
	for _, g := range groups {
		var srcList sboption.Listable[string]
		if g.sourceCIDR != "" {
			srcList = sboption.ListOf(g.sourceCIDR)
		}
		if len(g.ruleSets) > 0 {
			rs := sboption.ListOf(g.ruleSets...)
			dnsRules = append(dnsRules, sboption.DNSRule{Action: "reject", RuleSet: rs, SourceIPCIDR: srcList.Clone()})
			routeRules = append(routeRules, sboption.RouteRule{Action: "reject", RuleSet: rs.Clone(), SourceIPCIDR: srcList.Clone()})
		}
		if len(g.domains) > 0 {
			ds := sboption.ListOf(g.domains...)
			dnsRules = append(dnsRules, sboption.DNSRule{Action: "reject", DomainSuffix: ds, SourceIPCIDR: srcList.Clone()})
			routeRules = append(routeRules, sboption.RouteRule{Action: "reject", DomainSuffix: ds.Clone(), SourceIPCIDR: srcList.Clone()})
		}
		if len(g.ipCIDRs) > 0 {
			routeRules = append(routeRules, sboption.RouteRule{Action: "reject", IPCIDR: sboption.ListOf(g.ipCIDRs...), SourceIPCIDR: srcList.Clone()})
		}
	}
	return dnsRules, routeRules
}
func SyncBlockRulesInConfigJSON(rawJSON string, oldBlocks, newBlocks []config.BlockRule) (string, error) {
	doc, err := sboption.ParseDocument([]byte(rawJSON))
	if err != nil {
		return "", fmt.Errorf("failed to parse config.json: %w", err)
	}
	syncBlockRuleSetDefinitionsInDoc(doc, oldBlocks, newBlocks, true)
	oldDNS, oldRoute := compileTypedBlockRules(oldBlocks)
	newDNS, newRoute := compileTypedBlockRules(newBlocks)
	if doc.DNS != nil {
		doc.DNS.Rules = removeMatchingRules(doc.DNS.Rules, append(oldDNS, newDNS...))
		if len(newDNS) > 0 {
			doc.DNS.Rules = slices.Insert(doc.DNS.Rules, sboption.CustomDNSInsertIndex(doc.DNS.Rules), newDNS...)
		}
	}
	if doc.Route != nil {
		doc.Route.Rules = removeMatchingRules(doc.Route.Rules, append(oldRoute, newRoute...))
		if len(newRoute) > 0 {
			doc.Route.Rules = slices.Insert(doc.Route.Rules, sboption.BlockRouteInsertIndex(doc.Route.Rules), newRoute...)
		}
	}
	return doc.MarshalPretty()
}
func syncBlockRuleSetDefinitionsInDoc(doc *sboption.Document, oldBlocks, newBlocks []config.BlockRule, allowLocal bool) {
	if doc.Route == nil {
		doc.Route = &sboption.RouteOptions{}
	}
	activeTags, removedBlockTags := make(map[string]config.BlockRule), make(map[string]bool)
	var activeOrder []string
	for _, b := range newBlocks {
		if norm, _ := NormalizeBlockTarget(b.Target); strings.HasPrefix(norm, "ruleset:") {
			if tag := strings.TrimPrefix(norm, "ruleset:"); tag != "" {
				if _, ok := activeTags[tag]; !ok {
					activeOrder = append(activeOrder, tag)
				}
				activeTags[tag] = b
			}
		}
	}
	for _, b := range oldBlocks {
		if norm, _ := NormalizeBlockTarget(b.Target); strings.HasPrefix(norm, "ruleset:") {
			if tag := strings.TrimPrefix(norm, "ruleset:"); strings.HasPrefix(tag, "block-") {
				if _, still := activeTags[tag]; !still {
					removedBlockTags[tag] = true
				}
			}
		}
	}
	kept, presentTags := make([]sboption.RuleSet, 0, len(doc.Route.RuleSet)+len(activeTags)), make(map[string]bool)
	for _, item := range doc.Route.RuleSet {
		if removedBlockTags[item.Tag] {
			continue
		}
		if item.Tag == BuiltinPCDNRuleSetTag {
			if _, still := activeTags[item.Tag]; still {
				continue
			}
		}
		presentTags[item.Tag], kept = true, append(kept, item)
	}
	for _, tag := range activeOrder {
		if presentTags[tag] {
			continue
		}
		b := activeTags[tag]
		if allowLocal {
			localPath := filepath.Join(RuleSetCacheDir(), tag+".srs")
			if info, err := os.Stat(localPath); err == nil && info.Size() > 16 {
				kept = append(kept, sboption.RuleSet{Tag: tag, Type: "local", Format: "binary", Path: localPath})
				continue
			}
		}
		if tag == BuiltinPCDNRuleSetTag {
			kept = append(kept, BuiltinPCDNInlineRuleSet())
		} else if u := strings.TrimSpace(b.RuleSetURL); u != "" {
			kept = append(kept, sboption.RuleSet{Tag: tag, Type: "remote", Format: "binary", URL: u})
		}
	}
	if len(kept) > 0 || (len(removedBlockTags) == 0 && doc.Route.RuleSet != nil) {
		doc.Route.RuleSet = kept
	} else if len(removedBlockTags) > 0 {
		doc.Route.RuleSet = nil
	}
}
func removeMatchingRules[T any](existing, toRemove []T) []T {
	if len(toRemove) == 0 || len(existing) == 0 {
		return existing
	}
	sigs := make(map[string]bool, len(toRemove))
	for _, r := range toRemove {
		if sig, err := sboption.CanonicalJSON(r); err == nil {
			sigs[sig] = true
		}
	}
	kept := make([]T, 0, len(existing))
	for _, r := range existing {
		if sig, err := sboption.CanonicalJSON(r); err == nil && sigs[sig] {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}
func applyCustomOutboundRulesInDoc(doc *sboption.Document, rules []config.OutboundRule) error {
	if doc == nil || len(doc.Outbounds) == 0 {
		return nil
	}
	var allLeafTags []string
	for _, ob := range doc.Outbounds {
		if ob.Tag != "" && !isNonLeafOutboundType(ob.Type) {
			allLeafTags = append(allLeafTags, ob.Tag)
		}
	}
	for idx, rule := range rules {
		targetTag := strings.TrimSpace(rule.Tag)
		if targetTag == "" {
			return fmt.Errorf("custom_rules.outbounds[%d]: tag is required", idx)
		}
		compileOpt := func(expr, kind string) (*regexp.Regexp, error) {
			if expr == "" {
				return nil, nil
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("custom_rules.outbounds[%d] (%s): invalid %s regex %q: %w", idx, targetTag, kind, expr, err)
			}
			return re, nil
		}
		includeRe, err := compileOpt(rule.Include, "include")
		if err != nil {
			return err
		}
		excludeRe, err := compileOpt(rule.Exclude, "exclude")
		if err != nil {
			return err
		}
		obIdx := slices.IndexFunc(doc.Outbounds, func(ob sboption.Outbound) bool { return ob.Tag == targetTag })
		if obIdx < 0 {
			log.Warn("custom_rules.outbounds: 未找到目标出站组 [%s]，已跳过", targetTag)
			continue
		}
		targetOb := &doc.Outbounds[obIdx]
		var candidates []string
		if len(rule.Outbounds) > 0 {
			for _, o := range rule.Outbounds {
				if o == "{all}" {
					candidates = append(candidates, allLeafTags...)
				} else if o != "" {
					candidates = append(candidates, o)
				}
			}
		} else {
			for _, s := range targetOb.Outbounds {
				if s != "" {
					candidates = append(candidates, s)
				}
			}
		}
		finalMembers := candidates
		if (includeRe != nil || excludeRe != nil) && len(candidates) > 0 {
			var filtered []string
			for _, name := range candidates {
				if (excludeRe == nil || !excludeRe.MatchString(name)) && (includeRe == nil || includeRe.MatchString(name)) {
					filtered = append(filtered, name)
				}
			}
			if len(filtered) > 0 {
				finalMembers = filtered
				log.Info("自定义出站组 [%s] 节点过滤已生效: 保留 %d 个，剔除 %d 个", targetTag, len(filtered), len(candidates)-len(filtered))
			} else {
				log.Warn("⚠️ 自定义出站组 [%s] 过滤规则未匹配到任何节点，已自动回退保留原节点池 (%d 个)", targetTag, len(candidates))
			}
		}
		if len(rule.Outbounds) > 0 || includeRe != nil || excludeRe != nil {
			targetOb.Outbounds = slices.Clone(finalMembers)
			if targetOb.Default != "" && len(finalMembers) > 0 && !slices.Contains(finalMembers, targetOb.Default) {
				targetOb.Default = finalMembers[0]
			}
		}
		if rule.URL != "" {
			targetOb.URL = rule.URL
		}
		if rule.Interval != "" {
			targetOb.Interval = rule.Interval
		}
		if rule.Tolerance > 0 {
			targetOb.Tolerance = rule.Tolerance
		}
		if rule.InterruptExistConnections != nil {
			targetOb.InterruptExistConnections = new(*rule.InterruptExistConnections)
		}
		if rule.Default != "" {
			if slices.Contains(finalMembers, rule.Default) || len(finalMembers) == 0 {
				targetOb.Default = rule.Default
			} else {
				log.Warn("custom_rules.outbounds [%s]: 指定的 default=%q 不在候选节点池中，已忽略", targetTag, rule.Default)
			}
		}
	}
	return nil
}
