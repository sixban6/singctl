// 文件职责：负责客户端本地 DNS（AdGuard/SmartDNS vs 安全公网 UDP 兜底）热切换、HomeDomain 内网直连规则置顶、防注入校验及 RFC 6303 私网 PTR NXDOMAIN 防环注入。
package singbox

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	log "singctl/internal/logger"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

const DefaultFallbackPlainUDPDNS, DNSSDBrowseKeyword = "114.114.114.114", "_dns-sd._udp."

var (
	defaultResolvPaths        = []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto", "/etc/resolv.conf"}
	privateReverseDNSSuffixes = []string{
		"0.in-addr.arpa", "10.in-addr.arpa", "127.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa",
		"16.172.in-addr.arpa", "17.172.in-addr.arpa", "18.172.in-addr.arpa", "19.172.in-addr.arpa",
		"20.172.in-addr.arpa", "21.172.in-addr.arpa", "22.172.in-addr.arpa", "23.172.in-addr.arpa",
		"24.172.in-addr.arpa", "25.172.in-addr.arpa", "26.172.in-addr.arpa", "27.172.in-addr.arpa",
		"28.172.in-addr.arpa", "29.172.in-addr.arpa", "30.172.in-addr.arpa", "31.172.in-addr.arpa",
		"c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
	}
)

func IsPublicISPUnicastIPv4(ip net.IP, localIPSet map[string]struct{}) bool {
	return netx.IsPublicISPUnicastIPv4(ip, localIPSet)
}
func ProbeSafeWANFallbackDNS(resolvPaths, localIPs []string) string {
	if len(resolvPaths) == 0 {
		resolvPaths = defaultResolvPaths
	}
	localIPSet := make(map[string]struct{})
	if localIPs != nil {
		for _, raw := range localIPs {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil && ip.To4() != nil {
				localIPSet[ip.To4().String()] = struct{}{}
			}
		}
	} else if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if v4 := ipNet.IP.To4(); v4 != nil {
					localIPSet[v4.String()] = struct{}{}
				}
			}
		}
	}
	for _, p := range resolvPaths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			if idx := strings.IndexAny(line, "#;"); idx >= 0 {
				line = line[:idx]
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 2 || !strings.EqualFold(fields[0], "nameserver") {
				continue
			}
			cand := strings.TrimSpace(fields[1])
			if host, _, err := net.SplitHostPort(cand); err == nil {
				cand = host
			}
			if ip := net.ParseIP(cand); IsPublicISPUnicastIPv4(ip, localIPSet) {
				return ip.To4().String()
			}
		}
	}
	return DefaultFallbackPlainUDPDNS
}
func PatchDNSLocalJSON(rawJSON string, useAdGuard bool, dnsPort int) (string, bool, error) {
	return PatchDNSLocalJSONWithFallback(rawJSON, useAdGuard, dnsPort, "")
}
func PatchDNSLocalJSONWithFallback(rawJSON string, useAdGuard bool, dnsPort int, fallbackPublicIP string) (string, bool, error) {
	if dnsPort <= 0 || dnsPort > 65535 {
		dnsPort = 5353
	}
	return patchDocumentJSON(rawJSON, marshalPrettyNL, true, "", func(doc *sboption.Document) (bool, error) {
		return patchDNSLocalInDoc(doc, useAdGuard, dnsPort, fallbackPublicIP), nil
	})
}
func resolveSafeFallbackPublicIP(fallbackPublicIP string) string {
	if ip := net.ParseIP(strings.TrimSpace(fallbackPublicIP)); IsPublicISPUnicastIPv4(ip, nil) {
		return ip.To4().String()
	}
	return ProbeSafeWANFallbackDNS(nil, nil)
}
func patchDNSLocalInDoc(doc *sboption.Document, useExternal bool, dnsPort int, fallbackPublicIP string) bool {
	if doc == nil || doc.DNS == nil || len(doc.DNS.Servers) == 0 {
		return false
	}
	targetIdx := slices.IndexFunc(doc.DNS.Servers, func(s sboption.DNSServer) bool { return s.Tag == "dns_local" })
	if targetIdx < 0 {
		return false
	}
	desiredSrv := sboption.DNSServer{Tag: "dns_local", Type: "udp", Server: resolveSafeFallbackPublicIP(fallbackPublicIP), ServerPort: 53}
	if useExternal {
		desiredSrv.Server, desiredSrv.ServerPort = "127.0.0.1", dnsPort
	}
	alreadyMatch := dnsServerStructEqual(doc.DNS.Servers[targetIdx], desiredSrv)
	cacheMatch := doc.DNS.DisableCache != nil && *doc.DNS.DisableCache && doc.DNS.Optimistic != nil && !*doc.DNS.Optimistic
	if doc.Experimental != nil && doc.Experimental.CacheFile != nil {
		cf := doc.Experimental.CacheFile
		if cf.StoreDNS == nil || *cf.StoreDNS || (useExternal && (cf.StoreFakeIP == nil || *cf.StoreFakeIP)) {
			cacheMatch = false
		}
	}
	ptrChanged := ensurePrivatePTRBlockRulesInDoc(doc)
	if alreadyMatch && cacheMatch && !ptrChanged {
		return false
	}
	if !alreadyMatch || !cacheMatch {
		doc.DNS.Servers[targetIdx] = desiredSrv
		doc.DNS.DisableCache, doc.DNS.Optimistic = new(true), new(false)
		if doc.Experimental != nil && doc.Experimental.CacheFile != nil {
			doc.Experimental.CacheFile.StoreDNS = new(false)
			if useExternal {
				doc.Experimental.CacheFile.StoreFakeIP = new(false)
			}
		}
	}
	return true
}
func InjectPrivatePTRBlockRules(rawJSON string) (string, error) {
	out, _, err := patchDocumentJSON(rawJSON, marshalCompact, true, "", func(doc *sboption.Document) (bool, error) { return ensurePrivatePTRBlockRulesInDoc(doc), nil })
	return out, err
}
func ensurePrivatePTRBlockRulesInDoc(doc *sboption.Document) bool {
	if doc == nil || doc.DNS == nil {
		return false
	}
	var hasSuffix, hasKeyword bool
	for _, r := range doc.DNS.Rules {
		s, k := sboption.IsManagedPrivatePTRDNSRule(r, privateReverseDNSSuffixes, DNSSDBrowseKeyword)
		hasSuffix, hasKeyword = hasSuffix || s, hasKeyword || k
	}
	if hasSuffix && hasKeyword {
		return false
	}
	var prepend []sboption.DNSRule
	if !hasSuffix {
		prepend = append(prepend, sboption.DNSRule{Action: "predefined", DomainSuffix: sboption.ListOf(privateReverseDNSSuffixes...), Rcode: "NXDOMAIN"})
	}
	if !hasKeyword {
		prepend = append(prepend, sboption.DNSRule{Action: "predefined", DomainKeyword: sboption.ListOf(DNSSDBrowseKeyword), Rcode: "NXDOMAIN"})
	}
	doc.DNS.Rules = append(prepend, doc.DNS.Rules...)
	return true
}
func dnsServerStructEqual(a, b sboption.DNSServer) bool {
	return len(a.Extra) == 0 && len(b.Extra) == 0 && a.Tag == b.Tag && a.Type == b.Type &&
		a.Server == b.Server && a.ServerPort == b.ServerPort && a.Path == b.Path && a.Address == b.Address && a.Detour == b.Detour
}
func readDNSLocalServer(sbConfigPath string) (sboption.DNSServer, bool) {
	path := cmp.Or(strings.TrimSpace(sbConfigPath), constant.SingBoxConfigFile)
	if path == "" {
		return sboption.DNSServer{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return sboption.DNSServer{}, false
	}
	doc, err := sboption.ParseDocument(raw)
	if err != nil || doc.DNS == nil {
		return sboption.DNSServer{}, false
	}
	for _, s := range doc.DNS.Servers {
		if s.Tag == "dns_local" {
			return s, true
		}
	}
	return sboption.DNSServer{}, false
}
func InspectSingBoxDNSLocal(sbConfigPath string) (bool, int) {
	s, ok := readDNSLocalServer(sbConfigPath)
	if !ok || strings.TrimSpace(s.Server) != "127.0.0.1" {
		return false, 0
	}
	return true, cmp.Or(s.ServerPort, 53)
}
func InspectSingBoxDNSLocalTarget(sbConfigPath string) string {
	s, ok := readDNSLocalServer(sbConfigPath)
	if !ok {
		return ""
	}
	typ, host := strings.ToLower(strings.TrimSpace(s.Type)), strings.TrimSpace(s.Server)
	if typ == "" {
		return strings.TrimSpace(s.Address)
	}
	if typ == "udp" {
		return fmt.Sprintf("udp://%s:%d", host, cmp.Or(s.ServerPort, 53))
	}
	if s.ServerPort > 0 {
		return fmt.Sprintf("%s://%s:%d%s", typ, host, s.ServerPort, s.Path)
	}
	return fmt.Sprintf("%s://%s%s", typ, host, s.Path)
}
func SyncLiveSingBoxDNSLocal(ctx context.Context, sbConfigPath, sbWorkConfigPath string, useAdGuard bool, dnsPort int) (bool, error) {
	return SyncLiveSingBoxDNSLocalWithFallback(ctx, sbConfigPath, sbWorkConfigPath, useAdGuard, dnsPort, "")
}
func SyncLiveSingBoxDNSLocalWithFallback(ctx context.Context, sbConfigPath, sbWorkConfigPath string, useAdGuard bool, dnsPort int, fallbackPublicIP string) (bool, error) {
	cfgPath, workPath := cmp.Or(strings.TrimSpace(sbConfigPath), constant.SingBoxConfigFile), cmp.Or(strings.TrimSpace(sbWorkConfigPath), constant.SingBoxWorkConfigFile)
	if cfgPath == "" {
		return false, nil
	}
	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	resolvedFB := ""
	if !useAdGuard {
		resolvedFB = resolveSafeFallbackPublicIP(fallbackPublicIP)
	}
	updatedJSON, changed, err := PatchDNSLocalJSONWithFallback(string(rawBytes), useAdGuard, dnsPort, resolvedFB)
	if err != nil || !changed {
		return false, err
	}
	if err := ApplyLiveSingBoxConfig(ctx, cfgPath, workPath, updatedJSON, "dnslocal"); err != nil {
		return false, err
	}
	if useAdGuard {
		log.Success("已平滑热重载 sing-box：dns_local -> 本地防劫持 DNS (127.0.0.1:%d)", dnsPort)
	} else {
		log.Success("已平滑热重载 sing-box：dns_local -> 运营商/基础公网 DNS (udp://%s:53)", resolvedFB)
	}
	return true, nil
}
func isManagedHomeDomainDNSRule(r sboption.DNSRule, suffix string) bool {
	return r.Server == "dns_local" && r.Action == "" && (r.Invert == nil || !*r.Invert) && r.DomainSuffix.Len() == 1 &&
		r.Domain.IsEmpty() && r.DomainKeyword.IsEmpty() && r.RuleSet.IsEmpty() && r.QueryType.IsEmpty() &&
		strings.EqualFold(strings.Trim(strings.TrimSpace(r.DomainSuffix.Items[0]), "."), suffix)
}
func resolveDirectOutboundTag(doc *sboption.Document) string {
	if doc != nil {
		for _, ob := range doc.Outbounds {
			if strings.EqualFold(strings.TrimSpace(ob.Type), "direct") && strings.TrimSpace(ob.Tag) != "" {
				return strings.TrimSpace(ob.Tag)
			}
		}
	}
	return "direct"
}
func isManagedHomeDomainRouteRule(r sboption.RouteRule, suffix, directTag string) bool {
	out := strings.TrimSpace(r.Outbound)
	return (out == directTag || out == "direct") && (r.Invert == nil || !*r.Invert) && r.DomainSuffix.Len() == 1 &&
		(r.Action == "" || r.Action == "route") && r.Domain.IsEmpty() && r.DomainKeyword.IsEmpty() &&
		r.RuleSet.IsEmpty() && r.IPCIDR.IsEmpty() && r.Protocol.IsEmpty() &&
		strings.EqualFold(strings.Trim(strings.TrimSpace(r.DomainSuffix.Items[0]), "."), suffix)
}
func ensureHomeDomainRulesInDoc(doc *sboption.Document, suffix, prevSuffix string) bool {
	if doc == nil {
		return false
	}
	normSfx := ""
	if strings.TrimSpace(suffix) != "" {
		if n, err := config.NormalizeHomeDomainSuffix(suffix); err == nil {
			normSfx = n
		}
	}
	normPrev, changed := strings.ToLower(strings.Trim(strings.TrimSpace(prevSuffix), ".")), false
	if doc.DNS != nil && slices.ContainsFunc(doc.DNS.Servers, func(s sboption.DNSServer) bool { return s.Tag == "dns_local" }) {
		rules, dnsChanged := doc.DNS.Rules, false
		if normPrev != "" && normPrev != normSfx {
			if filtered := slices.DeleteFunc(slices.Clone(rules), func(r sboption.DNSRule) bool { return isManagedHomeDomainDNSRule(r, normPrev) }); len(filtered) != len(rules) {
				rules, dnsChanged = filtered, true
			}
		}
		if normSfx != "" && !slices.ContainsFunc(rules, func(r sboption.DNSRule) bool { return isManagedHomeDomainDNSRule(r, normSfx) }) {
			insertAt := 0
			for i, r := range rules {
				if isSfx, isKw := sboption.IsManagedPrivatePTRDNSRule(r, privateReverseDNSSuffixes, DNSSDBrowseKeyword); isSfx || isKw {
					insertAt = i + 1
				} else {
					break
				}
			}
			rules, dnsChanged = slices.Insert(slices.Clone(rules), insertAt, sboption.DNSRule{DomainSuffix: sboption.ListOf(normSfx), Server: "dns_local"}), true
		}
		if dnsChanged {
			doc.DNS.Rules, changed = rules, true
		}
	}
	if doc.Route != nil {
		directTag := resolveDirectOutboundTag(doc)
		rules, routeChanged := doc.Route.Rules, false
		if normPrev != "" && normPrev != normSfx {
			if filtered := slices.DeleteFunc(slices.Clone(rules), func(r sboption.RouteRule) bool { return isManagedHomeDomainRouteRule(r, normPrev, directTag) }); len(filtered) != len(rules) {
				rules, routeChanged = filtered, true
			}
		}
		if normSfx != "" {
			if healed := slices.DeleteFunc(slices.Clone(rules), func(r sboption.RouteRule) bool {
				return isManagedHomeDomainRouteRule(r, normSfx, directTag) && strings.TrimSpace(r.Outbound) != directTag
			}); len(healed) != len(rules) {
				rules, routeChanged = healed, true
			}
			if !slices.ContainsFunc(rules, func(r sboption.RouteRule) bool {
				return isManagedHomeDomainRouteRule(r, normSfx, directTag) && strings.TrimSpace(r.Outbound) == directTag
			}) {
				insertAt := 0
				for i, r := range rules {
					if r.Action == "sniff" || r.Action == "hijack-dns" || slices.Contains(r.Protocol.Slice(), "dns") {
						insertAt = i + 1
					} else {
						break
					}
				}
				rules, routeChanged = slices.Insert(slices.Clone(rules), insertAt, sboption.RouteRule{DomainSuffix: sboption.ListOf(normSfx), Outbound: directTag}), true
			}
		}
		if routeChanged {
			doc.Route.Rules, changed = rules, true
		}
	}
	return changed
}
func PatchHomeDomainDNSJSON(rawJSON, suffix, prevSuffix string) (string, bool, error) {
	return patchDocumentJSON(rawJSON, marshalPrettyNL, true, "", func(doc *sboption.Document) (bool, error) {
		return ensureHomeDomainRulesInDoc(doc, suffix, prevSuffix), nil
	})
}
func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
func isValidHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			if c := label[i]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidateDNSRewriteRule 严格校验内网自定义 DNS 重写规则（防换行/RR/命令注入）。
func ValidateDNSRewriteRule(rule config.DNSRewriteRule) error {
	rawDomain, rawAnswer := strings.TrimSpace(rule.Domain), strings.TrimSpace(rule.Answer)
	if rawDomain == "" || rawAnswer == "" {
		return fmt.Errorf("DNS 重写规则域名与应答 IP 均不能为空")
	}
	if hasControlOrWhitespace(rawDomain) || hasControlOrWhitespace(rawAnswer) {
		return fmt.Errorf("DNS 重写规则包含非法空白或控制字符")
	}
	d, _ := strings.CutPrefix(strings.ToLower(strings.TrimSuffix(rawDomain, ".")), "*.")
	if strings.Contains(d, "*") || !isValidHostname(d) {
		return fmt.Errorf("DNS 重写域名 %q 非法", rule.Domain)
	}
	if addr, err := netip.ParseAddr(rawAnswer); err != nil || addr.Zone() != "" {
		return fmt.Errorf("DNS 重写目标 %q 不是合法 IPv4/IPv6 地址", rule.Answer)
	}
	return nil
}

// ExtractSubscriptionDomains 从客户端订阅列表中提取去重后的合法域名集合（用于防广告/PCDN 误杀）。
func ExtractSubscriptionDomains(cfg *config.Config) []string {
	if cfg == nil || len(cfg.Subs) == 0 {
		return nil
	}
	out := make([]string, 0, len(cfg.Subs))
	for _, sub := range cfg.Subs {
		if rawURL := strings.TrimSpace(sub.URL); rawURL != "" {
			if u, err := url.Parse(rawURL); err == nil {
				host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
				if host != "" && host != "localhost" && isValidHostname(host) && !slices.Contains(out, host) {
					out = append(out, host)
				}
			}
		}
	}
	return out
}
