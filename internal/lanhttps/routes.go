// 文件职责：负责纯内网 HTTPS 反向代理的路由合并、SSRF 仅私网上游校验、主机名安全检查与证书 SAN 列表推导。
package lanhttps

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"singctl/internal/config"
	"slices"
	"strconv"
	"strings"
)

var (
	validHostRe     = regexp.MustCompile(`^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")
)

type EffectiveRoute struct {
	Host               string `json:"host"`
	Target             string `json:"target"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify,omitempty"`
	Source             string `json:"source"`
}

func IsPrivateAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || linkLocalPrefix.Contains(ip) {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || (ip.Is4() && cgnatPrefix.Contains(ip))
}

func ValidateUpstreamURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n;\"'`$\\") {
		return fmt.Errorf("invalid upstream URL %q", raw)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("parse upstream URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("upstream URL %q must use http or https scheme", raw)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("upstream URL %q missing host", raw)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("upstream target %q must be a private/loopback IP (prevent SSRF to public hosts)", host)
	}
	if !IsPrivateAddr(addr) {
		return fmt.Errorf("upstream IP %q is not a private/loopback/Tailscale address", host)
	}
	return nil
}

func ValidateRouteHost(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if trimmed == "" || len(trimmed) > 253 || strings.ContainsAny(trimmed, " \t\r\n/\\;\"'`$") {
		return "", fmt.Errorf("invalid LAN HTTPS host %q", raw)
	}
	if !validHostRe.MatchString(trimmed) {
		return "", fmt.Errorf("invalid LAN HTTPS hostname %q", raw)
	}
	return trimmed, nil
}

func ValidateConfig(cfg config.LANHTTPSConfig, webuiListen string) error {
	if !cfg.Enabled {
		return nil
	}
	port := cfg.EffectiveListenPort()
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid listen_port %d", port)
	}
	if webuiPort := extractPort(webuiListen); webuiPort > 0 && port == webuiPort {
		return fmt.Errorf("LAN HTTPS listen_port (%d) cannot collide with WebUI port %d", port, webuiPort)
	}
	mode := cfg.EffectiveCertMode()
	if mode == config.LANHTTPSCertModeACMECF {
		if _, err := ValidateRouteHost(cfg.Domain); err != nil {
			return fmt.Errorf("acme_cf 模式需要合法域名: %w", err)
		}
		tok := strings.TrimSpace(cfg.CFDNSKey)
		if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
			return errors.New("acme_cf 模式必须配置合法 Cloudflare DNS API Token")
		}
	} else if strings.TrimSpace(cfg.Domain) != "" {
		if _, err := ValidateRouteHost(cfg.Domain); err != nil {
			return err
		}
	}
	for _, r := range cfg.Routes {
		if !r.IsEnabled() {
			continue
		}
		if _, err := ValidateRouteHost(r.Host); err != nil {
			return err
		}
		if err := ValidateUpstreamURL(r.Target); err != nil {
			return err
		}
	}
	return nil
}

func isAdGuardActiveInConfig(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	eng := strings.ToLower(strings.TrimSpace(cfg.DNS.Engine))
	return cfg.DNS.IsEnabled() && (eng == "" || eng == "adguard" || eng == "adguard_home")
}

func ResolveEffectiveRoutes(cfg *config.Config, webuiUpstream, lanIP string, includeAutoFallback bool) []EffectiveRoute {
	var routes []EffectiveRoute
	seen := make(map[string]int)
	add := func(r EffectiveRoute) {
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if key == "" {
			return
		}
		r.Host = key
		if idx, exists := seen[key]; exists {
			routes[idx] = r
			return
		}
		seen[key] = len(routes)
		routes = append(routes, r)
	}

	excluded := make(map[string]struct{})
	if cfg != nil {
		for _, h := range config.NormalizeExcludedHosts(cfg.LANHTTPS.ExcludedHosts) {
			excluded[h] = struct{}{}
		}
	}
	addAuto := func(r EffectiveRoute) {
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if key == "" {
			return
		}
		if _, skip := excluded[key]; skip {
			return
		}
		add(r)
	}
	addBuiltinForBase := func(base string) {
		if base == "" {
			return
		}
		if webuiUpstream != "" {
			addAuto(EffectiveRoute{Host: "singctl." + base, Target: webuiUpstream, Source: "auto"})
		}
		addAuto(EffectiveRoute{Host: "luci." + base, Target: "http://127.0.0.1:80", Source: "auto"})
		addAuto(EffectiveRoute{Host: "router." + base, Target: cmp.Or(webuiUpstream, "http://127.0.0.1:80"), Source: "auto"})
		if isAdGuardActiveInConfig(cfg) {
			dnsWebPort := cfg.DNS.GetWebPort()
			adguardHost := cmp.Or(strings.TrimSpace(lanIP), "127.0.0.1")
			addAuto(EffectiveRoute{Host: "adguard." + base, Target: "http://" + formatHostPort(adguardHost, dnsWebPort), Source: "auto"})
		}
	}

	autoHome := true
	if cfg != nil {
		autoHome = cfg.LANHTTPS.EffectiveAutoHomeDomain()
	}
	suffix := config.DefaultHomeDomainSuffix
	if cfg != nil {
		suffix = cfg.HomeDomain.EffectiveSuffix()
	}

	if autoHome && (includeAutoFallback || (cfg != nil && cfg.HomeDomain.IsEnabled())) {
		addBuiltinForBase(suffix)
		if cfg != nil {
			for _, dev := range cfg.HomeDomain.Devices {
				alias := strings.ToLower(strings.TrimSpace(dev.Alias))
				ip := strings.TrimSpace(dev.IP)
				if alias == "" || ip == "" {
					continue
				}
				if len(dev.Services) > 0 {
					for _, svc := range dev.Services {
						lbl := strings.ToLower(strings.TrimSpace(svc.Label))
						scheme := cmp.Or(strings.ToLower(strings.TrimSpace(svc.Scheme)), "http")
						port := svc.Port
						if lbl == "" || port <= 0 || port > 65535 || (scheme != "http" && scheme != "https") {
							continue
						}
						targetHost := formatHostPort(ip, port)
						addAuto(EffectiveRoute{
							Host:               lbl + "." + alias + "." + suffix,
							Target:             scheme + "://" + targetHost,
							InsecureSkipVerify: scheme == "https",
							Source:             "home_domain",
						})
					}
					continue
				}
				target := "http://" + formatHostPort(ip, 80)
				if lanIP != "" && ip == lanIP && webuiUpstream != "" {
					target = webuiUpstream
				}
				addAuto(EffectiveRoute{
					Host:   alias + "." + suffix,
					Target: target,
					Source: "home_domain",
				})
			}
		}
	}

	if autoHome && cfg != nil && cfg.LANHTTPS.EffectiveCertMode() == config.LANHTTPSCertModeACMECF {
		baseDomain := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.LANHTTPS.Domain), ".")), "*.")
		if validDom, err := ValidateRouteHost(baseDomain); err == nil && validDom != "" && validDom != suffix {
			addBuiltinForBase(validDom)
		}
	}

	if cfg != nil {
		for _, r := range cfg.LANHTTPS.Routes {
			if !r.IsEnabled() {
				continue
			}
			host, err := ValidateRouteHost(r.Host)
			if err != nil {
				continue
			}
			if ValidateUpstreamURL(r.Target) != nil {
				continue
			}
			add(EffectiveRoute{
				Host:               host,
				Target:             strings.TrimSpace(r.Target),
				InsecureSkipVerify: r.InsecureSkipVerify,
				Source:             "custom",
			})
		}
	}
	return routes
}

func BuildManagedDNSRewrites(cfg *config.Config, webuiUpstream, targetIP string) []config.DNSRewriteRule {
	if cfg == nil || !cfg.LANHTTPS.Enabled {
		return nil
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(targetIP))
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
		return nil
	}
	ipStr := addr.Unmap().String()
	routes := ResolveEffectiveRoutes(cfg, cmp.Or(strings.TrimSpace(webuiUpstream), "http://127.0.0.1:8090"), ipStr, true)
	if len(routes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(routes))
	out := make([]config.DNSRewriteRule, 0, len(routes))
	for _, r := range routes {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if host == "" {
			continue
		}
		if _, pErr := netip.ParseAddr(host); pErr == nil {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, config.DNSRewriteRule{Domain: host, Answer: ipStr})
	}
	slices.SortFunc(out, func(a, b config.DNSRewriteRule) int { return cmp.Compare(a.Domain, b.Domain) })
	return out
}

func AreManagedDNSRewritesSynced(cfg *config.Config, webuiUpstream, targetIP string) bool {
	if cfg == nil || !cfg.LANHTTPS.Enabled {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(targetIP))
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	want := BuildManagedDNSRewrites(cfg, webuiUpstream, addr.Unmap().String())
	if len(want) == 0 {
		return true
	}
	have := make(map[string]struct{}, len(cfg.DNS.Rewrites))
	for _, r := range cfg.DNS.Rewrites {
		dom := strings.ToLower(strings.Trim(strings.TrimSpace(r.Domain), "."))
		ans := strings.TrimSpace(r.Answer)
		if dom != "" && ans != "" {
			have[dom+"|"+ans] = struct{}{}
		}
	}
	for _, w := range want {
		if _, ok := have[w.Domain+"|"+w.Answer]; !ok {
			return false
		}
	}
	return true
}

func ManagedExtraDNSDomains(cfg *config.Config) []string {
	if cfg == nil || !cfg.LANHTTPS.Enabled {
		return nil
	}
	suffix := cfg.HomeDomain.EffectiveSuffix()
	isUnderHomeSuffix := func(host string) bool {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	var out []string
	add := func(dom string) {
		d := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), ".")), "*.")
		if d == "" || isUnderHomeSuffix(d) {
			return
		}
		if _, err := netip.ParseAddr(d); err == nil {
			return
		}
		if !validHostRe.MatchString(d) || slices.Contains(out, d) {
			return
		}
		out = append(out, d)
	}
	acmeBase := ""
	if cfg.LANHTTPS.EffectiveCertMode() == config.LANHTTPSCertModeACMECF {
		acmeBase = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.LANHTTPS.Domain), ".")), "*.")
		add(acmeBase)
	}
	for _, r := range cfg.LANHTTPS.Routes {
		if !r.IsEnabled() {
			continue
		}
		if h, err := ValidateRouteHost(r.Host); err == nil {
			if acmeBase != "" && (h == acmeBase || strings.HasSuffix(h, "."+acmeBase)) {
				continue
			}
			add(h)
		}
	}
	slices.Sort(out)
	return out
}

func CollectCertSANs(cfg *config.Config, routes []EffectiveRoute, bindAddrs []string) []string {
	var sans []string
	addSAN := func(s string) {
		trimmed := strings.ToLower(strings.TrimSpace(s))
		if trimmed != "" && !slices.Contains(sans, trimmed) {
			sans = append(sans, trimmed)
		}
	}
	suffix := config.DefaultHomeDomainSuffix
	if cfg != nil {
		suffix = cfg.HomeDomain.EffectiveSuffix()
		if d := strings.TrimSpace(cfg.LANHTTPS.Domain); d != "" {
			addSAN(d)
			if !strings.HasPrefix(d, "*.") {
				addSAN("*." + d)
			}
		}
	}
	addSAN("*." + suffix)
	addSAN(suffix)
	addSAN("singctl." + suffix)
	for _, r := range routes {
		addSAN(r.Host)
	}
	for _, ip := range bindAddrs {
		addSAN(ip)
	}
	addSAN("127.0.0.1")
	return sans
}

func formatHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

func extractPort(addr string) int {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return 0
	}
	if _, portStr, ok := cutLastColon(trimmed); ok {
		p, _ := strconv.Atoi(portStr)
		return p
	}
	return 0
}

func cutLastColon(s string) (string, string, bool) {
	idx := strings.LastIndexByte(s, ':')
	if idx < 0 || idx+1 >= len(s) {
		return "", "", false
	}
	return s[:idx], s[idx+1:], true
}
