// 文件职责：负责 AdGuard Home 加密 DNS 上游预设、防死锁归一化、Wireformat 并发探测及透明代理直连放行。
package adguard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/constant"

	"gopkg.in/yaml.v3"
)

type UpstreamPreset struct {
	Address     string `json:"address"`
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	Recommended bool   `json:"recommended"`
}
type UpstreamServerInfo struct {
	Address  string `json:"address"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
}
type UpstreamProbeItem struct {
	Address   string `json:"address"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Healthy   bool   `json:"healthy"`
	LatencyMs int64  `json:"latencyMs"`
	Resolved  string `json:"resolved,omitempty"`
	Fastest   bool   `json:"fastest,omitempty"`
	Error     string `json:"error,omitempty"`
}
type ProbeReport struct {
	Healthy           bool                `json:"healthy"`
	DNSAddr           string              `json:"dnsAddr"`
	Domain            string              `json:"domain"`
	Resolved          string              `json:"resolved,omitempty"`
	LatencyMs         int64               `json:"latencyMs"`
	UpstreamMode      string              `json:"upstreamMode"`
	UpstreamModeLabel string              `json:"upstreamModeLabel"`
	FastestUpstream   string              `json:"fastestUpstream,omitempty"`
	FastestName       string              `json:"fastestName,omitempty"`
	FastestLatencyMs  int64               `json:"fastestLatencyMs,omitempty"`
	Upstreams         []UpstreamProbeItem `json:"upstreams"`
	Error             string              `json:"error,omitempty"`
}

var (
	builtinBypassIPv4Set          = map[string]struct{}{"223.5.5.5": {}, "223.6.6.6": {}, "1.12.12.12": {}, "120.53.53.53": {}}
	validIPv4LiteralRe            = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`)
	disallowedLocalDomainSuffixes = []string{".local", ".localhost", ".lan", ".home.arpa", ".internal", ".arpa"}
	schemeProtocolTable           = []struct{ prefix, proto string }{{"https://", "DoH"}, {"h3://", "DoH3"}, {"tls://", "DoT"}, {"quic://", "DoQ"}, {"udp://", "Gateway"}}
	providerRules                 = []struct {
		name            string
		exact, suffixes []string
	}{
		{"阿里云公共 DNS", []string{"223.5.5.5", "223.6.6.6", "dns.alidns.com"}, []string{".alidns.com"}},
		{"腾讯云 DNSPod", []string{"1.12.12.12", "120.53.53.53", "doh.pub", "dot.pub"}, nil}, {"OneDNS", []string{"onedns.net"}, []string{".onedns.net"}},
		{"360 安全 DNS", []string{"360.cn"}, []string{".360.cn"}},
		{"Cloudflare DNS", []string{"1.1.1.1", "1.0.0.1", "one.one.one.one", "cloudflare-dns.com"}, []string{".cloudflare-dns.com"}},
		{"Google DNS", []string{"8.8.8.8", "8.8.4.4", "dns.google"}, nil}, {"Quad9 DNS", []string{"9.9.9.9", "149.112.112.112", "quad9.net"}, []string{".quad9.net"}},
	}
)

func DefaultUpstreams() []string {
	return []string{"quic://223.5.5.5:853", "quic://223.6.6.6:853", "https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query", "https://1.12.12.12/dns-query"}
}
func CuratedUpstreamPresets() []UpstreamPreset {
	return []UpstreamPreset{
		{Address: "quic://223.5.5.5:853", Name: "阿里云公共 DNS · 主 DoQ", Protocol: "DoQ", Recommended: true},
		{Address: "quic://223.6.6.6:853", Name: "阿里云公共 DNS · 备 DoQ", Protocol: "DoQ", Recommended: true},
		{Address: "https://223.5.5.5/dns-query", Name: "阿里云公共 DNS · 主 DoH", Protocol: "DoH", Recommended: true},
		{Address: "https://223.6.6.6/dns-query", Name: "阿里云公共 DNS · 备 DoH", Protocol: "DoH", Recommended: true},
		{Address: "https://1.12.12.12/dns-query", Name: "腾讯云 DNSPod · 主 DoH", Protocol: "DoH", Recommended: true},
		{Address: "https://120.53.53.53/dns-query", Name: "腾讯云 DNSPod · 备 DoH", Protocol: "DoH"},
		{Address: "tls://223.5.5.5", Name: "阿里云公共 DNS · 主 DoT", Protocol: "DoT"}, {Address: "tls://223.6.6.6", Name: "阿里云公共 DNS · 备 DoT", Protocol: "DoT"},
		{Address: "tls://1.12.12.12", Name: "腾讯云 DNSPod · 主 DoT", Protocol: "DoT"}, {Address: "tls://120.53.53.53", Name: "腾讯云 DNSPod · 备 DoT", Protocol: "DoT"},
	}
}
func UpstreamModeDescription(mode string) string {
	switch NormalizeUpstreamMode(mode) {
	case "fastest_addr":
		return "最快 IP 优选（并发查询并探测优选延迟最低的目标 IP）"
	case "load_balance":
		return "负载均衡（按权重在多条加密上游之间动态分摊查询）"
	default:
		return "并行竞速（同时请求全部加密上游，每次自动采用最快返回的结果）"
	}
}
func NormalizeUpstreamMode(raw string) string {
	switch m := strings.ToLower(strings.TrimSpace(raw)); m {
	case "fastest_addr", "load_balance":
		return m
	default:
		return "parallel"
	}
}
func DescribeUpstream(addr string) UpstreamServerInfo {
	clean := strings.TrimSpace(addr)
	for _, p := range CuratedUpstreamPresets() {
		if strings.EqualFold(p.Address, clean) {
			return UpstreamServerInfo{Address: p.Address, Name: p.Name, Protocol: p.Protocol}
		}
	}
	proto, lower := "DNS", strings.ToLower(clean)
	for _, sp := range schemeProtocolTable {
		if strings.HasPrefix(lower, sp.prefix) {
			proto = sp.proto
			break
		}
	}
	if proto == "Gateway" {
		return UpstreamServerInfo{Address: clean, Name: "上级主路由网关 DNS", Protocol: "Gateway"}
	}
	hostLower := ""
	if u, err := url.Parse(clean); err == nil {
		hostLower = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	provider := "自定义加密上游"
	for _, pr := range providerRules {
		if slices.Contains(pr.exact, hostLower) || slices.ContainsFunc(pr.suffixes, func(sf string) bool { return strings.HasSuffix(hostLower, sf) }) {
			provider = pr.name
			break
		}
	}
	return UpstreamServerInfo{Address: clean, Name: fmt.Sprintf("%s · %s", provider, proto), Protocol: proto}
}
func describeUpstreams(list []string) []UpstreamServerInfo {
	out := make([]UpstreamServerInfo, 0, len(list))
	for _, u := range list {
		out = append(out, DescribeUpstream(u))
	}
	return out
}
func isNonPublicIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate()
}
func ValidateUpstreamDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("上游域名 %q 长度无效", raw)
	}
	if !strings.Contains(d, ".") {
		return "", fmt.Errorf("上游域名 %q 必须是完整的公网域名（不支持本机或单标签主机名）", raw)
	}
	if slices.ContainsFunc(disallowedLocalDomainSuffixes, func(sf string) bool { return strings.HasSuffix(d, sf) }) {
		return "", fmt.Errorf("禁止将局域网或本地域名 (%s) 设为加密上游，避免 DNS 回环死锁", d)
	}
	labels := strings.Split(d, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(ch rune) bool { return !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') }) {
			return "", fmt.Errorf("上游域名 %q 包含非法标签", raw)
		}
	}
	if !strings.ContainsFunc(labels[len(labels)-1], func(r rune) bool { return r < '0' || r > '9' }) {
		return "", fmt.Errorf("上游主机 %q 不是有效的公网 IP 或域名", raw)
	}
	return d, nil
}
func IsPureIPUpstream(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Host != "" && net.ParseIP(strings.TrimSpace(u.Hostname())) != nil
}
func ValidatePureIPFallbackInvariant(upstreams []string) error {
	if len(upstreams) == 0 {
		return errors.New("至少需要保留 1 条加密上游 DNS 服务器")
	}
	if slices.ContainsFunc(upstreams, IsPureIPUpstream) {
		return nil
	}
	return errors.New("为防止软路由冷启动 DNS 引导死锁，使用域名上游时列表中至少须保留 1 条纯 IP 加密上游（如 https://223.5.5.5/dns-query）")
}
func SameUpstreamSet(a, b []string) bool {
	toSet := func(items []string) map[string]struct{} {
		m := make(map[string]struct{}, len(items))
		for _, it := range items {
			if k := strings.ToLower(strings.TrimSpace(it)); k != "" {
				m[k] = struct{}{}
			}
		}
		return m
	}
	return maps.Equal(toSet(a), toSet(b))
}
func NormalizeAndValidateUpstream(raw string) (normalized, ipLiteral, convertedNote string, err error) {
	s := strings.TrimSpace(raw)
	if strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f }) {
		return "", "", "", fmt.Errorf("上游地址 %q 包含非法空白或控制字符", raw)
	}
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", "", errors.New("上游地址不能为空")
	}
	if strings.ContainsAny(s, ";#`'\"\\") {
		return "", "", "", fmt.Errorf("上游地址 %q 包含非法字符", s)
	}
	if !strings.Contains(s, "://") {
		if ip := net.ParseIP(strings.Split(s, ":")[0]); ip != nil {
			return "", "", "", fmt.Errorf("不支持明文 DNS (%s)，请改用加密格式如 https://%s/dns-query 或 tls://%s", s, ip.String(), ip.String())
		}
		if cleanDom, domErr := ValidateUpstreamDomain(s); domErr == nil {
			return "", "", "", fmt.Errorf("上游地址 %q 缺少加密协议前缀，请改用如 tls://%s 或 https://%s/dns-query", s, cleanDom, cleanDom)
		}
		return "", "", "", fmt.Errorf("上游地址 %q 缺少加密协议前缀（请使用 https:// 或 tls://）", s)
	}
	u, parseErr := url.Parse(s)
	if parseErr != nil || u.Host == "" {
		return "", "", "", fmt.Errorf("上游地址 %q 格式无效", s)
	}
	if u.User != nil || u.Fragment != "" {
		return "", "", "", fmt.Errorf("上游地址 %q 不允许包含认证信息或锚点片段", s)
	}
	scheme := strings.ToLower(u.Scheme)
	if !slices.Contains([]string{"https", "tls", "quic", "h3"}, scheme) {
		return "", "", "", fmt.Errorf("仅支持 https:// (DoH)、tls:// (DoT)、quic:// (DoQ) 或 h3:// (DoH3) 加密上游（当前: %s://）", scheme)
	}
	host, port := strings.ToLower(strings.TrimSpace(u.Hostname())), u.Port()
	if port != "" {
		if pNum, pErr := strconv.Atoi(port); pErr != nil || pNum <= 0 || pNum > 65535 {
			return "", "", "", fmt.Errorf("上游端口 %q 不合法", port)
		} else if pNum == 53 {
			return "", "", "", errors.New("禁止使用 53 明文端口作为上游，避免透明代理网关回环死锁")
		}
	}
	if scheme == "quic" && port == "" {
		port = "853"
	}
	hostWithPort := host
	if ip := net.ParseIP(host); ip != nil {
		if isNonPublicIP(ip) {
			if ip.IsPrivate() {
				return "", "", "", fmt.Errorf("禁止将局域网私网地址 (%s) 设为防劫持加密上游，请使用公网加密 DoH/DoT", ip.String())
			}
			return "", "", "", fmt.Errorf("禁止将本机回环或保留地址 (%s) 设为上游，否则会造成 DNS 自环死锁", ip.String())
		}
		ipLiteral, hostWithPort = ip.String(), ip.String()
		if ip.To4() == nil {
			hostWithPort = "[" + ip.String() + "]"
		}
	} else {
		cleanDomain, domErr := ValidateUpstreamDomain(host)
		if domErr != nil {
			return "", "", "", domErr
		}
		hostWithPort = cleanDomain
	}
	if port != "" {
		hostWithPort = net.JoinHostPort(strings.Trim(hostWithPort, "[]"), port)
	}
	if scheme == "https" || scheme == "h3" {
		p, q := cmp.Or(strings.TrimPrefix(u.EscapedPath(), "/"), "dns-query"), ""
		if u.RawQuery != "" {
			q = "?" + u.RawQuery
		}
		return scheme + "://" + hostWithPort + "/" + p + q, ipLiteral, "", nil
	}
	return scheme + "://" + hostWithPort, ipLiteral, "", nil
}
func (m *Manager) GetConfiguredUpstreams(ctx context.Context) ([]string, string) {
	if st := m.Status(); st.WebHealthy && st.Password != "" {
		var dnsInfo struct {
			UpstreamDNS  []string `json:"upstream_dns"`
			UpstreamMode string   `json:"upstream_mode"`
		}
		if _, err := m.controlRequest(ctx, http.MethodGet, "/control/dns_info", nil, &dnsInfo); err == nil {
			if cleaned := filterNonCommentUpstreams(dnsInfo.UpstreamDNS); len(cleaned) > 0 {
				return cleaned, NormalizeUpstreamMode(dnsInfo.UpstreamMode)
			}
		}
	}
	if list, mode := readUpstreamsFromYAML(m.aghConfigFile); len(list) > 0 {
		return list, mode
	}
	return DefaultUpstreams(), "parallel"
}
func filterNonCommentUpstreams(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return out
}
func readUpstreamsFromYAML(configPath string) ([]string, string) {
	if doc, ok := readYAMLDoc[struct {
		DNS struct {
			UpstreamDNS  []string `yaml:"upstream_dns"`
			UpstreamMode string   `yaml:"upstream_mode"`
		} `yaml:"dns"`
	}](configPath); ok {
		return filterNonCommentUpstreams(doc.DNS.UpstreamDNS), NormalizeUpstreamMode(doc.DNS.UpstreamMode)
	}
	return nil, "parallel"
}

type UpstreamBatchSpec struct {
	RawUpstreams      []string
	SkipDupAndProbe   bool
	ForceBypass       bool
	ProbeAllForTest   bool
	EngineLabel       string
	AllFailErrPrefix  string
	PrevUpstreamsFn   func() (prevList []string, modeChanged bool)
	NormalizeFn       func(raw string) (norm, ipStr, note string, err error)
	ProbeableFn       func(lower string) bool
	LookupIPFn        func(ctx context.Context, host string) ([]net.IP, error)
	BypassFirewallFn  func(ips []string)
	ProbeUpstreamList func(ctx context.Context, upstreams []string, domain string, timeout time.Duration) []UpstreamProbeItem
}

func ApplyUpstreamPlan(ctx context.Context, spec UpstreamBatchSpec) (cleaned, notes []string, err error) {
	if len(spec.RawUpstreams) == 0 {
		return nil, nil, errors.New("至少需要保留 1 条加密上游 DNS 服务器")
	}
	seen, ips, duplicates := make(map[string]struct{}, len(spec.RawUpstreams)), make([]string, 0, len(spec.RawUpstreams)), []string(nil)
	for _, item := range spec.RawUpstreams {
		if strings.TrimSpace(item) == "" {
			continue
		}
		norm, ipStr, note, nErr := spec.NormalizeFn(item)
		if nErr != nil {
			return nil, nil, nErr
		}
		key := strings.ToLower(norm)
		if _, dup := seen[key]; dup {
			duplicates = append(duplicates, norm)
			continue
		}
		seen[key], cleaned = struct{}{}, append(cleaned, norm)
		if ipStr != "" {
			ips = append(ips, ipStr)
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	if len(cleaned) == 0 {
		return nil, nil, errors.New("至少需要保留 1 条有效的加密上游 DNS 服务器")
	}
	if len(cleaned) > 12 {
		return nil, nil, errors.New("上游 DNS 服务器数量请勿超过 12 条")
	}
	if err := ValidatePureIPFallbackInvariant(cleaned); err != nil {
		return nil, nil, err
	}
	prevSet := make(map[string]struct{})
	if !spec.SkipDupAndProbe && spec.PrevUpstreamsFn != nil {
		prevList, modeChanged := spec.PrevUpstreamsFn()
		for _, prev := range prevList {
			prevSet[strings.ToLower(strings.TrimSpace(prev))] = struct{}{}
		}
		if len(duplicates) > 0 && !modeChanged && SameUpstreamSet(cleaned, prevList) {
			return nil, nil, fmt.Errorf("上游 %s 已在当前列表中，无需重复添加", strings.Join(duplicates, "、"))
		}
	}
	if len(duplicates) > 0 {
		notes = append(notes, fmt.Sprintf("已自动跳过重复上游（%s）", strings.Join(duplicates, "、")))
	}
	if spec.ForceBypass || !spec.SkipDupAndProbe || spec.LookupIPFn != nil || spec.BypassFirewallFn != nil {
		bypassIPs := ips
		if !spec.SkipDupAndProbe || spec.LookupIPFn != nil || len(ips) == 0 {
			bypassIPs = ResolveUpstreamBypassIPs(ctx, cleaned, spec.LookupIPFn)
		}
		if spec.BypassFirewallFn != nil {
			spec.BypassFirewallFn(bypassIPs)
		} else {
			EnsureRuntimeFirewallBypass(bypassIPs)
		}
	}
	if !spec.SkipDupAndProbe {
		var probeTargets []string
		for _, addr := range cleaned {
			lower := strings.ToLower(addr)
			if spec.ProbeableFn(lower) {
				probeTargets = append(probeTargets, addr)
			} else if _, existed := prevSet[lower]; !existed {
				notes = append(notes, fmt.Sprintf("%s 已交由%s接管（跳过直连探测）", addr, spec.EngineLabel))
			}
		}
		if len(probeTargets) > 0 {
			probeFn := spec.ProbeUpstreamList
			if probeFn == nil {
				probeFn = ProbeUpstreamList
			}
			anyHealthy, firstErr := false, ""
			for _, it := range probeFn(ctx, probeTargets, constant.DefaultDNSProbeDomain, 2800*time.Millisecond) {
				if _, existed := prevSet[strings.ToLower(strings.TrimSpace(it.Address))]; !existed && len(prevSet) > 0 && !it.Healthy {
					return nil, nil, fmt.Errorf("新增上游 %s 探测失败，已拦截添加：%s", it.Address, cmp.Or(it.Error, "连接超时"))
				}
				if it.Healthy {
					anyHealthy = true
				} else if firstErr == "" && it.Error != "" {
					firstErr = fmt.Sprintf("%s (%s)", it.Address, it.Error)
				}
			}
			if !anyHealthy {
				return nil, nil, fmt.Errorf("%s：%s", spec.AllFailErrPrefix, cmp.Or(firstErr, "连接超时"))
			}
		}
	}
	return cleaned, notes, nil
}
func (m *Manager) SetDNSUpstreams(ctx context.Context, rawUpstreams []string, rawMode string, skipProbe bool) ([]UpstreamServerInfo, string, []string, error) {
	mode := NormalizeUpstreamMode(rawMode)
	cleaned, notes, err := ApplyUpstreamPlan(ctx, UpstreamBatchSpec{
		RawUpstreams: rawUpstreams, SkipDupAndProbe: skipProbe, ForceBypass: true,
		EngineLabel: "引擎", AllFailErrPrefix: "所选上游均无法完成加密解析验证，已拦截保存以防断网",
		NormalizeFn: NormalizeAndValidateUpstream,
		ProbeableFn: func(lower string) bool {
			return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "tls://")
		},
		PrevUpstreamsFn: func() ([]string, bool) {
			prevList, prevMode := m.GetConfiguredUpstreams(ctx)
			return prevList, mode != prevMode
		},
		LookupIPFn: m.lookupIPFn, BypassFirewallFn: m.bypassFirewallFn, ProbeUpstreamList: m.probeUpstreamListFn,
	})
	if err != nil {
		return nil, mode, nil, err
	}
	apiUpdated := false
	if st := m.Status(); st.WebHealthy && st.Password != "" {
		if err := m.postControl(ctx, "/control/dns_config", map[string]any{"upstream_dns": cleaned, "upstream_mode": mode}); err != nil {
			return nil, mode, nil, fmt.Errorf("热更新 AdGuard 上游配置失败: %w", err)
		}
		apiUpdated = true
	}
	if _, statErr := os.Stat(m.aghConfigFile); statErr == nil {
		if _, err := mutateYAMLFile(m.aghConfigFile, func(doc *yaml.Node) bool {
			dnsMap := ensureYAMLSubMap(doc, "dns")
			c1, c2 := setYAMLStringSlice(dnsMap, "upstream_dns", cleaned), setYAMLScalar(dnsMap, "upstream_mode", mode, "!!str")
			return c1 || c2
		}); err != nil && !apiUpdated {
			return nil, mode, nil, fmt.Errorf("写入 AdGuardHome.yaml 失败: %w", err)
		}
	}
	return describeUpstreams(cleaned), mode, notes, nil
}
func RunProbeReport(ctx context.Context, dnsAddr, targetDomain, mode, modeLabel, emptyLocalErr string, upstreams []string, localProbe func(dnsAddr, domain string) ([]string, time.Duration, error), listProbe func(context.Context, []string, string, time.Duration) []UpstreamProbeItem) *ProbeReport {
	report := &ProbeReport{DNSAddr: dnsAddr, Domain: targetDomain, UpstreamMode: mode, UpstreamModeLabel: modeLabel, Upstreams: []UpstreamProbeItem{}}
	var (
		wg        sync.WaitGroup
		localErr  error
		localIPs  []string
		localCost time.Duration
		items     []UpstreamProbeItem
	)
	wg.Go(func() { localIPs, localCost, localErr = localProbe(dnsAddr, targetDomain) })
	wg.Go(func() { items = listProbe(ctx, upstreams, targetDomain, 3200*time.Millisecond) })
	wg.Wait()
	bestIdx := -1
	for i := range items {
		if items[i].Healthy && (bestIdx == -1 || items[i].LatencyMs < items[bestIdx].LatencyMs) {
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		items[bestIdx].Fastest = true
		report.FastestUpstream, report.FastestName, report.FastestLatencyMs = items[bestIdx].Address, items[bestIdx].Name, items[bestIdx].LatencyMs
	}
	report.Upstreams = items
	if localErr != nil || len(localIPs) == 0 {
		report.Error = emptyLocalErr
		if localErr != nil {
			report.Error = localErr.Error()
		}
		return report
	}
	report.Healthy, report.Resolved, report.LatencyMs = true, localIPs[0], max(int64(1), localCost.Milliseconds())
	return report
}
func (m *Manager) ProbeAllUpstreams(ctx context.Context, domain string) *ProbeReport {
	targetDomain, dnsAddr := cmp.Or(strings.TrimSpace(domain), constant.DefaultDNSProbeDomain), net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.DNS.GetDNSPort()))
	upstreams, mode := m.GetConfiguredUpstreams(ctx)
	return RunProbeReport(ctx, dnsAddr, targetDomain, mode, UpstreamModeDescription(mode), "本地引擎未返回有效解析记录", upstreams, func(addr, dom string) ([]string, time.Duration, error) {
		if err := ProbeDNS(addr, 1200*time.Millisecond); err != nil {
			return nil, 0, fmt.Errorf("本地引擎 %s 未响应: %v", addr, err)
		}
		return ProbeUpstreamResolution(addr, dom, 3500*time.Millisecond)
	}, ProbeUpstreamList)
}
func ProbeUpstreamList(ctx context.Context, upstreams []string, domain string, timeout time.Duration) []UpstreamProbeItem {
	if len(upstreams) == 0 {
		return []UpstreamProbeItem{}
	}
	timeout = cmp.Or(max(0, timeout), 3*time.Second)
	out := make([]UpstreamProbeItem, len(upstreams))
	var wg sync.WaitGroup
	for i, raw := range upstreams {
		wg.Go(func() { out[i] = ProbeSingleUpstream(ctx, raw, domain, timeout) })
	}
	wg.Wait()
	return out
}
func ProbeSingleUpstream(ctx context.Context, upstream, domain string, timeout time.Duration) UpstreamProbeItem {
	meta := DescribeUpstream(upstream)
	item := UpstreamProbeItem{Address: meta.Address, Name: meta.Name, Protocol: meta.Protocol}
	queryWire, txid, err := BuildDNSQueryPacket(domain)
	if err != nil {
		item.Error = err.Error()
		return item
	}
	u, parseErr := url.Parse(strings.TrimSpace(upstream))
	if parseErr != nil || u.Host == "" {
		item.Error = "无效的上游 URL"
		return item
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	var respWire []byte
	switch strings.ToLower(u.Scheme) {
	case "https":
		respWire, err = queryDoHWireformat(probeCtx, strings.TrimSpace(upstream), queryWire, timeout)
	case "h3":
		uCopy := *u
		uCopy.Scheme = "https"
		if uCopy.Path == "" || uCopy.Path == "/" {
			uCopy.Path = "/dns-query"
		}
		respWire, err = queryDoHWireformat(probeCtx, uCopy.String(), queryWire, timeout)
	case "tls", "quic":
		respWire, err = queryDoTWireformat(probeCtx, u, queryWire, timeout)
	case "udp":
		conn, dErr := (&net.Dialer{Timeout: timeout, Control: controlSocketWithBypassMark}).DialContext(probeCtx, "udp", net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "53")))
		if dErr != nil {
			err = dErr
			break
		}
		setConnDeadline(conn, probeCtx, timeout)
		if _, err = conn.Write(queryWire); err == nil {
			buf := make([]byte, 4096)
			var n int
			n, err = conn.Read(buf)
			respWire = buf[:n]
		}
		_ = conn.Close()
	default:
		err = fmt.Errorf("暂不支持直接探测协议 %s", u.Scheme)
	}
	elapsed := time.Since(start)
	if err != nil {
		s := err.Error()
		for _, rule := range []struct{ needle, msg string }{
			{"context deadline exceeded", "连接超时"}, {"i/o timeout", "连接超时"}, {"connection reset by peer", "连接被远端重置（目标端口可能不可达或被拦截）"},
			{"no such host", "域名解析失败（请检查域名拼写或网络连通性）"}, {"connection refused", "目标端口拒绝连接"},
		} {
			if strings.Contains(s, rule.needle) {
				item.Error = rule.msg
				return item
			}
		}
		if strings.Contains(s, "x509:") {
			s = "TLS 证书校验失败"
			if net.ParseIP(u.Hostname()) != nil {
				s = "TLS 证书不含该纯 IP 签名"
			}
		}
		item.Error = s
		return item
	}
	if resolvedIP, parseRespErr := ParseDNSFirstARecord(respWire, txid); parseRespErr != nil {
		item.Error = parseRespErr.Error()
	} else {
		item.Healthy, item.LatencyMs, item.Resolved = true, max(int64(1), elapsed.Milliseconds()), resolvedIP
	}
	return item
}
func setConnDeadline(conn net.Conn, ctx context.Context, timeout time.Duration) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
}
func queryDoHWireformat(ctx context.Context, endpoint string, query []byte, timeout time.Duration) ([]byte, error) {
	tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := (&http.Client{Transport: tr, Timeout: timeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}
func queryDoTWireformat(ctx context.Context, u *url.URL, query []byte, timeout time.Duration) ([]byte, error) {
	host := u.Hostname()
	conn, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", net.JoinHostPort(host, cmp.Or(u.Port(), "853")))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	setConnDeadline(conn, ctx, timeout)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, fmt.Errorf("invalid DoT response length %d", respLen)
	}
	buf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
func BuildDNSQueryPacket(domain string) ([]byte, [2]byte, error) {
	var txid [2]byte
	_, _ = rand.Read(txid[:])
	clean := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if clean == "" {
		return nil, txid, errors.New("探测域名不能为空")
	}
	var buf bytes.Buffer
	buf.Write(txid[:])
	buf.Write([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for label := range strings.SplitSeq(clean, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, txid, fmt.Errorf("invalid domain label %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01})
	return buf.Bytes(), txid, nil
}
func ParseDNSFirstARecord(msg []byte, expectedTxID [2]byte) (string, error) {
	if len(msg) < 12 {
		return "", errors.New("DNS 响应报文过短")
	}
	if msg[0] != expectedTxID[0] || msg[1] != expectedTxID[1] {
		return "", errors.New("DNS 事务 ID 不匹配")
	}
	if rcode := msg[3] & 0x0F; rcode != 0 {
		return "", fmt.Errorf("DNS 响应错误码 RCODE=%d", rcode)
	}
	qdCount, anCount := int(binary.BigEndian.Uint16(msg[4:6])), int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return "", errors.New("未返回任何解析记录")
	}
	offset := 12
	for range qdCount {
		next, err := skipDNSName(msg, offset)
		if err != nil {
			return "", err
		}
		if next+4 > len(msg) {
			return "", errors.New("DNS Question 字段截断")
		}
		offset = next + 4
	}
	firstCNAME := false
	for range anCount {
		next, err := skipDNSName(msg, offset)
		if err != nil {
			return "", err
		}
		if next+10 > len(msg) {
			return "", errors.New("DNS Answer 头部截断")
		}
		rrType, rdLen, rdataStart := binary.BigEndian.Uint16(msg[next:next+2]), int(binary.BigEndian.Uint16(msg[next+8:next+10])), next+10
		if rdataStart+rdLen > len(msg) {
			return "", errors.New("DNS Answer 数据截断")
		}
		if rrType == 1 && rdLen == 4 {
			return net.IPv4(msg[rdataStart], msg[rdataStart+1], msg[rdataStart+2], msg[rdataStart+3]).String(), nil
		}
		if rrType == 5 {
			firstCNAME = true
		}
		offset = rdataStart + rdLen
	}
	if firstCNAME {
		return "CNAME", nil
	}
	return "", errors.New("响应中未包含 IPv4 A 记录")
}
func skipDNSName(msg []byte, offset int) (int, error) {
	cur := offset
	for range 128 {
		if cur >= len(msg) {
			return 0, errors.New("DNS 域名越界")
		}
		b := msg[cur]
		if b == 0 {
			return cur + 1, nil
		}
		if b&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return 0, errors.New("DNS 压缩指针截断")
			}
			return cur + 2, nil
		}
		cur += 1 + int(b)
	}
	return 0, errors.New("DNS 域名层级过深")
}
func ResolveUpstreamBypassIPs(ctx context.Context, upstreams []string, lookupIP func(ctx context.Context, host string) ([]net.IP, error)) []string {
	if lookupIP == nil {
		lookupIP = func(c context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(c, "ip4", host)
		}
	}
	var out []string
	addPublicV4 := func(ip net.IP) {
		if v4 := ip.To4(); v4 != nil && !isNonPublicIP(v4) && !slices.Contains(out, v4.String()) {
			out = append(out, v4.String())
		}
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, raw := range upstreams {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			continue
		}
		if host := strings.TrimSpace(u.Hostname()); host != "" {
			if ip := net.ParseIP(host); ip != nil {
				addPublicV4(ip)
			} else if resolved, err := lookupIP(resolveCtx, host); err == nil {
				for _, rip := range resolved {
					addPublicV4(rip)
				}
			}
		}
	}
	return out
}
func EnsureRuntimeFirewallBypass(ips []string) {
	if runtime.GOOS != "linux" {
		return
	}
	var customIPv4s []string
	for _, raw := range ips {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil && ip.To4() != nil {
			v4 := ip.To4().String()
			if _, builtin := builtinBypassIPv4Set[v4]; !builtin && validIPv4LiteralRe.MatchString(v4) && !slices.Contains(customIPv4s, v4) {
				customIPv4s = append(customIPv4s, v4)
			}
		}
	}
	if len(customIPv4s) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if nftPath, err := exec.LookPath("nft"); err == nil {
		if out, listErr := exec.CommandContext(ctx, nftPath, "list", "chain", "inet", "sing-box", "output").Output(); listErr == nil {
			existingRules := string(out)
			var batch strings.Builder
			for _, v4 := range customIPv4s {
				if !strings.Contains(existingRules, v4) {
					fmt.Fprintf(&batch, "insert rule inet sing-box output ip daddr %s meta l4proto { tcp, udp } th dport { 443, 853 } accept\n", v4)
				}
			}
			if batch.Len() > 0 {
				cmd := exec.CommandContext(ctx, nftPath, "-f", "-")
				cmd.Stdin = strings.NewReader(batch.String())
				_ = cmd.Run()
			}
			return
		}
	}
	if iptPath, err := exec.LookPath("iptables"); err == nil {
		targetChain := ""
		for _, cand := range [][2]string{{"SINGBOX_OUTPUT", "SINGBOX_OUTPUT"}, {"SING_BOX", "OUTPUT"}} {
			if exec.CommandContext(ctx, iptPath, "-t", "mangle", "-L", cand[0], "-n").Run() == nil {
				targetChain = cand[1]
				break
			}
		}
		if targetChain == "" {
			return
		}
		for _, v4 := range customIPv4s {
			for _, proto := range []string{"tcp", "udp"} {
				for _, port := range []string{"443", "853"} {
					if exec.CommandContext(ctx, iptPath, "-t", "mangle", "-C", targetChain, "-d", v4, "-p", proto, "--dport", port, "-j", "RETURN").Run() != nil {
						_ = exec.CommandContext(ctx, iptPath, "-t", "mangle", "-I", targetChain, "1", "-d", v4, "-p", proto, "--dport", port, "-j", "RETURN").Run()
					}
				}
			}
		}
	}
}
