// 文件职责：负责 SmartDNS 主配置生成、托管规则校验落盘与内存盘去广告规则缓存自愈。
package smartdns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/logger"
)

const (
	UpstreamBypassMarkDecimal   = "524288"
	MaxFilterFileBytes          = 4 * 1024 * 1024
	backgroundFilterSyncTimeout = 30 * time.Second
)

var (
	validDomainRe    = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)
	ignoredHostnames = map[string]struct{}{
		"localhost": {}, "localhost.localdomain": {}, "local": {}, "broadcasthost": {}, "ip6-localhost": {}, "ip6-loopback": {}, "ip6-localnet": {},
		"ip6-mcastprefix": {}, "ip6-allnodes": {}, "ip6-allrouters": {}, "ip6-allhosts": {},
	}
)

type RuleSetInput struct {
	Whitelist, AuditBlockedDomains []string
	Rewrites                       []RewriteEntry
}
type FilterPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Desc        string `json:"desc"`
	URL         string `json:"url"`
	Recommended bool   `json:"recommended"`
}
type BuildConfigOptions struct {
	RulesDir, FilterCacheDir, AuditLogPath, LogFilePath string
	RequireExistingFilters                              bool
}

func DefaultUpstreams() []string {
	return []string{"quic://223.5.5.5:853", "quic://223.6.6.6:853", "https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
}
func DefaultUpstreamsForMemory(ultraLowMemory bool) []string {
	if ultraLowMemory {
		return []string{"quic://223.6.6.6:853", "https://223.5.5.5/dns-query"}
	}
	return DefaultUpstreams()
}
func NormalizeUpstreamMode(raw string) string {
	switch m := strings.ToLower(strings.TrimSpace(raw)); m {
	case "parallel", "load_balance":
		return m
	default:
		return "fastest_ip"
	}
}
func containsControlOrNewline(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
func isReservedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}
func validateCleanInput(label, raw, forbidden string) (string, error) {
	if containsControlOrNewline(raw) {
		return "", fmt.Errorf("%s包含非法换行或控制字符", label)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%s不能为空", label)
	}
	if forbidden != "" && strings.ContainsAny(s, forbidden) {
		return "", fmt.Errorf("%s %q 包含非法字符", label, s)
	}
	return s, nil
}
func FormatUpstreamDirective(raw string) (string, error) {
	s, err := validateCleanInput("上游地址", raw, "")
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(s, "#") {
		return "", errors.New("上游地址不能为空")
	}
	if strings.ContainsAny(s, " \t\r\n;#`'\"\\") {
		return "", fmt.Errorf("上游地址 %q 包含非法空白或注入字符", s)
	}
	if !strings.Contains(s, "://") {
		if ip := net.ParseIP(strings.Split(s, ":")[0]); ip != nil {
			return "", fmt.Errorf("不支持明文 DNS (%s)，请改用加密格式如 https://%s/dns-query 或 tls://%s", s, ip.String(), ip.String())
		}
		if cleanDom, domErr := ValidateDomain(s); domErr == nil && strings.Contains(cleanDom, ".") {
			return "", fmt.Errorf("上游地址 %q 缺少加密协议前缀，请改用如 tls://%s 或 https://%s/dns-query", s, cleanDom, cleanDom)
		}
		return "", fmt.Errorf("上游地址 %q 缺少加密协议前缀（仅支持 https://、tls://、quic://、h3://）", s)
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		if u != nil && (u.User != nil || u.Fragment != "") {
			return "", fmt.Errorf("上游地址 %q 不允许包含认证信息或锚点片段", s)
		}
		return "", fmt.Errorf("上游地址 %q 格式无效", s)
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.TrimSpace(u.Hostname()), u.Port()
	if !slices.Contains([]string{"https", "tls", "quic", "h3", "udp"}, scheme) {
		return "", fmt.Errorf("不支持的 DNS 上游协议 %q（仅支持 https://、tls://、quic://、h3://，或级联上级网关 udp://<私网IP>:53）", scheme)
	}
	if host == "" {
		return "", fmt.Errorf("上游地址 %q 缺少主机地址", s)
	}
	if scheme == "udp" {
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return "", fmt.Errorf("上级网关 UDP 上游 %q 不允许包含路径或查询参数", s)
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("上级网关 UDP 上游 %q 仅允许使用私网 IPv4 地址", s)
		}
		v4 := ip.To4()
		if isReservedIP(v4) {
			return "", fmt.Errorf("禁止将本机回环或保留地址 (%s) 设为上游", v4.String())
		}
		if !v4.IsPrivate() {
			return "", fmt.Errorf("公网地址 (%s) 禁止使用明文 UDP，请改用 https:// 或 tls:// 加密上游", v4.String())
		}
		if port != "" && port != "53" {
			return "", fmt.Errorf("上级网关 UDP 上游端口仅支持 53（当前: %s）", port)
		}
		return "server " + v4.String() + ":53 -set-mark " + UpstreamBypassMarkDecimal, nil
	}
	if pNum, pErr := strconv.Atoi(port); port != "" && (pErr != nil || pNum <= 0 || pNum > 65535) {
		return "", fmt.Errorf("上游端口 %q 不合法", port)
	} else if pNum == 53 {
		return "", errors.New("禁止使用 53 明文端口作为加密上游，避免透明代理网关回环死锁")
	}
	hostLiteral := ""
	if ip := net.ParseIP(host); ip != nil {
		if isReservedIP(ip) {
			return "", fmt.Errorf("禁止将本机回环或保留地址 (%s) 设为上游", ip.String())
		}
		if ip.IsPrivate() {
			return "", fmt.Errorf("禁止将局域网私网地址 (%s) 设为防劫持加密上游", ip.String())
		}
		hostLiteral = "[" + ip.String() + "]"
		if v4 := ip.To4(); v4 != nil {
			hostLiteral = v4.String()
		}
	} else {
		cleanDomain, domErr := ValidateDomain(host)
		if domErr != nil || !strings.Contains(cleanDomain, ".") {
			return "", fmt.Errorf("上游主机 %q 不合法", host)
		}
		if slices.ContainsFunc([]string{".local", ".localhost", ".lan", ".home.arpa", ".internal", ".arpa"}, func(sf string) bool { return strings.HasSuffix(cleanDomain, sf) }) {
			return "", fmt.Errorf("禁止将局域网或本地域名 (%s) 设为加密上游", cleanDomain)
		}
		labels := strings.Split(cleanDomain, ".")
		if !strings.ContainsFunc(labels[len(labels)-1], func(r rune) bool { return r < '0' || r > '9' }) {
			return "", fmt.Errorf("上游主机 %q 不是有效的公网 IP 或域名", host)
		}
		hostLiteral = cleanDomain
	}
	if scheme == "https" || scheme == "h3" {
		hostPort, path, q := hostLiteral, cmp.Or(strings.TrimPrefix(u.EscapedPath(), "/"), "dns-query"), ""
		if port != "" {
			hostPort += ":" + port
		}
		if u.RawQuery != "" {
			q = "?" + u.RawQuery
		}
		return "server-https https://" + hostPort + "/" + path + q, nil
	}
	return "server-" + scheme + " " + hostLiteral + ":" + cmp.Or(port, "853"), nil
}
func BuildConfig(input ConfigInput, rulesDir, auditLogPath, logFilePath string) (string, error) {
	return BuildConfigWithOptions(input, BuildConfigOptions{RulesDir: rulesDir, AuditLogPath: auditLogPath, LogFilePath: logFilePath})
}
func BuildConfigWithOptions(input ConfigInput, opts BuildConfigOptions) (string, error) {
	dnsPort := cmp.Or(input.DNSPort, DefaultDNSPort)
	if dnsPort == 53 {
		return "", errors.New("SmartDNS 禁止监听 53 端口，以免与 OpenWrt dnsmasq 冲突")
	}
	if dnsPort < 1 || dnsPort > 65535 {
		return "", fmt.Errorf("SmartDNS DNS 监听端口不合法: %d", dnsPort)
	}
	var cleanRulesDir, cleanFilterDir, cleanAuditLog, cleanLogFile string
	var err error
	for _, spec := range []struct {
		label, val string
		dst        *string
	}{
		{"rulesDir 路径", cmp.Or(opts.RulesDir, DefaultRulesDir), &cleanRulesDir},
		{"auditLogPath 路径", cmp.Or(opts.AuditLogPath, DefaultAuditLogPath), &cleanAuditLog},
		{"logFilePath 路径", cmp.Or(opts.LogFilePath, DefaultLogFilePath), &cleanLogFile},
		{"filterCacheDir 路径", cmp.Or(strings.TrimSpace(opts.FilterCacheDir), opts.RulesDir, DefaultRulesDir), &cleanFilterDir},
	} {
		if *spec.dst, err = validateCleanInput(spec.label, spec.val, ";#`'\""); err != nil {
			return "", err
		}
	}
	rawUpstreams := input.Upstreams
	if len(rawUpstreams) == 0 {
		rawUpstreams = DefaultUpstreamsForMemory(input.IsUltraLowMemory)
	}
	seen, directives, hasDomainUpstream := make(map[string]struct{}, len(rawUpstreams)), make([]string, 0, len(rawUpstreams)), false
	for _, raw := range rawUpstreams {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		dir, err := FormatUpstreamDirective(trimmed)
		if err != nil {
			return "", err
		}
		if u, uErr := url.Parse(trimmed); uErr == nil && net.ParseIP(strings.TrimSpace(u.Hostname())) == nil {
			hasDomainUpstream = true
		}
		key := strings.ToLower(dir)
		if _, dup := seen[key]; !dup {
			seen[key], directives = struct{}{}, append(directives, dir)
		}
	}
	if len(directives) == 0 {
		return "", errors.New("至少需要配置 1 条合法的加密上游 DNS")
	}
	rawMode := strings.TrimSpace(input.UpstreamMode)
	if rawMode == "" && input.IsUltraLowMemory {
		rawMode = "load_balance"
	}
	speedCheckMode, responseMode := "ping,tcp:80,tcp:443", "fastest-ip"
	if input.IsUltraLowMemory {
		speedCheckMode = "tcp:443"
	}
	switch NormalizeUpstreamMode(rawMode) {
	case "parallel":
		responseMode = "first-ping"
	case "load_balance":
		speedCheckMode, responseMode = "none", "fastest-response"
	}
	cacheSize, prefetchDomain, logSize, auditSize := 8192, "yes", "64k", "128k"
	if input.IsUltraLowMemory {
		cacheSize, prefetchDomain, logSize, auditSize = 1024, "no", "32k", "64k"
	} else if input.IsLowMemory {
		cacheSize = 2048
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# SmartDNS configuration managed by singctl (isolated loopback mode)\nbind 127.0.0.1:%d\n\n", dnsPort)
	if hasDomainUpstream {
		b.WriteString("# Encrypted pure-IP bootstrap DNS for domain-based upstreams\nserver-https https://223.5.5.5/dns-query -bootstrap-dns\nserver-tls 1.12.12.12:853 -bootstrap-dns\n\n")
	}
	b.WriteString("# Encrypted upstreams\n" + strings.Join(directives, "\n") + "\n")
	fmt.Fprintf(&b, `
# Speed check and response strategy
speed-check-mode %s
response-mode %s

# Memory & flash protection
cache-size %d
cache-persist no
serve-expired yes
prefetch-domain %s
log-level warn
log-file %s
log-size %s
log-num 1

# Lightweight tmpfs audit log for 24h stats
audit-enable yes
audit-SOA yes
audit-file %s
audit-size %s
audit-num 1

# Local health-probe loopback resolution (zero upstream traffic)
address /localhost/127.0.0.1
`, speedCheckMode, responseMode, cacheSize, prefetchDomain, cleanLogFile, logSize, cleanAuditLog, auditSize)
	if input.BlockAAAA {
		b.WriteString("\n# IPv6 AAAA suppression\nforce-AAAA-SOA yes\n")
	}
	b.WriteString("\n# Managed rule files\n")
	if !input.ProtectionPaused && len(input.EnabledFilters) > 0 {
		if opts.RequireExistingFilters {
			for _, filterPath := range ListActiveFilterFiles(cleanFilterDir) {
				fmt.Fprintf(&b, "conf-file %s\n", filterPath)
			}
		} else {
			fmt.Fprintf(&b, "conf-file %s\n", filepath.Join(cleanFilterDir, "adblock.conf"))
		}
	}
	for _, name := range []string{"audit_block.conf", "rewrites.conf", "whitelist.conf"} {
		fmt.Fprintf(&b, "conf-file %s\n", filepath.Join(cleanRulesDir, name))
	}
	return b.String(), nil
}
func ensureDir0700(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)
	return nil
}
func WriteConfig(configPath, content string) error {
	cleanPath := strings.TrimSpace(configPath)
	if cleanPath == "" {
		return errors.New("configPath must not be empty")
	}
	if err := ensureDir0700(filepath.Dir(cleanPath)); err != nil {
		return err
	}
	return fsx.WriteAtomic0600(cleanPath, []byte(content))
}
func ValidateDomain(raw string) (string, error) {
	s, err := validateCleanInput("域名", raw, " \t\r\n/\\#;*'\"`")
	if err != nil {
		return "", err
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.Contains(s, "..") || !validDomainRe.MatchString(s) {
		return "", fmt.Errorf("域名格式不合法: %q", raw)
	}
	return s, nil
}
func ValidateRewriteAnswer(raw string) (string, error) {
	s, err := validateCleanInput("重写目标", raw, " \t\r\n;'\"`\\")
	if err != nil {
		return "", err
	}
	if s == "#" {
		return "#", nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("重写目标 %q 必须为合法 IPv4/IPv6 地址或 #", s)
	}
	return ip.String(), nil
}
func ValidateFilterURL(raw string) (string, error) {
	if containsControlOrNewline(raw) {
		return "", errors.New("规则订阅 URL 包含非法控制或换行字符")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("规则订阅地址必须为有效的 http:// 或 https:// URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || !slices.Contains([]string{"http", "https"}, strings.ToLower(u.Scheme)) || strings.TrimSpace(u.Hostname()) == "" {
		return "", errors.New("规则订阅地址必须为有效的 http:// 或 https:// URL")
	}
	return trimmed, nil
}
func CuratedFilterPresets() []FilterPreset {
	return []FilterPreset{
		{ID: "anti-ad-smartdns", Name: "Anti-AD SmartDNS 轻量版", Desc: "面向国内视频贴片与常见 App 追踪的 SmartDNS 原生精简规则集（默认关闭，按需开启）", URL: "https://anti-ad.net/anti-ad-for-smartdns.conf", Recommended: true},
		{ID: "hagezi-light-smartdns", Name: "HaGeZi Light 轻量安全精选", Desc: "低内存软路由友好，下载后自动规范化转写为 SmartDNS 屏蔽规则（单文件上限 4 MiB）", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"},
	}
}
func ensureRulesDir0700(rulesDir string) error {
	cleanDir := strings.TrimSpace(rulesDir)
	if cleanDir == "" {
		return errors.New("rulesDir must not be empty")
	}
	return ensureDir0700(cleanDir)
}
func writeRuleFile0600(path, header string, lines []string) error {
	body := header + "\n" + strings.Join(lines, "\n")
	if len(lines) > 0 {
		body += "\n"
	}
	return fsx.WriteAtomic0600(path, []byte(body))
}
func WriteManagedRules(rulesDir string, input RuleSetInput) error {
	whitelist, err := normalizeUniqueDomains(input.Whitelist)
	if err != nil {
		return fmt.Errorf("白名单域名校验失败: %w", err)
	}
	auditBlocked, err := normalizeUniqueDomains(input.AuditBlockedDomains)
	if err != nil {
		return fmt.Errorf("审计封禁域名校验失败: %w", err)
	}
	seenRewrite, rwLines := make(map[string]struct{}, len(input.Rewrites)), make([]string, 0, len(input.Rewrites))
	for _, rw := range input.Rewrites {
		if strings.TrimSpace(rw.Domain) == "" && strings.TrimSpace(rw.Answer) == "" {
			continue
		}
		dom, err := ValidateDomain(rw.Domain)
		if err != nil {
			return fmt.Errorf("重写域名校验失败: %w", err)
		}
		ans, err := ValidateRewriteAnswer(rw.Answer)
		if err != nil {
			return fmt.Errorf("重写目标校验失败 (%s): %w", dom, err)
		}
		key := dom + "|" + ans
		if _, dup := seenRewrite[key]; !dup {
			seenRewrite[key], rwLines = struct{}{}, append(rwLines, fmt.Sprintf("address /%s/%s", dom, ans))
		}
	}
	if err := ensureRulesDir0700(rulesDir); err != nil {
		return err
	}
	var wlLines, blkLines []string
	for _, d := range whitelist {
		wlLines = append(wlLines, fmt.Sprintf("domain-rules /%s/ -address -", d))
	}
	for _, d := range auditBlocked {
		blkLines = append(blkLines, fmt.Sprintf("address /%s/#", d))
	}
	for _, f := range []struct {
		name, header string
		lines        []string
	}{{"whitelist.conf", "# singctl managed smartdns whitelist", wlLines}, {"rewrites.conf", "# singctl managed smartdns rewrites", rwLines}, {"audit_block.conf", "# singctl managed smartdns audit blocklist", blkLines}} {
		if err := writeRuleFile0600(filepath.Join(rulesDir, f.name), f.header, f.lines); err != nil {
			return err
		}
	}
	return nil
}
func normalizeUniqueDomains(raw []string) ([]string, error) {
	seen, out := make(map[string]struct{}, len(raw)), make([]string, 0, len(raw))
	for _, item := range raw {
		if strings.TrimSpace(item) == "" {
			continue
		}
		dom, err := ValidateDomain(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[dom]; !dup {
			seen[dom], out = struct{}{}, append(out, dom)
		}
	}
	return out, nil
}
func ensurePlaceholders(rulesDir string, names []string) error {
	if err := ensureRulesDir0700(rulesDir); err != nil {
		return err
	}
	for _, name := range names {
		p := filepath.Join(rulesDir, name)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := fsx.WriteAtomic0600(p, fmt.Appendf(nil, "# singctl managed smartdns %s (placeholder)\n", name)); err != nil {
				return err
			}
		}
	}
	return nil
}
func EnsureRulePlaceholders(rulesDir string) error {
	return ensurePlaceholders(rulesDir, []string{"whitelist.conf", "rewrites.conf", "audit_block.conf", "adblock.conf"})
}
func formatAdblockDomain(raw string, checkIgnored bool) (string, bool) {
	dom, err := ValidateDomain(raw)
	if err != nil || !strings.Contains(dom, ".") {
		return "", false
	}
	if checkIgnored {
		if _, skip := ignoredHostnames[dom]; skip {
			return "", false
		}
	}
	return "address /" + dom + "/#", true
}
func NormalizeAdblockLine(line string) (string, bool) {
	if containsControlOrNewline(line) {
		return "", false
	}
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "!") || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "//") {
		return "", false
	}
	if rest, ok := strings.CutPrefix(strings.ToLower(s), "address "); ok {
		fields := strings.Fields(rest)
		if len(fields) != 1 || !strings.HasPrefix(fields[0], "/") {
			return "", false
		}
		domPart, action, found := strings.Cut(fields[0][1:], "/")
		if !found || strings.Contains(action, "/") || !slices.Contains([]string{"#", "#4", "#6", "0.0.0.0", "::"}, action) {
			return "", false
		}
		return formatAdblockDomain(domPart, false)
	}
	if before, _, hasComment := strings.Cut(s, "#"); hasComment {
		if s = strings.TrimSpace(before); s == "" {
			return "", false
		}
	}
	if strings.HasPrefix(s, "||") && strings.HasSuffix(s, "^") && !strings.ContainsAny(s, " \t$/") {
		return formatAdblockDomain(strings.TrimSuffix(strings.TrimPrefix(s, "||"), "^"), false)
	}
	fields := strings.Fields(s)
	if len(fields) == 2 && slices.Contains([]string{"0.0.0.0", "127.0.0.1", "::", "::0"}, fields[0]) {
		return formatAdblockDomain(fields[1], true)
	}
	if len(fields) == 1 {
		return formatAdblockDomain(fields[0], true)
	}
	return "", false
}
func SyncAdblockFilters(ctx context.Context, rulesDir string, urls []string, paused bool) (int, error) {
	return SyncAdblockFiltersWithMirror(ctx, nil, rulesDir, urls, paused, "")
}
func MigrateLegacyFilterURL(u string) string {
	if strings.EqualFold(strings.TrimSpace(u), "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt") {
		return "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"
	}
	return strings.TrimSpace(u)
}
func fetchFilterBody(ctx context.Context, client *http.Client, filterURL, mirrorURL string) ([]byte, error) {
	var fetchErr error
	for _, cand := range netx.BuildGitHubDownloadCandidates(filterURL, mirrorURL) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cand, nil)
		if err != nil {
			fetchErr = fmt.Errorf("构造规则请求失败 (%s): %w", cand, err)
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			fetchErr = fmt.Errorf("下载去广告规则失败 (%s): %w", cand, err)
			continue
		}
		rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxFilterFileBytes+1))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fetchErr = fmt.Errorf("下载去广告规则失败 (%s): HTTP %d", cand, resp.StatusCode)
			continue
		}
		if readErr != nil {
			fetchErr = fmt.Errorf("读取去广告规则失败 (%s): %w", cand, readErr)
			continue
		}
		if len(rawBody) > MaxFilterFileBytes {
			return nil, fmt.Errorf("去广告规则文件超过 %d MiB 安全上限 (%s)，已拒绝写入以保护闪存", MaxFilterFileBytes/(1024*1024), filterURL)
		}
		return rawBody, nil
	}
	return nil, fetchErr
}
func SyncAdblockFiltersWithMirror(ctx context.Context, client *http.Client, rulesDir string, urls []string, paused bool, mirrorURL string) (int, error) {
	ctx = cmp.Or(ctx, context.Background())
	if err := ensureRulesDir0700(rulesDir); err != nil {
		return 0, err
	}
	targetFile := filepath.Join(rulesDir, "adblock.conf")
	if paused || len(urls) == 0 {
		return 0, fsx.WriteAtomic0600(targetFile, []byte("# singctl managed smartdns adblock (disabled or paused)\n"))
	}
	cleanURLs, seenURL := make([]string, 0, len(urls)), make(map[string]struct{}, len(urls))
	for _, raw := range urls {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		u, err := ValidateFilterURL(raw)
		if err != nil {
			return 0, err
		}
		u = MigrateLegacyFilterURL(u)
		if _, dup := seenURL[u]; !dup {
			seenURL[u], cleanURLs = struct{}{}, append(cleanURLs, u)
		}
	}
	if len(cleanURLs) == 0 {
		return 0, fsx.WriteAtomic0600(targetFile, []byte("# singctl managed smartdns adblock (empty)\n"))
	}
	client = cmp.Or(client, &http.Client{Timeout: 30 * time.Second})
	seenRules, rules := make(map[string]struct{}, 1024), make([]string, 0, 1024)
	for _, filterURL := range cleanURLs {
		body, err := fetchFilterBody(ctx, client, filterURL, mirrorURL)
		if err != nil {
			return 0, err
		}
		for line := range strings.SplitSeq(string(body), "\n") {
			if normalized, ok := NormalizeAdblockLine(line); ok {
				if _, dup := seenRules[normalized]; !dup {
					seenRules[normalized], rules = struct{}{}, append(rules, normalized)
				}
			}
		}
	}
	return len(rules), writeRuleFile0600(targetFile, "# singctl managed smartdns adblock rules", rules)
}
func isThirdPartyFilterFileName(name string) bool {
	return name == "adblock.conf" || (strings.HasPrefix(name, "filter-") && strings.HasSuffix(name, ".conf"))
}
func hasActiveFilterRules(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}
func listThirdPartyFilterEntries(dir string) []os.DirEntry {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return nil
	}
	var out []os.DirEntry
	for _, e := range entries {
		if !e.IsDir() && isThirdPartyFilterFileName(e.Name()) {
			out = append(out, e)
		}
	}
	return out
}
func ListActiveFilterFiles(filterDir string) []string {
	var out []string
	for _, entry := range listThirdPartyFilterEntries(filterDir) {
		if fullPath := filepath.Join(strings.TrimSpace(filterDir), entry.Name()); hasActiveFilterRules(fullPath) {
			out = append(out, fullPath)
		}
	}
	slices.Sort(out)
	return out
}
func CleanupLegacyFlashFilters(rulesDir string) (removed int, freedBytes int64) {
	for _, entry := range listThirdPartyFilterEntries(rulesDir) {
		info, _ := entry.Info()
		if os.Remove(filepath.Join(strings.TrimSpace(rulesDir), entry.Name())) == nil {
			removed++
			if info != nil {
				freedBytes += info.Size()
			}
		}
	}
	return removed, freedBytes
}
func (m *Manager) effectiveFilterCacheDir(input ConfigInput) string {
	openWrt := (m.isOpenWrtFn != nil && m.isOpenWrtFn()) || (m.isOpenWrtFn == nil && sysinfo.IsOpenWrt())
	lowFlash := (m.isLowFlashFn != nil && m.isLowFlashFn()) || (m.isLowFlashFn == nil && sysinfo.IsLowFlashHost())
	if strings.TrimSpace(m.filterCacheDir) == "" && !input.IsLowMemory && !openWrt && !lowFlash && !sysinfo.IsLowMemoryMemInfo(m.currentMemInfo()) {
		return m.rulesDir
	}
	return cmp.Or(strings.TrimSpace(m.filterCacheDir), DefaultFilterCacheDir)
}
func (m *Manager) FilterCacheDir() string { return m.effectiveFilterCacheDir(m.snapshotConfig()) }
func (m *Manager) ensureManagedBasePlaceholders(filterDir string) error {
	names := []string{"whitelist.conf", "rewrites.conf", "audit_block.conf"}
	if filepath.Clean(filterDir) == filepath.Clean(m.rulesDir) {
		names = append(names, "adblock.conf")
	}
	return ensurePlaceholders(m.rulesDir, names)
}
func (m *Manager) configReferencesMissingFilterFile() bool {
	raw, err := os.ReadFile(m.configFile)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "conf-file "); ok {
			if target := strings.TrimSpace(rest); target != "" && isThirdPartyFilterFileName(filepath.Base(target)) && !hasActiveFilterRules(target) {
				return true
			}
		}
	}
	return false
}
func (m *Manager) buildConfig(input ConfigInput, filterDir string, requireExisting bool) (string, error) {
	return BuildConfigWithOptions(input, BuildConfigOptions{RulesDir: m.rulesDir, FilterCacheDir: filterDir, AuditLogPath: m.auditLogPath, LogFilePath: m.logFilePath, RequireExistingFilters: requireExisting})
}
func (m *Manager) buildAndWriteConfig(input ConfigInput, filterDir string, requireExisting bool) error {
	confText, err := m.buildConfig(input, filterDir, requireExisting)
	if err != nil {
		return err
	}
	return WriteConfig(m.configFile, confText)
}
func (m *Manager) cleanupLegacyFlashIfSeparated(filterDir string) bool {
	separated := filepath.Clean(filterDir) != filepath.Clean(m.rulesDir)
	if separated {
		if removed, freed := CleanupLegacyFlashFilters(m.rulesDir); removed > 0 {
			logger.Info("🧹 已清理 SmartDNS 历史闪存去广告缓存 %d 个文件（释放 %s）", removed, sysinfo.FormatBytes(freed))
		}
	}
	return separated
}
func (m *Manager) writeBootSafeConfigWithoutNetwork(input ConfigInput) error {
	filterDir := m.effectiveFilterCacheDir(input)
	if err := m.ensureManagedBasePlaceholders(filterDir); err != nil {
		return err
	}
	m.cleanupLegacyFlashIfSeparated(filterDir)
	return m.buildAndWriteConfig(input, filterDir, true)
}
func (m *Manager) triggerBackgroundFilterSync(input ConfigInput) {
	filterDir := m.effectiveFilterCacheDir(input)
	if input.ProtectionPaused || len(input.EnabledFilters) == 0 || len(ListActiveFilterFiles(filterDir)) > 0 || !m.bgSyncInFlight.CompareAndSwap(false, true) {
		return
	}
	parentCtx, cfgSnapshot := cmp.Or(m.bgCtx, context.Background()), cloneConfigInput(input)
	m.bgWG.Go(func() {
		defer m.bgSyncInFlight.Store(false)
		ctx, cancel := context.WithTimeout(parentCtx, backgroundFilterSyncTimeout)
		defer cancel()
		count, err := SyncAdblockFiltersWithMirror(ctx, m.httpClient, filterDir, cfgSnapshot.EnabledFilters, cfgSnapshot.ProtectionPaused, cfgSnapshot.MirrorURL)
		if err != nil || ctx.Err() != nil {
			if err != nil {
				logger.Warn("SmartDNS 后台补拉去广告规则失败（不影响基础 DNS 解析）: %v", err)
			}
			return
		}
		latest := m.snapshotConfig()
		if len(latest.EnabledFilters) == 0 {
			latest = cfgSnapshot
		}
		latestFilterDir := m.effectiveFilterCacheDir(latest)
		if err := m.buildAndWriteConfig(latest, latestFilterDir, true); err != nil {
			logger.Warn("SmartDNS 后台重建/写入配置失败: %v", err)
			return
		}
		if m.isBinaryPresent() {
			if err := m.Reload(); err != nil {
				logger.Warn("SmartDNS 后台重载去广告规则失败: %v", err)
				return
			}
		}
		logger.Success("✅ SmartDNS 内存盘去广告规则后台自愈完成（共 %d 条规则，目录: %s）", count, latestFilterDir)
	})
}
func (m *Manager) WaitBackgroundSync() {
	if m != nil {
		m.bgWG.Wait()
	}
}
