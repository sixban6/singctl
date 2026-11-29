// 文件职责：定义客户端本地域名与设备名册配置模型（HomeDomainConfig）、RFC 1123 域名/后缀校验、托管重写生成与设备昵称反查。
package config

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const DefaultHomeDomainSuffix = "home"

var (
	homeDomainLabelRe     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	reservedDeviceAliases = map[string]bool{"localhost": true, "wpad": true, "isatap": true, "broadcasthost": true}
	forbiddenHomeTLDs     = map[string]bool{
		"local": true, "localhost": true, "invalid": true, "example": true, "test": true,
		"com": true, "net": true, "org": true, "cn": true, "io": true, "co": true,
		"gov": true, "edu": true, "mil": true, "int": true, "dev": true, "app": true,
		"ai": true, "me": true, "tv": true, "cc": true, "xyz": true, "top": true,
		"vip": true, "cloud": true, "google": true, "apple": true, "ms": true,
	}
)

type HomeDomainService struct {
	Label  string `yaml:"label,omitempty" json:"label,omitempty"`
	Scheme string `yaml:"scheme,omitempty" json:"scheme,omitempty"`
	Port   int    `yaml:"port,omitempty" json:"port,omitempty"`
}
type HomeDomainDevice struct {
	Alias       string              `yaml:"alias" json:"alias"`
	DisplayName string              `yaml:"display_name,omitempty" json:"displayName,omitempty"`
	IP          string              `yaml:"ip" json:"ip"`
	MAC         string              `yaml:"mac,omitempty" json:"mac,omitempty"`
	Source      string              `yaml:"source,omitempty" json:"source,omitempty"`
	Wildcard    bool                `yaml:"wildcard,omitempty" json:"wildcard,omitempty"`
	Services    []HomeDomainService `yaml:"services,omitempty" json:"services,omitempty"`
	Note        string              `yaml:"note,omitempty" json:"note,omitempty"`
}
type HomeDomainConfig struct {
	Enabled      *bool              `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Suffix       string             `yaml:"suffix,omitempty" json:"suffix,omitempty"`
	TailscaleDNS *bool              `yaml:"tailscale_dns,omitempty" json:"tailscaleDns,omitempty"`
	FollowDHCP   *bool              `yaml:"follow_dhcp,omitempty" json:"followDhcp,omitempty"`
	Devices      []HomeDomainDevice `yaml:"devices,omitempty" json:"devices,omitempty"`
}

func (h HomeDomainConfig) IsEnabled() bool             { return boolPtrOrTrue(h.Enabled) }
func (h HomeDomainConfig) IsTailscaleDNSEnabled() bool { return boolPtrOrTrue(h.TailscaleDNS) }
func (h HomeDomainConfig) IsFollowDHCPEnabled() bool   { return boolPtrOrTrue(h.FollowDHCP) }
func (h HomeDomainConfig) IsEmpty() bool {
	return h.Enabled == nil && strings.TrimSpace(h.Suffix) == "" && h.TailscaleDNS == nil && h.FollowDHCP == nil && len(h.Devices) == 0
}
func (h *HomeDomainConfig) SetEnabled(v bool) {
	if h != nil {
		h.Enabled = &v
	}
}
func (h *HomeDomainConfig) SetTailscaleDNSEnabled(v bool) {
	if h != nil {
		h.TailscaleDNS = &v
	}
}
func (h *HomeDomainConfig) SetFollowDHCPEnabled(v bool) {
	if h != nil {
		h.FollowDHCP = &v
	}
}
func (h HomeDomainConfig) EffectiveSuffix() string {
	if norm, err := NormalizeHomeDomainSuffix(h.Suffix); err == nil && norm != "" {
		return norm
	}
	return DefaultHomeDomainSuffix
}
func NormalizeHomeDomainSuffix(raw string) (string, error) {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if s == "" {
		return DefaultHomeDomainSuffix, nil
	}
	if strings.ContainsAny(s, " \t\r\n/\\;:`'\"$()") {
		return "", fmt.Errorf("后缀包含非法字符: %q", raw)
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return "", fmt.Errorf("内网后缀最多支持 2 段标签（如 home 或 home.arpa），当前: %q", raw)
	}
	for _, label := range parts {
		if !homeDomainLabelRe.MatchString(label) {
			return "", fmt.Errorf("内网后缀标签不合法: %q", label)
		}
	}
	last := parts[len(parts)-1]
	if last == "local" {
		return "", fmt.Errorf("禁止使用 .local 后缀（会被 Apple Bonjour / mDNS 拦截导致解析冲突），推荐 home 或 home.arpa")
	}
	if last == "arpa" && s != "home.arpa" {
		return "", fmt.Errorf("arpa 后缀仅允许使用 RFC 8375 标准 home.arpa")
	}
	if forbiddenHomeTLDs[last] {
		return "", fmt.Errorf("禁止使用保留或公网顶级域 %q 作为内网后缀，防止覆盖公网站点", last)
	}
	return s, nil
}
func NormalizeDeviceAlias(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", fmt.Errorf("设备短域名不能为空")
	}
	if !homeDomainLabelRe.MatchString(s) {
		return "", fmt.Errorf("设备短域名 %q 仅允许小写英文字母、数字和连字符，且不能以连字符开头或结尾", raw)
	}
	if reservedDeviceAliases[s] {
		return "", fmt.Errorf("设备短域名 %q 为系统保留名称，请换一个别名", s)
	}
	return s, nil
}
func SanitizeSuggestedAlias(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		s = s[:dot]
	}
	var b strings.Builder
	prevDash := false
	for i := range len(s) {
		if ch := s[i]; (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if norm, err := NormalizeDeviceAlias(out); err == nil {
		return norm
	}
	return ""
}
func NormalizeMAC(raw string) string {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "-", ":")
	if s == "" || s == "00:00:00:00:00:00" || s == "ff:ff:ff:ff:ff:ff" {
		return ""
	}
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return ""
	}
	for _, p := range parts {
		if len(p) != 2 {
			return ""
		}
		for i := range 2 {
			if c := p[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return ""
			}
		}
	}
	return s
}
func parseValidHomeIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
		return "", false
	}
	return addr.Unmap().String(), true
}
func (h HomeDomainConfig) Validate() error {
	if _, err := NormalizeHomeDomainSuffix(h.Suffix); err != nil {
		return err
	}
	seenAlias := make(map[string]struct{}, len(h.Devices))
	for _, d := range h.Devices {
		alias, err := NormalizeDeviceAlias(d.Alias)
		if err != nil {
			return err
		}
		if _, dup := seenAlias[alias]; dup {
			return fmt.Errorf("存在重复的设备短域名: %s", alias)
		}
		seenAlias[alias] = struct{}{}
		if _, ok := parseValidHomeIP(d.IP); !ok {
			return fmt.Errorf("设备 %s 的目标 IP %q 无效", alias, d.IP)
		}
		if strings.TrimSpace(d.MAC) != "" && NormalizeMAC(d.MAC) == "" {
			return fmt.Errorf("设备 %s 的 MAC 地址 %q 格式无效", alias, d.MAC)
		}
		for _, svc := range d.Services {
			if scheme := strings.ToLower(strings.TrimSpace(svc.Scheme)); scheme != "" && scheme != "http" && scheme != "https" && scheme != "ssh" {
				return fmt.Errorf("设备 %s 的快捷服务协议 %q 不受支持（仅支持 http/https/ssh）", alias, svc.Scheme)
			}
			if svc.Port < 0 || svc.Port > 65535 {
				return fmt.Errorf("设备 %s 的快捷服务端口 %d 无效", alias, svc.Port)
			}
		}
	}
	return nil
}
func (h HomeDomainConfig) BuildManagedRewrites() []DNSRewriteRule {
	if !h.IsEnabled() || len(h.Devices) == 0 {
		return nil
	}
	suffix := h.EffectiveSuffix()
	type entry struct {
		alias, ip string
		wildcard  bool
	}
	entries, seen := make([]entry, 0, len(h.Devices)), make(map[string]struct{}, len(h.Devices))
	for _, d := range h.Devices {
		alias, err := NormalizeDeviceAlias(d.Alias)
		ip, ok := parseValidHomeIP(d.IP)
		if err != nil || !ok {
			continue
		}
		if _, dup := seen[alias]; !dup {
			seen[alias] = struct{}{}
			entries = append(entries, entry{alias: alias, ip: ip, wildcard: d.Wildcard})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.alias, b.alias) })
	out := make([]DNSRewriteRule, 0, len(entries)*2)
	for _, e := range entries {
		fqdn := e.alias + "." + suffix
		out = append(out, DNSRewriteRule{Domain: fqdn, Answer: e.ip})
		if e.wildcard {
			out = append(out, DNSRewriteRule{Domain: "*." + fqdn, Answer: e.ip})
		}
	}
	return out
}
func (h HomeDomainConfig) ManagedDomainMap() map[string]HomeDomainDevice {
	if !h.IsEnabled() || len(h.Devices) == 0 {
		return nil
	}
	suffix, out := h.EffectiveSuffix(), make(map[string]HomeDomainDevice, len(h.Devices)*2)
	for _, d := range h.Devices {
		if alias, err := NormalizeDeviceAlias(d.Alias); err == nil {
			fqdn := alias + "." + suffix
			out[fqdn] = d
			if d.Wildcard {
				out["*."+fqdn] = d
			}
		}
	}
	return out
}
func (h HomeDomainConfig) LookupFriendlyName(ipStr, macStr string) (displayName, fqdn string, ok bool) {
	if len(h.Devices) == 0 {
		return "", "", false
	}
	suffix, normMAC, canonIP := h.EffectiveSuffix(), NormalizeMAC(macStr), ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
		canonIP = addr.Unmap().String()
	}
	matchDevice := func(pred func(HomeDomainDevice) bool) (string, string, bool) {
		for _, d := range h.Devices {
			if pred(d) {
				if alias, err := NormalizeDeviceAlias(d.Alias); err == nil {
					return cmp.Or(strings.TrimSpace(d.DisplayName), alias), alias + "." + suffix, true
				}
			}
		}
		return "", "", false
	}
	if normMAC != "" {
		if dn, f, found := matchDevice(func(d HomeDomainDevice) bool { return NormalizeMAC(d.MAC) == normMAC }); found {
			return dn, f, true
		}
	}
	if canonIP != "" {
		return matchDevice(func(d HomeDomainDevice) bool {
			addr, err := netip.ParseAddr(strings.TrimSpace(d.IP))
			return err == nil && addr.Unmap().String() == canonIP
		})
	}
	return "", "", false
}
func (h HomeDomainConfig) Clone() HomeDomainConfig {
	return HomeDomainConfig{
		Enabled: cloneBoolPtr(h.Enabled), Suffix: h.Suffix,
		TailscaleDNS: cloneBoolPtr(h.TailscaleDNS), FollowDHCP: cloneBoolPtr(h.FollowDHCP),
		Devices: cloneSliceWith(h.Devices, func(d HomeDomainDevice) HomeDomainDevice { d.Services = slices.Clone(d.Services); return d }),
	}
}
