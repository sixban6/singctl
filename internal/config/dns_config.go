// 文件职责：定义客户端双引擎防劫持本地 DNS（auto / smartdns / adguard）及四层防 DNS 绕过策略配置模型。
package config

import (
	"cmp"
	"fmt"
	"gopkg.in/yaml.v3"
	"maps"
	"singctl/internal/constant"
	"slices"
	"strings"
	"time"
)

const DNSUpstreamModeFastestIP, DNSUpstreamModeParallel, DNSUpstreamModeLoadBalance = "fastest_ip", "parallel", "load_balance"

var defaultDNSBypassAppGroupEnabled = map[string]bool{
	"bilibili": true, "bytedance": true, "jd": true, "netease": true,
	"meituan": true, "ctrip": true, "oem": true, "wechat": false,
}

func IsKnownDNSBypassAppGroup(id string) bool {
	_, ok := defaultDNSBypassAppGroupEnabled[strings.ToLower(strings.TrimSpace(id))]
	return ok
}

type DNSBypassGuardLayers struct {
	DoTDoQ     *bool `yaml:"dot_doq,omitempty" json:"dotDoq,omitempty"`
	PublicDoH  *bool `yaml:"public_doh,omitempty" json:"publicDoh,omitempty"`
	SDKHTTPDNS *bool `yaml:"sdk_httpdns,omitempty" json:"sdkHttpdns,omitempty"`
	AppHTTPDNS *bool `yaml:"app_httpdns,omitempty" json:"appHttpdns,omitempty"`
}
type DNSBypassGuardConfig struct {
	Enabled         *bool                `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Layers          DNSBypassGuardLayers `yaml:"layers,omitempty" json:"layers,omitempty"`
	AppGroups       map[string]bool      `yaml:"app_groups,omitempty" json:"appGroups,omitempty"`
	ExemptSourceIPs []string             `yaml:"exempt_source_ips,omitempty" json:"exemptSourceIps,omitempty"`
}

func (g DNSBypassGuardConfig) IsEnabled() bool       { return boolPtrOrTrue(g.Enabled) }
func (g DNSBypassGuardConfig) LayerDoTDoQ() bool     { return boolPtrOrTrue(g.Layers.DoTDoQ) }
func (g DNSBypassGuardConfig) LayerPublicDoH() bool  { return boolPtrOrTrue(g.Layers.PublicDoH) }
func (g DNSBypassGuardConfig) LayerSDKHTTPDNS() bool { return boolPtrOrTrue(g.Layers.SDKHTTPDNS) }
func (g DNSBypassGuardConfig) LayerAppHTTPDNS() bool {
	return g.Layers.AppHTTPDNS != nil && *g.Layers.AppHTTPDNS
}
func (g DNSBypassGuardConfig) IsAppGroupEnabled(id string) bool {
	key := strings.ToLower(strings.TrimSpace(id))
	if v, ok := g.AppGroups[key]; ok {
		return v
	}
	return defaultDNSBypassAppGroupEnabled[key]
}
func (g DNSBypassGuardConfig) Clone() DNSBypassGuardConfig {
	return DNSBypassGuardConfig{
		Enabled:   cloneBoolPtr(g.Enabled),
		Layers:    DNSBypassGuardLayers{DoTDoQ: cloneBoolPtr(g.Layers.DoTDoQ), PublicDoH: cloneBoolPtr(g.Layers.PublicDoH), SDKHTTPDNS: cloneBoolPtr(g.Layers.SDKHTTPDNS), AppHTTPDNS: cloneBoolPtr(g.Layers.AppHTTPDNS)},
		AppGroups: maps.Clone(g.AppGroups), ExemptSourceIPs: slices.Clone(g.ExemptSourceIPs),
	}
}
func NormalizeExemptSourceIPs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		if strings.ContainsAny(entry, "\r\n\t\x00;'\"`\\") {
			return nil, fmt.Errorf("免拦源 IP %q 包含非法控制或注入字符", entry)
		}
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.ContainsAny(s, " \t") {
			return nil, fmt.Errorf("免拦源 IP %q 不允许包含空白字符", s)
		}
		prefix, isCIDR, err := parseIPOrPrefix(s)
		if err != nil {
			if isCIDR {
				return nil, fmt.Errorf("无效的免拦源 CIDR %q: %w", s, err)
			}
			return nil, fmt.Errorf("无效的免拦源 IP %q: %w", s, err)
		}
		addr := prefix.Addr().Unmap()
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("免拦源网段 %q 禁止匹配全网 (/%d)，请使用总开关关闭或指定具体设备网段", s, prefix.Bits())
		}
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalMulticast() {
			return nil, fmt.Errorf("免拦源地址 %q 不允许使用回环、未指定或组播地址", s)
		}
		if norm := prefix.String(); !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	if len(out) > 64 {
		return nil, fmt.Errorf("免拦源设备数量超过上限（最多 64 条）")
	}
	return out, nil
}

type DNSRewriteRule struct {
	Domain string `yaml:"domain" json:"domain"`
	Answer string `yaml:"answer" json:"answer"`
}

func IsValidDNSEngine(engine string) bool {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "", constant.DNSEngineAuto, constant.DNSEngineSmartDNS, constant.DNSEngineAdGuard:
		return true
	}
	return false
}

type ClientDNSConfig struct {
	Enabled              *bool                `yaml:"enabled,omitempty"`
	Engine               string               `yaml:"engine,omitempty"`
	DNSPort              int                  `yaml:"dns_port,omitempty"`
	WebPort              int                  `yaml:"web_port,omitempty"`
	Username             string               `yaml:"username,omitempty"`
	Password             string               `yaml:"password,omitempty"`
	Upstreams            []string             `yaml:"upstreams,omitempty"`
	UpstreamMode         string               `yaml:"upstream_mode,omitempty"`
	Whitelist            []string             `yaml:"whitelist,omitempty"`
	Rewrites             []DNSRewriteRule     `yaml:"rewrites,omitempty"`
	BlockAAAA            bool                 `yaml:"block_aaaa,omitempty"`
	AdblockDisabledUntil int64                `yaml:"adblock_disabled_until,omitempty"`
	DisabledAdRuleSets   []string             `yaml:"disabled_ad_rule_sets,omitempty"`
	SmartDNSFilters      []string             `yaml:"smartdns_filters,omitempty"`
	BypassGuard          DNSBypassGuardConfig `yaml:"bypass_guard,omitempty"`
}

func (c *ClientDNSConfig) IsEnabled() bool   { return c == nil || boolPtrOrTrue(c.Enabled) }
func (c *ClientDNSConfig) SetEnabled(v bool) { c.Enabled = &v }
func (c *ClientDNSConfig) GetEngine() string {
	if c != nil {
		switch norm := strings.ToLower(strings.TrimSpace(c.Engine)); norm {
		case constant.DNSEngineSmartDNS, constant.DNSEngineAdGuard:
			return norm
		}
	}
	return constant.DNSEngineAuto
}
func (c *ClientDNSConfig) SetEngine(engine string) {
	if c == nil {
		return
	}
	switch norm := strings.ToLower(strings.TrimSpace(engine)); norm {
	case constant.DNSEngineAuto, constant.DNSEngineSmartDNS, constant.DNSEngineAdGuard:
		c.Engine = norm
	default:
		c.Engine = constant.DNSEngineAuto
	}
}
func (c *ClientDNSConfig) GetUpstreamMode() string {
	if c != nil {
		switch norm := strings.ToLower(strings.TrimSpace(c.UpstreamMode)); norm {
		case DNSUpstreamModeFastestIP, DNSUpstreamModeParallel, DNSUpstreamModeLoadBalance:
			return norm
		}
	}
	return DNSUpstreamModeFastestIP
}
func (c *ClientDNSConfig) IsAdblockPaused(now time.Time) bool {
	return c != nil && (c.AdblockDisabledUntil < 0 || (c.AdblockDisabledUntil > 0 && now.Unix() < c.AdblockDisabledUntil))
}
func (c *ClientDNSConfig) GetDNSPort() int {
	if c == nil {
		return 5353
	}
	return validPortOr(c.DNSPort, 5353)
}
func (c *ClientDNSConfig) GetWebPort() int {
	if c == nil {
		return 3000
	}
	return validPortOr(c.WebPort, 3000)
}
func (c *ClientDNSConfig) GetUsername() string {
	if c == nil {
		return "root"
	}
	return cmp.Or(strings.TrimSpace(c.Username), "root")
}
func (c *ClientDNSConfig) GetPassword() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.Password)
}
func (c *ClientDNSConfig) EnsureCredentials(preferredUsername string) bool {
	changed := false
	if c.Enabled == nil {
		c.Enabled, changed = new(true), true
	}
	if c.DNSPort <= 0 || c.DNSPort > 65535 {
		c.DNSPort, changed = 5353, true
	}
	if c.WebPort <= 0 || c.WebPort > 65535 {
		c.WebPort, changed = 3000, true
	}
	if preferred := strings.TrimSpace(preferredUsername); preferred != "" {
		if c.Username != preferred {
			c.Username, changed = preferred, true
		}
	} else if strings.TrimSpace(c.Username) == "" {
		c.Username, changed = "root", true
	}
	if strings.TrimSpace(c.Password) == "" {
		c.Password, changed = GenerateSecurePassword(16), true
	}
	return changed
}
func (c *ClientDNSConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain ClientDNSConfig
	if err := decodeYAMLWithLenientInts(node, (*plain)(c), "dns_port", "web_port", "adblock_disabled_until"); err != nil {
		return err
	}
	c.Engine, c.Username, c.Password = strings.ToLower(strings.TrimSpace(c.Engine)), strings.TrimSpace(c.Username), strings.TrimSpace(c.Password)
	c.Upstreams, c.UpstreamMode, c.Whitelist = cleanStringSlice(c.Upstreams), strings.ToLower(strings.TrimSpace(c.UpstreamMode)), cleanStringSlice(c.Whitelist)
	c.DisabledAdRuleSets, c.SmartDNSFilters = cleanStringSlice(c.DisabledAdRuleSets), cleanStringSlice(c.SmartDNSFilters)
	if len(c.Rewrites) > 0 {
		var rewrites []DNSRewriteRule
		for _, r := range c.Rewrites {
			if d, a := strings.TrimSpace(r.Domain), strings.TrimSpace(r.Answer); d != "" && a != "" {
				rewrites = append(rewrites, DNSRewriteRule{Domain: d, Answer: a})
			}
		}
		c.Rewrites = rewrites
	}
	c.BypassGuard = c.BypassGuard.Clone()
	if len(c.BypassGuard.AppGroups) > 0 {
		normGroups := make(map[string]bool, len(c.BypassGuard.AppGroups))
		for k, v := range c.BypassGuard.AppGroups {
			if nk := strings.ToLower(strings.TrimSpace(k)); nk != "" {
				normGroups[nk] = v
			}
		}
		c.BypassGuard.AppGroups = normGroups
	}
	c.BypassGuard.ExemptSourceIPs = cleanStringSlice(c.BypassGuard.ExemptSourceIPs)
	return nil
}
