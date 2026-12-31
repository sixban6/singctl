// 文件职责：定义核心 Config 聚合根结构、Load/MigrateConfig/Validate 校验与深拷贝、低内存自适应模式及 YAML 预处理入口。
package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"gopkg.in/yaml.v3"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"singctl/configs"
	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/constant"
	"slices"
	"strconv"
	"strings"
)

const (
	LowMemoryAuto                         = "auto"
	LowMemoryOn                           = "on"
	LowMemoryOff                          = "off"
	DefaultLowMemoryThresholdBytes uint64 = sysinfo.LowMemoryThresholdBytes
)

type LowMemoryMode string

var lowMemoryAliases = map[string]string{
	"": LowMemoryAuto, LowMemoryAuto: LowMemoryAuto,
	LowMemoryOn: LowMemoryOn, "true": LowMemoryOn, "1": LowMemoryOn, "yes": LowMemoryOn, "enabled": LowMemoryOn,
	LowMemoryOff: LowMemoryOff, "false": LowMemoryOff, "0": LowMemoryOff, "no": LowMemoryOff, "disabled": LowMemoryOff,
}

func NormalizeLowMemoryMode(raw string) (string, bool) { return lookupAlias(raw, lowMemoryAliases) }
func (m *LowMemoryMode) setNormalized(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		*m = ""
		return nil
	}
	norm, ok := NormalizeLowMemoryMode(trimmed)
	if !ok {
		return fmt.Errorf("invalid low_memory mode %q (expected auto/on/off or true/false)", trimmed)
	}
	*m = LowMemoryMode(norm)
	return nil
}
func (m *LowMemoryMode) UnmarshalYAML(node *yaml.Node) error {
	if node == nil {
		*m = ""
		return nil
	}
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("invalid low_memory mode: expected scalar string or bool")
	}
	switch node.Tag {
	case "!!null":
		*m = ""
		return nil
	case "!!bool":
		var b bool
		if err := node.Decode(&b); err != nil {
			return err
		}
		*m = LowMemoryOff
		if b {
			*m = LowMemoryOn
		}
		return nil
	default:
		return m.setNormalized(node.Value)
	}
}
func (m *LowMemoryMode) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	switch {
	case len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")):
		*m = ""
		return nil
	case bytes.Equal(trimmed, []byte("true")):
		*m = LowMemoryOn
		return nil
	case bytes.Equal(trimmed, []byte("false")):
		*m = LowMemoryOff
		return nil
	}
	var raw string
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("invalid low_memory JSON value: %w", err)
	}
	return m.setNormalized(raw)
}
func (c *Config) EffectiveLowMemory(totalRAMBytes uint64) bool {
	if c != nil {
		if norm, ok := NormalizeLowMemoryMode(string(c.LowMemory)); ok && norm != LowMemoryAuto {
			return norm == LowMemoryOn
		}
	}
	return sysinfo.IsLowMemoryRAM(totalRAMBytes)
}
func TemplateForCommandArgs(args []string) []byte {
	for i := 1; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "-c" || arg == "--config" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if slices.Contains([]string{"sr", "server", "reinstall", "cftoken", "terminal", "fleet", "fl"}, arg) {
			return configs.ServerConfigYAML
		}
		return configs.ClientConfigYAML
	}
	return configs.ClientConfigYAML
}
func (c *Config) HasRealSubs() bool {
	return c != nil && slices.ContainsFunc(c.Subs, func(s Subscription) bool { return strings.TrimSpace(s.URL) != "" })
}
func (c *Config) HasActiveServerConfig() bool {
	if c == nil {
		return false
	}
	s := c.Server
	nd, sbd, cfKey := strings.TrimSpace(s.NodeDomain), strings.TrimSpace(s.SBDomain), strings.TrimSpace(s.CFDNSKey)
	return (nd != "" && nd != "node.example.com" && nd != "node.yourdomain.com") ||
		(sbd != "" && sbd != "sub.yourdomain.com" && sbd != "node.example.com" && sbd != "node.yourdomain.com") ||
		(cfKey != "" && cfKey != "your_cloudflare_api_token") ||
		!allBlankStrings(s.SubstoreDomain, s.ServerIP, s.NodeTag, s.WebAdmin.Path, s.WebAdmin.Password, s.WebTerminal.Path, s.Derp.Domain) ||
		s.Hy2Port > 0 || s.VlessPort > 0 || s.WebAdmin.Enabled || s.WebTerminal.Enabled || s.WebTerminal.SSHPort > 0 || s.Derp.Enabled
}

type Config struct {
	sourcePath     string               `yaml:"-" json:"-"`
	LowMemory      LowMemoryMode        `yaml:"low_memory,omitempty" json:"low_memory,omitempty"`
	Subs           []Subscription       `yaml:"subs"`
	GitHub         GitHubConfig         `yaml:"github"`
	Hy2            Hy2Config            `yaml:"hy2"`
	DNS            ClientDNSConfig      `yaml:"dns,omitempty"`
	Gateway        GatewayConfig        `yaml:"gateway,omitempty" json:"gateway,omitzero"`
	Tailscale      TailscaleConfig      `yaml:"tailscale"`
	Server         ServerConfig         `yaml:"server"`
	Watchdog       WatchdogConfig       `yaml:"watchdog"`
	Firewall       FirewallConfig       `yaml:"firewall,omitempty" json:"firewall,omitzero"`
	Audit          AuditConfig          `yaml:"audit,omitempty" json:"audit,omitzero"`
	CustomRules    CustomRulesConfig    `yaml:"custom_rules,omitempty"`
	TrafficRouting TrafficRoutingConfig `yaml:"traffic_routing,omitempty" json:"traffic_routing,omitzero"`
	HomeDomain     HomeDomainConfig     `yaml:"home_domain,omitempty" json:"home_domain,omitzero"`
	Notify         NotifyConfig         `yaml:"notify,omitempty" json:"notify,omitzero"`
	SafeCommit     SafeCommitConfig     `yaml:"safe_commit,omitempty" json:"safe_commit,omitzero"`
	NTP            NTPConfig            `yaml:"ntp,omitempty" json:"ntp,omitzero"`
	SQM            SQMConfig            `yaml:"sqm,omitempty" json:"sqm,omitzero"`
	LANHTTPS       LANHTTPSConfig       `yaml:"lan_https,omitempty" json:"lan_https,omitzero"`
}

func validPortOr(p, def int) int {
	if p > 0 && p <= 65535 {
		return p
	}
	return def
}
func parseIPOrPrefix(s string) (netip.Prefix, bool, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, true, err
		}
		return p.Masked(), true, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), false, nil
}
func decodeYAMLWithLenientInts(node *yaml.Node, target any, intKeys ...string) error {
	if node == nil || node.Kind != yaml.MappingNode || len(intKeys) == 0 {
		return node.Decode(target)
	}
	clone := *node
	clone.Content = slices.Clone(node.Content)
	for i := 0; i+1 < len(clone.Content); i += 2 {
		if !slices.Contains(intKeys, clone.Content[i].Value) {
			continue
		}
		v := clone.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			clone.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0"}
			continue
		}
		cp := *v
		switch cp.Tag {
		case "!!str", "!!float", "!!null":
			n := int64(0)
			if cp.Tag == "!!str" {
				n, _ = strconv.ParseInt(strings.TrimSpace(cp.Value), 10, 64)
			} else if cp.Tag == "!!float" {
				if f, err := strconv.ParseFloat(cp.Value, 64); err == nil {
					n = int64(f)
				}
			}
			cp.Tag, cp.Value = "!!int", strconv.FormatInt(n, 10)
			clone.Content[i+1] = &cp
		case "!!bool":
			clone.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0"}
		}
	}
	return clone.Decode(target)
}
func cleanStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		if s := strings.TrimSpace(raw); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
func allBlankStrings(vals ...string) bool {
	return !slices.ContainsFunc(vals, func(v string) bool { return strings.TrimSpace(v) != "" })
}
func trimStrings(ptrs ...*string) {
	for _, p := range ptrs {
		*p = strings.TrimSpace(*p)
	}
}
func writeFile0600Atomic(path string, data []byte, allowDirectFallback bool) error {
	if err := fsx.WriteAtomic0600(path, data); err == nil || !allowDirectFallback {
		return err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

var (
	knownYAMLKeys = []string{
		"low_memory", "subs", "name", "url", "skip_tls_verify", "remove-emoji", "include", "exclude", "rename", "match", "replace",
		"github", "mirror_url", "hy2", "up", "down", "tailscale", "auth_key", "use_build", constant.TailscaleSubnets, "snat_subnet_routes", "accept_routes",
		"p2p_assist", "role_mode", "local_rules", "cidr", "scope", "jit_window_sec", "cooldown_sec", "payload_filter", "downstream_assist", "sandbox_ujail", "listen_port", "peers", "id", "tailscale_ip", "jit_enabled", "access_mode", "bidirectional_until", "allowed_lan_targets",
		"server", "node_tag", "sb_domain", "node_domain", "hy2_port", "vless_port", "substore_domain", "server_ip", "cf_dns_key", "sni", "cors_allowed_origins",
		"web_terminal", "mtls_ca", "ssh_tunnel_port", "ssh_tunnel_path", "ssh_port", "web_admin", "enabled", "port", "path", "username", "password", "password_pending_ack",
		"warp_routing", "mode", "presets", "warp_domains", "warp_cidrs", "direct_domains", "direct_cidrs",
		"watchdog", "interval", "confirm_wait", "max_restarts", "sub_sync_interval", "preserve_manual_config", "auto_start", "auto_update", "singctl", "singbox", "adguard_home", "interval_hours",
		"guards", "singbox_process", "singbox_dns", "sub_sync", "ruleset_refresh", "local_dns", "webui_guard",
		"failover", "groups", "patrol_interval", "probe_timeout_ms", "confirm_retries", "failback_cooldown", "max_failback_delay_ms", "probe_urls",
		"custom_rules", "block", "target", "source_ip", "reason", "ruleset_url", "rule_count", "preview", "created_at", "outbounds", "tag", "default", "tolerance", "interrupt_exist_connections",
		"route", "dns", "dns_port", "web_port", "engine", "upstreams", "upstream_mode", "rewrites", "domain", "answer", "block_aaaa", "adblock_disabled_until", "disabled_ad_rule_sets", "smartdns_filters",
		"bypass_guard", "layers", "dot_doq", "public_doh", "sdk_httpdns", "app_httpdns", "app_groups", "exempt_source_ips",
		"bilibili", "bytedance", "jd", "netease", "meituan", "ctrip", "oem", "wechat",
		"gateway", "work_mode", "main_router_ip", "side_router_ip", "side_router_failover", "singbox_enabled", "modem_ip", "lan_iface", "ipv6_mode",
		"audit", "whitelist", "pcdn_block", "direct_devices", "throttles", "rate_kbps", "comment", "profile_merge", "auto_threshold", "policy_follow", "policy_threshold", "persons", "device_ips", "history_max_mb", "history_retention_days", "ai", "endpoint", "api_key", "model",
		"firewall", "ban_timeout_days", "ping_limit_per_sec", "ssh_rate_limit", "ssh_rate_per_hour", "ssh_rate_burst", "ssh_daily_limit", "fail2ban_mode", "fail2ban_findtime", "fail2ban_maxretry", "fail2ban_bantime", "fail2ban_increment", "fail2ban_recidive", "fail2ban_recidive_all_ports", "extra_forever_ban", "protected_ports", "traffic_routing", "outbound", "rules", "match_type",
		"home_domain", "suffix", "tailscale_dns", "follow_dhcp", "devices", "alias", "display_name", "ip", "mac", "source", "wildcard", "services", "label", "scheme", "note",
		"notify", "cooldown_minutes", "daily_limit", "quiet_hours", "events", "watchdog_heal", "safe_commit_rollback", "resource_guard", "audit_high_risk", "new_device", "sub_or_node_fail", "server_quota_or_ban",
		"channels", "telegram", "bot_token", "chat_id", "api_base_url", "bark", "server_url", "device_key", "group", "feishu", "webhook_url", "secret", "wecom", "webhook", "header_name", "header_value",
		"safe_commit", "default_ttl_sec", "protect_tailscale_oom",
		"ntp", "profile", "servers", "enable_nts", "serve_lan", "dhcp_option42", "intercept_lan", "min_sources", "max_delay_ms", "max_delay_ratio",
		"sqm", "interface", "upload_kbps", "download_kbps", "qdisc", "diffserv", "link_layer", "overhead", "nat", "ack_filter",
		"lan_https", "cert_mode", "auto_home_domain", "insecure_skip_verify", "excluded_hosts",
		"derp", "derp_port", "stun_enabled", "stun_port", "verify_clients", "use_caddy_l4", "region_id", "region_code", "region_name",
	}
	colonSpaceFixRegex = regexp.MustCompile(fmt.Sprintf("(?m)^([ \\t-]*(?:%s)):([^\\s].*)", strings.Join(knownYAMLKeys, "|")))
	gatewayChildKeys   = []string{"mode", "work_mode", "main_router_ip", "side_router_ip", "side_router_failover", "singbox_enabled", "modem_ip", "lan_iface", "ipv6_mode"}
)

func isGatewayHeaderLine(trimmedLine string) bool {
	if after, ok := strings.CutPrefix(trimmedLine, "gateway:"); ok {
		a := strings.TrimSpace(after)
		return a == "" || strings.HasPrefix(a, "#")
	}
	return false
}
func leadingIndentAndBody(lineNoCR string) (string, string) {
	trimmed := strings.TrimLeft(lineNoCR, " \t")
	return lineNoCR[:len(lineNoCR)-len(trimmed)], trimmed
}
func isGatewayChildKeyLine(body string) bool {
	return slices.ContainsFunc(gatewayChildKeys, func(key string) bool { return strings.HasPrefix(body, key+":") })
}
func normalizeGatewayYAMLIndent(data []byte) []byte {
	src := string(data)
	if !strings.Contains(src, "gateway:") {
		return data
	}
	lines, changed := strings.Split(src, "\n"), false
	for i := 0; i < len(lines); i++ {
		headerNoCR := strings.TrimSuffix(lines[i], "\r")
		if len(headerNoCR) == 0 || headerNoCR[0] == ' ' || headerNoCR[0] == '\t' || !isGatewayHeaderLine(headerNoCR) {
			continue
		}
		targetIndent, blockEnd := "", i+1
		for ; blockEnd < len(lines); blockEnd++ {
			lineNoCR := strings.TrimSuffix(lines[blockEnd], "\r")
			if strings.TrimSpace(lineNoCR) == "" {
				continue
			}
			if lineNoCR[0] != ' ' && lineNoCR[0] != '\t' && lineNoCR[0] != '#' {
				break
			}
			if indent, body := leadingIndentAndBody(lineNoCR); targetIndent == "" && indent != "" && isGatewayChildKeyLine(body) {
				targetIndent = indent
			}
		}
		if targetIndent == "" {
			i = blockEnd - 1
			continue
		}
		for j := i + 1; j < blockEnd; j++ {
			hasCR, lineNoCR := strings.HasSuffix(lines[j], "\r"), strings.TrimSuffix(lines[j], "\r")
			if indent, body := leadingIndentAndBody(lineNoCR); indent != "" && body != "" && (isGatewayChildKeyLine(body) || strings.HasPrefix(body, "#")) && indent != targetIndent {
				lines[j], changed = targetIndent+body, true
				if hasCR {
					lines[j] += "\r"
				}
			}
		}
		i = blockEnd - 1
	}
	if !changed {
		return data
	}
	return []byte(strings.Join(lines, "\n"))
}
func preprocessConfigYAML(data []byte) []byte {
	return colonSpaceFixRegex.ReplaceAll(normalizeGatewayYAMLIndent(data), []byte("$1: $2"))
}
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(preprocessConfigYAML(data), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.GitHub.MirrorURL = cmp.Or(cfg.GitHub.MirrorURL, "https://gh-proxy.com")
	cfg.Hy2.Up, cfg.Hy2.Down = cmp.Or(cfg.Hy2.Up, 21), cmp.Or(cfg.Hy2.Down, 200)
	cfg.Server.Sni, cfg.Server.NodeDomain, cfg.Server.SubstoreDomain = cmp.Or(cfg.Server.Sni, "swdist.apple.com"), cmp.Or(cfg.Server.NodeDomain, cfg.Server.SBDomain), cmp.Or(cfg.Server.SubstoreDomain, cfg.Server.SBDomain)
	cfg.Watchdog.Interval, cfg.Watchdog.ConfirmWait, cfg.Watchdog.MaxRestarts = cmp.Or(max(0, cfg.Watchdog.Interval), 180), cmp.Or(max(0, cfg.Watchdog.ConfirmWait), 30), cmp.Or(max(0, cfg.Watchdog.MaxRestarts), 3)
	cfg.Watchdog.SubSyncInterval, cfg.sourcePath = cmp.Or(cfg.Watchdog.SubSyncInterval, 600), path
	return &cfg, nil
}
func validateOptionalRegex(label, pattern string) error {
	if pattern == "" {
		return nil
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("%s %q: %w", label, pattern, err)
	}
	return nil
}
func (c *Config) ValidateSubs() error {
	if len(c.Subs) == 0 {
		return fmt.Errorf("no subscriptions configured")
	}
	nameMap := make(map[string]int, len(c.Subs))
	for i, sub := range c.Subs {
		if sub.URL == "" {
			return fmt.Errorf("subscription[%d]: URL is required", i)
		}
		if len(c.Subs) > 1 && sub.Name == "" {
			return fmt.Errorf("subscription[%d]: Name is required when using multiple subscriptions", i)
		}
		if sub.Name != "" {
			if existingIndex, exists := nameMap[sub.Name]; exists {
				return fmt.Errorf("subscription[%d]: Name '%s' is already used by subscription[%d]", i, sub.Name, existingIndex)
			}
			nameMap[sub.Name] = i
		}
		for _, chk := range []struct{ lbl, pat string }{
			{fmt.Sprintf("subscription[%d]: invalid include regex", i), sub.Include},
			{fmt.Sprintf("subscription[%d]: invalid exclude regex", i), sub.Exclude},
		} {
			if err := validateOptionalRegex(chk.lbl, chk.pat); err != nil {
				return err
			}
		}
		for j, rr := range sub.Rename {
			if err := validateOptionalRegex(fmt.Sprintf("subscription[%d].rename[%d]: invalid match regex", i, j), rr.Match); err != nil {
				return err
			}
		}
	}
	return c.ValidateCustomRules()
}
func (c *Config) ValidateCustomRules() error {
	if c == nil {
		return nil
	}
	for i, ob := range c.CustomRules.Outbounds {
		if strings.TrimSpace(ob.Tag) == "" {
			return fmt.Errorf("custom_rules.outbounds[%d]: tag is required", i)
		}
		if err := validateOptionalRegex(fmt.Sprintf("custom_rules.outbounds[%d] (%s): invalid include regex", i, ob.Tag), ob.Include); err != nil {
			return err
		}
		if err := validateOptionalRegex(fmt.Sprintf("custom_rules.outbounds[%d] (%s): invalid exclude regex", i, ob.Tag), ob.Exclude); err != nil {
			return err
		}
	}
	return nil
}
func MigrateConfig(configPath string, templateData []byte) error {
	oldData, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			if wErr := os.WriteFile(configPath, templateData, 0600); wErr != nil {
				return wErr
			}
			_ = os.Chmod(configPath, 0600)
			return nil
		}
		return fmt.Errorf("failed to read old config: %w", err)
	}
	newData, err := MigrateConfigBytes(oldData, templateData)
	if err != nil {
		return err
	}
	if string(oldData) == string(newData) {
		_ = os.Chmod(configPath, 0600)
		return nil
	}
	_ = os.WriteFile(configPath+".bak", oldData, 0600)
	_ = os.Chmod(configPath+".bak", 0600)
	if err := writeFile0600Atomic(configPath, newData, false); err != nil {
		return fmt.Errorf("failed to %w", err)
	}
	return nil
}
func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	return new(*p)
}
func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneAnyValue(v)
	}
	return dst
}
func cloneAnyValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return cloneAnyMap(val)
	case []any:
		return cloneSliceWith(val, cloneAnyValue)
	case []string:
		return slices.Clone(val)
	case []int:
		return slices.Clone(val)
	case []bool:
		return slices.Clone(val)
	case map[string]string:
		return maps.Clone(val)
	default:
		return val
	}
}
func cloneSliceWith[T any](src []T, fn func(T) T) []T {
	if src == nil {
		return nil
	}
	dst := make([]T, len(src))
	for i, item := range src {
		dst[i] = fn(item)
	}
	return dst
}
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	out := *c
	out.Gateway.SideRouterFailover, out.Gateway.SingBoxEnabled = cloneBoolPtr(c.Gateway.SideRouterFailover), cloneBoolPtr(c.Gateway.SingBoxEnabled)
	out.Subs = cloneSliceWith(c.Subs, func(sub Subscription) Subscription { sub.Rename = slices.Clone(sub.Rename); return sub })
	out.DNS.Enabled, out.DNS.Upstreams, out.DNS.Whitelist = cloneBoolPtr(c.DNS.Enabled), slices.Clone(c.DNS.Upstreams), slices.Clone(c.DNS.Whitelist)
	out.DNS.Rewrites, out.DNS.DisabledAdRuleSets, out.DNS.SmartDNSFilters = slices.Clone(c.DNS.Rewrites), slices.Clone(c.DNS.DisabledAdRuleSets), slices.Clone(c.DNS.SmartDNSFilters)
	out.DNS.BypassGuard = c.DNS.BypassGuard.Clone()
	out.Tailscale.SNATSubnetRoutes, out.Tailscale.AcceptRoutes = cloneBoolPtr(c.Tailscale.SNATSubnetRoutes), cloneBoolPtr(c.Tailscale.AcceptRoutes)
	out.Tailscale.P2PAssist.PayloadFilter, out.Tailscale.P2PAssist.DownstreamAssist, out.Tailscale.P2PAssist.SandboxUjail = cloneBoolPtr(c.Tailscale.P2PAssist.PayloadFilter), cloneBoolPtr(c.Tailscale.P2PAssist.DownstreamAssist), cloneBoolPtr(c.Tailscale.P2PAssist.SandboxUjail)
	out.Tailscale.P2PAssist.LocalRules = cloneSliceWith(c.Tailscale.P2PAssist.LocalRules, func(r TailscaleLocalSubnetRule) TailscaleLocalSubnetRule {
		r.Devices = slices.Clone(r.Devices)
		return r
	})
	out.Tailscale.P2PAssist.Peers = cloneSliceWith(c.Tailscale.P2PAssist.Peers, func(p TailscaleP2PPeerConfig) TailscaleP2PPeerConfig {
		p.AllowedLANTargets = slices.Clone(p.AllowedLANTargets)
		return p
	})
	out.Server.WarpRouting = c.Server.WarpRouting.Clone()
	out.Server.WarpRouting.Mode = c.Server.WarpRouting.Mode
	out.Server.Derp = c.Server.Derp.Clone()
	out.Watchdog.PreserveManualConfig, out.Watchdog.AutoStart = cloneBoolPtr(c.Watchdog.PreserveManualConfig), cloneBoolPtr(c.Watchdog.AutoStart)
	out.Watchdog.Failover.Enabled, out.Watchdog.Failover.Groups, out.Watchdog.Failover.ProbeURLs = cloneBoolPtr(c.Watchdog.Failover.Enabled), slices.Clone(c.Watchdog.Failover.Groups), slices.Clone(c.Watchdog.Failover.ProbeURLs)
	out.Watchdog.Guards = c.Watchdog.Guards.Clone()
	out.Firewall.SSHRateLimit, out.Firewall.Fail2banIncrement, out.Firewall.Fail2banRecidive = cloneBoolPtr(c.Firewall.SSHRateLimit), cloneBoolPtr(c.Firewall.Fail2banIncrement), cloneBoolPtr(c.Firewall.Fail2banRecidive)
	out.Firewall.Whitelist, out.Firewall.ExtraForeverBan, out.Firewall.ProtectedPorts = slices.Clone(c.Firewall.Whitelist), slices.Clone(c.Firewall.ExtraForeverBan), slices.Clone(c.Firewall.ProtectedPorts)
	out.Audit.Whitelist, out.Audit.PCDNBlock, out.Audit.DirectDevices, out.Audit.Throttles, out.Audit.ProfileMerge.Enabled, out.Audit.ProfileMerge.PolicyFollow = slices.Clone(c.Audit.Whitelist), cloneBoolPtr(c.Audit.PCDNBlock), slices.Clone(c.Audit.DirectDevices), slices.Clone(c.Audit.Throttles), cloneBoolPtr(c.Audit.ProfileMerge.Enabled), cloneBoolPtr(c.Audit.ProfileMerge.PolicyFollow)
	out.Audit.Persons = cloneSliceWith(c.Audit.Persons, cloneAuditPersonGroup)
	out.CustomRules.Block = slices.Clone(c.CustomRules.Block)
	out.CustomRules.Outbounds = cloneSliceWith(c.CustomRules.Outbounds, func(ob OutboundRule) OutboundRule {
		ob.Outbounds, ob.InterruptExistConnections = slices.Clone(ob.Outbounds), cloneBoolPtr(ob.InterruptExistConnections)
		return ob
	})
	out.CustomRules.Route, out.CustomRules.DNS = cloneSliceWith(c.CustomRules.Route, cloneAnyMap), cloneSliceWith(c.CustomRules.DNS, cloneAnyMap)
	out.TrafficRouting, out.HomeDomain, out.Notify, out.SafeCommit, out.NTP, out.SQM, out.LANHTTPS = c.TrafficRouting.Clone(), c.HomeDomain.Clone(), c.Notify.Clone(), c.SafeCommit.Clone(), c.NTP.Clone(), c.SQM.Clone(), c.LANHTTPS.Clone()
	return &out
}
