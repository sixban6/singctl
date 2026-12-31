// 文件职责：集中定义客户端侧全部配置模型与业务默认值方法（网关拓扑、设备审计、防火墙、自定义规则、订阅、Hy2、Tailscale、Watchdog）。
package config

import (
	"gopkg.in/yaml.v3"
	"slices"
	"strings"
	"time"
)

const (
	GatewayIPv6Off, GatewayIPv6CNOnly, GatewayIPv6Full            = "off", "cn_only", "full"
	WorkModeAuto, WorkModeAudit, WorkModeProxy, WorkModeDelegated = "auto", "audit", "proxy", "delegated"
)

func lookupAlias(raw string, aliases map[string]string) (string, bool) {
	v, ok := aliases[strings.ToLower(strings.TrimSpace(raw))]
	return v, ok
}

var (
	workModeAliases = map[string]string{
		"": WorkModeAuto, WorkModeAuto: WorkModeAuto,
		WorkModeAudit: WorkModeAudit, "basic": WorkModeAudit, "dns_only": WorkModeAudit, "dns-only": WorkModeAudit,
		"lite": WorkModeAudit, "direct_audit": WorkModeAudit, "direct-audit": WorkModeAudit, "direct": WorkModeAudit,
		WorkModeProxy: WorkModeProxy, "full": WorkModeProxy,
		WorkModeDelegated: WorkModeDelegated, "side_delegated": WorkModeDelegated, "side-delegated": WorkModeDelegated, "passthrough": WorkModeDelegated,
	}
	gatewayIPv6Aliases = map[string]string{"": GatewayIPv6Off, GatewayIPv6Off: GatewayIPv6Off, GatewayIPv6CNOnly: GatewayIPv6CNOnly, "cn": GatewayIPv6CNOnly, "cn-only": GatewayIPv6CNOnly, GatewayIPv6Full: GatewayIPv6Full, "all": GatewayIPv6Full, "dual": GatewayIPv6Full}
)

func NormalizeWorkMode(raw string) (string, bool)        { return lookupAlias(raw, workModeAliases) }
func NormalizeGatewayIPv6Mode(raw string) (string, bool) { return lookupAlias(raw, gatewayIPv6Aliases) }

type GatewayConfig struct {
	Mode               string `yaml:"mode,omitempty" json:"mode,omitempty"`
	WorkMode           string `yaml:"work_mode,omitempty" json:"workMode,omitempty"`
	MainRouterIP       string `yaml:"main_router_ip,omitempty" json:"main_router_ip,omitempty"`
	SideRouterIP       string `yaml:"side_router_ip,omitempty" json:"side_router_ip,omitempty"`
	SideRouterFailover *bool  `yaml:"side_router_failover,omitempty" json:"side_router_failover,omitempty"`
	SingBoxEnabled     *bool  `yaml:"singbox_enabled,omitempty" json:"singbox_enabled,omitempty"`
	ModemIP            string `yaml:"modem_ip,omitempty" json:"modemIP,omitempty"`
	LANIface           string `yaml:"lan_iface,omitempty" json:"lan_iface,omitempty"`
	IPv6Mode           string `yaml:"ipv6_mode,omitempty" json:"ipv6_mode,omitempty"`
}

func (g GatewayConfig) IsSingBoxEnabled() bool { return boolPtrOrTrue(g.SingBoxEnabled) }
func (g *GatewayConfig) SetSingBoxEnabled(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SingBoxEnabled, enabled)
	}
}
func (g GatewayConfig) IsSideRouterFailoverEnabled() bool { return boolPtrOrTrue(g.SideRouterFailover) }
func (g *GatewayConfig) SetSideRouterFailover(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SideRouterFailover, enabled)
	}
}
func (g GatewayConfig) EffectiveMode() string {
	if strings.EqualFold(strings.TrimSpace(g.Mode), "side") {
		return "side"
	}
	return "main"
}
func (g GatewayConfig) ConfiguredWorkMode() string {
	if norm, ok := NormalizeWorkMode(g.WorkMode); ok {
		return norm
	}
	return WorkModeAuto
}
func (g GatewayConfig) EffectiveIPv6Mode() string {
	if norm, ok := NormalizeGatewayIPv6Mode(g.IPv6Mode); ok {
		return norm
	}
	return GatewayIPv6Off
}
func (g GatewayConfig) IsSideRouter() bool { return g.EffectiveMode() == "side" }
func (g GatewayConfig) IsEmpty() bool {
	return allBlankStrings(g.Mode, g.WorkMode, g.MainRouterIP, g.SideRouterIP, g.ModemIP, g.LANIface, g.IPv6Mode) &&
		g.SideRouterFailover == nil && g.SingBoxEnabled == nil
}
func (c *Config) ConfiguredWorkMode() string {
	if c == nil {
		return WorkModeAuto
	}
	return c.Gateway.ConfiguredWorkMode()
}
func (c *Config) EffectiveWorkMode() string {
	if c == nil {
		return WorkModeAudit
	}
	if !c.Gateway.IsSideRouter() && (strings.TrimSpace(c.Gateway.SideRouterIP) != "" || c.Gateway.ConfiguredWorkMode() == WorkModeDelegated) {
		return WorkModeDelegated
	}
	if c.HasRealSubs() {
		return WorkModeProxy
	}
	return WorkModeAudit
}
func (c *Config) IsDelegatedMode() bool   { return c.EffectiveWorkMode() == WorkModeDelegated }
func (c *Config) IsDirectAuditMode() bool { return c.EffectiveWorkMode() == WorkModeAudit }
func (c *Config) NeedsSingBox() bool {
	if c != nil && !c.Gateway.IsSingBoxEnabled() {
		return false
	}
	mode := c.EffectiveWorkMode()
	return mode != WorkModeDelegated && (mode != WorkModeProxy || (c != nil && c.HasRealSubs()))
}

type AuditThrottleRule struct {
	Target    string `yaml:"target" json:"target"`
	Port      int    `yaml:"port,omitempty" json:"port,omitempty"`
	RateKBps  int    `yaml:"rate_kbps" json:"rateKbps"`
	Comment   string `yaml:"comment,omitempty" json:"comment,omitempty"`
	CreatedAt string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
}
const (
	DefaultProfileMergeThreshold  = 88
	MinProfileMergeThreshold      = 75
	MaxProfileMergeThreshold      = 98
	DefaultProfilePolicyThreshold = 90
	MinProfilePolicyThreshold     = 85
	MaxProfilePolicyThreshold     = 98
	MinAuditHistoryMaxMB          = 1
	MaxAuditHistoryMaxMB          = 64
	MinAuditHistoryRetentionDays  = 14
	MaxAuditHistoryRetentionDays  = 365
)

type AuditProfileMergeConfig struct {
	Enabled         *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	AutoThreshold   int   `yaml:"auto_threshold,omitempty" json:"autoThreshold,omitempty"`
	PolicyFollow    *bool `yaml:"policy_follow,omitempty" json:"policyFollow,omitempty"`
	PolicyThreshold int   `yaml:"policy_threshold,omitempty" json:"policyThreshold,omitempty"`
}

func (m AuditProfileMergeConfig) IsEnabled() bool         { return boolPtrOrTrue(m.Enabled) }
func (m *AuditProfileMergeConfig) SetEnabled(enabled bool) { setDefaultTrueBoolPtr(&m.Enabled, enabled) }
func (m AuditProfileMergeConfig) EffectiveAutoThreshold() int {
	if m.AutoThreshold == 0 {
		return DefaultProfileMergeThreshold
	}
	return min(MaxProfileMergeThreshold, max(MinProfileMergeThreshold, m.AutoThreshold))
}
func (m AuditProfileMergeConfig) IsPolicyFollowEnabled() bool {
	return boolPtrOrTrue(m.PolicyFollow)
}
func (m *AuditProfileMergeConfig) SetPolicyFollow(enabled bool) {
	setDefaultTrueBoolPtr(&m.PolicyFollow, enabled)
}
func (m AuditProfileMergeConfig) EffectivePolicyThreshold() int {
	if m.PolicyThreshold == 0 {
		return DefaultProfilePolicyThreshold
	}
	return min(MaxProfilePolicyThreshold, max(MinProfilePolicyThreshold, m.PolicyThreshold))
}
func (m AuditProfileMergeConfig) IsEmpty() bool {
	return m.Enabled == nil && m.AutoThreshold == 0 && m.PolicyFollow == nil && m.PolicyThreshold == 0
}

type AuditPersonGroup struct {
	ID        string   `yaml:"id" json:"id"`
	Name      string   `yaml:"name" json:"name"`
	DeviceIPs []string `yaml:"device_ips" json:"deviceIps"`
}

type AuditConfig struct {
	Whitelist            []string                `yaml:"whitelist,omitempty" json:"whitelist,omitempty"`
	PCDNBlock            *bool                   `yaml:"pcdn_block,omitempty" json:"pcdn_block,omitempty"`
	DirectDevices        []string                `yaml:"direct_devices,omitempty" json:"direct_devices,omitempty"`
	Throttles            []AuditThrottleRule     `yaml:"throttles,omitempty" json:"throttles,omitempty"`
	ProfileMerge         AuditProfileMergeConfig `yaml:"profile_merge,omitempty" json:"profileMerge,omitzero"`
	Persons              []AuditPersonGroup      `yaml:"persons,omitempty" json:"persons,omitempty"`
	HistoryMaxMB         int                     `yaml:"history_max_mb,omitempty" json:"historyMaxMb,omitempty"`
	HistoryRetentionDays int                     `yaml:"history_retention_days,omitempty" json:"historyRetentionDays,omitempty"`
	AI                   AuditAIConfig           `yaml:"ai,omitempty" json:"ai,omitempty"`
}

func (a AuditConfig) EffectiveHistoryMaxMB() int {
	if a.HistoryMaxMB <= 0 {
		return 0
	}
	return min(MaxAuditHistoryMaxMB, max(MinAuditHistoryMaxMB, a.HistoryMaxMB))
}
func (a AuditConfig) EffectiveHistoryRetentionDays() int {
	if a.HistoryRetentionDays <= 0 {
		return 0
	}
	return min(MaxAuditHistoryRetentionDays, max(MinAuditHistoryRetentionDays, a.HistoryRetentionDays))
}

func normalizeAuditDirectDeviceIP(raw string) string {
	if p, _, err := parseIPOrPrefix(strings.TrimSpace(raw)); err == nil && p.IsSingleIP() {
		return p.Addr().Unmap().String()
	}
	return ""
}
func (a AuditConfig) IsDeviceDirect(rawIP string) bool {
	target := normalizeAuditDirectDeviceIP(rawIP)
	return target != "" && slices.ContainsFunc(a.DirectDevices, func(item string) bool { return normalizeAuditDirectDeviceIP(item) == target })
}
func (a AuditConfig) IsDeviceOverseasAllowed(rawIP string) bool { return !a.IsDeviceDirect(rawIP) }
func (a *AuditConfig) SetDeviceOverseasAllowed(rawIP string, allowOverseas bool) bool {
	target := normalizeAuditDirectDeviceIP(rawIP)
	if a == nil || target == "" {
		return false
	}
	cleaned, existed := make([]string, 0, len(a.DirectDevices)), false
	for _, item := range a.DirectDevices {
		if norm := normalizeAuditDirectDeviceIP(item); norm != "" {
			if norm == target {
				existed = true
				if allowOverseas {
					continue
				}
			}
			if !slices.Contains(cleaned, norm) {
				cleaned = append(cleaned, norm)
			}
		}
	}
	if !allowOverseas {
		if existed {
			a.DirectDevices = cleaned
			return false
		}
		a.DirectDevices = append(cleaned, target)
		return true
	}
	a.DirectDevices = slices.Clip(cleaned)
	if len(cleaned) == 0 {
		a.DirectDevices = nil
	}
	return existed
}
func (a AuditConfig) IsPCDNBlockEnabled() bool   { return boolPtrOrTrue(a.PCDNBlock) }
func (a *AuditConfig) SetPCDNBlock(enabled bool) { setDefaultTrueBoolPtr(&a.PCDNBlock, enabled) }
func (a AuditConfig) IsEmpty() bool {
	return len(a.Whitelist) == 0 && a.PCDNBlock == nil && len(a.DirectDevices) == 0 && len(a.Throttles) == 0 &&
		a.ProfileMerge.IsEmpty() && len(a.Persons) == 0 && a.HistoryMaxMB == 0 && a.HistoryRetentionDays == 0 &&
		!a.AI.Enabled && allBlankStrings(a.AI.Endpoint, a.AI.APIKey, a.AI.Model)
}

type AuditAIConfig struct {
	Enabled  bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	APIKey   string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	Model    string `yaml:"model,omitempty" json:"model,omitempty"`
}
const (
	DefaultSSHDailyLimit        = 64
	MinSSHDailyLimit            = 10
	MaxSSHDailyLimit            = 2000
	DefaultFail2banMode         = "aggressive"
	DefaultFail2banFindTime     = "6h"
	DefaultFail2banMaxRetry     = 5
	MinFail2banMaxRetry         = 2
	MaxFail2banMaxRetry         = 50
	DefaultFail2banBanTime      = "24h"
)

var allowedFail2banModes = []string{"normal", "aggressive", "ddos", "extra"}

func normalizeFail2banDuration(raw, def string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) < 2 {
		return def
	}
	unit := s[len(s)-1]
	if unit != 's' && unit != 'm' && unit != 'h' && unit != 'd' && unit != 'w' {
		return def
	}
	num := s[:len(s)-1]
	allDigits := len(num) > 0
	for i := range len(num) {
		if num[i] < '0' || num[i] > '9' {
			allDigits = false
			break
		}
	}
	if !allDigits || strings.TrimLeft(num, "0") == "" {
		return def
	}
	return s
}

type FirewallConfig struct {
	Mode                     string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	BanTimeoutDays           int      `yaml:"ban_timeout_days,omitempty" json:"banTimeoutDays,omitempty"`
	PingLimitPerSec          int      `yaml:"ping_limit_per_sec,omitempty" json:"pingLimitPerSec,omitempty"`
	SSHRateLimit             *bool    `yaml:"ssh_rate_limit,omitempty" json:"sshRateLimit,omitempty"`
	SSHRatePerHour           int      `yaml:"ssh_rate_per_hour,omitempty" json:"sshRatePerHour,omitempty"`
	SSHRateBurst             int      `yaml:"ssh_rate_burst,omitempty" json:"sshRateBurst,omitempty"`
	SSHDailyLimit            int      `yaml:"ssh_daily_limit,omitempty" json:"sshDailyLimit,omitempty"`
	Fail2banMode             string   `yaml:"fail2ban_mode,omitempty" json:"fail2banMode,omitempty"`
	Fail2banFindTime         string   `yaml:"fail2ban_findtime,omitempty" json:"fail2banFindtime,omitempty"`
	Fail2banMaxRetry         int      `yaml:"fail2ban_maxretry,omitempty" json:"fail2banMaxretry,omitempty"`
	Fail2banBanTime          string   `yaml:"fail2ban_bantime,omitempty" json:"fail2banBantime,omitempty"`
	Fail2banIncrement        *bool    `yaml:"fail2ban_increment,omitempty" json:"fail2banIncrement,omitempty"`
	Fail2banRecidive         *bool    `yaml:"fail2ban_recidive,omitempty" json:"fail2banRecidive,omitempty"`
	Fail2banRecidiveAllPorts bool     `yaml:"fail2ban_recidive_all_ports,omitempty" json:"fail2banRecidiveAllPorts,omitempty"`
	Whitelist                []string `yaml:"whitelist,omitempty" json:"whitelist,omitempty"`
	ExtraForeverBan          []string `yaml:"extra_forever_ban,omitempty" json:"extraForeverBan,omitempty"`
	ProtectedPorts           []int    `yaml:"protected_ports,omitempty" json:"protectedPorts,omitempty"`
}

func clampPositiveInt(v, minV, maxV, defV int) int {
	if v <= 0 {
		return defV
	}
	return min(maxV, max(minV, v))
}
func (f FirewallConfig) EffectiveMode() string {
	if strings.EqualFold(strings.TrimSpace(f.Mode), "minimal") {
		return "minimal"
	}
	return "standard"
}
func (f FirewallConfig) EffectiveBanTimeoutDays() int {
	return clampPositiveInt(f.BanTimeoutDays, 1, 30, 7)
}
func (f FirewallConfig) EffectivePingLimitPerSec() int {
	return clampPositiveInt(f.PingLimitPerSec, 1, 100, 10)
}
func (f FirewallConfig) IsSSHRateLimitEnabled(mode string) bool {
	if f.SSHRateLimit != nil {
		return *f.SSHRateLimit
	}
	return !strings.EqualFold(strings.TrimSpace(mode), "minimal")
}
func (f FirewallConfig) EffectiveSSHRatePerHour() int {
	return clampPositiveInt(f.SSHRatePerHour, 5, 600, 20)
}
func (f FirewallConfig) EffectiveSSHRateBurst() int {
	return clampPositiveInt(f.SSHRateBurst, 3, 100, 15)
}
func (f FirewallConfig) IsSSHDailyLimitEnabled() bool {
	return f.SSHDailyLimit >= 0
}
func (f FirewallConfig) EffectiveSSHDailyLimit() int {
	if f.SSHDailyLimit < 0 {
		return 0
	}
	return clampPositiveInt(f.SSHDailyLimit, MinSSHDailyLimit, MaxSSHDailyLimit, DefaultSSHDailyLimit)
}
func (f FirewallConfig) EffectiveFail2banMode() string {
	m := strings.ToLower(strings.TrimSpace(f.Fail2banMode))
	if slices.Contains(allowedFail2banModes, m) {
		return m
	}
	return DefaultFail2banMode
}
func (f FirewallConfig) EffectiveFail2banFindTime() string {
	return normalizeFail2banDuration(f.Fail2banFindTime, DefaultFail2banFindTime)
}
func (f FirewallConfig) EffectiveFail2banMaxRetry() int {
	return clampPositiveInt(f.Fail2banMaxRetry, MinFail2banMaxRetry, MaxFail2banMaxRetry, DefaultFail2banMaxRetry)
}
func (f FirewallConfig) EffectiveFail2banBanTime() string {
	return normalizeFail2banDuration(f.Fail2banBanTime, DefaultFail2banBanTime)
}
func (f FirewallConfig) IsFail2banIncrementEnabled() bool { return boolPtrOrTrue(f.Fail2banIncrement) }
func (f FirewallConfig) IsFail2banRecidiveEnabled() bool  { return boolPtrOrTrue(f.Fail2banRecidive) }
func (f FirewallConfig) IsEmpty() bool {
	return strings.TrimSpace(f.Mode) == "" && f.BanTimeoutDays == 0 && f.PingLimitPerSec == 0 &&
		f.SSHRateLimit == nil && f.SSHRatePerHour == 0 && f.SSHRateBurst == 0 && f.SSHDailyLimit == 0 &&
		allBlankStrings(f.Fail2banMode, f.Fail2banFindTime, f.Fail2banBanTime) && f.Fail2banMaxRetry == 0 &&
		f.Fail2banIncrement == nil && f.Fail2banRecidive == nil && !f.Fail2banRecidiveAllPorts &&
		len(f.Whitelist) == 0 && len(f.ExtraForeverBan) == 0 && len(f.ProtectedPorts) == 0
}

type BlockRule struct {
	Target     string `yaml:"target" json:"target"`
	SourceIP   string `yaml:"source_ip,omitempty" json:"source_ip,omitempty"`
	Reason     string `yaml:"reason,omitempty" json:"reason,omitempty"`
	RuleSetURL string `yaml:"ruleset_url,omitempty" json:"ruleset_url,omitempty"`
	RuleCount  int    `yaml:"rule_count,omitempty" json:"rule_count,omitempty"`
	Preview    string `yaml:"preview,omitempty" json:"preview,omitempty"`
	CreatedAt  string `yaml:"created_at,omitempty" json:"created_at,omitempty"`
}
type CustomRulesConfig struct {
	Block     []BlockRule      `yaml:"block,omitempty" json:"block,omitempty"`
	Outbounds []OutboundRule   `yaml:"outbounds,omitempty" json:"outbounds,omitempty"`
	Route     []map[string]any `yaml:"route,omitempty" json:"route,omitempty"`
	DNS       []map[string]any `yaml:"dns,omitempty" json:"dns,omitempty"`
}

func (c CustomRulesConfig) IsEmpty() bool {
	return len(c.Block) == 0 && len(c.Outbounds) == 0 && len(c.Route) == 0 && len(c.DNS) == 0
}

type OutboundRule struct {
	Tag                       string   `yaml:"tag" json:"tag"`
	Include                   string   `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude                   string   `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Outbounds                 []string `yaml:"outbounds,omitempty" json:"outbounds,omitempty"`
	Default                   string   `yaml:"default,omitempty" json:"default,omitempty"`
	URL                       string   `yaml:"url,omitempty" json:"url,omitempty"`
	Interval                  string   `yaml:"interval,omitempty" json:"interval,omitempty"`
	Tolerance                 int      `yaml:"tolerance,omitempty" json:"tolerance,omitempty"`
	InterruptExistConnections *bool    `yaml:"interrupt_exist_connections,omitempty" json:"interrupt_exist_connections,omitempty"`
}
type RenameRule struct {
	Match   string `yaml:"match" json:"match"`
	Replace string `yaml:"replace" json:"replace"`
}
type Subscription struct {
	Name          string       `yaml:"name"`
	URL           string       `yaml:"url"`
	SkipTlsVerify bool         `yaml:"skip_tls_verify"`
	RemoveEmoji   bool         `yaml:"remove-emoji"`
	Include       string       `yaml:"include,omitempty"`
	Exclude       string       `yaml:"exclude,omitempty"`
	Rename        []RenameRule `yaml:"rename,omitempty"`
}
type GitHubConfig struct {
	MirrorURL string `yaml:"mirror_url"`
}
type Hy2Config struct {
	Up   int `yaml:"up"`
	Down int `yaml:"down"`
}

func (h *Hy2Config) UnmarshalYAML(node *yaml.Node) error {
	type plain Hy2Config
	return decodeYAMLWithLenientInts(node, (*plain)(h), "up", "down")
}

const (
	TailscaleAccessOutboundOnly       = "outbound_only"
	TailscaleAccessBidirectionalTimed = "bidirectional_timed"
	TailscaleAccessBidirectional      = "bidirectional"
	TailscaleScopeAll                 = "all"
	TailscaleScopeAllowlist           = "allowlist"
	TailscaleScopeDenylist            = "denylist"
)

var (
	tailscaleScopeAliases  = map[string]string{"": TailscaleScopeAll, TailscaleScopeAll: TailscaleScopeAll, TailscaleScopeAllowlist: TailscaleScopeAllowlist, TailscaleScopeDenylist: TailscaleScopeDenylist}
	tailscaleAccessAliases = map[string]string{"": TailscaleAccessOutboundOnly, TailscaleAccessOutboundOnly: TailscaleAccessOutboundOnly, TailscaleAccessBidirectionalTimed: TailscaleAccessBidirectionalTimed, TailscaleAccessBidirectional: TailscaleAccessBidirectional}
)

func NormalizeTailscaleSubnetScope(raw string) (string, bool) {
	return lookupAlias(raw, tailscaleScopeAliases)
}
func NormalizeTailscaleAccessMode(raw string) (string, bool) {
	return lookupAlias(raw, tailscaleAccessAliases)
}

type TailscaleLocalSubnetRule struct {
	CIDR    string   `yaml:"cidr" json:"cidr"`
	Scope   string   `yaml:"scope,omitempty" json:"scope,omitempty"`
	Devices []string `yaml:"devices,omitempty" json:"devices,omitempty"`
}
type TailscaleP2PPeerConfig struct {
	ID                 string   `yaml:"id,omitempty" json:"id,omitempty"`
	Name               string   `yaml:"name" json:"name"`
	TailscaleIP        string   `yaml:"tailscale_ip,omitempty" json:"tailscale_ip,omitempty"`
	JITEnabled         bool     `yaml:"jit_enabled" json:"jit_enabled"`
	AccessMode         string   `yaml:"access_mode,omitempty" json:"access_mode,omitempty"`
	BidirectionalUntil string   `yaml:"bidirectional_until,omitempty" json:"bidirectional_until,omitempty"`
	AllowedLANTargets  []string `yaml:"allowed_lan_targets,omitempty" json:"allowed_lan_targets,omitempty"`
}

func (p TailscaleP2PPeerConfig) RemainingBidirectional(now time.Time) time.Duration {
	if norm, ok := NormalizeTailscaleAccessMode(p.AccessMode); !ok || norm != TailscaleAccessBidirectionalTimed {
		return 0
	}
	if raw := strings.TrimSpace(p.BidirectionalUntil); raw != "" {
		if until, err := time.Parse(time.RFC3339, raw); err == nil {
			if rem := until.Sub(now); rem > 0 {
				return rem
			}
		}
	}
	return 0
}
func (p TailscaleP2PPeerConfig) EffectiveAccessMode(now time.Time) string {
	norm, ok := NormalizeTailscaleAccessMode(p.AccessMode)
	if !ok {
		return TailscaleAccessOutboundOnly
	}
	if norm == TailscaleAccessBidirectional || (norm == TailscaleAccessBidirectionalTimed && p.RemainingBidirectional(now) > 0) {
		return norm
	}
	return TailscaleAccessOutboundOnly
}

type TailscaleP2PAssistConfig struct {
	Enabled          bool                       `yaml:"enabled" json:"enabled"`
	RoleMode         string                     `yaml:"role_mode,omitempty" json:"role_mode,omitempty"`
	JITWindowSec     int                        `yaml:"jit_window_sec,omitempty" json:"jit_window_sec,omitempty"`
	CooldownSec      int                        `yaml:"cooldown_sec,omitempty" json:"cooldown_sec,omitempty"`
	PayloadFilter    *bool                      `yaml:"payload_filter,omitempty" json:"payload_filter,omitempty"`
	DownstreamAssist *bool                      `yaml:"downstream_assist,omitempty" json:"downstream_assist,omitempty"`
	SandboxUjail     *bool                      `yaml:"sandbox_ujail,omitempty" json:"sandbox_ujail,omitempty"`
	ListenPort       int                        `yaml:"listen_port,omitempty" json:"listen_port,omitempty"`
	LocalRules       []TailscaleLocalSubnetRule `yaml:"local_rules,omitempty" json:"local_rules,omitempty"`
	Peers            []TailscaleP2PPeerConfig   `yaml:"peers,omitempty" json:"peers,omitempty"`
}

func (c TailscaleP2PAssistConfig) EffectiveDownstreamAssist() bool {
	return boolPtrOrTrue(c.DownstreamAssist)
}
func (c TailscaleP2PAssistConfig) EffectiveSandboxUjail() bool {
	return boolPtrOrTrue(c.SandboxUjail)
}
func (c TailscaleP2PAssistConfig) IsZero() bool {
	return !c.Enabled && c.RoleMode == "" && c.JITWindowSec == 0 && c.CooldownSec == 0 &&
		c.PayloadFilter == nil && c.DownstreamAssist == nil && c.SandboxUjail == nil && c.ListenPort == 0 &&
		len(c.LocalRules) == 0 && len(c.Peers) == 0
}
func (c TailscaleP2PAssistConfig) EffectiveJITWindowSec() int {
	return clampPositiveInt(c.JITWindowSec, 3, 10, 5)
}
func (c TailscaleP2PAssistConfig) EffectiveCooldownSec() int {
	return clampPositiveInt(c.CooldownSec, 30, 3600, 300)
}
func (c TailscaleP2PAssistConfig) EffectivePayloadFilter() bool {
	return boolPtrOrTrue(c.PayloadFilter)
}
func (c TailscaleP2PAssistConfig) EffectiveListenPort() int { return validPortOr(c.ListenPort, 41641) }

type TailscaleConfig struct {
	AuthKey          string                   `yaml:"auth_key"`
	UseBuild         bool                     `yaml:"use_build"`
	Subnets          string                   `yaml:"subnets"`
	SNATSubnetRoutes *bool                    `yaml:"snat_subnet_routes,omitempty" json:"snat_subnet_routes,omitempty"`
	AcceptRoutes     *bool                    `yaml:"accept_routes,omitempty" json:"accept_routes,omitempty"`
	P2PAssist        TailscaleP2PAssistConfig `yaml:"p2p_assist,omitempty" json:"p2p_assist,omitzero"`
}

func (c TailscaleConfig) EffectiveSNATSubnetRoutes(gatewayMode string) bool {
	if c.SNATSubnetRoutes != nil {
		return *c.SNATSubnetRoutes
	}
	return strings.EqualFold(strings.TrimSpace(gatewayMode), "side")
}

var (
	DefaultWatchdogFailoverGroups = []string{"Proxy", "AI", "#VPS"}
	DefaultWatchdogProbeURLs      = []string{"https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"}
)

type WatchdogFailoverConfig struct {
	Enabled            *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Groups             []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	PatrolInterval     int      `yaml:"patrol_interval,omitempty" json:"patrol_interval,omitempty"`
	ProbeTimeoutMs     int      `yaml:"probe_timeout_ms,omitempty" json:"probe_timeout_ms,omitempty"`
	ConfirmRetries     int      `yaml:"confirm_retries,omitempty" json:"confirm_retries,omitempty"`
	FailbackCooldown   int      `yaml:"failback_cooldown,omitempty" json:"failback_cooldown,omitempty"`
	MaxFailbackDelayMs int      `yaml:"max_failback_delay_ms,omitempty" json:"max_failback_delay_ms,omitempty"`
	ProbeURLs          []string `yaml:"probe_urls,omitempty" json:"probe_urls,omitempty"`
}

func (f WatchdogFailoverConfig) IsEmpty() bool {
	return f.Enabled == nil && len(f.Groups) == 0 && f.PatrolInterval == 0 && f.ProbeTimeoutMs == 0 &&
		f.ConfirmRetries == 0 && f.FailbackCooldown == 0 && f.MaxFailbackDelayMs == 0 && len(f.ProbeURLs) == 0
}
func cleanOrDefault(items, def []string) []string {
	if cleaned := cleanStringSlice(items); len(cleaned) > 0 {
		return cleaned
	}
	return slices.Clone(def)
}
func (f WatchdogFailoverConfig) IsEnabled() bool { return boolPtrOrTrue(f.Enabled) }
func (f WatchdogFailoverConfig) EffectiveGroups() []string {
	return cleanOrDefault(f.Groups, DefaultWatchdogFailoverGroups)
}
func (f WatchdogFailoverConfig) EffectiveProbeURLs() []string {
	return cleanOrDefault(f.ProbeURLs, DefaultWatchdogProbeURLs)
}
func (f WatchdogFailoverConfig) EffectivePatrolInterval() time.Duration {
	if f.PatrolInterval <= 0 {
		return 300 * time.Second
	}
	return time.Duration(max(10, f.PatrolInterval)) * time.Second
}
func (f WatchdogFailoverConfig) EffectiveProbeTimeout() time.Duration {
	return time.Duration(clampPositiveInt(f.ProbeTimeoutMs, 500, 15000, 5000)) * time.Millisecond
}
func (f WatchdogFailoverConfig) EffectiveConfirmRetries() int {
	if f.ConfirmRetries < 0 {
		return 0
	}
	if f.ConfirmRetries == 0 {
		return 2
	}
	return min(f.ConfirmRetries, 5)
}
func (f WatchdogFailoverConfig) AutoFailbackEnabled() bool { return f.FailbackCooldown >= 0 }
func (f WatchdogFailoverConfig) EffectiveFailbackCooldown() time.Duration {
	if f.FailbackCooldown < 0 {
		return -1
	}
	if f.FailbackCooldown == 0 {
		return 180 * time.Second
	}
	return time.Duration(f.FailbackCooldown) * time.Second
}
func (f WatchdogFailoverConfig) EffectiveMaxFailbackDelayMs() int {
	return clampPositiveInt(f.MaxFailbackDelayMs, 100, 5000, 600)
}
func (f *WatchdogFailoverConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain WatchdogFailoverConfig
	if err := decodeYAMLWithLenientInts(node, (*plain)(f), "patrol_interval", "probe_timeout_ms", "confirm_retries", "failback_cooldown", "max_failback_delay_ms"); err != nil {
		return err
	}
	f.Groups, f.ProbeURLs = cleanStringSlice(f.Groups), cleanStringSlice(f.ProbeURLs)
	return nil
}

const DefaultAutoUpdateIntervalHours, MinAutoUpdateIntervalHours, MaxAutoUpdateIntervalHours = 24, 6, 168

type ComponentAutoUpdateConfig struct {
	SingCtl       bool `yaml:"singctl,omitempty" json:"singctl"`
	SingBox       bool `yaml:"singbox,omitempty" json:"singbox"`
	AdGuardHome   bool `yaml:"adguard_home,omitempty" json:"adguardHome"`
	Tailscale     bool `yaml:"tailscale,omitempty" json:"tailscale"`
	IntervalHours int  `yaml:"interval_hours,omitempty" json:"intervalHours,omitempty"`
}

func (a ComponentAutoUpdateConfig) AnyEnabled() bool {
	return a.SingCtl || a.SingBox || a.AdGuardHome || a.Tailscale
}
func (a ComponentAutoUpdateConfig) IsEmpty() bool { return !a.AnyEnabled() && a.IntervalHours <= 0 }
func (a ComponentAutoUpdateConfig) EffectiveIntervalHours() int {
	return clampPositiveInt(a.IntervalHours, MinAutoUpdateIntervalHours, MaxAutoUpdateIntervalHours, DefaultAutoUpdateIntervalHours)
}
func (a ComponentAutoUpdateConfig) EffectiveInterval() time.Duration {
	return time.Duration(a.EffectiveIntervalHours()) * time.Hour
}
func (a ComponentAutoUpdateConfig) IsEnabled(componentID string) bool {
	return map[string]bool{
		"singctl": a.SingCtl, "singbox": a.SingBox, "sing-box": a.SingBox,
		"adguard_home": a.AdGuardHome, "adguard": a.AdGuardHome, "adguardhome": a.AdGuardHome, "tailscale": a.Tailscale,
	}[strings.ToLower(strings.TrimSpace(componentID))]
}
func (a *ComponentAutoUpdateConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain ComponentAutoUpdateConfig
	return decodeYAMLWithLenientInts(node, (*plain)(a), "interval_hours")
}

type WatchdogConfig struct {
	Interval             int                       `yaml:"interval"`
	ConfirmWait          int                       `yaml:"confirm_wait"`
	MaxRestarts          int                       `yaml:"max_restarts"`
	SubSyncInterval      int                       `yaml:"sub_sync_interval,omitempty"`
	PreserveManualConfig *bool                     `yaml:"preserve_manual_config,omitempty"`
	AutoStart            *bool                     `yaml:"auto_start,omitempty"`
	AutoUpdate           ComponentAutoUpdateConfig `yaml:"auto_update,omitempty"`
	Failover             WatchdogFailoverConfig    `yaml:"failover,omitempty"`
	Guards               WatchdogGuardsConfig      `yaml:"guards,omitempty" json:"guards,omitzero"`
}

func (w WatchdogConfig) ShouldPreserveManualConfig() bool {
	return boolPtrOrTrue(w.PreserveManualConfig)
}
func (w *WatchdogConfig) SetPreserveManualConfig(preserve bool) {
	setDefaultTrueBoolPtr(&w.PreserveManualConfig, preserve)
}
func (w WatchdogConfig) IsAutoStartEnabled() bool { return boolPtrOrTrue(w.AutoStart) }
func (w *WatchdogConfig) SetAutoStart(enabled bool) {
	if w != nil {
		w.AutoStart = new(enabled)
	}
}
func (w *WatchdogConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain WatchdogConfig
	return decodeYAMLWithLenientInts(node, (*plain)(w), "interval", "confirm_wait", "max_restarts", "sub_sync_interval")
}
