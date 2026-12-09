// 文件职责：定义客户端高精度 NTP 授时配置模型（NTPConfig）、预设滤波档位默认参数与深拷贝/校验辅助方法。
package config

import (
	"math"
	"slices"
	"strings"
)

const (
	NTPProfileBalanced = "balanced"
	NTPProfileStrict   = "strict"

	ntpDefaultMaxDelayRatio = 1.5
	ntpMinSourcesFloor      = 2
	ntpMinSourcesCeil       = 6
	ntpMinDelayMs           = 10
	ntpMaxDelayMs           = 500
	ntpMinDelayRatio        = 1.1
	ntpMaxDelayRatio        = 10.0
)

// DefaultNTPServers 为国内法定源与头部 BGP Anycast 授时源默认池。
var DefaultNTPServers = []string{
	"ntp.ntsc.ac.cn",
	"ntp.aliyun.com",
	"time1.cloud.tencent.com",
	"ntp.tuna.tsinghua.edu.cn",
	"ntp.tencent.com",
}

var ntpProfileAliases = map[string]string{
	"":                 NTPProfileBalanced,
	NTPProfileBalanced: NTPProfileBalanced,
	"standard":         NTPProfileBalanced,
	NTPProfileStrict:   NTPProfileStrict,
	"aggressive":       NTPProfileStrict,
}

type NTPConfig struct {
	Enabled       bool     `yaml:"enabled,omitempty" json:"enabled"`
	Profile       string   `yaml:"profile,omitempty" json:"profile,omitempty"`
	Servers       []string `yaml:"servers,omitempty" json:"servers,omitempty"`
	EnableNTS     bool     `yaml:"enable_nts,omitempty" json:"enableNts"`
	ServeLAN      *bool    `yaml:"serve_lan,omitempty" json:"serveLan,omitempty"`
	DHCPOption42  bool     `yaml:"dhcp_option42,omitempty" json:"dhcpOption42"`
	InterceptLAN  bool     `yaml:"intercept_lan,omitempty" json:"interceptLan"`
	MinSources    int      `yaml:"min_sources,omitempty" json:"minSources,omitempty"`
	MaxDelayMs    int      `yaml:"max_delay_ms,omitempty" json:"maxDelayMs,omitempty"`
	MaxDelayRatio float64  `yaml:"max_delay_ratio,omitempty" json:"maxDelayRatio,omitempty"`
}

func NormalizeNTPProfile(raw string) (string, bool) {
	return lookupAlias(raw, ntpProfileAliases)
}

func (n NTPConfig) EffectiveProfile() string {
	if norm, ok := NormalizeNTPProfile(n.Profile); ok {
		return norm
	}
	return NTPProfileBalanced
}

func (n NTPConfig) EffectiveServers() []string {
	if cleaned := cleanStringSlice(n.Servers); len(cleaned) > 0 {
		return cleaned
	}
	return slices.Clone(DefaultNTPServers)
}

func (n NTPConfig) EffectiveServeLAN() bool {
	return boolPtrOrTrue(n.ServeLAN)
}

func (n *NTPConfig) SetServeLAN(enabled bool) {
	if n != nil {
		setDefaultTrueBoolPtr(&n.ServeLAN, enabled)
	}
}

func (n NTPConfig) EffectiveMinSources() int {
	def := 2
	if n.EffectiveProfile() == NTPProfileStrict {
		def = 3
	}
	return clampPositiveInt(n.MinSources, ntpMinSourcesFloor, ntpMinSourcesCeil, def)
}

func (n NTPConfig) EffectiveMaxDelayMs() int {
	def := 60
	if n.EffectiveProfile() == NTPProfileStrict {
		def = 30
	}
	return clampPositiveInt(n.MaxDelayMs, ntpMinDelayMs, ntpMaxDelayMs, def)
}

func (n NTPConfig) EffectiveMaxDelaySec() float64 {
	return float64(n.EffectiveMaxDelayMs()) / 1000.0
}

func (n NTPConfig) EffectiveMaxDelayRatio() float64 {
	if n.MaxDelayRatio <= 0 || math.IsNaN(n.MaxDelayRatio) || math.IsInf(n.MaxDelayRatio, 0) {
		return ntpDefaultMaxDelayRatio
	}
	return min(ntpMaxDelayRatio, max(ntpMinDelayRatio, n.MaxDelayRatio))
}

func (n NTPConfig) IsEmpty() bool {
	return !n.Enabled && strings.TrimSpace(n.Profile) == "" && len(cleanStringSlice(n.Servers)) == 0 &&
		!n.EnableNTS && n.ServeLAN == nil && !n.DHCPOption42 && !n.InterceptLAN &&
		n.MinSources == 0 && n.MaxDelayMs == 0 && n.MaxDelayRatio == 0
}

func (n NTPConfig) Clone() NTPConfig {
	out := n
	out.Servers = slices.Clone(n.Servers)
	out.ServeLAN = cloneBoolPtr(n.ServeLAN)
	return out
}
