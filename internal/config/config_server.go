// 文件职责：集中定义 VPS 服务端配置模型（ServerConfig、WebAdminConfig、WebTerminalConfig）、公网 IP/地域标签探测封装及面板凭据初始化方法。
package config

import (
	"cmp"
	"gopkg.in/yaml.v3"
	"singctl/internal/common/netx"
	"strings"
)

func SetDiscoveredLocationTagForTest(tag string) { netx.SetDiscoveredLocationTagForTest(tag) }
func ResetDiscoveredLocationTagForTest()         { netx.ResetDiscoveredLocationTagForTest() }
func DiscoverLocationTag(ip string) string       { return netx.DiscoverLocationTag(ip) }
func CityCountryToTag(city, cc string) string    { return netx.CityCountryToTag(city, cc) }
func cachedLocationTag() string                  { return netx.CachedLocationTag() }
func sanitizeTag(tag string) string              { return netx.SanitizeTag(tag) }
func DiscoverPublicIP() string                   { return netx.DiscoverPublicIP() }
func SetDiscoveredPublicIPForTest(ip string)     { netx.SetDiscoveredPublicIPForTest(ip) }
func ResetDiscoveredPublicIPForTest()            { netx.ResetDiscoveredPublicIPForTest() }

type ServerConfig struct {
	NodeTag            string            `yaml:"node_tag"`
	SBDomain           string            `yaml:"sb_domain,omitempty"`
	NodeDomain         string            `yaml:"node_domain"`
	Hy2Port            int               `yaml:"hy2_port,omitempty"`
	VlessPort          int               `yaml:"vless_port,omitempty"`
	SubstoreDomain     string            `yaml:"substore_domain"`
	ServerIP           string            `yaml:"server_ip"`
	CFDNSKey           string            `yaml:"cf_dns_key"`
	Sni                string            `yaml:"sni"`
	CorsAllowedOrigins string            `yaml:"cors_allowed_origins,omitempty"`
	WebTerminal        WebTerminalConfig `yaml:"web_terminal,omitempty"`
	WebAdmin           WebAdminConfig    `yaml:"web_admin,omitempty"`
	WarpRouting        WarpRoutingConfig `yaml:"warp_routing,omitempty"`
	Derp               ServerDerpConfig  `yaml:"derp,omitempty" json:"derp,omitzero"`
}

type ServerDerpConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty" json:"enabled"`
	Domain        string `yaml:"domain,omitempty" json:"domain,omitempty"`
	DerpPort      int    `yaml:"derp_port,omitempty" json:"derpPort,omitempty"`
	StunEnabled   *bool  `yaml:"stun_enabled,omitempty" json:"stunEnabled,omitempty"`
	StunPort      int    `yaml:"stun_port,omitempty" json:"stunPort,omitempty"`
	VerifyClients *bool  `yaml:"verify_clients,omitempty" json:"verifyClients,omitempty"`
	UseCaddyL4    *bool  `yaml:"use_caddy_l4,omitempty" json:"useCaddyL4,omitempty"`
	RegionID      int    `yaml:"region_id,omitempty" json:"regionId,omitempty"`
	RegionCode    string `yaml:"region_code,omitempty" json:"regionCode,omitempty"`
	RegionName    string `yaml:"region_name,omitempty" json:"regionName,omitempty"`
}

func (d ServerDerpConfig) EffectiveDerpPort() int     { return validPortOr(d.DerpPort, 3443) }
func (d ServerDerpConfig) EffectiveStunPort() int     { return validPortOr(d.StunPort, 3478) }
func (d ServerDerpConfig) EffectiveStunEnabled() bool { return boolPtrOrTrue(d.StunEnabled) }
func (d ServerDerpConfig) EffectiveVerifyClients() bool {
	return boolPtrOrTrue(d.VerifyClients)
}
func (d ServerDerpConfig) EffectiveUseCaddyL4() bool { return boolPtrOrTrue(d.UseCaddyL4) }
func (d ServerDerpConfig) EffectiveRegionID() int {
	if d.RegionID >= 900 && d.RegionID <= 999 {
		return d.RegionID
	}
	return 901
}
func (d ServerDerpConfig) EffectiveRegionCode() string {
	return cmp.Or(strings.TrimSpace(d.RegionCode), "custom")
}
func (d ServerDerpConfig) EffectiveRegionName() string {
	return cmp.Or(strings.TrimSpace(d.RegionName), "SingCtl Custom DERP")
}
func (d *ServerDerpConfig) SetStunEnabled(v bool) {
	if d != nil {
		setDefaultTrueBoolPtr(&d.StunEnabled, v)
	}
}
func (d *ServerDerpConfig) SetVerifyClients(v bool) {
	if d != nil {
		setDefaultTrueBoolPtr(&d.VerifyClients, v)
	}
}
func (d *ServerDerpConfig) SetUseCaddyL4(v bool) {
	if d != nil {
		setDefaultTrueBoolPtr(&d.UseCaddyL4, v)
	}
}
func (d ServerDerpConfig) IsEmpty() bool {
	return !d.Enabled && strings.TrimSpace(d.Domain) == "" && d.DerpPort == 0 && d.StunEnabled == nil &&
		d.StunPort == 0 && d.VerifyClients == nil && d.UseCaddyL4 == nil && d.RegionID == 0 &&
		strings.TrimSpace(d.RegionCode) == "" && strings.TrimSpace(d.RegionName) == ""
}
func (d ServerDerpConfig) Clone() ServerDerpConfig {
	out := d
	out.StunEnabled = cloneBoolPtr(d.StunEnabled)
	out.VerifyClients = cloneBoolPtr(d.VerifyClients)
	out.UseCaddyL4 = cloneBoolPtr(d.UseCaddyL4)
	return out
}
type WebAdminConfig struct {
	Enabled            bool   `yaml:"enabled"`
	Port               int    `yaml:"port,omitempty"`
	Path               string `yaml:"path,omitempty"`
	Username           string `yaml:"username,omitempty"`
	Password           string `yaml:"password,omitempty"`
	PasswordPendingAck bool   `yaml:"password_pending_ack"`
}

func (s *ServerConfig) GetWebAdminPort() int {
	if s.WebAdmin.Port > 0 {
		return s.WebAdmin.Port
	}
	return 8092
}
func (s *ServerConfig) GetWebAdminPath() string {
	p := strings.TrimSpace(s.WebAdmin.Path)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimSuffix(p, "/")
}
func (s *ServerConfig) GetWebAdminUsername() string {
	return cmp.Or(strings.TrimSpace(s.WebAdmin.Username), "singctl")
}
func (s *ServerConfig) GetWebAdminPassword() string { return strings.TrimSpace(s.WebAdmin.Password) }
func (s *ServerConfig) EnsureWebAdminCredentials() bool {
	changed := false
	if s.WebAdmin.Port <= 0 {
		s.WebAdmin.Port, changed = 8092, true
	}
	trimmedPath := strings.TrimSpace(s.WebAdmin.Path)
	parts := strings.Split(strings.Trim(trimmedPath, "/"), "/")
	if trimmedPath == "" || strings.Contains(trimmedPath, "admin") || len(parts) != 2 || parts[0] != "sr" || len(parts[1]) < 16 {
		s.WebAdmin.Path, changed = GenerateRandomAdminPath(), true
	}
	if u := strings.TrimSpace(s.WebAdmin.Username); u == "" || u == "admin" {
		s.WebAdmin.Username, changed = "singctl", true
	}
	if strings.TrimSpace(s.WebAdmin.Password) == "" {
		s.WebAdmin.Password, s.WebAdmin.PasswordPendingAck, changed = GenerateSecurePassword(16), true, true
	}
	if !s.WebAdmin.Enabled {
		s.WebAdmin.Enabled, changed = true, true
	}
	return changed
}

type WebTerminalConfig struct {
	Enabled       bool   `yaml:"enabled"`
	Port          int    `yaml:"port,omitempty"`
	Path          string `yaml:"path,omitempty"`
	MtlsCA        string `yaml:"mtls_ca,omitempty"`
	Password      string `yaml:"password,omitempty"`
	SSHTunnelPort int    `yaml:"ssh_tunnel_port,omitempty"`
	SSHTunnelPath string `yaml:"ssh_tunnel_path,omitempty"`
	SSHPort       int    `yaml:"ssh_port,omitempty"`
}

func (w *WebTerminalConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain WebTerminalConfig
	return decodeYAMLWithLenientInts(node, (*plain)(w), "port", "ssh_tunnel_port", "ssh_port")
}
func (s *ServerConfig) GetServerIP() string {
	return cmp.Or(strings.TrimSpace(s.ServerIP), DiscoverPublicIP())
}
func (s *ServerConfig) GetNodeDomain() string {
	return cmp.Or(strings.TrimSpace(s.NodeDomain), strings.TrimSpace(s.SBDomain))
}
func (s *ServerConfig) GetSubstoreDomain() string {
	return cmp.Or(strings.TrimSpace(s.SubstoreDomain), strings.TrimSpace(s.SBDomain))
}
func (s *ServerConfig) GetHy2Port() int {
	if s == nil {
		return 443
	}
	return validPortOr(s.Hy2Port, 443)
}
func (s *ServerConfig) GetVlessPort() int {
	if s == nil {
		return 443
	}
	return validPortOr(s.VlessPort, 443)
}
func (s *ServerConfig) fastStaticTag() string {
	if s != nil && strings.TrimSpace(s.NodeTag) != "" {
		if tag := sanitizeTag(s.NodeTag); tag != "" {
			return tag
		}
	}
	return cachedLocationTag()
}
func (s *ServerConfig) FastNodeTag() string {
	if tag := s.fastStaticTag(); tag != "" {
		return tag
	}
	if s != nil {
		if first, _, _ := strings.Cut(s.GetNodeDomain(), "."); first != "" {
			if tag := sanitizeTag(first); tag != "" {
				return tag
			}
		}
	}
	return "node"
}
func (s *ServerConfig) GetNodeTag() string {
	if tag := s.fastStaticTag(); tag != "" {
		return tag
	}
	ip := DiscoverPublicIP()
	if s != nil {
		ip = s.GetServerIP()
	}
	if ip != "" {
		if tag := DiscoverLocationTag(ip); tag != "" {
			return tag
		}
	}
	return s.FastNodeTag()
}
