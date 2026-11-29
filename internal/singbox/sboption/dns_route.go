// 文件职责：定义 sing-box DNS 与 Route 配置段、规则集及嵌套规则结构体的强类型模型与 Extra 无损编解码器。
package sboption

import (
	"bytes"
	"encoding/json"
)

type DNSOptions struct {
	Servers          []DNSServer                `json:"servers,omitzero"`
	Rules            []DNSRule                  `json:"rules,omitzero"`
	Final            string                     `json:"final,omitempty"`
	Strategy         string                     `json:"strategy,omitempty"`
	ClientSubnet     string                     `json:"client_subnet,omitempty"`
	DisableCache     *bool                      `json:"disable_cache,omitempty"`
	DisableExpire    *bool                      `json:"disable_expire,omitempty"`
	IndependentCache *bool                      `json:"independent_cache,omitempty"`
	Optimistic       *bool                      `json:"optimistic,omitempty"`
	Extra            map[string]json.RawMessage `json:"-"`
}

var knownDNSKeys = keySet("servers", "rules", "final", "strategy", "client_subnet", "disable_cache", "disable_expire", "independent_cache", "optimistic")

func (o *DNSOptions) UnmarshalJSON(data []byte) error {
	type p DNSOptions
	*o = DNSOptions{}
	return unmarshalEnvelope(data, (*p)(o), knownDNSKeys, &o.Extra)
}
func (o DNSOptions) MarshalJSON() ([]byte, error) {
	type p DNSOptions
	return marshalEnvelope(p(o), knownDNSKeys, o.Extra)
}

type DNSServer struct {
	Tag        string                     `json:"tag,omitempty"`
	Type       string                     `json:"type,omitempty"`
	Server     string                     `json:"server,omitempty"`
	ServerPort int                        `json:"server_port,omitempty"`
	Path       string                     `json:"path,omitempty"`
	Address    string                     `json:"address,omitempty"`
	Detour     string                     `json:"detour,omitempty"`
	Extra      map[string]json.RawMessage `json:"-"`
}

var knownDNSServerKeys = keySet("tag", "type", "server", "server_port", "path", "address", "detour")

func (s *DNSServer) UnmarshalJSON(data []byte) error {
	type p DNSServer
	*s = DNSServer{}
	return unmarshalEnvelope(data, (*p)(s), knownDNSServerKeys, &s.Extra)
}
func (s DNSServer) MarshalJSON() ([]byte, error) {
	type p DNSServer
	return marshalEnvelope(p(s), knownDNSServerKeys, s.Extra)
}

type DNSRule struct {
	Type          string                     `json:"type,omitempty"`
	Mode          string                     `json:"mode,omitempty"`
	Rules         []DNSRule                  `json:"rules,omitzero"`
	Action        string                     `json:"action,omitempty"`
	Server        string                     `json:"server,omitempty"`
	ClashMode     string                     `json:"clash_mode,omitempty"`
	ClientSubnet  string                     `json:"client_subnet,omitempty"`
	Rcode         string                     `json:"rcode,omitempty"`
	Answer        Listable[string]           `json:"answer,omitzero"`
	Strategy      string                     `json:"strategy,omitempty"`
	Invert        *bool                      `json:"invert,omitempty"`
	DisableCache  *bool                      `json:"disable_cache,omitempty"`
	RewriteTTL    *uint32                    `json:"rewrite_ttl,omitempty"`
	RuleSet       Listable[string]           `json:"rule_set,omitzero"`
	Domain        Listable[string]           `json:"domain,omitzero"`
	DomainSuffix  Listable[string]           `json:"domain_suffix,omitzero"`
	DomainKeyword Listable[string]           `json:"domain_keyword,omitzero"`
	DomainRegex   Listable[string]           `json:"domain_regex,omitzero"`
	SourceIPCIDR  Listable[string]           `json:"source_ip_cidr,omitzero"`
	QueryType     Listable[string]           `json:"query_type,omitzero"`
	Extra         map[string]json.RawMessage `json:"-"`
}

var knownDNSRuleKeys = keySet("type", "mode", "rules", "action", "server", "clash_mode", "client_subnet", "rcode", "answer", "strategy", "invert", "disable_cache", "rewrite_ttl", "rule_set", "domain", "domain_suffix", "domain_keyword", "domain_regex", "source_ip_cidr", "query_type")

func (r *DNSRule) UnmarshalJSON(data []byte) error {
	type p DNSRule
	*r = DNSRule{}
	return unmarshalEnvelope(data, (*p)(r), knownDNSRuleKeys, &r.Extra)
}
func (r DNSRule) MarshalJSON() ([]byte, error) {
	type p DNSRule
	return marshalEnvelope(p(r), knownDNSRuleKeys, r.Extra)
}

func (r DNSRule) Clone() DNSRule {
	cp := r
	if len(r.Rules) > 0 {
		cp.Rules = make([]DNSRule, len(r.Rules))
		for i := range r.Rules {
			cp.Rules[i] = r.Rules[i].Clone()
		}
	}
	cp.Invert, cp.DisableCache, cp.RewriteTTL = clonePtr(r.Invert), clonePtr(r.DisableCache), clonePtr(r.RewriteTTL)
	cp.Answer, cp.RuleSet, cp.Domain = r.Answer.Clone(), r.RuleSet.Clone(), r.Domain.Clone()
	cp.DomainSuffix, cp.DomainKeyword, cp.DomainRegex = r.DomainSuffix.Clone(), r.DomainKeyword.Clone(), r.DomainRegex.Clone()
	cp.SourceIPCIDR, cp.QueryType, cp.Extra = r.SourceIPCIDR.Clone(), r.QueryType.Clone(), CloneRawMap(r.Extra)
	return cp
}

func ParseDNSRuleMap(m map[string]any) (DNSRule, error) { return parseMap[DNSRule](m) }

type RouteOptions struct {
	Rules                 []RouteRule                `json:"rules,omitzero"`
	RuleSet               []RuleSet                  `json:"rule_set,omitzero"`
	Final                 string                     `json:"final,omitempty"`
	AutoDetectInterface   *bool                      `json:"auto_detect_interface,omitempty"`
	DefaultMark           int                        `json:"default_mark,omitempty"`
	DefaultHTTPClient     string                     `json:"default_http_client,omitempty"`
	DefaultDomainResolver json.RawMessage            `json:"default_domain_resolver,omitempty"`
	Extra                 map[string]json.RawMessage `json:"-"`
}

var knownRouteKeys = keySet("rules", "rule_set", "final", "auto_detect_interface", "default_mark", "default_http_client", "default_domain_resolver")

func (r *RouteOptions) UnmarshalJSON(data []byte) error {
	type p RouteOptions
	*r = RouteOptions{}
	return unmarshalEnvelope(data, (*p)(r), knownRouteKeys, &r.Extra)
}
func (r RouteOptions) MarshalJSON() ([]byte, error) {
	type p RouteOptions
	return marshalEnvelope(p(r), knownRouteKeys, r.Extra)
}

type RuleSet struct {
	Tag            string                     `json:"tag,omitempty"`
	Type           string                     `json:"type,omitempty"`
	Format         string                     `json:"format,omitempty"`
	URL            string                     `json:"url,omitempty"`
	Path           string                     `json:"path,omitempty"`
	DownloadDetour string                     `json:"download_detour,omitempty"`
	HTTPClient     string                     `json:"http_client,omitempty"`
	UpdateInterval string                     `json:"update_interval,omitempty"`
	Rules          json.RawMessage            `json:"rules,omitempty"`
	Extra          map[string]json.RawMessage `json:"-"`
}

var knownRuleSetKeys = keySet("tag", "type", "format", "url", "path", "download_detour", "http_client", "update_interval", "rules")

func (rs *RuleSet) UnmarshalJSON(data []byte) error {
	type p RuleSet
	*rs = RuleSet{}
	return unmarshalEnvelope(data, (*p)(rs), knownRuleSetKeys, &rs.Extra)
}
func (rs RuleSet) MarshalJSON() ([]byte, error) {
	type p RuleSet
	return marshalEnvelope(p(rs), knownRuleSetKeys, rs.Extra)
}

func (rs RuleSet) Clone() RuleSet {
	cp := rs
	cp.Rules, cp.Extra = bytes.Clone(rs.Rules), CloneRawMap(rs.Extra)
	return cp
}

type RouteRule struct {
	Type          string                     `json:"type,omitempty"`
	Mode          string                     `json:"mode,omitempty"`
	Rules         []RouteRule                `json:"rules,omitzero"`
	Action        string                     `json:"action,omitempty"`
	Outbound      string                     `json:"outbound,omitempty"`
	ClashMode     string                     `json:"clash_mode,omitempty"`
	Invert        *bool                      `json:"invert,omitempty"`
	IPIsPrivate   *bool                      `json:"ip_is_private,omitempty"`
	Network       Listable[string]           `json:"network,omitzero"`
	Protocol      Listable[string]           `json:"protocol,omitzero"`
	Port          Listable[uint16]           `json:"port,omitzero"`
	PortRange     Listable[string]           `json:"port_range,omitzero"`
	RuleSet       Listable[string]           `json:"rule_set,omitzero"`
	Domain        Listable[string]           `json:"domain,omitzero"`
	DomainSuffix  Listable[string]           `json:"domain_suffix,omitzero"`
	DomainKeyword Listable[string]           `json:"domain_keyword,omitzero"`
	DomainRegex   Listable[string]           `json:"domain_regex,omitzero"`
	IPCIDR        Listable[string]           `json:"ip_cidr,omitzero"`
	SourceIPCIDR  Listable[string]           `json:"source_ip_cidr,omitzero"`
	Extra         map[string]json.RawMessage `json:"-"`
}

var knownRouteRuleKeys = keySet("type", "mode", "rules", "action", "outbound", "clash_mode", "invert", "ip_is_private", "network", "protocol", "port", "port_range", "rule_set", "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "source_ip_cidr")

func (r *RouteRule) UnmarshalJSON(data []byte) error {
	type p RouteRule
	*r = RouteRule{}
	return unmarshalEnvelope(data, (*p)(r), knownRouteRuleKeys, &r.Extra)
}
func (r RouteRule) MarshalJSON() ([]byte, error) {
	type p RouteRule
	return marshalEnvelope(p(r), knownRouteRuleKeys, r.Extra)
}

func (r RouteRule) Clone() RouteRule {
	cp := r
	if len(r.Rules) > 0 {
		cp.Rules = make([]RouteRule, len(r.Rules))
		for i := range r.Rules {
			cp.Rules[i] = r.Rules[i].Clone()
		}
	}
	cp.Invert, cp.IPIsPrivate = clonePtr(r.Invert), clonePtr(r.IPIsPrivate)
	cp.Network, cp.Protocol, cp.Port, cp.PortRange = r.Network.Clone(), r.Protocol.Clone(), r.Port.Clone(), r.PortRange.Clone()
	cp.RuleSet, cp.Domain, cp.DomainSuffix = r.RuleSet.Clone(), r.Domain.Clone(), r.DomainSuffix.Clone()
	cp.DomainKeyword, cp.DomainRegex = r.DomainKeyword.Clone(), r.DomainRegex.Clone()
	cp.IPCIDR, cp.SourceIPCIDR, cp.Extra = r.IPCIDR.Clone(), r.SourceIPCIDR.Clone(), CloneRawMap(r.Extra)
	return cp
}

func ParseRouteRuleMap(m map[string]any) (RouteRule, error) { return parseMap[RouteRule](m) }
