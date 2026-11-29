// 文件职责：定义 sing-box 顶层 Document 与 Log/Inbound/Outbound/Experimental/Service 强类型骨架及 Extra 无损信封编解码器。
package sboption

import (
	"encoding/json"
	"slices"
)

type Document struct {
	Log          *LogOptions                `json:"log,omitempty"`
	DNS          *DNSOptions                `json:"dns,omitempty"`
	Inbounds     []Inbound                  `json:"inbounds,omitzero"`
	Outbounds    []Outbound                 `json:"outbounds,omitzero"`
	Endpoints    []Endpoint                 `json:"endpoints,omitzero"`
	Route        *RouteOptions              `json:"route,omitempty"`
	Experimental *ExperimentalOptions       `json:"experimental,omitempty"`
	Services     []Service                  `json:"services,omitzero"`
	HTTPClients  []HTTPClient               `json:"http_clients,omitzero"`
	Extra        map[string]json.RawMessage `json:"-"`
}

var knownDocumentKeys = keySet("log", "dns", "inbounds", "outbounds", "endpoints", "route", "experimental", "services", "http_clients")

func (d *Document) UnmarshalJSON(data []byte) error {
	type p Document
	*d = Document{}
	return unmarshalEnvelope(data, (*p)(d), knownDocumentKeys, &d.Extra)
}
func (d Document) MarshalJSON() ([]byte, error) {
	type p Document
	return marshalEnvelope(p(d), knownDocumentKeys, d.Extra)
}

func ParseDocument(raw []byte) (*Document, error) {
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func (d *Document) MarshalCompact() (string, error) {
	if d == nil {
		return "{}", nil
	}
	b, err := json.Marshal(d)
	return string(b), err
}

func (d *Document) MarshalPretty() (string, error) {
	if d == nil {
		return "{}", nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	return PrettyBytes(b)
}

type LogOptions struct {
	Disabled  *bool                      `json:"disabled,omitempty"`
	Level     string                     `json:"level,omitempty"`
	Output    string                     `json:"output,omitempty"`
	Timestamp *bool                      `json:"timestamp,omitempty"`
	Extra     map[string]json.RawMessage `json:"-"`
}

var knownLogKeys = keySet("disabled", "level", "output", "timestamp")

func (o *LogOptions) UnmarshalJSON(data []byte) error {
	type p LogOptions
	*o = LogOptions{}
	return unmarshalEnvelope(data, (*p)(o), knownLogKeys, &o.Extra)
}
func (o LogOptions) MarshalJSON() ([]byte, error) {
	type p LogOptions
	return marshalEnvelope(p(o), knownLogKeys, o.Extra)
}

type Inbound struct {
	Type       string                     `json:"type,omitempty"`
	Tag        string                     `json:"tag,omitempty"`
	Listen     string                     `json:"listen,omitempty"`
	ListenPort int                        `json:"listen_port,omitempty"`
	TLS        *InboundTLSOptions         `json:"tls,omitempty"`
	Extra      map[string]json.RawMessage `json:"-"`
}

var knownInboundKeys = keySet("type", "tag", "listen", "listen_port", "tls")

func (ib *Inbound) UnmarshalJSON(data []byte) error {
	type p Inbound
	*ib = Inbound{}
	return unmarshalEnvelope(data, (*p)(ib), knownInboundKeys, &ib.Extra)
}
func (ib Inbound) MarshalJSON() ([]byte, error) {
	type p Inbound
	return marshalEnvelope(p(ib), knownInboundKeys, ib.Extra)
}

type InboundTLSOptions struct {
	Enabled         *bool                      `json:"enabled,omitempty"`
	ServerName      string                     `json:"server_name,omitempty"`
	ALPN            Listable[string]           `json:"alpn,omitzero"`
	CertificatePath string                     `json:"certificate_path,omitempty"`
	KeyPath         string                     `json:"key_path,omitempty"`
	Reality         *RealityOptions            `json:"reality,omitempty"`
	Extra           map[string]json.RawMessage `json:"-"`
}

var knownInboundTLSKeys = keySet("enabled", "server_name", "alpn", "certificate_path", "key_path", "reality")

func (t *InboundTLSOptions) UnmarshalJSON(data []byte) error {
	type p InboundTLSOptions
	*t = InboundTLSOptions{}
	return unmarshalEnvelope(data, (*p)(t), knownInboundTLSKeys, &t.Extra)
}
func (t InboundTLSOptions) MarshalJSON() ([]byte, error) {
	type p InboundTLSOptions
	return marshalEnvelope(p(t), knownInboundTLSKeys, t.Extra)
}

type RealityOptions struct {
	Enabled    *bool                      `json:"enabled,omitempty"`
	Handshake  *RealityHandshake          `json:"handshake,omitempty"`
	PrivateKey string                     `json:"private_key,omitempty"`
	ShortID    Listable[string]           `json:"short_id,omitzero"`
	Extra      map[string]json.RawMessage `json:"-"`
}

var knownRealityKeys = keySet("enabled", "handshake", "private_key", "short_id")

func (r *RealityOptions) UnmarshalJSON(data []byte) error {
	type p RealityOptions
	*r = RealityOptions{}
	return unmarshalEnvelope(data, (*p)(r), knownRealityKeys, &r.Extra)
}
func (r RealityOptions) MarshalJSON() ([]byte, error) {
	type p RealityOptions
	return marshalEnvelope(p(r), knownRealityKeys, r.Extra)
}

type RealityHandshake struct {
	Server     string                     `json:"server,omitempty"`
	ServerPort int                        `json:"server_port,omitempty"`
	Extra      map[string]json.RawMessage `json:"-"`
}

var knownRealityHandshakeKeys = keySet("server", "server_port")

func (h *RealityHandshake) UnmarshalJSON(data []byte) error {
	type p RealityHandshake
	*h = RealityHandshake{}
	return unmarshalEnvelope(data, (*p)(h), knownRealityHandshakeKeys, &h.Extra)
}
func (h RealityHandshake) MarshalJSON() ([]byte, error) {
	type p RealityHandshake
	return marshalEnvelope(p(h), knownRealityHandshakeKeys, h.Extra)
}

type Outbound struct {
	Type                      string                     `json:"type,omitempty"`
	Tag                       string                     `json:"tag,omitempty"`
	Server                    string                     `json:"server,omitempty"`
	ServerPort                int                        `json:"server_port,omitempty"`
	Outbounds                 []string                   `json:"outbounds,omitzero"`
	Default                   string                     `json:"default,omitempty"`
	URL                       string                     `json:"url,omitempty"`
	Interval                  string                     `json:"interval,omitempty"`
	Tolerance                 int                        `json:"tolerance,omitempty"`
	InterruptExistConnections *bool                      `json:"interrupt_exist_connections,omitempty"`
	Extra                     map[string]json.RawMessage `json:"-"`
}

var knownOutboundKeys = keySet("type", "tag", "server", "server_port", "outbounds", "default", "url", "interval", "tolerance", "interrupt_exist_connections")

func (o *Outbound) UnmarshalJSON(data []byte) error {
	type p Outbound
	*o = Outbound{}
	return unmarshalEnvelope(data, (*p)(o), knownOutboundKeys, &o.Extra)
}
func (o Outbound) MarshalJSON() ([]byte, error) {
	type p Outbound
	return marshalEnvelope(p(o), knownOutboundKeys, o.Extra)
}

func (o Outbound) Clone() Outbound {
	cp := o
	if o.Outbounds != nil {
		cp.Outbounds = slices.Clone(o.Outbounds)
	}
	cp.InterruptExistConnections = clonePtr(o.InterruptExistConnections)
	cp.Extra = CloneRawMap(o.Extra)
	return cp
}

type Endpoint struct {
	Type  string                     `json:"type,omitempty"`
	Tag   string                     `json:"tag,omitempty"`
	Extra map[string]json.RawMessage `json:"-"`
}

var knownEndpointKeys = keySet("type", "tag")

func (e *Endpoint) UnmarshalJSON(data []byte) error {
	type p Endpoint
	*e = Endpoint{}
	return unmarshalEnvelope(data, (*p)(e), knownEndpointKeys, &e.Extra)
}
func (e Endpoint) MarshalJSON() ([]byte, error) {
	type p Endpoint
	return marshalEnvelope(p(e), knownEndpointKeys, e.Extra)
}

type ExperimentalOptions struct {
	ClashAPI  *ClashAPIOptions           `json:"clash_api,omitempty"`
	CacheFile *CacheFileOptions          `json:"cache_file,omitempty"`
	Extra     map[string]json.RawMessage `json:"-"`
}

var knownExperimentalKeys = keySet("clash_api", "cache_file")

func (e *ExperimentalOptions) UnmarshalJSON(data []byte) error {
	type p ExperimentalOptions
	*e = ExperimentalOptions{}
	return unmarshalEnvelope(data, (*p)(e), knownExperimentalKeys, &e.Extra)
}
func (e ExperimentalOptions) MarshalJSON() ([]byte, error) {
	type p ExperimentalOptions
	return marshalEnvelope(p(e), knownExperimentalKeys, e.Extra)
}

type ClashAPIOptions struct {
	ExternalController       string                     `json:"external_controller,omitempty"`
	ExternalUI               string                     `json:"external_ui,omitempty"`
	ExternalUIDownloadURL    string                     `json:"external_ui_download_url,omitempty"`
	ExternalUIDownloadDetour string                     `json:"external_ui_download_detour,omitempty"`
	Secret                   string                     `json:"secret,omitempty"`
	DefaultMode              string                     `json:"default_mode,omitempty"`
	Extra                    map[string]json.RawMessage `json:"-"`
}

var knownClashAPIKeys = keySet("external_controller", "external_ui", "external_ui_download_url", "external_ui_download_detour", "secret", "default_mode")

func (c *ClashAPIOptions) UnmarshalJSON(data []byte) error {
	type p ClashAPIOptions
	*c = ClashAPIOptions{}
	return unmarshalEnvelope(data, (*p)(c), knownClashAPIKeys, &c.Extra)
}
func (c ClashAPIOptions) MarshalJSON() ([]byte, error) {
	type p ClashAPIOptions
	return marshalEnvelope(p(c), knownClashAPIKeys, c.Extra)
}

type CacheFileOptions struct {
	Enabled     *bool                      `json:"enabled,omitempty"`
	Path        string                     `json:"path,omitempty"`
	CacheID     string                     `json:"cache_id,omitempty"`
	StoreFakeIP *bool                      `json:"store_fakeip,omitempty"`
	StoreRDRC   *bool                      `json:"store_rdrc,omitempty"`
	StoreDNS    *bool                      `json:"store_dns,omitempty"`
	Extra       map[string]json.RawMessage `json:"-"`
}

var knownCacheFileKeys = keySet("enabled", "path", "cache_id", "store_fakeip", "store_rdrc", "store_dns")

func (c *CacheFileOptions) UnmarshalJSON(data []byte) error {
	type p CacheFileOptions
	*c = CacheFileOptions{}
	return unmarshalEnvelope(data, (*p)(c), knownCacheFileKeys, &c.Extra)
}
func (c CacheFileOptions) MarshalJSON() ([]byte, error) {
	type p CacheFileOptions
	return marshalEnvelope(p(c), knownCacheFileKeys, c.Extra)
}

type Service struct {
	Type      string                     `json:"type,omitempty"`
	Tag       string                     `json:"tag,omitempty"`
	Listen    string                     `json:"listen,omitempty"`
	Secret    string                     `json:"secret,omitempty"`
	Dashboard json.RawMessage            `json:"dashboard,omitempty"`
	Extra     map[string]json.RawMessage `json:"-"`
}

var knownServiceKeys = keySet("type", "tag", "listen", "secret", "dashboard")

func (s *Service) UnmarshalJSON(data []byte) error {
	type p Service
	*s = Service{}
	return unmarshalEnvelope(data, (*p)(s), knownServiceKeys, &s.Extra)
}
func (s Service) MarshalJSON() ([]byte, error) {
	type p Service
	return marshalEnvelope(p(s), knownServiceKeys, s.Extra)
}

type HTTPClient struct {
	Tag    string                     `json:"tag,omitempty"`
	Detour string                     `json:"detour,omitempty"`
	Extra  map[string]json.RawMessage `json:"-"`
}

var knownHTTPClientKeys = keySet("tag", "detour")

func (h *HTTPClient) UnmarshalJSON(data []byte) error {
	type p HTTPClient
	*h = HTTPClient{}
	return unmarshalEnvelope(data, (*p)(h), knownHTTPClientKeys, &h.Extra)
}
func (h HTTPClient) MarshalJSON() ([]byte, error) {
	type p HTTPClient
	return marshalEnvelope(p(h), knownHTTPClientKeys, h.Extra)
}
