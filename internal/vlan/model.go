// 文件职责：定义 OpenWrt VLAN 网络分段与安全隔离的纯领域数据模型、场景预设与变更预览契约。
package vlan

const (
	DriverDSA           = "dsa"
	DriverSwconfig      = "swconfig"
	DriverSoftRouter    = "softrouter"
	DriverUnsupported   = "unsupported"
	PortModeOff         = "off"
	PortModeAccess      = "access"
	PortModeTrunk       = "trunk"
	ProxyModeFollow     = "follow"
	ProxyModeDirect     = "direct"
	ProxyModeSideRouter = "side_router"
	IPv6Off             = "off"
	IPv6Relay           = "relay"
	IPv6Server          = "server"
	PresetIoT           = "iot"
	PresetWiFi          = "wifi"
	PresetGuest         = "guest"
	PresetWired         = "wired"
)

type PortInfo struct {
	Name              string   `json:"name"`
	Label             string   `json:"label"`
	SwitchPort        string   `json:"switchPort,omitempty"`
	IsWAN             bool     `json:"isWan"`
	IsMgmt            bool     `json:"isMgmt"`
	LinkUp            bool     `json:"linkUp"`
	SpeedMbps         int      `json:"speedMbps"`
	UntaggedSegmentID string   `json:"untaggedSegmentId,omitempty"`
	TaggedSegmentIDs  []string `json:"taggedSegmentIds,omitempty"`
}
type RadioInfo struct {
	Name       string `json:"name"`
	Band       string `json:"band"`
	BandLabel  string `json:"bandLabel"`
	Phy        string `json:"phy,omitempty"`
	DriverType string `json:"driverType,omitempty"`
}
type WirelessSSIDInfo struct {
	Section            string `json:"section"`
	Device             string `json:"device"`
	Band               string `json:"band"`
	SSID               string `json:"ssid"`
	Network            string `json:"network"`
	Encryption         string `json:"encryption"`
	Isolate            bool   `json:"isolate"`
	Disabled           bool   `json:"disabled"`
	ManagedBySingCtl   bool   `json:"managedBySingCtl"`
	PasswordConfigured bool   `json:"passwordConfigured"`
}
type WirelessSpec struct {
	Enabled            bool   `json:"enabled"`
	Section            string `json:"section,omitempty"`
	Radio              string `json:"radio,omitempty"`
	Band               string `json:"band,omitempty"`
	SSID               string `json:"ssid,omitempty"`
	Password           string `json:"password,omitempty"`
	PasswordConfigured bool   `json:"passwordConfigured,omitempty"`
	Encryption         string `json:"encryption,omitempty"`
	Isolate            bool   `json:"isolate"`
}
type SecurityPolicy struct {
	AllowWAN         bool     `json:"allowWan"`
	BlockRouterMgmt  bool     `json:"blockRouterMgmt"`
	BlockUpstreamLAN bool     `json:"blockUpstreamLan"`
	AllowFromMainLAN bool     `json:"allowFromMainLan"`
	AllowForwardTo   []string `json:"allowForwardTo,omitempty"`
	TrustedSourceIPs []string `json:"trustedSourceIps,omitempty"`
	AllowMDNS        bool     `json:"allowMdns"`
}
type RelationBadge struct {
	Tone string `json:"tone"`
	Text string `json:"text"`
}
type Segment struct {
	ID               string            `json:"id"`
	DisplayName      string            `json:"displayName"`
	Preset           string            `json:"preset,omitempty"`
	VLANID           int               `json:"vlanId"`
	Device           string            `json:"device"`
	IPAddr           string            `json:"ipAddr"`
	Netmask          string            `json:"netmask"`
	CIDR             string            `json:"cidr"`
	DHCPStart        int               `json:"dhcpStart"`
	DHCPLimit        int               `json:"dhcpLimit"`
	LeaseTime        string            `json:"leaseTime"`
	DHCPDNS          []string          `json:"dhcpDns,omitempty"`
	IPv6Mode         string            `json:"ipv6Mode"`
	ProxyMode        string            `json:"proxyMode"`
	IsPrimaryLAN     bool              `json:"isPrimaryLan"`
	IsCallerMgmt     bool              `json:"isCallerMgmt"`
	ManagedBySingCtl bool              `json:"managedBySingCtl"`
	OnlineClients    int               `json:"onlineClients"`
	Ports            map[string]string `json:"ports,omitempty"`
	Wireless         *WirelessSpec     `json:"wireless,omitempty"`
	Policy           SecurityPolicy    `json:"policy"`
	Relations        []RelationBadge   `json:"relations,omitempty"`
}
type PresetTemplate struct {
	ID              string         `json:"id"`
	Title           string         `json:"title"`
	Tagline         string         `json:"tagline"`
	RecommendedName string         `json:"recommendedName"`
	SuggestedID     string         `json:"suggestedId"`
	SuggestedVLANID int            `json:"suggestedVlanId"`
	SuggestedIPAddr string         `json:"suggestedIpAddr"`
	DefaultIPv6Mode string         `json:"defaultIpv6Mode"`
	DefaultProxy    string         `json:"defaultProxyMode"`
	DefaultWireless WirelessSpec   `json:"defaultWireless"`
	DefaultPolicy   SecurityPolicy `json:"defaultPolicy"`
}
type Overview struct {
	Supported         bool               `json:"supported"`
	UnsupportedReason string             `json:"unsupportedReason,omitempty"`
	Driver            string             `json:"driver"`
	DriverLabel       string             `json:"driverLabel"`
	BoardModel        string             `json:"boardModel,omitempty"`
	WANDevice         string             `json:"wanDevice,omitempty"`
	WANIP             string             `json:"wanIp,omitempty"`
	WANSubnet         string             `json:"wanSubnet,omitempty"`
	CallerIP          string             `json:"callerIp,omitempty"`
	CallerSegmentID   string             `json:"callerSegmentId,omitempty"`
	CallerPort        string             `json:"callerPort,omitempty"`
	SideRouterIP      string             `json:"sideRouterIp,omitempty"`
	Ports             []PortInfo         `json:"ports"`
	Radios            []RadioInfo        `json:"radios"`
	ExistingSSIDs     []WirelessSSIDInfo `json:"existingSsids"`
	Segments          []Segment          `json:"segments"`
	Presets           []PresetTemplate   `json:"presets"`
	Warnings          []string           `json:"warnings,omitempty"`
}
type SaveSegmentRequest struct {
	ID              string            `json:"id"`
	DisplayName     string            `json:"displayName,omitempty"`
	Preset          string            `json:"preset,omitempty"`
	VLANID          int               `json:"vlanId"`
	IPAddr          string            `json:"ipAddr"`
	Netmask         string            `json:"netmask,omitempty"`
	DHCPStart       int               `json:"dhcpStart,omitempty"`
	DHCPLimit       int               `json:"dhcpLimit,omitempty"`
	LeaseTime       string            `json:"leaseTime,omitempty"`
	DHCPDNS         []string          `json:"dhcpDns,omitempty"`
	IPv6Mode        string            `json:"ipv6Mode,omitempty"`
	ProxyMode       string            `json:"proxyMode,omitempty"`
	Ports           map[string]string `json:"ports,omitempty"`
	Wireless        *WirelessSpec     `json:"wireless,omitempty"`
	Policy          SecurityPolicy    `json:"policy"`
	AllowModifyMgmt bool              `json:"allowModifyMgmt,omitempty"`
	TTLSec          int               `json:"ttlSec,omitempty"`
}
type PreviewResult struct {
	Valid             bool                `json:"valid"`
	Errors            []string            `json:"errors,omitempty"`
	Warnings          []string            `json:"warnings,omitempty"`
	PlainSummary      []string            `json:"plainSummary,omitempty"`
	UCICommands       []string            `json:"uciCommands,omitempty"`
	ProxyBypassCIDRs  []string            `json:"proxyBypassCidrs,omitempty"`
	DNSBypassRules    []VLANDNSBypassRule `json:"-"`
	SideRouteSpec     VLANSideRouteSpec   `json:"-"`
	UpstreamRouteHint string              `json:"upstreamRouteHint,omitempty"`
}
type ReloadOptions struct {
	WirelessChanged bool `json:"wirelessChanged"`
}
type ApplyResult struct {
	OK                bool          `json:"ok"`
	SegmentID         string        `json:"segmentId"`
	PlainSummary      []string      `json:"plainSummary,omitempty"`
	UCICommands       []string      `json:"uciCommands,omitempty"`
	Warnings          []string      `json:"warnings,omitempty"`
	UpstreamRouteHint string        `json:"upstreamRouteHint,omitempty"`
	SafeCommitToken   string        `json:"safeCommitToken,omitempty"`
	SafeCommitTTLSec  int           `json:"safeCommitTtlSec,omitempty"`
	ReloadOpts        ReloadOptions `json:"-"`
}
type WirelessSecret struct {
	SegmentID          string `json:"segmentId"`
	Section            string `json:"section,omitempty"`
	SSID               string `json:"ssid,omitempty"`
	PasswordConfigured bool   `json:"passwordConfigured"`
	Password           string `json:"password,omitempty"`
}
type VLANDNSBypassRule struct {
	CIDR   string   `json:"cidr"`
	DNSIPs []string `json:"dnsIps"`
}
