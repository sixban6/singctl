// 文件职责：负责上游光猫探测、多跳追踪、厂商被动指纹识别、OpenWrt PPPoE 桥接光猫辅助接口托管与本地 0600 双槽位凭据保险箱。
package gateway

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/config"
	"singctl/internal/platform/servicemgr"
)

const (
	DefaultModemConsolePort, maxModemCredentialBytes            = 8091, 128
	ModemBridgeUCISection, defaultModemVaultPath                = "singctl_modem", "/etc/singctl/modem-auth.json"
	ModemAccessRouterNAT, ModemAccessPPPoEBridge                = "router_nat", "pppoe_bridge"
	ModemAccessSideViaMain, ModemAccessUnknown                  = "side_via_main", "unknown"
	WANExitPublic, WANExitCGNAT, WANExitPrivate, WANExitUnknown = "public", "cgnat", "private", "unknown"
	DeviceKindModem, DeviceKindRouter, DeviceKindUnknown        = "modem", "router", "unknown"
	ModemCredentialSlotSuper, ModemCredentialSlotUser           = "super", "user"
)

var (
	cgnatIPv4Prefix      = netip.MustParsePrefix("100.64.0.0/10")
	defaultModemIPOrder  = []string{"192.168.1.1", "192.168.100.1", "192.168.3.1", "192.168.2.1", "192.168.0.1"}
	defaultModemHTTPList = []struct {
		scheme string
		port   int
	}{{"http", 80}, {"https", 443}, {"http", 8080}}
	metaRefreshURLRe    = regexp.MustCompile(`(?is)<meta[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?[^"']*?url\s*=\s*([^"'>;\s]+)`)
	ponKeywordRe        = regexp.MustCompile(`(?i)\b(?:epon|gpon|xg-pon|xgs-pon|10g-epon|loid)\b`)
	huaweiONTModelRe    = regexp.MustCompile(`(?i)\b(?:(?:hg|hs|hn|eg)8\d{3}[a-z0-9]*|k662[a-z0-9]*|b610[a-z0-9]*|v173[a-z0-9]*)\b`)
	zteONTModelRe       = regexp.MustCompile(`(?i)\b(?:zxhn|f460[a-z0-9]*|f6\d{2}[a-z0-9]*|f7\d{3}[a-z0-9]*|g7\d{3}[a-z0-9]*)\b`)
	zteTitleRe          = regexp.MustCompile(`(?is)<title[^>]*>[^<]*\bzte\b[^<]*</title>`)
	fiberhomeONTModelRe = regexp.MustCompile(`(?i)\b(?:fiberhome|hg6\d{3}[a-z0-9]*|an5506[a-z0-9-]*)\b`)
	modemVaultMu        sync.Mutex
)

type ModemDeps struct {
	IsOpenWrt    func() bool
	HasCommand   func(string) bool
	RunCmd       func(ctx context.Context, name string, args ...string) ([]byte, error)
	LocalSubnets func() []netip.Prefix
	TraceHops    func(ctx context.Context) []string
	HTTPProbe    func(ctx context.Context, scheme, ip string, port int) (statusCode int, headers http.Header, bodySnippet string, latencyMs int, err error)
	ServiceMgr   servicemgr.Manager
}
type ModemHopInfo struct {
	Hop        int    `json:"hop"`
	IP         string `json:"ip"`
	DeviceKind string `json:"deviceKind"`
	VendorHint string `json:"vendorHint,omitempty"`
	Online     bool   `json:"online"`
}
type ModemStatus struct {
	Supported           bool           `json:"supported"`
	IsOpenWrt           bool           `json:"isOpenWrt"`
	GatewayRole         string         `json:"gatewayRole"`
	AccessMode          string         `json:"accessMode"`
	WANProto            string         `json:"wanProto,omitempty"`
	WANIface            string         `json:"wanIface,omitempty"`
	WANPhysDevice       string         `json:"wanPhysDevice,omitempty"`
	WANIP               string         `json:"wanIp,omitempty"`
	WANExitType         string         `json:"wanExitType"`
	ConfiguredModemIP   string         `json:"configuredModemIp,omitempty"`
	DetectedModemIP     string         `json:"detectedModemIp,omitempty"`
	EffectiveModemIP    string         `json:"effectiveModemIp,omitempty"`
	CandidateIPs        []string       `json:"candidateIps,omitempty"`
	Online              bool           `json:"online"`
	Scheme              string         `json:"scheme,omitempty"`
	Port                int            `json:"port,omitempty"`
	AdminPort           int            `json:"adminPort,omitempty"`
	LatencyMs           int            `json:"latencyMs,omitempty"`
	DeviceKind          string         `json:"deviceKind,omitempty"`
	VendorHint          string         `json:"vendorHint,omitempty"`
	NATLayers           int            `json:"natLayers,omitempty"`
	UpstreamHops        []ModemHopInfo `json:"upstreamHops,omitempty"`
	BridgeHelperCapable bool           `json:"bridgeHelperCapable"`
	BridgeHelperEnabled bool           `json:"bridgeHelperEnabled"`
	BridgeHelperIP      string         `json:"bridgeHelperIp,omitempty"`
	SubnetConflict      string         `json:"subnetConflict,omitempty"`
	DoubleNATHint       string         `json:"doubleNatHint,omitempty"`
}
type ModemCredentialSlotSummary struct {
	Saved     bool   `json:"saved"`
	Username  string `json:"username,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}
type ModemCredentialsSummary struct {
	Super ModemCredentialSlotSummary `json:"super"`
	User  ModemCredentialSlotSummary `json:"user"`
}
type modemVaultSlotRecord struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	UpdatedAt string `json:"updatedAt"`
}
type modemVaultDisk struct {
	Super *modemVaultSlotRecord `json:"super,omitempty"`
	User  *modemVaultSlotRecord `json:"user,omitempty"`
}

func (d *modemVaultDisk) slotPtr(slot string) **modemVaultSlotRecord {
	if slot == ModemCredentialSlotSuper {
		return &d.Super
	}
	return &d.User
}

type resolvedModemDeps struct {
	isOpenWrt    func() bool
	hasCommand   func(string) bool
	runCmd       func(ctx context.Context, name string, args ...string) ([]byte, error)
	localSubnets func() []netip.Prefix
	traceHops    func(ctx context.Context) []string
	httpProbe    func(ctx context.Context, scheme, ip string, port int) (int, http.Header, string, int, error)
	serviceMgr   servicemgr.Manager
}

func (d ModemDeps) resolve() resolvedModemDeps {
	isOW, hasCmd, runCmd, mgr := resolveCmdFuncs(d.IsOpenWrt, d.HasCommand, d.RunCmd, d.ServiceMgr)
	localSubnets, httpProbe, traceHops := d.LocalSubnets, d.HTTPProbe, d.TraceHops
	if localSubnets == nil {
		localSubnets = defaultLocalLANSubnets
	}
	if httpProbe == nil {
		httpProbe = defaultModemHTTPProbe
	}
	if traceHops == nil {
		traceHops = func(c context.Context) []string { return defaultTracePrivateHops(c, hasCmd, runCmd) }
	}
	return resolvedModemDeps{isOW, hasCmd, runCmd, localSubnets, traceHops, httpProbe, mgr}
}
func ValidateModemIP(rawIP string, disallowIPs ...string) (string, error) {
	return validatePrivateLANIPv4("光猫 IP", rawIP, "光猫 IP 不能等于本机或主/旁路由网关地址", disallowIPs...)
}

type wanProbeSummary struct{ proto, iface, physDevice, ip, gatewayIP string }

func inspectWAN(ctx context.Context, d resolvedModemDeps) wanProbeSummary {
	var res wanProbeSummary
	if d.hasCommand("ifstatus") {
		if out, err := d.runCmd(ctx, "ifstatus", "wan"); err == nil && len(out) > 0 {
			var p struct {
				Proto       string `json:"proto"`
				Device      string `json:"device"`
				L3Device    string `json:"l3_device"`
				IPv4Address []struct {
					Address string `json:"address"`
				} `json:"ipv4-address"`
				Route []struct {
					Target, Nexthop string
					Mask            int
				} `json:"route"`
			}
			if json.Unmarshal(out, &p) == nil {
				res.proto, res.physDevice = strings.ToLower(strings.TrimSpace(p.Proto)), strings.TrimSpace(p.Device)
				res.iface = cmp.Or(strings.TrimSpace(p.L3Device), res.physDevice)
				if len(p.IPv4Address) > 0 {
					res.ip = strings.TrimSpace(p.IPv4Address[0].Address)
				}
				for _, rt := range p.Route {
					if rt.Target == "0.0.0.0" && rt.Mask == 0 && rt.Nexthop != "" {
						res.gatewayIP = strings.TrimSpace(rt.Nexthop)
						break
					}
				}
			}
		}
	}
	if d.hasCommand("uci") && d.isOpenWrt() {
		if res.proto == "" {
			p, _ := uciGetTrimmed(ctx, d.runCmd, "network.wan.proto")
			res.proto = strings.ToLower(p)
		}
		if res.physDevice == "" {
			dev, _ := uciGetTrimmed(ctx, d.runCmd, "network.wan.device")
			ifn, _ := uciGetTrimmed(ctx, d.runCmd, "network.wan.ifname")
			res.physDevice = cmp.Or(dev, ifn)
		}
		if res.iface == "" {
			res.iface = res.physDevice
			if res.proto == "pppoe" {
				res.iface = "pppoe-wan"
			}
		}
	}
	return res
}
func defaultLocalLANSubnets() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifi := range ifaces {
		lower := strings.ToLower(ifi.Name)
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || isVirtualTunnelIface(ifi.Name) || strings.Contains(lower, "pppoe") || lower == "eth0.2" {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet != nil && ipNet.IP.To4() != nil {
				ones, bits := ipNet.Mask.Size()
				if addr, pErr := netip.ParseAddr(ipNet.IP.To4().String()); bits == 32 && ones > 0 && pErr == nil && isRFC1918Private(addr) {
					out = append(out, netip.PrefixFrom(addr, ones).Masked())
				}
			}
		}
	}
	return out
}

type probeEndpointResult struct {
	ip, scheme, deviceKind, vendorHint string
	port, adminPort, latencyMs         int
	online                             bool
}

func probeSingleModemIP(ctx context.Context, ip string, probe func(context.Context, string, string, int) (int, http.Header, string, int, error)) probeEndpointResult {
	for _, ep := range defaultModemHTTPList {
		code, hdrs, body, ms, err := probe(ctx, ep.scheme, ip, ep.port)
		if err != nil || code <= 0 {
			continue
		}
		kind, hint := ClassifyGatewayEndpoint(hdrs, body)
		res := probeEndpointResult{ip: ip, scheme: ep.scheme, port: ep.port, latencyMs: ms, deviceKind: kind, vendorHint: hint, online: true}
		if ep.port != 8080 {
			adminCtx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
			aCode, aHdrs, aBody, _, aErr := probe(adminCtx, "http", ip, 8080)
			cancel()
			if aErr == nil && aCode > 0 {
				res.adminPort = 8080
				if aKind, aHint := ClassifyGatewayEndpoint(aHdrs, aBody); res.deviceKind != DeviceKindModem && aKind == DeviceKindModem {
					res.deviceKind, res.vendorHint = aKind, aHint
				}
			}
		}
		return res
	}
	return probeEndpointResult{ip: ip, deviceKind: DeviceKindUnknown}
}
func findSubnetConflictMessage(modemIP string, subnets []netip.Prefix) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(modemIP))
	if err != nil || !addr.Is4() {
		return ""
	}
	for _, pfx := range subnets {
		if pfx.Addr().Is4() && pfx.Contains(addr) {
			return fmt.Sprintf("光猫地址 %s 与本机局域网网段 %s 冲突；如需桥接免插线访问，请先修改光猫或本机 LAN 网段避免重叠", addr.String(), pfx.String())
		}
	}
	return ""
}
func ProbeModemStatus(ctx context.Context, gwCfg config.GatewayConfig, topo TopologyInfo, deps ModemDeps) ModemStatus {
	ctx, d := cmp.Or(ctx, context.Background()), deps.resolve()
	role, configured, isOW := gwCfg.EffectiveMode(), strings.TrimSpace(gwCfg.ModemIP), d.isOpenWrt()
	st := ModemStatus{Supported: isOW || d.hasCommand("ip") || runtime.GOOS == "linux", IsOpenWrt: isOW, GatewayRole: role, AccessMode: ModemAccessUnknown, WANExitType: WANExitUnknown, ConfiguredModemIP: configured, DeviceKind: DeviceKindUnknown}
	var wan wanProbeSummary
	if role == ModeMain {
		wan = inspectWAN(ctx, d)
		exitType := WANExitUnknown
		if addr, err := netip.ParseAddr(strings.TrimSpace(wan.ip)); err == nil && addr.Is4() {
			exitType = WANExitPublic
			if isRFC1918Private(addr) {
				exitType = WANExitPrivate
			} else if cgnatIPv4Prefix.Contains(addr) {
				exitType = WANExitCGNAT
			}
		}
		st.WANProto, st.WANIface, st.WANPhysDevice, st.WANIP, st.WANExitType = wan.proto, wan.iface, wan.physDevice, wan.ip, exitType
	}
	firstHopGW := ""
	switch {
	case role == ModeSide:
		st.AccessMode = ModemAccessSideViaMain
	case wan.proto == "pppoe":
		st.AccessMode, st.NATLayers, st.BridgeHelperCapable = ModemAccessPPPoEBridge, 1, isOW && d.hasCommand("uci") && wan.physDevice != ""
	case wan.gatewayIP != "" && isRFC1918AddrStr(wan.gatewayIP) && wan.gatewayIP != topo.LANIP:
		st.AccessMode, firstHopGW = ModemAccessRouterNAT, wan.gatewayIP
	case topo.CurrentGatewayIP != "" && isRFC1918AddrStr(topo.CurrentGatewayIP) && topo.CurrentGatewayIP != topo.LANIP:
		st.AccessMode, firstHopGW = ModemAccessRouterNAT, topo.CurrentGatewayIP
	}
	if isOW && d.hasCommand("uci") {
		if helperIP, ok := uciGetTrimmed(ctx, d.runCmd, "network."+ModemBridgeUCISection+".ipaddr"); ok && helperIP != "" {
			st.BridgeHelperEnabled, st.BridgeHelperIP = true, helperIP
		}
	}
	isOwnIP := func(s string) bool {
		return s == topo.LANIP || s == strings.TrimSpace(gwCfg.MainRouterIP) || s == strings.TrimSpace(gwCfg.SideRouterIP)
	}
	var tracedHops []string
	if wan.proto != "pppoe" {
		for _, ip := range d.traceHops(ctx) {
			if !isOwnIP(ip) {
				tracedHops = appendUniqueStr(tracedHops, ip)
			}
		}
	}
	if len(tracedHops) == 0 && firstHopGW != "" {
		tracedHops = []string{firstHopGW}
	}
	lanPrefix, _ := netip.ParsePrefix(strings.TrimSpace(topo.LANCIDR))
	var candidates []string
	addCand := func(raw string, checkLANOverlap bool) {
		if s := strings.TrimSpace(raw); s != "" && !isOwnIP(s) {
			if addr, err := netip.ParseAddr(s); err == nil && addr.Is4() && isRFC1918Private(addr) && (!checkLANOverlap || !lanPrefix.IsValid() || !lanPrefix.Contains(addr)) {
				candidates = appendUniqueStr(candidates, s)
			}
		}
	}
	for _, x := range append([]string{configured}, append(slices.Clone(tracedHops), firstHopGW)...) {
		addCand(x, false)
	}
	for _, def := range defaultModemIPOrder {
		addCand(def, true)
	}
	st.CandidateIPs = candidates
	probeTargets := candidates
	if (len(tracedHops) == 0 || st.AccessMode == ModemAccessPPPoEBridge) && configured != "" {
		probeTargets = []string{configured}
	}
	resultByIP := make(map[string]probeEndpointResult, len(probeTargets))
	if len(probeTargets) > 0 {
		results := make([]probeEndpointResult, len(probeTargets))
		var wg sync.WaitGroup
		for i, ip := range probeTargets {
			wg.Go(func() {
				pCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
				defer cancel()
				results[i] = probeSingleModemIP(pCtx, ip, d.httpProbe)
			})
		}
		wg.Wait()
		for _, r := range results {
			resultByIP[r.ip] = r
		}
	}
	for i, hopIP := range tracedHops {
		r := resultByIP[hopIP]
		st.UpstreamHops = append(st.UpstreamHops, ModemHopInfo{Hop: i + 1, IP: hopIP, DeviceKind: cmp.Or(r.deviceKind, DeviceKindUnknown), VendorHint: r.vendorHint, Online: r.online})
	}
	if st.AccessMode == ModemAccessRouterNAT {
		st.NATLayers = 1 + max(1, len(st.UpstreamHops))
	}
	st.DetectedModemIP = selectBestModemIP(tracedHops, candidates, resultByIP, firstHopGW)
	st.EffectiveModemIP = cmp.Or(configured, st.DetectedModemIP)
	if effRes, ok := resultByIP[st.EffectiveModemIP]; ok && effRes.online {
		st.Online, st.Scheme, st.Port, st.AdminPort, st.LatencyMs, st.DeviceKind, st.VendorHint = true, effRes.scheme, effRes.port, effRes.adminPort, effRes.latencyMs, effRes.deviceKind, effRes.vendorHint
	}
	if st.AccessMode == ModemAccessRouterNAT {
		st.DoubleNATHint = buildMultiNATHint(st.NATLayers, st.UpstreamHops, st.EffectiveModemIP, resultByIP)
	}
	if st.EffectiveModemIP != "" && (st.AccessMode == ModemAccessPPPoEBridge || st.BridgeHelperEnabled) {
		st.SubnetConflict = findSubnetConflictMessage(st.EffectiveModemIP, effectiveLANSubnets(d.localSubnets, topo.LANCIDR))
	}
	return st
}
func effectiveLANSubnets(probe func() []netip.Prefix, lanCIDR string) []netip.Prefix {
	if subnets := probe(); len(subnets) > 0 {
		return subnets
	}
	if pfx, err := netip.ParsePrefix(strings.TrimSpace(lanCIDR)); err == nil {
		return []netip.Prefix{pfx.Masked()}
	}
	return nil
}
func selectBestModemIP(tracedHops, candidates []string, resMap map[string]probeEndpointResult, fallbackGW string) string {
	revHops := slices.Clone(tracedHops)
	slices.Reverse(revHops)
	ordered := make([]string, 0, len(candidates)+len(revHops))
	for _, list := range [][]string{revHops, candidates} {
		for _, ip := range list {
			ordered = appendUniqueStr(ordered, ip)
		}
	}
	for _, check := range []struct {
		list []string
		pred func(probeEndpointResult) bool
	}{
		{ordered, func(r probeEndpointResult) bool { return r.online && r.deviceKind == DeviceKindModem }},
		{revHops, func(r probeEndpointResult) bool { return r.online && r.deviceKind != DeviceKindRouter }},
		{ordered, func(r probeEndpointResult) bool { return r.online && r.deviceKind != DeviceKindRouter }},
		{ordered, func(r probeEndpointResult) bool { return r.online }},
	} {
		for _, ip := range check.list {
			if r, ok := resMap[ip]; ok && check.pred(r) {
				return ip
			}
		}
	}
	if len(tracedHops) > 0 {
		return tracedHops[len(tracedHops)-1]
	}
	return fallbackGW
}
func buildMultiNATHint(natLayers int, hops []ModemHopInfo, effectiveIP string, resMap map[string]probeEndpointResult) string {
	if natLayers >= 3 && len(hops) >= 2 {
		parts := make([]string, 0, len(hops))
		for _, h := range hops {
			desc := h.IP
			if h.VendorHint != "" {
				desc += " (" + h.VendorHint + ")"
			}
			parts = append(parts, desc)
		}
		if resMap[effectiveIP].deviceKind == DeviceKindModem {
			return fmt.Sprintf("检测到三层 NAT 串联（本机 → %s），已自动跳过中间路由器并直连最外层真光猫 %s；多层 NAT 会降低 Tailscale P2P 打洞率并阻断 IPv6-PD，建议精简中间路由或将光猫改为桥接。", strings.Join(parts, " → "), effectiveIP)
		}
		return fmt.Sprintf("检测到三层 NAT 串联（本机 → %s），当前外层网关为 %s；多层 NAT 可能影响 Tailscale P2P 与 IPv6-PD。", strings.Join(parts, " → "), effectiveIP)
	}
	if effRes, ok := resMap[effectiveIP]; ok && effRes.deviceKind == DeviceKindRouter {
		return fmt.Sprintf("当前第 1 跳网关 %s 识别为「%s」（双层 NAT），暂未发现更外层路由跳数；如果上方还有真实光猫（例如 192.168.1.1），可手动填写其 IP 直连。", effectiveIP, cmp.Or(effRes.vendorHint, "上级路由器"))
	}
	return "当前由上游光猫进行路由拨号（双层 NAT），可能影响 Tailscale P2P 打洞与 IPv6-PD 前缀下发；可在下方直接登录光猫改为桥接或开启 DMZ。"
}
func isRFC1918AddrStr(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	return err == nil && isRFC1918Private(addr)
}
func ApplyModemBridgeHelper(ctx context.Context, enable bool, modemIP string, topo TopologyInfo, deps ModemDeps) (string, error) {
	ctx, d := cmp.Or(ctx, context.Background()), deps.resolve()
	if !d.isOpenWrt() || !d.hasCommand("uci") {
		return "", errors.New("仅支持 OpenWrt / ImmortalWrt 宿主机自动挂载桥接光猫访问接口")
	}
	if !enable {
		if d.hasCommand("ifdown") {
			_, _ = d.runCmd(ctx, "ifdown", ModemBridgeUCISection)
		}
		_, _ = d.runCmd(ctx, "uci", "-q", "delete", "network."+ModemBridgeUCISection)
		_ = runUCICommand(ctx, d.runCmd, "commit", "network")
		if wanZone, ok := findFirewallZoneSection(ctx, d.runCmd, "wan"); ok {
			_, _ = d.runCmd(ctx, "uci", "-q", "del_list", fmt.Sprintf("firewall.%s.network=%s", wanZone, ModemBridgeUCISection))
			_ = runUCICommand(ctx, d.runCmd, "commit", "firewall")
		}
		if _, rErr := reloadFirewallSoftly(ctx, d.hasCommand, d.runCmd, d.serviceMgr, "fw4 reload", "重载 firewall 服务失败"); rErr != nil {
			return "", rErr
		}
		return "已移除 PPPoE 桥接光猫直通接口并恢复原状（WAN 拨号零中断）", nil
	}
	validModem, err := ValidateModemIP(modemIP, topo.LANIP)
	if err != nil {
		return "", err
	}
	if validModem == "" {
		return "", errors.New("请先指定要访问的桥接光猫 IPv4 地址（例如 192.168.1.1 或 192.168.100.1）")
	}
	wan := inspectWAN(ctx, d)
	if wan.proto != "pppoe" {
		return "", fmt.Errorf("当前 WAN 口协议为 %q（非 PPPoE 桥接拨号），无需配置桥接访问辅助接口", cmp.Or(wan.proto, "未知"))
	}
	if wan.physDevice == "" {
		return "", errors.New("未探测到 WAN 物理网卡名，无法挂载桥接光猫访问接口")
	}
	if conflict := findSubnetConflictMessage(validModem, effectiveLANSubnets(d.localSubnets, topo.LANCIDR)); conflict != "" {
		return "", errors.New(conflict)
	}
	o, hostOctet := netip.MustParseAddr(validModem).As4(), byte(254)
	if o[3] == 254 {
		hostOctet = 253
	}
	helperIP, sec := netip.AddrFrom4([4]byte{o[0], o[1], o[2], hostOctet}).String(), "network."+ModemBridgeUCISection
	if err := runUCISetAndCommit(ctx, d.runCmd, "network", sec+"=interface", sec+".proto=static", sec+".device="+wan.physDevice, sec+".ipaddr="+helperIP, sec+".netmask=255.255.255.0", sec+".defaultroute=0", sec+".peerdns=0"); err != nil {
		return "", err
	}
	if wanZone, ok := findFirewallZoneSection(ctx, d.runCmd, "wan"); ok {
		netList, _ := uciGetTrimmed(ctx, d.runCmd, fmt.Sprintf("firewall.%s.network", wanZone))
		if !slices.Contains(strings.Fields(netList), ModemBridgeUCISection) {
			if err := runUCICommand(ctx, d.runCmd, "add_list", fmt.Sprintf("firewall.%s.network=%s", wanZone, ModemBridgeUCISection)); err != nil {
				return "", err
			}
			if err := runUCICommand(ctx, d.runCmd, "commit", "firewall"); err != nil {
				return "", err
			}
		}
	}
	if d.hasCommand("ifup") {
		_, _ = d.runCmd(ctx, "ifup", ModemBridgeUCISection)
	}
	if _, rErr := reloadFirewallSoftly(ctx, d.hasCommand, d.runCmd, d.serviceMgr, "fw4 reload", "重载 firewall 服务失败"); rErr != nil {
		return "", rErr
	}
	return fmt.Sprintf("已挂载桥接光猫直通接口 (%s @ %s -> %s，defaultroute=0 不干扰宽带拨号)", wan.physDevice, helperIP, validModem), nil
}
func findFirewallZoneSection(ctx context.Context, runCmd func(context.Context, string, ...string) ([]byte, error), targetName string) (string, bool) {
	for i := range 8 {
		sec := fmt.Sprintf("@zone[%d]", i)
		if val, ok := uciGetTrimmed(ctx, runCmd, "firewall."+sec+".name"); ok && strings.EqualFold(val, targetName) {
			return sec, true
		}
	}
	return "", false
}
func extractMetaRefreshPath(body, ip string) string {
	m := metaRefreshURLRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	raw := strings.TrimSpace(strings.Trim(m[1], `"'`))
	u, err := url.Parse(raw)
	if raw == "" || err != nil || (u.Host != "" && u.Hostname() != ip) {
		return ""
	}
	path := u.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return path
}
func defaultModemHTTPProbe(ctx context.Context, scheme, ip string, port int) (int, http.Header, string, int, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 900 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	baseURL, mergedHdrs := fmt.Sprintf("%s://%s:%d", scheme, ip, port), make(http.Header)
	curURL, bodies, lastCode, totalMS := baseURL+"/", []string(nil), 0, 0
	for hop := range 3 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, curURL, nil)
		var resp *http.Response
		if err == nil {
			start := time.Now()
			if resp, err = cli.Do(req); err == nil {
				bBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
				_ = resp.Body.Close()
				code, hdrs, body := resp.StatusCode, resp.Header, string(bBytes)
				lastCode, totalMS = code, totalMS+max(1, int(time.Since(start).Milliseconds()))
				for k, vals := range hdrs {
					for _, v := range vals {
						mergedHdrs.Add(k, v)
					}
				}
				if body != "" {
					bodies = append(bodies, body)
				}
				nextPath := ""
				if code >= 300 && code < 400 {
					if locURL, lErr := url.Parse(strings.TrimSpace(hdrs.Get("Location"))); lErr == nil && (locURL.Host == "" || locURL.Hostname() == ip) && hdrs.Get("Location") != "" {
						nextPath = cmp.Or(locURL.RequestURI(), "/")
					}
				} else if code == http.StatusOK && len(body) < 2048 {
					nextPath = extractMetaRefreshPath(body, ip)
				}
				if nextPath == "" {
					break
				}
				if !strings.HasPrefix(nextPath, "/") {
					nextPath = "/" + nextPath
				}
				if baseURL+nextPath == curURL {
					break
				}
				curURL = baseURL + nextPath
				continue
			}
		}
		if hop == 0 {
			return 0, nil, "", 0, err
		}
		break
	}
	return lastCode, mergedHdrs, strings.Join(bodies, "\n"), max(1, totalMS), nil
}
func defaultTracePrivateHops(ctx context.Context, hasCmd func(string) bool, runCmd func(context.Context, string, ...string) ([]byte, error)) []string {
	if !hasCmd("traceroute") {
		return nil
	}
	tCtx, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	defer cancel()
	if out, err := runCmd(tCtx, "traceroute", "-n", "-m", "5", "-q", "1", "-w", "1", "223.5.5.5"); len(out) > 0 || err == nil {
		return ParseTraceroutePrivateHops(string(out))
	}
	return nil
}
func ParseTraceroutePrivateHops(raw string) []string {
	var hops []string
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		if hopNum, err := strconv.Atoi(fields[0]); err != nil || hopNum <= 0 {
			continue
		}
		for _, f := range fields[1:] {
			addr, err := netip.ParseAddr(strings.Trim(f, "(),:"))
			if err != nil || !addr.Is4() {
				continue
			}
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
				break
			}
			if !isRFC1918Private(addr) {
				return hops
			}
			hops = appendUniqueStr(hops, addr.String())
			break
		}
	}
	return hops
}
func containsAny(s string, subs ...string) bool {
	return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
}
func ClassifyGatewayEndpoint(headers http.Header, body string) (deviceKind string, vendorHint string) {
	var cookieNames []string
	for _, raw := range headers.Values("Set-Cookie") {
		if k, _, ok := strings.Cut(strings.TrimSpace(strings.SplitN(raw, ";", 2)[0]), "="); ok && k != "" {
			cookieNames = append(cookieNames, strings.ToLower(strings.TrimSpace(k)))
		}
	}
	lowerBody, serverHdr, cookieList := strings.ToLower(body), strings.ToLower(headers.Get("Server")), strings.Join(cookieNames, " ")
	switch {
	case strings.Contains(cookieList, "sessionid_r3") || containsAny(lowerBody, "/api/system/routerstatus", "/html/smallguide.html") || (strings.Contains(lowerBody, "/api/system/deviceinfo") && strings.Contains(lowerBody, "isrepeater")):
		return DeviceKindRouter, "华为家用路由器"
	case containsAny(lowerBody, "miwifi", "xiaoqiang") || strings.Contains(body, "小米路由器"):
		return DeviceKindRouter, "小米家用路由器"
	case containsAny(lowerBody, "asuswrt", "router.asus.com"):
		return DeviceKindRouter, "华硕家用路由器"
	case containsAny(lowerBody, "tp-link", "tplink", "ikuai", "mikrotik", "routeros"):
		return DeviceKindRouter, "上级家用/商用路由器"
	case containsAny(body, "中国电信智能网关", "天翼网关") || containsAny(lowerBody, "logo_tianyi", "telecomadmin") ||
		(strings.Contains(body, "中国电信") && (containsAny(lowerBody, "haspots", "/boaform/admin/formlogin", "usereg.asp") || ponKeywordRe.MatchString(lowerBody))) ||
		(strings.Contains(serverHdr, "boa") && containsAny(lowerBody, "/boaform/admin/formlogin", "usereg.asp")):
		return DeviceKindModem, "中国电信天翼智能光猫"
	case containsAny(lowerBody, "cmccadmin") || (strings.Contains(body, "中国移动") && (containsAny(lowerBody, "haspots") || containsAny(body, "智能网关", "宽带网关", "光猫") || ponKeywordRe.MatchString(lowerBody))):
		return DeviceKindModem, "中国移动定制光猫"
	case containsAny(lowerBody, "cuadmin") || (strings.Contains(body, "中国联通") && (containsAny(lowerBody, "haspots", "wo-home") || containsAny(body, "网关", "光猫") || ponKeywordRe.MatchString(lowerBody))):
		return DeviceKindModem, "中国联通定制光猫"
	case containsAny(lowerBody, "optixstar", "echolife", "ontauthentication", "/asp/getrandcount.asp") || huaweiONTModelRe.MatchString(lowerBody):
		return DeviceKindModem, "华为 OptiXstar / EchoLife 光猫"
	case zteONTModelRe.MatchString(lowerBody) || zteTitleRe.MatchString(lowerBody):
		return DeviceKindModem, "中兴 / ZTE 光猫"
	case fiberhomeONTModelRe.MatchString(lowerBody) || strings.Contains(body, "烽火"):
		return DeviceKindModem, "烽火 / FiberHome 光猫"
	case containsAny(lowerBody, "tewa-", "haspots") || ponKeywordRe.MatchString(lowerBody) || containsAny(body, "天邑", "光猫"):
		return DeviceKindModem, "运营商定制光猫"
	case containsAny(lowerBody, "luci", "openwrt", "immortalwrt"):
		return DeviceKindRouter, "OpenWrt 路由器"
	default:
		return DeviceKindUnknown, "标准 Web 网关/光猫"
	}
}
func ModemVaultPath(configPath string) string {
	trimmed := strings.TrimSpace(configPath)
	if trimmed == "" {
		return defaultModemVaultPath
	}
	if dir := filepath.Dir(trimmed); dir != "" && dir != "." {
		return filepath.Join(dir, "modem-auth.json")
	}
	return "modem-auth.json"
}
func normalizeModemCredentialSlot(raw string) (string, error) {
	switch s := strings.ToLower(strings.TrimSpace(raw)); s {
	case ModemCredentialSlotSuper, ModemCredentialSlotUser:
		return s, nil
	default:
		return "", fmt.Errorf("不支持的光猫凭据槽位 %q（仅允许 super 或 user）", raw)
	}
}
func validateModemCredentialField(fieldLabel, val string, required bool) error {
	if required && val == "" {
		return fmt.Errorf("请填写%s", fieldLabel)
	}
	if len(val) > maxModemCredentialBytes {
		return fmt.Errorf("%s长度不能超过 %d 字符", fieldLabel, maxModemCredentialBytes)
	}
	if strings.ContainsFunc(val, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("%s包含非法控制字符", fieldLabel)
	}
	return nil
}
func summarizeModemVaultDisk(disk modemVaultDisk) ModemCredentialsSummary {
	toSummary := func(r *modemVaultSlotRecord) ModemCredentialSlotSummary {
		if r == nil || r.Username == "" || r.Password == "" {
			return ModemCredentialSlotSummary{}
		}
		return ModemCredentialSlotSummary{Saved: true, Username: r.Username, UpdatedAt: r.UpdatedAt}
	}
	return ModemCredentialsSummary{Super: toSummary(disk.Super), User: toSummary(disk.User)}
}
func ModemVaultPathOrDefault(vaultPath string) string {
	return cmp.Or(strings.TrimSpace(vaultPath), defaultModemVaultPath)
}
func LoadModemCredentialsSummary(vaultPath string) ModemCredentialsSummary {
	modemVaultMu.Lock()
	defer modemVaultMu.Unlock()
	disk, _ := readJSONFile[modemVaultDisk](ModemVaultPathOrDefault(vaultPath))
	return summarizeModemVaultDisk(disk)
}
func SaveModemCredentialSlot(vaultPath, slot, username, password string, clearSlot bool, now time.Time) (ModemCredentialsSummary, error) {
	normSlot, err := normalizeModemCredentialSlot(slot)
	if err != nil {
		return ModemCredentialsSummary{}, err
	}
	targetPath := ModemVaultPathOrDefault(vaultPath)
	if now.IsZero() {
		now = time.Now()
	}
	modemVaultMu.Lock()
	defer modemVaultMu.Unlock()
	disk, _ := readJSONFile[modemVaultDisk](targetPath)
	slotField := disk.slotPtr(normSlot)
	if clearSlot {
		*slotField = nil
	} else {
		cleanUser, finalPass := strings.TrimSpace(username), password
		if finalPass == "" && *slotField != nil {
			finalPass = (*slotField).Password
		}
		for _, chk := range []struct {
			lbl, v string
			req    bool
		}{{"光猫账号", cleanUser, true}, {"光猫密码", password, false}, {"光猫密码", finalPass, true}} {
			if err := validateModemCredentialField(chk.lbl, chk.v, chk.req); err != nil {
				return ModemCredentialsSummary{}, err
			}
		}
		*slotField = &modemVaultSlotRecord{Username: cleanUser, Password: finalPass, UpdatedAt: now.UTC().Format(time.RFC3339)}
	}
	if err := writeJSON0600(targetPath, disk); err != nil {
		return ModemCredentialsSummary{}, err
	}
	return summarizeModemVaultDisk(disk), nil
}
func ReadModemCredentialSecret(vaultPath, slot string) (string, string, error) {
	normSlot, err := normalizeModemCredentialSlot(slot)
	if err != nil {
		return "", "", err
	}
	modemVaultMu.Lock()
	defer modemVaultMu.Unlock()
	disk, _ := readJSONFile[modemVaultDisk](ModemVaultPathOrDefault(vaultPath))
	if rec := *disk.slotPtr(normSlot); rec != nil && rec.Username != "" && rec.Password != "" {
		return rec.Username, rec.Password, nil
	}
	return "", "", errors.New("该槽位尚未保存光猫登录凭据")
}
