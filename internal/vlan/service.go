// 文件职责：编排 OpenWrt VLAN 服务编排、强安全校验、场景预设推荐、按需 Wi-Fi 密钥读取与 DHCP DNS 选项解析。
package vlan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const maxDHCPDNSServers = 4

var (
	ErrInvalidSegmentID = errors.New("invalid segment id")
	ErrSegmentNotFound  = errors.New("segment not found")
	validSegmentIDRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{1,15}$`)
	validLeaseTimeRe    = regexp.MustCompile(`^[1-9][0-9]{0,3}[mhd]$`)
	reservedSegIDs      = map[string]bool{"lan": true, "wan": true, "wan6": true, "loopback": true, "globals": true, "tailscale": true, "singbox": true, "sing_box": true}
	tailscaleCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
)

type Env struct {
	IsOpenWrt                                                    func() bool
	RunUCI                                                       func(ctx context.Context, args ...string) (string, error)
	BatchUCI                                                     func(ctx context.Context, commands []string) error
	ReloadNetwork                                                func(ctx context.Context) error
	ReloadNetworkWithOpts                                        func(ctx context.Context, opts ReloadOptions) error
	PrepareDMAHeadroom                                           func()
	SyncProxyBypass                                              func(ctx context.Context, cidrs []string) error
	SyncDNSBypass                                                func(ctx context.Context, rules []VLANDNSBypassRule) error
	SyncSideRoutes                                               func(ctx context.Context, spec VLANSideRouteSpec) error
	ReadFile                                                     func(path string) ([]byte, error)
	ListNetDevs                                                  func() ([]string, error)
	ReadIPv4Addrs                                                func() (map[string]string, error)
	SideRouterIP, ProxyBypassFile, DNSBypassFile, SideRoutesFile string
	BoardJSONPath, DHCPLeasesPath, NetworkFile, WirelessFile     string
}
type Service struct {
	env      Env
	registry *DriverRegistry
}

func NewService(env Env) *Service { return &Service{env: env, registry: NewDefaultRegistry()} }
func QuickSupported(env Env) bool { return NewService(env).QuickSupported() }
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
func (s *Service) QuickSupported() bool {
	if !s.isOpenWrt() {
		return false
	}
	if raw, err := s.readFile(cmp.Or(strings.TrimSpace(s.env.NetworkFile), "/etc/config/network")); err == nil {
		portCount := 0
		for line := range strings.SplitSeq(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "config switch") || strings.HasPrefix(t, "config bridge-vlan") {
				return true
			}
			for _, prefix := range []string{"list ports ", "list ports\t", "option ports ", "option ports\t"} {
				if rest, ok := strings.CutPrefix(t, prefix); ok {
					portCount += len(strings.Fields(strings.Trim(strings.TrimSpace(rest), "'\"")))
				}
			}
		}
		if portCount >= 2 {
			return true
		}
	}
	if raw, err := s.readFile(cmp.Or(strings.TrimSpace(s.env.WirelessFile), "/etc/config/wireless")); err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "config wifi-device") {
				return true
			}
		}
	}
	return false
}
func unsupportedOverview(label, reason, boardModel string, radios []RadioInfo, ssids []WirelessSSIDInfo, segs []Segment) *Overview {
	return &Overview{Supported: false, Driver: DriverUnsupported, DriverLabel: label, BoardModel: boardModel, UnsupportedReason: reason, Ports: []PortInfo{}, Radios: nonNil(radios), ExistingSSIDs: nonNil(ssids), Segments: nonNil(segs), Presets: []PresetTemplate{}}
}
func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}
func findSegmentByID(segments []Segment, id string) *Segment {
	for i := range segments {
		if segments[i].ID == id {
			return &segments[i]
		}
	}
	return nil
}
func unsupportedPreview(ov *Overview) *PreviewResult {
	return &PreviewResult{Valid: false, Errors: []string{cmp.Or(ov.UnsupportedReason, "当前环境不支持 VLAN 自动配置")}}
}
func (s *Service) inspectState(ctx context.Context, callerIP string) (*Overview, *parsedState, error) {
	if !s.isOpenWrt() {
		return unsupportedOverview("仅支持 OpenWrt", "当前宿主机非 OpenWrt / ImmortalWrt 路由器环境（未检测到 UCI），VLAN 自动分段仅适用于 OpenWrt 网关", "", nil, nil, nil), nil, nil
	}
	netRaw, err := s.runUCI(ctx, "show", "network")
	if err != nil {
		return nil, nil, fmt.Errorf("读取 OpenWrt network UCI 失败: %w", err)
	}
	wirelessRaw, _ := s.runUCI(ctx, "show", "wireless")
	dhcpRaw, _ := s.runUCI(ctx, "show", "dhcp")
	fwRaw, _ := s.runUCI(ctx, "show", "firewall")
	boardRaw, _ := s.readFile(cmp.Or(strings.TrimSpace(s.env.BoardJSONPath), "/etc/board.json"))
	board, netDevs, ipv4Addrs := parseBoardJSON(boardRaw), s.listNetDevs(), s.readIPv4Addrs()
	state := &parsedState{Board: board, NetUCI: parseUCIShow("network", netRaw), WirelessUCI: parseUCIShow("wireless", wirelessRaw), DHCP: parseUCIShow("dhcp", dhcpRaw), Firewall: parseUCIShow("firewall", fwRaw), NetDevs: netDevs, IPv4Addrs: ipv4Addrs}
	if wanSec := state.NetUCI.ByName("wan"); wanSec != nil {
		state.WANDevice = wanSec.Opt("device")
	}
	boardModel := ""
	if board != nil {
		state.WANDevice, boardModel = cmp.Or(state.WANDevice, board.Network.WAN.Device), board.Model.Name
	}
	if pfx, err := netip.ParsePrefix(ipv4Addrs[state.WANDevice]); state.WANDevice != "" && err == nil && pfx.Addr().Is4() {
		state.WANIP, state.WANSubnet = pfx.Addr().String(), pfx.Masked().String()
	}
	radios, ssids := parseWirelessTopology(state.WirelessUCI)
	sideSpec := ReadSideRouteSpec(s.sideRoutesFile())
	bypassSet, sideRouteSet := toSet(ReadProxyBypassList(s.proxyBypassFile())), toSet(sideSpec.CIDRs)
	cleanCallerIP := extractHostIP(callerIP)
	callerAddr, callerAddrErr := netip.ParseAddr(cleanCallerIP)
	drv := s.registry.Detect(state.NetUCI, board, netDevs)
	if drv == nil {
		roSegments := buildSegments(state, map[string]map[string]string{}, map[string]int{}, ssids, bypassSet, sideRouteSet, callerAddr, callerAddrErr == nil)
		if lanSec := state.NetUCI.ByName("lan"); lanSec != nil && len(radios) == 0 && len(collectBridgePorts(state.NetUCI, "br-lan")) == 0 && !hasSwconfigSections(state.NetUCI) {
			return unsupportedOverview("单网口旁路由", fmt.Sprintf("检测到当前设备（%s）为单网口（%s）无网桥且未启用无线 AP 的旁路由拓扑，本机无独立交换网口可划分；请在主路由 / AP 上配置物理网口与访客/IoT 隔离 Wi-Fi（隔离网网关指向主路由即可直连绕过旁路由代理）。", cmp.Or(boardModel, "OpenWrt"), cmp.Or(lanSec.Opt("device"), "eth0")), boardModel, radios, ssids, roSegments), nil, nil
		}
		return unsupportedOverview("未识别拓扑", "未能识别当前路由器的交换机或网桥拓扑（未检测到 DSA/swconfig/br-lan）", boardModel, radios, ssids, roSegments), nil, nil
	}
	state.Driver = drv
	ports, segPorts, segVLANs := drv.ParseTopology(state, s.readPortLink)
	segments := buildSegments(state, segPorts, segVLANs, ssids, bypassSet, sideRouteSet, callerAddr, callerAddrErr == nil)
	leasesRaw, _ := s.readFile(cmp.Or(strings.TrimSpace(s.env.DHCPLeasesPath), "/tmp/dhcp.leases"))
	leaseCounts, callerSegID := countDHCPLeasesByCIDR(leasesRaw, segments), ""
	for i := range segments {
		segments[i].OnlineClients = leaseCounts[segments[i].ID]
		if segments[i].IsCallerMgmt {
			callerSegID = segments[i].ID
		}
	}
	callerPort, pickIdx, upCount, upIdx := "", -1, 0, -1
	if callerSegID != "" {
		for i, p := range ports {
			if p.UntaggedSegmentID == callerSegID {
				if pickIdx < 0 {
					pickIdx = i
				}
				if p.LinkUp {
					upCount, upIdx = upCount+1, i
				}
			}
		}
		if upCount == 1 {
			pickIdx = upIdx
		}
		if pickIdx >= 0 {
			ports[pickIdx].IsMgmt, callerPort = true, ports[pickIdx].Name
		}
	}
	state.Ports, state.Segments = ports, segments
	ov := &Overview{
		Supported: true, Driver: drv.ID(), DriverLabel: drv.Label(), BoardModel: boardModel, WANDevice: state.WANDevice, WANIP: state.WANIP, WANSubnet: state.WANSubnet,
		CallerIP: cleanCallerIP, CallerSegmentID: callerSegID, CallerPort: callerPort, SideRouterIP: cmp.Or(strings.TrimSpace(s.env.SideRouterIP), sideSpec.SideRouterIP),
		Ports: nonNil(ports), Radios: nonNil(radios), ExistingSSIDs: nonNil(ssids), Segments: nonNil(segments),
	}
	ov.Presets = nonNil(buildPresets(ov))
	return ov, state, nil
}
func (s *Service) Overview(ctx context.Context, callerIP string) (*Overview, error) {
	ov, _, err := s.inspectState(ctx, callerIP)
	return ov, err
}
func (s *Service) WirelessSecret(ctx context.Context, segID string) (*WirelessSecret, error) {
	id := strings.ToLower(strings.TrimSpace(segID))
	if id == "" || hasControlOrInject(segID) || (id != "lan" && !validSegmentIDRe.MatchString(id)) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidSegmentID, segID)
	}
	netRaw, err := s.runUCI(ctx, "show", "network")
	if err != nil {
		return nil, fmt.Errorf("读取 OpenWrt network UCI 失败: %w", err)
	}
	sec := parseUCIShow("network", netRaw).ByName(id)
	if sec == nil || sec.Type != "interface" || sec.Opt("proto") != "static" || sec.Opt("ipaddr") == "" {
		return nil, fmt.Errorf("%w: %q", ErrSegmentNotFound, id)
	}
	wirelessRaw, _ := s.runUCI(ctx, "show", "wireless")
	var chosen *UCISection
	for _, iface := range parseUCIShow("wireless", wirelessRaw).ByType("wifi-iface") {
		if (iface.Opt("mode") != "" && iface.Opt("mode") != "ap") || iface.Opt("network") != id {
			continue
		}
		if chosen == nil || (chosen.Opt("disabled") == "1" && iface.Opt("disabled") != "1") {
			chosen = iface
		}
		if iface.Opt("disabled") != "1" {
			break
		}
	}
	if chosen == nil {
		return &WirelessSecret{SegmentID: id}, nil
	}
	key := chosen.Opt("key")
	return &WirelessSecret{SegmentID: id, Section: chosen.Name, SSID: chosen.Opt("ssid"), PasswordConfigured: key != "", Password: key}, nil
}
func (s *Service) PreviewSave(ctx context.Context, callerIP string, rawReq SaveSegmentRequest) (*PreviewResult, error) {
	ov, state, err := s.inspectState(ctx, callerIP)
	if err != nil {
		return nil, err
	}
	if !ov.Supported || state == nil {
		return unsupportedPreview(ov), nil
	}
	req := normalizeSaveRequest(rawReq)
	existing := findSegmentByID(ov.Segments, req.ID)
	errs, warns := validateSaveRequest(ov, req, existing)
	if len(errs) > 0 {
		return &PreviewResult{Valid: false, Errors: errs, Warnings: warns}, nil
	}
	if validDNS, _ := normalizeAndValidateDHCPDNS(req.DHCPDNS); len(validDNS) > 0 {
		req.DHCPDNS = validDNS
	}
	ensureSideRouterEffectiveDNS(ov, &req)
	prev, err := s.compileSavePlan(ov, state, req, existing)
	if err != nil {
		return &PreviewResult{Valid: false, Errors: []string{err.Error()}, Warnings: warns}, nil
	}
	prev.Warnings = warns
	return prev, nil
}
func (s *Service) commitPreviewPlan(ctx context.Context, segID string, prev *PreviewResult) (*ApplyResult, error) {
	if !prev.Valid {
		return nil, fmt.Errorf("%s", strings.Join(prev.Errors, "；"))
	}
	if err := s.batchUCI(ctx, prev.UCICommands); err != nil {
		return nil, err
	}
	for _, sync := range []struct {
		msg string
		fn  func() error
	}{
		{"同步透明代理绕行规则失败", func() error {
			if s.env.SyncProxyBypass != nil {
				return s.env.SyncProxyBypass(ctx, prev.ProxyBypassCIDRs)
			}
			return SyncRuntimeProxyBypass(ctx, s.proxyBypassFile(), prev.ProxyBypassCIDRs)
		}},
		{"同步自定义 DNS 免劫持规则失败", func() error {
			if s.env.SyncDNSBypass != nil {
				return s.env.SyncDNSBypass(ctx, prev.DNSBypassRules)
			}
			return SyncRuntimeDNSBypass(ctx, s.dnsBypassFile(), prev.DNSBypassRules)
		}},
		{"同步旁路由策略路由规则失败", func() error {
			if s.env.SyncSideRoutes != nil {
				return s.env.SyncSideRoutes(ctx, prev.SideRouteSpec)
			}
			return SyncRuntimeSideRoutes(ctx, s.sideRoutesFile(), prev.SideRouteSpec)
		}},
	} {
		if err := sync.fn(); err != nil {
			return nil, fmt.Errorf("%s: %w", sync.msg, err)
		}
	}
	return &ApplyResult{
		OK: true, SegmentID: segID, PlainSummary: prev.PlainSummary, UCICommands: prev.UCICommands, Warnings: prev.Warnings, UpstreamRouteHint: prev.UpstreamRouteHint,
		ReloadOpts: ReloadOptions{WirelessChanged: slices.Contains(DirtyUCIPackages(prev.UCICommands), "wireless")},
	}, nil
}
func (s *Service) CommitSave(ctx context.Context, callerIP string, rawReq SaveSegmentRequest) (*ApplyResult, error) {
	prev, err := s.PreviewSave(ctx, callerIP, rawReq)
	if err != nil {
		return nil, err
	}
	return s.commitPreviewPlan(ctx, normalizeSaveRequest(rawReq).ID, prev)
}
func (s *Service) ApplySave(ctx context.Context, callerIP string, rawReq SaveSegmentRequest) (*ApplyResult, error) {
	return s.applyAndReload(ctx, func() (*ApplyResult, error) { return s.CommitSave(ctx, callerIP, rawReq) })
}
func (s *Service) applyAndReload(ctx context.Context, commitFn func() (*ApplyResult, error)) (*ApplyResult, error) {
	res, err := commitFn()
	if err != nil {
		return nil, err
	}
	if err := s.ReloadWithOptions(ctx, res.ReloadOpts); err != nil {
		return nil, fmt.Errorf("重载 OpenWrt 网络服务失败: %w", err)
	}
	return res, nil
}
func (s *Service) PreviewDelete(ctx context.Context, callerIP, segID string) (*PreviewResult, error) {
	ov, state, err := s.inspectState(ctx, callerIP)
	if err != nil {
		return nil, err
	}
	if !ov.Supported || state == nil {
		return unsupportedPreview(ov), nil
	}
	existing, errs := validateDeleteRequest(ov, segID)
	if len(errs) > 0 {
		return &PreviewResult{Valid: false, Errors: errs}, nil
	}
	netCmds, err := state.Driver.BuildDeleteNetworkCommands(state, *existing)
	if err != nil {
		return nil, err
	}
	cmds := append(append(slices.Clone(netCmds), "delete dhcp."+existing.ID), buildDeleteWirelessCommands(state.WirelessUCI, existing.ID)...)
	cmds = append(cmds, buildDeleteFirewallCommands(state.Firewall, existing.ID)...)
	nextBypass, nextSide := collectSegmentProxyAndSideCIDRs(ov.Segments, existing.ID, SaveSegmentRequest{}, "")
	plain := []string{fmt.Sprintf("移除子网分段「%s」(%s)", cmp.Or(existing.DisplayName, existing.ID), existing.CIDR), "自动清理关联 DHCP 池、防火墙区域与隔离规则，并安全解绑关联的无线网络"}
	if existing.ProxyMode == ProxyModeDirect || existing.ProxyMode == ProxyModeSideRouter {
		plain = append(plain, "同步移除该网段的透明代理绕行与策略路由规则")
	}
	return &PreviewResult{Valid: true, PlainSummary: plain, UCICommands: cmds, ProxyBypassCIDRs: nextBypass, DNSBypassRules: collectOtherSegmentDNSBypassRules(ov.Segments, existing.ID), SideRouteSpec: VLANSideRouteSpec{SideRouterIP: ov.SideRouterIP, CIDRs: nextSide}}, nil
}
func (s *Service) CommitDelete(ctx context.Context, callerIP, segID string) (*ApplyResult, error) {
	prev, err := s.PreviewDelete(ctx, callerIP, segID)
	if err != nil {
		return nil, err
	}
	return s.commitPreviewPlan(ctx, strings.ToLower(strings.TrimSpace(segID)), prev)
}
func (s *Service) ApplyDelete(ctx context.Context, callerIP, segID string) (*ApplyResult, error) {
	return s.applyAndReload(ctx, func() (*ApplyResult, error) { return s.CommitDelete(ctx, callerIP, segID) })
}
func collectOtherSegmentDNSBypassRules(segments []Segment, excludeID string) []VLANDNSBypassRule {
	var rules []VLANDNSBypassRule
	for _, seg := range segments {
		if seg.ID != excludeID && seg.CIDR != "" {
			if customDNS := effectiveCustomDNS(seg.DHCPDNS, seg.IPAddr); len(customDNS) > 0 {
				rules = append(rules, VLANDNSBypassRule{CIDR: seg.CIDR, DNSIPs: customDNS})
			}
		}
	}
	return rules
}
func (s *Service) compileSavePlan(ov *Overview, state *parsedState, req SaveSegmentRequest, existing *Segment) (*PreviewResult, error) {
	cidr, err := computeNetworkCIDR(req.IPAddr, req.Netmask)
	if err != nil {
		return nil, err
	}
	netCmds, l3Dev, err := state.Driver.BuildNetworkCommands(state, req, existing)
	if err != nil {
		return nil, err
	}
	cmds := append(slices.Clone(netCmds), buildDHCPCommands(state.DHCP, req)...)
	cmds = append(cmds, buildWirelessCommands(state.WirelessUCI, ov.Radios, req, existing)...)
	cmds = append(cmds, buildFirewallCommands(ov, state.Firewall, ov.WANSubnet, req)...)
	bypassCIDRs, sideCIDRs := collectSegmentProxyAndSideCIDRs(ov.Segments, req.ID, req, cidr.String())
	dnsBypassRules := collectOtherSegmentDNSBypassRules(ov.Segments, req.ID)
	customDNS := effectiveCustomDNS(req.DHCPDNS, req.IPAddr)
	if len(customDNS) > 0 {
		dnsBypassRules = append(dnsBypassRules, VLANDNSBypassRule{CIDR: cidr.String(), DNSIPs: customDNS})
	}
	dnsBypassRules, _ = NormalizeDNSBypassRules(dnsBypassRules)
	verb := "新建"
	if existing != nil {
		verb = "更新"
	}
	plain := []string{
		fmt.Sprintf("%s独立子网「%s」（网段 %s，网关 %s，底层接口 %s）", verb, cmp.Or(req.DisplayName, req.ID), cidr.String(), req.IPAddr, l3Dev),
		fmt.Sprintf("自动分配地址池 .%d ~ .%d（租期 %s）", req.DHCPStart, req.DHCPStart+req.DHCPLimit, req.LeaseTime),
	}
	if len(customDNS) > 0 {
		plain = append(plain, fmt.Sprintf("DHCP 下发指定 DNS：%s（已自动放行跨网段 53 端口并豁免本机 DNS 劫持）", strings.Join(customDNS, ", ")))
	}
	if req.Wireless != nil && req.Wireless.Enabled && req.Wireless.SSID != "" {
		isoText := ""
		if req.Wireless.Isolate {
			isoText = "，已开启设备间互不可见"
		}
		plain = append(plain, fmt.Sprintf("开启专属 Wi-Fi「%s」%s", req.Wireless.SSID, isoText))
	}
	var accessPorts, trunkPorts []string
	for pName, mode := range req.Ports {
		if mode == PortModeAccess {
			accessPorts = append(accessPorts, strings.ToUpper(pName))
		} else if mode == PortModeTrunk {
			trunkPorts = append(trunkPorts, strings.ToUpper(pName))
		}
	}
	for _, grp := range []struct {
		ports []string
		msg   string
	}{{accessPorts, "物理网口 %s 划入该网段（插上网线即自动入网）"}, {trunkPorts, "物理网口 %s 开启多网一线透传（下联专业 AP / 交换机）"}} {
		if len(grp.ports) > 0 {
			slices.Sort(grp.ports)
			plain = append(plain, fmt.Sprintf(grp.msg, strings.Join(grp.ports, " / ")))
		}
	}
	plain = append(plain, cmp.Or(map[string]string{
		ProxyModeSideRouter: fmt.Sprintf("上网方式：交由旁路由 (%s) 透明分流与 DNS 解析（内网设备保持隔离，旁路由离线自动回退主路由直连）", ov.SideRouterIP),
		ProxyModeDirect:     "上网方式：纯直连绕过透明代理（不消耗代理流量，不误伤国内智能家居）",
	}[req.ProxyMode], "上网方式：跟随主路由工作模式转发"))
	var secNotes []string
	for _, note := range []struct {
		on   bool
		text string
	}{{req.Policy.BlockRouterMgmt, "禁止访问路由器后台"}, {req.Policy.BlockUpstreamLAN && ov.WANSubnet != "", "禁止访问上级主网"}, {req.Policy.AllowFromMainLAN, "允许主网单向控制"}} {
		if note.on {
			secNotes = append(secNotes, note.text)
		}
	}
	if len(secNotes) > 0 {
		plain = append(plain, "安全隔离："+strings.Join(secNotes, " · "))
	}
	routeHint := ""
	if ov.WANIP != "" {
		routeHint = fmt.Sprintf("ip route replace %s via %s", cidr.String(), ov.WANIP)
	}
	return &PreviewResult{Valid: true, PlainSummary: plain, UCICommands: cmds, ProxyBypassCIDRs: bypassCIDRs, DNSBypassRules: dnsBypassRules, SideRouteSpec: VLANSideRouteSpec{SideRouterIP: ov.SideRouterIP, CIDRs: sideCIDRs}, UpstreamRouteHint: routeHint}, nil
}
func hasControlOrInject(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) || strings.ContainsAny(s, ";`$|&<>")
}
func computeNetworkCIDR(ipStr, netmaskStr string) (netip.Prefix, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, fmt.Errorf("网关 IP %q 不是合法的 IPv4 地址", ipStr)
	}
	maskIP := net.ParseIP(cmp.Or(strings.TrimSpace(netmaskStr), "255.255.255.0")).To4()
	if maskIP == nil {
		return netip.Prefix{}, fmt.Errorf("子网掩码 %q 无效", netmaskStr)
	}
	ones, bits := net.IPv4Mask(maskIP[0], maskIP[1], maskIP[2], maskIP[3]).Size()
	if bits != 32 || ones < 16 || ones > 30 {
		return netip.Prefix{}, fmt.Errorf("子网掩码 %q 超出允许范围 (/16 ~ /30)", netmaskStr)
	}
	return netip.PrefixFrom(addr, ones).Masked(), nil
}
func isPrivateRFC1918(addr netip.Addr) bool {
	b := addr.As4()
	return addr.Is4() && (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168))
}
func normalizeSaveRequest(req SaveSegmentRequest) SaveSegmentRequest {
	req.ID, req.DisplayName, req.IPAddr = strings.ToLower(strings.TrimSpace(req.ID)), strings.TrimSpace(req.DisplayName), strings.TrimSpace(req.IPAddr)
	req.Netmask, req.LeaseTime = cmp.Or(strings.TrimSpace(req.Netmask), "255.255.255.0"), cmp.Or(strings.TrimSpace(req.LeaseTime), "12h")
	req.DHCPStart, req.DHCPLimit = cmp.Or(max(0, req.DHCPStart), 100), cmp.Or(max(0, req.DHCPLimit), 150)
	if m := strings.ToLower(strings.TrimSpace(req.IPv6Mode)); m == IPv6Relay || m == IPv6Server {
		req.IPv6Mode = m
	} else {
		req.IPv6Mode = IPv6Off
	}
	if m := strings.ToLower(strings.TrimSpace(req.ProxyMode)); m == ProxyModeDirect || m == ProxyModeSideRouter {
		req.ProxyMode = m
	} else {
		req.ProxyMode = ProxyModeFollow
	}
	if len(req.DHCPDNS) > 0 {
		var rawDNS []string
		for _, entry := range req.DHCPDNS {
			rawDNS = append(rawDNS, strings.FieldsFunc(entry, func(r rune) bool { return r == ',' || r == '，' || r == ' ' || r == '\t' })...)
		}
		req.DHCPDNS = rawDNS
	}
	req.Ports, req.Policy.TrustedSourceIPs, req.Policy.AllowForwardTo = maps.Clone(req.Ports), slices.Clone(req.Policy.TrustedSourceIPs), slices.Clone(req.Policy.AllowForwardTo)
	if req.Wireless != nil {
		w := *req.Wireless
		w.SSID, w.Radio = strings.TrimSpace(w.SSID), strings.TrimSpace(w.Radio)
		if w.Encryption != "psk2" && w.Encryption != "sae-mixed" {
			w.Encryption = "psk2"
		}
		req.Wireless = &w
	}
	return req
}
func validateSaveRequest(ov *Overview, req SaveSegmentRequest, existing *Segment) (errs, warns []string) {
	addErr := func(cond bool, msg string) {
		if cond {
			errs = append(errs, msg)
		}
	}
	if req.ID == "" || hasControlOrInject(req.ID) || !validSegmentIDRe.MatchString(req.ID) {
		errs = append(errs, "网络标识须为 2~16 位小写字母/数字/下划线，且以字母开头（如 iot、guest、office）")
	} else {
		addErr(reservedSegIDs[req.ID], fmt.Sprintf("网络标识 %q 为系统保留接口名，请更换其他名称", req.ID))
	}
	addErr(existing != nil && existing.IsCallerMgmt && !req.AllowModifyMgmt, fmt.Sprintf("当前浏览器正通过 %q 网段管理路由器，已锁定防误改导致失联（如需调整请先勾选高级覆盖项）", req.ID))
	if req.VLANID < 2 || req.VLANID > 4094 {
		errs = append(errs, fmt.Sprintf("VLAN ID 必须在 2 ~ 4094 之间（当前: %d）", req.VLANID))
	} else {
		for _, seg := range ov.Segments {
			addErr(seg.ID != req.ID && seg.VLANID == req.VLANID, fmt.Sprintf("VLAN ID %d 已被现有网段 %q 占用", req.VLANID, seg.ID))
		}
	}
	cidr, cidrErr := computeNetworkCIDR(req.IPAddr, req.Netmask)
	if cidrErr != nil {
		errs = append(errs, cidrErr.Error())
	} else {
		gwAddr, _ := netip.ParseAddr(req.IPAddr)
		addErr(!isPrivateRFC1918(gwAddr), fmt.Sprintf("网关 IP %s 必须为私网地址（192.168.x.x / 10.x.x.x / 172.16-31.x.x）", req.IPAddr))
		addErr(cidr.Overlaps(tailscaleCGNAT), fmt.Sprintf("网段 %s 与 Tailscale 内网网段 (100.64.0.0/10) 冲突", cidr.String()))
		if wanPfx, err := netip.ParsePrefix(ov.WANSubnet); ov.WANSubnet != "" && err == nil {
			addErr(cidr.Overlaps(wanPfx), fmt.Sprintf("网段 %s 与当前上级 WAN 网段 (%s) 重叠", cidr.String(), ov.WANSubnet))
		}
		for _, seg := range ov.Segments {
			if other, err := netip.ParsePrefix(seg.CIDR); seg.ID != req.ID && seg.CIDR != "" && err == nil {
				addErr(cidr.Overlaps(other), fmt.Sprintf("网段 %s 与现有网段 %q (%s) 重叠", cidr.String(), seg.ID, seg.CIDR))
			}
		}
	}
	addErr(req.DHCPStart < 2 || req.DHCPStart > 250 || req.DHCPLimit < 1 || req.DHCPStart+req.DHCPLimit > 254, fmt.Sprintf("DHCP 地址池范围 (%d ~ %d) 越界", req.DHCPStart, req.DHCPStart+req.DHCPLimit))
	addErr(!validLeaseTimeRe.MatchString(req.LeaseTime), fmt.Sprintf("DHCP 租期格式无效: %q（如 2h、12h、1d）", req.LeaseTime))
	_, dnsErrs := normalizeAndValidateDHCPDNS(req.DHCPDNS)
	errs = append(errs, dnsErrs...)
	for pName, mode := range req.Ports {
		if mode == "" || mode == PortModeOff {
			continue
		}
		if mode != PortModeAccess && mode != PortModeTrunk {
			errs = append(errs, fmt.Sprintf("网口 %q 的分配模式 %q 无效", pName, mode))
			continue
		}
		piIdx := slices.IndexFunc(ov.Ports, func(p PortInfo) bool { return p.Name == pName })
		if piIdx < 0 {
			errs = append(errs, fmt.Sprintf("未找到物理网口 %q", pName))
			continue
		}
		pi := ov.Ports[piIdx]
		addErr(pi.IsWAN, fmt.Sprintf("禁止把上级 WAN 口 (%s) 划入子网分段", pi.Label))
		addErr(pi.IsMgmt && mode == PortModeAccess && !req.AllowModifyMgmt, fmt.Sprintf("网口 %s 是当前管理会话所在网口，已锁定防断联", pi.Label))
		addErr(mode == PortModeAccess && pi.UntaggedSegmentID != "" && pi.UntaggedSegmentID != req.ID && pi.UntaggedSegmentID != "lan",
			fmt.Sprintf("网口 %s 已作为接入终端口分配给 %q，不能同时作为多个网段的独占接入口", pi.Label, pi.UntaggedSegmentID))
	}
	if req.Wireless != nil && req.Wireless.Enabled {
		if len(ov.Radios) == 0 {
			errs = append(errs, "当前设备未检测到可用物理无线射频，无法启用专属 Wi-Fi")
		} else {
			addErr(req.Wireless.SSID == "" || len(req.Wireless.SSID) > 32 || hasControlOrInject(req.Wireless.SSID), "Wi-Fi 名称不能为空、不超过 32 字符且不能包含换行或特殊控制字符")
			if req.Wireless.Password != "" {
				addErr(len(req.Wireless.Password) < 8 || len(req.Wireless.Password) > 63 || hasControlOrInject(req.Wireless.Password), "Wi-Fi 密码须为 8~63 位且不能包含换行或非法控制字符")
			} else {
				addErr(existing == nil || existing.Wireless == nil || !existing.Wireless.PasswordConfigured, "新建专属 Wi-Fi 必须设置 8~63 位连接密码")
			}
			addErr(req.Wireless.Radio != "" && !slices.ContainsFunc(ov.Radios, func(r RadioInfo) bool { return r.Name == req.Wireless.Radio }), fmt.Sprintf("无线射频 %q 不存在", req.Wireless.Radio))
		}
	}
	for _, rawIP := range req.Policy.TrustedSourceIPs {
		if s := strings.TrimSpace(rawIP); s != "" {
			_, pErr := netip.ParsePrefix(s)
			_, aErr := netip.ParseAddr(s)
			addErr(pErr != nil && aErr != nil, fmt.Sprintf("受信任主控 IP/网段 %q 格式无效", s))
		}
	}
	if (req.ProxyMode == ProxyModeDirect || req.ProxyMode == ProxyModeSideRouter) && req.IPv6Mode != IPv6Off {
		warns = append(warns, "已开启绕过本机代理分流，建议同时关闭该网段 IPv6 以避免部分设备 IPv6 流量分流不一致")
	}
	if req.ProxyMode == ProxyModeSideRouter {
		if sideIP := strings.TrimSpace(ov.SideRouterIP); sideIP == "" {
			errs = append(errs, "尚未配置旁路由 IP，请先在「网关角色与模式」中填写旁路由地址后再启用旁路由分流")
		} else if sideAddr, aErr := netip.ParseAddr(sideIP); cidrErr == nil && aErr == nil {
			addErr(cidr.Contains(sideAddr), fmt.Sprintf("旁路由 IP (%s) 位于当前子网 (%s) 内部，无法将子网策略路由回指自身", sideIP, cidr.String()))
		}
		addErr(!req.Policy.AllowWAN, "关闭「允许访问外网」时无法交由旁路由分流，请开启外网访问或改用纯直连模式")
	}
	return errs, warns
}
func validateDeleteRequest(ov *Overview, segID string) (*Segment, []string) {
	id := strings.ToLower(strings.TrimSpace(segID))
	if id == "" || reservedSegIDs[id] {
		return nil, []string{fmt.Sprintf("系统主网或保留接口 %q 不允许删除", segID)}
	}
	existing := findSegmentByID(ov.Segments, id)
	if existing == nil {
		return nil, []string{fmt.Sprintf("未找到待删除的网络分段 %q", id)}
	}
	if existing.IsPrimaryLAN {
		return existing, []string{"默认主管理网 (lan) 不允许删除"}
	}
	if existing.IsCallerMgmt {
		return existing, []string{fmt.Sprintf("你当前正通过 %q 网段访问管理页，已禁止删除该网段以防失联", existing.ID)}
	}
	return existing, nil
}
func buildPresets(ov *Overview) []PresetTemplate {
	usedVID, usedThirdOctet, usedIDs := make(map[int]bool), make(map[int]bool), make(map[string]bool)
	markCIDR := func(raw string) {
		if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Addr().Is4() {
			if b := pfx.Addr().As4(); b[0] == 192 && b[1] == 168 {
				usedThirdOctet[int(b[2])] = true
			}
		}
	}
	markCIDR(ov.WANSubnet)
	for _, seg := range ov.Segments {
		usedIDs[seg.ID] = true
		if seg.VLANID > 0 {
			usedVID[seg.VLANID] = true
		}
		markCIDR(seg.CIDR)
	}
	pickVIDAndIP := func(cand int) (int, string) {
		for usedVID[cand] || usedThirdOctet[cand] || cand < 10 || cand > 240 {
			if cand++; cand > 240 {
				cand = 10
			}
		}
		usedVID[cand], usedThirdOctet[cand] = true, true
		return cand, fmt.Sprintf("192.168.%d.1", cand)
	}
	pickID := func(base string) string {
		if !usedIDs[base] {
			usedIDs[base] = true
			return base
		}
		for i := 2; i <= 9; i++ {
			if cand := fmt.Sprintf("%s%d", base, i); !usedIDs[cand] {
				usedIDs[cand] = true
				return cand
			}
		}
		return base + "_net"
	}
	var radio2g, radio5g string
	for _, r := range ov.Radios {
		if r.Band == "2g" {
			radio2g = cmp.Or(radio2g, r.Name)
		} else if r.Band == "5g" {
			radio5g = cmp.Or(radio5g, r.Name)
		}
	}
	if radio2g == "" && len(ov.Radios) > 0 {
		radio2g = ov.Radios[0].Name
	}
	radio5g = cmp.Or(radio5g, radio2g)
	iotVID, iotIP := pickVIDAndIP(28)
	guestVID, guestIP := pickVIDAndIP(30)
	wifiVID, wifiIP := pickVIDAndIP(27)
	wiredVID, wiredIP := pickVIDAndIP(40)
	return []PresetTemplate{
		{PresetIoT, "智能家居隔离网", "给扫地机、摄像头、智能插座用：互不可见、碰不到主网和路由后台、纯直连不走代理", "智能家居隔离网", pickID("iot"), iotVID, iotIP, IPv6Off, ProxyModeDirect, WirelessSpec{Enabled: radio2g != "", Radio: radio2g, Band: "2g", SSID: "Home-IoT", Encryption: "psk2", Isolate: true}, SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true, AllowFromMainLAN: true, AllowMDNS: true}},
		{PresetGuest, "访客隔离 Wi-Fi", "给亲友临时上网用：只能上外网，彻底看不到你家电脑、NAS 和路由器后台", "访客隔离网", pickID("guest"), guestVID, guestIP, IPv6Off, ProxyModeDirect, WirelessSpec{Enabled: radio2g != "", Radio: radio2g, Band: "2g", SSID: "Home-Guest", Encryption: "sae-mixed", Isolate: true}, SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true}},
		{PresetWiFi, "主力高速 Wi-Fi 网", "给手机、笔记本单独划分高速无线子网，可单向控制智能家居设备", "主力高速 Wi-Fi", pickID("wifi"), wifiVID, wifiIP, IPv6Relay, ProxyModeFollow, WirelessSpec{Enabled: radio5g != "", Radio: radio5g, Band: "5g", SSID: "Home-5G", Encryption: "sae-mixed"}, SecurityPolicy{AllowWAN: true, AllowFromMainLAN: true, AllowMDNS: true}},
		{PresetWired, "独立有线隔离口", "把路由器背面指定网口单独划出来，插上网线自动进入隔离网段（适合盒子/测试机）", "独立有线隔离网", pickID("lab_lan"), wiredVID, wiredIP, IPv6Off, ProxyModeDirect, WirelessSpec{}, SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true, AllowFromMainLAN: true}},
	}
}
func isValidDHCPDNSAddr(addr netip.Addr) bool {
	return addr.Is4() && !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsMulticast() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
func normalizeAndValidateDHCPDNS(raw []string) ([]string, []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen, valid := make(map[string]bool, len(raw)), make([]string, 0, len(raw))
	var errs []string
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if hasControlOrInject(s) {
			errs = append(errs, fmt.Sprintf("自定义 DNS 地址 %q 包含非法控制字符或注入载荷", s))
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is4() {
			errs = append(errs, fmt.Sprintf("自定义 DNS 地址 %q 不是有效的 IPv4 地址", s))
			continue
		}
		if !isValidDHCPDNSAddr(addr) {
			errs = append(errs, fmt.Sprintf("不允许将保留或特殊 IP (%s) 设为 DHCP 下发 DNS", s))
			continue
		}
		if norm := addr.String(); !seen[norm] {
			seen[norm], valid = true, append(valid, norm)
		}
	}
	if len(valid) > maxDHCPDNSServers {
		errs = append(errs, fmt.Sprintf("单个子网最多允许指定 %d 个 DHCP 下发 DNS 服务器（当前 %d 个）", maxDHCPDNSServers, len(valid)))
	}
	return valid, errs
}
func effectiveCustomDNS(dnsList []string, selfGatewayIP string) []string {
	selfIP := strings.TrimSpace(selfGatewayIP)
	var out []string
	for _, raw := range dnsList {
		if ip := strings.TrimSpace(raw); ip != "" && ip != selfIP && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out
}
func stripDHCPDNSPrefix(rawOpt string) (string, bool) {
	s := strings.TrimSpace(rawOpt)
	if rest, ok := strings.CutPrefix(s, "6,"); ok {
		return rest, true
	}
	return strings.CutPrefix(s, "option:dns-server,")
}
func parseDHCPDNSOptions(sec *UCISection) []string {
	if sec == nil {
		return nil
	}
	var out []string
	for _, opt := range sec.List("dhcp_option") {
		if rest, ok := stripDHCPDNSPrefix(opt); ok {
			for p := range strings.SplitSeq(rest, ",") {
				if addr, err := netip.ParseAddr(strings.TrimSpace(p)); err == nil && isValidDHCPDNSAddr(addr) && !slices.Contains(out, addr.String()) {
					out = append(out, addr.String())
				}
			}
		}
	}
	return out
}
func filterNonDNSDHCPOptions(sec *UCISection) []string {
	if sec == nil {
		return nil
	}
	var kept []string
	for _, opt := range sec.List("dhcp_option") {
		if _, isDNS := stripDHCPDNSPrefix(opt); !isDNS {
			if trimmed := strings.TrimSpace(opt); trimmed != "" {
				kept = append(kept, trimmed)
			}
		}
	}
	return kept
}
