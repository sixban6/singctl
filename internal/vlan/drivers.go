// 文件职责：定义 OpenWrt VLAN 硬件驱动契约/注册表，并实现 DSA、多网口软路由 bridge-vlan 与 swconfig 驱动策略。
package vlan

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

type parsedState struct {
	Driver                                     Driver
	Board                                      *boardInfo
	NetUCI, WirelessUCI, DHCP, Firewall        *UCIConfig
	NetDevs                                    []string
	IPv4Addrs                                  map[string]string
	WANDevice, WANIP, WANSubnet                string
	Ports                                      []PortInfo
	Segments                                   []Segment
	SwitchName, CPUPort, WANPortNum, LANBridge string
}
type Driver interface {
	ID() string
	Label() string
	Matches(netUCI *UCIConfig, board *boardInfo, netDevs []string) bool
	ParseTopology(state *parsedState, readLink func(dev string) (bool, int)) ([]PortInfo, map[string]map[string]string, map[string]int)
	BuildNetworkCommands(state *parsedState, req SaveSegmentRequest, existing *Segment) ([]string, string, error)
	BuildDeleteNetworkCommands(state *parsedState, seg Segment) ([]string, error)
}
type DriverRegistry struct{ drivers []Driver }

func NewDefaultRegistry() *DriverRegistry {
	return &DriverRegistry{drivers: []Driver{&SwconfigDriver{}, &DSADriver{}, &SoftRouterDriver{}}}
}
func (r *DriverRegistry) Detect(netUCI *UCIConfig, board *boardInfo, netDevs []string) Driver {
	for _, d := range r.drivers {
		if d.Matches(netUCI, board, netDevs) {
			return d
		}
	}
	return nil
}

type bridgeVLANDriverBase struct{}

func (bridgeVLANDriverBase) ParseTopology(state *parsedState, readLink func(dev string) (bool, int)) ([]PortInfo, map[string]map[string]string, map[string]int) {
	return parseBridgeVLANTopology(state, readLink)
}
func (bridgeVLANDriverBase) BuildDeleteNetworkCommands(state *parsedState, seg Segment) ([]string, error) {
	return buildDeleteBridgeVLANCommands(state, seg)
}

type DSADriver struct{ bridgeVLANDriverBase }

func (d *DSADriver) ID() string    { return DriverDSA }
func (d *DSADriver) Label() string { return "DSA 桥接 VLAN" }
func (d *DSADriver) Matches(netUCI *UCIConfig, _ *boardInfo, netDevs []string) bool {
	if netUCI == nil || hasSwconfigSections(netUCI) {
		return false
	}
	return len(netUCI.ByType("bridge-vlan")) > 0 ||
		slices.ContainsFunc(collectBridgePorts(netUCI, "br-lan"), func(dev string) bool { return strings.HasPrefix(dev, "lan") }) ||
		slices.ContainsFunc(netDevs, func(dev string) bool { return strings.HasPrefix(dev, "lan") && len(dev) > 3 })
}
func (d *DSADriver) BuildNetworkCommands(state *parsedState, req SaveSegmentRequest, existing *Segment) ([]string, string, error) {
	return buildBridgeVLANCommands(state, req, existing, false)
}

type SoftRouterDriver struct{ bridgeVLANDriverBase }

func (d *SoftRouterDriver) ID() string    { return DriverSoftRouter }
func (d *SoftRouterDriver) Label() string { return "多网口软路由 (802.1Q)" }
func (d *SoftRouterDriver) Matches(netUCI *UCIConfig, _ *boardInfo, _ []string) bool {
	return netUCI != nil && !hasSwconfigSections(netUCI) && len(collectBridgePorts(netUCI, "br-lan")) > 0
}
func (d *SoftRouterDriver) BuildNetworkCommands(state *parsedState, req SaveSegmentRequest, existing *Segment) ([]string, string, error) {
	return buildBridgeVLANCommands(state, req, existing, true)
}

type SwconfigDriver struct{}

func (d *SwconfigDriver) ID() string    { return DriverSwconfig }
func (d *SwconfigDriver) Label() string { return "swconfig 交换芯片" }
func (d *SwconfigDriver) Matches(netUCI *UCIConfig, _ *boardInfo, _ []string) bool {
	return netUCI != nil && hasSwconfigSections(netUCI)
}
func hasSwconfigSections(netUCI *UCIConfig) bool {
	return len(netUCI.ByType("switch_vlan")) > 0 || len(netUCI.ByType("switch")) > 0
}
func collectBridgePorts(netUCI *UCIConfig, bridgeName string) []string {
	if sec := netUCI.FindByType("device", func(s *UCISection) bool { return s.Opt("name") == bridgeName && s.Opt("type") == "bridge" }); sec != nil {
		return sec.List("ports")
	}
	return nil
}
func parseDotVID(dev string) int {
	if _, after, ok := strings.Cut(dev, "."); ok {
		if v, err := strconv.Atoi(after); err == nil && v > 0 {
			return v
		}
	}
	return 0
}
func assignSegmentPortsToInfo(ports []PortInfo, segPorts map[string]map[string]string, overwriteAccess bool) {
	portIdx := make(map[string]int, len(ports))
	for i := range ports {
		portIdx[ports[i].Name] = i
	}
	for segID, pm := range segPorts {
		for pName, mode := range pm {
			idx, ok := portIdx[pName]
			if !ok || ports[idx].IsWAN {
				continue
			}
			if mode == PortModeAccess && (overwriteAccess || segID != "lan" || ports[idx].UntaggedSegmentID == "") {
				ports[idx].UntaggedSegmentID = segID
			} else if mode == PortModeTrunk && !slices.Contains(ports[idx].TaggedSegmentIDs, segID) {
				ports[idx].TaggedSegmentIDs = append(ports[idx].TaggedSegmentIDs, segID)
			}
		}
	}
	for i := range ports {
		slices.Sort(ports[i].TaggedSegmentIDs)
	}
}
func parseBridgeVLANTopology(state *parsedState, readLink func(dev string) (bool, int)) ([]PortInfo, map[string]map[string]string, map[string]int) {
	state.LANBridge = "br-lan"
	ports, seenPorts := []PortInfo{}, make(map[string]bool)
	addPort := func(name, label string, isWAN bool) {
		if name = strings.TrimSpace(name); name == "" || seenPorts[name] || (len(state.NetDevs) > 0 && !slices.Contains(state.NetDevs, name)) {
			return
		}
		seenPorts[name] = true
		up, spd := readLink(name)
		ports = append(ports, PortInfo{Name: name, Label: cmp.Or(label, strings.ToUpper(name)), IsWAN: isWAN, LinkUp: up, SpeedMbps: spd})
	}
	if state.WANDevice != "" {
		addPort(state.WANDevice, "WAN ("+state.WANDevice+")", true)
	}
	lanCandidates := collectBridgePorts(state.NetUCI, "br-lan")
	if len(lanCandidates) == 0 && state.Board != nil {
		lanCandidates = state.Board.Network.LAN.Ports
	}
	for _, p := range lanCandidates {
		if p != state.WANDevice {
			addPort(p, strings.ToUpper(p), false)
		}
	}
	vlanPortsByVID, untaggedCount := make(map[int]map[string]string), make(map[string]int)
	for _, bv := range state.NetUCI.ByType("bridge-vlan") {
		vid, err := strconv.Atoi(strings.TrimSpace(bv.Opt("vlan")))
		if (bv.Opt("device") != "" && bv.Opt("device") != "br-lan") || err != nil || vid <= 0 {
			continue
		}
		pm := make(map[string]string)
		for _, tok := range bv.List("ports") {
			pName, flags, hasColon := strings.Cut(strings.TrimSpace(tok), ":")
			mode := PortModeAccess
			if hasColon && strings.Contains(flags, "t") {
				mode = PortModeTrunk
			}
			if pName != "" && seenPorts[pName] {
				pm[pName] = mode
				if vid != 1 && mode == PortModeAccess {
					untaggedCount[pName]++
				}
			}
		}
		vlanPortsByVID[vid] = pm
	}
	segPorts, segVLANs := make(map[string]map[string]string), make(map[string]int)
	for _, sec := range state.NetUCI.ByType("interface") {
		if !isManagedStaticInterface(sec) {
			continue
		}
		vid := cmp.Or(parseDotVID(sec.Opt("device")), 1)
		segVLANs[sec.Name] = vid
		if pm, ok := vlanPortsByVID[vid]; ok {
			cleaned := make(map[string]string, len(pm))
			for pName, mode := range pm {
				cleaned[pName] = mode
				if vid != 1 && mode == PortModeAccess && untaggedCount[pName] > 1 {
					cleaned[pName] = PortModeTrunk
				}
			}
			segPorts[sec.Name] = cleaned
		} else if sec.Name == "lan" {
			pm := make(map[string]string)
			for _, p := range ports {
				if !p.IsWAN {
					pm[p.Name] = PortModeAccess
				}
			}
			segPorts[sec.Name] = pm
		}
	}
	assignSegmentPortsToInfo(ports, segPorts, false)
	return ports, segPorts, segVLANs
}
func collectOccupiedAccessPorts(segments []Segment, excludeID string, extra map[string]string) map[string]bool {
	occupied := make(map[string]bool)
	for _, seg := range segments {
		if !seg.IsPrimaryLAN && seg.ID != excludeID {
			for pName, mode := range seg.Ports {
				if mode == PortModeAccess {
					occupied[pName] = true
				}
			}
		}
	}
	for pName, mode := range extra {
		if mode == PortModeAccess {
			occupied[pName] = true
		}
	}
	return occupied
}
func buildPrimaryLANBridgeVLANCommands(state *parsedState, occupiedAccess map[string]bool) []string {
	if state == nil || state.NetUCI == nil {
		return nil
	}
	if lanSec := state.NetUCI.ByName("lan"); lanSec == nil || (lanSec.Opt("device") != "br-lan" && lanSec.Opt("device") != "br-lan.1") {
		return nil
	}
	lanBVRef := "singctl_bv_lan"
	if bv := state.NetUCI.FindByType("bridge-vlan", func(s *UCISection) bool {
		return (s.Opt("device") == "" || s.Opt("device") == "br-lan") && s.Opt("vlan") == "1"
	}); bv != nil {
		lanBVRef = bv.Name
	}
	cmds := append(uciSetCmds("network", lanBVRef, "bridge-vlan", "device", "br-lan", "vlan", "1", "local", "1"), "delete network."+lanBVRef+".ports")
	var remaining []string
	for _, p := range state.Ports {
		if !p.IsWAN && !occupiedAccess[p.Name] {
			remaining = append(remaining, p.Name)
		}
	}
	slices.Sort(remaining)
	for _, pName := range remaining {
		cmds = append(cmds, fmt.Sprintf("add_list network.%s.ports=%s", lanBVRef, quoteUCI(pName+":u*")))
	}
	return append(cmds, "set network.lan.device='br-lan.1'")
}
func buildStaticInterfaceCommands(req SaveSegmentRequest, l3Dev string) []string {
	return uciSetCmds("network", req.ID, "interface", "proto", "static", "device", l3Dev, "ipaddr", req.IPAddr, "netmask", cmp.Or(strings.TrimSpace(req.Netmask), "255.255.255.0"), "delegate", "0")
}
func findVLANRef(netUCI *UCIConfig, secType, defRef string, vid int) string {
	vidStr := strconv.Itoa(vid)
	if sec := netUCI.FindByType(secType, func(s *UCISection) bool { return cmp.Or(s.Opt("vid"), s.Opt("vlan")) == vidStr }); sec != nil {
		return sec.Name
	}
	return defRef
}
func buildBridgeVLANCommands(state *parsedState, req SaveSegmentRequest, existing *Segment, enableFiltering bool) ([]string, string, error) {
	var cmds []string
	vid, l3Dev := req.VLANID, fmt.Sprintf("br-lan.%d", req.VLANID)
	if enableFiltering {
		for i, devSec := range state.NetUCI.ByType("device") {
			if devSec.Opt("name") == "br-lan" && devSec.Opt("type") == "bridge" {
				cmds = append(cmds, fmt.Sprintf("set network.@device[%d].vlan_filtering='1'", i))
				break
			}
		}
	}
	cmds = append(cmds, buildPrimaryLANBridgeVLANCommands(state, collectOccupiedAccessPorts(state.Segments, req.ID, req.Ports))...)
	bvRef := "singctl_bv_" + req.ID
	if existing != nil {
		bvRef = findVLANRef(state.NetUCI, "bridge-vlan", bvRef, existing.VLANID)
	}
	cmds = append(cmds, uciSetCmds("network", bvRef, "bridge-vlan", "device", "br-lan", "vlan", strconv.Itoa(vid), "local", "1")...)
	cmds = append(cmds, "delete network."+bvRef+".ports")
	for _, pName := range slices.Sorted(maps.Keys(req.Ports)) {
		if suffix, ok := map[string]string{PortModeAccess: ":u*", PortModeTrunk: ":t"}[req.Ports[pName]]; ok {
			cmds = append(cmds, fmt.Sprintf("add_list network.%s.ports=%s", bvRef, quoteUCI(pName+suffix)))
		}
	}
	cmds = append(cmds, buildStaticInterfaceCommands(req, l3Dev)...)
	if req.Wireless != nil && req.Wireless.Enabled {
		cmds = append(cmds, fmt.Sprintf("set network.%s.type='bridge'", req.ID))
	}
	ip6Cmd := fmt.Sprintf("delete network.%s.ip6assign", req.ID)
	if req.IPv6Mode == IPv6Relay || req.IPv6Mode == IPv6Server {
		ip6Cmd = fmt.Sprintf("set network.%s.ip6assign='64'", req.ID)
	}
	return append(cmds, ip6Cmd), l3Dev, nil
}
func buildDeleteBridgeVLANCommands(state *parsedState, seg Segment) ([]string, error) {
	cmds := []string{"delete network." + seg.ID}
	if bv := state.NetUCI.FindByType("bridge-vlan", func(s *UCISection) bool {
		return s.Opt("vlan") == strconv.Itoa(seg.VLANID) || s.Name == "singctl_bv_"+seg.ID
	}); bv != nil {
		cmds = append(cmds, "delete network."+bv.Name)
	}
	if lanSec := state.NetUCI.ByName("lan"); lanSec != nil && lanSec.Opt("device") == "br-lan.1" {
		cmds = append(cmds, buildPrimaryLANBridgeVLANCommands(state, collectOccupiedAccessPorts(state.Segments, seg.ID, nil))...)
	}
	return cmds, nil
}
func (d *SwconfigDriver) ParseTopology(state *parsedState, _ func(dev string) (bool, int)) ([]PortInfo, map[string]map[string]string, map[string]int) {
	state.SwitchName = "switch0"
	if sws := state.NetUCI.ByType("switch"); len(sws) > 0 && sws[0].Opt("name") != "" {
		state.SwitchName = sws[0].Opt("name")
	}
	taggedFreq, allPortNums, svByVID := make(map[string]int), make(map[string]bool), make(map[int][]string)
	for _, sv := range state.NetUCI.ByType("switch_vlan") {
		vid, err := strconv.Atoi(strings.TrimSpace(cmp.Or(sv.Opt("vid"), sv.Opt("vlan"))))
		if err != nil || vid <= 0 {
			continue
		}
		tokens := strings.Fields(sv.Opt("ports"))
		svByVID[vid] = tokens
		for _, tok := range tokens {
			if strings.HasSuffix(tok, "t") {
				taggedFreq[tok]++
			} else {
				allPortNums[tok] = true
			}
		}
	}
	cpuPort, bestFreq := "5t", 0
	for tok, freq := range taggedFreq {
		if freq > bestFreq {
			bestFreq, cpuPort = freq, tok
		}
	}
	state.CPUPort = cpuPort
	cpuNum, wanVID := strings.TrimSuffix(cpuPort, "t"), 2
	if wanSec := state.NetUCI.ByName("wan"); wanSec != nil {
		wanVID = cmp.Or(parseDotVID(wanSec.Opt("device")), wanVID)
	}
	wanPortNum := ""
	for _, tok := range svByVID[wanVID] {
		if !strings.HasSuffix(tok, "t") && tok != cpuNum {
			wanPortNum = tok
			break
		}
	}
	state.WANPortNum = wanPortNum
	var portNums []int
	for numStr := range allPortNums {
		if numStr != cpuNum {
			if n, err := strconv.Atoi(numStr); err == nil {
				portNums = append(portNums, n)
			}
		}
	}
	slices.Sort(portNums)
	ports, portNumToName := []PortInfo{}, make(map[string]string)
	if wanPortNum != "" {
		portNumToName[wanPortNum] = "wan"
		ports = append(ports, PortInfo{Name: "wan", Label: "WAN (Port " + wanPortNum + ")", SwitchPort: wanPortNum, IsWAN: true, LinkUp: state.WANIP != ""})
	}
	wanNumInt, _ := strconv.Atoi(wanPortNum)
	for lanIdx, n := range portNums {
		numStr := strconv.Itoa(n)
		if numStr == wanPortNum {
			continue
		}
		idx := lanIdx + 1
		if wanPortNum != "" && n > wanNumInt {
			idx = lanIdx
		}
		pName := fmt.Sprintf("lan%d", idx)
		portNumToName[numStr] = pName
		ports = append(ports, PortInfo{Name: pName, Label: fmt.Sprintf("LAN%d (Port %s)", idx, numStr), SwitchPort: numStr, LinkUp: true})
	}
	bridgeToVID := make(map[string]int)
	for _, devSec := range state.NetUCI.ByType("device") {
		if devSec.Opt("type") == "bridge" {
			for _, p := range devSec.List("ports") {
				if v := parseDotVID(p); v > 0 {
					bridgeToVID[devSec.Opt("name")] = v
					break
				}
			}
		}
	}
	segPorts, segVLANs := make(map[string]map[string]string), make(map[string]int)
	for _, sec := range state.NetUCI.ByType("interface") {
		if !isManagedStaticInterface(sec) {
			continue
		}
		dev := sec.Opt("device")
		vid := cmp.Or(bridgeToVID[dev], parseDotVID(dev))
		if vid == 0 && sec.Name == "lan" {
			vid = 1
		}
		segVLANs[sec.Name] = vid
		pm := make(map[string]string)
		for _, tok := range svByVID[vid] {
			isTagged, num := strings.HasSuffix(tok, "t"), strings.TrimSuffix(tok, "t")
			if pName, ok := portNumToName[num]; ok && num != cpuNum && num != wanPortNum {
				pm[pName] = PortModeAccess
				if isTagged {
					pm[pName] = PortModeTrunk
				}
			}
		}
		segPorts[sec.Name] = pm
	}
	assignSegmentPortsToInfo(ports, segPorts, true)
	return ports, segPorts, segVLANs
}
func (d *SwconfigDriver) BuildNetworkCommands(state *parsedState, req SaveSegmentRequest, existing *Segment) ([]string, string, error) {
	vid, switchName, cpuPort := req.VLANID, cmp.Or(state.SwitchName, "switch0"), cmp.Or(state.CPUPort, "5t")
	portNameToNum := make(map[string]string, len(state.Ports))
	for _, p := range state.Ports {
		if p.SwitchPort != "" {
			portNameToNum[p.Name] = p.SwitchPort
		}
	}
	portTokens, movedAccessNums := []string{cpuPort}, make(map[string]bool)
	for _, pName := range slices.Sorted(maps.Keys(req.Ports)) {
		if num := portNameToNum[pName]; num != "" {
			switch req.Ports[pName] {
			case PortModeAccess:
				portTokens, movedAccessNums[num] = append(portTokens, num), true
			case PortModeTrunk:
				portTokens = append(portTokens, num+"t")
			}
		}
	}
	svRef := "singctl_sv_" + req.ID
	if existing != nil {
		svRef = findVLANRef(state.NetUCI, "switch_vlan", svRef, existing.VLANID)
	}
	cmds := uciSetCmds("network", svRef, "switch_vlan", "device", switchName, "vlan", strconv.Itoa(vid), "vid", strconv.Itoa(vid), "ports", strings.Join(portTokens, " "))
	if len(movedAccessNums) > 0 {
		if sv := state.NetUCI.FindByType("switch_vlan", func(s *UCISection) bool { return cmp.Or(s.Opt("vid"), s.Opt("vlan")) == "1" }); sv != nil {
			var kept []string
			for _, tok := range strings.Fields(sv.Opt("ports")) {
				if strings.HasSuffix(tok, "t") || !movedAccessNums[tok] {
					kept = append(kept, tok)
				}
			}
			cmds = append(cmds, fmt.Sprintf("set network.%s.ports=%s", sv.Name, quoteUCI(strings.Join(kept, " "))))
		}
	}
	bridgeName := fmt.Sprintf("br-v%d", vid)
	if existing != nil && existing.Device != "" && !strings.Contains(existing.Device, ".") {
		bridgeName = existing.Device
	}
	managedDevRef := "singctl_br_" + req.ID
	devRef, hasDupManaged := managedDevRef, false
	for _, devSec := range state.NetUCI.ByType("device") {
		if devSec.Opt("type") == "bridge" && devSec.Opt("name") == bridgeName {
			if devSec.Name == managedDevRef {
				hasDupManaged = true
				continue
			}
			devRef = devSec.Name
			break
		}
	}
	cmds = append(cmds, uciSetCmds("network", devRef, "device", "type", "bridge", "name", bridgeName)...)
	cmds = append(cmds, "delete network."+devRef+".ports", fmt.Sprintf("add_list network.%s.ports=%s", devRef, quoteUCI(fmt.Sprintf("eth0.%d", vid))))
	if req.IPv6Mode == IPv6Off || req.IPv6Mode == "" {
		cmds = append(cmds, fmt.Sprintf("set network.%s.ipv6='0'", devRef))
	}
	if devRef != managedDevRef && (hasDupManaged || state.NetUCI.ByName(managedDevRef) != nil) {
		cmds = append(cmds, "delete network."+managedDevRef)
	}
	cmds = append(cmds, buildStaticInterfaceCommands(req, bridgeName)...)
	if curIface := state.NetUCI.ByName(req.ID); curIface != nil && curIface.Opt("type") != "" {
		cmds = append(cmds, fmt.Sprintf("delete network.%s.type", req.ID))
	}
	return cmds, bridgeName, nil
}
func (d *SwconfigDriver) BuildDeleteNetworkCommands(state *parsedState, seg Segment) ([]string, error) {
	cmds := []string{"delete network." + seg.ID, "delete network.singctl_br_" + seg.ID}
	if sv := state.NetUCI.FindByType("switch_vlan", func(s *UCISection) bool {
		return cmp.Or(s.Opt("vid"), s.Opt("vlan")) == strconv.Itoa(seg.VLANID) || s.Name == "singctl_sv_"+seg.ID
	}); sv != nil {
		cmds = append(cmds, "delete network."+sv.Name)
	}
	return cmds, nil
}
