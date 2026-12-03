// 文件职责：提供跨拓扑 Tailscale 本机内网/VLAN/下级静态路由网段自动发现、设备画像归类及在线无断流子网同步。
package tailscale

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"singctl/internal/config"
)

const LocalNetPrimaryLAN, LocalNetVLAN, LocalNetDownstreamSubnet, LocalNetCustom = "primary_lan", "vlan", "downstream_subnet", "custom"

type VLANHint struct {
	ID, DisplayName, CIDR, SSID string
	VLANID, OnlineClients       int
	IsPrimaryLAN                bool
}
type LocalDevice struct {
	IP           string `json:"ip"`
	Name         string `json:"name"`
	MAC          string `json:"mac,omitempty"`
	Online       bool   `json:"online"`
	StaticLease  bool   `json:"staticLease"`
	IsDownstream bool   `json:"isDownstream,omitempty"`
}
type LocalNetwork struct {
	CIDR             string        `json:"cidr"`
	Kind             string        `json:"kind"`
	Label            string        `json:"label"`
	Interface        string        `json:"interface,omitempty"`
	ViaGateway       string        `json:"viaGateway,omitempty"`
	SSID             string        `json:"ssid,omitempty"`
	VLANID           int           `json:"vlanId,omitempty"`
	OnlineClients    int           `json:"onlineClients,omitempty"`
	Selected         bool          `json:"selected"`
	Approved         bool          `json:"approved"`
	ACLStatus        string        `json:"aclStatus,omitempty"`
	ACLMatchedRanges []string      `json:"aclMatchedRanges,omitempty"`
	Scope            string        `json:"scope,omitempty"`
	SelectedDevices  []string      `json:"selectedDevices,omitempty"`
	Devices          []LocalDevice `json:"devices,omitempty"`
	NATHint          string        `json:"natHint,omitempty"`
}
type DiscoverOptions struct {
	PrimaryLANCIDR, ConfiguredSubnets, LiveAdvertisedSubnets string
	ExplicitEmptySubnets                                     bool
	SelfLANIP                                                string
	LocalRules                                               []config.TailscaleLocalSubnetRule
	DeviceNicknames                                          map[string]string
	VLANHints                                                []VLANHint
	RouteOutput, LeaseText, NeighText, ConntrackText         string
	StaticHostIPs                                            map[string]bool
}
type SyncLiveMeshOptions struct {
	BinPath, SubnetsCSV                       string
	AcceptRoutes, SNATSubnetRoutes, IsOpenWrt bool
	AdvertiseExitNode                         *bool
	Runner                                    CmdRunner
}

func DiscoverLocalNetworks(ctx context.Context, opts DiscoverOptions) []LocalNetwork {
	selectedSource := cmp.Or(strings.TrimSpace(opts.ConfiguredSubnets), strings.TrimSpace(opts.LiveAdvertisedSubnets))
	selectedSet, selectedOrder := parseSubnetSelection(selectedSource)
	approvedSet, _ := parseSubnetSelection(opts.LiveAdvertisedSubnets)
	defaultPrimaryIfEmpty, ruleByCIDR := selectedSource == "" && !opts.ExplicitEmptySubnets, buildLocalRuleMap(opts.LocalRules)
	hintByCIDR, vlanNonPrimary, primaryHint := make(map[string]VLANHint, len(opts.VLANHints)), []VLANHint(nil), (*VLANHint)(nil)
	for _, h := range opts.VLANHints {
		c, ok := normalizePrivateCIDR(h.CIDR, true)
		if !ok {
			continue
		}
		h.CIDR, hintByCIDR[c] = c, h
		if h.IsPrimaryLAN && primaryHint == nil {
			hCopy := h
			primaryHint = &hCopy
		} else {
			vlanNonPrimary = append(vlanNonPrimary, h)
		}
	}
	var result []LocalNetwork
	idxByCIDR := make(map[string]int)
	addOrMerge := func(entry LocalNetwork) {
		if entry.CIDR == "" {
			return
		}
		if idx, exists := idxByCIDR[entry.CIDR]; exists {
			cur := &result[idx]
			cur.Interface, cur.ViaGateway = cmp.Or(cur.Interface, entry.Interface), cmp.Or(cur.ViaGateway, entry.ViaGateway)
			if cur.NATHint == "" && cur.ViaGateway == entry.ViaGateway {
				cur.NATHint = entry.NATHint
			}
			cur.SSID, cur.VLANID, cur.OnlineClients = cmp.Or(cur.SSID, entry.SSID), cmp.Or(cur.VLANID, entry.VLANID), cmp.Or(cur.OnlineClients, entry.OnlineClients)
			cur.Approved = cur.Approved || approvedSet[entry.CIDR]
			return
		}
		entry.Selected, entry.Approved, entry.Scope = selectedSet[entry.CIDR] || (entry.Kind == LocalNetPrimaryLAN && defaultPrimaryIfEmpty), approvedSet[entry.CIDR], config.TailscaleScopeAll
		if rule, ok := ruleByCIDR[entry.CIDR]; ok {
			if normScope, valid := config.NormalizeTailscaleSubnetScope(rule.Scope); valid {
				entry.Scope = normScope
			}
			entry.SelectedDevices = parseNormalizedDevices(rule.Devices)
		}
		idxByCIDR[entry.CIDR], result = len(result), append(result, entry)
	}
	primaryCIDR, hasPrimary := normalizePrivateCIDR(opts.PrimaryLANCIDR, false)
	if !hasPrimary && primaryHint != nil {
		primaryCIDR, hasPrimary = primaryHint.CIDR, true
	}
	if hasPrimary {
		item := LocalNetwork{CIDR: primaryCIDR, Kind: LocalNetPrimaryLAN, Label: "本机主网段 (LAN)"}
		if h, ok := hintByCIDR[primaryCIDR]; ok {
			item.Label, item.SSID, item.VLANID, item.OnlineClients = cmp.Or(strings.TrimSpace(h.DisplayName), item.Label), strings.TrimSpace(h.SSID), h.VLANID, h.OnlineClients
		} else if primaryHint != nil && primaryHint.CIDR == primaryCIDR {
			item.Label, item.SSID, item.VLANID, item.OnlineClients = cmp.Or(strings.TrimSpace(primaryHint.DisplayName), item.Label), strings.TrimSpace(primaryHint.SSID), primaryHint.VLANID, primaryHint.OnlineClients
		}
		addOrMerge(item)
	}
	for _, vh := range vlanNonPrimary {
		addOrMerge(LocalNetwork{CIDR: vh.CIDR, Kind: LocalNetVLAN, Label: cmp.Or(strings.TrimSpace(vh.DisplayName), fmt.Sprintf("VLAN %d", vh.VLANID), "VLAN 分段"), SSID: strings.TrimSpace(vh.SSID), VLANID: vh.VLANID, OnlineClients: vh.OnlineClients})
	}
	routeText := strings.TrimSpace(opts.RouteOutput)
	if routeText == "" && runtime.GOOS == "linux" {
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if out, err := exec.CommandContext(rCtx, "ip", "-o", "-4", "route", "show", "table", "main").Output(); err == nil {
			routeText = string(out)
		}
		cancel()
	}
	for _, rn := range parseMainTableLocalRoutes(routeText, hasPrimary || len(idxByCIDR) > 0) {
		addOrMerge(rn)
	}
	for _, customCIDR := range selectedOrder {
		if _, exists := idxByCIDR[customCIDR]; !exists {
			addOrMerge(LocalNetwork{CIDR: customCIDR, Kind: LocalNetCustom, Label: "手动通告网段", Selected: true})
		}
	}
	populateNetworkDevices(ctx, result, opts)
	return result
}
func SyncLiveTailscaleMesh(ctx context.Context, opts SyncLiveMeshOptions) error {
	bin, subnets := cmp.Or(strings.TrimSpace(opts.BinPath), FindInstalledTailscaleBin(), "tailscale"), strings.TrimSpace(opts.SubnetsCSV)
	args := []string{"set", "--advertise-routes=" + subnets, fmt.Sprintf("--accept-routes=%t", opts.AcceptRoutes)}
	if subnets != "" {
		args = append(args, fmt.Sprintf("--snat-subnet-routes=%t", opts.SNATSubnetRoutes))
	}
	if opts.IsOpenWrt {
		args = append(args, "--netfilter-mode=off")
	}
	if opts.AdvertiseExitNode != nil {
		args = append(args, fmt.Sprintf("--advertise-exit-node=%t", *opts.AdvertiseExitNode))
	}
	if out, err := runCmd(opts.Runner, ctx, "", bin, args...); err != nil {
		return fmt.Errorf("tailscale set 同步组网路由失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
func parseSubnetSelection(rawCSV string) (map[string]bool, []string) {
	selected, order := make(map[string]bool), []string(nil)
	for part := range strings.SplitSeq(rawCSV, ",") {
		if p := strings.TrimSpace(part); p != "" && p != "0.0.0.0/0" && p != "::/0" {
			if pfx, err := netip.ParsePrefix(p); err == nil {
				if norm := netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked().String(); !selected[norm] {
					selected[norm], order = true, append(order, norm)
				}
			}
		}
	}
	return selected, order
}
func normalizePrivateCIDR(raw string, allow16 bool) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.Contains(s, "/") {
		return "", false
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil || !pfx.Addr().Unmap().Is4() {
		return "", false
	}
	pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked()
	if pfx.Bits() < 16 || pfx.Bits() > 30 || !isRFC1918V4(pfx.Addr()) {
		return "", false
	}
	if !allow16 {
		b := pfx.Addr().As4()
		if (b[0] == 10 && pfx.Bits() <= 8) || (b[0] == 172 && b[1] == 16 && pfx.Bits() <= 12) || (b[0] == 192 && b[1] == 168 && b[2] == 0 && pfx.Bits() <= 16) {
			return "", false
		}
	}
	return pfx.String(), true
}
func isRFC1918V4(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	b := addr.As4()
	return b[0] == 10 || (b[0] == 172 && b[1]&0xf0 == 16) || (b[0] == 192 && b[1] == 168)
}
func isExcludedRouteDev(dev string) bool {
	d := strings.ToLower(strings.TrimSpace(dev))
	return d == "" || d == "lo" || slices.ContainsFunc([]string{"tailscale", "tun", "tap", "utun", "wg", "docker", "veth", "ppp", "wan", "cni", "flannel", "podman"}, func(p string) bool { return strings.HasPrefix(d, p) })
}
func parseMainTableLocalRoutes(routeText string, hasPrimaryOrVLAN bool) []LocalNetwork {
	var out []LocalNetwork
	for line := range strings.SplitSeq(routeText, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 || fields[0] == "default" {
			continue
		}
		var dev, via, scope string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				dev = fields[i+1]
			case "via":
				via = fields[i+1]
			case "scope":
				scope = fields[i+1]
			}
		}
		if isExcludedRouteDev(dev) {
			continue
		}
		cidr, ok := normalizePrivateCIDR(fields[0], via == "" && scope == "link")
		if !ok {
			continue
		}
		if via != "" {
			if gwAddr, err := netip.ParseAddr(via); err == nil && isRFC1918V4(gwAddr.Unmap()) {
				gw := gwAddr.Unmap().String()
				out = append(out, LocalNetwork{CIDR: cidr, Kind: LocalNetDownstreamSubnet, Label: "下级路由子网", Interface: dev, ViaGateway: gw, NATHint: fmt.Sprintf("经下级路由 %s 转发（请确认下级路由未对内网做二次 NAT 隔离）", gw)})
			}
			continue
		}
		if (strings.HasPrefix(strings.ToLower(dev), "docker") || (strings.HasPrefix(strings.ToLower(dev), "br-") && dev != "br-lan")) && strings.HasPrefix(cidr, "172.") {
			continue
		}
		kind, label := LocalNetVLAN, fmt.Sprintf("接口直连网段 (%s)", cmp.Or(dev, "lan"))
		if !hasPrimaryOrVLAN && len(out) == 0 {
			kind, label = LocalNetPrimaryLAN, "本机主网段 (LAN)"
		}
		out = append(out, LocalNetwork{CIDR: cidr, Kind: kind, Label: label, Interface: dev})
	}
	return out
}
func populateNetworkDevices(ctx context.Context, nets []LocalNetwork, opts DiscoverOptions) {
	leaseText, neighText, staticHosts, conntrackText := opts.LeaseText, opts.NeighText, opts.StaticHostIPs, opts.ConntrackText
	if runtime.GOOS == "linux" {
		if leaseText == "" {
			for _, p := range []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/var/lib/dhcp/dhcpd.leases"} {
				if b, err := os.ReadFile(p); err == nil {
					leaseText = string(b)
					break
				}
			}
		}
		if neighText == "" {
			nCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if out, err := exec.CommandContext(nCtx, "ip", "-4", "neigh", "show").Output(); err == nil {
				neighText = string(out)
			}
			cancel()
		}
		if staticHosts == nil {
			staticHosts = parseUCIStaticHostIPs("/etc/config/dhcp")
		}
		if conntrackText == "" && slices.ContainsFunc(nets, func(n LocalNetwork) bool { return n.Kind == LocalNetDownstreamSubnet }) {
			if f, err := os.Open("/proc/net/nf_conntrack"); err == nil {
				b, _ := io.ReadAll(io.LimitReader(f, 256*1024))
				f.Close()
				conntrackText = string(b)
			}
		}
	}
	type rawDev struct {
		mac, hostname       string
		online, staticLease bool
	}
	devByIP := make(map[string]*rawDev)
	ensureDev := func(ipStr string) *rawDev {
		if d := devByIP[ipStr]; d != nil {
			return d
		}
		d := &rawDev{}
		devByIP[ipStr] = d
		return d
	}
	for line := range strings.SplitSeq(leaseText, "\n") {
		if fields := strings.Fields(strings.TrimSpace(line)); len(fields) >= 4 {
			if addr, err := netip.ParseAddr(fields[2]); err == nil && addr.Unmap().Is4() {
				ipStr := addr.Unmap().String()
				d := ensureDev(ipStr)
				if d.mac == "" && fields[1] != "*" {
					d.mac = strings.ToLower(strings.TrimSpace(fields[1]))
				}
				if host := strings.TrimSpace(fields[3]); host != "*" && host != "" && d.hostname == "" {
					d.hostname = host
				}
				d.staticLease = d.staticLease || fields[0] == "0" || staticHosts[ipStr]
			}
		}
	}
	for line := range strings.SplitSeq(neighText, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || !addr.Unmap().Is4() {
			continue
		}
		mac := ""
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "lladdr" {
				mac = strings.ToLower(strings.TrimSpace(fields[i+1]))
			}
		}
		state := strings.ToUpper(fields[len(fields)-1])
		if mac == "" && (state == "FAILED" || state == "INCOMPLETE") {
			continue
		}
		ipStr := addr.Unmap().String()
		d := ensureDev(ipStr)
		d.mac, d.staticLease = cmp.Or(d.mac, mac), d.staticLease || staticHosts[ipStr]
		d.online = d.online || slices.Contains([]string{"REACHABLE", "DELAY", "PROBE", "PERMANENT", "STALE"}, state)
	}
	for ipStr := range staticHosts {
		if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Unmap().Is4() {
			ensureDev(addr.Unmap().String()).staticLease = true
		}
	}
	downstreamGWs, downstreamPrefixes := make(map[string]bool), []netip.Prefix(nil)
	for _, n := range nets {
		if n.ViaGateway != "" {
			downstreamGWs[n.ViaGateway] = true
		}
		if n.Kind == LocalNetDownstreamSubnet {
			if pfx, err := netip.ParsePrefix(n.CIDR); err == nil {
				downstreamPrefixes = append(downstreamPrefixes, pfx)
			}
		}
	}
	if len(downstreamPrefixes) > 0 && conntrackText != "" {
		for line := range strings.SplitSeq(conntrackText, "\n") {
			for tok := range strings.FieldsSeq(line) {
				if raw := strings.TrimPrefix(strings.TrimPrefix(tok, "src="), "dst="); raw != tok {
					if addr, err := netip.ParseAddr(raw); err == nil && addr.Unmap().Is4() && slices.ContainsFunc(downstreamPrefixes, func(pfx netip.Prefix) bool { return pfx.Contains(addr.Unmap()) }) {
						ensureDev(addr.Unmap().String()).online = true
					}
				}
			}
		}
	}
	selfIP := strings.TrimSpace(opts.SelfLANIP)
	for _, n := range nets {
		for _, selIP := range n.SelectedDevices {
			if selIP != "" && selIP != selfIP {
				ensureDev(selIP)
			}
		}
	}
	buckets, netPfxs := make([][]LocalDevice, len(nets)), make([]netip.Prefix, len(nets))
	for i, n := range nets {
		netPfxs[i], _ = netip.ParsePrefix(n.CIDR)
	}
	for ipStr, rd := range devByIP {
		addr, err := netip.ParseAddr(ipStr)
		if ipStr == selfIP || err != nil {
			continue
		}
		isDS, fallbackName := downstreamGWs[ipStr], "静态/未知设备"
		if isDS {
			fallbackName = "下级路由器"
		}
		item := LocalDevice{IP: ipStr, Name: cmp.Or(strings.TrimSpace(opts.DeviceNicknames[ipStr]), strings.TrimSpace(rd.hostname), fallbackName), MAC: rd.mac, Online: rd.online, StaticLease: rd.staticLease || (rd.mac != "" && rd.hostname == "") || staticHosts[ipStr], IsDownstream: isDS}
		for i, pfx := range netPfxs {
			if pfx.IsValid() && pfx.Contains(addr) {
				buckets[i] = append(buckets[i], item)
			}
		}
	}
	for i := range nets {
		slices.SortFunc(buckets[i], func(a, b LocalDevice) int {
			ap, _ := netip.ParseAddr(a.IP)
			bp, _ := netip.ParseAddr(b.IP)
			if a.IsDownstream != b.IsDownstream {
				if a.IsDownstream {
					return -1
				}
				return 1
			}
			if a.Online != b.Online {
				if a.Online {
					return -1
				}
				return 1
			}
			return cmp.Or(ap.Compare(bp), cmp.Compare(a.Name, b.Name))
		})
		nets[i].Devices = buckets[i]
	}
}
func parseUCIStaticHostIPs(dhcpPath string) map[string]bool {
	out := make(map[string]bool)
	raw, err := os.ReadFile(dhcpPath)
	if err != nil {
		return out
	}
	inHost := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "config ") {
			inHost = strings.HasPrefix(trimmed, "config host")
			continue
		}
		if inHost && strings.HasPrefix(trimmed, "option ip ") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "option ip ")), "'\"")
			if addr, err := netip.ParseAddr(val); err == nil && addr.Unmap().Is4() {
				out[addr.Unmap().String()] = true
			}
		}
	}
	return out
}
