// 文件职责：负责宿主 IPv6 就绪状态探测（ProbeIPv6Status）及 OpenWrt LAN RA/DHCPv6/dnsmasq 与防火墙豁免的幂等同步与还原。
package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/platform/rtnl"
)

const defaultIPv6BackupPath, lanIPv6NFTComment, proxyTableIPv6Throw = "/etc/singctl/ipv6-uci-backup.json", "singctl-lan-v6", "fd7a:115c:a1e0::/48"

var (
	defaultThrowIPv6CIDRs     = []string{"::1/128", "fc00::/7", "fe80::/10", proxyTableIPv6Throw}
	managedOpenWrtIPv6UCIKeys = []string{
		"network.lan.delegate", "network.lan.ip6assign",
		"dhcp.lan.ra", "dhcp.lan.dhcpv6", "dhcp.lan.ra_slaac", "dhcp.lan.ra_flags", "dhcp.lan.ra_dns", "dhcp.lan.dns_service", "dhcp.@dnsmasq[0].dnsforwardmax",
	}
)

type IPv6StatusInfo struct {
	Supported         bool     `json:"supported"`
	IsOpenWrt         bool     `json:"isOpenWrt"`
	KernelEnabled     bool     `json:"kernelEnabled"`
	ForwardingEnabled bool     `json:"forwardingEnabled"`
	WANHasGUA         bool     `json:"wanHasGua"`
	HasPublicIPv6     bool     `json:"hasPublicIpv6"`
	WANHasDefaultV6   bool     `json:"wanHasDefaultV6"`
	PDPrefix          string   `json:"pdPrefix,omitempty"`
	LANGUA            string   `json:"lanGua,omitempty"`
	LANPrefixes       []string `json:"lanPrefixes,omitempty"`
	LANRAMode         string   `json:"lanRaMode,omitempty"`
	LANDHCPv6Mode     string   `json:"lanDhcpv6Mode,omitempty"`
	DnsmasqFilterAAAA string   `json:"dnsmasqFilterAaaa,omitempty"`
	DnsmasqForwardMax string   `json:"dnsmasqForwardMax,omitempty"`
	RADNSAnnounce     bool     `json:"raDnsAnnounce"`
	AutoConfigurable  bool     `json:"autoConfigurable"`
	Warnings          []string `json:"warnings,omitempty"`
}
type IPv6ApplyResult struct {
	Mode               string         `json:"mode"`
	OpenWrtAutoApplied bool           `json:"openwrtAutoApplied"`
	RestoredFromBackup bool           `json:"restoredFromBackup"`
	Actions            []string       `json:"actions,omitempty"`
	Status             IPv6StatusInfo `json:"status"`
}
type uciBackupValue struct {
	Set   bool   `json:"set"`
	Value string `json:"value,omitempty"`
}
type ipv6UCIBackup struct {
	Keys map[string]uciBackupValue `json:"keys"`
}

func (c *Controller) ipv6BackupPath() string {
	return cmp.Or(strings.TrimSpace(c.IPv6BackupPath), defaultIPv6BackupPath)
}
func (c *Controller) isOpenWrt() bool {
	if c.IsOpenWrt != nil {
		return c.IsOpenWrt()
	}
	return isOpenWrtSystem()
}
func (c *Controller) readUCIKey(ctx context.Context, key string) string {
	v, _ := uciGetTrimmed(ctx, c.runCmd, key)
	return v
}
func (c *Controller) reloadDnsmasq(ctx context.Context) {
	_, _ = c.runCmd(ctx, "/etc/init.d/dnsmasq", "reload")
	_, _ = c.runCmd(ctx, "killall", "-HUP", "dnsmasq")
}
func (c *Controller) reloadOpenWrtLANNetworkSafe(ctx context.Context, isRestoreOff bool) bool {
	mtk := false
	if c.HasProprietaryMTKWifi != nil {
		mtk = c.HasProprietaryMTKWifi()
	} else if st, err := os.Stat("/etc/wireless/mediatek"); err == nil && st.IsDir() {
		mtk = true
	}
	if mtk {
		if !isRestoreOff {
			_, _ = c.runCmd(ctx, "ubus", "call", "network.interface.lan", "renew")
		}
		return true
	}
	_, _ = c.runCmd(ctx, "ubus", "call", "network", "reload")
	return false
}
func ParseOpenWrtIfstatusPDPrefix(raw []byte) (string, int, bool) {
	var parsed struct {
		Up         bool `json:"up"`
		IPv6Prefix []struct {
			Address string `json:"address"`
			Mask    int    `json:"mask"`
		} `json:"ipv6-prefix"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return "", 0, false
	}
	for _, p := range parsed.IPv6Prefix {
		if addr, err := netip.ParseAddr(strings.TrimSpace(p.Address)); err == nil && p.Mask > 0 && p.Mask <= 128 {
			return netip.PrefixFrom(addr.Unmap(), p.Mask).Masked().String(), p.Mask, true
		}
	}
	return "", 0, false
}
func isPublicGlobalIPv6(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Is6() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast()
}
func isIgnoredV6Iface(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "tailscale") || strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "tun")
}
func probeInterfaceIPv6Summary(lanIface string) (wanHasGUA bool, lanGUA string, lanPrefixes []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, "", nil
	}
	lanIface = cmp.Or(lanIface, "br-lan")
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || isIgnoredV6Iface(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		isLAN := strings.EqualFold(ifc.Name, lanIface)
		for _, rawAddr := range addrs {
			ipNet, ok := rawAddr.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok || !isPublicGlobalIPv6(addr.Unmap()) {
				continue
			}
			addr = addr.Unmap()
			if isLAN {
				lanGUA = cmp.Or(lanGUA, addr.String())
				ones, bits := ipNet.Mask.Size()
				if bits != 128 || ones <= 0 || ones > 64 {
					ones = 64
				}
				if pfx := netip.PrefixFrom(addr, ones).Masked().String(); !slices.Contains(lanPrefixes, pfx) {
					lanPrefixes = append(lanPrefixes, pfx)
				}
			} else {
				wanHasGUA = true
			}
		}
	}
	return
}
func ProbeIPv6Status(ctx context.Context, gwCfg config.GatewayConfig, topo TopologyInfo) IPv6StatusInfo {
	return NewController().ProbeIPv6Status(ctx, gwCfg, topo)
}
func (c *Controller) ProbeIPv6Status(ctx context.Context, gwCfg config.GatewayConfig, topo TopologyInfo) IPv6StatusInfo {
	info := IPv6StatusInfo{Supported: runtime.GOOS == "linux", IsOpenWrt: c.isOpenWrt()}
	if runtime.GOOS != "linux" && c.Exec == nil {
		info.Warnings = append(info.Warnings, "当前非 Linux/OpenWrt 系统，仅配置路由级 IPv6 分流规则")
		return info
	}
	if c.IPv6KernelProbe != nil {
		info.KernelEnabled, info.ForwardingEnabled = c.IPv6KernelProbe()
	} else if c.Exec == nil {
		if raw, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
			info.KernelEnabled = strings.TrimSpace(string(raw)) == "0"
		}
		if raw, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding"); err == nil {
			info.ForwardingEnabled = strings.TrimSpace(string(raw)) == "1"
		}
	} else {
		info.KernelEnabled = true
	}
	if c.IPv6IfaceProbe != nil {
		info.WANHasGUA, info.LANGUA, info.LANPrefixes = c.IPv6IfaceProbe(topo.LANIface)
	} else {
		var addrs []rtnl.InterfaceAddr
		if rc := c.rtnlClient(); rc != nil {
			addrs, _ = rc.ListAddresses()
		}
		if len(addrs) > 0 {
			info.WANHasGUA, info.LANGUA, info.LANPrefixes = summarizeIPv6FromRTNL(addrs, topo.LANIface)
		} else if c.Exec == nil {
			info.WANHasGUA, info.LANGUA, info.LANPrefixes = probeInterfaceIPv6Summary(topo.LANIface)
		}
	}
	if rc := c.rtnlClient(); rc != nil {
		if _, ok, err := rc.GetDefaultRoute(6); err == nil {
			info.WANHasDefaultV6 = ok
		}
	} else if c.hasCommand("ip") {
		if out, err := c.runCmd(ctx, "ip", "-6", "route", "show", "default"); err == nil && strings.TrimSpace(string(out)) != "" {
			info.WANHasDefaultV6 = true
		}
	}
	if info.IsOpenWrt && c.hasCommand("uci") {
		info.AutoConfigurable = true
		for _, iface := range []string{"wan_6", "wan6"} {
			if out, err := c.runCmd(ctx, "ifstatus", iface); err == nil {
				if pfx, _, ok := ParseOpenWrtIfstatusPDPrefix(out); ok {
					info.PDPrefix, info.WANHasGUA = pfx, true
					break
				}
			}
		}
		info.LANRAMode, info.LANDHCPv6Mode = c.readUCIKey(ctx, "dhcp.lan.ra"), c.readUCIKey(ctx, "dhcp.lan.dhcpv6")
		info.DnsmasqFilterAAAA, info.DnsmasqForwardMax = c.readUCIKey(ctx, "dhcp.@dnsmasq[0].filter_aaaa"), c.readUCIKey(ctx, "dhcp.@dnsmasq[0].dnsforwardmax")
		raDNS, dnsSvc := c.readUCIKey(ctx, "dhcp.lan.ra_dns"), c.readUCIKey(ctx, "dhcp.lan.dns_service")
		info.RADNSAnnounce = (raDNS != "0" || dnsSvc != "0") && (info.LANRAMode == "server" || info.LANDHCPv6Mode == "server")
	}
	info.HasPublicIPv6 = info.WANHasGUA || info.PDPrefix != ""
	if gwCfg.IsSideRouter() && !info.HasPublicIPv6 {
		info.HasPublicIPv6 = info.LANGUA != "" || len(info.LANPrefixes) > 0
	}
	mode := gwCfg.EffectiveIPv6Mode()
	switch {
	case !info.KernelEnabled:
		info.Warnings = append(info.Warnings, "系统内核已禁用 IPv6 (net.ipv6.conf.all.disable_ipv6=1)")
	case gwCfg.IsSideRouter():
		msg := "旁路由 LAN 口未检测到公网 IPv6 地址或前缀；请确认上级主路由已开启 IPv6 并向旁路由下发 RA/DHCPv6"
		if info.HasPublicIPv6 {
			msg = "旁路由已通过 LAN 口从上级路由获取公网 IPv6；主路由若继续广播 IPv6 RA 可能绕过旁路由，因此 IPv6 透明代理保持关闭"
		}
		info.Warnings = append(info.Warnings, msg)
	case !info.HasPublicIPv6:
		info.Warnings = append(info.Warnings, "WAN 口暂未检测到公网 IPv6 地址或 PD 前缀，请检查光猫拨号/ISP IPv6 下发")
	case mode != config.GatewayIPv6Off && len(info.LANPrefixes) == 0 && info.AutoConfigurable:
		info.Warnings = append(info.Warnings, "WAN 已获取 IPv6，但 LAN 口尚无公网 IPv6 前缀（保存后将自动配置 OpenWrt RA/DHCPv6 下发）")
	}
	return info
}
func (c *Controller) saveOpenWrtIPv6Backup(ctx context.Context) error {
	path := c.ipv6BackupPath()
	snap, fileExists := readJSONFile[ipv6UCIBackup](path)
	if snap.Keys == nil {
		snap.Keys = make(map[string]uciBackupValue, len(managedOpenWrtIPv6UCIKeys))
	}
	dirty := !fileExists
	for _, key := range managedOpenWrtIPv6UCIKeys {
		if _, exists := snap.Keys[key]; !exists {
			dirty = true
			val, ok := uciGetTrimmed(ctx, c.runCmd, key)
			snap.Keys[key] = uciBackupValue{Set: ok, Value: val}
		}
	}
	if !dirty {
		return nil
	}
	return writeJSON0600(path, snap)
}
func (c *Controller) restoreOpenWrtIPv6Backup(ctx context.Context) (bool, bool) {
	path := c.ipv6BackupPath()
	snap, ok := readJSONFile[ipv6UCIBackup](path)
	if !ok || len(snap.Keys) == 0 {
		return false, false
	}
	networkDirty, dhcpDirty := false, false
	for _, key := range managedOpenWrtIPv6UCIKeys {
		orig, exists := snap.Keys[key]
		if !exists {
			continue
		}
		targetVal := strings.TrimSpace(orig.Value)
		if strings.HasPrefix(key, "network.") {
			curVal := c.readUCIKey(ctx, key)
			if ((!orig.Set || targetVal == "") && curVal == "") || (orig.Set && targetVal != "" && curVal == targetVal) {
				continue
			}
			networkDirty = true
		} else if strings.HasPrefix(key, "dhcp.") {
			dhcpDirty = true
		}
		if !orig.Set || targetVal == "" {
			_, _ = c.runCmd(ctx, "uci", "-q", "delete", key)
		} else if key == "dhcp.lan.ra_flags" {
			_, _ = c.runCmd(ctx, "uci", "-q", "delete", key)
			for flag := range strings.FieldsSeq(orig.Value) {
				_, _ = c.runCmd(ctx, "uci", "add_list", key+"="+flag)
			}
		} else {
			_, _ = c.runCmd(ctx, "uci", "set", key+"="+orig.Value)
		}
	}
	skippedGlobalReload := false
	if networkDirty {
		_, _ = c.runCmd(ctx, "uci", "commit", "network")
		skippedGlobalReload = c.reloadOpenWrtLANNetworkSafe(ctx, true)
	}
	if dhcpDirty {
		_, _ = c.runCmd(ctx, "uci", "commit", "dhcp")
		_, _ = c.runCmd(ctx, "/etc/init.d/odhcpd", "reload")
		c.reloadDnsmasq(ctx)
	}
	_ = os.Remove(path)
	return true, skippedGlobalReload
}
func (c *Controller) SyncIPv6Host(ctx context.Context, gwCfg config.GatewayConfig) (*IPv6ApplyResult, error) {
	mode := gwCfg.EffectiveIPv6Mode()
	if gwCfg.IsSideRouter() && mode != config.GatewayIPv6Off {
		return nil, fmt.Errorf("旁路由模式不支持自动配置与开启 IPv6 透明代理（主路由会广播 IPv6 网关导致流量绕过）")
	}
	topo := c.probeTopology()
	res := &IPv6ApplyResult{Mode: mode}
	if runtime.GOOS != "linux" && c.Exec == nil {
		res.Status = c.ProbeIPv6Status(ctx, gwCfg, topo)
		return res, nil
	}
	isOpenWrtHost := c.isOpenWrt()
	if mode == config.GatewayIPv6Off {
		if isOpenWrtHost {
			_ = runUCISetAndCommit(ctx, c.runCmd, "dhcp", "dhcp.@dnsmasq[0].filter_aaaa=1")
			c.reloadDnsmasq(ctx)
			res.Actions = append(res.Actions, "已恢复 dnsmasq filter_aaaa=1")
			if restored, skippedGlobal := c.restoreOpenWrtIPv6Backup(ctx); restored {
				res.RestoredFromBackup = true
				res.Actions = append(res.Actions, "已按安全备份还原 OpenWrt LAN IPv6 配置")
				if skippedGlobal {
					res.Actions = append(res.Actions, "检测到 MediaTek 闭源无线驱动，已跳过全局 network reload 以防无线与网桥断流")
				}
			}
		}
		res.Status = c.ProbeIPv6Status(ctx, gwCfg, topo)
		return res, nil
	}
	if _, err := c.runCmd(ctx, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1"); err == nil {
		res.Actions = append(res.Actions, "已确认开启内核 net.ipv6.conf.all.forwarding=1")
	}
	if isOpenWrtHost {
		if err := c.saveOpenWrtIPv6Backup(ctx); err != nil {
			logger.Warn("备份 OpenWrt 原有 IPv6 UCI 配置失败: %v", err)
		}
		networkDirty := false
		for _, spec := range []struct {
			key, val string
			missing  bool
		}{
			{"network.lan.delegate", "1", c.readUCIKey(ctx, "network.lan.delegate") != "1"},
			{"network.lan.ip6assign", "64", func() bool { v := c.readUCIKey(ctx, "network.lan.ip6assign"); return v == "" || v == "0" }()},
		} {
			if spec.missing {
				_, _ = c.runCmd(ctx, "uci", "set", spec.key+"="+spec.val)
				networkDirty = true
			}
		}
		for _, args := range [][]string{
			{"set", "dhcp.lan.ra=server"}, {"set", "dhcp.lan.dhcpv6=server"}, {"set", "dhcp.lan.ra_slaac=1"},
			{"-q", "delete", "dhcp.lan.ra_flags"}, {"add_list", "dhcp.lan.ra_flags=managed-config"}, {"add_list", "dhcp.lan.ra_flags=other-config"},
			{"set", "dhcp.lan.ra_dns=0"}, {"set", "dhcp.lan.dns_service=0"}, {"set", "dhcp.@dnsmasq[0].filter_aaaa=0"}, {"set", "dhcp.@dnsmasq[0].dnsforwardmax=1024"}, {"commit", "dhcp"},
		} {
			_, _ = c.runCmd(ctx, "uci", args...)
		}
		if networkDirty {
			_, _ = c.runCmd(ctx, "uci", "commit", "network")
			if c.reloadOpenWrtLANNetworkSafe(ctx, false) {
				res.Actions = append(res.Actions, "检测到 MediaTek 闭源无线驱动，已使用轻量 lan renew 替代全局 network reload 以防无线断流")
			}
		}
		for i := 0; c.Exec == nil && i < 6; i++ {
			if _, _, pfxs := probeInterfaceIPv6Summary(topo.LANIface); len(pfxs) > 0 {
				break
			}
			select {
			case <-ctx.Done():
				i = 6
			case <-time.After(400 * time.Millisecond):
			}
		}
		_, _ = c.runCmd(ctx, "/etc/init.d/odhcpd", "enable")
		if _, rErr := c.runCmd(ctx, "/etc/init.d/odhcpd", "reload"); rErr != nil {
			_, _ = c.runCmd(ctx, "/etc/init.d/odhcpd", "restart")
		}
		c.reloadDnsmasq(ctx)
		res.OpenWrtAutoApplied = true
		res.Actions = append(res.Actions, "已自动配置 OpenWrt LAN IPv6 前缀分配 (关闭 IPv6 RDNSS 仅经 IPv4 DNS 防泄漏)、放行 dnsmasq AAAA 并提升并发上限至 1024")
	}
	status := c.ProbeIPv6Status(ctx, gwCfg, topo)
	c.ensureFamilyProxyTableThrowRoutes(ctx, 6, defaultThrowIPv6CIDRs, status.LANPrefixes)
	c.syncNFTLocalIPv6Exemptions(ctx, status.LANPrefixes)
	if len(status.LANPrefixes) > 0 {
		res.Actions = append(res.Actions, fmt.Sprintf("已热同步 LAN IPv6 前缀 (%s) 至透明代理内网豁免与路由逃生表", strings.Join(status.LANPrefixes, ", ")))
	}
	res.Status = status
	return res, nil
}
func summarizeIPv6FromRTNL(addrs []rtnl.InterfaceAddr, lanIface string) (wanHasGUA bool, lanGUA string, lanPrefixes []string) {
	lanIface = cmp.Or(lanIface, "br-lan")
	for _, p := range rtnl.ExtractLANIPv6Prefixes(addrs, lanIface) {
		lanPrefixes = append(lanPrefixes, p.String())
	}
	for _, a := range addrs {
		if !a.IsUp || a.IsLoop || isIgnoredV6Iface(a.IfName) {
			continue
		}
		if addr := a.Prefix.Addr().Unmap(); isPublicGlobalIPv6(addr) {
			if strings.EqualFold(a.IfName, lanIface) {
				lanGUA = cmp.Or(lanGUA, addr.String())
			} else {
				wanHasGUA = true
			}
		}
	}
	return
}
func (c *Controller) syncNFTLocalIPv6Exemptions(ctx context.Context, lanPrefixes []string) {
	if !c.hasCommand("nft") || func() bool { _, err := c.runCmd(ctx, "nft", "list", "table", "inet", "sing-box"); return err != nil }() {
		return
	}
	elems := append([]string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}, lanPrefixes...)
	if _, err := c.runCmd(ctx, "nft", "list", "set", "inet", "sing-box", "LOCAL_IPV6_SET"); err == nil {
		_, _ = c.runCmd(ctx, "nft", "flush", "set", "inet", "sing-box", "LOCAL_IPV6_SET")
		_, _ = c.runCmd(ctx, "nft", "add", "element", "inet", "sing-box", "LOCAL_IPV6_SET", "{ "+strings.Join(elems, ", ")+" }")
		return
	}
	for _, chain := range []string{"prerouting", "output"} {
		out, err := c.runCmd(ctx, "nft", "-a", "list", "chain", "inet", "sing-box", chain)
		if err != nil {
			continue
		}
		for _, h := range parseCommentedNFTHandles(string(out), lanIPv6NFTComment) {
			_, _ = c.runCmd(ctx, "nft", "delete", "rule", "inet", "sing-box", chain, "handle", h)
		}
		catchAllHandle := ""
		for line := range strings.SplitSeq(string(out), "\n") {
			t := strings.TrimSpace(line)
			if strings.Contains(t, lanIPv6NFTComment) {
				continue
			}
			isFinal := (chain == "prerouting" && strings.Contains(t, "meta l4proto { tcp, udp } tproxy to") && !strings.Contains(t, "th dport") && !strings.Contains(t, "iifname \"lo\"")) || (chain == "output" && strings.Contains(t, "meta l4proto { tcp, udp } meta mark set") && !strings.Contains(t, "th dport"))
			if handles := parseCommentedNFTHandles(t, ""); isFinal && len(handles) > 0 {
				catchAllHandle = handles[0]
			}
		}
		if catchAllHandle != "" {
			for _, pfx := range lanPrefixes {
				_, _ = c.runCmd(ctx, "nft", "insert", "rule", "inet", "sing-box", chain, "position", catchAllHandle, "ip6", "daddr", pfx, "accept", "comment", "\""+lanIPv6NFTComment+"\"")
			}
		}
	}
}
