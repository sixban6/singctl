// 文件职责：定义网关拓扑校验模型，并提供主路由旁路由托管协同与局域网拓扑探测能力。
package gateway

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/config"
	"singctl/internal/platform/rtnl"
)

const (
	ModeMain, ModeSide                             = "main", "side"
	SideRouterWebUIPort, SideRouterDNSPort         = 8090, 53
	LANDHCPModeSideDHCP, LANDHCPModeMainDHCPOption = "side_dhcp", "main_dhcp_option"
	LANDHCPModeMainLocal, LANDHCPModeUnknown       = "main_local", "unknown"
)

var (
	validIfaceNameRe     = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,32}$`)
	baseSidePrivateCIDRs = []string{"10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"}
)

type TopologyInfo struct {
	LANIP                 string `json:"lanIP"`
	LANCIDR               string `json:"lanCIDR"`
	HostPrefix            string `json:"hostPrefix,omitempty"`
	LANIface              string `json:"lanIface"`
	CurrentGatewayIP      string `json:"currentGatewayIP"`
	SuggestedMainRouterIP string `json:"suggestedMainRouterIP"`
	SelfLooped            bool   `json:"selfLooped"`
	HasLocalDNSListener   bool   `json:"hasLocalDNSListener,omitempty"`
}
type ResolvedPlan struct {
	Mode, MainRouterIP, LANIP, LANCIDR, LANIface string
	InterceptLocalDNS                            bool
}
type SysctlKV struct{ Key, Value string }
type SideRouterStatus struct {
	Configured  bool   `json:"configured"`
	IP          string `json:"ip,omitempty"`
	Online      bool   `json:"online"`
	WebUIReady  bool   `json:"webuiReady"`
	DNSReady    bool   `json:"dnsReady"`
	LatencyMs   int    `json:"latencyMs,omitempty"`
	LANDHCPMode string `json:"lanDhcpMode,omitempty"`
	LANDHCPHint string `json:"lanDhcpHint,omitempty"`
}
type SideRouterProbeDeps struct {
	DialTCP func(ctx context.Context, addr string) (time.Duration, error)
	RunUCI  func(ctx context.Context, args ...string) (string, error)
}

func ResolveAndValidate(cfg config.GatewayConfig, topo TopologyInfo) (ResolvedPlan, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", ModeMain:
		return ResolvedPlan{Mode: ModeMain}, nil
	case ModeSide:
	default:
		return ResolvedPlan{}, fmt.Errorf("无效的 gateway.mode %q（仅支持 \"main\" 或 \"side\"）", cfg.Mode)
	}
	gwRaw := strings.TrimSpace(cfg.MainRouterIP)
	if gwRaw == "" {
		return ResolvedPlan{}, errors.New("旁路由模式必须指定上级主路由(网关) IP (gateway.main_router_ip)")
	}
	gwAddr, err := netip.ParseAddr(gwRaw)
	if err != nil || !gwAddr.Is4() {
		return ResolvedPlan{}, fmt.Errorf("上级主路由 IP %q 格式无效（必须为合法 IPv4 单播地址）", gwRaw)
	}
	if gwAddr.IsLoopback() || gwAddr.IsMulticast() || gwAddr.IsUnspecified() || gwAddr.String() == "255.255.255.255" {
		return ResolvedPlan{}, fmt.Errorf("上级主路由 IP %q 不能为回环、组播或广播地址", gwRaw)
	}
	lanIP := strings.TrimSpace(topo.LANIP)
	if lanIP != "" && gwAddr.String() == lanIP {
		return ResolvedPlan{}, fmt.Errorf("上级主路由 IP 不能等于旁路由本机 IP (%s)，否则会导致路由死循环", lanIP)
	}
	iface := cmp.Or(strings.TrimSpace(cfg.LANIface), strings.TrimSpace(topo.LANIface))
	if iface != "" && !validIfaceNameRe.MatchString(iface) {
		return ResolvedPlan{}, fmt.Errorf("非法的局域网网卡名称 %q", iface)
	}
	lanCIDR := netip.PrefixFrom(gwAddr, 24).Masked().String()
	if rawCIDR := strings.TrimSpace(topo.LANCIDR); rawCIDR != "" {
		pfx, pErr := netip.ParsePrefix(rawCIDR)
		if pErr != nil || !pfx.Addr().Is4() {
			return ResolvedPlan{}, fmt.Errorf("非法的局域网网段 %q", rawCIDR)
		}
		lanCIDR = pfx.Masked().String()
	}
	return ResolvedPlan{Mode: ModeSide, MainRouterIP: gwAddr.String(), LANIP: lanIP, LANCIDR: lanCIDR, LANIface: iface, InterceptLocalDNS: !topo.HasLocalDNSListener}, nil
}
func sidePrivateCIDRs(lanCIDR string) []string {
	out := slices.Clone(baseSidePrivateCIDRs)
	pfx, err := netip.ParsePrefix(strings.TrimSpace(lanCIDR))
	if err != nil || !pfx.Addr().Is4() {
		return out
	}
	norm := netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked()
	for _, baseStr := range baseSidePrivateCIDRs {
		if basePfx, bErr := netip.ParsePrefix(baseStr); bErr == nil && basePfx.Bits() <= norm.Bits() && basePfx.Contains(norm.Addr()) {
			return out
		}
	}
	return appendUniqueStr(out, norm.String())
}
func BuildSideRouterNFT(plan ResolvedPlan) string {
	preroutingBlock := ""
	if plan.InterceptLocalDNS {
		preroutingBlock = "    chain prerouting {\n        type filter hook prerouting priority mangle - 5; policy accept;\n        # 宿主无本地 53 监听进程时，将发往旁路由本机 IP (<lan_ip>:53) 的请求透明重定向至 sing-box TProxy 7895 (hijack-dns)\n        iifname != \"lo\" fib daddr type local meta l4proto { tcp, udp } th dport 53 tproxy to :7895 meta mark set 0x1 accept\n    }\n\n"
	}
	privateSet := "{ " + strings.Join(sidePrivateCIDRs(plan.LANCIDR), ", ") + " }"
	return fmt.Sprintf("#!/usr/sbin/nft -f\nadd table inet singctl-side\nflush table inet singctl-side\ntable inet singctl-side {\n%s    chain forward {\n        type filter hook forward priority filter - 5; policy accept;\n        tcp flags syn tcp option maxseg size set rt mtu\n    }\n\n    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n        oifname %q ip saddr %s ip daddr != %s masquerade\n    }\n}\n",
		preroutingBlock, plan.LANIface, privateSet, privateSet)
}
func BuildSideRouterSysctls(lanIface string, hasBridgeNF bool) []SysctlKV {
	kvs := []SysctlKV{{"net.ipv4.ip_forward", "1"}, {"net.ipv4.conf.all.rp_filter", "0"}, {"net.ipv4.conf.default.rp_filter", "0"}, {"net.ipv4.conf.all.send_redirects", "0"}, {"net.ipv4.conf.default.send_redirects", "0"}}
	if lanIface != "" {
		kvs = append(kvs, SysctlKV{"net.ipv4.conf." + lanIface + ".rp_filter", "0"}, SysctlKV{"net.ipv4.conf." + lanIface + ".send_redirects", "0"})
	}
	if hasBridgeNF {
		kvs = append(kvs, SysctlKV{"net.bridge.bridge-nf-call-iptables", "0"}, SysctlKV{"net.bridge.bridge-nf-call-ip6tables", "0"})
	}
	return kvs
}
func decodeProcNetHexIPv4(hexStr string) (netip.Addr, bool) {
	if len(hexStr) != 8 {
		return netip.Addr{}, false
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 4 {
		return netip.Addr{}, false
	}
	var ipBytes [4]byte
	binary.NativeEndian.PutUint32(ipBytes[:], binary.BigEndian.Uint32(b))
	return netip.AddrFrom4(ipBytes), true
}
func ParseProcNetRouteDefault(raw string) (iface, gwIP string, ok bool) {
	lineIdx := 0
	for line := range strings.SplitSeq(raw, "\n") {
		lineIdx++
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || (lineIdx == 1 && strings.HasPrefix(trimmed, "Iface")) {
			continue
		}
		if fields := strings.Fields(trimmed); len(fields) >= 4 && fields[1] == "00000000" {
			if flags, err := strconv.ParseUint(fields[3], 16, 32); err == nil && flags&0x1 != 0 {
				if addr, decOK := decodeProcNetHexIPv4(fields[2]); decOK {
					if addr.IsUnspecified() {
						return fields[0], "", true
					}
					return fields[0], addr.String(), true
				}
			}
		}
	}
	return "", "", false
}
func DeriveSuggestedMainRouterIP(hostPrefixOrIP, currentGW string) (suggested string, selfLooped bool) {
	var selfAddr netip.Addr
	if pfx, err := netip.ParsePrefix(strings.TrimSpace(hostPrefixOrIP)); err == nil && pfx.Addr().Is4() {
		selfAddr = pfx.Addr()
	} else if addr, err := netip.ParseAddr(strings.TrimSpace(hostPrefixOrIP)); err == nil && addr.Is4() {
		selfAddr = addr
	}
	if gwAddr, err := netip.ParseAddr(strings.TrimSpace(currentGW)); err == nil && gwAddr.Is4() {
		if selfAddr.IsValid() && gwAddr == selfAddr {
			selfLooped = true
		} else if !gwAddr.IsLoopback() && !gwAddr.IsUnspecified() && !gwAddr.IsMulticast() {
			return gwAddr.String(), false
		}
	}
	if !selfAddr.IsValid() {
		return "", selfLooped
	}
	o := selfAddr.As4()
	if cand1 := netip.AddrFrom4([4]byte{o[0], o[1], o[2], 1}); cand1 != selfAddr {
		return cand1.String(), selfLooped
	}
	return netip.AddrFrom4([4]byte{o[0], o[1], o[2], 254}).String(), selfLooped
}
func ProbeTopology() TopologyInfo {
	var defIface, defGW string
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/net/route"); err == nil {
			defIface, defGW, _ = ParseProcNetRouteDefault(string(raw))
		}
	}
	if defIface == "" && defGW == "" {
		defIface, defGW = probeRouteFallback()
	}
	lanIface, lanIP, lanCIDR, hostPrefix := pickPrimaryLANInterface(defIface)
	suggested, looped := DeriveSuggestedMainRouterIP(hostPrefix, defGW)
	return TopologyInfo{LANIP: lanIP, LANCIDR: lanCIDR, HostPrefix: hostPrefix, LANIface: cmp.Or(lanIface, defIface), CurrentGatewayIP: defGW, SuggestedMainRouterIP: suggested, SelfLooped: looped, HasLocalDNSListener: ProbeHasLocalDNSListener(lanIP)}
}
func ProbeHasLocalDNSListener(lanIP string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	rawUDP, _ := os.ReadFile("/proc/net/udp")
	rawUDP6, _ := os.ReadFile("/proc/net/udp6")
	return ParseProcNetUDPHasLANPort53(lanIP, string(rawUDP), string(rawUDP6))
}
func ParseProcNetUDPHasLANPort53(lanIP, procUDP, procUDP6 string) bool {
	targetAddr, _ := netip.ParseAddr(strings.TrimSpace(lanIP))
	matchV4 := func(hexStr string) bool {
		addr, ok := decodeProcNetHexIPv4(hexStr)
		return ok && !addr.IsLoopback() && (addr.IsUnspecified() || (targetAddr.IsValid() && addr == targetAddr))
	}
	for _, entry := range []struct {
		raw, zeroRem string
		v6           bool
	}{{procUDP, "00000000:0000", false}, {procUDP6, "00000000000000000000000000000000:0000", true}} {
		for line := range strings.SplitSeq(entry.raw, "\n") {
			if f := strings.Fields(strings.TrimSpace(line)); len(f) >= 3 && f[2] == entry.zeroRem {
				if ipHex, portHex, ok := strings.Cut(f[1], ":"); ok && strings.EqualFold(portHex, "0035") {
					upper := strings.ToUpper(ipHex)
					if (!entry.v6 && matchV4(ipHex)) || (entry.v6 && (upper == "00000000000000000000000000000000" || (strings.HasPrefix(upper, "0000000000000000FFFF0000") && matchV4(strings.TrimPrefix(upper, "0000000000000000FFFF0000"))))) {
						return true
					}
				}
			}
		}
	}
	return false
}
func probeRouteFallback() (iface, gw string) {
	if runtime.GOOS == "linux" {
		if def, ok, err := rtnl.Default().GetDefaultRoute(4); err == nil && ok {
			if def.Gateway.IsValid() {
				gw = def.Gateway.String()
			}
			return def.IfName, gw
		}
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				t := strings.TrimSpace(line)
				if v, ok := strings.CutPrefix(t, "gateway:"); ok {
					gw = strings.TrimSpace(v)
				} else if v, ok := strings.CutPrefix(t, "interface:"); ok {
					iface = strings.TrimSpace(v)
				}
			}
		}
		return iface, gw
	}
	if out, err := exec.Command("ip", "-4", "route", "show", "default").Output(); err == nil {
		fields := strings.Fields(string(out))
		for i := range len(fields) - 1 {
			switch fields[i] {
			case "via":
				gw = fields[i+1]
			case "dev":
				iface = fields[i+1]
			}
		}
	}
	return iface, gw
}
func isVirtualTunnelIface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return slices.ContainsFunc([]string{"lo", "tailscale", "tun", "utun", "tap", "wg", "docker", "veth", "virbr", "cni"}, func(prefix string) bool { return n == prefix || strings.HasPrefix(n, prefix) })
}
func pickPrimaryLANInterface(preferredIface string) (ifaceName, ipStr, netCIDR, hostPrefix string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", "", "", ""
	}
	tryPick := func(match func(string) bool) (string, string, string, string, bool) {
		for _, ifi := range ifaces {
			if !match(ifi.Name) || ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || isVirtualTunnelIface(ifi.Name) {
				continue
			}
			if addrs, aErr := ifi.Addrs(); aErr == nil {
				for _, a := range addrs {
					if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
						if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
							if ones, bits := ipNet.Mask.Size(); bits == 32 && ones > 0 {
								if addr, pErr := netip.ParseAddr(v4.String()); pErr == nil {
									pfx := netip.PrefixFrom(addr, ones)
									return ifi.Name, addr.String(), pfx.Masked().String(), pfx.String(), true
								}
							}
						}
					}
				}
			}
		}
		return "", "", "", "", false
	}
	for _, matcher := range []func(string) bool{
		func(s string) bool { return s == "br-lan" }, func(s string) bool { return preferredIface != "" && s == preferredIface }, func(string) bool { return true },
	} {
		if n, ip, cidr, hp, ok := tryPick(matcher); ok {
			return n, ip, cidr, hp
		}
	}
	return "", "", "", ""
}
func validatePrivateLANIPv4(label, rawIP, disallowPrefix string, disallowIPs ...string) (string, error) {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsFunc(trimmed, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("%s包含非法控制字符", label)
	}
	if strings.ContainsAny(trimmed, ";`$|&<> \t") {
		return "", fmt.Errorf("%s %q 包含非法字符", label, trimmed)
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("%s %q 必须为合法的 IPv4 地址", label, trimmed)
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.String() == "255.255.255.255" {
		return "", fmt.Errorf("%s %q 不能为回环、组播或广播地址", label, trimmed)
	}
	if !isRFC1918Private(addr) {
		return "", fmt.Errorf("%s %q 必须为局域网私网 IPv4 地址（192.168.x.x / 10.x.x.x / 172.16-31.x.x）", label, trimmed)
	}
	for _, dis := range disallowIPs {
		if d := strings.TrimSpace(dis); d != "" && d == addr.String() {
			return "", fmt.Errorf("%s (%s)", disallowPrefix, d)
		}
	}
	return addr.String(), nil
}
func ValidateSideRouterIP(rawIP, selfLANIP string) (string, error) {
	return validatePrivateLANIPv4("旁路由 IP", rawIP, "旁路由 IP 不能等于本机局域网 IP", selfLANIP)
}
func ProbeSideRouterStatus(ctx context.Context, sideIP string, deps SideRouterProbeDeps) SideRouterStatus {
	ip := strings.TrimSpace(sideIP)
	if ip == "" {
		return SideRouterStatus{Configured: false}
	}
	probeCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 1200*time.Millisecond)
	defer cancel()
	dial := deps.DialTCP
	if dial == nil {
		dial = func(c context.Context, addr string) (time.Duration, error) {
			start := time.Now()
			conn, err := (&net.Dialer{Timeout: 900 * time.Millisecond}).DialContext(c, "tcp", addr)
			if err != nil {
				return 0, err
			}
			_ = conn.Close()
			return time.Since(start), nil
		}
	}
	var (
		webOK, dnsOK bool
		webMs, dnsMs int
		wg           sync.WaitGroup
	)
	probePort := func(port int) (bool, int) {
		dur, err := dial(probeCtx, net.JoinHostPort(ip, strconv.Itoa(port)))
		if err != nil {
			return false, 0
		}
		return true, max(1, int(dur.Milliseconds()))
	}
	wg.Go(func() { webOK, webMs = probePort(SideRouterWebUIPort) })
	wg.Go(func() { dnsOK, dnsMs = probePort(SideRouterDNSPort) })
	wg.Wait()
	bestMs := max(webMs, dnsMs)
	if webOK && dnsOK {
		bestMs = min(webMs, dnsMs)
	}
	dhcpMode, dhcpHint := inspectLANDHCPDelegation(probeCtx, ip, deps.RunUCI)
	return SideRouterStatus{Configured: true, IP: ip, Online: webOK || dnsOK, WebUIReady: webOK, DNSReady: dnsOK, LatencyMs: bestMs, LANDHCPMode: dhcpMode, LANDHCPHint: dhcpHint}
}
func inspectLANDHCPDelegation(ctx context.Context, sideIP string, runUCI func(context.Context, ...string) (string, error)) (mode, hint string) {
	if runUCI == nil {
		if runtime.GOOS != "linux" || !isOpenWrtSystem() {
			return LANDHCPModeUnknown, ""
		}
		runUCI = func(c context.Context, args ...string) (string, error) {
			out, err := exec.CommandContext(c, "uci", args...).CombinedOutput()
			return string(out), err
		}
	}
	if out, err := runUCI(ctx, "get", "dhcp.lan.ignore"); err == nil && strings.TrimSpace(out) == "1" {
		return LANDHCPModeSideDHCP, "主网 DHCP 已交由旁路由接管（主路由 lan DHCP 已禁用）"
	}
	if optOut, err := runUCI(ctx, "get", "dhcp.lan.dhcp_option"); err == nil {
		for tok := range strings.FieldsSeq(optOut) {
			s := strings.TrimSpace(tok)
			for _, pfx := range []string{"3,", "6,", "option:router,", "option:dns-server,"} {
				if rest, ok := strings.CutPrefix(s, pfx); ok && slices.ContainsFunc(strings.Split(rest, ","), func(item string) bool { return strings.TrimSpace(item) == sideIP }) {
					return LANDHCPModeMainDHCPOption, "主路由 DHCP Option 3/6 已将主网设备网关与 DNS 指向旁路由"
				}
			}
		}
	}
	return LANDHCPModeMainLocal, "当前由主路由负责主网 DHCP（默认网关为主路由）"
}
func CleanupLocalTProxyTables(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) {
	ctx = cmp.Or(ctx, context.Background())
	if run == nil {
		if runtime.GOOS != "linux" {
			return
		}
		run = func(c context.Context, name string, args ...string) ([]byte, error) {
			if _, err := exec.LookPath(name); err != nil {
				return nil, err
			}
			return exec.CommandContext(c, name, args...).CombinedOutput()
		}
	}
	_, _ = run(ctx, "nft", "delete", "table", "inet", "sing-box")
	for _, ipt := range []string{"iptables", "ip6tables"} {
		for _, args := range [][]string{{"-t", "mangle", "-D", "PREROUTING", "-j", "SING_BOX"}, {"-t", "mangle", "-D", "OUTPUT", "-j", "SING_BOX_OUTPUT"}, {"-t", "mangle", "-F", "SING_BOX"}, {"-t", "mangle", "-X", "SING_BOX"}, {"-t", "mangle", "-F", "SING_BOX_OUTPUT"}, {"-t", "mangle", "-X", "SING_BOX_OUTPUT"}} {
			_, _ = run(ctx, ipt, args...)
		}
	}
}
