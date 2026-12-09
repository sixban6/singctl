// 文件职责：提供纯 Go sing-box 透明代理数据面编译器、fw3/firewalld 宿主联动与失败自动回滚编排器。
package singbox

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/fwtx"
	"singctl/internal/platform/rtnl"
	"singctl/internal/singbox/scripts"
	"slices"
	"strconv"
	"strings"
)

const DefaultSingBoxFW3Script, fw3SingBoxUCISec, firewalldTProxyComment = "/etc/sing-box/singbox.fw3.sh", "singctl_singbox", "singctl-tproxy"

type DataplaneInput struct {
	TProxyPort, ForwardTable, LocalTable int
	ForwardFwMark, LocalFwMark           uint32
	EnableIPv6                           bool
	LocalIPv4s, BypassDNSV4, BypassDNSV6 []netip.Addr
	LANIPv6Prefixes, BypassVLANCIDRs     []netip.Prefix
}
type IPTablesCaps struct{ HasAddrType, HasMangleReject, HasIPv6TProxy bool }

var (
	defaultBypassDNSV4 = []netip.Addr{netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("223.6.6.6"), netip.MustParseAddr("1.12.12.12"), netip.MustParseAddr("120.53.53.53")}
	defaultBypassDNSV6 = []netip.Addr{netip.MustParseAddr("2400:3200::1"), netip.MustParseAddr("2400:3200:baba::1")}
	upstreamV4Re       = regexp.MustCompile(`(?:https|tls|quic|h3)://([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`)
	upstreamV6Re       = regexp.MustCompile(`(?:https|tls|quic|h3)://\[([0-9a-fA-F:]+)\]`)
	smartTLSV4Re       = regexp.MustCompile(`^server-(?:tls|https|quic|h3)\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`)
	smartTLSV6Re       = regexp.MustCompile(`^server-(?:tls|https|quic|h3)\s+\[([0-9a-fA-F:]+)\]`)
)

func normalizeInput(in DataplaneInput) (DataplaneInput, error) {
	if in.TProxyPort <= 0 || in.TProxyPort > 65535 {
		return DataplaneInput{}, fmt.Errorf("dataplane: invalid TProxy port %d", in.TProxyPort)
	}
	in.ForwardFwMark, in.ForwardTable = cmp.Or(in.ForwardFwMark, uint32(0x1)), cmp.Or(in.ForwardTable, 100)
	in.LocalFwMark, in.LocalTable = cmp.Or(in.LocalFwMark, uint32(0x2)), cmp.Or(in.LocalTable, 101)
	return in, nil
}
func BuildTProxyRouteSpec(in DataplaneInput) rtnl.TProxyRouteSpec {
	v6Throws := rtnl.DefaultThrowV6Prefixes()
	for _, pfx := range in.LANIPv6Prefixes {
		if pfx.IsValid() {
			if norm := netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked(); norm.Addr().Is6() && !slices.Contains(v6Throws, norm) {
				v6Throws = append(v6Throws, norm)
			}
		}
	}
	return rtnl.TProxyRouteSpec{ForwardFwMark: cmp.Or(in.ForwardFwMark, uint32(0x1)), ForwardTable: cmp.Or(in.ForwardTable, 100), LocalFwMark: cmp.Or(in.LocalFwMark, uint32(0x2)), LocalTable: cmp.Or(in.LocalTable, 101), EnableIPv6: in.EnableIPv6, ThrowV4Prefixes: rtnl.DefaultThrowV4Prefixes(), ThrowV6Prefixes: v6Throws}
}
func CollectDataplaneInput(cfg *config.Config, nlClient rtnl.Client, adguardPath, smartdnsPath, vlanBypassPath string) DataplaneInput {
	in := DataplaneInput{TProxyPort: 7895, ForwardFwMark: 0x1, ForwardTable: 100, LocalFwMark: 0x2, LocalTable: 101, EnableIPv6: cfg != nil && cfg.Gateway.EffectiveIPv6Mode() != config.GatewayIPv6Off, BypassDNSV4: slices.Clone(defaultBypassDNSV4), BypassDNSV6: slices.Clone(defaultBypassDNSV6)}
	nlClient = cmp.Or(nlClient, rtnl.Default())
	if addrs, err := nlClient.ListAddresses(); err == nil {
		for _, a := range addrs {
			if addr := a.Prefix.Addr().Unmap(); addr.Is4() && !slices.Contains(in.LocalIPv4s, addr) {
				in.LocalIPv4s = append(in.LocalIPv4s, addr)
			}
		}
		in.LANIPv6Prefixes = rtnl.ExtractLANIPv6Prefixes(addrs, "")
	}
	collectEncryptedDNSBypassFromFile(cmp.Or(adguardPath, "/etc/AdGuardHome/AdGuardHome.yaml"), &in)
	collectEncryptedDNSBypassFromFile(cmp.Or(smartdnsPath, "/etc/singctl/smartdns.conf"), &in)
	collectVLANBypassFromFile(cmp.Or(vlanBypassPath, "/etc/singctl/vlan-proxy-bypass.list"), &in)
	if cfg != nil && !cfg.Gateway.IsSideRouter() {
		if addr, err := netip.ParseAddr(strings.TrimSpace(cfg.Gateway.SideRouterIP)); err == nil && addr.Is4() {
			if p := netip.PrefixFrom(addr, 32); !slices.Contains(in.BypassVLANCIDRs, p) {
				in.BypassVLANCIDRs = append(in.BypassVLANCIDRs, p)
			}
		}
	}
	return in
}
func appendUniqueAddr(dst *[]netip.Addr, raw string, wantV4 bool) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		addr = addr.Unmap()
		if !addr.IsLoopback() && !addr.IsUnspecified() && addr.Is4() == wantV4 && !slices.Contains(*dst, addr) {
			*dst = append(*dst, addr)
		}
	}
}
func readNonCommentLines(path string, fn func(string)) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if trim := strings.TrimSpace(line); trim != "" && !strings.HasPrefix(trim, "#") {
			fn(trim)
		}
	}
}
func collectEncryptedDNSBypassFromFile(path string, in *DataplaneInput) {
	readNonCommentLines(path, func(trim string) {
		for _, re := range []*regexp.Regexp{upstreamV4Re, smartTLSV4Re} {
			for _, m := range re.FindAllStringSubmatch(trim, -1) {
				appendUniqueAddr(&in.BypassDNSV4, m[1], true)
			}
		}
		for _, re := range []*regexp.Regexp{upstreamV6Re, smartTLSV6Re} {
			for _, m := range re.FindAllStringSubmatch(trim, -1) {
				appendUniqueAddr(&in.BypassDNSV6, m[1], false)
			}
		}
	})
}
func collectVLANBypassFromFile(path string, in *DataplaneInput) {
	readNonCommentLines(path, func(trim string) {
		if pfx, err := netip.ParsePrefix(trim); err == nil {
			if addr := pfx.Addr().Unmap(); addr.Is4() && !addr.IsLoopback() && pfx.Bits() >= 8 && pfx.Bits() <= 32 {
				if norm := netip.PrefixFrom(addr, pfx.Bits()).Masked(); !slices.Contains(in.BypassVLANCIDRs, norm) {
					in.BypassVLANCIDRs = append(in.BypassVLANCIDRs, norm)
				}
			}
		}
	})
}
func RenderSingBoxNFTBatch(in DataplaneInput) (string, error) {
	norm, err := normalizeInput(in)
	if err != nil {
		return "", err
	}
	fwdMark, locMark := fmt.Sprintf("0x%x", norm.ForwardFwMark), fmt.Sprintf("0x%x", norm.LocalFwMark)
	v6Elems := []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	for _, p := range norm.LANIPv6Prefixes {
		if p.IsValid() && p.Addr().Is6() {
			if s := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked().String(); !slices.Contains(v6Elems, s) {
				v6Elems = append(v6Elems, s)
			}
		}
	}
	var vlanLine string
	if len(norm.BypassVLANCIDRs) > 0 {
		strs := make([]string, len(norm.BypassVLANCIDRs))
		for i, p := range norm.BypassVLANCIDRs {
			strs[i] = p.Masked().String()
		}
		vlanLine = fmt.Sprintf("        ip saddr { %s } fib daddr type != local accept comment \"singctl-vlan-bypass\"\n", strings.Join(strs, ", "))
	}
	var bypassDNS strings.Builder
	writeBypass := func(family, comment string, addrs []netip.Addr) {
		if len(addrs) == 0 {
			return
		}
		strs := make([]string, len(addrs))
		for i, a := range addrs {
			strs[i] = a.Unmap().String()
		}
		fmt.Fprintf(&bypassDNS, "        %s daddr { %s } meta l4proto { tcp, udp } th dport { 443, 853 } accept comment %q\n", family, strings.Join(strs, ", "), comment)
	}
	writeBypass("ip", "Bypass local encrypted DNS upstreams", norm.BypassDNSV4)
	writeBypass("ip6", "Bypass local IPv6 encrypted DNS upstreams", norm.BypassDNSV6)
	body := fmt.Sprintf(`#!/usr/sbin/nft -f
table inet sing-box {
    set LOCAL_IPV4_SET {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32, 100.64.0.0/10 }
    }
    set LOCAL_IPV6_SET {
        type ipv6_addr
        flags interval
        auto-merge
        elements = { %s }
    }
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        fib daddr type local meta l4proto { tcp, udp } th dport %d reject with icmpx type host-unreachable
        fib daddr type local accept
        iifname "lo" meta mark %s meta l4proto { tcp, udp } tproxy to :%d meta mark set %s accept
%s        ip daddr { 127.0.0.0/8, 100.64.0.0/10 } accept
        ip6 daddr { ::1, fd7a:115c:a1e0::/48 } accept
        ct status dnat accept comment "Allow forwarded traffic"
        meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set %s accept comment "DNS透明代理"
        ip daddr @LOCAL_IPV4_SET accept
        ip6 daddr @LOCAL_IPV6_SET accept
        udp sport 41641 accept comment "Bypass downstream Tailscale UDP port"
        udp dport 41641 accept comment "Bypass downstream Tailscale UDP port"
        udp dport 123 accept comment "Bypass NTP UDP port"
        meta l4proto { tcp, udp } tproxy to :%d meta mark set %s accept
    }
    chain output {
        type route hook output priority mangle; policy accept;
        meta mark %s accept
        meta mark %s accept
        meta mark 0x80000 accept comment "Bypass Tailscale fwmark"
        udp sport 41641 accept comment "Bypass Tailscale UDP port"
        udp dport 123 accept comment "Bypass outbound NTP UDP port"
        oifname "tailscale*" accept comment "Bypass outbound traffic to tailscale interface"
%s        meta l4proto ipv6-icmp accept comment "Allow ICMPv6 traffic"
        ip daddr { 127.0.0.0/8, 100.64.0.0/10 } accept
        ip6 daddr { ::1, fd7a:115c:a1e0::/48 } accept
        meta l4proto { tcp, udp } th dport 53 meta mark set %s accept
        ip daddr @LOCAL_IPV4_SET accept
        ip6 daddr @LOCAL_IPV6_SET accept
        meta l4proto { tcp, udp } meta mark set %s accept
    }
}
`, strings.Join(v6Elems, ", "), norm.TProxyPort, locMark, norm.TProxyPort, locMark, vlanLine,
		norm.TProxyPort, fwdMark, norm.TProxyPort, fwdMark, fwdMark, locMark, bypassDNS.String(), locMark, locMark)
	return fwtx.WrapAtomicNFTTable("inet", "sing-box", body)
}
func renderIPTablesFamilyBatch(norm DataplaneInput, caps IPTablesCaps, isV6 bool) string {
	rejectTarget := "DROP"
	if caps.HasMangleReject {
		rejectTarget = "REJECT"
	}
	portStr := strconv.Itoa(norm.TProxyPort)
	fwdMarkStr, locMarkStr := strconv.FormatUint(uint64(norm.ForwardFwMark), 10), strconv.FormatUint(uint64(norm.LocalFwMark), 10)
	var b strings.Builder
	b.WriteString("*mangle\n:SING_BOX - [0:0]\n:SING_BOX_OUTPUT - [0:0]\n-F SING_BOX\n-F SING_BOX_OUTPUT\n")
	writeProto := func(chain, rule string) {
		for _, proto := range []string{"tcp", "udp"} {
			b.WriteString("-A " + chain + " " + strings.ReplaceAll(rule, "{p}", proto) + "\n")
		}
	}
	if caps.HasAddrType {
		writeProto("SING_BOX", "-m addrtype --dst-type LOCAL -p {p} --dport "+portStr+" -j "+rejectTarget)
		b.WriteString("-A SING_BOX -m addrtype --dst-type LOCAL -j RETURN\n")
	} else if !isV6 {
		for _, ip := range norm.LocalIPv4s {
			if ip = ip.Unmap(); ip.Is4() {
				s := ip.String()
				writeProto("SING_BOX", "-d "+s+" -p {p} --dport "+portStr+" -j "+rejectTarget)
				fmt.Fprintf(&b, "-A SING_BOX -d %s -j RETURN\n", s)
			}
		}
	}
	writeProto("SING_BOX", "-i lo -m mark --mark "+locMarkStr+" -p {p} -j TPROXY --on-port "+portStr+" --tproxy-mark "+locMarkStr)
	localCIDRs := []string{"127.0.0.0/8", "100.64.0.0/10"}
	lanCIDRs := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
	if isV6 {
		localCIDRs = []string{"::1/128", "fd7a:115c:a1e0::/48"}
		lanCIDRs = []string{"fc00::/7", "fe80::/10", "ff00::/8"}
		for _, pfx := range norm.LANIPv6Prefixes {
			lanCIDRs = append(lanCIDRs, pfx.Masked().String())
		}
	} else {
		for _, cidr := range norm.BypassVLANCIDRs {
			fmt.Fprintf(&b, "-A SING_BOX -s %s -m comment --comment singctl-vlan-bypass -j RETURN\n", cidr.Masked().String())
		}
	}
	writeReturns := func(chain string, cidrs []string) {
		for _, c := range cidrs {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", chain, c)
		}
	}
	writeReturns("SING_BOX", localCIDRs)
	b.WriteString("-A SING_BOX -m conntrack --ctstate DNAT -j RETURN\n")
	if !isV6 {
		b.WriteString("-A SING_BOX -p udp --dport 67:68 -j RETURN\n")
	}
	writeProto("SING_BOX", "-p {p} --dport 53 -j TPROXY --on-port "+portStr+" --tproxy-mark "+fwdMarkStr)
	writeReturns("SING_BOX", lanCIDRs)
	b.WriteString("-A SING_BOX -p udp --sport 41641 -j RETURN\n-A SING_BOX -p udp --dport 41641 -j RETURN\n-A SING_BOX -p udp --dport 123 -j RETURN\n")
	writeProto("SING_BOX", "-p {p} -j TPROXY --on-port "+portStr+" --tproxy-mark "+fwdMarkStr)
	fmt.Fprintf(&b, "-A SING_BOX_OUTPUT -m mark --mark %s -j RETURN\n-A SING_BOX_OUTPUT -m mark --mark %s -j RETURN\n", fwdMarkStr, locMarkStr)
	b.WriteString("-A SING_BOX_OUTPUT -m mark --mark 0x80000 -j RETURN\n-A SING_BOX_OUTPUT -p udp --sport 41641 -j RETURN\n-A SING_BOX_OUTPUT -p udp --dport 123 -j RETURN\n-A SING_BOX_OUTPUT -o tailscale+ -j RETURN\n")
	bypassDNS := norm.BypassDNSV4
	if isV6 {
		b.WriteString("-A SING_BOX_OUTPUT -p icmpv6 -j RETURN\n")
		bypassDNS = norm.BypassDNSV6
	}
	for _, dnsIP := range bypassDNS {
		s := dnsIP.Unmap().String()
		for _, p := range []string{"443", "853"} {
			writeProto("SING_BOX_OUTPUT", "-d "+s+" -p {p} --dport "+p+" -j RETURN")
		}
	}
	writeReturns("SING_BOX_OUTPUT", localCIDRs)
	writeProto("SING_BOX_OUTPUT", "-p {p} --dport 53 -j MARK --set-mark "+locMarkStr)
	writeReturns("SING_BOX_OUTPUT", lanCIDRs)
	writeProto("SING_BOX_OUTPUT", "-p {p} -j MARK --set-mark "+locMarkStr)
	b.WriteString("COMMIT\n")
	return b.String()
}
func RenderSingBoxIPTablesRestore(in DataplaneInput, caps IPTablesCaps) (v4Batch, v6Batch string, err error) {
	norm, err := normalizeInput(in)
	if err != nil {
		return "", "", err
	}
	v4Batch = renderIPTablesFamilyBatch(norm, caps, false)
	if norm.EnableIPv6 && caps.HasIPv6TProxy {
		v6Batch = renderIPTablesFamilyBatch(norm, caps, true)
	}
	return v4Batch, v6Batch, nil
}
func ApplyDataplane(ctx context.Context, in DataplaneInput, caps IPTablesCaps, useNFT bool, nlClient rtnl.Client, fwRunner fwtx.Runner) (retErr error) {
	nlClient = cmp.Or(nlClient, rtnl.Default())
	spec := BuildTProxyRouteSpec(in)
	if err := nlClient.ReconcileTProxyRoutes(spec); err != nil {
		return fmt.Errorf("dataplane reconcile routes failed: %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = nlClient.CleanupTProxyRoutes(spec.ForwardTable, spec.LocalTable)
		}
	}()
	if useNFT {
		script, err := RenderSingBoxNFTBatch(in)
		if err != nil {
			return err
		}
		if err := fwtx.ApplyAtomicNFT(ctx, fwRunner, script, true); err != nil {
			return err
		}
		if os.Geteuid() == 0 {
			if st, sErr := os.Stat(constant.SingBoxConfigDir); sErr == nil && st.IsDir() {
				_ = fsx.WriteAtomic0600(constant.SingBoxConfigDir+"/singbox.nft", []byte(script))
			}
		}
		return nil
	}
	v4Batch, v6Batch, err := RenderSingBoxIPTablesRestore(in, caps)
	if err != nil {
		return err
	}
	for _, fam := range []struct {
		ipt, batch string
		isV6       bool
	}{{"iptables", v4Batch, false}, {"ip6tables", v6Batch, true}} {
		if fam.batch == "" {
			continue
		}
		if err := fwtx.ApplyIPTablesRestoreNoFlush(ctx, fwRunner, fam.isV6, fam.batch, false); err != nil {
			return err
		}
		ensureIPTablesJump(ctx, fwRunner, fam.ipt, "PREROUTING", "SING_BOX")
		ensureIPTablesJump(ctx, fwRunner, fam.ipt, "OUTPUT", "SING_BOX_OUTPUT")
	}
	if os.Geteuid() == 0 && isOpenWrtHost() {
		_ = SyncSingBoxFW3Include(ctx, DefaultSingBoxFW3Script, v4Batch, v6Batch, fwRunner)
	}
	return nil
}
func CleanupDataplane(ctx context.Context, useNFT bool, nlClient rtnl.Client, fwRunner fwtx.Runner) error {
	nlClient = cmp.Or(nlClient, rtnl.Default())
	if useNFT {
		if err := fwtx.DeleteNFTTableIdempotent(ctx, fwRunner, "inet", "sing-box"); err != nil {
			return err
		}
		if os.Geteuid() == 0 {
			_ = os.Remove(constant.SingBoxConfigDir + "/singbox.nft")
		}
	} else {
		cleanupIPTablesChains(ctx, fwRunner, "iptables")
		cleanupIPTablesChains(ctx, fwRunner, "ip6tables")
		if os.Geteuid() == 0 && isOpenWrtHost() {
			_ = SyncSingBoxFW3Include(ctx, DefaultSingBoxFW3Script, "", "", fwRunner)
		}
	}
	return nlClient.CleanupTProxyRoutes(100, 101)
}
func ensureIPTablesJump(ctx context.Context, runner fwtx.Runner, ipt, parent, chain string) {
	runner = cmp.Or[fwtx.Runner](runner, fwtx.ExecRunner{})
	if _, err := runner.RunStdin(ctx, "", ipt, "-t", "mangle", "-C", parent, "-j", chain); err != nil {
		_, _ = runner.RunStdin(ctx, "", ipt, "-t", "mangle", "-A", parent, "-j", chain)
	}
}
func cleanupIPTablesChains(ctx context.Context, runner fwtx.Runner, ipt string) {
	runner = cmp.Or[fwtx.Runner](runner, fwtx.ExecRunner{})
	for _, pair := range [][2]string{{"PREROUTING", "SING_BOX"}, {"OUTPUT", "SING_BOX_OUTPUT"}, {"PREROUTING", "SINGBOX"}, {"OUTPUT", "SINGBOX_OUTPUT"}} {
		for range 8 {
			if _, err := runner.RunStdin(ctx, "", ipt, "-t", "mangle", "-D", pair[0], "-j", pair[1]); err != nil {
				break
			}
		}
	}
	for _, ch := range []string{"SING_BOX", "SING_BOX_OUTPUT", "SINGBOX", "SINGBOX_OUTPUT"} {
		_, _ = runner.RunStdin(ctx, "", ipt, "-t", "mangle", "-F", ch)
		_, _ = runner.RunStdin(ctx, "", ipt, "-t", "mangle", "-X", ch)
	}
}
func probeIPTablesRuleCap(ctx context.Context, ipt string, ruleArgs ...string) bool {
	_ = exec.CommandContext(ctx, ipt, "-t", "mangle", "-F", "SING_BOX_PROBE").Run()
	_ = exec.CommandContext(ctx, ipt, "-t", "mangle", "-X", "SING_BOX_PROBE").Run()
	if exec.CommandContext(ctx, ipt, "-t", "mangle", "-N", "SING_BOX_PROBE").Run() != nil {
		return false
	}
	ok := exec.CommandContext(ctx, ipt, append([]string{"-t", "mangle", "-A", "SING_BOX_PROBE"}, ruleArgs...)...).Run() == nil
	_ = exec.CommandContext(ctx, ipt, "-t", "mangle", "-F", "SING_BOX_PROBE").Run()
	_ = exec.CommandContext(ctx, ipt, "-t", "mangle", "-X", "SING_BOX_PROBE").Run()
	return ok
}
func DetectIPTablesCaps(ctx context.Context) IPTablesCaps {
	_, hasAddr := exec.CommandContext(ctx, "iptables", "-t", "mangle", "-m", "addrtype", "--help").CombinedOutput()
	caps := IPTablesCaps{HasAddrType: hasAddr == nil, HasMangleReject: probeIPTablesRuleCap(ctx, "iptables", "-p", "tcp", "-j", "REJECT")}
	if _, err := exec.LookPath("ip6tables-restore"); err == nil {
		caps.HasIPv6TProxy = probeIPTablesRuleCap(ctx, "ip6tables", "-p", "tcp", "-j", "TPROXY", "--on-port", "7895", "--tproxy-mark", "1")
	}
	return caps
}
func useNativeNFTBackend() bool {
	if scripts.DetectOpenWrtFirewallBackend() == scripts.BackendNFTables {
		return true
	}
	if _, err := exec.LookPath("nft"); err == nil && os.Geteuid() == 0 {
		if _, relErr := os.Stat("/etc/openwrt_release"); os.IsNotExist(relErr) {
			return true
		}
	}
	return false
}
func (sb *SingBox) applyNativeDataplane(ctx context.Context) error {
	useNFT := useNativeNFTBackend()
	in := CollectDataplaneInput(sb.config, rtnl.Default(), "", "", "")
	var caps IPTablesCaps
	if !useNFT {
		caps = DetectIPTablesCaps(ctx)
	}
	if err := ApplyDataplane(ctx, in, caps, useNFT, rtnl.Default(), fwtx.ExecRunner{}); err != nil {
		return err
	}
	if useNFT && sysinfo.IsRHELFamily() {
		SyncFirewalldTProxyPassThrough(ctx, fwtx.ExecRunner{}, true)
	}
	return nil
}
func (sb *SingBox) cleanupNativeDataplane(ctx context.Context) error {
	useNFT := useNativeNFTBackend()
	if useNFT && sysinfo.IsRHELFamily() {
		SyncFirewalldTProxyPassThrough(ctx, fwtx.ExecRunner{}, false)
	}
	return CleanupDataplane(ctx, useNFT, rtnl.Default(), fwtx.ExecRunner{})
}

// SyncSingBoxFW3Include 在 OpenWrt 21 (fw3) 宿主机写入 0600 持久化脚本并注册 firewall.singctl_singbox=include；清空时幂等删除。
func SyncSingBoxFW3Include(ctx context.Context, scriptPath, v4Batch, v6Batch string, runner fwtx.Runner) error {
	if ctx == nil {
		ctx = context.Background()
	}
	runner = cmp.Or[fwtx.Runner](runner, fwtx.ExecRunner{})
	target := cmp.Or(strings.TrimSpace(scriptPath), DefaultSingBoxFW3Script)
	uciSec := "firewall." + fw3SingBoxUCISec
	if strings.TrimSpace(v4Batch) == "" {
		_ = os.Remove(target)
		if _, err := runner.RunStdin(ctx, "", "uci", "-q", "get", uciSec); err == nil {
			_, _ = runner.RunStdin(ctx, "", "uci", "delete", uciSec)
			_, _ = runner.RunStdin(ctx, "", "uci", "commit", "firewall")
		}
		return nil
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)
	if err := fsx.WriteAtomic0600(target, []byte(buildSingBoxFW3Script(v4Batch, v6Batch))); err != nil {
		return fmt.Errorf("write %s: %w", target, err)
	}
	for _, args := range [][]string{
		{"set", uciSec + "=include"}, {"set", uciSec + ".type=script"},
		{"set", uciSec + ".path=" + target}, {"set", uciSec + ".reload=1"}, {"commit", "firewall"},
	} {
		_, _ = runner.RunStdin(ctx, "", "uci", args...)
	}
	return nil
}
func buildSingBoxFW3Script(v4Batch, v6Batch string) string {
	var b strings.Builder
	b.WriteString("# Managed by singctl sing-box dataplane (OpenWrt fw3 include)\n")
	b.WriteString("cat <<'SINGCTL_EOF' | { iptables-restore --noflush -w 2 2>/dev/null || iptables-restore --noflush; }\n")
	b.WriteString(strings.TrimRight(v4Batch, "\n"))
	b.WriteString("\nSINGCTL_EOF\niptables -w 2 -t mangle -C PREROUTING -j SING_BOX 2>/dev/null || iptables -w 2 -t mangle -A PREROUTING -j SING_BOX\niptables -w 2 -t mangle -C OUTPUT -j SING_BOX_OUTPUT 2>/dev/null || iptables -w 2 -t mangle -A OUTPUT -j SING_BOX_OUTPUT\n")
	if trimmedV6 := strings.TrimSpace(v6Batch); trimmedV6 != "" {
		b.WriteString("\nif command -v ip6tables-restore >/dev/null 2>&1; then\n  cat <<'SINGCTL_V6_EOF' | { ip6tables-restore --noflush -w 2 2>/dev/null || ip6tables-restore --noflush; }\n")
		b.WriteString(strings.TrimRight(v6Batch, "\n"))
		b.WriteString("\nSINGCTL_V6_EOF\n  ip6tables -w 2 -t mangle -C PREROUTING -j SING_BOX 2>/dev/null || ip6tables -w 2 -t mangle -A PREROUTING -j SING_BOX\n  ip6tables -w 2 -t mangle -C OUTPUT -j SING_BOX_OUTPUT 2>/dev/null || ip6tables -w 2 -t mangle -A OUTPUT -j SING_BOX_OUTPUT\nfi\n")
	}
	return b.String()
}
func isOpenWrtHost() bool {
	for _, p := range []string{"/etc/openwrt_release", "/etc/openwrt_version"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// SyncFirewalldTProxyPassThrough 在存在 firewalld inet 表时注入或清理 TProxy 标记放行规则（mark 0x1/0x2）。
func SyncFirewalldTProxyPassThrough(ctx context.Context, runner fwtx.Runner, enable bool) {
	runner = cmp.Or[fwtx.Runner](runner, fwtx.ExecRunner{})
	out, err := runner.RunStdin(ctx, "", "nft", "-a", "list", "chain", "inet", "firewalld", "filter_INPUT")
	if err != nil || !strings.Contains(string(out), "chain filter_INPUT") {
		return
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.Contains(line, firewalldTProxyComment) {
			if _, after, ok := strings.Cut(line, "# handle "); ok {
				if fields := strings.Fields(after); len(fields) > 0 {
					_, _ = runner.RunStdin(ctx, "", "nft", "delete", "rule", "inet", "firewalld", "filter_INPUT", "handle", fields[0])
				}
			}
		}
	}
	if !enable {
		return
	}
	for _, mark := range []string{"0x1", "0x2"} {
		_, _ = runner.RunStdin(ctx, "", "nft", "insert", "rule", "inet", "firewalld", "filter_INPUT",
			"meta", "mark", mark, "accept", "comment", `"`+firewalldTProxyComment+`"`)
	}
}
