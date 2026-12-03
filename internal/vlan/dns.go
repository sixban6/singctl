// 文件职责：负责 VLAN 自定义 DNS 与旁路由托管场景下的 OpenWrt fw3/fw4 53 端口免劫持持久化规则生成及运行时防 dns_redirect 同步。
package vlan

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const (
	DefaultFW3DNSBypassScript, DefaultFW3SideDNSBypassScript = "/etc/singctl/vlan-dns-bypass.fw3.sh", "/etc/singctl/vlan-side-dns.fw3.sh"
	fw3DNSBypassUCISec, fw3SideDNSBypassUCISec               = "singctl_vlan_dns", "singctl_vlan_side_dns"
	fw4DNSBypassRelPath, fw4SideDNSBypassRelPath             = "chain-pre/dstnat/singctl-vlan-dns.nft", "chain-pre/dstnat/singctl-side-dns.nft"
	sideRouteDNSComment                                      = "singctl-side-dns"
)

func firewallZoneForSegment(fwUCI *UCIConfig, segID string) string {
	if z := fwUCI.FindByType("zone", func(s *UCISection) bool { return s.Opt("name") == segID || slices.Contains(s.List("network"), segID) }); z != nil {
		return cmp.Or(z.Opt("name"), segID)
	}
	return segID
}
func buildCustomDNSFirewallRules(ov *Overview, fwUCI *UCIConfig, zoneName, segID, selfGatewayIP string, dnsIPs []string) ([]string, []string) {
	customDNS := effectiveCustomDNS(dnsIPs, selfGatewayIP)
	if len(customDNS) == 0 {
		return nil, nil
	}
	wanPfx, wanErr := netip.ParsePrefix(cmp.Or(func() string {
		if ov != nil {
			return ov.WANSubnet
		}
		return ""
	}(), "invalid"))
	var cmds, createdRefs []string
	for _, dnsIP := range customDNS {
		addr, err := netip.ParseAddr(dnsIP)
		if err != nil {
			continue
		}
		destZone, inSelfSeg := "", false
		if ov != nil {
			for _, seg := range ov.Segments {
				if pfx, pErr := netip.ParsePrefix(seg.CIDR); seg.CIDR != "" && pErr == nil && pfx.Contains(addr) {
					if seg.ID == segID {
						inSelfSeg = true
					} else {
						destZone = firewallZoneForSegment(fwUCI, seg.ID)
					}
					break
				}
			}
		}
		if destZone == "" && !inSelfSeg && ((wanErr == nil && wanPfx.Contains(addr)) || addr.IsPrivate() || tailscaleCGNATPrefix.Contains(addr)) {
			destZone = "wan"
		}
		if destZone == "" {
			continue
		}
		ref := fmt.Sprintf("singctl_allow_dns_%s_%d", segID, len(createdRefs))
		createdRefs = append(createdRefs, ref)
		cmds = append(cmds, uciSetCmds("firewall", ref, "rule", "name", fmt.Sprintf("SingCtl-Allow-DNS-%s-%d", segID, len(createdRefs)), "src", zoneName, "dest", destZone, "dest_ip", dnsIP, "proto", "tcp udp", "dest_port", "53", "target", "ACCEPT")...)
	}
	return cmds, createdRefs
}
func fw3Needed() bool {
	if st, err := os.Stat(DefaultFW4NftablesDir); err == nil && st.IsDir() {
		return false
	}
	_, fw3Err := os.Stat("/sbin/fw3")
	return fw3Err == nil
}
func syncFW4IncludeFile(fw4Root, relPath, body string) error {
	root := cmp.Or(strings.TrimSpace(fw4Root), DefaultFW4NftablesDir)
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil
	}
	target := filepath.Join(root, relPath)
	if body == "" {
		_ = os.Remove(target)
		return nil
	}
	return writeOwnedFile0600(target, []byte(body))
}
func syncFW3IncludeScript(scriptPath, uciSecName, body string, run CommandRunner) error {
	if run == nil {
		if runtime.GOOS != "linux" || os.Geteuid() != 0 {
			return nil
		}
		run = defaultSideRouteRunner
	}
	uciSec := "firewall." + uciSecName
	if body == "" {
		_ = os.Remove(scriptPath)
		if _, gErr := run(context.Background(), "uci", "-q", "get", uciSec); gErr == nil {
			_, _ = run(context.Background(), "uci", "delete", uciSec)
			_, _ = run(context.Background(), "uci", "commit", "firewall")
		}
		return nil
	}
	if err := writeOwnedFile0600(scriptPath, []byte(body)); err != nil {
		return err
	}
	for _, arg := range []string{uciSec + "=include", uciSec + ".type=script", uciSec + ".path=" + scriptPath, uciSec + ".reload=1"} {
		_, _ = run(context.Background(), "uci", "set", arg)
	}
	_, _ = run(context.Background(), "uci", "commit", "firewall")
	return nil
}
func NormalizeDNSBypassRules(raw []VLANDNSBypassRule) ([]VLANDNSBypassRule, error) {
	byCIDR := make(map[string][]string, len(raw))
	for _, r := range raw {
		if strings.TrimSpace(r.CIDR) == "" {
			continue
		}
		pfx, err := validateIPv4Prefix(r.CIDR, "无效的 IPv4 CIDR 网段: %q", "不允许将回环或保留网段 (%s) 加入 DNS 免劫持规则")
		if err != nil {
			return nil, err
		}
		cidr, ips := pfx.String(), byCIDR[pfx.String()]
		for _, rawIP := range r.DNSIPs {
			trimmed := strings.TrimSpace(rawIP)
			if trimmed == "" {
				continue
			}
			addr, aErr := netip.ParseAddr(trimmed)
			if aErr != nil || !isValidDHCPDNSAddr(addr) {
				return nil, fmt.Errorf("无效的免劫持目标 DNS IP: %q", rawIP)
			}
			if normIP := addr.String(); !slices.Contains(ips, normIP) {
				ips = append(ips, normIP)
			}
		}
		if len(ips) > 0 {
			byCIDR[cidr] = ips
		}
	}
	out := make([]VLANDNSBypassRule, 0, len(byCIDR))
	for _, c := range slices.Sorted(maps.Keys(byCIDR)) {
		out = append(out, VLANDNSBypassRule{CIDR: c, DNSIPs: byCIDR[c]})
	}
	return out, nil
}
func WriteDNSBypassRules(path string, rules []VLANDNSBypassRule) error {
	norm, err := NormalizeDNSBypassRules(rules)
	if err != nil {
		return err
	}
	lines := make([]string, 0, len(norm))
	for _, r := range norm {
		lines = append(lines, r.CIDR+" "+strings.Join(r.DNSIPs, ","))
	}
	return writeBypassLines(path, "dns bypass file path must not be empty", "# Managed by singctl VLAN manager: <subnetCIDR> <dns1,dns2>", lines)
}
func ReadDNSBypassRules(path string) []VLANDNSBypassRule {
	var parsed []VLANDNSBypassRule
	for _, line := range readNonCommentLines(path) {
		if fields := strings.Fields(line); len(fields) >= 2 {
			parsed = append(parsed, VLANDNSBypassRule{CIDR: fields[0], DNSIPs: strings.Split(fields[1], ",")})
		}
	}
	norm, _ := NormalizeDNSBypassRules(parsed)
	return norm
}
func SyncRuntimeDNSBypass(ctx context.Context, bypassFile string, rules []VLANDNSBypassRule) error {
	norm, err := NormalizeDNSBypassRules(rules)
	if err != nil {
		return err
	}
	if err := WriteDNSBypassRules(bypassFile, norm); err != nil {
		return err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	_ = SyncFW4DNSBypassInclude(DefaultFW4NftablesDir, norm)
	if fw3Needed() {
		_ = SyncFW3DNSBypassInclude(DefaultFW3DNSBypassScript, norm, defaultSideRouteRunner)
	}
	return ApplyRuntimeDNSBypass(ctx, norm, nil)
}
func SyncFW4DNSBypassInclude(fw4Root string, rules []VLANDNSBypassRule) error {
	norm, err := NormalizeDNSBypassRules(rules)
	if err != nil {
		return err
	}
	var b strings.Builder
	if len(norm) > 0 {
		b.WriteString("# Managed by singctl VLAN custom DNS hijack bypass\n")
		for _, r := range norm {
			for _, dnsIP := range r.DNSIPs {
				fmt.Fprintf(&b, "ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 accept comment %q\n", r.CIDR, dnsIP, vlanDNSComment)
			}
		}
	}
	return syncFW4IncludeFile(fw4Root, fw4DNSBypassRelPath, b.String())
}
func SyncFW3DNSBypassInclude(scriptPath string, rules []VLANDNSBypassRule, run CommandRunner) error {
	norm, err := NormalizeDNSBypassRules(rules)
	if err != nil {
		return err
	}
	return syncFW3DNS(scriptPath, DefaultFW3DNSBypassScript, fw3DNSBypassUCISec, "# Managed by singctl VLAN custom DNS hijack bypass (OpenWrt fw3 include)", vlanDNSComment, customDNSMatchPairs(norm), run)
}
func ApplyRuntimeDNSBypass(ctx context.Context, rules []VLANDNSBypassRule, run CommandRunner) error {
	norm, err := NormalizeDNSBypassRules(rules)
	if err != nil {
		return err
	}
	return applyRuntimeDNS(ctx, vlanDNSComment, customDNSMatchPairs(norm), run)
}
func SyncFW4SideDNSBypassInclude(fw4Root, sideRouterIP string, cidrs []string) error {
	sideIP, normCIDRs, err := normalizeSideDNSInputs(sideRouterIP, cidrs)
	if err != nil {
		return err
	}
	var b strings.Builder
	if sideIP != "" {
		fmt.Fprintf(&b, "# Managed by singctl side-router & delegated VLAN DNS hijack bypass\nip saddr %s meta l4proto { tcp, udp } th dport 53 accept comment %q\nip daddr %s meta l4proto { tcp, udp } th dport 53 accept comment %q\n", sideIP, sideRouteDNSComment, sideIP, sideRouteDNSComment)
		if len(normCIDRs) > 0 {
			fmt.Fprintf(&b, "ip saddr { %s } meta l4proto { tcp, udp } th dport 53 accept comment %q\n", strings.Join(normCIDRs, ", "), sideRouteDNSComment)
		}
	}
	return syncFW4IncludeFile(fw4Root, fw4SideDNSBypassRelPath, b.String())
}
func SyncFW3SideDNSBypassInclude(scriptPath, sideRouterIP string, cidrs []string, run CommandRunner) error {
	sideIP, normCIDRs, err := normalizeSideDNSInputs(sideRouterIP, cidrs)
	if err != nil {
		return err
	}
	return syncFW3DNS(scriptPath, DefaultFW3SideDNSBypassScript, fw3SideDNSBypassUCISec, "# Managed by singctl side-router & delegated VLAN DNS hijack bypass (OpenWrt fw3 include)", sideRouteDNSComment, sideDNSMatchPairs(sideIP, normCIDRs), run)
}
func ApplyRuntimeSideDNSBypass(ctx context.Context, sideRouterIP string, cidrs []string, run CommandRunner) error {
	sideIP, normCIDRs, err := normalizeSideDNSInputs(sideRouterIP, cidrs)
	if err != nil {
		return err
	}
	return applyRuntimeDNS(ctx, sideRouteDNSComment, sideDNSMatchPairs(sideIP, normCIDRs), run)
}
func syncFW3DNS(scriptPath, defPath, uciSec, header, comment string, pairs []dnsMatchPair, run CommandRunner) error {
	natSpecs, mangleSpecs := buildDNSIPTablesSpecs(comment, pairs)
	var b strings.Builder
	if len(natSpecs) > 0 {
		b.WriteString(header + "\n")
		writeFW3ChainCleanup(&b, "", "nat", "PREROUTING", comment)
		for _, spec := range natSpecs {
			b.WriteString("iptables -w 2 -t nat -I PREROUTING 1 " + strings.Join(spec, " ") + "\n")
		}
		if len(mangleSpecs) > 0 {
			b.WriteString("if iptables -w 2 -t mangle -L SING_BOX -n >/dev/null 2>&1; then\n")
			writeFW3ChainCleanup(&b, "", "mangle", "SING_BOX", comment)
			for _, spec := range mangleSpecs {
				b.WriteString("  iptables -w 2 -t mangle -I SING_BOX 1 " + strings.Join(spec, " ") + "\n")
			}
			b.WriteString("fi\n")
		}
	}
	return syncFW3IncludeScript(cmp.Or(strings.TrimSpace(scriptPath), defPath), uciSec, b.String(), run)
}
func applyRuntimeDNS(ctx context.Context, comment string, pairs []dnsMatchPair, run CommandRunner) error {
	return withRuntimeLock(ctx, run, true, &sideRouteRuntimeMu, func(c context.Context, runner CommandRunner, _ bool) error {
		applyRuntimeDNSChainRules(c, comment, pairs, runner)
		return nil
	})
}
func normalizeSideDNSInputs(rawSideIP string, rawCIDRs []string) (string, []string, error) {
	sideIP, err := validateSideRouterNextHopIP(rawSideIP)
	if err != nil {
		return "", nil, err
	}
	normCIDRs, err := NormalizeBypassCIDRs(rawCIDRs)
	return sideIP, normCIDRs, err
}
func writeFW3ChainCleanup(b *strings.Builder, cmdPrefix, table, chain, comment string) {
	cmd, tFlag := cmp.Or(cmdPrefix, "iptables -w 2"), ""
	if table != "" {
		tFlag = "-t " + table + " "
	}
	fmt.Fprintf(b, "%s %s-S %s 2>/dev/null | while IFS= read -r line; do\n  case \"$line\" in\n    \"-A %s \"*%s*)\n      spec=\"${line#-A %s }\"\n      eval \"set -- $spec\"\n      %s %s-D %s \"$@\" 2>/dev/null || true\n      ;;\n  esac\ndone\n",
		cmd, tFlag, chain, chain, comment, chain, cmd, tFlag, chain)
}

type dnsMatchPair struct{ nft, ipt []string }

func buildDNSIPTablesSpecs(comment string, pairs []dnsMatchPair) (natSpecs, mangleSpecs [][]string) {
	for _, m := range pairs {
		for _, proto := range []string{"tcp", "udp"} {
			base := append(append([]string{}, m.ipt...), "-p", proto, "--dport", "53", "-m", "comment", "--comment", comment, "-j")
			natSpecs, mangleSpecs = append(natSpecs, append(slices.Clone(base), "ACCEPT")), append(mangleSpecs, append(base, "RETURN"))
		}
	}
	return
}
func customDNSMatchPairs(rules []VLANDNSBypassRule) (out []dnsMatchPair) {
	for _, r := range rules {
		for _, dnsIP := range r.DNSIPs {
			out = append(out, dnsMatchPair{nft: []string{"ip", "saddr", r.CIDR, "ip", "daddr", dnsIP}, ipt: []string{"-s", r.CIDR, "-d", dnsIP}})
		}
	}
	return out
}
func sideDNSMatchPairs(sideIP string, cidrs []string) []dnsMatchPair {
	if sideIP == "" {
		return nil
	}
	out := []dnsMatchPair{{nft: []string{"ip", "saddr", sideIP}, ipt: []string{"-s", sideIP + "/32"}}, {nft: []string{"ip", "daddr", sideIP}, ipt: []string{"-d", sideIP + "/32"}}}
	for _, cidr := range cidrs {
		out = append(out, dnsMatchPair{nft: []string{"ip", "saddr", cidr}, ipt: []string{"-s", cidr}})
	}
	return out
}
func applyRuntimeDNSChainRules(ctx context.Context, comment string, pairs []dnsMatchPair, run CommandRunner) {
	nftRules := make([][]string, 0, len(pairs))
	for _, m := range pairs {
		nftRules = append(nftRules, append(slices.Clone(m.nft), "meta", "l4proto", "{", "tcp,", "udp", "}", "th", "dport", "53", "accept", "comment", comment))
	}
	for _, t := range [][2]string{{"dnsmasq", "prerouting"}, {"fw4", "dstnat"}, {"sing-box", "prerouting"}} {
		replaceNFTChainRules(ctx, t[0], t[1], comment, nftRules, run)
	}
	natSpecs, mangleSpecs := buildDNSIPTablesSpecs(comment, pairs)
	replaceIPTablesChainRules(ctx, "iptables", "nat", "PREROUTING", comment, natSpecs, run)
	replaceIPTablesChainRules(ctx, "iptables", "mangle", "SING_BOX", comment, mangleSpecs, run)
}
func deleteCommentedIPTablesRules(ctx context.Context, bin, table, chain, comment, dump string, run CommandRunner) {
	prefix := "-A " + chain + " "
	for line := range strings.SplitSeq(dump, "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, prefix) && strings.Contains(trimmed, comment) {
			fields := strings.Fields(strings.TrimPrefix(trimmed, prefix))
			for i := range fields {
				fields[i] = strings.Trim(fields[i], `"`)
			}
			args := []string{"-w", "2"}
			if table != "" {
				args = []string{"-t", table}
			}
			_, _ = run(ctx, bin, append(append(args, "-D", chain), fields...)...)
		}
	}
}
