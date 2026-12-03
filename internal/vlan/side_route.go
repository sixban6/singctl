// 文件职责：负责 VLAN 透明代理直连绕行清单、旁路由分流策略路由表、DSA bridge 二层互通护盾与 0600 持久化同步。
package vlan

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SideRouteTableID, SideRoutePrefBase, SideRoutePrefMax           = 188, 18810, 18890
	DefaultFW4NftablesDir, fw4SideNoMasqRelPath                     = "/usr/share/nftables.d", "chain-pre/srcnat_lan/singctl-side-nomasq.nft"
	DefaultFW3SideNoMasqScript, fw3SideNoMasqUCISec                 = "/etc/singctl/vlan-side-nomasq.fw3.sh", "singctl_vlan_nomasq"
	sideRouteNoMasqComment, bridgeL2Comment                         = "singctl-side-nomasq", "singctl-vlan-br-l2"
	DefaultFW3BridgeL2Script, fw4BridgeL2RelPath, fw3BridgeL2UCISec = "/etc/singctl/vlan-br-l2.fw3.sh", "chain-pre/forward/singctl-vlan-br-l2.nft", "singctl_vlan_br_l2"
	vlanBypassComment, vlanDNSComment                               = "singctl-vlan-bypass", "singctl-vlan-dns"
)

var (
	sideRouteThrowCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	sideRouteRuntimeMu  sync.Mutex
	bridgeL2Mu          sync.Mutex
)

type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)
type VLANSideRouteSpec struct {
	SideRouterIP string   `json:"sideRouterIp"`
	CIDRs        []string `json:"cidrs"`
}

func validateIPv4Prefix(raw, invalidFmt, reservedFmt string) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 8 || pfx.Bits() > 32 {
		return netip.Prefix{}, fmt.Errorf(invalidFmt, raw)
	}
	if pfx.Addr().IsLoopback() || pfx.Addr().IsUnspecified() || pfx.Addr().IsMulticast() {
		return netip.Prefix{}, fmt.Errorf(reservedFmt, pfx.Masked().String())
	}
	return pfx.Masked(), nil
}
func writeBypassLines(path, emptyMsg, header string, lines []string) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return fmt.Errorf("%s", emptyMsg)
	}
	var b strings.Builder
	b.WriteString(header + "\n")
	for _, line := range lines {
		b.WriteString(line + "\n")
	}
	return writeOwnedFile0600(cleanPath, []byte(b.String()))
}
func readNonCommentLines(path string) []string {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil
	}
	var lines []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, trimmed)
		}
	}
	return lines
}
func NormalizeBypassCIDRs(raw []string) ([]string, error) {
	seen, out := make(map[string]struct{}, len(raw)), make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		pfx, err := validateIPv4Prefix(s, "无效的 IPv4 CIDR 绕行网段: %q", "不允许将回环或保留网段 (%s) 加入代理绕行列表")
		if err != nil {
			return nil, err
		}
		norm := pfx.String()
		if _, dup := seen[norm]; !dup {
			seen[norm], out = struct{}{}, append(out, norm)
		}
	}
	slices.Sort(out)
	return out, nil
}
func WriteProxyBypassList(path string, cidrs []string) error {
	norm, err := NormalizeBypassCIDRs(cidrs)
	if err != nil {
		return err
	}
	return writeBypassLines(path, "proxy bypass file path must not be empty", "# Managed by singctl VLAN manager: IPv4 CIDRs bypassing sing-box TProxy", norm)
}
func ReadProxyBypassList(path string) []string {
	norm, _ := NormalizeBypassCIDRs(readNonCommentLines(path))
	return norm
}
func SyncRuntimeProxyBypass(ctx context.Context, bypassFile string, cidrs []string) error {
	norm, err := NormalizeBypassCIDRs(cidrs)
	if err != nil {
		return err
	}
	if err := WriteProxyBypassList(bypassFile, norm); err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		applyRuntimeProxyBypass(ctx, norm)
	}
	return nil
}
func applyRuntimeProxyBypass(ctx context.Context, norm []string) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	cctx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 5*time.Second)
	defer cancel()
	if nftPath, err := exec.LookPath("nft"); err == nil {
		var rules [][]string
		for _, cidr := range norm {
			rules = append(rules, []string{"ip", "saddr", cidr, "fib", "daddr", "type", "!=", "local", "accept", "comment", vlanBypassComment})
		}
		if replaceNFTChainRules(cctx, "sing-box", "prerouting", vlanBypassComment, rules, func(c context.Context, _ string, a ...string) ([]byte, error) {
			return defaultSideRouteRunner(c, nftPath, a...)
		}) {
			return
		}
	}
	if iptPath, err := exec.LookPath("iptables"); err == nil && exec.CommandContext(cctx, iptPath, "-t", "mangle", "-L", "SING_BOX", "-n").Run() == nil {
		var specs [][]string
		for _, cidr := range norm {
			specs = append(specs, []string{"-s", cidr, "-m", "addrtype", "!", "--dst-type", "LOCAL", "-m", "comment", "--comment", vlanBypassComment, "-j", "RETURN"})
		}
		replaceIPTablesChainRules(cctx, iptPath, "mangle", "SING_BOX", vlanBypassComment, specs, defaultSideRouteRunner)
	}
}
func SyncFW3SideNoMasqInclude(scriptPath string, cidrs []string, run CommandRunner) error {
	norm, err := NormalizeBypassCIDRs(cidrs)
	if err != nil {
		return err
	}
	var body string
	if len(norm) > 0 {
		var b strings.Builder
		b.WriteString("# Managed by singctl VLAN side-router L3 real-IP passthrough (OpenWrt fw3 include)\n")
		writeFW3ChainCleanup(&b, "", "nat", "postrouting_lan_rule", sideRouteNoMasqComment)
		for _, cidr := range norm {
			fmt.Fprintf(&b, "iptables -w 2 -t nat -I postrouting_lan_rule 1 -s %s -m comment --comment %s -j ACCEPT\n", cidr, sideRouteNoMasqComment)
		}
		body = b.String()
	}
	return syncFW3IncludeScript(cmp.Or(strings.TrimSpace(scriptPath), DefaultFW3SideNoMasqScript), fw3SideNoMasqUCISec, body, run)
}
func SyncFW4SideNoMasqInclude(fw4Root string, cidrs []string) error {
	norm, err := NormalizeBypassCIDRs(cidrs)
	if err != nil {
		return err
	}
	var body string
	if len(norm) > 0 {
		body = fmt.Sprintf("# Managed by singctl VLAN side-router L3 real-IP passthrough\nip saddr { %s } accept comment %q\n", strings.Join(norm, ", "), sideRouteNoMasqComment)
	}
	return syncFW4IncludeFile(fw4Root, fw4SideNoMasqRelPath, body)
}
func validateSideRouterNextHopIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if hasControlOrInject(s) || strings.ContainsAny(s, " \t") {
		return "", fmt.Errorf("旁路由下一跳 IP %q 包含非法字符", raw)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("旁路由下一跳 IP %q 不是合法的 IPv4 地址", raw)
	}
	if !isValidDHCPDNSAddr(addr) {
		return "", fmt.Errorf("不允许将回环或保留 IP (%s) 设为旁路由下一跳", s)
	}
	return addr.String(), nil
}
func NormalizeSideRouteSpec(raw VLANSideRouteSpec) (VLANSideRouteSpec, error) {
	nextHop, err := validateSideRouterNextHopIP(raw.SideRouterIP)
	if err != nil {
		return VLANSideRouteSpec{}, err
	}
	cidrs, err := NormalizeBypassCIDRs(raw.CIDRs)
	if err != nil {
		return VLANSideRouteSpec{}, err
	}
	if len(cidrs) > SideRoutePrefMax-SideRoutePrefBase+1 {
		return VLANSideRouteSpec{}, fmt.Errorf("旁路由托管 VLAN 数量超出上限 (%d)", SideRoutePrefMax-SideRoutePrefBase+1)
	}
	if len(cidrs) == 0 {
		cidrs = nil
	}
	return VLANSideRouteSpec{SideRouterIP: nextHop, CIDRs: cidrs}, nil
}
func WriteSideRouteSpec(path string, spec VLANSideRouteSpec) error {
	norm, err := NormalizeSideRouteSpec(spec)
	if err != nil {
		return err
	}
	lines := make([]string, 0, len(norm.CIDRs)+1)
	if norm.SideRouterIP != "" {
		lines = append(lines, "# side_router_ip="+norm.SideRouterIP)
	}
	return writeBypassLines(path, "side routes file path must not be empty", "# Managed by singctl VLAN side-router PBR", append(lines, norm.CIDRs...))
}
func ReadSideRouteSpec(path string) VLANSideRouteSpec {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return VLANSideRouteSpec{}
	}
	var spec VLANSideRouteSpec
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "# side_router_ip="); ok {
			spec.SideRouterIP = strings.TrimSpace(after)
		} else if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			spec.CIDRs = append(spec.CIDRs, trimmed)
		}
	}
	norm, err := NormalizeSideRouteSpec(spec)
	if err != nil {
		return VLANSideRouteSpec{}
	}
	return norm
}
func defaultSideRouteRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	if (name == "iptables" || name == "ip6tables") && !slices.Contains(args, "-w") {
		_ = os.MkdirAll("/var/run", 0755)
		args = append([]string{"-w", "2"}, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return exec.CommandContext(cctx, name, args...).CombinedOutput()
}
func deleteManagedSideRouteRules(ctx context.Context, run CommandRunner) {
	out, err := run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return
	}
	tableToken := "lookup " + strconv.Itoa(SideRouteTableID)
	for line := range strings.SplitSeq(string(out), "\n") {
		if prefRaw, rest, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			if pref, pErr := strconv.Atoi(strings.TrimSpace(prefRaw)); pErr == nil &&
				((pref >= SideRoutePrefBase-10 && pref <= SideRoutePrefMax+9) || strings.Contains(rest, tableToken)) {
				_, _ = run(ctx, "ip", "-4", "rule", "del", "pref", strconv.Itoa(pref))
			}
		}
	}
}
func deleteManagedNFTRulesByComment(ctx context.Context, table, chain, out, comment string, run CommandRunner) {
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, comment) {
			if _, after, ok := strings.Cut(line, "# handle "); ok {
				if h := strings.Fields(after); len(h) > 0 {
					_, _ = run(ctx, "nft", "delete", "rule", "inet", table, chain, "handle", h[0])
				}
			}
		}
	}
}
func replaceNFTChainRules(ctx context.Context, table, chain, comment string, rules [][]string, run CommandRunner) bool {
	out, err := run(ctx, "nft", "-a", "list", "chain", "inet", table, chain)
	if err != nil || (len(rules) > 0 && !strings.Contains(string(out), "chain "+chain)) {
		return false
	}
	deleteManagedNFTRulesByComment(ctx, table, chain, string(out), comment, run)
	for _, r := range rules {
		_, _ = run(ctx, "nft", append([]string{"insert", "rule", "inet", table, chain}, r...)...)
	}
	return true
}
func replaceIPTablesChainRules(ctx context.Context, bin, table, chain, comment string, specs [][]string, run CommandRunner) {
	listArgs, insPrefix := []string{"-w", "2", "-S", chain}, []string{"-w", "2", "-I", chain, "1"}
	if table != "" {
		listArgs, insPrefix = []string{"-t", table, "-S", chain}, []string{"-t", table, "-I", chain, "1"}
	}
	out, err := run(ctx, bin, listArgs...)
	if err != nil || !strings.Contains(string(out), chain) {
		return
	}
	deleteCommentedIPTablesRules(ctx, bin, table, chain, comment, string(out), run)
	for _, spec := range specs {
		_, _ = run(ctx, bin, append(slices.Clone(insPrefix), spec...)...)
	}
}
func syncSideRouteLANNoMasq(ctx context.Context, cidrs []string, run CommandRunner) {
	var srcnatRules, iptSpecs [][]string
	for _, cidr := range cidrs {
		srcnatRules = append(srcnatRules, []string{"ip", "saddr", cidr, "accept", "comment", sideRouteNoMasqComment})
		iptSpecs = append(iptSpecs, []string{"-s", cidr, "-m", "comment", "--comment", sideRouteNoMasqComment, "-j", "ACCEPT"})
	}
	replaceNFTChainRules(ctx, "fw4", "srcnat_lan", sideRouteNoMasqComment, srcnatRules, run)
	if out, err := run(ctx, "nft", "-a", "list", "chain", "inet", "fw4", "forward"); err == nil && strings.Contains(string(out), "chain forward") {
		fwdText := string(out)
		deleteManagedNFTRulesByComment(ctx, "fw4", "forward", fwdText, sideRouteNoMasqComment, run)
		if len(cidrs) > 0 && (strings.Contains(fwdText, "flow add @") || strings.Contains(fwdText, "flow offload @")) {
			for _, cidr := range cidrs {
				for _, dir := range []string{"daddr", "saddr"} {
					_, _ = run(ctx, "nft", "insert", "rule", "inet", "fw4", "forward", "ip", dir, cidr, "ct", "state", "established,related", "accept", "comment", sideRouteNoMasqComment)
				}
			}
		}
	}
	replaceIPTablesChainRules(ctx, "iptables", "nat", "postrouting_lan_rule", sideRouteNoMasqComment, iptSpecs, run)
}
func withRuntimeLock(ctx context.Context, run CommandRunner, requireRoot bool, mu *sync.Mutex, fn func(context.Context, CommandRunner, bool) error) error {
	ctx, isDefault := cmp.Or(ctx, context.Background()), run == nil
	if isDefault {
		if runtime.GOOS != "linux" || (requireRoot && os.Geteuid() != 0) {
			return nil
		}
		run = defaultSideRouteRunner
	}
	mu.Lock()
	defer mu.Unlock()
	return fn(ctx, run, isDefault)
}
func syncSideIncludesAndRuntime(ctx context.Context, isDefault bool, sideRouterIP string, cidrs []string, runner CommandRunner) {
	if isDefault {
		_ = SyncFW4SideNoMasqInclude(DefaultFW4NftablesDir, cidrs)
		_ = SyncFW4SideDNSBypassInclude(DefaultFW4NftablesDir, sideRouterIP, cidrs)
		if fw3Needed() {
			_ = SyncFW3SideNoMasqInclude(DefaultFW3SideNoMasqScript, cidrs, runner)
			_ = SyncFW3SideDNSBypassInclude(DefaultFW3SideDNSBypassScript, sideRouterIP, cidrs, runner)
		}
	}
	syncSideRouteLANNoMasq(ctx, cidrs, runner)
	applyRuntimeDNSChainRules(ctx, sideRouteDNSComment, sideDNSMatchPairs(sideRouterIP, cidrs), runner)
}
func ApplyRuntimeSideRoutes(ctx context.Context, spec VLANSideRouteSpec, run CommandRunner) error {
	norm, err := NormalizeSideRouteSpec(spec)
	if err != nil {
		return err
	}
	return withRuntimeLock(ctx, run, true, &sideRouteRuntimeMu, func(c context.Context, runner CommandRunner, isDefault bool) error {
		deleteManagedSideRouteRules(c, runner)
		tableStr := strconv.Itoa(SideRouteTableID)
		_, _ = runner(c, "ip", "-4", "route", "flush", "table", tableStr)
		if norm.SideRouterIP == "" || len(norm.CIDRs) == 0 {
			syncSideIncludesAndRuntime(c, isDefault, norm.SideRouterIP, nil, runner)
			return nil
		}
		for _, throwCIDR := range sideRouteThrowCIDRs {
			if out, err := runner(c, "ip", "-4", "route", "replace", "throw", throwCIDR, "table", tableStr); err != nil {
				return fmt.Errorf("configure throw %s in table %s failed: %w (%s)", throwCIDR, tableStr, err, strings.TrimSpace(string(out)))
			}
		}
		if out, err := runner(c, "ip", "-4", "route", "replace", "default", "via", norm.SideRouterIP, "table", tableStr); err != nil {
			return fmt.Errorf("configure default via %s in table %s failed: %w (%s)", norm.SideRouterIP, tableStr, err, strings.TrimSpace(string(out)))
		}
		for i, cidr := range norm.CIDRs {
			if out, err := runner(c, "ip", "-4", "rule", "add", "from", cidr, "lookup", tableStr, "pref", strconv.Itoa(SideRoutePrefBase+i)); err != nil {
				return fmt.Errorf("add ip rule from %s table %s failed: %w (%s)", cidr, tableStr, err, strings.TrimSpace(string(out)))
			}
		}
		syncSideIncludesAndRuntime(c, isDefault, norm.SideRouterIP, norm.CIDRs, runner)
		return nil
	})
}
func SuspendRuntimeSideRoutes(ctx context.Context, run CommandRunner) error {
	return withRuntimeLock(ctx, run, true, &sideRouteRuntimeMu, func(c context.Context, runner CommandRunner, isDefault bool) error {
		deleteManagedSideRouteRules(c, runner)
		syncSideIncludesAndRuntime(c, isDefault, "", nil, runner)
		return nil
	})
}
func ApplySideRoutesWithRetry(ctx context.Context, spec VLANSideRouteSpec, maxAttempts int, retryDelay time.Duration, applyFn func(context.Context, VLANSideRouteSpec) error) error {
	if applyFn == nil {
		return fmt.Errorf("applyFn is required")
	}
	ctx, maxAttempts = cmp.Or(ctx, context.Background()), max(1, maxAttempts)
	var lastErr error
	for attempt := range maxAttempts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if lastErr = applyFn(ctx, spec); lastErr == nil {
			return nil
		}
		if attempt+1 < maxAttempts && retryDelay > 0 {
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}
func SyncRuntimeSideRoutes(ctx context.Context, listPath string, spec VLANSideRouteSpec) error {
	norm, err := NormalizeSideRouteSpec(spec)
	if err != nil {
		return err
	}
	if err := WriteSideRouteSpec(listPath, norm); err != nil {
		return err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	return ApplyRuntimeSideRoutes(ctx, norm, nil)
}
func buildSideRouterFirewallCommands(fwUCI *UCIConfig, zoneName, segID string, enabled bool) []string {
	isoRef, fwdRef := "singctl_side_iso_"+segID, "singctl_side_fwd_"+segID
	var cmds []string
	for _, ref := range []string{isoRef, fwdRef} {
		if fwUCI != nil && fwUCI.ByName(ref) != nil {
			cmds = append(cmds, "delete firewall."+ref)
		}
	}
	if !enabled {
		return cmds
	}
	cmds = append(cmds, uciSetCmds("firewall", isoRef, "rule",
		"name", "SingCtl-Side-Isolate-LAN-"+segID, "src", zoneName, "dest", "lan",
		"family", "ipv4", "proto", "all", "target", "REJECT")...)
	cmds = append(cmds, uciAddListCmds("firewall", isoRef, "dest_ip", isolatedPrivateIPv4CIDRs)...)
	return append(cmds, uciSetCmds("firewall", fwdRef, "rule", "name", "SingCtl-Side-Forward-"+segID, "src", zoneName, "dest", "lan", "proto", "all", "target", "ACCEPT")...)
}
func collectSegmentProxyAndSideCIDRs(segments []Segment, excludeID string, req SaveSegmentRequest, newCIDR string) (bypassCIDRs, sideCIDRs []string) {
	appendMode := func(mode, cidr string) {
		if mode == ProxyModeDirect || mode == ProxyModeSideRouter {
			bypassCIDRs = append(bypassCIDRs, cidr)
		}
		if mode == ProxyModeSideRouter {
			sideCIDRs = append(sideCIDRs, cidr)
		}
	}
	for _, seg := range segments {
		if seg.ID != excludeID && seg.CIDR != "" {
			appendMode(seg.ProxyMode, seg.CIDR)
		}
	}
	if newCIDR != "" {
		appendMode(req.ProxyMode, newCIDR)
	}
	bypassCIDRs, _ = NormalizeBypassCIDRs(bypassCIDRs)
	sideCIDRs, _ = NormalizeBypassCIDRs(sideCIDRs)
	return bypassCIDRs, sideCIDRs
}
func ensureSideRouterEffectiveDNS(ov *Overview, req *SaveSegmentRequest) {
	if req != nil && req.ProxyMode == ProxyModeSideRouter && ov != nil {
		if sideIP := strings.TrimSpace(ov.SideRouterIP); sideIP != "" && len(effectiveCustomDNS(req.DHCPDNS, req.IPAddr)) == 0 {
			req.DHCPDNS = []string{sideIP}
		}
	}
}
func SyncBridgeVLANL2Forward(ctx context.Context, enabled bool, fw4Root, fw3ScriptPath string, run CommandRunner) error {
	return withRuntimeLock(ctx, run, false, &bridgeL2Mu, func(c context.Context, runner CommandRunner, _ bool) error {
		root, scriptPath := cmp.Or(strings.TrimSpace(fw4Root), DefaultFW4NftablesDir), cmp.Or(strings.TrimSpace(fw3ScriptPath), DefaultFW3BridgeL2Script)
		_, nftErr := runner(c, "nft", "--version")
		hasNFT := nftErr == nil
		if !enabled {
			_ = os.Remove(filepath.Join(root, fw4BridgeL2RelPath))
			if hasNFT {
				replaceNFTChainRules(c, "fw4", "forward", bridgeL2Comment, nil, runner)
			}
			for _, ipt := range []string{"iptables", "ip6tables"} {
				replaceIPTablesChainRules(c, ipt, "", "FORWARD", bridgeL2Comment, nil, runner)
			}
			return syncFW3IncludeScript(scriptPath, fw3BridgeL2UCISec, "", runner)
		}
		if hasNFT {
			_ = syncFW4IncludeFile(root, fw4BridgeL2RelPath, "# Managed by singctl DSA bridge vlan_filtering intra-VLAN L2 passthrough\n"+`iifname "br-lan" oifname "br-lan" accept comment "`+bridgeL2Comment+`"`+"\n")
			replaceNFTChainRules(c, "fw4", "forward", bridgeL2Comment, [][]string{{"iifname", "br-lan", "oifname", "br-lan", "accept", "comment", bridgeL2Comment}}, runner)
			return nil
		}
		iptSpecs := [][]string{{"-i", "br-lan", "-o", "br-lan", "-m", "comment", "--comment", bridgeL2Comment, "-j", "ACCEPT"}}
		for _, ipt := range []string{"iptables", "ip6tables"} {
			replaceIPTablesChainRules(c, ipt, "", "FORWARD", bridgeL2Comment, iptSpecs, runner)
		}
		var b strings.Builder
		b.WriteString("# Managed by singctl DSA bridge vlan_filtering intra-VLAN L2 passthrough (OpenWrt fw3 include)\nfor ipt in iptables ip6tables; do\n  command -v \"$ipt\" >/dev/null 2>&1 || continue\n")
		writeFW3ChainCleanup(&b, "  \"$ipt\" -w 2", "", "FORWARD", bridgeL2Comment)
		b.WriteString("  \"$ipt\" -w 2 -I FORWARD 1 -i br-lan -o br-lan -m comment --comment " + bridgeL2Comment + " -j ACCEPT 2>/dev/null || true\ndone\n")
		return syncFW3IncludeScript(scriptPath, fw3BridgeL2UCISec, b.String(), runner)
	})
}
