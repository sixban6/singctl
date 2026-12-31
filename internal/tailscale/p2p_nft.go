// 文件职责：负责 Tailscale P2P 防线的 LAN 目标白名单解析、OpenWrt fw4/nftables 基础防线与下游边界 JIT 微窗规则集渲染。
package tailscale

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/config"
)

const (
	DefaultNFTablesDDir, ApplyModeFW4Reload, ApplyModeNFTDirect = "/usr/share/nftables.d", "fw4_reload", "nft_direct"
	jitCommentTag, aclCommentTag, lanJITCommentTag              = "singctl-ts-jit", "singctl-ts-acl", "singctl-ts-lan-jit"
	p2pDropInHdr                                                = "# Managed by SingCtl Tailscale P2P Defense — DO NOT EDIT MANUALLY\n"
	SetTSJITAllow4Name, setTSJITAllow4, setTSJITAllow6          = "TS_JIT_ALLOW4", SetTSJITAllow4Name, "TS_JIT_ALLOW6"
	mapTSLanPunch4, setTSLanPunch6, downstreamPunchMapSize      = "TS_LAN_PUNCH4", "TS_LAN_PUNCH6", 64
	chainJITGuard, chainInputACL, chainForwardACL               = "singctl_ts_jit_guard", "singctl_ts_input_acl", "singctl_ts_forward_acl"
	chainEgressACL, chainLanLearn4, chainLanLearn6              = "singctl_ts_egress_acl", "singctl_ts_lan_learn4", "singctl_ts_lan_learn6"
	chainLanDNAT4, chainLanFwd                                  = "singctl_ts_lan_dnat4", "singctl_ts_lan_fwd"
	// DownstreamV4ReasonLocalTailscaleConflict 标识因本机 tailscaled 占用同一 UDP 监听端口导致下游 IPv4 P2P 协助自动降级。
	DownstreamV4ReasonLocalTailscaleConflict = "local_tailscale_port_conflict"
)

var (
	nftHandleRe            = regexp.MustCompile(`#\s*handle\s+(\d+)\s*$`)
	openBraceSelRe         = regexp.MustCompile(`^(set|map|chain)\s+([A-Za-z0-9_]+)\s*\{`)
	// Layer 2 协议指纹白名单（纯标量 nft 语法，兼容全版本 OpenWrt fw4）：
	// DISCO、WireGuard 数据帧（热路径前置）、经典与后量子 ML-KEM-768 混合握手（156/1356、100/1204，含 Tailscale handshakeRetryMask 0x80000000）、Cookie Reply（72）。
	tailscaleMagicMatchers = []string{
		"@th,64,48 0x5453f09f92ac",
		"@th,64,32 0x04000000 udp length >= 40",
		"@th,64,32 0x01000000 udp length 156",
		"@th,64,32 0x01000000 udp length 1356",
		"@th,64,32 0x01000080 udp length 156",
		"@th,64,32 0x01000080 udp length 1356",
		"@th,64,32 0x02000000 udp length 100",
		"@th,64,32 0x02000000 udp length 1204",
		"@th,64,32 0x02000080 udp length 100",
		"@th,64,32 0x02000080 udp length 1204",
		"@th,64,32 0x03000000 udp length 72",
	}
)

type CmdRunner func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)

func runCmd(r CmdRunner, ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	if r != nil {
		return r(ctx, stdin, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, execx.WithXtablesWait(name, args)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}
func hasBinary(lp func(string) (string, error), name string) bool {
	if lp == nil {
		lp = exec.LookPath
	}
	_, err := lp(name)
	return err == nil
}
func isMissingErr(err error, out []byte, substrs ...string) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	return slices.ContainsFunc(substrs, func(s string) bool { return strings.Contains(msg, s) })
}

type LANTarget struct {
	Raw, AddrExpr, Proto string
	IsV6                 bool
	Port                 int
}

func nftFam(isV6 bool) string {
	if isV6 {
		return "ip6"
	}
	return "ip"
}
func tsTunnelRange(isV6 bool) string {
	if isV6 {
		return "fd7a:115c:a1e0::/48"
	}
	return "100.64.0.0/10"
}
func parsePrefixOrAddr(s string) (expr string, isV6, isCIDR bool, err error) {
	if strings.Contains(s, "/") {
		pfx, pErr := netip.ParsePrefix(s)
		if pErr != nil {
			return "", false, true, pErr
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked()
		return pfx.String(), pfx.Addr().Is6(), true, nil
	}
	addr, aErr := netip.ParseAddr(s)
	if aErr != nil {
		return "", false, false, aErr
	}
	addr = addr.Unmap()
	return addr.String(), addr.Is6(), false, nil
}
func buildLocalRuleMap(rules []config.TailscaleLocalSubnetRule) map[string]config.TailscaleLocalSubnetRule {
	out := make(map[string]config.TailscaleLocalSubnetRule, len(rules))
	for _, r := range rules {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR)); err == nil {
			out[netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked().String()] = r
		}
	}
	return out
}
func parseNormalizedDevices(raw []string) []string {
	var out []string
	for _, d := range raw {
		if addr, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
			out = append(out, addr.Unmap().String())
		}
	}
	return out
}
func ParseAllowedLANTarget(raw string) (LANTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return LANTarget{}, fmt.Errorf("empty allowed_lan_targets entry")
	}
	if strings.ContainsAny(s, ";{}|\n\r\t`$()\\\"' ") {
		return LANTarget{}, fmt.Errorf("invalid characters in allowed_lan_targets entry %q", raw)
	}
	proto, rest, lower := "", s, strings.ToLower(s)
	if strings.HasPrefix(lower, "tcp/") || strings.HasPrefix(lower, "udp/") {
		proto, rest = lower[:3], rest[4:]
	} else if before, _, ok := strings.Cut(lower, "/"); ok && strings.ContainsFunc(before, func(r rune) bool { return r >= 'g' && r <= 'z' }) {
		return LANTarget{}, fmt.Errorf("unsupported protocol prefix in %q (only tcp/ or udp/ allowed)", raw)
	}
	addrPart, portPart := rest, ""
	if strings.HasPrefix(rest, "[") {
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx <= 1 {
			return LANTarget{}, fmt.Errorf("malformed IPv6 bracket target %q", raw)
		}
		addrPart = rest[1:closeIdx]
		if rem := rest[closeIdx+1:]; rem != "" {
			if !strings.HasPrefix(rem, ":") {
				return LANTarget{}, fmt.Errorf("malformed port separator in %q", raw)
			}
			portPart = rem[1:]
		}
	} else if strings.Count(rest, ":") == 1 {
		addrPart, portPart, _ = strings.Cut(rest, ":")
	}
	port := 0
	if portPart != "" {
		var err error
		if port, err = strconv.Atoi(portPart); err != nil || port < 1 || port > 65535 {
			return LANTarget{}, fmt.Errorf("invalid port %q in %q", portPart, raw)
		}
	} else if proto != "" {
		return LANTarget{}, fmt.Errorf("protocol prefix %q requires an explicit port", raw)
	}
	addrExpr, isV6, isCIDR, err := parsePrefixOrAddr(addrPart)
	if err != nil {
		return LANTarget{}, fmt.Errorf("invalid %s %q: %w", map[bool]string{true: "CIDR", false: "IP address"}[isCIDR], raw, err)
	}
	return LANTarget{Raw: s, AddrExpr: addrExpr, IsV6: isV6, Proto: proto, Port: port}, nil
}

type peerSrcExpr struct {
	expr string
	isV6 bool
}
type ResolvedPeerACL struct {
	Config                      config.TailscaleP2PPeerConfig
	TailscaleIPs, PrimaryRoutes []string
}

func (r ResolvedPeerACL) sourceExpressions() []peerSrcExpr {
	candidates := append(append([]string{r.Config.TailscaleIP}, r.TailscaleIPs...), r.PrimaryRoutes...)
	seen, out := make(map[string]struct{}, len(candidates)), []peerSrcExpr(nil)
	for _, raw := range candidates {
		if s := strings.TrimSpace(raw); s != "" {
			if expr, isV6, _, err := parsePrefixOrAddr(s); err == nil {
				if _, dup := seen[expr]; !dup {
					seen[expr], out = struct{}{}, append(out, peerSrcExpr{expr: expr, isV6: isV6})
				}
			}
		}
	}
	return out
}

type FW4DropIns struct {
	TablePre, InputWANPre, InputTailscalePre, ForwardTailscalePre, ForwardEgressPre  string
	ForwardLanLearnPre, ForwardLanV6LearnPre, DstnatPre, ForwardWANPre, SrcnatLanPre string
	DownstreamV4Active, DownstreamV6Active                                           bool
	DownstreamV4Reason, DownstreamV4Warning                                          string
	JITGuardRules, InputACLRules, ForwardACLRules, EgressACLRules                    []string
	LanLearn4Rules, LanLearn6Rules, LanDNAT4Rules, LanFwdRules                       []string
	ListenPort, JITWindowSec                                                         int
	IPTables                                                                         IPTablesP2PRuleSet
}

func (d FW4DropIns) Digest() string {
	h := sha256.New()
	for _, s := range []string{d.TablePre, d.InputWANPre, d.InputTailscalePre, d.ForwardTailscalePre, d.ForwardEgressPre, d.ForwardLanLearnPre, d.ForwardLanV6LearnPre, d.DstnatPre, d.ForwardWANPre, d.SrcnatLanPre} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (d FW4DropIns) RenderDryRunCheckScript() string {
	var b strings.Builder
	b.WriteString("table inet singctl_p2p_dryrun {\n")
	for line := range strings.SplitSeq(d.TablePre, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			b.WriteString(line + "\n")
		}
	}
	addChain := func(name string, rules ...string) {
		fmt.Fprintf(&b, "    chain %s {\n", name)
		for _, r := range rules {
			b.WriteString("        " + r + "\n")
		}
		b.WriteString("    }\n")
	}
	addChain("input_wan", d.inputWANRule())
	addChain("input_tailscale", nftJumpComment(chainInputACL, aclCommentTag))
	addChain("forward_tailscale", nftJumpComment(chainForwardACL, aclCommentTag))
	fwdRules := []string{d.forwardEgressRule()}
	if d.DownstreamV4Active {
		fwdRules = append(fwdRules, nftJumpComment(chainLanLearn4, lanJITCommentTag))
		addChain("dstnat", "type nat hook prerouting priority dstnat; policy accept;", nftJumpComment(chainLanDNAT4, lanJITCommentTag))
		addChain("srcnat_lan", d.srcnatLanBypassRule())
	}
	addChain("forward", fwdRules...)
	if d.DownstreamV6Active {
		addChain("forward_lan", nftJumpComment(chainLanLearn6, lanJITCommentTag))
	}
	if d.DownstreamV4Active || d.DownstreamV6Active {
		addChain("forward_wan", nftJumpComment(chainLanFwd, lanJITCommentTag))
	}
	b.WriteString("}\n")
	return b.String()
}
func nftJumpComment(chain, tag string) string { return fmt.Sprintf(`jump %s comment "%s"`, chain, tag) }
func (d FW4DropIns) inputWANRule() string {
	return fmt.Sprintf(`udp dport %d jump %s comment "%s"`, d.ListenPort, chainJITGuard, jitCommentTag)
}
func (d FW4DropIns) forwardEgressRule() string {
	return fmt.Sprintf(`oifname "tailscale*" jump %s comment "%s"`, chainEgressACL, aclCommentTag)
}
func (d FW4DropIns) srcnatLanBypassRule() string {
	return fmt.Sprintf(`ct status dnat udp dport %d ip saddr @%s return comment "%s"`, d.ListenPort, mapTSLanPunch4, lanJITCommentTag)
}

type resolvedLocalRule struct {
	target  LANTarget
	scope   string
	devices []string
}

func resolveEffectiveLocalRules(cfg config.TailscaleP2PAssistConfig, defaultTargets []LANTarget) ([]resolvedLocalRule, bool) {
	role := strings.ToLower(strings.TrimSpace(cfg.RoleMode))
	enforced := len(defaultTargets) > 0 || role != ""
	if role == "client" || role == "exit" {
		return nil, enforced
	}
	ruleByCIDR := buildLocalRuleMap(cfg.LocalRules)
	resolved := make([]resolvedLocalRule, 0, len(defaultTargets))
	for _, tgt := range defaultTargets {
		item := resolvedLocalRule{target: tgt, scope: config.TailscaleScopeAll}
		if r, ok := ruleByCIDR[tgt.AddrExpr]; ok {
			if normScope, valid := config.NormalizeTailscaleSubnetScope(r.Scope); valid {
				item.scope = normScope
			}
			item.devices = parseNormalizedDevices(r.Devices)
		}
		resolved = append(resolved, item)
	}
	return resolved, enforced
}
func parseDefaultLANTargets(rawCSV string) []LANTarget {
	var targets []LANTarget
	seen := make(map[string]struct{})
	for part := range strings.SplitSeq(rawCSV, ",") {
		p := strings.TrimSpace(part)
		if p == "" || p == "0.0.0.0/0" || p == "::/0" {
			continue
		}
		if parsed, err := ParseAllowedLANTarget(p); err == nil {
			key := fmt.Sprintf("%s|%s|%d", parsed.AddrExpr, parsed.Proto, parsed.Port)
			if _, dup := seen[key]; !dup {
				seen[key], targets = struct{}{}, append(targets, parsed)
			}
		}
	}
	return targets
}
func applyPeerACLs(peers []ResolvedPeerACL, now time.Time, defaultIn, defaultFwd []LANTarget, onAccept func(inChain bool, src peerSrcExpr, tgt LANTarget), onTunnel func(src peerSrcExpr), onDrop func(inChain bool, src peerSrcExpr)) error {
	for _, peer := range peers {
		srcs := peer.sourceExpressions()
		if len(srcs) == 0 {
			continue
		}
		effMode := peer.Config.EffectiveAccessMode(now)
		isBidir := effMode == config.TailscaleAccessBidirectional || effMode == config.TailscaleAccessBidirectionalTimed
		var parsedTargets []LANTarget
		if isBidir {
			for _, rawTarget := range peer.Config.AllowedLANTargets {
				t, err := ParseAllowedLANTarget(rawTarget)
				if err != nil {
					return err
				}
				parsedTargets = append(parsedTargets, t)
			}
		}
		inTargets, fwdTargets, emptyCfg := parsedTargets, parsedTargets, len(peer.Config.AllowedLANTargets) == 0
		if len(parsedTargets) == 0 {
			inTargets, fwdTargets = defaultIn, defaultFwd
		}
		for _, src := range srcs {
			if effMode == config.TailscaleAccessBidirectional {
				for _, tgt := range inTargets {
					if src.isV6 == tgt.IsV6 {
						onAccept(true, src, tgt)
					}
				}
				if emptyCfg {
					onTunnel(src)
				}
			}
			onDrop(true, src)
			if isBidir {
				for _, tgt := range fwdTargets {
					if src.isV6 == tgt.IsV6 {
						onAccept(false, src, tgt)
					}
				}
			}
			onDrop(false, src)
		}
	}
	return nil
}
func renderNFTEgressAndLocalIngress(localRules []resolvedLocalRule, enforceEgressDrop bool) (egress, localIngress []string) {
	egress = []string{"ct state { established, related } ct direction reply counter accept", "ip saddr 100.64.0.0/10 counter accept", "ip6 saddr fd7a:115c:a1e0::/48 counter accept"}
	for _, lr := range localRules {
		fam := nftFam(lr.target.IsV6)
		switch lr.scope {
		case config.TailscaleScopeAllowlist:
			for _, dev := range lr.devices {
				egress = append(egress, fmt.Sprintf("%s saddr %s counter accept", fam, dev))
			}
			if len(lr.devices) == 0 {
				localIngress = append(localIngress, fmt.Sprintf("%s daddr %s counter drop", fam, lr.target.AddrExpr))
			} else {
				localIngress = append(localIngress, fmt.Sprintf("%s daddr %s %s daddr != { %s } counter drop", fam, lr.target.AddrExpr, fam, strings.Join(lr.devices, ", ")))
			}
		case config.TailscaleScopeDenylist:
			for _, dev := range lr.devices {
				egress = append(egress, fmt.Sprintf("%s saddr %s counter drop", fam, dev))
				localIngress = append(localIngress, fmt.Sprintf("%s daddr %s counter drop", fam, dev))
			}
			fallthrough
		default:
			egress = append(egress, fmt.Sprintf("%s saddr %s counter accept", fam, lr.target.AddrExpr))
		}
	}
	if enforceEgressDrop {
		return append(egress, "counter drop"), localIngress
	}
	return append(egress, "return"), localIngress
}
func appendNFTACLAcceptRules(dst []string, srcExpr string, srcIsV6 bool, tgt LANTarget) []string {
	fam := nftFam(srcIsV6)
	switch {
	case tgt.Port == 0:
		return append(dst, fmt.Sprintf("%s saddr %s %s daddr %s counter accept", fam, srcExpr, fam, tgt.AddrExpr))
	case tgt.Proto == "tcp" || tgt.Proto == "udp":
		return append(dst, fmt.Sprintf("%s saddr %s %s daddr %s %s dport %d counter accept", fam, srcExpr, fam, tgt.AddrExpr, tgt.Proto, tgt.Port))
	default:
		return append(dst, fmt.Sprintf("%s saddr %s %s daddr %s meta l4proto { tcp, udp } th dport %d counter accept", fam, srcExpr, fam, tgt.AddrExpr, tgt.Port))
	}
}
func RenderFW4DropIns(cfg config.TailscaleP2PAssistConfig, peers []ResolvedPeerACL, defaultLANCIDR string, now time.Time) (FW4DropIns, error) {
	port, winSec := cfg.EffectiveListenPort(), cfg.EffectiveJITWindowSec()
	jitGuard := appendMagicVariants([]string{
		fmt.Sprintf("udp dport != %d return", port), fmt.Sprintf("meta nfproto ipv4 ip saddr != @%s return", setTSJITAllow4),
		fmt.Sprintf("meta nfproto ipv6 ip6 saddr != @%s return", setTSJITAllow6), "limit rate over 300/second burst 600 packets counter drop",
	}, cfg.EffectivePayloadFilter(), append(append([]string(nil), tailscaleMagicMatchers...), "@th,96,32 0x2112a442 udp length >= 28"), func(pfx string) string { return pfx + "counter accept" })
	if cfg.EffectivePayloadFilter() {
		jitGuard = append(jitGuard, "counter drop")
	}
	defaultTargets := parseDefaultLANTargets(defaultLANCIDR)
	resolvedLocal, enforceEgressDrop := resolveEffectiveLocalRules(cfg, defaultTargets)
	egressACLRules, forwardACLRules := renderNFTEgressAndLocalIngress(resolvedLocal, enforceEgressDrop)
	var inputACLRules []string
	if err := applyPeerACLs(peers, now, defaultTargets, defaultTargets,
		func(inChain bool, src peerSrcExpr, tgt LANTarget) {
			if inChain {
				inputACLRules = appendNFTACLAcceptRules(inputACLRules, src.expr, src.isV6, tgt)
			} else {
				forwardACLRules = appendNFTACLAcceptRules(forwardACLRules, src.expr, src.isV6, tgt)
			}
		},
		func(src peerSrcExpr) {
			fam := nftFam(src.isV6)
			inputACLRules = append(inputACLRules, fmt.Sprintf("%s saddr %s %s daddr %s counter accept", fam, src.expr, fam, tsTunnelRange(src.isV6)))
		},
		func(inChain bool, src peerSrcExpr) {
			rule := fmt.Sprintf("%s saddr %s counter drop", nftFam(src.isV6), src.expr)
			if inChain {
				inputACLRules = append(inputACLRules, rule)
			} else {
				forwardACLRules = append(forwardACLRules, rule)
			}
		},
	); err != nil {
		return FW4DropIns{}, err
	}
	var tb strings.Builder
	tb.WriteString(p2pDropInHdr)
	fmt.Fprintf(&tb, "set %s {\n    type ipv4_addr\n    flags timeout\n    timeout %ds\n}\n\nset %s {\n    type ipv6_addr\n    flags timeout\n    timeout %ds\n}\n\n", setTSJITAllow4, winSec, setTSJITAllow6, winSec)
	for _, ch := range []struct {
		name  string
		rules []string
	}{{chainJITGuard, jitGuard}, {chainInputACL, inputACLRules}, {chainForwardACL, forwardACLRules}, {chainEgressACL, egressACLRules}} {
		writeChainBlock(&tb, ch.name, ch.rules)
		tb.WriteByte('\n')
	}
	iptRules, err := renderIPTablesP2PResolved(cfg, peers, defaultTargets, resolvedLocal, enforceEgressDrop, now)
	if err != nil {
		return FW4DropIns{}, err
	}
	return FW4DropIns{
		TablePre: strings.TrimSuffix(tb.String(), "\n"), InputWANPre: p2pDropInHdr + (&FW4DropIns{ListenPort: port}).inputWANRule() + "\n",
		InputTailscalePre: p2pDropInHdr + nftJumpComment(chainInputACL, aclCommentTag) + "\n", ForwardTailscalePre: p2pDropInHdr + nftJumpComment(chainForwardACL, aclCommentTag) + "\n",
		ForwardEgressPre: p2pDropInHdr + (&FW4DropIns{}).forwardEgressRule() + "\n",
		JITGuardRules:    jitGuard, InputACLRules: inputACLRules, ForwardACLRules: forwardACLRules, EgressACLRules: egressACLRules, ListenPort: port, JITWindowSec: winSec, IPTables: iptRules,
	}, nil
}

type FW4RenderOptions struct{ LocalTailscaleRunning bool }

// EvaluateDownstreamV4Conflict 判断在配置了下游设备边界微窗时是否因本机 tailscaled 占用同一 UDP 端口而触发 IPv4 降级冲突。
func EvaluateDownstreamV4Conflict(cfg config.TailscaleP2PAssistConfig, localTailscaleRunning bool) (reason, warning string) {
	if !cfg.EffectiveDownstreamAssist() || !localTailscaleRunning {
		return "", ""
	}
	port := cfg.EffectiveListenPort()
	altPort := port + 1
	if altPort > 65535 {
		altPort = port - 1
	}
	return DownstreamV4ReasonLocalTailscaleConflict, fmt.Sprintf(
		"下游设备 IPv4 P2P 边界微窗已自动降级（仅保留 IPv6 协助）：本机 tailscaled 正在运行并占用 UDP %d，为避免端口冲突已禁用 IPv4 下游协助（下游二级路由/NAS 在对端对称 NAT 且无 IPv6 时将无法直连并回退 DERP）。修复建议：停止本机 Tailscale 释放 UDP %d，或将下游设备 Tailscale 切换至独立 UDP 端口（如 %d）并配置放行；若无下游设备协助需求，可关闭 downstream_assist。",
		port, port, altPort,
	)
}

func RenderFW4DropInsWithOptions(cfg config.TailscaleP2PAssistConfig, peers []ResolvedPeerACL, defaultLANCIDR string, now time.Time, opts FW4RenderOptions) (FW4DropIns, error) {
	base, err := RenderFW4DropIns(cfg, peers, defaultLANCIDR, now)
	if err != nil || !cfg.EffectiveDownstreamAssist() {
		return base, err
	}
	port, winSec, pf := base.ListenPort, base.JITWindowSec, cfg.EffectivePayloadFilter()
	v4Active, v6Active := !opts.LocalTailscaleRunning, true
	base.DownstreamV4Active, base.DownstreamV6Active = v4Active, v6Active
	base.DownstreamV4Reason, base.DownstreamV4Warning = EvaluateDownstreamV4Conflict(cfg, opts.LocalTailscaleRunning)
	var extra strings.Builder
	if v4Active {
		fmt.Fprintf(&extra, "\nmap %s {\n    type ipv4_addr : ipv4_addr\n    size %d\n    flags dynamic, timeout\n    timeout %ds\n}\n", mapTSLanPunch4, downstreamPunchMapSize, winSec)
		base.LanLearn4Rules = appendMagicVariants([]string{fmt.Sprintf("udp sport != %d return", port), "udp dport 3478 return", "ip saddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return", "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 } return"}, pf, tailscaleMagicMatchers, func(pfx string) string {
			return fmt.Sprintf("%supdate @%s { ip daddr timeout %ds : ip saddr } return", pfx, mapTSLanPunch4, winSec)
		})
		base.LanDNAT4Rules = appendMagicVariants([]string{fmt.Sprintf("udp dport != %d return", port), "fib daddr type != local return", fmt.Sprintf("ip saddr != @%s return", mapTSLanPunch4), "limit rate over 300/second burst 600 packets return"}, pf, tailscaleMagicMatchers, func(pfx string) string {
			return fmt.Sprintf("udp dport %d %scounter dnat ip to ip saddr map @%s : %d", port, pfx, mapTSLanPunch4, port)
		})
		base.ForwardLanLearnPre, base.DstnatPre, base.SrcnatLanPre = p2pDropInHdr+nftJumpComment(chainLanLearn4, lanJITCommentTag)+"\n", p2pDropInHdr+nftJumpComment(chainLanDNAT4, lanJITCommentTag)+"\n", p2pDropInHdr+base.srcnatLanBypassRule()+"\n"
		base.LanFwdRules = append(base.LanFwdRules, fmt.Sprintf("ct status dnat udp dport %d ip saddr @%s counter accept", port, mapTSLanPunch4))
	}
	if v6Active {
		fmt.Fprintf(&extra, "\nset %s {\n    type ipv6_addr . ipv6_addr\n    size %d\n    flags dynamic, timeout\n    timeout %ds\n}\n", setTSLanPunch6, downstreamPunchMapSize, winSec)
		base.LanLearn6Rules = appendMagicVariants([]string{fmt.Sprintf("udp sport != %d return", port), "udp dport 3478 return", "ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return"}, pf, tailscaleMagicMatchers, func(pfx string) string {
			return fmt.Sprintf("%supdate @%s { ip6 daddr . ip6 saddr timeout %ds } return", pfx, setTSLanPunch6, winSec)
		})
		base.ForwardLanV6LearnPre = p2pDropInHdr + nftJumpComment(chainLanLearn6, lanJITCommentTag) + "\n"
		base.LanFwdRules = appendMagicVariants(base.LanFwdRules, pf, tailscaleMagicMatchers, func(pfx string) string {
			return fmt.Sprintf("udp dport %d ip6 saddr . ip6 daddr @%s limit rate 300/second burst 600 packets %scounter accept", port, setTSLanPunch6, pfx)
		})
	}
	base.ForwardWANPre = p2pDropInHdr + nftJumpComment(chainLanFwd, lanJITCommentTag) + "\n"
	for _, ch := range []struct {
		active bool
		name   string
		rules  []string
	}{{v4Active, chainLanLearn4, base.LanLearn4Rules}, {v4Active, chainLanDNAT4, base.LanDNAT4Rules}, {v6Active, chainLanLearn6, base.LanLearn6Rules}, {true, chainLanFwd, base.LanFwdRules}} {
		if ch.active {
			extra.WriteByte('\n')
			writeChainBlock(&extra, ch.name, ch.rules)
		}
	}
	base.TablePre += extra.String()
	return base, nil
}
func appendMagicVariants(dst []string, payloadFilter bool, matchers []string, build func(prefix string) string) []string {
	if !payloadFilter {
		return append(dst, build(""))
	}
	for _, m := range matchers {
		dst = append(dst, build(m+" "))
	}
	return dst
}
func writeChainBlock(b *strings.Builder, name string, rules []string) {
	fmt.Fprintf(b, "chain %s {\n", name)
	for _, r := range rules {
		fmt.Fprintf(b, "    %s\n", r)
	}
	b.WriteString("}\n")
}
