// 文件职责：实现 Tailscale P2P 防线的 iptables + ip6tables + ipset 独立后端。
package tailscale

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/config"
)

const (
	ApplyModeIPTablesIPSet, DefaultFirewallUserPath, defaultIPSetTimeoutSec = "iptables_ipset", "/etc/firewall.user", 300
	IPTablesChainTSJIT, IPTablesChainTSInACL                                = "SINGCTL_TS_JIT", "SINGCTL_TS_IN_ACL"
	IPTablesChainTSFwdACL, IPTablesChainTSOutACL                            = "SINGCTL_TS_FWD_ACL", "SINGCTL_TS_OUT_ACL"
	tsFirewallUserBegin, tsFirewallUserEnd                                  = "# BEGIN SINGCTL_TS_P2P", "# END SINGCTL_TS_P2P"
)

type IPTablesP2PRuleSet struct {
	ListenPort, JITWindowSec               int
	PayloadFilter                          bool
	V4JIT, V6JIT, V4InACL, V6InACL         [][]string
	V4FwdACL, V6FwdACL, V4OutACL, V6OutACL [][]string
}
type iptPair struct{ v4, v6 [][]string }

func (p *iptPair) add(isV6 bool, rules ...[]string) {
	if isV6 {
		p.v6 = append(p.v6, rules...)
	} else {
		p.v4 = append(p.v4, rules...)
	}
}
func (r IPTablesP2PRuleSet) Digest() string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%d|%v\n", r.ListenPort, r.JITWindowSec, r.PayloadFilter)
	for _, group := range [][][]string{r.V4JIT, r.V6JIT, r.V4InACL, r.V6InACL, r.V4FwdACL, r.V6FwdACL, r.V4OutACL, r.V6OutACL} {
		h.Write([]byte("---\n"))
		for _, args := range group {
			h.Write([]byte(strings.Join(args, " ") + "\n"))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
func RenderIPTablesP2P(cfg config.TailscaleP2PAssistConfig, peers []ResolvedPeerACL, defaultLANCIDR string, now time.Time) (IPTablesP2PRuleSet, error) {
	defaultTargets := parseDefaultLANTargets(defaultLANCIDR)
	resolvedLocal, enforceEgressDrop := resolveEffectiveLocalRules(cfg, defaultTargets)
	return renderIPTablesP2PResolved(cfg, peers, defaultTargets, resolvedLocal, enforceEgressDrop, now)
}
func renderIPTablesP2PResolved(cfg config.TailscaleP2PAssistConfig, peers []ResolvedPeerACL, defaultTargets []LANTarget, resolvedLocal []resolvedLocalRule, enforceEgressDrop bool, now time.Time) (IPTablesP2PRuleSet, error) {
	port, winSec, payloadFilter := cfg.EffectiveListenPort(), cfg.EffectiveJITWindowSec(), cfg.EffectivePayloadFilter()
	estab := []string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}
	inACL, fwdACL := iptPair{v4: [][]string{estab}, v6: [][]string{estab}}, iptPair{v4: [][]string{estab}, v6: [][]string{estab}}
	outACL := iptPair{
		v4: [][]string{{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "ACCEPT"}, {"-s", "100.64.0.0/10", "-j", "ACCEPT"}},
		v6: [][]string{{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "ACCEPT"}, {"-s", "fd7a:115c:a1e0::/48", "-j", "ACCEPT"}},
	}
	var defaultFwdTargets []LANTarget
	for _, lr := range resolvedLocal {
		v6 := lr.target.IsV6
		switch lr.scope {
		case config.TailscaleScopeAllowlist:
			if len(lr.devices) == 0 {
				fwdACL.add(v6, []string{"-d", lr.target.AddrExpr, "-j", "DROP"})
			} else {
				for _, dev := range lr.devices {
					outACL.add(v6, []string{"-s", dev, "-j", "ACCEPT"})
					defaultFwdTargets = append(defaultFwdTargets, LANTarget{Raw: dev, AddrExpr: dev, IsV6: v6})
				}
			}
		case config.TailscaleScopeDenylist:
			for _, dev := range lr.devices {
				outACL.add(v6, []string{"-s", dev, "-j", "DROP"})
				fwdACL.add(v6, []string{"-d", dev, "-j", "DROP"})
			}
			fallthrough
		default:
			outACL.add(v6, []string{"-s", lr.target.AddrExpr, "-j", "ACCEPT"})
			defaultFwdTargets = append(defaultFwdTargets, lr.target)
		}
	}
	tailAct := "RETURN"
	if enforceEgressDrop {
		tailAct = "DROP"
	}
	outACL.v4, outACL.v6 = append(outACL.v4, []string{"-j", tailAct}), append(outACL.v6, []string{"-j", tailAct})
	if err := applyPeerACLs(peers, now, defaultTargets, defaultFwdTargets,
		func(inChain bool, src peerSrcExpr, tgt LANTarget) {
			portStr, rules := strconv.Itoa(tgt.Port), [][]string{{"-s", src.expr, "-d", tgt.AddrExpr, "-j", "ACCEPT"}}
			if tgt.Port > 0 {
				if tgt.Proto == "tcp" || tgt.Proto == "udp" {
					rules = [][]string{{"-s", src.expr, "-d", tgt.AddrExpr, "-p", tgt.Proto, "--dport", portStr, "-j", "ACCEPT"}}
				} else {
					rules = [][]string{{"-s", src.expr, "-d", tgt.AddrExpr, "-p", "tcp", "--dport", portStr, "-j", "ACCEPT"}, {"-s", src.expr, "-d", tgt.AddrExpr, "-p", "udp", "--dport", portStr, "-j", "ACCEPT"}}
				}
			}
			if inChain {
				inACL.add(src.isV6, rules...)
			} else {
				fwdACL.add(src.isV6, rules...)
			}
		},
		func(src peerSrcExpr) {
			inACL.add(src.isV6, []string{"-s", src.expr, "-d", tsTunnelRange(src.isV6), "-j", "ACCEPT"})
		},
		func(inChain bool, src peerSrcExpr) {
			r := []string{"-s", src.expr, "-j", "DROP"}
			if inChain {
				inACL.add(src.isV6, r)
			} else {
				fwdACL.add(src.isV6, r)
			}
		},
	); err != nil {
		return IPTablesP2PRuleSet{}, err
	}
	for _, lr := range resolvedLocal {
		if lr.scope == config.TailscaleScopeAllowlist && len(lr.devices) > 0 {
			for _, dev := range lr.devices {
				fwdACL.add(lr.target.IsV6, []string{"-d", dev, "-j", "RETURN"})
			}
			fwdACL.add(lr.target.IsV6, []string{"-d", lr.target.AddrExpr, "-j", "DROP"})
		}
	}
	return IPTablesP2PRuleSet{ListenPort: port, JITWindowSec: winSec, PayloadFilter: payloadFilter, V4JIT: buildTSJITRules(setTSJITAllow4, false, payloadFilter), V6JIT: buildTSJITRules(setTSJITAllow6, true, payloadFilter), V4InACL: inACL.v4, V6InACL: inACL.v6, V4FwdACL: fwdACL.v4, V6FwdACL: fwdACL.v6, V4OutACL: outACL.v4, V6OutACL: outACL.v6}, nil
}
func buildTSJITRules(setName string, isV6, dropNonWhitelist bool) [][]string {
	rules := [][]string{
		{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}, {"-i", "lo", "-j", "RETURN"},
		{"-m", "set", "--match-set", setName, "src", "-m", "limit", "--limit", "300/sec", "--limit-burst", "600", "-j", "ACCEPT"}, {"-m", "set", "--match-set", setName, "src", "-j", "DROP"},
	}
	cidrs := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	if isV6 {
		cidrs = []string{"fe80::/10", "fc00::/7"}
	}
	for _, c := range cidrs {
		rules = append(rules, []string{"-s", c, "-j", "RETURN"})
	}
	tail := "RETURN"
	if dropNonWhitelist {
		tail = "DROP"
	}
	return append(rules, []string{"-j", tail})
}
func effectiveListenPort(port int) int {
	if port <= 0 || port > 65535 {
		return 41641
	}
	return port
}
func (r IPTablesP2PRuleSet) RenderFirewallUserBlock() string {
	port := effectiveListenPort(r.ListenPort)
	var b strings.Builder
	b.WriteString(tsFirewallUserBegin + "\n# Managed by SingCtl Tailscale P2P Defense (iptables+ipset) — DO NOT EDIT MANUALLY\n")
	b.WriteString("if command -v ipset >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1; then\n")
	fmt.Fprintf(&b, "    ipset create %s hash:ip family inet timeout %d -exist 2>/dev/null || true\n", setTSJITAllow4, defaultIPSetTimeoutSec)
	fmt.Fprintf(&b, "    ipset create %s hash:ip family inet6 timeout %d -exist 2>/dev/null || true\n", setTSJITAllow6, defaultIPSetTimeoutSec)
	writeFirewallUserFamily(&b, "iptables", port, r.V4JIT, r.V4InACL, r.V4FwdACL, r.V4OutACL)
	b.WriteString("    if command -v ip6tables >/dev/null 2>&1; then\n")
	writeFirewallUserFamily(&b, "ip6tables", port, r.V6JIT, r.V6InACL, r.V6FwdACL, r.V6OutACL)
	b.WriteString("    fi\nfi\n" + tsFirewallUserEnd + "\n")
	return b.String()
}

type iptHook struct {
	parent, chain string
	spec          []string
}
type iptChainSpec struct {
	name  string
	rules [][]string
}

func iptHookSpecs(listenPort int) []iptHook {
	return []iptHook{
		{"INPUT", IPTablesChainTSInACL, []string{"-i", "tailscale+", "-m", "comment", "--comment", aclCommentTag, "-j", IPTablesChainTSInACL}},
		{"INPUT", IPTablesChainTSJIT, []string{"-p", "udp", "--dport", strconv.Itoa(listenPort), "-m", "comment", "--comment", jitCommentTag, "-j", IPTablesChainTSJIT}},
		{"FORWARD", IPTablesChainTSFwdACL, []string{"-i", "tailscale+", "-m", "comment", "--comment", aclCommentTag, "-j", IPTablesChainTSFwdACL}},
		{"FORWARD", IPTablesChainTSOutACL, []string{"-o", "tailscale+", "-m", "comment", "--comment", aclCommentTag, "-j", IPTablesChainTSOutACL}},
	}
}
func iptChainSpecs(jit, inACL, fwdACL, outACL [][]string) []iptChainSpec {
	return []iptChainSpec{{IPTablesChainTSJIT, jit}, {IPTablesChainTSInACL, inACL}, {IPTablesChainTSFwdACL, fwdACL}, {IPTablesChainTSOutACL, outACL}}
}
func writeFirewallUserFamily(b *strings.Builder, bin string, port int, jit, inACL, fwdACL, outACL [][]string) {
	indent, cmd, chains := "    ", bin+" -w 5", iptChainSpecs(jit, inACL, fwdACL, outACL)
	if bin == "ip6tables" {
		indent = "        "
	}
	for _, ch := range chains {
		fmt.Fprintf(b, "%s%s -N %s 2>/dev/null || true\n%s%s -F %s\n", indent, cmd, ch.name, indent, cmd, ch.name)
	}
	for _, ch := range chains {
		for _, args := range ch.rules {
			fmt.Fprintf(b, "%s%s -A %s %s\n", indent, cmd, ch.name, strings.Join(args, " "))
		}
	}
	for _, h := range iptHookSpecs(port) {
		specStr := strings.Join(h.spec, " ")
		fmt.Fprintf(b, "%s%s -C %s %s 2>/dev/null || %s -I %s 1 %s\n", indent, cmd, h.parent, specStr, cmd, h.parent, specStr)
	}
}

type IPTablesP2PManager struct {
	Runner             CmdRunner
	LookPath           func(file string) (string, error)
	FirewallUserPath   string
	Now                func() time.Time
	LiveVerifyInterval time.Duration
	mu                 sync.Mutex
	lastDigest         string
	lastLiveVerifyAt   time.Time
}

func (m *IPTablesP2PManager) run(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	return runCmd(m.Runner, ctx, stdin, name, args...)
}
func (m *IPTablesP2PManager) firewallUserPath() string {
	if p := strings.TrimSpace(m.FirewallUserPath); p != "" {
		return p
	}
	for _, probe := range []string{"/etc/openwrt_release", DefaultFirewallUserPath} {
		if _, err := os.Stat(probe); err == nil {
			return DefaultFirewallUserPath
		}
	}
	return ""
}
func (m *IPTablesP2PManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}
func (m *IPTablesP2PManager) verifyInterval() time.Duration {
	if m.LiveVerifyInterval > 0 {
		return m.LiveVerifyInterval
	}
	return defaultP2PLiveVerifyInterval
}
func (m *IPTablesP2PManager) Apply(ctx context.Context, rs IPTablesP2PRuleSet) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	rs.ListenPort = effectiveListenPort(rs.ListenPort)
	if len(rs.V4JIT) == 0 {
		rs.V4JIT = buildTSJITRules(setTSJITAllow4, false, rs.PayloadFilter)
	}
	if len(rs.V6JIT) == 0 {
		rs.V6JIT = buildTSJITRules(setTSJITAllow6, true, rs.PayloadFilter)
	}
	digest := rs.Digest()
	if m.lastDigest == digest {
		if !m.lastLiveVerifyAt.IsZero() && now.Sub(m.lastLiveVerifyAt) < m.verifyInterval() {
			return ApplyModeIPTablesIPSet, nil
		}
		if m.liveChainExists(ctx) {
			_ = m.syncFirewallUserLocked(rs.RenderFirewallUserBlock())
			m.lastLiveVerifyAt = now
			return ApplyModeIPTablesIPSet, nil
		}
	}
	if out, err := m.run(ctx, "", "ipset", "create", setTSJITAllow4, "hash:ip", "family", "inet", "timeout", strconv.Itoa(defaultIPSetTimeoutSec), "-exist"); err != nil {
		return "", fmt.Errorf("ipset create %s failed: %w (%s)", setTSJITAllow4, err, strings.TrimSpace(string(out)))
	}
	_, _ = m.run(ctx, "", "ipset", "create", setTSJITAllow6, "hash:ip", "family", "inet6", "timeout", strconv.Itoa(defaultIPSetTimeoutSec), "-exist")
	if err := m.applyFamilyLocked(ctx, "iptables", rs.ListenPort, rs.V4JIT, rs.V4InACL, rs.V4FwdACL, rs.V4OutACL); err != nil {
		return "", err
	}
	if hasBinary(m.LookPath, "ip6tables") {
		_ = m.applyFamilyLocked(ctx, "ip6tables", rs.ListenPort, rs.V6JIT, rs.V6InACL, rs.V6FwdACL, rs.V6OutACL)
	}
	if err := m.syncFirewallUserLocked(rs.RenderFirewallUserBlock()); err != nil {
		return "", fmt.Errorf("persist %s: %w", m.firewallUserPath(), err)
	}
	m.lastDigest, m.lastLiveVerifyAt = digest, now
	return ApplyModeIPTablesIPSet, nil
}
func (m *IPTablesP2PManager) liveChainExists(ctx context.Context) bool {
	_, err := m.run(ctx, "", "iptables", "-L", IPTablesChainTSJIT, "-n")
	return err == nil
}
func (m *IPTablesP2PManager) applyFamilyLocked(ctx context.Context, bin string, listenPort int, jit, inACL, fwdACL, outACL [][]string) error {
	for _, ch := range iptChainSpecs(jit, inACL, fwdACL, outACL) {
		out, err := m.run(ctx, "", bin, "-N", ch.name)
		if outF, fErr := m.run(ctx, "", bin, "-F", ch.name); fErr != nil {
			if err != nil && !strings.Contains(strings.ToLower(string(out)), "already exists") {
				return fmt.Errorf("%s -N %s failed: %w (%s)", bin, ch.name, err, strings.TrimSpace(string(out)))
			}
			return fmt.Errorf("%s -F %s failed: %w (%s)", bin, ch.name, fErr, strings.TrimSpace(string(outF)))
		}
		for _, ruleArgs := range ch.rules {
			if out, err := m.run(ctx, "", bin, append([]string{"-A", ch.name}, ruleArgs...)...); err != nil {
				return fmt.Errorf("%s -A %s failed: %w (%s)", bin, ch.name, err, strings.TrimSpace(string(out)))
			}
		}
	}
	hooks := iptHookSpecs(listenPort)
	for _, h := range hooks {
		m.detachChainJumps(ctx, bin, h.parent, h.chain)
	}
	for _, h := range hooks {
		if _, err := m.run(ctx, "", bin, append([]string{"-C", h.parent}, h.spec...)...); err != nil {
			if out, iErr := m.run(ctx, "", bin, append([]string{"-I", h.parent, "1"}, h.spec...)...); iErr != nil {
				return fmt.Errorf("%s -I %s failed: %w (%s)", bin, h.parent, iErr, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}
func (m *IPTablesP2PManager) detachChainJumps(ctx context.Context, bin, parent, targetChain string) {
	raw, err := m.run(ctx, "", bin, "-S", parent)
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "-A "+parent+" ") && strings.Contains(trimmed, "-j "+targetChain) {
			if fields := splitIPTablesSpecFields(strings.TrimPrefix(trimmed, "-A "+parent+" ")); len(fields) > 0 {
				_, _ = m.run(ctx, "", bin, append([]string{"-D", parent}, fields...)...)
			}
		}
	}
}
func splitIPTablesSpecFields(spec string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := range len(spec) {
		switch ch := spec[i]; {
		case ch == '"':
			inQuote = !inQuote
		case (ch == ' ' || ch == '\t') && !inQuote:
			if cur.Len() > 0 {
				out, inQuote = append(out, cur.String()), false
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
func (m *IPTablesP2PManager) Remove(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, bin := range []string{"iptables", "ip6tables"} {
		if bin == "ip6tables" && !hasBinary(m.LookPath, "ip6tables") {
			continue
		}
		for _, h := range iptHookSpecs(41641) {
			m.detachChainJumps(ctx, bin, h.parent, h.chain)
		}
		for _, ch := range []string{IPTablesChainTSJIT, IPTablesChainTSInACL, IPTablesChainTSFwdACL, IPTablesChainTSOutACL} {
			_, _ = m.run(ctx, "", bin, "-F", ch)
			_, _ = m.run(ctx, "", bin, "-X", ch)
		}
	}
	for _, setName := range []string{setTSJITAllow4, setTSJITAllow6} {
		_, _ = m.run(ctx, "", "ipset", "flush", setName)
		_, _ = m.run(ctx, "", "ipset", "destroy", setName)
	}
	if err := m.syncFirewallUserLocked(""); err != nil {
		return err
	}
	m.lastDigest, m.lastLiveVerifyAt = "", time.Time{}
	return nil
}
func forEachIPSetPinhole(v4, v6 []netip.Addr, enforceFam bool, fn func(setName string, ip netip.Addr) error) error {
	for _, fam := range []struct {
		set   string
		v6    bool
		addrs []netip.Addr
	}{{setTSJITAllow4, false, v4}, {setTSJITAllow6, true, v6}} {
		for _, rawIP := range fam.addrs {
			if ip := rawIP.Unmap(); ip.IsValid() && (!enforceFam || ip.Is6() == fam.v6) {
				if err := fn(fam.set, ip); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
func (m *IPTablesP2PManager) AddPinhole(ctx context.Context, v4, v6 []netip.Addr, windowSec int) error {
	win := strconv.Itoa(min(max(3, windowSec), 10))
	return forEachIPSetPinhole(v4, v6, true, func(setName string, ip netip.Addr) error {
		if out, err := m.run(ctx, "", "ipset", "add", setName, ip.String(), "timeout", win, "-exist"); err != nil {
			return fmt.Errorf("ipset add %s %s: %w (%s)", setName, ip.String(), err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}
func (m *IPTablesP2PManager) RemovePinhole(ctx context.Context, v4, v6 []netip.Addr) error {
	return forEachIPSetPinhole(v4, v6, false, func(setName string, ip netip.Addr) error {
		if out, err := m.run(ctx, "", "ipset", "del", setName, ip.String(), "-exist"); err != nil && !errors.Is(err, exec.ErrNotFound) && !isMissingErr(err, out, "does not exist", "not in set") {
			return fmt.Errorf("ipset del %s %s: %w (%s)", setName, ip.String(), err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}
func (m *IPTablesP2PManager) ListActivePinholes(ctx context.Context) (int, []string) {
	var ips []string
	for _, setName := range []string{setTSJITAllow4, setTSJITAllow6} {
		if out, err := m.run(ctx, "", "ipset", "list", setName); err == nil && len(out) > 0 {
			ips = append(ips, ParseIPSetMembers(string(out))...)
		}
	}
	slices.Sort(ips)
	ips = slices.Compact(ips)
	return len(ips), ips
}
func ParseIPSetMembers(raw string) []string {
	var out []string
	inMembers := false
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(trimmed, "Members:") {
			inMembers = true
			continue
		}
		if inMembers {
			if fields := strings.Fields(trimmed); len(fields) > 0 {
				if addr, err := netip.ParseAddr(fields[0]); err == nil {
					out = append(out, addr.Unmap().String())
				}
			}
		}
	}
	return out
}
var firewallUserMu sync.Mutex

func syncManagedFirewallUserBlock(targetPath, beginMarker, endMarker, block string) error {
	if targetPath == "" {
		return nil
	}
	firewallUserMu.Lock()
	defer firewallUserMu.Unlock()
	raw, err := os.ReadFile(targetPath)
	if err != nil {
		if os.IsNotExist(err) && block == "" {
			return nil
		}
		if os.IsNotExist(err) {
			return fsx.WriteAtomic0600(targetPath, []byte(block))
		}
		return err
	}
	if updated := upsertManagedBlock(string(raw), beginMarker, endMarker, block); updated != string(raw) {
		return fsx.WriteAtomic0600(targetPath, []byte(updated))
	}
	return nil
}
func (m *IPTablesP2PManager) syncFirewallUserLocked(block string) error {
	return syncManagedFirewallUserBlock(m.firewallUserPath(), tsFirewallUserBegin, tsFirewallUserEnd, block)
}
func upsertManagedBlock(existing, beginMarker, endMarker, newBlock string) string {
	var kept []string
	skipping := false
	for line := range strings.SplitSeq(existing, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed == beginMarker {
			skipping = true
			continue
		} else if skipping {
			if trimmed == endMarker {
				skipping = false
			}
			continue
		}
		kept = append(kept, line)
	}
	base := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if newBlock == "" {
		if base == "" {
			return ""
		}
		return base + "\n"
	}
	blockClean := strings.TrimRight(newBlock, "\n") + "\n"
	if base == "" {
		return blockClean
	}
	return base + "\n\n" + blockClean
}
func (m *FW4Manager) iptablesBackend(lookPath func(string) (string, error)) *IPTablesP2PManager {
	lp := lookPath
	if lp == nil {
		lp = m.LookPath
	}
	if m.iptMgr == nil {
		fwUser := strings.TrimSpace(m.FirewallUserPath)
		if fwUser == "" && strings.TrimSpace(m.BaseDir) != "" {
			fwUser = m.BaseDir + string(os.PathSeparator) + "firewall.user"
		}
		m.iptMgr = &IPTablesP2PManager{Runner: m.Runner, LookPath: lp, FirewallUserPath: fwUser, Now: m.Now, LiveVerifyInterval: m.LiveVerifyInterval}
	} else {
		m.iptMgr.Runner = m.Runner
		m.iptMgr.Now = m.Now
		m.iptMgr.LiveVerifyInterval = m.LiveVerifyInterval
		if lp != nil {
			m.iptMgr.LookPath = lp
		}
	}
	return m.iptMgr
}
