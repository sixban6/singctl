// 文件职责：负责 OpenWrt fw4 drop-in 落盘重载、原子 nftables 直写兜底及动态 JIT 打洞白名单集合管理。
package tailscale

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type FW4Manager struct {
	BaseDir, FirewallUserPath string
	Runner                    CmdRunner
	LookPath                  func(file string) (string, error)
	Now                       func() time.Time
	LiveVerifyInterval        time.Duration
	mu                        sync.Mutex
	lastDigest, lastApplyMode string
	lastLiveVerifyAt          time.Time
	iptMgr                    *IPTablesP2PManager
}
type fw4DropInEntry struct{ path, content string }

const defaultP2PLiveVerifyInterval = 60 * time.Second

func (m *FW4Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}
func (m *FW4Manager) verifyInterval() time.Duration {
	if m.LiveVerifyInterval > 0 {
		return m.LiveVerifyInterval
	}
	return defaultP2PLiveVerifyInterval
}
func (m *FW4Manager) dropInEntries(d FW4DropIns) []fw4DropInEntry {
	base := cmp.Or(strings.TrimSpace(m.BaseDir), DefaultNFTablesDDir)
	j := func(parts ...string) string { return filepath.Join(append([]string{base}, parts...)...) }
	return []fw4DropInEntry{
		{j("table-pre", "singctl-ts-jit.nft"), d.TablePre}, {j("chain-pre", "input_wan", "singctl-ts-jit.nft"), d.InputWANPre},
		{j("chain-pre", "input_tailscale", "singctl-ts-acl.nft"), d.InputTailscalePre}, {j("chain-pre", "forward_tailscale", "singctl-ts-acl.nft"), d.ForwardTailscalePre},
		{j("chain-pre", "forward", "singctl-ts-egress.nft"), d.ForwardEgressPre}, {j("chain-pre", "forward", "singctl-ts-lan-jit.nft"), d.ForwardLanLearnPre},
		{j("chain-pre", "forward_lan", "singctl-ts-lan-jit.nft"), d.ForwardLanV6LearnPre}, {j("chain-pre", "forward_wan", "singctl-ts-lan-jit.nft"), d.ForwardWANPre},
		{j("chain-pre", "dstnat", "singctl-ts-lan-jit.nft"), d.DstnatPre}, {j("chain-pre", "srcnat_lan", "singctl-ts-lan-jit.nft"), d.SrcnatLanPre},
	}
}
func (m *FW4Manager) shouldUseIPTablesLocked(lookPath func(string) (string, error)) bool {
	if m.lastApplyMode == ApplyModeIPTablesIPSet {
		return true
	}
	lp := lookPath
	if lp == nil {
		lp = m.LookPath
	}
	if lp == nil {
		if m.Runner != nil {
			return false
		}
		lp = exec.LookPath
	}
	return !hasBinary(lp, "nft") && hasBinary(lp, "iptables")
}
func (m *FW4Manager) iptBackendIfActive() *IPTablesP2PManager {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shouldUseIPTablesLocked(nil) {
		return m.iptablesBackend(nil)
	}
	return nil
}
func (m *FW4Manager) run(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	return runCmd(m.Runner, ctx, stdin, name, args...)
}

type fileSnapshot struct {
	existed bool
	data    []byte
}

func snapshotDropIns(entries []fw4DropInEntry) map[string]fileSnapshot {
	snaps := make(map[string]fileSnapshot, len(entries))
	for _, e := range entries {
		data, err := os.ReadFile(e.path)
		snaps[e.path] = fileSnapshot{existed: err == nil, data: data}
	}
	return snaps
}
func restoreFiles(snaps map[string]fileSnapshot) {
	for p, s := range snaps {
		if s.existed {
			_ = os.MkdirAll(filepath.Dir(p), 0755)
			_ = os.WriteFile(p, s.data, 0644)
		} else {
			_ = os.Remove(p)
		}
	}
}
func writeDropInFiles(entries []fw4DropInEntry) error {
	for _, e := range entries {
		if e.content == "" {
			if err := os.Remove(e.path); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove stale drop-in %s: %w", e.path, err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(e.path), 0755); err != nil {
			return fmt.Errorf("create nftables drop-in dir: %w", err)
		}
		tmp := e.path + ".tmp"
		if err := os.WriteFile(tmp, []byte(e.content), 0644); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("write %s: %w", e.path, err)
		}
		if err := os.Rename(tmp, e.path); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("rename %s: %w", e.path, err)
		}
	}
	return nil
}
func (m *FW4Manager) Apply(ctx context.Context, d FW4DropIns) (string, error) {
	return m.applyWithLookPath(ctx, d, nil)
}
func (m *FW4Manager) applyWithLookPath(ctx context.Context, d FW4DropIns, lookPath func(string) (string, error)) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.shouldUseIPTablesLocked(lookPath) {
		rs := d.IPTables
		rs.ListenPort, rs.JITWindowSec = cmp.Or(rs.ListenPort, d.ListenPort), cmp.Or(rs.JITWindowSec, d.JITWindowSec)
		mode, err := m.iptablesBackend(lookPath).Apply(ctx, rs)
		if err != nil {
			return "", err
		}
		m.lastApplyMode, m.lastDigest, m.lastLiveVerifyAt = mode, rs.Digest(), now
		return mode, nil
	}
	digest := d.Digest()
	if m.lastDigest == digest && m.lastApplyMode != "" && !m.lastLiveVerifyAt.IsZero() && now.Sub(m.lastLiveVerifyAt) < m.verifyInterval() {
		return m.lastApplyMode, nil
	}
	entries := m.dropInEntries(d)
	snaps := snapshotDropIns(entries)
	filesMatch := !slices.ContainsFunc(entries, func(e fw4DropInEntry) bool {
		s := snaps[e.path]
		return (e.content == "" && s.existed) || (e.content != "" && (!s.existed || string(s.data) != e.content))
	})
	if filesMatch && m.lastDigest == digest && m.liveChainExists(ctx) {
		m.lastLiveVerifyAt = now
		return cmp.Or(m.lastApplyMode, ApplyModeFW4Reload), nil
	}
	if out, err := m.run(ctx, d.RenderDryRunCheckScript(), "nft", "-c", "-f", "-"); err != nil {
		return "", fmt.Errorf("nft syntax self-check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := writeDropInFiles(entries); err != nil {
		restoreFiles(snaps)
		return "", err
	}
	if _, err := m.run(ctx, "", "fw4", "check"); err == nil {
		if out, reloadErr := m.run(ctx, "", "fw4", "reload"); reloadErr != nil {
			restoreFiles(snaps)
			_, _ = m.run(ctx, "", "fw4", "reload")
			return "", fmt.Errorf("fw4 reload failed: %w (%s)", reloadErr, strings.TrimSpace(string(out)))
		}
		m.lastDigest, m.lastApplyMode, m.lastLiveVerifyAt = digest, ApplyModeFW4Reload, now
		return ApplyModeFW4Reload, nil
	}
	if err := m.applyNFTDirect(ctx, d); err != nil {
		restoreFiles(snaps)
		return "", err
	}
	m.lastDigest, m.lastApplyMode, m.lastLiveVerifyAt = digest, ApplyModeNFTDirect, now
	return ApplyModeNFTDirect, nil
}
func (m *FW4Manager) liveChainExists(ctx context.Context) bool {
	_, err := m.run(ctx, "", "nft", "list", "chain", "inet", "fw4", chainJITGuard)
	return err == nil
}

var fw4ParentChains = map[string]bool{"input_wan": true, "input_tailscale": true, "forward_tailscale": true, "forward": true, "forward_lan": true, "forward_wan": true, "dstnat": true, "srcnat_lan": true}

type fw4TableInspection struct {
	setsPresent, mapsPresent, chainsPresent map[string]bool
	taggedHandles                           map[string][]int
}

func parseFW4Inspection(raw string) fw4TableInspection {
	res := fw4TableInspection{setsPresent: make(map[string]bool), mapsPresent: make(map[string]bool), chainsPresent: make(map[string]bool), taggedHandles: make(map[string][]int)}
	var curKind, curName string
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if m := openBraceSelRe.FindStringSubmatch(trimmed); len(m) == 3 {
			curKind, curName = m[1], m[2]
			if kindMap := map[string]map[string]bool{"set": res.setsPresent, "map": res.mapsPresent, "chain": res.chainsPresent}[curKind]; kindMap != nil {
				kindMap[curName] = true
			}
			continue
		}
		if trimmed == "}" {
			curKind, curName = "", ""
			continue
		}
		if curKind == "chain" && fw4ParentChains[curName] && (strings.Contains(trimmed, jitCommentTag) || strings.Contains(trimmed, aclCommentTag) || strings.Contains(trimmed, lanJITCommentTag)) {
			if hm := nftHandleRe.FindStringSubmatch(trimmed); len(hm) == 2 {
				if h, err := strconv.Atoi(hm[1]); err == nil && h > 0 {
					res.taggedHandles[curName] = append(res.taggedHandles[curName], h)
				}
			}
		}
	}
	return res
}
func writeNFTDropChains(b *strings.Builder, insp fw4TableInspection, chains ...string) {
	for _, ch := range chains {
		if insp.chainsPresent[ch] {
			fmt.Fprintf(b, "flush chain inet fw4 %s\ndelete chain inet fw4 %s\n", ch, ch)
		}
	}
}
func writeNFTDeleteObjs(b *strings.Builder, kind string, present map[string]bool, names ...string) {
	for _, name := range names {
		if present[name] {
			fmt.Fprintf(b, "delete %s inet fw4 %s\n", kind, name)
		}
	}
}
func writeNFTClearHandles(b *strings.Builder, insp fw4TableInspection, parent string) {
	for _, h := range insp.taggedHandles[parent] {
		fmt.Fprintf(b, "delete rule inet fw4 %s handle %d\n", parent, h)
	}
}
func (m *FW4Manager) applyNFTDirect(ctx context.Context, d FW4DropIns) error {
	raw, err := m.run(ctx, "", "nft", "-a", "list", "table", "inet", "fw4")
	if err != nil {
		return fmt.Errorf("fw4 check failed and table inet fw4 unavailable for atomic nft reconcile: %w (%s)", err, strings.TrimSpace(string(raw)))
	}
	insp := parseFW4Inspection(string(raw))
	var b strings.Builder
	for _, s := range []struct {
		need    bool
		declFmt string
	}{
		{!insp.setsPresent[setTSJITAllow4], fmt.Sprintf("add set inet fw4 %s { type ipv4_addr; flags timeout; timeout %ds; }\n", setTSJITAllow4, d.JITWindowSec)},
		{!insp.setsPresent[setTSJITAllow6], fmt.Sprintf("add set inet fw4 %s { type ipv6_addr; flags timeout; timeout %ds; }\n", setTSJITAllow6, d.JITWindowSec)},
		{d.DownstreamV4Active && !insp.mapsPresent[mapTSLanPunch4], fmt.Sprintf("add map inet fw4 %s { type ipv4_addr : ipv4_addr; size %d; flags dynamic, timeout; timeout %ds; }\n", mapTSLanPunch4, downstreamPunchMapSize, d.JITWindowSec)},
		{d.DownstreamV6Active && !insp.setsPresent[setTSLanPunch6], fmt.Sprintf("add set inet fw4 %s { type ipv6_addr . ipv6_addr; size %d; flags dynamic, timeout; timeout %ds; }\n", setTSLanPunch6, downstreamPunchMapSize, d.JITWindowSec)},
	} {
		if s.need {
			b.WriteString(s.declFmt)
		}
	}
	for _, ch := range []struct {
		active bool
		name   string
		rules  []string
	}{
		{true, chainJITGuard, d.JITGuardRules}, {true, chainInputACL, d.InputACLRules},
		{true, chainForwardACL, d.ForwardACLRules}, {true, chainEgressACL, d.EgressACLRules},
		{d.DownstreamV4Active, chainLanLearn4, d.LanLearn4Rules}, {d.DownstreamV4Active, chainLanDNAT4, d.LanDNAT4Rules},
		{d.DownstreamV6Active, chainLanLearn6, d.LanLearn6Rules}, {d.DownstreamV4Active || d.DownstreamV6Active, chainLanFwd, d.LanFwdRules},
	} {
		if ch.active {
			fmt.Fprintf(&b, "add chain inet fw4 %s\nflush chain inet fw4 %s\n", ch.name, ch.name)
			for _, r := range ch.rules {
				fmt.Fprintf(&b, "add rule inet fw4 %s %s\n", ch.name, r)
			}
		}
	}
	patchJump := func(parent string, active bool, ruleExprs ...string) {
		writeNFTClearHandles(&b, insp, parent)
		if active && insp.chainsPresent[parent] {
			for _, expr := range ruleExprs {
				if expr != "" {
					fmt.Fprintf(&b, "insert rule inet fw4 %s %s\n", parent, expr)
				}
			}
		}
	}
	patchJump("input_wan", true, d.inputWANRule())
	patchJump("input_tailscale", true, nftJumpComment(chainInputACL, aclCommentTag))
	patchJump("forward_tailscale", true, nftJumpComment(chainForwardACL, aclCommentTag))
	fwdExprs := []string{d.forwardEgressRule()}
	if d.DownstreamV4Active {
		fwdExprs = []string{nftJumpComment(chainLanLearn4, lanJITCommentTag), d.forwardEgressRule()}
	}
	patchJump("forward", true, fwdExprs...)
	patchJump("forward_lan", d.DownstreamV6Active, nftJumpComment(chainLanLearn6, lanJITCommentTag))
	patchJump("forward_wan", d.DownstreamV4Active || d.DownstreamV6Active, nftJumpComment(chainLanFwd, lanJITCommentTag))
	patchJump("dstnat", d.DownstreamV4Active, nftJumpComment(chainLanDNAT4, lanJITCommentTag))
	patchJump("srcnat_lan", d.DownstreamV4Active, d.srcnatLanBypassRule())
	if !d.DownstreamV4Active {
		writeNFTDropChains(&b, insp, chainLanLearn4, chainLanDNAT4)
		writeNFTDeleteObjs(&b, "map", insp.mapsPresent, mapTSLanPunch4)
	}
	if !d.DownstreamV6Active {
		writeNFTDropChains(&b, insp, chainLanLearn6)
		writeNFTDeleteObjs(&b, "set", insp.setsPresent, setTSLanPunch6)
	}
	if !d.DownstreamV4Active && !d.DownstreamV6Active {
		writeNFTDropChains(&b, insp, chainLanFwd)
	}
	script := b.String()
	for _, op := range []struct {
		label string
		args  []string
	}{{"check", []string{"-c", "-f", "-"}}, {"apply", []string{"-f", "-"}}} {
		if out, err := m.run(ctx, script, "nft", op.args...); err != nil {
			return fmt.Errorf("atomic nft patch %s failed: %w (%s)", op.label, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
func (m *FW4Manager) Remove(ctx context.Context) error { return m.removeWithLookPath(ctx, nil) }
func (m *FW4Manager) removeWithLookPath(ctx context.Context, lookPath func(string) (string, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shouldUseIPTablesLocked(lookPath) {
		err := m.iptablesBackend(lookPath).Remove(ctx)
		m.lastDigest, m.lastApplyMode, m.lastLiveVerifyAt = "", "", time.Time{}
		return err
	}
	entries := m.dropInEntries(FW4DropIns{})
	snaps := snapshotDropIns(entries)
	anyRemoved := slices.ContainsFunc(entries, func(e fw4DropInEntry) bool { return snaps[e.path].existed })
	for _, e := range entries {
		if err := os.Remove(e.path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove drop-in %s: %w", e.path, err)
		}
	}
	if _, err := m.run(ctx, "", "fw4", "check"); err == nil {
		if anyRemoved || m.liveChainExists(ctx) {
			if out, reloadErr := m.run(ctx, "", "fw4", "reload"); reloadErr != nil {
				restoreFiles(snaps)
				return fmt.Errorf("fw4 reload after remove failed: %w (%s)", reloadErr, strings.TrimSpace(string(out)))
			}
		}
		m.lastDigest, m.lastApplyMode, m.lastLiveVerifyAt = "", "", time.Time{}
		return nil
	}
	if raw, err := m.run(ctx, "", "nft", "-a", "list", "table", "inet", "fw4"); err == nil {
		insp := parseFW4Inspection(string(raw))
		var b strings.Builder
		for parent := range fw4ParentChains {
			writeNFTClearHandles(&b, insp, parent)
		}
		writeNFTDropChains(&b, insp, chainJITGuard, chainInputACL, chainForwardACL, chainEgressACL, chainLanLearn4, chainLanLearn6, chainLanDNAT4, chainLanFwd)
		writeNFTDeleteObjs(&b, "set", insp.setsPresent, setTSJITAllow4, setTSJITAllow6, setTSLanPunch6)
		writeNFTDeleteObjs(&b, "map", insp.mapsPresent, mapTSLanPunch4)
		if b.Len() > 0 {
			if out, rErr := m.run(ctx, b.String(), "nft", "-f", "-"); rErr != nil {
				return fmt.Errorf("atomic nft remove failed: %w (%s)", rErr, strings.TrimSpace(string(out)))
			}
		}
	}
	m.lastDigest, m.lastApplyMode, m.lastLiveVerifyAt = "", "", time.Time{}
	return nil
}
func (m *FW4Manager) mutatePinholes(ctx context.Context, v4, v6 []netip.Addr, op, elemSuffix string, ignoreMissing bool) error {
	for _, fam := range []struct {
		set, label string
		addrs      []netip.Addr
	}{{setTSJITAllow4, "v4", v4}, {setTSJITAllow6, "v6", v6}} {
		for _, ip := range fam.addrs {
			out, err := m.run(ctx, "", "nft", op, "element", "inet", "fw4", fam.set, fmt.Sprintf("{ %s%s }", ip.String(), elemSuffix))
			if err != nil && (!ignoreMissing || !isMissingErr(err, out, "no such file or directory", "enoent")) {
				return fmt.Errorf("nft %s element %s: %w (%s)", op, fam.label, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}
func (m *FW4Manager) OpenPinhole(ctx context.Context, v4, v6 []netip.Addr, windowSec int) error {
	if ipt := m.iptBackendIfActive(); ipt != nil {
		return ipt.AddPinhole(ctx, v4, v6, windowSec)
	}
	return m.mutatePinholes(ctx, v4, v6, "add", fmt.Sprintf(" timeout %ds", min(max(3, windowSec), 10)), false)
}
func (m *FW4Manager) ClosePinhole(ctx context.Context, v4, v6 []netip.Addr) error {
	if ipt := m.iptBackendIfActive(); ipt != nil {
		return ipt.RemovePinhole(ctx, v4, v6)
	}
	return m.mutatePinholes(ctx, v4, v6, "delete", "", true)
}
func (m *FW4Manager) CountOpenPinholes(ctx context.Context) (int, []string) {
	if ipt := m.iptBackendIfActive(); ipt != nil {
		return ipt.ListActivePinholes(ctx)
	}
	var ips []string
	for _, setName := range []string{setTSJITAllow4, setTSJITAllow6} {
		if out, err := m.run(ctx, "", "nft", "-j", "list", "set", "inet", "fw4", setName); err == nil && len(bytes.TrimSpace(out)) > 0 {
			ips = append(ips, parseNFTSetJSONElems(out)...)
		}
	}
	slices.Sort(ips)
	return len(ips), ips
}
func parseNFTSetJSONElems(raw []byte) []string {
	var doc struct {
		NFTables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []string
	for _, entry := range doc.NFTables {
		if entry.Set == nil {
			continue
		}
		for _, elemRaw := range entry.Set.Elem {
			var strVal string
			var obj struct {
				Elem *struct {
					Val string `json:"val"`
				} `json:"elem"`
			}
			if json.Unmarshal(elemRaw, &strVal) == nil && strVal != "" {
				out = append(out, strVal)
			} else if json.Unmarshal(elemRaw, &obj) == nil && obj.Elem != nil && obj.Elem.Val != "" {
				out = append(out, obj.Elem.Val)
			}
		}
	}
	return out
}
func IsFW4Available() bool {
	if _, err := exec.LookPath("fw4"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if exec.CommandContext(ctx, "nft", "list", "table", "inet", "fw4").Run() == nil {
			return true
		}
	}
	return hasBinary(nil, "iptables") && hasBinary(nil, "ipset")
}
