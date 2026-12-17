// 文件职责：负责嗅探监控的防自锁防注入校验、本机（复用 internal/firewall）与集群远端防火墙协同封禁/解封执行。
package sniff

import (
	"cmp"
	"context"
	_ "embed"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"singctl/internal/constant"
	"singctl/internal/firewall"
	"singctl/internal/logger"
	"singctl/internal/platform/fwtx"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed scripts/harvest.sh
var remoteHarvestScriptBody string

//go:embed scripts/ensure_nft.sh
var remoteEnsureSecurityNFTBlock string

type NFTBlockAction string

const (
	NFTActionBlockIP     NFTBlockAction = "block_ip"
	NFTActionBlockCIDR   NFTBlockAction = "block_cidr"
	NFTActionUnblock     NFTBlockAction = "unblock_ip"
	NFTActionUnblockCIDR NFTBlockAction = "unblock_cidr"
	NFTActionFlushAll    NFTBlockAction = "flush_all"
)

type NFTBlockOp struct {
	Action  NFTBlockAction
	Target  string
	IsIPv4  bool
	Timeout time.Duration
}

func nftIPSetName(isIPv4 bool) string {
	if isIPv4 {
		return "blocklist_ip4"
	}
	return "blocklist_ip6"
}
func BuildNFTBlockBatchScript(ops []NFTBlockOp) (string, error) {
	if len(ops) == 0 {
		return "", fmt.Errorf("empty nft block batch")
	}
	var b strings.Builder
	for _, op := range ops {
		switch op.Action {
		case NFTActionFlushAll:
			b.WriteString("flush set inet security blocklist_ip4\nflush set inet security blocklist_ip6\nflush set inet security ssh_rate_v4\nflush set inet security ssh_rate_v6\n")
		case NFTActionBlockIP, NFTActionUnblock:
			addr, err := netip.ParseAddr(strings.TrimSpace(op.Target))
			if err != nil {
				return "", fmt.Errorf("invalid IP target %q: %w", op.Target, err)
			}
			addr = addr.Unmap()
			if op.Action == NFTActionUnblock {
				fmt.Fprintf(&b, "delete element inet security %s { %s }\n", nftIPSetName(addr.Is4()), addr.String())
			} else {
				fmt.Fprintf(&b, "add element inet security %s { %s timeout %ds }\n", nftIPSetName(addr.Is4()), addr.String(), max(int64(60), int64(op.Timeout.Seconds())))
			}
		case NFTActionBlockCIDR, NFTActionUnblockCIDR:
			pfx, err := netip.ParsePrefix(strings.TrimSpace(op.Target))
			if err != nil {
				return "", fmt.Errorf("invalid CIDR target %q: %w", op.Target, err)
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked()
			setName := "blocklist_ip4_forever"
			if pfx.Addr().Is6() {
				setName = "blocklist_ip6_forever"
			}
			verb := "add"
			if op.Action == NFTActionUnblockCIDR {
				verb = "delete"
			}
			fmt.Fprintf(&b, "%s element inet security %s { %s }\n", verb, setName, pfx.String())
		default:
			return "", fmt.Errorf("unsupported nft block action %q", op.Action)
		}
	}
	return b.String(), nil
}

type BlockTargetSpec struct {
	Canonical      string
	IsCIDR, IsIPv4 bool
	ParsedNet      *net.IPNet
}

func ValidateBlockTarget(target string, protectedSet map[string]struct{}, enforceSafetyGuards bool) (BlockTargetSpec, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return BlockTargetSpec{}, fmt.Errorf("封禁目标不能为空")
	}
	if strings.Contains(target, "/") {
		ip, ipNet, err := net.ParseCIDR(target)
		if err != nil || ip == nil || ipNet == nil {
			return BlockTargetSpec{}, fmt.Errorf("无效的 CIDR 网段格式: %s", target)
		}
		ones, bits := ipNet.Mask.Size()
		if enforceSafetyGuards {
			if bits == 32 && ones < 16 {
				return BlockTargetSpec{}, fmt.Errorf("为防止误伤大面积网络，IPv4 网段掩码长度须在 /16 至 /32 之间")
			}
			if bits == 128 && ones < 32 {
				return BlockTargetSpec{}, fmt.Errorf("IPv6 网段掩码长度须在 /32 至 /128 之间")
			}
			if IsIgnoredInternalIP(ip.String()) {
				return BlockTargetSpec{}, fmt.Errorf("安全防锁死保护：禁止封禁本地回环、局域网或内网保留网段 (%s)", target)
			}
			for protIPStr := range protectedSet {
				if protIP := net.ParseIP(protIPStr); protIP != nil && ipNet.Contains(protIP) {
					return BlockTargetSpec{}, fmt.Errorf("安全防锁死保护：目标网段 (%s) 包含当前管理会话或受保护节点 IP (%s)，已拒绝执行", target, protIPStr)
				}
			}
		}
		return BlockTargetSpec{Canonical: ipNet.String(), IsCIDR: true, IsIPv4: bits == 32, ParsedNet: ipNet}, nil
	}
	ipStr := NormalizeIPString(target)
	if ipStr == "" {
		return BlockTargetSpec{}, fmt.Errorf("无效的 IP 地址格式: %s", target)
	}
	if enforceSafetyGuards {
		if IsIgnoredInternalIP(ipStr) {
			return BlockTargetSpec{}, fmt.Errorf("安全防锁死保护：禁止封禁本地回环或内网保留地址 (%s)", ipStr)
		}
		if _, ok := protectedSet[ipStr]; ok {
			return BlockTargetSpec{}, fmt.Errorf("安全防锁死保护：禁止拉黑您当前所在的管理 IP 或集群受保护节点 (%s)", ipStr)
		}
	}
	parsedIP := net.ParseIP(ipStr)
	return BlockTargetSpec{Canonical: ipStr, IsIPv4: parsedIP != nil && parsedIP.To4() != nil}, nil
}
func (t *Tracker) collectProtectedIPSet(operatorIP string, extraProtectedIPs ...string) (map[string]struct{}, *RemoteProvider) {
	protectedSet := make(map[string]struct{})
	for _, raw := range append([]string{operatorIP}, extraProtectedIPs...) {
		if norm := NormalizeIPString(raw); norm != "" {
			protectedSet[norm] = struct{}{}
		}
	}
	t.mu.RLock()
	now, rp := time.Now(), t.remote
	for ip, exp := range t.trustedClients {
		if now.Before(exp) {
			protectedSet[ip] = struct{}{}
		}
	}
	t.mu.RUnlock()
	if rp != nil && rp.ListTargets != nil {
		if targets, err := rp.ListTargets(); err == nil {
			for _, fn := range targets {
				if norm := NormalizeIPString(fn.Host); norm != "" {
					protectedSet[norm] = struct{}{}
				}
			}
		}
	}
	return protectedSet, rp
}
func selectScopeRemoteTargets(rp *RemoteProvider, nodeScope string) []RemoteTarget {
	if rp == nil || rp.ListTargets == nil || nodeScope == "local" {
		return nil
	}
	allNodes, err := rp.ListTargets()
	if err != nil {
		return nil
	}
	var out []RemoteTarget
	for _, n := range allNodes {
		if n.Enabled && (nodeScope == "all" || n.ID == nodeScope) {
			out = append(out, n)
		}
	}
	return out
}
func (t *Tracker) commitStateMutation(now time.Time, fn func()) {
	t.mu.Lock()
	fn()
	t.markDirtyLocked()
	raw, seq := t.snapshotPersistBytesLocked(now, true)
	t.mu.Unlock()
	t.persistSnapshot(raw, seq, 25*time.Millisecond)
}
type BlockOptions struct {
	Target            string
	NodeScope         string
	OperatorIP        string
	ExtraProtectedIPs []string
	TTL               time.Duration
	Permanent         bool
}

func (t *Tracker) BlockTargetForNode(ctx context.Context, target, nodeScope, operatorIP string, extraProtectedIPs ...string) (string, int, error) {
	return t.BlockTargetWithOptions(ctx, BlockOptions{
		Target:            target,
		NodeScope:         nodeScope,
		OperatorIP:        operatorIP,
		ExtraProtectedIPs: extraProtectedIPs,
		TTL:               7 * 24 * time.Hour,
	})
}

func (t *Tracker) BlockTargetWithOptions(ctx context.Context, opts BlockOptions) (string, int, error) {
	ctx, nodeScope := cmp.Or(ctx, context.Background()), cmp.Or(strings.TrimSpace(opts.NodeScope), "all")
	protectedSet, rp := t.collectProtectedIPSet(opts.OperatorIP, opts.ExtraProtectedIPs...)
	spec, err := ValidateBlockTarget(opts.Target, protectedSet, true)
	if err != nil {
		return "", 0, err
	}
	ttl := opts.TTL
	if ttl <= 0 && !opts.Permanent {
		ttl = 7 * 24 * time.Hour
	}
	applyLocal, remoteNodes, now := nodeScope == "all" || nodeScope == "local", selectScopeRemoteTargets(rp, nodeScope), time.Now()
	t.commitStateMutation(now, func() { t.applyBlockStateLocked(spec, nodeScope, applyLocal, remoteNodes, now) })
	appliedNodes := 0
	var localNFTErr error
	if applyLocal {
		if spec.IsCIDR || opts.Permanent {
			targetExpr := spec.Canonical
			if !strings.Contains(targetExpr, "/") {
				targetExpr += ternaryCIDRSuffix(spec.IsIPv4)
			}
			localNFTErr = applyLocalNFTOp(4*time.Second, true, NFTBlockOp{Action: NFTActionBlockCIDR, Target: targetExpr, IsIPv4: spec.IsIPv4})
		} else {
			if t.limiter != nil {
				t.limiter.BanManual(spec.Canonical, ttl)
			}
			localNFTErr = applyLocalNFTOp(4*time.Second, true, NFTBlockOp{Action: NFTActionBlockIP, Target: spec.Canonical, IsIPv4: spec.IsIPv4, Timeout: ttl})
		}
		if localNFTErr == nil || os.Geteuid() != 0 {
			appliedNodes++
		} else {
			logger.Warn("本机 nftables 写入封禁规则失败 (%s): %v", spec.Canonical, localNFTErr)
		}
	}
	if len(remoteNodes) > 0 && rp != nil && rp.Exec != nil {
		if script := BuildRemoteNFTBlockScriptWithTTL(spec.Canonical, spec.IsCIDR, spec.IsIPv4, ttl, opts.Permanent); script != "" {
			appliedNodes += runRemoteNFTScripts(ctx, rp.Exec, remoteNodes, script, 5*time.Second)
		}
	}
	if nodeScope == "local" && localNFTErr != nil && os.Geteuid() == 0 {
		return spec.Canonical, 0, fmt.Errorf("本机内核防火墙写入封禁规则失败: %w", localNFTErr)
	}
	return spec.Canonical, appliedNodes, nil
}
func ternaryCIDRSuffix(isIPv4 bool) string {
	if isIPv4 {
		return "/32"
	}
	return "/128"
}
func (t *Tracker) applyBlockStateLocked(spec BlockTargetSpec, nodeScope string, applyLocal bool, remoteNodes []RemoteTarget, now time.Time) {
	targetIDs := make([]string, 0, 1+len(remoteNodes))
	if applyLocal {
		targetIDs = append(targetIDs, "local")
	}
	for _, rn := range remoteNodes {
		targetIDs = append(targetIDs, rn.ID)
	}
	if len(targetIDs) == 0 && nodeScope != "local" {
		targetIDs = append(targetIDs, nodeScope)
	}
	if spec.IsCIDR {
		if applyLocal {
			t.manualBlockedCIDRs[spec.Canonical] = spec.ParsedNet
		}
		for _, nid := range targetIDs {
			if t.nodeBlockedCIDRs[nid] == nil {
				t.nodeBlockedCIDRs[nid] = make(map[string]*net.IPNet)
			}
			t.nodeBlockedCIDRs[nid][spec.Canonical] = spec.ParsedNet
			markSubnetStatusInMap(t.recordsByNode[nid], spec.ParsedNet, "banned")
		}
		if nodeScope == "all" {
			for _, nodeMap := range t.recordsByNode {
				markSubnetStatusInMap(nodeMap, spec.ParsedNet, "banned")
			}
		}
		return
	}
	for _, nid := range targetIDs {
		displayName := nid
		if nid == "local" {
			displayName = "本机网关"
		} else if idx := slices.IndexFunc(remoteNodes, func(rn RemoteTarget) bool { return rn.ID == nid }); idx >= 0 {
			displayName = cmp.Or(remoteNodes[idx].Name, remoteNodes[idx].ID)
		}
		t.observeNodeAtLocked(nid, displayName, spec.Canonical, "管理员手动拉黑", "banned", 1, true, time.Time{}, now)
		if rec, ok := t.recordsByNode[nid][spec.Canonical]; ok {
			rec.status = "banned"
		}
	}
	if nodeScope == "all" {
		for _, nodeMap := range t.recordsByNode {
			if rec, ok := nodeMap[spec.Canonical]; ok {
				rec.status = "banned"
			}
		}
	}
}
func markSubnetStatusInMap(nodeMap map[string]*sniffRecord, parsedNet *net.IPNet, status string) {
	for _, rec := range nodeMap {
		if recIP := net.ParseIP(rec.ip); recIP != nil && parsedNet.Contains(recIP) && (status == "banned" || rec.status == "banned") {
			rec.status = status
		}
	}
}
func BuildRemoteNFTBlockScript(canonicalTarget string, isCIDR, isIPv4 bool) string {
	return BuildRemoteNFTBlockScriptWithTTL(canonicalTarget, isCIDR, isIPv4, 7*24*time.Hour, false)
}

func BuildRemoteNFTBlockScriptWithTTL(canonicalTarget string, isCIDR, isIPv4 bool, ttl time.Duration, permanent bool) string {
	if isCIDR || permanent {
		setName := "blocklist_ip4_forever"
		if !isIPv4 {
			setName = "blocklist_ip6_forever"
		}
		return fmt.Sprintf("if command -v nft >/dev/null 2>&1; then\n%s\nnft add element inet security %s '{ %s }' 2>/dev/null || nft get element inet security %s '{ %s }' >/dev/null 2>&1\nfi\n",
			remoteEnsureSecurityNFTBlock, setName, canonicalTarget, setName, canonicalTarget)
	}
	sec := max(int64(60), int64(ttl.Seconds()))
	setName := nftIPSetName(isIPv4)
	return fmt.Sprintf("if command -v nft >/dev/null 2>&1; then\n%s\nnft delete element inet security %s '{ %s }' 2>/dev/null || true\nnft add element inet security %s '{ %s timeout %ds }'\nfi\n",
		remoteEnsureSecurityNFTBlock, setName, canonicalTarget, setName, canonicalTarget, sec)
}
func ensureLocalSecurityNFTTable(ctx context.Context) error {
	if exec.CommandContext(ctx, "nft", "list", "table", "inet", "security").Run() == nil {
		return nil
	}
	for _, bin := range []string{"modprobe", "/sbin/modprobe", "/usr/sbin/modprobe"} {
		if _, err := exec.LookPath(bin); err == nil {
			_ = exec.CommandContext(ctx, bin, "nf_tables").Run()
			break
		}
	}
	for _, nftPath := range []string{constant.FirewallNftablesFile, constant.SingBoxNftablesFile} {
		if strings.TrimSpace(nftPath) == "" {
			continue
		}
		if _, err := os.Stat(nftPath); err == nil &&
			exec.CommandContext(ctx, "nft", "-c", "-f", nftPath).Run() == nil &&
			exec.CommandContext(ctx, "nft", "-f", nftPath).Run() == nil {
			return nil
		}
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(firewall.BuildMinimalBlocklistNFT())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("bootstrap inet security table: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
func applyLocalNFTOp(timeout time.Duration, ensureTable bool, op NFTBlockOp) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if ensureTable {
		if err := ensureLocalSecurityNFTTable(ctx); err != nil {
			return err
		}
	}
	script, err := BuildNFTBlockBatchScript([]NFTBlockOp{op})
	if err != nil {
		return err
	}
	return fwtx.ApplyAtomicNFT(ctx, nil, script, false)
}
func ApplyNFTBlockIP(ipStr string, isIPv4 bool) error {
	return applyLocalNFTOp(4*time.Second, true, NFTBlockOp{Action: NFTActionBlockIP, Target: ipStr, IsIPv4: isIPv4, Timeout: 7 * 24 * time.Hour})
}
func (t *Tracker) UnblockTargetForNode(ctx context.Context, target, nodeScope string) (string, int, error) {
	ctx = cmp.Or(ctx, context.Background())
	if target = strings.TrimSpace(target); target == "" || target == "*" {
		target = "all"
	}
	nodeScope = cmp.Or(strings.TrimSpace(nodeScope), "all")
	t.mu.RLock()
	rp := t.remote
	t.mu.RUnlock()
	applyLocal, remoteNodes := nodeScope == "all" || nodeScope == "local", selectScopeRemoteTargets(rp, nodeScope)
	if target == "all" {
		t.commitStateMutation(time.Now(), func() { t.unblockAllLocked(nodeScope) })
		appliedNodes := 0
		if applyLocal {
			appliedNodes++
			if t.limiter != nil {
				t.limiter.Unban("all")
			}
			_ = applyLocalNFTOp(2*time.Second, false, NFTBlockOp{Action: NFTActionFlushAll})
		}
		if len(remoteNodes) > 0 && rp != nil && rp.Exec != nil {
			appliedNodes += runRemoteNFTScripts(ctx, rp.Exec, remoteNodes, BuildRemoteNFTFlushScript(), 4*time.Second)
		}
		return "all", appliedNodes, nil
	}
	spec, err := ValidateBlockTarget(target, nil, false)
	if err != nil {
		return "", 0, err
	}
	t.commitStateMutation(time.Now(), func() { t.unblockSpecLocked(spec, nodeScope) })
	appliedNodes := 0
	if applyLocal {
		appliedNodes++
		if spec.IsCIDR {
			_ = applyLocalNFTOp(2*time.Second, false, NFTBlockOp{Action: NFTActionUnblockCIDR, Target: spec.Canonical, IsIPv4: spec.IsIPv4})
		} else {
			if t.limiter != nil {
				t.limiter.Unban(spec.Canonical)
			}
			_ = applyLocalNFTOp(2*time.Second, false, NFTBlockOp{Action: NFTActionUnblock, Target: spec.Canonical, IsIPv4: spec.IsIPv4})
			_ = firewall.RemoveBanLive(spec.Canonical, "")
			if _, err := exec.LookPath("fail2ban-client"); err == nil {
				fCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = exec.CommandContext(fCtx, "fail2ban-client", "unban", spec.Canonical).Run()
				cancel()
			}
		}
	}
	if len(remoteNodes) > 0 && rp != nil && rp.Exec != nil {
		if script := BuildRemoteNFTUnblockScript(spec.Canonical, spec.IsCIDR, spec.IsIPv4); script != "" {
			appliedNodes += runRemoteNFTScripts(ctx, rp.Exec, remoteNodes, script, 4*time.Second)
		}
	}
	return spec.Canonical, appliedNodes, nil
}
func (t *Tracker) unblockAllLocked(nodeScope string) {
	if nodeScope == "all" || nodeScope == "local" {
		clear(t.manualBlockedCIDRs)
	}
	unbanMap := func(m map[string]*sniffRecord) {
		for _, rec := range m {
			if rec.status == "banned" {
				rec.status = "observing"
			}
		}
	}
	if nodeScope == "all" {
		clear(t.nodeBlockedCIDRs)
		for _, nm := range t.recordsByNode {
			unbanMap(nm)
		}
		return
	}
	delete(t.nodeBlockedCIDRs, nodeScope)
	unbanMap(t.recordsByNode[nodeScope])
}
func (t *Tracker) unblockSpecLocked(spec BlockTargetSpec, nodeScope string) {
	forNode := func(fn func(string, map[string]*sniffRecord)) {
		if nodeScope == "all" {
			for nid, nm := range t.recordsByNode {
				fn(nid, nm)
			}
		} else {
			fn(nodeScope, t.recordsByNode[nodeScope])
		}
	}
	if spec.IsCIDR {
		if nodeScope == "all" || nodeScope == "local" {
			delete(t.manualBlockedCIDRs, spec.Canonical)
		}
		forNode(func(nid string, nm map[string]*sniffRecord) {
			delete(t.nodeBlockedCIDRs[nid], spec.Canonical)
			markSubnetStatusInMap(nm, spec.ParsedNet, "observing")
		})
		return
	}
	forNode(func(_ string, nm map[string]*sniffRecord) {
		if rec, ok := nm[spec.Canonical]; ok && rec.status == "banned" {
			rec.status = "observing"
		}
	})
}
func runRemoteNFTScripts(ctx context.Context, execFn RemoteExecFunc, remoteNodes []RemoteTarget, script string, perNodeTimeout time.Duration) int {
	var wg sync.WaitGroup
	var remoteOK atomic.Int32
	for _, rn := range remoteNodes {
		wg.Go(func() {
			rCtx, cancel := context.WithTimeout(ctx, perNodeTimeout)
			defer cancel()
			if _, _, err := execFn(rCtx, rn, script); err == nil {
				remoteOK.Add(1)
			}
		})
	}
	wg.Wait()
	return int(remoteOK.Load())
}
func BuildRemoteNFTUnblockScript(canonicalTarget string, isCIDR, isIPv4 bool) string {
	if isCIDR {
		setName := "blocklist_ip4_forever"
		if !isIPv4 {
			setName = "blocklist_ip6_forever"
		}
		return fmt.Sprintf("if command -v nft >/dev/null 2>&1; then nft delete element inet security %s '{ %s }' 2>/dev/null || true; fi\n", setName, canonicalTarget)
	}
	rateSet := "ssh_rate_v4"
	if !isIPv4 {
		rateSet = "ssh_rate_v6"
	}
	return fmt.Sprintf("if command -v nft >/dev/null 2>&1; then nft delete element inet security %s '{ %s }' 2>/dev/null || true; nft delete element inet security %s '{ %s }' 2>/dev/null || true; fi\nif command -v fail2ban-client >/dev/null 2>&1; then fail2ban-client unban %s >/dev/null 2>&1 || true; fi\n",
		nftIPSetName(isIPv4), canonicalTarget, rateSet, canonicalTarget, canonicalTarget)
}
func BuildRemoteNFTFlushScript() string {
	return "if command -v nft >/dev/null 2>&1; then nft flush set inet security blocklist_ip4 2>/dev/null || true; nft flush set inet security blocklist_ip6 2>/dev/null || true; nft flush set inet security ssh_rate_v4 2>/dev/null || true; nft flush set inet security ssh_rate_v6 2>/dev/null || true; fi\n"
}
