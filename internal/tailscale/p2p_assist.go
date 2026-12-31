// 文件职责：协调 Tailscale LocalAPI 观测、JIT 瞬时打洞窗口、配置归一化与管理面板状态报告构建。
package tailscale

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/config"
)

var ErrNFTUnavailable = errors.New("nftables (nft) unavailable")

const (
	jitPollInterval, jitPostCloseGrace, DefaultNFTUnavailableBackoff = 300 * time.Millisecond, 1200 * time.Millisecond, 30 * time.Minute
	jitFailureThreshold, DefaultMinAutoJITBytes                      = 2, int64(4096)
)

type P2PPeerRuntimeState struct {
	Key                  string `json:"key"`
	InFlight             bool   `json:"inFlight"`
	PinholeOpen          bool   `json:"pinholeOpen"`
	ConsecutiveFails     int    `json:"consecutiveFails"`
	CooldownRemainingSec int    `json:"cooldownRemainingSec"`
	LastAttemptAt        string `json:"lastAttemptAt,omitempty"`
	LastUpgradeAt        string `json:"lastUpgradeAt,omitempty"`
	LastResult           string `json:"lastResult,omitempty"`
}
type P2PRuntimeSnapshot struct {
	Enabled            bool                           `json:"enabled"`
	ApplyMode          string                         `json:"applyMode,omitempty"`
	DownstreamV4Active  bool                           `json:"downstreamV4Active,omitempty"`
	DownstreamV6Active  bool                           `json:"downstreamV6Active,omitempty"`
	DownstreamV4Reason  string                         `json:"downstreamV4Reason,omitzero"`
	DownstreamV4Warning string                         `json:"downstreamV4Warning,omitzero"`
	OpenPinholes       int                            `json:"openPinholes"`
	OpenPinholeIPs     []string                       `json:"openPinholeIPs,omitempty"`
	UpdatedAt          string                         `json:"updatedAt,omitempty"`
	LastError          string                         `json:"lastError,omitempty"`
	PeerStates         map[string]P2PPeerRuntimeState `json:"peerStates,omitempty"`
}
type PokeResult struct {
	Direct         bool   `json:"direct"`
	CurAddr        string `json:"curAddr,omitempty"`
	Relay          string `json:"relay,omitempty"`
	LatencyMs      int64  `json:"latencyMs"`
	PinholeMs      int64  `json:"pinholeMs"`
	CandidateCount int    `json:"candidateCount"`
	Message        string `json:"message"`
}
type peerStateEntry struct {
	inFlight, pinholeOpen, trafficSeen, derpBurstActive bool
	consecutiveFails                                    int
	cooldownUntil, lastAttemptAt, lastUpgradeAt         time.Time
	lastResult                                          string
	derpBurstBaseBytes                                  int64
}
type P2PAssistController struct {
	BaseCtx                context.Context
	LocalAPI               LocalAPIClient
	FW4                    *FW4Manager
	LookPath               func(file string) (string, error)
	NFTUnavailableBackoff  time.Duration
	Now                    func() time.Time
	Sleep                  func(ctx context.Context, d time.Duration) error
	DefaultLANCIDR         func() string
	HostSelfIPs            func() []netip.Addr
	MinAutoJITBytes        int64
	OnEvent                func(action string, healthy bool, summary string)
	mu                     sync.Mutex
	peers                  map[string]*peerStateEntry
	nftUnavailableUntil    time.Time
	nftUnavailableErr      string
	nftUnavailableReported bool
	lastPinholeProbeAt     time.Time
	lastOpenCount          int
	lastOpenIPs            []string
	hasLastRuntime         bool
	lastRuntime            P2PRuntimeSnapshot
	wg                     sync.WaitGroup
}

func (c *P2PAssistController) lastRuntimeSnapshot() (P2PRuntimeSnapshot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasLastRuntime {
		return P2PRuntimeSnapshot{}, false
	}
	snap := c.lastRuntime
	snap.OpenPinholeIPs = slices.Clone(snap.OpenPinholeIPs)
	return snap, true
}
func (c *P2PAssistController) storeLastRuntimeLocked(snap P2PRuntimeSnapshot) {
	saved := snap
	saved.PeerStates = nil
	saved.OpenPinholeIPs = slices.Clone(snap.OpenPinholeIPs)
	c.lastRuntime, c.hasLastRuntime = saved, true
}

func (c *P2PAssistController) effectiveFW4() *FW4Manager {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.FW4 == nil {
		c.FW4 = &FW4Manager{}
	}
	if c.FW4.Now == nil && c.Now != nil {
		c.FW4.Now = c.Now
	}
	return c.FW4
}

func (c *P2PAssistController) countOpenPinholesCached(ctx context.Context, fw4 *FW4Manager, now time.Time) (int, []string) {
	c.mu.Lock()
	needProbe := c.lastPinholeProbeAt.IsZero() || c.lastOpenCount > 0 || now.Sub(c.lastPinholeProbeAt) >= fw4.verifyInterval()
	if !needProbe {
		for _, st := range c.peers {
			if st != nil && (st.inFlight || st.pinholeOpen) {
				needProbe = true
				break
			}
		}
	}
	cachedCount, cachedIPs := c.lastOpenCount, slices.Clone(c.lastOpenIPs)
	c.mu.Unlock()
	if !needProbe {
		return cachedCount, cachedIPs
	}
	openCount, openIPs := fw4.CountOpenPinholes(ctx)
	c.mu.Lock()
	c.lastOpenCount, c.lastOpenIPs, c.lastPinholeProbeAt = openCount, slices.Clone(openIPs), now
	c.mu.Unlock()
	return openCount, openIPs
}

func (c *P2PAssistController) ResetNFTUnavailableBackoff() {
	if c != nil {
		c.mu.Lock()
		c.nftUnavailableUntil, c.nftUnavailableErr, c.nftUnavailableReported = time.Time{}, "", false
		c.mu.Unlock()
	}
}
func (c *P2PAssistController) nftUnavailableResult(now time.Time, cause error) (P2PRuntimeSnapshot, error) {
	backoff := cmp.Or(c.NFTUnavailableBackoff, DefaultNFTUnavailableBackoff)
	if backoff < 0 {
		backoff = DefaultNFTUnavailableBackoff
	}
	msg := fmt.Sprintf("当前宿主机未检测到 nftables (nft) 或 iptables 命令，已跳过 Tailscale P2P 防线并静默退避 %v: %v", backoff, cause)
	c.mu.Lock()
	first := !c.nftUnavailableReported
	c.nftUnavailableReported, c.nftUnavailableErr, c.nftUnavailableUntil = true, msg, now.Add(backoff)
	c.mu.Unlock()
	snap := P2PRuntimeSnapshot{Enabled: true, UpdatedAt: now.Format(time.DateTime), LastError: msg, PeerStates: c.PeerStates()}
	if first {
		return snap, fmt.Errorf("%w: %w", ErrNFTUnavailable, cause)
	}
	return snap, nil
}
func (c *P2PAssistController) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
func (c *P2PAssistController) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
func (c *P2PAssistController) EffectiveLocalAPI() LocalAPIClient {
	if c.LocalAPI != nil {
		return c.LocalAPI
	}
	return DefaultLocalAPIClient()
}
func (c *P2PAssistController) WaitBackground() {
	if c != nil {
		c.wg.Wait()
	}
}
func (c *P2PAssistController) ensurePeerEntryLocked(key string) *peerStateEntry {
	if c.peers == nil {
		c.peers = make(map[string]*peerStateEntry)
	}
	st, ok := c.peers[key]
	if !ok {
		st = &peerStateEntry{}
		c.peers[key] = st
	}
	return st
}
func (c *P2PAssistController) PeerStates() map[string]P2PPeerRuntimeState {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]P2PPeerRuntimeState, len(c.peers))
	for k, st := range c.peers {
		coolRem := 0
		if !st.cooldownUntil.IsZero() && st.cooldownUntil.After(now) {
			coolRem = int(st.cooldownUntil.Sub(now).Seconds())
		}
		item := P2PPeerRuntimeState{Key: k, InFlight: st.inFlight, PinholeOpen: st.pinholeOpen, ConsecutiveFails: st.consecutiveFails, CooldownRemainingSec: coolRem, LastResult: st.lastResult}
		if !st.lastAttemptAt.IsZero() {
			item.LastAttemptAt = st.lastAttemptAt.UTC().Format(time.RFC3339)
		}
		if !st.lastUpgradeAt.IsZero() {
			item.LastUpgradeAt = st.lastUpgradeAt.UTC().Format(time.RFC3339)
		}
		out[k] = item
	}
	return out
}
func peerRuntimeKey(rule config.TailscaleP2PPeerConfig, matched *PeerStatus) string {
	if matched != nil && matched.ID != "" {
		return matched.ID
	}
	return cmp.Or(strings.TrimSpace(rule.ID), strings.TrimSpace(rule.TailscaleIP), strings.ToLower(strings.TrimSpace(rule.Name)))
}
func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
func (c *P2PAssistController) Reconcile(ctx context.Context, cfg config.TailscaleP2PAssistConfig) (P2PRuntimeSnapshot, error) {
	now, fw4 := c.now(), c.effectiveFW4()
	snapFor := func(enabled bool, lastErr string) P2PRuntimeSnapshot {
		return P2PRuntimeSnapshot{Enabled: enabled, UpdatedAt: now.Format(time.DateTime), LastError: lastErr, PeerStates: c.PeerStates()}
	}
	if !cfg.Enabled {
		err := fw4.removeWithLookPath(ctx, c.LookPath)
		c.mu.Lock()
		for _, st := range c.peers {
			st.pinholeOpen = false
		}
		c.nftUnavailableUntil, c.nftUnavailableErr, c.nftUnavailableReported = time.Time{}, "", false
		c.lastPinholeProbeAt, c.lastOpenCount, c.lastOpenIPs = time.Time{}, 0, nil
		c.hasLastRuntime, c.lastRuntime = false, P2PRuntimeSnapshot{}
		c.mu.Unlock()
		return snapFor(false, errStr(err)), err
	}
	c.mu.Lock()
	if !c.nftUnavailableUntil.IsZero() && now.Before(c.nftUnavailableUntil) {
		cached := c.nftUnavailableErr
		c.mu.Unlock()
		return snapFor(true, cached), nil
	}
	c.mu.Unlock()
	if (c.LookPath != nil || fw4.Runner == nil) && !hasBinary(c.LookPath, "nft") && !hasBinary(c.LookPath, "iptables") {
		return c.nftUnavailableResult(now, exec.ErrNotFound)
	}
	c.ResetNFTUnavailableBackoff()
	statusSnap, statusErr := c.EffectiveLocalAPI().Status(ctx)
	var peers []PeerStatus
	selfID := ""
	if statusSnap != nil {
		peers, selfID = statusSnap.Peers, statusSnap.Self.ID
	}
	type jitCandidate struct {
		key  string
		rule config.TailscaleP2PPeerConfig
		peer PeerStatus
	}
	resolved, candidates := make([]ResolvedPeerACL, 0, len(cfg.Peers)), []jitCandidate(nil)
	for _, rule := range cfg.Peers {
		matched, ok := MatchConfiguredPeer(rule, peers, selfID)
		acl := ResolvedPeerACL{Config: rule}
		if ok && matched != nil {
			key := peerRuntimeKey(rule, matched)
			acl.TailscaleIPs, acl.PrimaryRoutes = matched.TailscaleIPs, matched.PrimaryRoutes
			isActiveDERP := matched.CurAddr == "" && rule.JITEnabled && matched.Online && matched.Active && matched.Relay != ""
			allowJIT := c.observePeerTraffic(key, *matched, isActiveDERP)
			if matched.CurAddr != "" {
				c.mu.Lock()
				if st := c.peers[key]; st != nil && !st.inFlight {
					st.consecutiveFails, st.cooldownUntil, st.lastResult = 0, time.Time{}, "direct"
					if st.lastUpgradeAt.IsZero() {
						st.lastUpgradeAt = now
					}
				}
				c.mu.Unlock()
			} else if isActiveDERP && allowJIT {
				candidates = append(candidates, jitCandidate{key: key, rule: rule, peer: *matched})
			}
		}
		resolved = append(resolved, acl)
	}
	defaultLAN := ""
	if c.DefaultLANCIDR != nil {
		defaultLAN = strings.TrimSpace(c.DefaultLANCIDR())
	}
	localRunning := statusErr == nil && statusSnap != nil && strings.EqualFold(strings.TrimSpace(statusSnap.BackendState), "Running")
	dropIns, err := RenderFW4DropInsWithOptions(cfg, resolved, defaultLAN, now, FW4RenderOptions{LocalTailscaleRunning: localRunning})
	if err != nil {
		return snapFor(true, err.Error()), err
	}
	applyMode, applyErr := fw4.applyWithLookPath(ctx, dropIns, c.LookPath)
	if applyErr != nil && errors.Is(applyErr, exec.ErrNotFound) {
		return c.nftUnavailableResult(now, applyErr)
	}
	openCount, openIPs := c.countOpenPinholesCached(ctx, fw4, now)
	if applyErr == nil {
		winTimeout, baseCtx := time.Duration(cfg.EffectiveJITWindowSec()+8)*time.Second, cmp.Or(c.BaseCtx, context.Background())
		for _, cand := range candidates {
			c.mu.Lock()
			st := c.ensurePeerEntryLocked(cand.key)
			canStart := !st.inFlight && (st.cooldownUntil.IsZero() || !now.Before(st.cooldownUntil))
			if canStart {
				if !st.cooldownUntil.IsZero() {
					st.cooldownUntil, st.consecutiveFails = time.Time{}, 0
				}
				st.inFlight, st.lastAttemptAt = true, now
			}
			c.mu.Unlock()
			if canStart {
				c.wg.Go(func() {
					jitCtx, cancel := context.WithTimeout(baseCtx, winTimeout)
					defer cancel()
					_, _ = c.executeJITWindow(jitCtx, cfg, cand.key, cand.rule, cand.peer, false)
				})
			}
		}
	}
	snap := snapFor(true, errStr(cmp.Or(applyErr, statusErr)))
	snap.ApplyMode, snap.DownstreamV4Active, snap.DownstreamV6Active, snap.OpenPinholes, snap.OpenPinholeIPs = applyMode, dropIns.DownstreamV4Active, dropIns.DownstreamV6Active, openCount, openIPs
	snap.DownstreamV4Reason, snap.DownstreamV4Warning = dropIns.DownstreamV4Reason, dropIns.DownstreamV4Warning
	c.mu.Lock()
	c.storeLastRuntimeLocked(snap)
	c.mu.Unlock()
	return snap, applyErr
}
func (c *P2PAssistController) observePeerTraffic(key string, peer PeerStatus, activeDERP bool) bool {
	totalBytes, minBytes := max(int64(0), peer.RxBytes)+max(int64(0), peer.TxBytes), DefaultMinAutoJITBytes
	if c.MinAutoJITBytes < 0 {
		minBytes = -1
	} else if c.MinAutoJITBytes > 0 {
		minBytes = c.MinAutoJITBytes
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.ensurePeerEntryLocked(key)
	if !activeDERP {
		st.trafficSeen, st.derpBurstActive, st.derpBurstBaseBytes = true, false, totalBytes
		return false
	}
	if minBytes < 0 {
		st.trafficSeen, st.derpBurstActive = true, true
		return true
	}
	if !st.trafficSeen {
		st.trafficSeen, st.derpBurstActive, st.derpBurstBaseBytes = true, true, totalBytes
		return false
	}
	if !st.derpBurstActive || totalBytes < st.derpBurstBaseBytes {
		st.derpBurstActive = true
		if totalBytes < st.derpBurstBaseBytes {
			st.derpBurstBaseBytes = 0
		}
	}
	return (totalBytes - st.derpBurstBaseBytes) >= minBytes
}
func (c *P2PAssistController) PokePeer(ctx context.Context, cfg config.TailscaleP2PAssistConfig, targetKey string) (*PokeResult, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("请先启用 Tailscale P2P 直连防线")
	}
	statusSnap, err := c.EffectiveLocalAPI().Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取 Tailscale 状态失败: %w", err)
	}
	targetTrim := strings.TrimSpace(targetKey)
	var foundRule *config.TailscaleP2PPeerConfig
	var matchedPeer *PeerStatus
	for i := range cfg.Peers {
		rule := cfg.Peers[i]
		m, ok := MatchConfiguredPeer(rule, statusSnap.Peers, statusSnap.Self.ID)
		if strings.EqualFold(rule.ID, targetTrim) || strings.EqualFold(rule.Name, targetTrim) || strings.EqualFold(rule.TailscaleIP, targetTrim) ||
			(ok && m != nil && (strings.EqualFold(m.ID, targetTrim) || strings.EqualFold(m.ShortName, targetTrim))) {
			foundRule, matchedPeer = &cfg.Peers[i], m
			break
		}
	}
	if foundRule == nil {
		// 对当前 Tailnet 中已在线但尚未写入 p2p_assist.peers 的节点，允许手动即时「测直连」临时开孔，避免新上线网关首次点击报 400。
		for i := range statusSnap.Peers {
			p := &statusSnap.Peers[i]
			if p.ID != "" && statusSnap.Self.ID != "" && p.ID == statusSnap.Self.ID {
				continue
			}
			dnsShort := strings.TrimSuffix(strings.Split(strings.TrimSpace(p.DNSName), ".")[0], ".")
			ipMatch := false
			for _, ip := range p.TailscaleIPs {
				if strings.EqualFold(strings.TrimSpace(ip), targetTrim) {
					ipMatch = true
					break
				}
			}
			if strings.EqualFold(p.ID, targetTrim) || strings.EqualFold(p.ShortName, targetTrim) ||
				strings.EqualFold(p.HostName, targetTrim) || (dnsShort != "" && strings.EqualFold(dnsShort, targetTrim)) || ipMatch {
				ephemeral := config.TailscaleP2PPeerConfig{
					ID:          p.ID,
					Name:        cmp.Or(strings.TrimSpace(p.ShortName), strings.TrimSpace(p.HostName), targetTrim),
					TailscaleIP: pickTSIP(p.TailscaleIPs),
					JITEnabled:  true,
					AccessMode:  config.TailscaleAccessOutboundOnly,
				}
				foundRule, matchedPeer = &ephemeral, p
				break
			}
		}
		if foundRule == nil {
			return nil, fmt.Errorf("未在当前 Tailnet 或 P2P 防线纳管列表中找到节点 %q", targetKey)
		}
	}
	if !foundRule.JITEnabled {
		return nil, fmt.Errorf("节点 %s 未开启 JIT 瞬时打洞授权", foundRule.Name)
	}
	if matchedPeer == nil || !matchedPeer.Online {
		return nil, fmt.Errorf("节点 %s 当前未在线或尚未加入 Tailnet", foundRule.Name)
	}
	if matchedPeer.CurAddr != "" {
		return &PokeResult{Direct: true, CurAddr: matchedPeer.CurAddr, Relay: matchedPeer.Relay, Message: "当前已是 P2P 直连通道，无需开孔"}, nil
	}
	key := peerRuntimeKey(*foundRule, matchedPeer)
	c.mu.Lock()
	st := c.ensurePeerEntryLocked(key)
	if st.inFlight {
		c.mu.Unlock()
		return nil, fmt.Errorf("节点 %s 正在执行瞬时打洞窗口，请数秒后重试", matchedPeer.ShortName)
	}
	st.inFlight, st.lastAttemptAt = true, c.now()
	c.mu.Unlock()
	return c.executeJITWindow(ctx, cfg, key, *foundRule, *matchedPeer, true)
}
func (c *P2PAssistController) pollDirectUntil(ctx context.Context, rule config.TailscaleP2PPeerConfig, deadline time.Time, relay *string, onTick func(time.Time)) (bool, string) {
	api := c.EffectiveLocalAPI()
	for {
		if c.sleep(ctx, jitPollInterval) != nil {
			return false, ""
		}
		now := c.now()
		if stSnap, err := api.Status(ctx); err == nil && stSnap != nil {
			if p, ok := MatchConfiguredPeer(rule, stSnap.Peers, stSnap.Self.ID); ok {
				*relay = p.Relay
				if p.CurAddr != "" {
					return true, p.CurAddr
				}
			}
		}
		if !now.Before(deadline) {
			return false, ""
		}
		if onTick != nil {
			onTick(now)
		}
	}
}
func (c *P2PAssistController) executeJITWindow(ctx context.Context, cfg config.TailscaleP2PAssistConfig, key string, rule config.TailscaleP2PPeerConfig, initialPeer PeerStatus, manual bool) (*PokeResult, error) {
	setOpen := func(inFlight, open bool) {
		c.mu.Lock()
		st := c.ensurePeerEntryLocked(key)
		st.inFlight, st.pinholeOpen = inFlight, open
		c.mu.Unlock()
	}
	defer setOpen(false, false)
	api, fw4 := c.EffectiveLocalAPI(), c.effectiveFW4()
	netmapSnap, _ := api.NetMap(ctx)
	latestStatus, _ := api.Status(ctx)
	endpoints := slices.Clone(initialPeer.Addrs)
	if latestStatus != nil {
		if lp, ok := MatchConfiguredPeer(rule, latestStatus.Peers, latestStatus.Self.ID); ok {
			endpoints = append(endpoints, lp.Addrs...)
		}
	}
	if netmapSnap != nil && initialPeer.ID != "" {
		endpoints = append(endpoints, netmapSnap.PeerEndpoints[initialPeer.ID]...)
	}
	selfIPsFn := HostInterfaceAddrs
	if c.HostSelfIPs != nil {
		selfIPsFn = c.HostSelfIPs
	}
	v4, v6 := FilterPublicCandidateIPs(endpoints, ExtractSelfIPs(latestStatus, netmapSnap, selfIPsFn()))
	candCount := len(v4) + len(v6)
	if candCount == 0 {
		msg := "未发现合法公网候选端点（或仅存在私网/CGNAT/本机地址），已跳过开孔并继续经 DERP 转发"
		c.recordAttemptOutcome(cfg, key, initialPeer.ShortName, false, 0, manual, msg)
		return &PokeResult{Relay: initialPeer.Relay, Message: msg}, nil
	}
	winSec := cfg.EffectiveJITWindowSec()
	if err := fw4.OpenPinhole(ctx, v4, v6, winSec); err != nil {
		msg := fmt.Sprintf("开启内核瞬时放行集合失败: %v", err)
		c.recordAttemptOutcome(cfg, key, initialPeer.ShortName, false, 0, manual, msg)
		return &PokeResult{Relay: initialPeer.Relay, CandidateCount: candCount, Message: msg}, err
	}
	openedAt := c.now()
	setOpen(true, true)
	pinholeClosed := false
	closeOnce := func() {
		if !pinholeClosed {
			pinholeClosed = true
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = fw4.ClosePinhole(closeCtx, v4, v6)
			setOpen(true, false)
		}
	}
	defer closeOnce()
	peerTSIP := pickTSIP(initialPeer.TailscaleIPs)
	discoCtx, discoCancel := context.WithCancel(ctx)
	var discoWg sync.WaitGroup
	defer func() { discoCancel(); discoWg.Wait() }()
	sendDiscoAsync := func() {
		if peerTSIP == "" {
			return
		}
		discoWg.Go(func() {
			pCtx, pCancel := context.WithTimeout(discoCtx, 2500*time.Millisecond)
			defer pCancel()
			_, _ = api.PingDisco(pCtx, peerTSIP)
		})
	}
	sendDiscoAsync()
	relay, discoStage := initialPeer.Relay, 1
	direct, curAddr := c.pollDirectUntil(ctx, rule, openedAt.Add(time.Duration(winSec)*time.Second), &relay, func(now time.Time) {
		if elapsed := now.Sub(openedAt); (discoStage == 1 && elapsed >= 600*time.Millisecond) || (discoStage == 2 && elapsed >= 2000*time.Millisecond) {
			discoStage++
			sendDiscoAsync()
		}
	})
	closeOnce()
	pinholeMs := max(int64(1), c.now().Sub(openedAt).Milliseconds())
	postCloseDirect := false
	if !direct {
		direct, curAddr = c.pollDirectUntil(ctx, rule, c.now().Add(jitPostCloseGrace), &relay, nil)
		postCloseDirect = direct
	}
	discoCancel()
	discoWg.Wait()
	if direct {
		msg := fmt.Sprintf("P2P 直连升级成功（%dms 内自动关闭临时端口）", pinholeMs)
		if postCloseDirect {
			msg = fmt.Sprintf("P2P 直连升级成功（%dms 自动关孔，conntrack 握手已就绪）", pinholeMs)
		}
		c.recordAttemptOutcome(cfg, key, initialPeer.ShortName, true, pinholeMs, manual, msg)
		return &PokeResult{Direct: true, CurAddr: curAddr, Relay: relay, LatencyMs: pinholeMs, PinholeMs: pinholeMs, CandidateCount: candCount, Message: msg}, nil
	}
	msg := fmt.Sprintf("双端 NAT 阻塞未达成直连，已回收临时端口并维持 DERP (%s) 转发", cmp.Or(relay, "derp"))
	c.recordAttemptOutcome(cfg, key, initialPeer.ShortName, false, pinholeMs, manual, msg)
	return &PokeResult{Relay: relay, PinholeMs: pinholeMs, CandidateCount: candCount, Message: msg}, nil
}
func (c *P2PAssistController) recordAttemptOutcome(cfg config.TailscaleP2PAssistConfig, key, shortName string, direct bool, pinholeMs int64, manual bool, msg string) {
	now := c.now()
	c.mu.Lock()
	st := c.ensurePeerEntryLocked(key)
	enteredCooldown, cooldownSec := false, cfg.EffectiveCooldownSec()
	if direct {
		st.consecutiveFails, st.cooldownUntil, st.lastUpgradeAt, st.lastResult, st.trafficSeen, st.derpBurstActive = 0, time.Time{}, now, "direct", false, false
	} else {
		st.consecutiveFails++
		if !manual && st.consecutiveFails >= jitFailureThreshold {
			st.cooldownUntil, st.lastResult, enteredCooldown = now.Add(time.Duration(cooldownSec)*time.Second), "cooldown_derp", true
		} else {
			st.lastResult = "derp_fallback"
		}
	}
	c.mu.Unlock()
	if c.OnEvent != nil {
		label := cmp.Or(shortName, key)
		switch {
		case direct:
			c.OnEvent("TS_P2P_DIRECT_OK", true, fmt.Sprintf("节点 %s 瞬时直连完成 (%dms 内关闭 WAN 窗口)", label, pinholeMs))
		case enteredCooldown:
			c.OnEvent("TS_P2P_COOLDOWN", true, fmt.Sprintf("节点 %s 连续 %d 次打洞未成，进入 %ds DERP 冷却退避", label, jitFailureThreshold, cooldownSec))
		case manual:
			c.OnEvent("TS_P2P_POKE", true, fmt.Sprintf("节点 %s 手动测试: %s", label, msg))
		}
	}
}

type P2PPeerView struct {
	ID                        string   `json:"id"`
	Name                      string   `json:"name"`
	ShortName                 string   `json:"shortName"`
	DNSName                   string   `json:"dnsName,omitempty"`
	HostName                  string   `json:"hostName,omitempty"`
	TailscaleIPs              []string `json:"tailscaleIPs,omitempty"`
	PrimaryRoutes             []string `json:"primaryRoutes,omitempty"`
	Online                    bool     `json:"online"`
	Active                    bool     `json:"active"`
	Direct                    bool     `json:"direct"`
	CurAddr                   string   `json:"curAddr,omitempty"`
	Relay                     string   `json:"relay,omitempty"`
	CandidatePublicCount      int      `json:"candidatePublicCount"`
	Configured                bool     `json:"configured"`
	JITEnabled                bool     `json:"jitEnabled"`
	AccessMode                string   `json:"accessMode"`
	EffectiveAccessMode       string   `json:"effectiveAccessMode"`
	BidirectionalUntil        string   `json:"bidirectionalUntil,omitempty"`
	BidirectionalRemainingSec int      `json:"bidirectionalRemainingSec"`
	AllowedLANTargets         []string `json:"allowedLanTargets,omitempty"`
	PinholeActive             bool     `json:"pinholeActive"`
	CooldownRemainingSec      int      `json:"cooldownRemainingSec"`
	LastUpgradeAt             string   `json:"lastUpgradeAt,omitempty"`
	LastResult                string   `json:"lastResult,omitempty"`
}
type P2PReportOptions struct {
	Config                                                            *config.Config
	Controller                                                        *P2PAssistController
	DaemonRuntime                                                     *P2PRuntimeSnapshot
	DaemonRunning, Supported, IsOpenWrt, FW4Available, UjailAvailable bool
	DefaultLANCIDR                                                    string
	Now                                                               time.Time
	OnNetMap                                                          func(*NetMapSnapshot)
}

func NormalizeAndValidateP2PAssistConfig(raw config.TailscaleP2PAssistConfig) (config.TailscaleP2PAssistConfig, error) {
	roleMode := strings.ToLower(strings.TrimSpace(raw.RoleMode))
	if !slices.Contains([]string{"", "client", "router", "exit", "gateway"}, roleMode) {
		return config.TailscaleP2PAssistConfig{}, fmt.Errorf("运行角色 %q 无效（仅支持 client / router / exit / gateway）", raw.RoleMode)
	}
	pf, da, su := true, raw.EffectiveDownstreamAssist(), raw.EffectiveSandboxUjail()
	out := config.TailscaleP2PAssistConfig{
		Enabled: true, RoleMode: roleMode, JITWindowSec: min(max(3, cmp.Or(raw.JITWindowSec, 5)), 10),
		CooldownSec: min(max(30, cmp.Or(raw.CooldownSec, 300)), 3600), SandboxUjail: &su,
		ListenPort: raw.EffectiveListenPort(), PayloadFilter: &pf, DownstreamAssist: &da,
	}
	ruleSeen := make(map[string]struct{}, len(raw.LocalRules))
	for _, r := range raw.LocalRules {
		rawCIDR := strings.TrimSpace(r.CIDR)
		if rawCIDR == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(rawCIDR)
		if err != nil {
			return out, fmt.Errorf("本地网段规则 %q 格式无效: %w", r.CIDR, err)
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked()
		cidrStr := pfx.String()
		if _, dup := ruleSeen[cidrStr]; dup {
			continue
		}
		ruleSeen[cidrStr] = struct{}{}
		normScope, ok := config.NormalizeTailscaleSubnetScope(r.Scope)
		if !ok {
			return out, fmt.Errorf("网段 %s 的设备限制模式 %q 无效（仅支持 all / allowlist / denylist）", cidrStr, r.Scope)
		}
		var devs []string
		for _, rawDev := range r.Devices {
			if dStr := strings.TrimSpace(rawDev); dStr != "" {
				addr, err := netip.ParseAddr(dStr)
				if err != nil {
					return out, fmt.Errorf("网段 %s 内的设备 IP %q 格式无效: %w", cidrStr, rawDev, err)
				}
				if addr = addr.Unmap(); !pfx.Contains(addr) {
					return out, fmt.Errorf("设备 IP %s 不属于网段 %s", addr.String(), cidrStr)
				}
				if normIP := addr.String(); !slices.Contains(devs, normIP) {
					devs = append(devs, normIP)
				}
			}
		}
		out.LocalRules = append(out.LocalRules, config.TailscaleLocalSubnetRule{CIDR: cidrStr, Scope: normScope, Devices: devs})
	}
	seen := make(map[string]struct{}, len(raw.Peers))
	for _, p := range raw.Peers {
		id, name, tsIP := strings.TrimSpace(p.ID), strings.TrimSpace(p.Name), strings.TrimSpace(p.TailscaleIP)
		if id == "" && name == "" && tsIP == "" {
			continue
		}
		label := cmp.Or(name, id)
		if tsIP != "" {
			addr, err := netip.ParseAddr(tsIP)
			if err != nil {
				return out, fmt.Errorf("节点 %q 的 tailscale_ip %q 格式无效: %w", label, tsIP, err)
			}
			tsIP = addr.Unmap().String()
		}
		normMode, ok := config.NormalizeTailscaleAccessMode(p.AccessMode)
		if !ok {
			return out, fmt.Errorf("节点 %q 的访问模式 %q 无效（仅支持 outbound_only / bidirectional_timed / bidirectional）", label, p.AccessMode)
		}
		until := ""
		if normMode == config.TailscaleAccessBidirectionalTimed {
			until = strings.TrimSpace(p.BidirectionalUntil)
			if until == "" {
				return out, fmt.Errorf("节点 %q 启用限时双向互访时必须设置失效时间 bidirectional_until (RFC3339)", label)
			}
			parsed, err := time.Parse(time.RFC3339, until)
			if err != nil {
				return out, fmt.Errorf("节点 %q 的 bidirectional_until %q 须为 RFC3339 时间格式", label, until)
			}
			until = parsed.UTC().Format(time.RFC3339)
		}
		var targets []string
		for _, rawTarget := range p.AllowedLANTargets {
			parsedTarget, err := ParseAllowedLANTarget(rawTarget)
			if err != nil {
				return out, fmt.Errorf("节点 %q 的 allowed_lan_targets 无效: %w", label, err)
			}
			targets = append(targets, parsedTarget.Raw)
		}
		dedupKey := cmp.Or(id, tsIP, strings.ToLower(name))
		if _, dup := seen[dedupKey]; !dup {
			seen[dedupKey] = struct{}{}
			out.Peers = append(out.Peers, config.TailscaleP2PPeerConfig{ID: id, Name: cmp.Or(name, id, tsIP), TailscaleIP: tsIP, JITEnabled: p.JITEnabled, AccessMode: normMode, BidirectionalUntil: until, AllowedLANTargets: targets})
		}
	}
	return out, nil
}
func BuildP2PReport(ctx context.Context, opts P2PReportOptions) map[string]any {
	cfg, ctrl, now := cmp.Or(opts.Config, &config.Config{}), cmp.Or(opts.Controller, &P2PAssistController{}), opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	p2pCfg, api := cfg.Tailscale.P2PAssist, ctrl.EffectiveLocalAPI()
	statusSnap, statusErr := api.Status(ctx)
	var netmapSnap *NetMapSnapshot
	if statusErr == nil && statusSnap != nil {
		netmapSnap, _ = api.NetMap(ctx)
		if opts.OnNetMap != nil {
			opts.OnNetMap(netmapSnap)
		}
	}
	var selfIPs []netip.Addr
	if statusSnap != nil {
		selfIPsFn := HostInterfaceAddrs
		if ctrl.HostSelfIPs != nil {
			selfIPsFn = ctrl.HostSelfIPs
		}
		selfIPs = ExtractSelfIPs(statusSnap, netmapSnap, selfIPsFn())
	}
	openCount, openIPs := ctrl.effectiveFW4().CountOpenPinholes(ctx)
	merged := make(map[string]P2PPeerRuntimeState)
	var runtimeSummary P2PRuntimeSnapshot
	if opts.DaemonRuntime != nil {
		maps.Copy(merged, opts.DaemonRuntime.PeerStates)
		runtimeSummary = *opts.DaemonRuntime
	} else if last, ok := ctrl.lastRuntimeSnapshot(); ok {
		runtimeSummary = last
	}
	maps.Copy(merged, ctrl.PeerStates())
	runtimeSummary.Enabled, runtimeSummary.OpenPinholes, runtimeSummary.OpenPinholeIPs, runtimeSummary.PeerStates = p2pCfg.Enabled, openCount, openIPs, merged
	var livePeers []PeerStatus
	var selfID string
	var tsRunning bool
	if statusSnap != nil {
		livePeers, selfID, tsRunning = statusSnap.Peers, statusSnap.Self.ID, strings.EqualFold(strings.TrimSpace(statusSnap.BackendState), "Running")
	}
	var warnings []string
	if !p2pCfg.Enabled || !p2pCfg.EffectiveDownstreamAssist() {
		runtimeSummary.DownstreamV4Active, runtimeSummary.DownstreamV6Active = false, false
		runtimeSummary.DownstreamV4Reason, runtimeSummary.DownstreamV4Warning = "", ""
	} else if reason, warn := EvaluateDownstreamV4Conflict(p2pCfg, tsRunning); reason != "" {
		runtimeSummary.DownstreamV4Active = false
		runtimeSummary.DownstreamV4Reason, runtimeSummary.DownstreamV4Warning = reason, warn
		warnings = append(warnings, warn)
	} else {
		runtimeSummary.DownstreamV4Reason, runtimeSummary.DownstreamV4Warning = "", ""
	}
	ruleByPeerID, matchedRuleIdx := make(map[string]config.TailscaleP2PPeerConfig), make(map[int]bool)
	for i, rule := range p2pCfg.Peers {
		if m, ok := MatchConfiguredPeer(rule, livePeers, selfID); ok && m != nil {
			ruleByPeerID[m.ID], matchedRuleIdx[i] = rule, true
		}
	}
	views := make([]P2PPeerView, 0, len(livePeers)+len(p2pCfg.Peers))
	for _, lp := range livePeers {
		eps := append([]string(nil), lp.Addrs...)
		if netmapSnap != nil {
			eps = append(eps, netmapSnap.PeerEndpoints[lp.ID]...)
		}
		v4, v6 := FilterPublicCandidateIPs(eps, selfIPs)
		v := P2PPeerView{
			ID: lp.ID, Name: cmp.Or(lp.ShortName, lp.HostName, lp.ID), ShortName: lp.ShortName,
			DNSName: lp.DNSName, HostName: lp.HostName, TailscaleIPs: lp.TailscaleIPs, PrimaryRoutes: lp.PrimaryRoutes,
			Online: lp.Online, Active: lp.Active, Direct: lp.CurAddr != "", CurAddr: lp.CurAddr, Relay: lp.Relay,
			CandidatePublicCount: len(v4) + len(v6), AccessMode: config.TailscaleAccessOutboundOnly, EffectiveAccessMode: config.TailscaleAccessOutboundOnly,
		}
		if rule, ok := ruleByPeerID[lp.ID]; ok {
			applyRuleAndState(&v, &rule, merged[lp.ID], ok, now)
		} else if st, ok := merged[lp.ID]; ok {
			applyRuleAndState(&v, nil, st, true, now)
		}
		views = append(views, v)
	}
	for i, rule := range p2pCfg.Peers {
		if matchedRuleIdx[i] {
			continue
		}
		var ips []string
		if tsIP := strings.TrimSpace(rule.TailscaleIP); tsIP != "" {
			ips = []string{tsIP}
		}
		v := P2PPeerView{ID: strings.TrimSpace(rule.ID), Name: cmp.Or(strings.TrimSpace(rule.Name), strings.TrimSpace(rule.ID), strings.TrimSpace(rule.TailscaleIP)), ShortName: strings.TrimSpace(rule.Name), TailscaleIPs: ips}
		st, hasSt := merged[peerRuntimeKey(rule, nil)]
		applyRuleAndState(&v, &rule, st, hasSt, now)
		views = append(views, v)
	}
	report := map[string]any{
		"supported": opts.Supported, "isOpenWrt": opts.IsOpenWrt, "fw4Available": opts.FW4Available,
		"ujailAvailable": opts.UjailAvailable, "daemonRunning": opts.DaemonRunning, "tailscaleRunning": tsRunning,
		"defaultLanCidr": opts.DefaultLANCIDR, "openPinholes": openCount, "openPinholeIPs": openIPs, "config": p2pCfg, "runtime": runtimeSummary, "peers": views,
	}
	if len(warnings) > 0 {
		report["warnings"] = warnings
	}
	return report
}
func applyRuleAndState(v *P2PPeerView, rule *config.TailscaleP2PPeerConfig, st P2PPeerRuntimeState, hasState bool, now time.Time) {
	if rule != nil {
		v.Configured, v.JITEnabled = true, rule.JITEnabled
		v.AccessMode, v.EffectiveAccessMode = cmp.Or(strings.TrimSpace(rule.AccessMode), config.TailscaleAccessOutboundOnly), rule.EffectiveAccessMode(now)
		v.BidirectionalUntil, v.BidirectionalRemainingSec, v.AllowedLANTargets = strings.TrimSpace(rule.BidirectionalUntil), int(rule.RemainingBidirectional(now).Seconds()), rule.AllowedLANTargets
	}
	if hasState {
		v.PinholeActive, v.CooldownRemainingSec, v.LastUpgradeAt, v.LastResult = st.PinholeOpen, st.CooldownRemainingSec, st.LastUpgradeAt, st.LastResult
	}
}
