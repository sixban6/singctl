// 文件职责：维护策略组容灾状态机（GroupFailoverState），执行依赖拓扑巡检、并发测速选备、WAN 口门控与切备/回切状态迁移。
package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"singctl/internal/config"
	"singctl/internal/doctor"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultGroupFailoverInterval = 300 * time.Second
	defaultGroupProbeTimeout     = 5000 * time.Millisecond
	defaultConfirmRetryDelay     = 5 * time.Second
	maxCandidateProbeBatch       = 16
	candidateProbeConcurrency    = 6
)

var (
	domesticWANProbeURLs    = []string{"http://connect.rom.miui.com/generate_204", "http://connectivitycheck.platform.hicloud.com/generate_204", "https://223.5.5.5/dns-query"}
	infoPlaceholderKeywords = []string{"剩余流量", "套餐到期", "距离下次", "流量重置", "重置日", "到期时间", "已过期", "过期时间", "官网", "网址", "群组", "频道", "公告", "http://", "https://", "traffic:", "expire:", "remaining:"}
)

// IsInfoPlaceholderNode 判断节点名是否为机场订阅中常见的不可连通信息提示伪节点。
func IsInfoPlaceholderNode(name string) bool {
	s := strings.ToLower(strings.TrimSpace(name))
	return s == "" || slices.ContainsFunc(infoPlaceholderKeywords, func(kw string) bool {
		return strings.Contains(s, kw)
	})
}

type SelectorGroupSummary struct {
	Name       string   `json:"name"`
	Now        string   `json:"now"`
	Candidates int      `json:"candidates"`
	Watched    bool     `json:"watched"`
	FailedOver bool     `json:"failedOver"`
	Origin     string   `json:"origin,omitempty"`
	Since      string   `json:"since,omitempty"`
	All        []string `json:"all,omitempty"`
}

// GroupFailoverState tracks automatic selector failover with anti-flap stepped confirmation, WAN gating, and hysteresis.
type GroupFailoverState struct {
	mu                                                        sync.Mutex
	failoverOrigin, failoverCurrent                           map[string]string
	failoverSince                                             map[string]time.Time
	failoverDelay, recoverStreak                              map[string]int
	clash                                                     *clashapi.Client
	Enabled, AutoFailback, EnableWANGate                      bool
	WatchedGroups, ProbeURLs                                  []string
	ProbeTimeout, ConfirmRetryDelay, FailbackCooldown         time.Duration
	ConfirmRetries, FailbackHealthyStreak, MaxFailbackDelayMs int
	SingBoxConfigPath                                         string
	CheckWANFn                                                func(ctx context.Context) bool
	NowFn                                                     func() time.Time
	OnNotify                                                  func(ev notify.Event)
}

func NewGroupFailoverState() *GroupFailoverState {
	return &GroupFailoverState{
		failoverOrigin: make(map[string]string), failoverCurrent: make(map[string]string),
		failoverSince: make(map[string]time.Time), failoverDelay: make(map[string]int), recoverStreak: make(map[string]int),
		clash:   clashapi.NewClient(clashapi.Options{RequestTimeout: 2500 * time.Millisecond}),
		Enabled: true, WatchedGroups: slices.Clone(config.DefaultWatchdogFailoverGroups),
		ProbeURLs: slices.Clone(config.DefaultWatchdogProbeURLs), ProbeTimeout: defaultGroupProbeTimeout,
		AutoFailback: true, FailbackHealthyStreak: 1, NowFn: time.Now,
	}
}
func (s *GroupFailoverState) clashClient() *clashapi.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clash == nil {
		s.clash = clashapi.NewClient(clashapi.Options{RequestTimeout: 2500 * time.Millisecond})
	}
	return s.clash
}
func (s *GroupFailoverState) emitGroupNotify(sev notify.Severity, groupName, title, body string, resolved bool) {
	if s.OnNotify != nil {
		s.OnNotify(notify.Event{Type: notify.EventSubOrNodeFail, Severity: sev, DedupKey: "failover:" + groupName, Title: title, Body: body, Resolved: resolved})
	}
}
func (s *GroupFailoverState) ApplyConfig(fc config.WatchdogFailoverConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Enabled, s.WatchedGroups, s.ProbeURLs = fc.IsEnabled(), fc.EffectiveGroups(), fc.EffectiveProbeURLs()
	s.ProbeTimeout, s.ConfirmRetries = fc.EffectiveProbeTimeout(), fc.EffectiveConfirmRetries()
	if s.ConfirmRetries > 0 && s.ConfirmRetryDelay == 0 {
		s.ConfirmRetryDelay = defaultConfirmRetryDelay
	}
	s.AutoFailback, s.FailbackHealthyStreak, s.FailbackCooldown = fc.AutoFailbackEnabled(), 1, -1
	if s.AutoFailback {
		s.FailbackCooldown = fc.EffectiveFailbackCooldown()
		if s.FailbackCooldown > 0 {
			s.FailbackHealthyStreak = 2
		}
	}
	s.MaxFailbackDelayMs = fc.EffectiveMaxFailbackDelayMs()
	for grp := range s.failoverOrigin {
		if !s.Enabled || !slices.Contains(s.WatchedGroups, grp) {
			s.clearGroupLocked(grp)
		}
	}
}
func (s *GroupFailoverState) RestoreSnapshot(items []FailoverActiveItem) {
	if len(items) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Enabled {
		return
	}
	for _, it := range items {
		grp, orig, cur := strings.TrimSpace(it.Group), strings.TrimSpace(it.Origin), strings.TrimSpace(it.Current)
		if grp == "" || orig == "" || cur == "" || orig == cur || (len(s.WatchedGroups) > 0 && !slices.Contains(s.WatchedGroups, grp)) {
			continue
		}
		s.failoverOrigin[grp], s.failoverCurrent[grp], s.failoverDelay[grp] = orig, cur, it.LastDelay
		if it.Since != "" {
			if t, err := time.ParseInLocation(time.DateTime, it.Since, time.Local); err == nil {
				s.failoverSince[grp] = t
			}
		}
	}
}
func (s *GroupFailoverState) ActiveSnapshot() []FailoverActiveItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failoverOrigin) == 0 {
		return nil
	}
	out := make([]FailoverActiveItem, 0, len(s.failoverOrigin))
	for grp, orig := range s.failoverOrigin {
		cur := s.failoverCurrent[grp]
		if orig == "" || cur == "" {
			continue
		}
		sinceStr := ""
		if t := s.failoverSince[grp]; !t.IsZero() {
			sinceStr = t.Format(time.DateTime)
		}
		out = append(out, FailoverActiveItem{Group: grp, Origin: orig, Current: cur, Since: sinceStr, LastDelay: s.failoverDelay[grp]})
	}
	slices.SortFunc(out, func(a, b FailoverActiveItem) int {
		return cmp.Compare(a.Group, b.Group)
	})
	return out
}
func (s *GroupFailoverState) now() time.Time {
	if s.NowFn != nil {
		return s.NowFn()
	}
	return time.Now()
}
func (d *Daemon) maybePatrolGroupFailoverAsync() {
	if cfg := d.currentConfig(); cfg != nil {
		if (doctor.IsServerEnvironment(cfg) && len(cfg.Subs) == 0) || cfg.EffectiveWorkMode() != config.WorkModeProxy || !cfg.HasRealSubs() {
			return
		}
		if !cfg.Watchdog.Failover.IsEnabled() {
			UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) { snap.ActiveFailovers = nil })
			return
		}
	}
	if d.reloading.Load() || !IsSingBoxRunning() || !d.failoverRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.failoverRunning.Store(false)
		if d.failover == nil {
			return
		}
		d.failover.Patrol(d.ctx, singbox.ClashAPIEndpoints(), singbox.ClashAPISecret())
		nowStr, active := time.Now().Format(time.DateTime), d.failover.ActiveSnapshot()
		UpdateRuntimeState(func(snap *DaemonRuntimeSnapshot) { snap.LastFailoverAt, snap.ActiveFailovers = nowStr, active })
	}()
}
func (s *GroupFailoverState) Patrol(ctx context.Context, endpoints []string, secret string) {
	s.mu.Lock()
	enabled, groups, sbCfgPath, trackedCopy := s.Enabled, slices.Clone(s.WatchedGroups), s.SingBoxConfigPath, maps.Clone(s.failoverOrigin)
	s.mu.Unlock()
	if !enabled {
		return
	}
	if len(groups) == 0 {
		groups = slices.Clone(config.DefaultWatchdogFailoverGroups)
	}
	base, proxies, err := s.clashClient().ResolveProxiesAcross(ctx, endpoints, secret)
	if err != nil || len(proxies) == 0 {
		return
	}
	activeGroups := ActiveRouteGroupsFromConfig(sbCfgPath, proxies, trackedCopy)
	var wanChecked, wanAlive bool
	checkWANOnce := func(gCtx context.Context) bool {
		if wanChecked {
			return wanAlive
		}
		wanChecked = true
		s.mu.Lock()
		fn, gateOn := s.CheckWANFn, s.EnableWANGate
		s.mu.Unlock()
		switch {
		case fn != nil:
			wanAlive = fn(gCtx)
		case !gateOn:
			wanAlive = true
		default:
			wanAlive = CheckLocalWANConnectivity(gCtx, base, secret, proxies)
		}
		return wanAlive
	}
	for _, groupName := range orderGroupsBottomUp(groups, proxies) {
		if ctx.Err() != nil {
			return
		}
		if activeGroups != nil && !activeGroups[groupName] {
			continue
		}
		grpCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
		s.checkAndHealGroup(grpCtx, base, secret, proxies, groupName, checkWANOnce)
		cancel()
	}
}
func orderGroupsBottomUp(groups []string, proxies map[string]clashapi.ProxyItem) []string {
	inSet, visited, out := make(map[string]bool, len(groups)), make(map[string]int, len(groups)), make([]string, 0, len(groups))
	for _, g := range groups {
		inSet[g] = true
	}
	var dfs func(string)
	dfs = func(name string) {
		if visited[name] != 0 {
			return
		}
		visited[name] = 1
		if item, ok := proxies[name]; ok && strings.EqualFold(item.Type, "Selector") {
			if child := strings.TrimSpace(item.Now); child != "" && child != name && inSet[child] {
				dfs(child)
			}
		}
		visited[name] = 2
		out = append(out, name)
	}
	for _, g := range groups {
		dfs(g)
	}
	return out
}
func ActiveRouteGroupsFromConfig(sbConfigPath string, proxies map[string]clashapi.ProxyItem, trackedOrigins map[string]string) map[string]bool {
	if strings.TrimSpace(sbConfigPath) == "" {
		return nil
	}
	raw, err := os.ReadFile(sbConfigPath)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var parsed struct {
		Route struct {
			Final string `json:"final"`
			Rules []struct {
				Outbound string `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	var queue []string
	seen := make(map[string]bool)
	enqueue := func(tag string) {
		if tag = strings.TrimSpace(tag); tag != "" && !seen[tag] && !isDirectOutboundTag(tag) {
			if _, ok := proxies[tag]; ok {
				seen[tag] = true
				queue = append(queue, tag)
			}
		}
	}
	enqueue(parsed.Route.Final)
	for _, r := range parsed.Route.Rules {
		enqueue(r.Outbound)
	}
	for grp, orig := range trackedOrigins {
		if orig != "" {
			enqueue(grp)
		}
	}
	for i := 0; i < len(queue); i++ {
		if item, ok := proxies[queue[i]]; ok && strings.EqualFold(item.Type, "Selector") && item.Now != "" {
			enqueue(item.Now)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return seen
}
func isDirectOutboundTag(tag string) bool {
	return strings.EqualFold(tag, "#DC") || strings.EqualFold(tag, "DirectConn") || strings.EqualFold(tag, "direct")
}
func steppedRetryDelay(base time.Duration, retryIdx int) time.Duration {
	if base <= 0 {
		return 0
	}
	switch retryIdx {
	case 0:
		return base
	case 1:
		return (base * 8) / 5
	default:
		return base * 2
	}
}
func (s *GroupFailoverState) clearGroupLocked(groupName string) {
	delete(s.failoverOrigin, groupName)
	delete(s.failoverCurrent, groupName)
	delete(s.failoverSince, groupName)
	delete(s.failoverDelay, groupName)
	delete(s.recoverStreak, groupName)
}
func (s *GroupFailoverState) recordSwitchLocked(groupName, cur, target string, delay int, at time.Time) string {
	if s.failoverOrigin[groupName] == "" && cur != "" && !IsInfoPlaceholderNode(cur) {
		s.failoverOrigin[groupName] = cur
	}
	s.failoverCurrent[groupName], s.failoverSince[groupName], s.failoverDelay[groupName], s.recoverStreak[groupName] = target, at, delay, 0
	return cmp.Or(s.failoverOrigin[groupName], cur)
}

type groupCheckParams struct {
	origin                                 string
	since                                  time.Time
	autoFailback                           bool
	cooldown, confirmDelay                 time.Duration
	needStreak, maxDelayMs, confirmRetries int
}

func (s *GroupFailoverState) loadGroupCheckParams(groupName, cur string) groupCheckParams {
	s.mu.Lock()
	defer s.mu.Unlock()
	origin := s.failoverOrigin[groupName]
	if origin != "" && s.failoverCurrent[groupName] != "" && cur != s.failoverCurrent[groupName] {
		s.clearGroupLocked(groupName)
		origin = ""
	}
	return groupCheckParams{
		origin: origin, since: s.failoverSince[groupName], autoFailback: s.AutoFailback,
		cooldown: s.FailbackCooldown, needStreak: max(1, s.FailbackHealthyStreak),
		maxDelayMs: s.MaxFailbackDelayMs, confirmRetries: max(0, s.ConfirmRetries), confirmDelay: s.ConfirmRetryDelay,
	}
}
func (s *GroupFailoverState) probeWithRetries(ctx context.Context, base, secret, target string, retries int, baseDelay time.Duration) bool {
	if _, ok := s.probeOutboundAlive(ctx, base, secret, target); ok {
		return true
	}
	for retry := range retries {
		if ctx.Err() != nil {
			return false
		}
		if waitDur := steppedRetryDelay(baseDelay, retry); waitDur > 0 {
			select {
			case <-time.After(waitDur):
			case <-ctx.Done():
				return false
			}
		}
		if _, ok := s.probeOutboundAlive(ctx, base, secret, target); ok {
			return true
		}
	}
	return false
}
func (s *GroupFailoverState) checkAndHealGroup(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem, groupName string, wanGate func(context.Context) bool) {
	grp, exists := proxies[groupName]
	cur := strings.TrimSpace(grp.Now)
	if !exists || !strings.EqualFold(grp.Type, "Selector") || cur == "" || isDirectOutboundTag(cur) {
		return
	}
	now, params := s.now(), s.loadGroupCheckParams(groupName, cur)
	if s.tryFailbackToOrigin(ctx, base, secret, proxies, groupName, grp, cur, now, params) {
		return
	}
	if !IsInfoPlaceholderNode(cur) {
		totalRetries := params.confirmRetries
		if curProxy, ok := proxies[cur]; ok && strings.EqualFold(curProxy.Type, "URLTest") && params.confirmRetries > 0 && params.confirmDelay >= time.Second {
			totalRetries++
		}
		if s.probeWithRetries(ctx, base, secret, cur, totalRetries, params.confirmDelay) {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	if wanGate != nil && !wanGate(ctx) {
		logger.Warn("[GroupFailover] 检测到本机宽带直连异常，暂停策略组 [%s] 自动切换以避免误切", groupName)
		return
	}
	if ctx.Err() == nil {
		s.failoverToBestBackup(ctx, base, secret, proxies, groupName, grp, cur, wanGate)
	}
}
func (s *GroupFailoverState) tryFailbackToOrigin(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem, groupName string, grp clashapi.ProxyItem, cur string, now time.Time, p groupCheckParams) bool {
	if !p.autoFailback || p.origin == "" || p.origin == cur || !slices.Contains(grp.All, p.origin) || IsInfoPlaceholderNode(p.origin) {
		return false
	}
	if p.cooldown > 0 && !p.since.IsZero() && now.Sub(p.since) < p.cooldown {
		return false
	}
	delay, ok := s.probeOutboundAlive(ctx, base, secret, p.origin)
	if !ok || (p.maxDelayMs > 0 && delay > p.maxDelayMs) {
		if ctx.Err() == nil {
			s.mu.Lock()
			s.recoverStreak[groupName] = 0
			s.mu.Unlock()
		}
		return false
	}
	s.mu.Lock()
	s.recoverStreak[groupName]++
	streak := s.recoverStreak[groupName]
	s.mu.Unlock()
	if streak < p.needStreak || s.clashClient().SwitchSelectorAt(ctx, base, secret, groupName, p.origin) != nil {
		return false
	}
	proxies[groupName] = clashapi.ProxyItem{Type: grp.Type, Now: p.origin, All: grp.All}
	s.mu.Lock()
	s.clearGroupLocked(groupName)
	s.mu.Unlock()
	logger.Success("[GroupFailover] 分流组 [%s] 原主选线路 [%s] 已稳定恢复 (delay=%dms)，自动切回: %s -> %s", groupName, p.origin, delay, cur, p.origin)
	s.emitGroupNotify(notify.SeverityInfo, groupName, fmt.Sprintf("策略组 [%s] 原主选线路已恢复", groupName), fmt.Sprintf("已从备选 [%s] 自动切回原线路 [%s] (延迟 %dms)", cur, p.origin, delay), true)
	LogWatchdogEvent(WatchdogEvent{Time: now, Action: "GROUP_FAILBACK", CheckResult: HealthCheckResult{Healthy: true, CheckTime: now, Details: fmt.Sprintf("%s 原线路 %s 恢复健康", groupName, p.origin)}, RestartResult: fmt.Sprintf("%s: %s -> %s (%dms)", groupName, cur, p.origin, delay)})
	return true
}
func (s *GroupFailoverState) failoverToBestBackup(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem, groupName string, grp clashapi.ProxyItem, cur string, wanGate func(context.Context) bool) {
	bestCand, bestDelay, found := s.selectBestHealthyCandidate(ctx, base, secret, proxies, groupName, grp, cur, wanGate)
	if !found {
		s.emitGroupNotify(notify.SeverityCritical, groupName, fmt.Sprintf("策略组 [%s] 故障切换失败", groupName), fmt.Sprintf("当前线路 [%s] 不可达且所有备选节点均探测失败，请检查机场订阅或节点健康状态。", cur), false)
		return
	}
	if err := s.clashClient().SwitchSelectorAt(ctx, base, secret, groupName, bestCand); err != nil {
		s.emitGroupNotify(notify.SeverityCritical, groupName, fmt.Sprintf("策略组 [%s] 自动切换指令失败", groupName), fmt.Sprintf("尝试将 [%s] 切换至 [%s] 失败: %v", cur, bestCand, err), false)
		return
	}
	proxies[groupName] = clashapi.ProxyItem{Type: grp.Type, Now: bestCand, All: grp.All}
	switchAt := s.now()
	s.mu.Lock()
	origRecorded := s.recordSwitchLocked(groupName, cur, bestCand, bestDelay, switchAt)
	s.mu.Unlock()
	logger.Warn("[GroupFailover] 分流组 [%s] 当前线路 [%s] 不可达，已自动择优切换至 [%s] (delay=%dms, 原主选 [%s])", groupName, cur, bestCand, bestDelay, origRecorded)
	s.emitGroupNotify(notify.SeverityWarn, groupName, fmt.Sprintf("策略组 [%s] 已自动切备", groupName), fmt.Sprintf("原线路 [%s] 不可达，已自动切换至 [%s] (延迟 %dms)", cur, bestCand, bestDelay), false)
	LogWatchdogEvent(WatchdogEvent{Time: switchAt, Action: "GROUP_FAILOVER", CheckResult: HealthCheckResult{Healthy: false, CheckTime: switchAt, FailedReason: "outbound_unreachable", Details: fmt.Sprintf("%s 当前线路 %s 超时", groupName, cur)}, RestartResult: fmt.Sprintf("%s: %s -> %s (%dms)", groupName, cur, bestCand, bestDelay)})
}

type scoredCandidate struct {
	name                string
	delay, score, order int
}

func (s *GroupFailoverState) selectBestHealthyCandidate(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem, groupName string, grp clashapi.ProxyItem, cur string, wanGate func(context.Context) bool) (string, int, bool) {
	var primary, fallback []string
	for _, raw := range grp.All {
		cand := strings.TrimSpace(raw)
		if cand == "" || cand == cur || isDirectOutboundTag(cand) || IsInfoPlaceholderNode(cand) {
			continue
		}
		if !strings.EqualFold(groupName, "#Nodes") && strings.EqualFold(cand, "#Nodes") {
			fallback = append(fallback, cand)
		} else {
			primary = append(primary, cand)
		}
	}
	if best, delay, ok := s.probeCandidatePoolBest(ctx, base, secret, proxies, primary, wanGate); ok {
		return best, delay, true
	}
	if len(fallback) > 0 && ctx.Err() == nil {
		return s.probeCandidatePoolBest(ctx, base, secret, proxies, fallback, wanGate)
	}
	return "", 0, false
}
func (s *GroupFailoverState) rankAliveCandidates(ctx context.Context, base, secret string, pool []string, scoreFn func(name string, delay int) int) (string, int, bool) {
	if len(pool) == 0 {
		return "", 0, false
	}
	if len(pool) > maxCandidateProbeBatch {
		pool = pool[:maxCandidateProbeBatch]
	}
	var mu sync.Mutex
	var results []scoredCandidate
	sem := make(chan struct{}, candidateProbeConcurrency)
	var wg sync.WaitGroup
	for i, cand := range pool {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if delay, ok := s.probeOutboundAlive(ctx, base, secret, cand); ok {
				mu.Lock()
				results = append(results, scoredCandidate{cand, delay, scoreFn(cand, delay), i})
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(results) == 0 {
		return "", 0, false
	}
	slices.SortFunc(results, func(a, b scoredCandidate) int {
		return cmp.Or(cmp.Compare(a.score, b.score), cmp.Compare(a.order, b.order))
	})
	return results[0].name, results[0].delay, true
}
func (s *GroupFailoverState) probeCandidatePoolBest(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem, pool []string, wanGate func(context.Context) bool) (string, int, bool) {
	for _, cand := range pool {
		if ctx.Err() != nil {
			return "", 0, false
		}
		if subGrp, isSub := proxies[cand]; isSub && strings.EqualFold(subGrp.Type, "Selector") {
			s.ensureSubSelectorHealthyTracked(ctx, base, secret, proxies, cand, subGrp, wanGate)
		}
	}
	return s.rankAliveCandidates(ctx, base, secret, pool, func(name string, delay int) int {
		if !strings.EqualFold(name, "#Nodes") {
			if item, ok := proxies[name]; ok && (strings.EqualFold(item.Type, "URLTest") || strings.EqualFold(item.Type, "Selector") || strings.EqualFold(item.Type, "Fallback")) {
				return max(1, delay-80)
			}
		}
		return delay
	})
}
func (s *GroupFailoverState) ensureSubSelectorHealthyTracked(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem, subName string, subGrp clashapi.ProxyItem, wanGate func(context.Context) bool) {
	cur := strings.TrimSpace(subGrp.Now)
	if cur != "" && !IsInfoPlaceholderNode(cur) {
		s.mu.Lock()
		retries, delay := min(1, max(0, s.ConfirmRetries)), s.ConfirmRetryDelay
		s.mu.Unlock()
		if s.probeWithRetries(ctx, base, secret, cur, retries, delay) {
			return
		}
	}
	if ctx.Err() != nil || (wanGate != nil && !wanGate(ctx)) {
		return
	}
	var cands []string
	for _, raw := range subGrp.All {
		if cand := strings.TrimSpace(raw); cand != "" && cand != cur && !isDirectOutboundTag(cand) && !IsInfoPlaceholderNode(cand) {
			cands = append(cands, cand)
		}
	}
	bestName, bestDelay, ok := s.rankAliveCandidates(ctx, base, secret, cands, func(_ string, delay int) int {
		return delay
	})
	if !ok || s.clashClient().SwitchSelectorAt(ctx, base, secret, subName, bestName) != nil {
		return
	}
	proxies[subName] = clashapi.ProxyItem{Type: subGrp.Type, Now: bestName, All: subGrp.All}
	switchAt := s.now()
	s.mu.Lock()
	if slices.Contains(s.WatchedGroups, subName) {
		s.recordSwitchLocked(subName, cur, bestName, bestDelay, switchAt)
	}
	s.mu.Unlock()
}
func (s *GroupFailoverState) probeOutboundAlive(ctx context.Context, base, secret, target string) (int, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	s.mu.Lock()
	urls, timeout := slices.Clone(s.ProbeURLs), s.ProbeTimeout
	s.mu.Unlock()
	if len(urls) == 0 {
		urls = config.DefaultWatchdogProbeURLs
	}
	timeout = cmp.Or(max(timeout, 0), defaultGroupProbeTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout+700*time.Millisecond)
	defer cancel()
	cli, timeoutMs := s.clashClient(), max(500, int(timeout.Milliseconds()))
	type probeRes struct {
		delay int
		ok    bool
	}
	resCh := make(chan probeRes, len(urls))
	for _, u := range urls {
		go func(testURL string) {
			if d, err := cli.ProbeDelayAt(probeCtx, base, secret, target, testURL, timeoutMs); err == nil && d > 0 {
				resCh <- probeRes{d, true}
				return
			}
			resCh <- probeRes{}
		}(u)
	}
	for range len(urls) {
		select {
		case r := <-resCh:
			if r.ok {
				cancel()
				return r.delay, true
			}
		case <-ctx.Done():
			return 0, false
		}
	}
	return 0, false
}

// CheckLocalWANConnectivity 检查本机国内直连宽带是否在线（多目标并发竞速，2.5s 超时）。
func CheckLocalWANConnectivity(ctx context.Context, base, secret string, proxies map[string]clashapi.ProxyItem) bool {
	wanCtx, cancel := context.WithTimeout(ctx, 2600*time.Millisecond)
	defer cancel()
	var directTag string
	for _, cand := range []string{"direct", "#DC", "DirectConn"} {
		if _, ok := proxies[cand]; ok {
			directTag = cand
			break
		}
	}
	directHTTP := &http.Client{
		Timeout: 2400 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	okCh := make(chan bool, len(domesticWANProbeURLs)+2)
	tasks := len(domesticWANProbeURLs)
	if directTag != "" && base != "" {
		tasks += 2
		for _, u := range domesticWANProbeURLs[:2] {
			go func(testURL string) {
				d, err := defaultClashClient.ProbeDelayAt(wanCtx, base, secret, directTag, testURL, 2200)
				okCh <- (err == nil && d > 0)
			}(u)
		}
	}
	for _, u := range domesticWANProbeURLs {
		go func(testURL string) {
			req, err := http.NewRequestWithContext(wanCtx, http.MethodGet, testURL, nil)
			if err == nil {
				if resp, rErr := directHTTP.Do(req); rErr == nil {
					_ = resp.Body.Close()
					okCh <- (resp.StatusCode > 0 && resp.StatusCode < 500)
					return
				}
			}
			okCh <- false
		}(u)
	}
	for range tasks {
		select {
		case ok := <-okCh:
			if ok {
				cancel()
				return true
			}
		case <-wanCtx.Done():
			return false
		}
	}
	return false
}

// InspectClashSelectors 查询 Clash API 当前所有可手动切换的 Selector 策略组及其容灾守护状态。
func InspectClashSelectors(ctx context.Context, endpoints []string, secret string, watched []string, active []FailoverActiveItem) ([]SelectorGroupSummary, error) {
	_, proxies, err := defaultClashClient.ResolveProxiesAcross(ctx, endpoints, secret)
	if err != nil {
		return nil, err
	}
	activeMap, orderIndex := make(map[string]FailoverActiveItem, len(active)), make(map[string]int, len(watched))
	for _, a := range active {
		activeMap[a.Group] = a
	}
	for idx, g := range watched {
		orderIndex[g] = idx
	}
	var list []SelectorGroupSummary
	for name, item := range proxies {
		if !strings.EqualFold(item.Type, "Selector") {
			continue
		}
		isWatched := slices.Contains(watched, name)
		if strings.EqualFold(name, "GLOBAL") && !isWatched {
			continue
		}
		act, failed := activeMap[name]
		list = append(list, SelectorGroupSummary{Name: name, Now: item.Now, Candidates: len(item.All), Watched: isWatched, FailedOver: failed, Origin: act.Origin, Since: act.Since})
	}
	sort.Slice(list, func(i, j int) bool {
		idxI, okI := orderIndex[list[i].Name]
		idxJ, okJ := orderIndex[list[j].Name]
		if okI && okJ {
			return idxI < idxJ
		}
		if okI != okJ {
			return okI
		}
		return list[i].Name < list[j].Name
	})
	return list, nil
}
