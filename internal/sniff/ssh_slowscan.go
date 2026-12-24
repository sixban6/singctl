// 文件职责：实现 OCP 可扩展的 SSH 慢速字典扫描、跨节点同源慢扫与单日累计连接上限检测引擎（0600 7d 状态持久化、防误杀校验、默认 observe 告警与可选 auto_ban 升级封禁）。
package sniff

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"singctl/internal/common/fsx"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ThreatType string

const (
	ThreatSlowScan          ThreatType = "slow_scan"
	ThreatCrossNodeSlowScan ThreatType = "cross_node_slow_scan"
	ThreatDailySSHCap       ThreatType = "daily_ssh_cap"
)

type SlowScanMode string

const (
	ModeObserve SlowScanMode = "observe"
	ModeAutoBan SlowScanMode = "auto_ban"
)

const (
	DefaultDailySSHCap  = 64
	SlowScanRetention   = 7 * 24 * time.Hour
	SlowScanWindow      = 24 * time.Hour
	FirstOffenseBanTTL  = 7 * 24 * time.Hour
	RepeatOffenseTTL    = 30 * 24 * time.Hour
	defaultCooldown     = time.Hour
	maxSlowScanIPs      = 2000
	baseMaxEventsPerIP  = 512
	maxUsersSampleCount = 12
	maxDedupKeys        = 20000
)

// ThreatSignal 描述单个源 IP 在 24h 滑动窗口内命中的 SSH 慢扫或超限威胁信号。
type ThreatSignal struct {
	IP                   string       `json:"ip"`
	ThreatType           ThreatType   `json:"threatType"`
	ThreatTypes          []ThreatType `json:"threatTypes,omitempty"`
	Severity             string       `json:"severity"`
	Reason               string       `json:"reason"`
	Events24h            int          `json:"events24h"`
	DistinctInvalidUsers int          `json:"distinctInvalidUsers"`
	InvalidUsersSample   []string     `json:"invalidUsersSample,omitempty"`
	NodeIDs              []string     `json:"nodeIds,omitempty"`
	NodeCount            int          `json:"nodeCount"`
	FirstSeen            time.Time    `json:"firstSeen"`
	LastSeen             time.Time    `json:"lastSeen"`
	OffenseCount         int          `json:"offenseCount"`
	RecommendedBanTTL    string       `json:"recommendedBanTtl,omitempty"`
	ActionTaken          string       `json:"actionTaken,omitempty"`
}

// IPSlowScanStats 汇总单个源 IP 在检测窗口内的聚合特征，供正交检测器判定。
type IPSlowScanStats struct {
	IP                                       string
	Events24h, FailedOrPreauth24h, NodeCount int
	DistinctInvalidUsers, OffenseCount       int
	InvalidUsersSample, NodeIDs              []string
	FirstSeen, LastSeen                      time.Time
}

// ThreatDetector 为可扩展的 SSH 慢扫检测策略小接口（OCP 扩展点）。
type ThreatDetector interface {
	ID() ThreatType
	Evaluate(stats IPSlowScanStats) (ThreatSignal, bool)
}

type SingleNodeSlowScanDetector struct {
	MinDistinctInvalidUsers int
	MinFailures24h          int
}

func (d SingleNodeSlowScanDetector) ID() ThreatType { return ThreatSlowScan }
func (d SingleNodeSlowScanDetector) Evaluate(s IPSlowScanStats) (ThreatSignal, bool) {
	if s.DistinctInvalidUsers < cmp.Or(d.MinDistinctInvalidUsers, 3) && s.FailedOrPreauth24h < cmp.Or(d.MinFailures24h, 10) {
		return ThreatSignal{}, false
	}
	return buildBaseThreatSignal(s, ThreatSlowScan, "high", fmt.Sprintf("24h 内试探 %d 个不同无效账号、累计 %d 次失败/preauth 断开", s.DistinctInvalidUsers, s.FailedOrPreauth24h)), true
}

type CrossNodeSlowScanDetector struct {
	MinNodes       int
	MinFailures24h int
}

func (d CrossNodeSlowScanDetector) ID() ThreatType { return ThreatCrossNodeSlowScan }
func (d CrossNodeSlowScanDetector) Evaluate(s IPSlowScanStats) (ThreatSignal, bool) {
	if s.NodeCount < cmp.Or(d.MinNodes, 2) || s.FailedOrPreauth24h < cmp.Or(d.MinFailures24h, 5) {
		return ThreatSignal{}, false
	}
	return buildBaseThreatSignal(s, ThreatCrossNodeSlowScan, "critical", fmt.Sprintf("24h 内跨 %d 台舰队节点累计 %d 次认证失败/preauth 探测", s.NodeCount, s.FailedOrPreauth24h)), true
}

type DailySSHCapDetector struct{ MaxEventsPerDay int }

func (d DailySSHCapDetector) ID() ThreatType { return ThreatDailySSHCap }
func (d DailySSHCapDetector) Evaluate(s IPSlowScanStats) (ThreatSignal, bool) {
	limit := cmp.Or(d.MaxEventsPerDay, DefaultDailySSHCap)
	if s.Events24h < limit {
		return ThreatSignal{}, false
	}
	return buildBaseThreatSignal(s, ThreatDailySSHCap, "high", fmt.Sprintf("24h 内累计 SSH 探测/认证事件达 %d 次（超过上限 %d/天）", s.Events24h, limit)), true
}

func DefaultThreatDetectors(dailyCap int) []ThreatDetector {
	return []ThreatDetector{
		SingleNodeSlowScanDetector{MinDistinctInvalidUsers: 3, MinFailures24h: 10},
		CrossNodeSlowScanDetector{MinNodes: 2, MinFailures24h: 5},
		DailySSHCapDetector{MaxEventsPerDay: cmp.Or(dailyCap, DefaultDailySSHCap)},
	}
}

func buildBaseThreatSignal(s IPSlowScanStats, t ThreatType, sev, reason string) ThreatSignal {
	ttlLabel := "7d"
	if s.OffenseCount >= 1 {
		ttlLabel = "30d"
	}
	return ThreatSignal{
		IP: s.IP, ThreatType: t, ThreatTypes: []ThreatType{t}, Severity: sev, Reason: reason,
		Events24h: s.Events24h, DistinctInvalidUsers: s.DistinctInvalidUsers,
		InvalidUsersSample: slices.Clone(s.InvalidUsersSample), NodeIDs: slices.Clone(s.NodeIDs),
		NodeCount: s.NodeCount, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen,
		OffenseCount: s.OffenseCount, RecommendedBanTTL: ttlLabel,
	}
}

func threatPriority(t ThreatType) int {
	return map[ThreatType]int{ThreatCrossNodeSlowScan: 3, ThreatDailySSHCap: 2, ThreatSlowScan: 1}[t]
}
func severityPriority(s string) int {
	return map[string]int{"critical": 3, "high": 2, "medium": 1}[s]
}

// SlowScanOptions 配置 SlowScanEngine（所有回调均显式依赖注入，零全局单例）。
type SlowScanOptions struct {
	FilePath        string
	Mode            SlowScanMode
	DailySSHCap     int
	Window          time.Duration
	Retention       time.Duration
	AlertCooldown   time.Duration
	Detectors       []ThreatDetector
	ProtectedIPs    func() []string
	AntiLockout     func(ip string) error
	OnAlert         func(ctx context.Context, signal ThreatSignal)
	Enforcer        func(ctx context.Context, signal ThreatSignal, ttl time.Duration) error
	HarvestFunc     func(ctx context.Context) error
	LocalAuthReader func(ctx context.Context) (string, error)
	Now             func() time.Time
}

type slowScanStoredEvent struct {
	Timestamp time.Time `json:"ts"`
	NodeID    string    `json:"nodeId"`
	Username  string    `json:"user,omitempty"`
	EventType string    `json:"type"`
}

type slowScanOffense struct {
	Count        int          `json:"count"`
	LastAlertAt  time.Time    `json:"lastAlertAt,omitempty"`
	LastBannedAt time.Time    `json:"lastBannedAt,omitempty"`
	LastEventAt  time.Time    `json:"lastEventAt,omitempty"`
	LastThreats  []ThreatType `json:"lastThreats,omitempty"`
	LastAction   string       `json:"lastAction,omitempty"`
}

type slowScanPersistDoc struct {
	Events   map[string][]slowScanStoredEvent `json:"events"`
	Offenses map[string]*slowScanOffense      `json:"offenses,omitempty"`
}

// SlowScanEngine 聚合多节点 SSH 认证事件，执行有界 7d 持久化、防误杀评估、告警与可选升级封禁。
type SlowScanEngine struct {
	mu       sync.RWMutex
	opts     SlowScanOptions
	events   map[string][]slowScanStoredEvent
	offenses map[string]*slowScanOffense
	dedup    map[string]time.Time
	rev      atomic.Uint64
}

func normalizeSlowScanOptions(opts SlowScanOptions) SlowScanOptions {
	if opts.Mode != ModeAutoBan {
		opts.Mode = ModeObserve
	}
	if opts.DailySSHCap <= 0 {
		opts.DailySSHCap = DefaultDailySSHCap
	}
	if opts.Window <= 0 {
		opts.Window = SlowScanWindow
	}
	opts.Retention = max(SlowScanRetention, opts.Retention, opts.Window)
	if opts.AlertCooldown <= 0 {
		opts.AlertCooldown = defaultCooldown
	}
	if len(opts.Detectors) == 0 {
		opts.Detectors = DefaultThreatDetectors(opts.DailySSHCap)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return opts
}

func NewSlowScanEngine(opts SlowScanOptions) *SlowScanEngine {
	e := &SlowScanEngine{
		opts:     normalizeSlowScanOptions(opts),
		events:   make(map[string][]slowScanStoredEvent),
		offenses: make(map[string]*slowScanOffense),
		dedup:    make(map[string]time.Time),
	}
	e.loadLocked()
	return e
}

func (e *SlowScanEngine) Mode() SlowScanMode { e.mu.RLock(); defer e.mu.RUnlock(); return e.opts.Mode }
func (e *SlowScanEngine) DailyCap() int      { e.mu.RLock(); defer e.mu.RUnlock(); return e.opts.DailySSHCap }
func (e *SlowScanEngine) Revision() uint64 {
	if e == nil {
		return 0
	}
	return e.rev.Load()
}
func (e *SlowScanEngine) eventCapPerIPLocked() int { return max(baseMaxEventsPerIP, e.opts.DailySSHCap+64) }

func slowScanEventKey(nodeID, ip string, ev slowScanStoredEvent) string {
	return nodeID + "|" + strconv.FormatInt(ev.Timestamp.Unix(), 10) + "|" + ip + "|" + ev.Username + "|" + ev.EventType
}

func isProtectedIPAgainstLists(ipStr string, protectedRaw []string, antiLockout func(string) error) bool {
	if ipStr == "" || IsIgnoredInternalIP(ipStr) {
		return true
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return true
	}
	addr = addr.Unmap()
	for _, raw := range protectedRaw {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			if pfx, pErr := netip.ParsePrefix(trimmed); pErr == nil && pfx.Contains(addr) {
				return true
			}
		} else if NormalizeIPString(trimmed) == ipStr {
			return true
		}
	}
	return antiLockout != nil && antiLockout(ipStr) != nil
}

func (e *SlowScanEngine) snapshotGuardCallbacks() ([]string, func(string) error) {
	e.mu.RLock()
	pFn, anti := e.opts.ProtectedIPs, e.opts.AntiLockout
	e.mu.RUnlock()
	if pFn != nil {
		return pFn(), anti
	}
	return nil, anti
}

func (e *SlowScanEngine) IngestEvents(nodeID string, events []SSHAuthEvent) {
	if e == nil || len(events) == 0 {
		return
	}
	nodeID = cmp.Or(strings.TrimSpace(nodeID), "local")
	protectedList, antiLockout := e.snapshotGuardCallbacks()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.opts.Now()
	cutoff := now.Add(-e.opts.Retention)
	capPerIP, changed := e.eventCapPerIPLocked(), false
	for _, ev := range events {
		ip := NormalizeIPString(ev.IP)
		if ip == "" || isProtectedIPAgainstLists(ip, protectedList, antiLockout) {
			continue
		}
		ts := cmp.Or(ev.Timestamp, now)
		if ts.Before(cutoff) {
			continue
		}
		stored := slowScanStoredEvent{Timestamp: ts, NodeID: nodeID, Username: sanitizeSSHUsername(ev.Username), EventType: cmp.Or(strings.TrimSpace(ev.EventType), "preauth_disconnect")}
		dk := slowScanEventKey(nodeID, ip, stored)
		if _, dup := e.dedup[dk]; dup {
			continue
		}
		if len(e.dedup) >= maxDedupKeys {
			e.pruneDedupLocked(cutoff)
		}
		e.dedup[dk] = ts
		if _, exists := e.events[ip]; !exists && len(e.events) >= maxSlowScanIPs {
			e.evictOldestIPLocked()
		}
		list := append(e.events[ip], stored)
		if len(list) > capPerIP {
			list = slices.Clone(list[len(list)-capPerIP:])
		}
		e.events[ip], changed = list, true
	}
	if changed {
		e.rev.Add(1)
	}
}

func (e *SlowScanEngine) evictOldestIPLocked() {
	var oldestIP string
	var oldestTS time.Time
	for ip, list := range e.events {
		if len(list) == 0 {
			delete(e.events, ip)
			return
		}
		if last := list[len(list)-1].Timestamp; oldestIP == "" || last.Before(oldestTS) {
			oldestIP, oldestTS = ip, last
		}
	}
	if oldestIP != "" {
		delete(e.events, oldestIP)
	}
}

func (e *SlowScanEngine) pruneDedupLocked(cutoff time.Time) {
	for k, ts := range e.dedup {
		if ts.Before(cutoff) {
			delete(e.dedup, k)
		}
	}
	if len(e.dedup) >= maxDedupKeys {
		clear(e.dedup)
		for ip, list := range e.events {
			for _, ev := range list {
				e.dedup[slowScanEventKey(ev.NodeID, ip, ev)] = ev.Timestamp
			}
		}
	}
}

func (e *SlowScanEngine) pruneLocked(now time.Time) {
	cutoff, changed := now.Add(-e.opts.Retention), false
	for ip, list := range e.events {
		kept := list[:0]
		for _, ev := range list {
			if !ev.Timestamp.Before(cutoff) {
				kept = append(kept, ev)
			}
		}
		if len(kept) != len(list) {
			changed = true
		}
		if len(kept) == 0 {
			delete(e.events, ip)
		} else {
			e.events[ip] = slices.Clone(kept)
		}
	}
	for ip, off := range e.offenses {
		ref := off.LastBannedAt
		if ref.IsZero() || off.LastAlertAt.After(ref) {
			ref = off.LastAlertAt
		}
		if !ref.IsZero() && now.Sub(ref) > 30*24*time.Hour {
			delete(e.offenses, ip)
			changed = true
		}
	}
	e.pruneDedupLocked(cutoff)
	if changed {
		e.rev.Add(1)
	}
}

func (e *SlowScanEngine) loadLocked() {
	if e.opts.FilePath == "" {
		return
	}
	raw, err := os.ReadFile(e.opts.FilePath)
	if err != nil || len(raw) == 0 {
		return
	}
	var doc slowScanPersistDoc
	if json.Unmarshal(raw, &doc) != nil {
		return
	}
	cutoff := e.opts.Now().Add(-e.opts.Retention)
	for rawIP, list := range doc.Events {
		ip := NormalizeIPString(rawIP)
		if ip == "" || IsIgnoredInternalIP(ip) {
			continue
		}
		var kept []slowScanStoredEvent
		for _, ev := range list {
			if !ev.Timestamp.IsZero() && !ev.Timestamp.Before(cutoff) {
				kept = append(kept, ev)
				e.dedup[slowScanEventKey(ev.NodeID, ip, ev)] = ev.Timestamp
			}
		}
		if len(kept) > 0 {
			e.events[ip] = kept
		}
	}
	for rawIP, off := range doc.Offenses {
		if ip := NormalizeIPString(rawIP); ip != "" && off != nil {
			cp := *off
			e.offenses[ip] = &cp
		}
	}
}

func (e *SlowScanEngine) Flush() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.pruneLocked(e.opts.Now())
	path := e.opts.FilePath
	var data []byte
	if path != "" {
		data, _ = json.Marshal(slowScanPersistDoc{Events: e.events, Offenses: e.offenses})
	}
	e.mu.Unlock()
	if path != "" && len(data) > 0 {
		_ = fsx.WriteAtomic0600(path, data)
	}
}

func (e *SlowScanEngine) evaluateLocked(now time.Time, protectedList []string, antiLockout func(string) error) []ThreatSignal {
	winStart := now.Add(-e.opts.Window)
	var signals []ThreatSignal
	for ip, list := range e.events {
		if isProtectedIPAgainstLists(ip, protectedList, antiLockout) {
			continue
		}
		stats := IPSlowScanStats{IP: ip}
		nodeSet, userSet := make(map[string]struct{}), make(map[string]struct{})
		for _, ev := range list {
			if ev.Timestamp.Before(winStart) {
				continue
			}
			stats.Events24h++
			if ev.EventType == "invalid_user" || ev.EventType == "failed_auth" || ev.EventType == "preauth_disconnect" {
				stats.FailedOrPreauth24h++
			}
			if ev.EventType == "invalid_user" && ev.Username != "" {
				if _, ok := userSet[ev.Username]; !ok {
					userSet[ev.Username] = struct{}{}
					if len(stats.InvalidUsersSample) < maxUsersSampleCount {
						stats.InvalidUsersSample = append(stats.InvalidUsersSample, ev.Username)
					}
				}
			}
			if ev.NodeID != "" {
				nodeSet[ev.NodeID] = struct{}{}
			}
			updateMinMaxTime(&stats.FirstSeen, &stats.LastSeen, ev.Timestamp)
		}
		if stats.Events24h == 0 {
			continue
		}
		stats.DistinctInvalidUsers = len(userSet)
		stats.NodeIDs = slices.Sorted(maps.Keys(nodeSet))
		slices.Sort(stats.InvalidUsersSample)
		stats.NodeCount = len(stats.NodeIDs)
		if off := e.offenses[ip]; off != nil {
			stats.OffenseCount = off.Count
		}
		if combined, ok := evaluateDetectors(e.opts.Detectors, stats); ok {
			if off := e.offenses[ip]; off != nil && off.LastAction != "" {
				combined.ActionTaken = off.LastAction
			}
			signals = append(signals, combined)
		}
	}
	slices.SortFunc(signals, func(a, b ThreatSignal) int {
		return cmp.Or(cmp.Compare(severityPriority(b.Severity), severityPriority(a.Severity)), cmp.Compare(b.Events24h, a.Events24h), cmp.Compare(a.IP, b.IP))
	})
	return signals
}

func evaluateDetectors(detectors []ThreatDetector, stats IPSlowScanStats) (ThreatSignal, bool) {
	var matched []ThreatSignal
	for _, det := range detectors {
		if det != nil {
			if sig, ok := det.Evaluate(stats); ok {
				matched = append(matched, sig)
			}
		}
	}
	if len(matched) == 0 {
		return ThreatSignal{}, false
	}
	primary := matched[0]
	typeSet, reasons := make(map[ThreatType]struct{}, len(matched)), make([]string, 0, len(matched))
	for _, m := range matched {
		typeSet[m.ThreatType] = struct{}{}
		if m.Reason != "" && !slices.Contains(reasons, m.Reason) {
			reasons = append(reasons, m.Reason)
		}
		if severityPriority(m.Severity) > severityPriority(primary.Severity) ||
			(severityPriority(m.Severity) == severityPriority(primary.Severity) && threatPriority(m.ThreatType) > threatPriority(primary.ThreatType)) {
			primary.ThreatType, primary.Severity = m.ThreatType, m.Severity
		}
	}
	primary.ThreatTypes = slices.Collect(maps.Keys(typeSet))
	slices.SortFunc(primary.ThreatTypes, func(a, b ThreatType) int {
		return cmp.Or(cmp.Compare(threatPriority(b), threatPriority(a)), cmp.Compare(a, b))
	})
	primary.Reason = strings.Join(reasons, "；")
	return primary, true
}

func (e *SlowScanEngine) Evaluate(ctx context.Context) []ThreatSignal {
	if e == nil || (ctx != nil && ctx.Err() != nil) {
		return nil
	}
	protectedList, antiLockout := e.snapshotGuardCallbacks()
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.evaluateLocked(e.opts.Now(), protectedList, antiLockout)
}

func (e *SlowScanEngine) Threats(nodeScope string) []ThreatSignal {
	all := e.Evaluate(context.Background())
	scope := cmp.Or(strings.TrimSpace(nodeScope), "all")
	if scope == "all" {
		return all
	}
	return slices.DeleteFunc(slices.Clone(all), func(sig ThreatSignal) bool { return !slices.Contains(sig.NodeIDs, scope) })
}

func shouldDispatchAction(off *slowScanOffense, sig ThreatSignal, now, refTime time.Time, cooldown time.Duration) bool {
	if off == nil || refTime.IsZero() {
		return true
	}
	hasNewType := slices.ContainsFunc(sig.ThreatTypes, func(t ThreatType) bool { return !slices.Contains(off.LastThreats, t) })
	if !sig.LastSeen.After(off.LastEventAt) && !hasNewType {
		return false
	}
	maxPrev := 0
	for _, p := range off.LastThreats {
		maxPrev = max(maxPrev, threatPriority(p))
	}
	hasHigher := slices.ContainsFunc(sig.ThreatTypes, func(c ThreatType) bool { return threatPriority(c) > maxPrev })
	return now.Sub(refTime) >= cooldown || hasHigher
}

func (e *SlowScanEngine) dispatchSignal(ctx context.Context, sig *ThreatSignal, now time.Time, mode SlowScanMode, cooldown time.Duration, onAlert func(context.Context, ThreatSignal), enforcer func(context.Context, ThreatSignal, time.Duration) error) {
	e.mu.RLock()
	var offCopy *slowScanOffense
	if prev := e.offenses[sig.IP]; prev != nil {
		cp := *prev
		offCopy = &cp
	}
	e.mu.RUnlock()

	if mode == ModeAutoBan && enforcer != nil {
		var banRef time.Time
		if offCopy != nil {
			banRef = offCopy.LastBannedAt
		}
		if !shouldDispatchAction(offCopy, *sig, now, banRef, cooldown) {
			return
		}
		ttl, ttlStr, action := FirstOffenseBanTTL, "7d", "banned_7d"
		if offCopy != nil && offCopy.Count >= 1 {
			ttl, ttlStr, action = RepeatOffenseTTL, "30d", "banned_30d"
		}
		sig.RecommendedBanTTL, sig.ActionTaken = ttlStr, action
		if err := enforcer(ctx, *sig, ttl); err != nil {
			sig.ActionTaken = "ban_failed"
			return
		}
		e.mu.Lock()
		off := e.ensureOffenseLocked(sig.IP)
		off.Count++
		off.LastBannedAt, off.LastAlertAt, off.LastEventAt, off.LastThreats, off.LastAction = now, now, sig.LastSeen, slices.Clone(sig.ThreatTypes), action
		sig.OffenseCount = off.Count
		e.rev.Add(1)
		e.mu.Unlock()
		if onAlert != nil {
			onAlert(ctx, *sig)
		}
		return
	}

	var alertRef time.Time
	if offCopy != nil {
		alertRef = offCopy.LastAlertAt
	}
	if !shouldDispatchAction(offCopy, *sig, now, alertRef, cooldown) {
		return
	}
	sig.ActionTaken = "observed"
	e.mu.Lock()
	off := e.ensureOffenseLocked(sig.IP)
	off.LastAlertAt, off.LastEventAt, off.LastThreats, off.LastAction = now, sig.LastSeen, slices.Clone(sig.ThreatTypes), "observed"
	e.rev.Add(1)
	e.mu.Unlock()
	if onAlert != nil {
		onAlert(ctx, *sig)
	}
}

// RunPatrolOnce 执行一次可取消的慢扫巡检（采集 -> 评估 -> 告警或显式 auto_ban -> 裁剪 -> 0600 落盘）。
func (e *SlowScanEngine) RunPatrolOnce(ctx context.Context) ([]ThreatSignal, error) {
	if e == nil {
		return nil, nil
	}
	if ctx = cmp.Or(ctx, context.Background()); ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.mu.RLock()
	harvestFn, localReader, onAlert, enforcer := e.opts.HarvestFunc, e.opts.LocalAuthReader, e.opts.OnAlert, e.opts.Enforcer
	mode, cooldown, nowFn := e.opts.Mode, e.opts.AlertCooldown, e.opts.Now
	e.mu.RUnlock()

	if harvestFn != nil {
		if err := harvestFn(ctx); err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if localReader != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if raw, err := localReader(ctx); err == nil && raw != "" {
			e.IngestEvents("local", ParseSSHAuthEvents(raw, nowFn()))
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	protectedList, antiLockout := e.snapshotGuardCallbacks()
	now := nowFn()
	e.mu.Lock()
	e.pruneLocked(now)
	signals := e.evaluateLocked(now, protectedList, antiLockout)
	e.mu.Unlock()

	for i := range signals {
		if err := ctx.Err(); err != nil {
			return signals[:i], err
		}
		e.dispatchSignal(ctx, &signals[i], now, mode, cooldown, onAlert, enforcer)
	}
	e.Flush()
	return signals, nil
}

func (e *SlowScanEngine) ensureOffenseLocked(ip string) *slowScanOffense {
	if off, ok := e.offenses[ip]; ok && off != nil {
		return off
	}
	off := &slowScanOffense{}
	e.offenses[ip] = off
	return off
}

// ApplyToSummary 将慢扫/跨节点/单日上限威胁信号注入 sniff.Summary，并同步补齐 TopIPs 威胁标签。
func (e *SlowScanEngine) ApplyToSummary(summary *Summary) {
	if e == nil || summary == nil {
		return
	}
	summary.SlowScanMode, summary.DailySSHCap = string(e.Mode()), e.DailyCap()
	threats := e.Threats(summary.SelectedNode)
	if len(threats) == 0 {
		return
	}
	summary.Threats = threats
	idxByIP := make(map[string]int, len(summary.TopIPs))
	for i := range summary.TopIPs {
		idxByIP[summary.TopIPs[i].IP] = i
	}
	for _, sig := range threats {
		typeStrings := make([]string, len(sig.ThreatTypes))
		for i, tt := range sig.ThreatTypes {
			typeStrings[i] = string(tt)
		}
		if idx, ok := idxByIP[sig.IP]; ok {
			it := &summary.TopIPs[idx]
			it.ThreatType, it.ThreatTypes = string(sig.ThreatType), typeStrings
			it.DistinctInvalidUsers = max(it.DistinctInvalidUsers, sig.DistinctInvalidUsers)
			it.SSHEvents24h = max(it.SSHEvents24h, sig.Events24h)
			if it.Vector == "" || it.Vector == "异常端口探测" {
				it.Vector = sig.Reason
			}
			continue
		}
		nodeRefs := make([]NodeRef, 0, len(sig.NodeIDs))
		for _, nid := range sig.NodeIDs {
			name := nid
			if nid == "local" {
				name = "本机网关"
			}
			nodeRefs = append(nodeRefs, NodeRef{ID: nid, Name: name})
		}
		status := "observing"
		if strings.HasPrefix(sig.ActionTaken, "banned") {
			status = "banned"
		}
		summary.TopIPs = append(summary.TopIPs, IPStat{
			IP: sig.IP, Subnet: ComputeSubnetCIDR(sig.IP), Hits: sig.Events24h, Vector: sig.Reason,
			Status: status, ScannerTag: MatchScannerTag(sig.IP, ""), ThreatType: string(sig.ThreatType),
			ThreatTypes: typeStrings, DistinctInvalidUsers: sig.DistinctInvalidUsers, SSHEvents24h: sig.Events24h,
			FirstSeen: formatSniffTime(sig.FirstSeen), LastSeen: formatSniffTime(sig.LastSeen), Nodes: nodeRefs,
		})
		idxByIP[sig.IP] = len(summary.TopIPs) - 1
	}
	summary.TotalSniffIPs = len(summary.TopIPs)
}

func (t *Tracker) listProtectedIPsForSlowScan() []string {
	var out []string
	now := time.Now()
	t.mu.RLock()
	for ip, exp := range t.trustedClients {
		if now.Before(exp) {
			out = append(out, ip)
		}
	}
	rp := t.remote
	t.mu.RUnlock()
	if rp != nil && rp.ListTargets != nil {
		if targets, err := rp.ListTargets(); err == nil {
			for _, fn := range targets {
				if norm := NormalizeIPString(fn.Host); norm != "" {
					out = append(out, norm)
				}
			}
		}
	}
	return out
}

func (t *Tracker) IsSystemProbeEnabled() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	enabled := t.EnableSystemProbe
	t.mu.RUnlock()
	return enabled
}

// HarvestRemoteForSlowScan 同步执行一轮远端 SSH 认证采集（遵守 ctx 取消与 fleetHarvestMinDT 节流）。
func (t *Tracker) HarvestRemoteForSlowScan(ctx context.Context) error {
	return t.harvestRemoteForSlowScan(ctx)
}

func (t *Tracker) harvestRemoteForSlowScan(ctx context.Context) error {
	t.mu.RLock()
	rp, enable := t.remote, t.EnableSystemProbe
	t.mu.RUnlock()
	if !enable || rp == nil || rp.ListTargets == nil || rp.Exec == nil {
		return nil
	}
	targets, err := rp.ListTargets()
	if err != nil || len(targets) == 0 {
		return err
	}
	t.maybeHarvestRemoteTargets(ctx, targets, "all", false)
	return nil
}

// RecordManualBlockState 仅同步 Tracker 内存与快照文件封禁状态，不重复执行底层 nft 命令（供 serverweb 复用统一 conn_ctl 原语后同步视图）。
func (t *Tracker) RecordManualBlockState(canonicalTarget, nodeScope string, remoteNodeIDs []string, isCIDR bool) {
	if t == nil {
		return
	}
	canonicalTarget = strings.TrimSpace(canonicalTarget)
	nodeScope = cmp.Or(strings.TrimSpace(nodeScope), "all")
	var spec BlockTargetSpec
	if isCIDR || strings.Contains(canonicalTarget, "/") {
		ip, ipNet, err := net.ParseCIDR(canonicalTarget)
		if err != nil || ip == nil || ipNet == nil {
			return
		}
		_, bits := ipNet.Mask.Size()
		spec = BlockTargetSpec{Canonical: ipNet.String(), IsCIDR: true, IsIPv4: bits == 32, ParsedNet: ipNet}
	} else {
		ipStr := NormalizeIPString(canonicalTarget)
		parsed := net.ParseIP(ipStr)
		if ipStr == "" || parsed == nil {
			return
		}
		spec = BlockTargetSpec{Canonical: ipStr, IsIPv4: parsed.To4() != nil}
	}
	remotes := make([]RemoteTarget, 0, len(remoteNodeIDs))
	for _, id := range remoteNodeIDs {
		if id != "" {
			remotes = append(remotes, RemoteTarget{ID: id, Name: id, Enabled: true})
		}
	}
	now := time.Now()
	t.commitStateMutation(now, func() {
		t.applyBlockStateLocked(spec, nodeScope, nodeScope == "all" || nodeScope == "local", remotes, now)
	})
}
