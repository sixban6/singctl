// 文件职责：提供 IP 登录限流与防暴力破解状态机、操作审计管理器、0600 异步防阻塞落盘及兼容领域类型别名。
package serverweb

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/deploy"
	"singctl/internal/netdiag/ipgeo"
	"singctl/internal/sniff"
	"singctl/internal/subhub"
)

type (
	IPGeoInfo                 = ipgeo.Info
	GeoCacheEntry             = ipgeo.CacheEntry
	IPGeoResolver             = ipgeo.Resolver
	SniffIPStat               = sniff.IPStat
	SniffSubnetStat           = sniff.SubnetStat
	SniffCountryStat          = sniff.CountryStat
	SniffSummary              = sniff.Summary
	SniffTracker              = sniff.Tracker
	AttemptSnapshot           = sniff.LimiterAttempt
	CertHealth                = deploy.CertHealth
	WarpDaemonStatus          = deploy.WarpDaemonStatus
	WarpNodeSummary           = deploy.WarpNodeSummary
	WarpRoutingStatusResponse = deploy.WarpRoutingStatusResponse
	WarpWatchdogDeps          = deploy.WarpWatchdogDeps
	SubscriptionRiskSummary   = subhub.SubscriptionRiskSummary
)

const SniffTimeLayout = sniff.TimeLayout

func NewIPGeoResolver(filePath ...string) *IPGeoResolver { return ipgeo.NewResolver(filePath...) }
func CountryCodeToFlag(code string) string               { return ipgeo.CountryCodeToFlag(code) }

func NewSniffTracker(geo *IPGeoResolver, limiter *IPLimiter, filePath ...string) *SniffTracker {
	var bl sniff.BanLimiter
	if limiter != nil {
		bl = limiter
	}
	return sniff.NewTracker(geo, bl, filePath...)
}

const (
	BanSourceLoginFail   = "login_fail"
	BanSourceManualSniff = "manual_sniff"
	MaxAuditLogs         = 200
)

type ipAttempt struct {
	FailCount   int       `json:"fail_count"`
	LastFail    time.Time `json:"last_fail"`
	BannedUntil time.Time `json:"banned_until"`
	Source      string    `json:"source,omitempty"`
	Reason      string    `json:"reason,omitempty"`
}

// BanDetail 结构化封禁详情（区分密码爆破拦截与嗅探手动封禁）。
type BanDetail struct {
	IP          string
	Remaining   time.Duration
	BannedUntil time.Time
	FailCount   int
	Source      string
	SourceLabel string
	Reason      string
}

// IPLimiter IP 登录限流与防暴力破解器 (支持 0600 文件异步防阻塞持久化)。
type IPLimiter struct {
	mu          sync.RWMutex
	attempts    map[string]*ipAttempt
	maxAttempts int
	window      time.Duration
	banDuration time.Duration
	stopCleaner chan struct{}
	filePath    string
	writeSeq    uint64
	rev         atomic.Uint64
	writer      *asyncSnapshotWriter
}

func (l *IPLimiter) Revision() uint64 {
	if l == nil {
		return 0
	}
	return l.rev.Load()
}

func (l *IPLimiter) SetWriteFunc(fn func(string, []byte) error) {
	if l != nil && l.writer != nil {
		l.writer.SetWriteFunc(fn)
	}
}

func firstTrimmed(vals ...string) string {
	if len(vals) > 0 {
		return strings.TrimSpace(vals[0])
	}
	return ""
}

func inferAttemptMeta(att *ipAttempt) (src, reason string) {
	src = att.Source
	if src == "" {
		if !att.BannedUntil.IsZero() && att.BannedUntil.Sub(att.LastFail) > time.Hour {
			src = BanSourceManualSniff
		} else {
			src = BanSourceLoginFail
		}
	}
	reason = att.Reason
	if reason == "" {
		if src == BanSourceManualSniff {
			reason = "嗅探雷达手动拉黑"
		} else {
			reason = "后台登录密码连续输错"
		}
	}
	return src, reason
}

func NewIPLimiter(maxAttempts int, window, banDuration time.Duration, filePath ...string) *IPLimiter {
	fp := firstTrimmed(filePath...)
	l := &IPLimiter{
		attempts:    make(map[string]*ipAttempt),
		maxAttempts: cmp.Or(maxAttempts, 3),
		window:      cmp.Or(window, 10*time.Minute),
		banDuration: cmp.Or(banDuration, 15*time.Minute),
		stopCleaner: make(chan struct{}),
		filePath:    fp,
		writer:      newAsyncSnapshotWriter(fp, writeAtomicFile0600),
	}
	l.loadLocked()
	go l.startCleaner()
	return l
}

func (l *IPLimiter) loadLocked() {
	if l.filePath == "" {
		return
	}
	data, err := os.ReadFile(l.filePath)
	if err != nil {
		return
	}
	var loaded map[string]*ipAttempt
	if json.Unmarshal(data, &loaded) != nil {
		return
	}
	now := time.Now()
	for ip, att := range loaded {
		if att == nil {
			continue
		}
		att.Source, att.Reason = inferAttemptMeta(att)
		if now.Before(att.BannedUntil) || now.Sub(att.LastFail) <= l.window {
			l.attempts[ip] = att
		}
	}
	if len(l.attempts) > 0 {
		l.rev.Add(1)
	}
}

func (l *IPLimiter) snapshotLocked() ([]byte, uint64) {
	l.rev.Add(1)
	if l.filePath == "" {
		return nil, 0
	}
	data, err := json.Marshal(l.attempts)
	if err != nil {
		return nil, 0
	}
	l.writeSeq++
	return data, l.writeSeq
}

func (l *IPLimiter) unlockAndPersist(save bool, fastWait time.Duration) {
	var data []byte
	var seq uint64
	if save {
		data, seq = l.snapshotLocked()
	}
	l.mu.Unlock()
	if len(data) > 0 && l.writer != nil && l.filePath != "" {
		l.writer.Submit(data, seq, fastWait)
	}
}

// GetClientIP 只在本机反代连接上信任 Caddy 覆写的 X-Real-IP。
func GetClientIP(r *http.Request) string { return httpx.TrustedClientIP(r) }

func (l *IPLimiter) CheckBan(ip string) (time.Duration, bool) {
	if httpx.IsLoopbackHost(ip) {
		return 0, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if att, ok := l.attempts[ip]; ok && time.Now().Before(att.BannedUntil) {
		return time.Until(att.BannedUntil), true
	}
	return 0, false
}

func (l *IPLimiter) RecordFailure(ip string) (banned bool, remainingTime time.Duration, fails int) {
	if httpx.IsLoopbackHost(ip) {
		return false, 0, 0
	}
	l.mu.Lock()
	now := time.Now()
	att, exists := l.attempts[ip]
	if !exists || (now.After(att.BannedUntil) && now.Sub(att.LastFail) > l.window) {
		l.attempts[ip] = &ipAttempt{FailCount: 1, LastFail: now, Source: BanSourceLoginFail, Reason: "后台登录密码连续输错"}
		l.unlockAndPersist(true, defaultPersistFastWait)
		return false, 0, 1
	}
	att.FailCount++
	att.LastFail = now
	att.Source = cmp.Or(att.Source, BanSourceLoginFail)
	att.Reason = cmp.Or(att.Reason, "后台登录密码连续输错")
	if att.FailCount >= l.maxAttempts {
		if now.After(att.BannedUntil) || att.BannedUntil.Sub(now) < l.banDuration {
			att.BannedUntil = now.Add(l.banDuration)
		}
		remaining, failCount := time.Until(att.BannedUntil), att.FailCount
		l.unlockAndPersist(true, defaultPersistFastWait)
		return true, remaining, failCount
	}
	failCount := att.FailCount
	l.unlockAndPersist(true, defaultPersistFastWait)
	return false, 0, failCount
}

func (l *IPLimiter) RecordSuccess(ip string) {
	if httpx.IsLoopbackHost(ip) {
		return
	}
	l.mu.Lock()
	_, exists := l.attempts[ip]
	if exists {
		delete(l.attempts, ip)
	}
	l.unlockAndPersist(exists, defaultPersistFastWait)
}

func (l *IPLimiter) Unban(ip string) bool {
	l.mu.Lock()
	if ip == "all" || ip == "*" || ip == "" {
		changed := len(l.attempts) > 0
		if changed {
			l.attempts = make(map[string]*ipAttempt)
		}
		l.unlockAndPersist(changed, defaultPersistFastWait)
		return true
	}
	_, exists := l.attempts[ip]
	if exists {
		delete(l.attempts, ip)
	}
	l.unlockAndPersist(exists, defaultPersistFastWait)
	return exists
}

func (l *IPLimiter) ListBans() map[string]time.Duration {
	l.mu.RLock()
	defer l.mu.RUnlock()
	result := make(map[string]time.Duration)
	now := time.Now()
	for ip, att := range l.attempts {
		if now.Before(att.BannedUntil) {
			result[ip] = att.BannedUntil.Sub(now)
		}
	}
	return result
}

func BanSourceLabel(source string) string {
	if source == BanSourceManualSniff {
		return "嗅探手动封禁"
	}
	return "密码试错拦截"
}

func FormatDurationCN(d time.Duration) string {
	if d <= 0 {
		return "即将解封"
	}
	totalMins := int((d + 30*time.Second) / time.Minute)
	if totalMins < 1 {
		return "< 1 分钟"
	}
	days, hours, mins := totalMins/(24*60), (totalMins%(24*60))/60, totalMins%60
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%d 天 %d 小时", days, hours)
	case days > 0:
		return fmt.Sprintf("%d 天", days)
	case hours > 0 && mins > 0:
		return fmt.Sprintf("%d 小时 %d 分钟", hours, mins)
	case hours > 0:
		return fmt.Sprintf("%d 小时", hours)
	default:
		return fmt.Sprintf("%d 分钟", mins)
	}
}

func (l *IPLimiter) ListBanDetails() []BanDetail {
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	out := make([]BanDetail, 0, len(l.attempts))
	for ip, att := range l.attempts {
		if att == nil || !now.Before(att.BannedUntil) {
			continue
		}
		src, reason := inferAttemptMeta(att)
		out = append(out, BanDetail{
			IP: ip, Remaining: att.BannedUntil.Sub(now), BannedUntil: att.BannedUntil,
			FailCount: max(att.FailCount, 1), Source: src, SourceLabel: BanSourceLabel(src), Reason: reason,
		})
	}
	slices.SortFunc(out, func(a, b BanDetail) int {
		if a.Source != b.Source {
			if a.Source == BanSourceLoginFail {
				return -1
			}
			return 1
		}
		if !a.BannedUntil.Equal(b.BannedUntil) {
			return b.BannedUntil.Compare(a.BannedUntil)
		}
		return cmp.Compare(a.IP, b.IP)
	})
	return out
}

func (l *IPLimiter) ListAllAttempts() []AttemptSnapshot {
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	out := make([]AttemptSnapshot, 0, len(l.attempts))
	for ip, att := range l.attempts {
		if att == nil || httpx.IsLoopbackHost(ip) {
			continue
		}
		if banned := now.Before(att.BannedUntil); banned || now.Sub(att.LastFail) <= l.window {
			out = append(out, AttemptSnapshot{
				IP: ip, FailCount: max(att.FailCount, 1), LastFail: att.LastFail,
				Banned: banned, Source: cmp.Or(att.Source, BanSourceLoginFail),
			})
		}
	}
	return out
}

func (l *IPLimiter) BanManual(ip string, duration time.Duration, reason ...string) {
	ip = strings.TrimSpace(ip)
	if ip == "" || httpx.IsLoopbackHost(ip) {
		return
	}
	if duration <= 0 {
		duration = 7 * 24 * time.Hour
	}
	note := cmp.Or(firstTrimmed(reason...), "嗅探雷达手动拉黑")
	l.mu.Lock()
	now := time.Now()
	att, exists := l.attempts[ip]
	if !exists || att == nil {
		att = &ipAttempt{FailCount: l.maxAttempts, LastFail: now}
		l.attempts[ip] = att
	}
	att.FailCount = max(att.FailCount, l.maxAttempts)
	att.LastFail, att.BannedUntil = now, now.Add(duration)
	att.Source, att.Reason = BanSourceManualSniff, note
	l.unlockAndPersist(true, defaultPersistFastWait)
}

func (l *IPLimiter) startCleaner() {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.mu.Lock()
			now, changed := time.Now(), false
			for ip, att := range l.attempts {
				if now.After(att.BannedUntil) && now.Sub(att.LastFail) > l.window {
					delete(l.attempts, ip)
					changed = true
				}
			}
			l.unlockAndPersist(changed, 0)
		case <-l.stopCleaner:
			return
		}
	}
}

func (l *IPLimiter) Close() {
	select {
	case <-l.stopCleaner:
	default:
		close(l.stopCleaner)
	}
	if l.writer != nil {
		l.writer.Close(defaultPersistFlushWait)
	}
}

// UnbanPersistedIP 直接修改磁盘上的持久化封禁记录文件（供本地 CLI 兜底解封使用）。
func UnbanPersistedIP(banFilePath, targetIP string) error {
	if strings.TrimSpace(banFilePath) == "" {
		return nil
	}
	if _, err := os.Stat(banFilePath); os.IsNotExist(err) {
		return nil
	}
	l := NewIPLimiter(3, 10*time.Minute, 15*time.Minute, banFilePath)
	defer l.Close()
	l.Unban(strings.TrimSpace(targetIP))
	return nil
}

// ClassifyAuditCategory 根据操作描述自动归类审计记录。
func ClassifyAuditCategory(action string) string {
	switch {
	case containsAny(action, "登录", "密码", "凭证", "路径"):
		return "login"
	case containsAny(action, "拉黑", "封禁", "解封", "自愈", "抗探测", "备份", "灾备", "快照", "恢复", "断开", "踢断", "白名单", "防火墙"):
		return "security"
	case containsAny(action, "舰队", "子节点"):
		return "fleet"
	case strings.Contains(action, "订阅"):
		return "subscription"
	default:
		return "service"
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// AuditEntry 最近管理操作审计记录。
type AuditEntry struct {
	Time   string `json:"time"`
	Action string `json:"action"`
	IP     string `json:"ip"`
}

// AuditManager 管理操作审计日志管理器。
type AuditManager struct {
	mu       sync.RWMutex
	logs     []AuditEntry
	filePath string
	writeSeq uint64
	writer   *asyncSnapshotWriter
}

func NewAuditManager(filePath ...string) *AuditManager {
	fp := ""
	if len(filePath) > 0 {
		fp = strings.TrimSpace(filePath[0])
	}
	m := &AuditManager{
		logs:     make([]AuditEntry, 0, MaxAuditLogs),
		filePath: fp,
		writer:   newAsyncSnapshotWriter(fp, writeAtomicFile0600),
	}
	if fp != "" {
		if data, err := os.ReadFile(fp); err == nil {
			var loaded []AuditEntry
			if json.Unmarshal(data, &loaded) == nil {
				if len(loaded) > MaxAuditLogs {
					loaded = loaded[:MaxAuditLogs]
				}
				m.logs = loaded
			}
		}
	}
	return m
}

func (m *AuditManager) SetWriteFunc(fn func(string, []byte) error) {
	if m != nil && m.writer != nil {
		m.writer.SetWriteFunc(fn)
	}
}

func (m *AuditManager) Record(ip, action string) {
	if m == nil {
		return
	}
	entry := AuditEntry{Time: time.Now().Format("2006-01-02 15:04:05"), Action: action, IP: cmp.Or(ip, "127.0.0.1")}
	m.mu.Lock()
	m.logs = append([]AuditEntry{entry}, m.logs...)
	if len(m.logs) > MaxAuditLogs {
		m.logs = m.logs[:MaxAuditLogs]
	}
	var data []byte
	var seq uint64
	if m.filePath != "" {
		if b, err := json.Marshal(m.logs); err == nil {
			m.writeSeq++
			seq, data = m.writeSeq, b
		}
	}
	m.mu.Unlock()
	if len(data) > 0 && m.writer != nil {
		m.writer.Submit(data, seq, defaultPersistFastWait)
	}
}

func (m *AuditManager) List() []AuditEntry {
	if m == nil {
		return []AuditEntry{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.logs)
}

func (m *AuditManager) Flush() {
	if m != nil && m.writer != nil {
		m.writer.Flush(defaultPersistFlushWait)
	}
}
