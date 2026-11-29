// 文件职责：定义通知领域契约、防刷屏冷却/静默策略、config.NotifyConfig 桥接校验及有界异步推送调度器。
package notify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"singctl/internal/config"
	"singctl/internal/logger"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarn     Severity = "warn"
	SeverityCritical Severity = "critical"
)

type EventType string

const (
	EventWatchdogHeal       EventType = "watchdog_heal"
	EventSafeCommitRollback EventType = "safe_commit_rollback"
	EventResourceGuard      EventType = "resource_guard"
	EventAuditHighRisk      EventType = "audit_high_risk"
	EventNewDevice          EventType = "new_device"
	EventSubOrNodeFail      EventType = "sub_or_node_fail"
	EventServerQuotaOrBan   EventType = "server_quota_or_ban"
	EventTest               EventType = "test"
)

const (
	ChannelTelegram        = "telegram"
	ChannelBark            = "bark"
	ChannelFeishu          = "feishu"
	ChannelWeCom           = "wecom"
	ChannelWebhook         = "webhook"
	DefaultTelegramAPIBase = "https://api.telegram.org"
	DefaultBarkServerURL   = "https://api.day.app"
	DefaultCooldownMinutes = 15
	DefaultDailyLimit      = 50
	DefaultSendTimeout     = 6 * time.Second
	MaxQueueSize           = 32
	MaxHistorySize         = 50
	maxCooldownEntries     = 256
)

type Event struct {
	Type      EventType `json:"eventType"`
	Severity  Severity  `json:"severity"`
	DedupKey  string    `json:"dedupKey,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Resolved  bool      `json:"resolved"`
	Timestamp time.Time `json:"timestamp"`
}
type TelegramConfig struct {
	Enabled    bool   `json:"enabled"`
	BotToken   string `json:"botToken,omitempty"`
	ChatID     string `json:"chatId,omitempty"`
	APIBaseURL string `json:"apiBaseUrl,omitempty"`
}
type BarkConfig struct {
	Enabled   bool   `json:"enabled"`
	ServerURL string `json:"serverUrl,omitempty"`
	DeviceKey string `json:"deviceKey,omitempty"`
	Group     string `json:"group,omitempty"`
}
type FeishuConfig struct {
	Enabled    bool   `json:"enabled"`
	WebhookURL string `json:"webhookUrl,omitempty"`
	Secret     string `json:"secret,omitempty"`
}
type WeComConfig struct {
	Enabled    bool   `json:"enabled"`
	WebhookURL string `json:"webhookUrl,omitempty"`
}
type WebhookConfig struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url,omitempty"`
	HeaderName  string `json:"headerName,omitempty"`
	HeaderValue string `json:"headerValue,omitempty"`
}
type Options struct {
	Enabled         bool
	CooldownMinutes int
	DailyLimit      int
	QuietHours      string
	EnabledEvents   map[EventType]bool
	Telegram        TelegramConfig
	Bark            BarkConfig
	Feishu          FeishuConfig
	WeCom           WeComConfig
	Webhook         WebhookConfig
}

func (o Options) Clone() Options {
	cp := o
	cp.EnabledEvents = maps.Clone(o.EnabledEvents)
	return cp
}

type Channel interface {
	Name() string
	Enabled() bool
	Send(ctx context.Context, client *http.Client, ev Event) error
}
type DeliveryResult struct {
	Channel   string `json:"channel"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	LatencyMs int64  `json:"latencyMs"`
}
type HistoryRecord struct {
	Time      string    `json:"time"`
	EventType EventType `json:"eventType"`
	Severity  Severity  `json:"severity"`
	Title     string    `json:"title"`
	Channels  []string  `json:"channels"`
	Success   bool      `json:"success"`
	Error     string    `json:"error,omitempty"`
}
type DispatcherDeps struct {
	HTTPClient  *http.Client
	NowFunc     func() time.Time
	Hostname    string
	SendTimeout time.Duration
	Logf        func(format string, args ...any)
}

// OptionsFromConfig 将配置模型 config.NotifyConfig 转换为通知调度器运行期 Options。
func OptionsFromConfig(cfg config.NotifyConfig) Options {
	ev := cfg.EffectiveEvents()
	return Options{
		Enabled: cfg.Enabled, CooldownMinutes: cfg.EffectiveCooldownMinutes(),
		DailyLimit: cfg.EffectiveDailyLimit(), QuietHours: cfg.EffectiveQuietHours(),
		EnabledEvents: map[EventType]bool{
			EventWatchdogHeal: ev.WatchdogHeal, EventSafeCommitRollback: ev.SafeCommitRollback,
			EventResourceGuard: ev.ResourceGuard, EventAuditHighRisk: ev.AuditHighRisk,
			EventNewDevice: ev.NewDevice, EventSubOrNodeFail: ev.SubOrNodeFail, EventServerQuotaOrBan: ev.ServerQuotaOrBan,
		},
		Telegram: TelegramConfig{cfg.Channels.Telegram.Enabled, strings.TrimSpace(cfg.Channels.Telegram.BotToken), strings.TrimSpace(cfg.Channels.Telegram.ChatID), strings.TrimSpace(cfg.Channels.Telegram.APIBaseURL)},
		Bark:     BarkConfig{cfg.Channels.Bark.Enabled, cfg.Channels.Bark.EffectiveServerURL(), strings.TrimSpace(cfg.Channels.Bark.DeviceKey), strings.TrimSpace(cfg.Channels.Bark.Group)},
		Feishu:   FeishuConfig{cfg.Channels.Feishu.Enabled, strings.TrimSpace(cfg.Channels.Feishu.WebhookURL), strings.TrimSpace(cfg.Channels.Feishu.Secret)},
		WeCom:    WeComConfig{cfg.Channels.WeCom.Enabled, strings.TrimSpace(cfg.Channels.WeCom.WebhookURL)},
		Webhook:  WebhookConfig{cfg.Channels.Webhook.Enabled, strings.TrimSpace(cfg.Channels.Webhook.URL), strings.TrimSpace(cfg.Channels.Webhook.HeaderName), cfg.Channels.Webhook.HeaderValue},
	}
}

// ValidateConfig 校验通知配置中的静默时段、限流参数及全部已启用渠道的 URL、凭据与自定义 Header 安全性。
func ValidateConfig(cfg config.NotifyConfig) error {
	if cfg.CooldownMinutes < 0 {
		return errors.New("cooldown minutes must be >= 0")
	}
	if cfg.DailyLimit < 0 {
		return errors.New("daily limit must be >= 0")
	}
	if _, err := ParseQuietHours(cfg.QuietHours); err != nil {
		return err
	}
	opts := OptionsFromConfig(cfg)
	for _, f := range channelFactories {
		if f.configured(opts) {
			if err := f.validate(opts); err != nil {
				return err
			}
		}
	}
	return nil
}

type QuietWindow struct {
	Enabled     bool
	StartMinute int
	EndMinute   int
}

func ParseQuietHours(spec string) (QuietWindow, error) {
	if hasControlChars(spec) {
		return QuietWindow{}, errors.New("quiet hours contains control characters")
	}
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return QuietWindow{}, nil
	}
	startRaw, endRaw, ok := strings.Cut(trimmed, "-")
	if !ok || strings.Contains(endRaw, "-") {
		return QuietWindow{}, fmt.Errorf("invalid quiet hours format %q (expected HH:MM-HH:MM)", spec)
	}
	startMin, err := parseClockMinute(strings.TrimSpace(startRaw))
	if err != nil {
		return QuietWindow{}, fmt.Errorf("invalid quiet hours start %q: %w", startRaw, err)
	}
	endMin, err := parseClockMinute(strings.TrimSpace(endRaw))
	if err != nil {
		return QuietWindow{}, fmt.Errorf("invalid quiet hours end %q: %w", endRaw, err)
	}
	if startMin == endMin {
		return QuietWindow{}, errors.New("quiet hours start and end cannot be equal")
	}
	return QuietWindow{Enabled: true, StartMinute: startMin, EndMinute: endMin}, nil
}
func parseClockMinute(raw string) (int, error) {
	hStr, mStr, ok := strings.Cut(raw, ":")
	if !ok || strings.Contains(mStr, ":") || len(hStr) < 1 || len(hStr) > 2 || len(mStr) != 2 || !isAllASCIIDigits(hStr) || !isAllASCIIDigits(mStr) {
		return 0, errors.New("expected HH:MM")
	}
	h, err := strconv.Atoi(hStr)
	if err != nil || h < 0 || h > 23 {
		return 0, errors.New("hour out of range 00..23")
	}
	m, err := strconv.Atoi(mStr)
	if err != nil || m < 0 || m > 59 {
		return 0, errors.New("minute out of range 00..59")
	}
	return h*60 + m, nil
}
func isAllASCIIDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
func (w QuietWindow) IsInQuietHours(now time.Time) bool {
	if !w.Enabled {
		return false
	}
	cur := now.Hour()*60 + now.Minute()
	if w.StartMinute < w.EndMinute {
		return cur >= w.StartMinute && cur < w.EndMinute
	}
	return cur >= w.StartMinute || cur < w.EndMinute
}

type cooldownKey struct {
	eventType EventType
	dedupKey  string
}
type cooldownEntry struct {
	lastAlertAt, lastResolvedAt time.Time
	alertActive                 bool
}
type policyState struct {
	cooldowns  map[cooldownKey]cooldownEntry
	dailyDate  string
	dailyCount int
}

func (p *policyState) evaluateAndRecord(opts Options, quiet QuietWindow, hasChannels bool, ev Event, now time.Time) (bool, string) {
	switch {
	case !opts.Enabled:
		return false, "disabled"
	case opts.EnabledEvents != nil && !opts.EnabledEvents[ev.Type]:
		return false, "event_disabled"
	case !hasChannels:
		return false, "no_channels"
	case quiet.IsInQuietHours(now) && ev.Severity != SeverityCritical:
		return false, "quiet_hours"
	}
	cooldown := time.Duration(max(0, opts.CooldownMinutes)) * time.Minute
	if cooldown <= 0 {
		cooldown = DefaultCooldownMinutes * time.Minute
	}
	if today := now.Format("2006-01-02"); p.dailyDate != today {
		p.dailyDate, p.dailyCount = today, 0
		p.pruneExpired(now, cooldown)
	}
	limit := opts.DailyLimit
	if limit <= 0 {
		limit = DefaultDailyLimit
	}
	if p.dailyCount >= limit {
		return false, "daily_limit"
	}
	key := cooldownKey{eventType: ev.Type, dedupKey: strings.TrimSpace(ev.DedupKey)}
	entry := p.cooldowns[key]
	if ev.Resolved {
		if !entry.alertActive && !entry.lastResolvedAt.IsZero() && now.Sub(entry.lastResolvedAt) < cooldown {
			return false, "cooldown"
		}
		entry.alertActive, entry.lastResolvedAt = false, now
	} else {
		if !entry.lastAlertAt.IsZero() && now.Sub(entry.lastAlertAt) < cooldown {
			return false, "cooldown"
		}
		entry.alertActive, entry.lastAlertAt = true, now
	}
	p.cooldowns[key] = entry
	p.dailyCount++
	if len(p.cooldowns) > maxCooldownEntries {
		p.pruneExpired(now, cooldown)
	}
	return true, ""
}
func (p *policyState) pruneExpired(now time.Time, cooldown time.Duration) {
	maps.DeleteFunc(p.cooldowns, func(_ cooldownKey, entry cooldownEntry) bool {
		return !entry.alertActive &&
			(entry.lastAlertAt.IsZero() || now.Sub(entry.lastAlertAt) >= cooldown) &&
			(entry.lastResolvedAt.IsZero() || now.Sub(entry.lastResolvedAt) >= cooldown)
	})
}

type Dispatcher struct {
	httpClient  *http.Client
	nowFn       func() time.Time
	hostname    string
	sendTimeout time.Duration
	logf        func(format string, args ...any)
	mu          sync.Mutex
	opts        Options
	quietWindow QuietWindow
	channels    []Channel
	policy      policyState
	queue       []Event
	notifyCh    chan struct{}
	history     []HistoryRecord
	started     bool
	closed      bool
	cancel      context.CancelFunc
	done        chan struct{}
}

func NewDispatcher(opts Options, deps DispatcherDeps) *Dispatcher {
	nowFn, logf := deps.NowFunc, deps.Logf
	if nowFn == nil {
		nowFn = time.Now
	}
	if logf == nil {
		logf = logger.Warn
	}
	hostname := strings.TrimSpace(deps.Hostname)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	sendTimeout := deps.SendTimeout
	if sendTimeout <= 0 {
		sendTimeout = DefaultSendTimeout
	}
	d := &Dispatcher{
		httpClient: resolveHTTPClient(deps.HTTPClient), nowFn: nowFn, hostname: hostname, sendTimeout: sendTimeout,
		logf: logf, policy: policyState{cooldowns: make(map[cooldownKey]cooldownEntry)},
		queue: make([]Event, 0, MaxQueueSize), notifyCh: make(chan struct{}, 1), history: make([]HistoryRecord, 0, MaxHistorySize),
	}
	d.UpdateOptions(opts)
	return d
}
func (d *Dispatcher) UpdateOptions(opts Options) {
	cloned := opts.Clone()
	quiet, err := ParseQuietHours(cloned.QuietHours)
	if err != nil {
		d.logf("notify: ignore invalid quiet_hours %q: %v", cloned.QuietHours, err)
		quiet = QuietWindow{}
	}
	channels := BuildChannels(cloned)
	d.mu.Lock()
	d.opts, d.quietWindow, d.channels = cloned, quiet, channels
	d.mu.Unlock()
}
func (d *Dispatcher) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	if d.started || d.closed {
		d.mu.Unlock()
		return
	}
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	d.started, d.cancel, d.done = true, cancel, done
	hasPending := len(d.queue) > 0
	d.mu.Unlock()
	if hasPending {
		d.signalWorker()
	}
	go d.runWorker(workerCtx, done)
}
func (d *Dispatcher) Close() {
	d.mu.Lock()
	d.closed = true
	cancel, done := d.cancel, d.done
	d.cancel = nil
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}
func (d *Dispatcher) Emit(ev Event) (bool, string) {
	now := d.nowFn()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	ev.Hostname = cmp.Or(strings.TrimSpace(ev.Hostname), d.hostname)
	ev.Severity = cmp.Or(ev.Severity, SeverityInfo)
	var droppedTitle string
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false, "closed"
	}
	if ok, reason := d.policy.evaluateAndRecord(d.opts, d.quietWindow, len(d.channels) > 0, ev, now); !ok {
		d.mu.Unlock()
		return false, reason
	}
	if len(d.queue) >= MaxQueueSize {
		droppedTitle = cmp.Or(d.queue[0].Title, string(d.queue[0].Type))
		copy(d.queue, d.queue[1:])
		d.queue[len(d.queue)-1] = ev
	} else {
		d.queue = append(d.queue, ev)
	}
	d.mu.Unlock()
	if droppedTitle != "" {
		d.logf("notify: queue full (%d), dropped oldest event %q", MaxQueueSize, droppedTitle)
	}
	d.signalWorker()
	return true, ""
}
func (d *Dispatcher) SendTest(ctx context.Context, opts Options, targetChannel string) []DeliveryResult {
	if ctx == nil {
		ctx = context.Background()
	}
	ev := Event{
		Type: EventTest, Severity: SeverityInfo, DedupKey: "test", Hostname: d.hostname,
		Title: "SingCtl 通知测试", Body: "这是一条来自 SingCtl 的测试通知，用于验证推送渠道连通性。", Timestamp: d.nowFn(),
	}
	var channels []Channel
	if target := strings.ToLower(strings.TrimSpace(targetChannel)); target != "" {
		idx := slices.IndexFunc(channelFactories, func(f channelFactory) bool { return f.name == target })
		if idx < 0 {
			return []DeliveryResult{{Channel: target, Error: fmt.Sprintf("unknown channel %q", target)}}
		}
		factory := channelFactories[idx]
		if !factory.configured(opts) {
			return []DeliveryResult{{Channel: factory.name, Error: fmt.Sprintf("channel %q is not enabled", factory.name)}}
		}
		channels = []Channel{factory.build(opts)}
	} else {
		for _, f := range channelFactories {
			if f.configured(opts) {
				channels = append(channels, f.build(opts))
			}
		}
		if len(channels) == 0 {
			return []DeliveryResult{}
		}
	}
	results := d.deliverToChannels(ctx, channels, ev)
	d.recordHistory(ev, results)
	return results
}
func (d *Dispatcher) RecentHistory() []HistoryRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]HistoryRecord, len(d.history))
	for i, rec := range d.history {
		rec.Channels = slices.Clone(rec.Channels)
		out[i] = rec
	}
	return out
}
func (d *Dispatcher) signalWorker() {
	select {
	case d.notifyCh <- struct{}{}:
	default:
	}
}
func (d *Dispatcher) runWorker(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		for ctx.Err() == nil {
			d.mu.Lock()
			if len(d.queue) == 0 {
				d.mu.Unlock()
				break
			}
			ev := d.queue[0]
			copy(d.queue, d.queue[1:])
			d.queue[len(d.queue)-1] = Event{}
			d.queue = d.queue[:len(d.queue)-1]
			channels := slices.Clone(d.channels)
			d.mu.Unlock()
			if len(channels) > 0 {
				d.recordHistory(ev, d.deliverToChannels(ctx, channels, ev))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-d.notifyCh:
		}
	}
}
func (d *Dispatcher) deliverToChannels(ctx context.Context, channels []Channel, ev Event) []DeliveryResult {
	results := make([]DeliveryResult, len(channels))
	var wg sync.WaitGroup
	for i, ch := range channels {
		wg.Go(func() {
			start := time.Now()
			sendCtx, cancel := context.WithTimeout(ctx, d.sendTimeout)
			defer cancel()
			err := ch.Send(sendCtx, d.httpClient, ev)
			res := DeliveryResult{Channel: ch.Name(), OK: err == nil, LatencyMs: time.Since(start).Milliseconds()}
			if err != nil {
				res.Error = err.Error()
			}
			results[i] = res
		})
	}
	wg.Wait()
	return results
}
func (d *Dispatcher) recordHistory(ev Event, results []DeliveryResult) {
	if len(results) == 0 {
		return
	}
	channels := make([]string, 0, len(results))
	var errs []string
	for _, r := range results {
		channels = append(channels, r.Channel)
		if !r.OK && r.Error != "" {
			errs = append(errs, fmt.Sprintf("%s: %s", r.Channel, r.Error))
		}
	}
	rec := HistoryRecord{
		Time: d.nowFn().Format(time.RFC3339), EventType: ev.Type, Severity: ev.Severity,
		Title: ev.Title, Channels: channels, Success: len(errs) == 0, Error: strings.Join(errs, "; "),
	}
	d.mu.Lock()
	d.history = append([]HistoryRecord{rec}, d.history...)
	if len(d.history) > MaxHistorySize {
		d.history = d.history[:MaxHistorySize]
	}
	d.mu.Unlock()
}
