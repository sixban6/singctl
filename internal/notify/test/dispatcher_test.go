// 文件职责：覆盖调度器防刷屏冷却、恢复通知配对放行、静默窗穿透、每日限额、有界队列降级、热更新、测试发送、环形历史与并发安全测试。
package notify_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/notify"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }
func (c *fakeClock) Set(t time.Time)       { c.mu.Lock(); c.now = t; c.mu.Unlock() }

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestDispatcher_PolicyPairingAndSendTest(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var received []map[string]any
	var tgHits, whHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bot") {
			tgHits.Add(1)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		whHits.Add(1)
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		received = append(received, m)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	clk := &fakeClock{now: time.Date(2026, 11, 23, 10, 0, 0, 0, time.Local)}
	opts := notify.Options{
		Enabled: false, CooldownMinutes: 15, DailyLimit: 5, QuietHours: "23:00-07:30",
		EnabledEvents: map[notify.EventType]bool{notify.EventWatchdogHeal: true, notify.EventSafeCommitRollback: true, notify.EventNewDevice: false},
		Webhook:       notify.WebhookConfig{Enabled: true, URL: srv.URL + "/hook"},
	}
	d := notify.NewDispatcher(opts, notify.DispatcherDeps{HTTPClient: srv.Client(), NowFunc: clk.Now, Hostname: "router.example.com", Logf: func(string, ...any) {}})
	d.Start(t.Context())
	defer d.Close()

	// Disabled & no_channels must reject without consuming daily quota
	if ok, _ := d.Emit(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "sb", Title: "t1"}); ok {
		t.Fatal("expected disabled reject")
	}
	noChan := opts
	noChan.Enabled, noChan.Webhook.Enabled = true, false
	d.UpdateOptions(noChan)
	if ok, _ := d.Emit(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "sb", Title: "no-chan"}); ok {
		t.Fatal("expected no_channels reject")
	}
	opts.Enabled = true
	d.UpdateOptions(opts)
	if ok, _ := d.Emit(notify.Event{Type: notify.EventNewDevice, Severity: notify.SeverityInfo, DedupKey: "aa", Title: "dev"}); ok {
		t.Fatal("expected event_disabled reject")
	}

	// Quiet hours blocks warn, allows critical
	clk.Set(time.Date(2026, 11, 23, 23, 30, 0, 0, time.Local))
	if ok, _ := d.Emit(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "q1", Title: "qw"}); ok {
		t.Fatal("expected quiet_hours reject")
	}
	if ok, r := d.Emit(notify.Event{Type: notify.EventSafeCommitRollback, Severity: notify.SeverityCritical, DedupKey: "qc", Title: "qc"}); !ok {
		t.Fatalf("critical bypass quiet failed: %s", r)
	}

	// Cooldown + Resolved pairing + daily limit + next-day reset
	clk.Set(time.Date(2026, 11, 24, 10, 0, 0, 0, time.Local))
	assertEmit := func(want bool, ev notify.Event, msg string) {
		if ok, r := d.Emit(ev); ok != want {
			t.Fatalf("%s: ok=%v reason=%q", msg, ok, r)
		}
	}
	assertEmit(true, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "sing-box", Title: "d1"}, "fault1")
	clk.Advance(2 * time.Minute)
	assertEmit(false, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "sing-box", Title: "d2"}, "fault2 cooldown")
	assertEmit(true, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "smartdns", Title: "dns"}, "other key")
	clk.Advance(time.Minute)
	assertEmit(true, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityInfo, DedupKey: "sing-box", Title: "rec", Resolved: true}, "resolved1")
	clk.Advance(time.Minute)
	assertEmit(false, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityInfo, DedupKey: "sing-box", Title: "rec2", Resolved: true}, "resolved2 dup")
	clk.Advance(time.Minute)
	assertEmit(false, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "sing-box", Title: "flap"}, "flap")
	clk.Advance(11 * time.Minute)
	assertEmit(true, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "sing-box", Title: "after"}, "after cooldown")
	assertEmit(true, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "k5", Title: "fifth"}, "5th")
	assertEmit(false, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityCritical, DedupKey: "k6", Title: "sixth"}, "daily limit")

	clk.Set(time.Date(2026, 11, 25, 9, 0, 0, 0, time.Local))
	assertEmit(true, notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "k6", Title: "next day"}, "next day reset")
	waitUntil(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(received) == 7 && len(d.RecentHistory()) == 7
	}, "7 alerts")
	if hist := d.RecentHistory(); hist[0].Title != "next day" || !hist[0].Success {
		t.Fatalf("unexpected newest history: %+v", hist[0])
	}

	// SendTest bypasses master switch, quiet hours, and daily limit
	testOpts := notify.Options{
		Enabled: false, QuietHours: "23:00-07:30", DailyLimit: 1,
		Telegram: notify.TelegramConfig{Enabled: true, BotToken: "111:demo", ChatID: "222", APIBaseURL: srv.URL},
		Webhook:  notify.WebhookConfig{Enabled: true, URL: srv.URL + "/hook"},
	}
	if res := d.SendTest(t.Context(), testOpts, notify.ChannelTelegram); len(res) != 1 || !res[0].OK || tgHits.Load() != 1 || whHits.Load() != 7 {
		t.Fatalf("single SendTest mismatch: %+v tg=%d wh=%d", res, tgHits.Load(), whHits.Load())
	}
	if res := d.SendTest(t.Context(), testOpts, ""); len(res) != 2 || !res[0].OK || !res[1].OK || tgHits.Load() != 2 || whHits.Load() != 8 {
		t.Fatalf("all SendTest mismatch: %+v", res)
	}
	if r := d.SendTest(t.Context(), testOpts, "nonexistent"); len(r) != 1 || r[0].OK {
		t.Fatalf("expected unknown error: %+v", r)
	}
	if r := d.SendTest(t.Context(), notify.Options{Webhook: notify.WebhookConfig{Enabled: true, URL: "file:///etc/shadow"}}, notify.ChannelWebhook); len(r) != 1 || r[0].OK {
		t.Fatalf("expected bad URL error: %+v", r)
	}
	if r := d.SendTest(t.Context(), notify.Options{}, notify.ChannelTelegram); len(r) != 1 || r[0].OK {
		t.Fatalf("expected disabled error: %+v", r)
	}
	if r := d.SendTest(t.Context(), notify.Options{}, ""); len(r) != 0 {
		t.Fatalf("expected empty slice: %+v", r)
	}
	d.UpdateOptions(notify.Options{Enabled: true, DailyLimit: 5, QuietHours: "invalid-quiet-spec", Webhook: notify.WebhookConfig{Enabled: true, URL: srv.URL + "/hook"}})
	assertEmit(true, notify.Event{Type: notify.EventAuditHighRisk, Severity: notify.SeverityCritical, DedupKey: "a1", Title: "real"}, "full quota after SendTest")
	assertEmit(true, notify.Event{Type: notify.EventAuditHighRisk, Severity: notify.SeverityInfo, DedupKey: "st", Title: "r1", Resolved: true}, "standalone resolved 1")
	assertEmit(false, notify.Event{Type: notify.EventAuditHighRisk, Severity: notify.SeverityInfo, DedupKey: "st", Title: "r2", Resolved: true}, "standalone resolved 2")
}

func TestDispatcher_QueueOverflowRingCapLifecycleAndRace(t *testing.T) {
	t.Parallel()
	// 1. Queue overflow drop-oldest & non-blocking
	gate := make(chan struct{})
	var mu sync.Mutex
	var titles []string
	qSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-gate
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		if ti, ok := m["title"].(string); ok {
			mu.Lock()
			titles = append(titles, ti)
			mu.Unlock()
		}
	}))
	defer qSrv.Close()
	var dropLogs atomic.Int32
	dq := notify.NewDispatcher(notify.Options{Enabled: true, DailyLimit: 200, Webhook: notify.WebhookConfig{Enabled: true, URL: qSrv.URL}}, notify.DispatcherDeps{
		HTTPClient: qSrv.Client(),
		Logf:       func(f string, _ ...any) { if strings.Contains(strings.ToLower(f), "drop") || strings.Contains(strings.ToLower(f), "queue") { dropLogs.Add(1) } },
	})
	start := time.Now()
	for i := range 60 {
		if ok, r := dq.Emit(notify.Event{Type: notify.EventResourceGuard, Severity: notify.SeverityWarn, DedupKey: fmt.Sprintf("k-%d", i), Title: fmt.Sprintf("ev-%02d", i)}); !ok {
			t.Fatalf("emit %d failed: %s", i, r)
		}
	}
	if time.Since(start) > 200*time.Millisecond || dropLogs.Load() != int32(60-notify.MaxQueueSize) {
		t.Fatalf("queue overflow drop mismatch: elapsed=%v drops=%d", time.Since(start), dropLogs.Load())
	}
	dq.Start(t.Context())
	close(gate)
	waitUntil(t, 2*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return len(titles) == notify.MaxQueueSize }, "32 retained")
	dq.Close()
	mu.Lock()
	if titles[0] != "ev-28" || titles[len(titles)-1] != "ev-59" {
		t.Fatalf("drop-oldest range mismatch: %q..%q", titles[0], titles[len(titles)-1])
	}
	mu.Unlock()

	// 2. 50-item history ring cap, defensive copy & partial channel failure
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/fail") {
			http.Error(w, "err", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	dh := notify.NewDispatcher(notify.Options{Enabled: true, DailyLimit: 200, Webhook: notify.WebhookConfig{Enabled: true, URL: okSrv.URL}}, notify.DispatcherDeps{HTTPClient: okSrv.Client(), Logf: func(string, ...any) {}})
	dh.Start(t.Context())
	for b := range 3 {
		for j := range 22 {
			idx := b*22 + j
			if idx >= 65 {
				break
			}
			_, _ = dh.Emit(notify.Event{Type: notify.EventSubOrNodeFail, Severity: notify.SeverityWarn, DedupKey: fmt.Sprintf("s-%d", idx), Title: fmt.Sprintf("hist-%02d", idx)})
		}
		tgt := min((b+1)*22, 65)
		waitUntil(t, 2*time.Second, func() bool { h := dh.RecentHistory(); return len(h) > 0 && h[0].Title == fmt.Sprintf("hist-%02d", tgt-1) }, "ring batch")
	}
	hist := dh.RecentHistory()
	if len(hist) != notify.MaxHistorySize || hist[0].Title != "hist-64" || hist[notify.MaxHistorySize-1].Title != "hist-15" {
		t.Fatalf("ring buffer mismatch: len=%d", len(hist))
	}
	hist[0].Title, hist[0].Channels[0] = "mutated", "mutated"
	if f := dh.RecentHistory(); f[0].Title != "hist-64" || f[0].Channels[0] != notify.ChannelWebhook {
		t.Fatal("RecentHistory did not return defensive copy")
	}
	dh.Close()

	dp := notify.NewDispatcher(notify.Options{Enabled: true, Webhook: notify.WebhookConfig{Enabled: true, URL: okSrv.URL + "/ok"}, WeCom: notify.WeComConfig{Enabled: true, WebhookURL: okSrv.URL + "/fail"}}, notify.DispatcherDeps{HTTPClient: okSrv.Client(), Logf: func(string, ...any) {}})
	dp.Start(t.Context())
	_, _ = dp.Emit(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: "p", Title: "pf"})
	waitUntil(t, 2*time.Second, func() bool { return len(dp.RecentHistory()) == 1 }, "partial fail")
	if rec := dp.RecentHistory()[0]; rec.Success || !strings.Contains(rec.Error, notify.ChannelWeCom) || len(rec.Channels) != 2 {
		t.Fatalf("partial fail mismatch: %+v", rec)
	}
	dp.Close()

	// 3. Close cancels in-flight, SendTimeout enforced, concurrent stress
	inFlight, stopSlow := make(chan struct{}), make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select { case inFlight <- struct{}{}: default: }
		select { case <-r.Context().Done(): case <-stopSlow: }
	}))
	defer slowSrv.Close()
	defer close(stopSlow)
	dc := notify.NewDispatcher(notify.Options{Enabled: true, Webhook: notify.WebhookConfig{Enabled: true, URL: slowSrv.URL}}, notify.DispatcherDeps{HTTPClient: slowSrv.Client(), SendTimeout: 80 * time.Millisecond, Logf: func(string, ...any) {}})
	if r := dc.SendTest(t.Context(), notify.Options{Webhook: notify.WebhookConfig{Enabled: true, URL: slowSrv.URL}}, notify.ChannelWebhook); len(r) != 1 || r[0].OK || !strings.Contains(r[0].Error, "deadline") {
		t.Fatalf("SendTimeout mismatch: %+v", r)
	}
	dc.Start(t.Context())
	dc.Start(t.Context())
	_, _ = dc.Emit(notify.Event{Type: notify.EventServerQuotaOrBan, Severity: notify.SeverityCritical, DedupKey: "q", Title: "slow"})
	<-inFlight
	cs := time.Now()
	dc.Close()
	dc.Close()
	if time.Since(cs) > 500*time.Millisecond {
		t.Fatalf("Close took %v", time.Since(cs))
	}
	if ok, _ := dc.Emit(notify.Event{Type: notify.EventAuditHighRisk, Severity: notify.SeverityWarn, DedupKey: "after", Title: "a"}); ok {
		t.Fatal("Emit after Close should fail")
	}

	// Stress race
	base := notify.Options{Enabled: true, CooldownMinutes: 1, DailyLimit: 500, Webhook: notify.WebhookConfig{Enabled: true, URL: okSrv.URL}}
	dr := notify.NewDispatcher(base, notify.DispatcherDeps{HTTPClient: okSrv.Client(), SendTimeout: 500 * time.Millisecond, Logf: func(string, ...any) {}})
	ctx, cancel := context.WithCancel(t.Context())
	dr.Start(ctx)
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 25 {
				dr.Emit(notify.Event{Type: notify.EventWatchdogHeal, Severity: notify.SeverityWarn, DedupKey: fmt.Sprintf("w%d-%d", w, i), Title: "c"})
			}
		})
	}
	wg.Go(func() {
		for i := range 15 {
			u := base
			u.DailyLimit = 400 + i
			u.EnabledEvents = map[notify.EventType]bool{notify.EventWatchdogHeal: true}
			dr.UpdateOptions(u)
			_ = dr.RecentHistory()
		}
	})
	wg.Go(func() {
		for range 5 {
			_ = dr.SendTest(t.Context(), base, notify.ChannelWebhook)
		}
	})
	wg.Wait()
	cancel()
	dr.Close()
}
