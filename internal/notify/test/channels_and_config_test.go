// 文件职责：覆盖 URL/Header 防注入校验、5 大推送渠道报文/签名/脱敏、配置桥接与校验、以及静默时间窗口解析与匹配测试。
package notify_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/notify"
)

func sampleEvent(sev notify.Severity, resolved bool) notify.Event {
	return notify.Event{
		Type: notify.EventWatchdogHeal, Severity: sev, DedupKey: "sing-box", Hostname: "gw.example.com",
		Title: "sing-box 重启自愈 [special_*_`~chars]", Body: "检测到进程异常，已自动拉起 _markdown_ *bold* `code` <tag>",
		Resolved: resolved, Timestamp: time.Date(2026, 11, 23, 8, 30, 0, 0, time.UTC),
	}
}

func TestValidationAndQuietHours(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw     string
		wantErr bool
	}{
		{"https://hook.example.com/notify", false}, {"http://127.0.0.1:8080/push", false}, {"https://hook.example.com/send?key=demo-key", false},
		{"", true}, {"   ", true}, {"file:///etc/passwd", true}, {"ftp://files.example.com/hook", true}, {"javascript:alert(1)", true},
		{"gopher://127.0.0.1:6379/_INFO", true}, {"hook.example.com/notify", true}, {"https:///only-path", true},
		{"https://hook.example.com/a\r\nX-Evil: 1", true}, {"https://hook.example.com/a\n", true}, {"https://hook.example.com/a\x00b", true},
	} {
		if u, err := notify.ValidateHTTPURL(tc.raw); (err != nil) != tc.wantErr || (!tc.wantErr && u == nil) {
			t.Fatalf("ValidateHTTPURL(%q)=(%v,%v) wantErr=%v", tc.raw, u, err, tc.wantErr)
		}
	}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{{"Authorization", false}, {"X-SingCtl-Token_1", false}, {"", true}, {"X-Bad Header", true}, {"X-Bad:Header", true}, {"X-Bad\r\nInjected", true}, {"X-中文", true}} {
		if err := notify.ValidateHeaderName(tc.val); (err != nil) != tc.wantErr {
			t.Fatalf("ValidateHeaderName(%q)=%v wantErr=%v", tc.val, err, tc.wantErr)
		}
	}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{{"Bearer test-token-value", false}, {"", false}, {"ok\r\nX-Evil: 1", true}, {"ok\nevil", true}, {"ok\x00evil", true}} {
		if err := notify.ValidateHeaderValue(tc.val); (err != nil) != tc.wantErr {
			t.Fatalf("ValidateHeaderValue(%q)=%v wantErr=%v", tc.val, err, tc.wantErr)
		}
	}

	// Quiet hours parsing & window matching
	for _, tc := range []struct {
		spec        string
		wantEnabled bool
		wantErr     bool
	}{
		{"", false, false}, {"   ", false, false}, {"23:00-07:30", true, false}, {"12:00-14:00", true, false}, {" 22:30 - 06:00 ", true, false}, {"00:00-23:59", true, false},
		{"12:00-12:00", false, true}, {"24:00-07:00", false, true}, {"23:60-07:00", false, true}, {"-1:00-07:00", false, true}, {"23:00", false, true}, {"23:00-01:00-07:00", false, true}, {"aa:bb-cc:dd", false, true}, {"23:00-07:30\n", false, true},
	} {
		w, err := notify.ParseQuietHours(tc.spec)
		if (err != nil) != tc.wantErr || (!tc.wantErr && w.Enabled != tc.wantEnabled) {
			t.Fatalf("ParseQuietHours(%q)=(%+v,%v) wantErr=%v", tc.spec, w, err, tc.wantErr)
		}
	}
	at := func(h, m int) time.Time { return time.Date(2026, 11, 23, h, m, 0, 0, time.Local) }
	wDis, _ := notify.ParseQuietHours("")
	wDay, _ := notify.ParseQuietHours("12:00-14:00")
	wNight, _ := notify.ParseQuietHours("23:00-07:30")
	if wDis.IsInQuietHours(at(0, 0)) || wDis.IsInQuietHours(at(23, 59)) ||
		wDay.IsInQuietHours(at(11, 59)) || !wDay.IsInQuietHours(at(12, 0)) || !wDay.IsInQuietHours(at(13, 59)) || wDay.IsInQuietHours(at(14, 0)) ||
		wNight.IsInQuietHours(at(22, 59)) || !wNight.IsInQuietHours(at(23, 0)) || !wNight.IsInQuietHours(at(0, 0)) || !wNight.IsInQuietHours(at(7, 29)) || wNight.IsInQuietHours(at(7, 30)) {
		t.Fatal("quiet hours matching mismatch")
	}
}

func TestChannels_PayloadsSignaturesErrorsAndRegistry(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var reqs []struct {
		method, path, auth string
		body               map[string]any
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		reqs = append(reqs, struct {
			method, path, auth string
			body               map[string]any
		}{r.Method, r.URL.Path, r.Header.Get("X-SingCtl-Auth"), m})
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/bot"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42}}`))
		case strings.HasSuffix(r.URL.Path, "/push"):
			_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
		case strings.Contains(r.URL.Path, "/feishu"):
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		case strings.Contains(r.URL.Path, "/wecom"):
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	ev := sampleEvent(notify.SeverityCritical, false)
	// 1. Telegram
	tg := notify.NewTelegramChannel(notify.TelegramConfig{Enabled: true, BotToken: "123456:fake-bot-token", ChatID: "-1001234567890", APIBaseURL: srv.URL + "/"})
	if tg.Name() != notify.ChannelTelegram || !tg.Enabled() || tg.Send(t.Context(), srv.Client(), ev) != nil {
		t.Fatal("telegram send failed")
	}
	// 2. Bark critical + info
	b1 := notify.NewBarkChannel(notify.BarkConfig{Enabled: true, ServerURL: srv.URL + "///", DeviceKey: "bark-demo-key", Group: "RouterAlerts"})
	b2 := notify.NewBarkChannel(notify.BarkConfig{Enabled: true, ServerURL: srv.URL, DeviceKey: "bark-demo-key-2"})
	if b1.Name() != notify.ChannelBark || !b1.Enabled() || b1.Send(t.Context(), srv.Client(), ev) != nil || b2.Send(t.Context(), srv.Client(), sampleEvent(notify.SeverityInfo, true)) != nil {
		t.Fatal("bark send failed")
	}
	// 3. Feishu signed & unsigned
	secret := "feishu-test-signing-secret"
	fs1 := notify.NewFeishuChannel(notify.FeishuConfig{Enabled: true, WebhookURL: srv.URL + "/feishu", Secret: secret})
	fs2 := notify.NewFeishuChannel(notify.FeishuConfig{Enabled: true, WebhookURL: srv.URL + "/feishu"})
	if fs1.Name() != notify.ChannelFeishu || !fs1.Enabled() || fs1.Send(t.Context(), srv.Client(), sampleEvent(notify.SeverityWarn, false)) != nil || fs2.Send(t.Context(), srv.Client(), sampleEvent(notify.SeverityWarn, false)) != nil {
		t.Fatal("feishu send failed")
	}
	// 4. WeCom normal & oversized UTF-8 truncation
	wc := notify.NewWeComChannel(notify.WeComConfig{Enabled: true, WebhookURL: srv.URL + "/wecom?key=demo"})
	longEv := sampleEvent(notify.SeverityInfo, true)
	longEv.Body = strings.Repeat("中文告警详情", 1200)
	if wc.Name() != notify.ChannelWeCom || !wc.Enabled() || wc.Send(t.Context(), srv.Client(), ev) != nil || wc.Send(t.Context(), nil, longEv) != nil {
		t.Fatal("wecom send failed")
	}
	// 5. Webhook
	wh := notify.NewWebhookChannel(notify.WebhookConfig{Enabled: true, URL: srv.URL + "/alerts", HeaderName: "X-SingCtl-Auth", HeaderValue: "Bearer test-webhook-secret"})
	if wh.Name() != notify.ChannelWebhook || !wh.Enabled() || wh.Send(t.Context(), srv.Client(), sampleEvent(notify.SeverityWarn, true)) != nil {
		t.Fatal("webhook send failed")
	}

	mu.Lock()
	if len(reqs) != 8 {
		mu.Unlock()
		t.Fatalf("expected 8 requests, got %d", len(reqs))
	}
	// Verify Telegram
	if reqs[0].method != "POST" || reqs[0].path != "/bot123456:fake-bot-token/sendMessage" || reqs[0].body["chat_id"] != "-1001234567890" || reqs[0].body["parse_mode"] != nil {
		t.Fatalf("telegram req mismatch: %+v", reqs[0])
	}
	// Verify Bark
	if reqs[1].path != "/push" || reqs[1].body["level"] != "timeSensitive" || reqs[2].body["level"] == "timeSensitive" || reqs[2].body["group"] == "" {
		t.Fatalf("bark reqs mismatch: %+v %+v", reqs[1], reqs[2])
	}
	// Verify Feishu HMAC-SHA256
	tsStr, _ := reqs[3].body["timestamp"].(string)
	mac := hmac.New(sha256.New, []byte(tsStr+"\n"+secret))
	if reqs[3].body["msg_type"] != "text" || reqs[3].body["sign"] != base64.StdEncoding.EncodeToString(mac.Sum(nil)) || reqs[4].body["sign"] != nil {
		t.Fatalf("feishu sign mismatch: %+v %+v", reqs[3].body, reqs[4].body)
	}
	// Verify WeCom + UTF-8 truncation
	md1, _ := reqs[5].body["markdown"].(map[string]any)
	md2, _ := reqs[6].body["markdown"].(map[string]any)
	if reqs[5].body["msgtype"] != "markdown" || !strings.Contains(md1["content"].(string), ev.Title) || len(md2["content"].(string)) > 4096 || !strings.HasSuffix(md2["content"].(string), "...") {
		t.Fatalf("wecom mismatch: md1=%v len2=%d", md1, len(md2["content"].(string)))
	}
	// Verify Webhook
	for _, k := range []string{"eventType", "severity", "dedupKey", "hostname", "title", "body", "resolved", "timestamp"} {
		if _, ok := reqs[7].body[k]; !ok {
			t.Fatalf("webhook missing key %q", k)
		}
	}
	if reqs[7].auth != "Bearer test-webhook-secret" || reqs[7].body["resolved"] != true {
		t.Fatalf("webhook req mismatch: %+v", reqs[7])
	}
	mu.Unlock()

	// Error & security responses (API error codes, token redaction, CRLF/path injection, timeout)
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/botsecret-tg-token-999/sendMessage":
			_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"chat not found"}`))
		case "/push":
			_, _ = w.Write([]byte(`{"code":400,"message":"invalid device key"}`))
		case "/feishu1":
			_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail"}`))
		case "/feishu2":
			_, _ = w.Write([]byte(`{"StatusCode":19024,"StatusMessage":"key words"}`))
		case "/wecom":
			_, _ = w.Write([]byte(`{"errcode":93000,"errmsg":"invalid webhook"}`))
		default:
			http.Error(w, "upstream failed", http.StatusBadGateway)
		}
	}))
	defer errSrv.Close()
	if err := notify.NewTelegramChannel(notify.TelegramConfig{Enabled: true, BotToken: "secret-tg-token-999", ChatID: "1", APIBaseURL: errSrv.URL}).Send(t.Context(), errSrv.Client(), ev); err == nil || strings.Contains(err.Error(), "secret-tg-token-999") {
		t.Fatalf("tg api err/redaction failed: %v", err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	if err := notify.NewTelegramChannel(notify.TelegramConfig{Enabled: true, BotToken: "999999:SUPER_SECRET_BOT_TOKEN_XYZ", ChatID: "1", APIBaseURL: closedURL}).Send(t.Context(), &http.Client{Timeout: time.Second}, ev); err == nil || strings.Contains(err.Error(), "SUPER_SECRET_BOT_TOKEN_XYZ") {
		t.Fatalf("tg network redaction failed: %v", err)
	}
	for _, ch := range []notify.Channel{
		notify.NewTelegramChannel(notify.TelegramConfig{Enabled: true, BotToken: "123/../../evil?x=1", ChatID: "1", APIBaseURL: srv.URL}),
		notify.NewBarkChannel(notify.BarkConfig{Enabled: true, ServerURL: errSrv.URL, DeviceKey: "bad"}),
		notify.NewFeishuChannel(notify.FeishuConfig{Enabled: true, WebhookURL: errSrv.URL + "/feishu1", Secret: "wrong"}),
		notify.NewFeishuChannel(notify.FeishuConfig{Enabled: true, WebhookURL: errSrv.URL + "/feishu2"}),
		notify.NewWeComChannel(notify.WeComConfig{Enabled: true, WebhookURL: errSrv.URL + "/wecom"}),
		notify.NewWebhookChannel(notify.WebhookConfig{Enabled: true, URL: srv.URL, HeaderName: "X-Bad\r\nHeader", HeaderValue: "ok"}),
		notify.NewWebhookChannel(notify.WebhookConfig{Enabled: true, URL: srv.URL, HeaderName: "X-Valid", HeaderValue: "val\r\nX-Evil: 1"}),
		notify.NewWebhookChannel(notify.WebhookConfig{Enabled: true, URL: errSrv.URL + "/502"}),
	} {
		if err := ch.Send(t.Context(), errSrv.Client(), ev); err == nil {
			t.Fatalf("expected error from channel %s", ch.Name())
		}
	}

	stopSlow := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { select { case <-r.Context().Done(): case <-stopSlow: } }))
	defer slowSrv.Close()
	defer close(stopSlow)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	if err := notify.NewWebhookChannel(notify.WebhookConfig{Enabled: true, URL: slowSrv.URL}).Send(ctx, slowSrv.Client(), ev); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	// Registry & Options.Clone
	if got := notify.KnownChannelNames(); !slices.Equal(got, []string{notify.ChannelTelegram, notify.ChannelBark, notify.ChannelFeishu, notify.ChannelWeCom, notify.ChannelWebhook}) {
		t.Fatalf("KnownChannelNames=%v", got)
	}
	built := notify.BuildChannels(notify.Options{
		Telegram: notify.TelegramConfig{Enabled: true, BotToken: "123:demo", ChatID: "100", APIBaseURL: "https://tg.example.com"},
		Bark:     notify.BarkConfig{Enabled: true, DeviceKey: "demo-bark-key"},
		Feishu:   notify.FeishuConfig{Enabled: true, WebhookURL: "file:///etc/passwd"},
		WeCom:    notify.WeComConfig{Enabled: true, WebhookURL: "https://qy.example.com/hook\r\nX-Inject: 1"},
		Webhook:  notify.WebhookConfig{Enabled: true, URL: "http://192.0.2.10:8080/hook"},
	})
	var names []string
	for _, c := range built {
		names = append(names, c.Name())
	}
	if !slices.Equal(names, []string{notify.ChannelTelegram, notify.ChannelBark, notify.ChannelWebhook}) {
		t.Fatalf("BuildChannels=%v", names)
	}
	orig := notify.Options{Enabled: true, EnabledEvents: map[notify.EventType]bool{notify.EventWatchdogHeal: true}}
	cl := orig.Clone()
	cl.EnabledEvents[notify.EventWatchdogHeal] = false
	if !orig.EnabledEvents[notify.EventWatchdogHeal] {
		t.Fatal("Options.Clone leaked map mutation")
	}
}

func TestConfigBridge_OptionsAndValidation(t *testing.T) {
	t.Parallel()
	opts := notify.OptionsFromConfig(config.NotifyConfig{
		Enabled: true,
		Channels: config.NotifyChannelsConfig{
			Telegram: config.TelegramNotifyConfig{Enabled: true, BotToken: "123456:test-bot-token", ChatID: "999000111"},
			Bark:     config.BarkNotifyConfig{Enabled: true, DeviceKey: "bark-test-device-key"},
			Feishu:   config.FeishuNotifyConfig{Enabled: true, WebhookURL: "https://example.com/hook", Secret: "s"},
			WeCom:    config.WeComNotifyConfig{Enabled: true, WebhookURL: "https://example.com/wecom"},
			Webhook:  config.GenericWebhookConfig{Enabled: true, URL: "https://example.com/wh", HeaderName: "X-SingCtl-Token", HeaderValue: "secret"},
		},
	})
	if !opts.Enabled || opts.CooldownMinutes != config.NotifyDefaultCooldownMinutes || opts.DailyLimit != config.NotifyDefaultDailyLimit ||
		opts.Bark.ServerURL != config.NotifyDefaultBarkServerURL || opts.Telegram.BotToken != "123456:test-bot-token" || opts.Webhook.HeaderName != "X-SingCtl-Token" {
		t.Fatalf("OptionsFromConfig mismatch: %+v", opts)
	}
	for _, ev := range []notify.EventType{notify.EventWatchdogHeal, notify.EventSafeCommitRollback, notify.EventResourceGuard, notify.EventAuditHighRisk, notify.EventNewDevice, notify.EventSubOrNodeFail, notify.EventServerQuotaOrBan} {
		if !opts.EnabledEvents[ev] {
			t.Fatalf("missing default event %q", ev)
		}
	}

	for _, tc := range []struct {
		name, wantErr string
		cfg           config.NotifyConfig
	}{
		{"empty_ok", "", config.NotifyConfig{}},
		{"valid_webhook", "", config.NotifyConfig{Enabled: true, QuietHours: "23:00-07:30", Channels: config.NotifyChannelsConfig{Webhook: config.GenericWebhookConfig{Enabled: true, URL: "https://example.com/hook", HeaderName: "Authorization", HeaderValue: "Bearer demo"}}}},
		{"disabled_empty_ok", "", config.NotifyConfig{Enabled: true, Channels: config.NotifyChannelsConfig{Feishu: config.FeishuNotifyConfig{Enabled: false}, Webhook: config.GenericWebhookConfig{Enabled: true, URL: "https://example.com/ok"}}}},
		{"bad_quiet", "quiet", config.NotifyConfig{QuietHours: "25:99-07:00"}},
		{"neg_cooldown", "cooldown", config.NotifyConfig{CooldownMinutes: -5}},
		{"neg_daily", "daily", config.NotifyConfig{DailyLimit: -1}},
		{"tg_no_token", "telegram", config.NotifyConfig{Channels: config.NotifyChannelsConfig{Telegram: config.TelegramNotifyConfig{Enabled: true, ChatID: "1"}}}},
		{"tg_bad_base", "url", config.NotifyConfig{Channels: config.NotifyChannelsConfig{Telegram: config.TelegramNotifyConfig{Enabled: true, BotToken: "1:a", ChatID: "1", APIBaseURL: "file:///etc/passwd"}}}},
		{"bark_bad_url", "url", config.NotifyConfig{Channels: config.NotifyChannelsConfig{Bark: config.BarkNotifyConfig{Enabled: true, DeviceKey: "k", ServerURL: "ftp://example.com"}}}},
		{"feishu_bad_url", "feishu", config.NotifyConfig{Channels: config.NotifyChannelsConfig{Feishu: config.FeishuNotifyConfig{Enabled: true, WebhookURL: "javascript:alert(1)"}}}},
		{"wecom_bad_url", "wecom", config.NotifyConfig{Channels: config.NotifyChannelsConfig{WeCom: config.WeComNotifyConfig{Enabled: true, WebhookURL: "not-a-url"}}}},
		{"wh_crlf_val", "header", config.NotifyConfig{Channels: config.NotifyChannelsConfig{Webhook: config.GenericWebhookConfig{Enabled: true, URL: "https://example.com/hook", HeaderName: "X-Auth", HeaderValue: "ok\r\nX: 1"}}}},
		{"wh_bad_name", "header", config.NotifyConfig{Channels: config.NotifyChannelsConfig{Webhook: config.GenericWebhookConfig{Enabled: true, URL: "https://example.com/hook", HeaderName: "Bad Name", HeaderValue: "val"}}}},
	} {
		err := notify.ValidateConfig(tc.cfg)
		if (tc.wantErr == "" && err != nil) || (tc.wantErr != "" && (err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr))) {
			t.Fatalf("%s: err=%v wantSub=%q", tc.name, err, tc.wantErr)
		}
	}
}
