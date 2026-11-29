// 文件职责：覆盖 NotifyConfig、SafeCommitConfig、WatchdogGuardsConfig 及 Watchdog.AutoUpdate 配置的默认值、边界钳制、脱敏合并、Clone 隔离及 AST 落盘清理测试。
package config_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/testkit"
)

func TestNotifyAndSafeCommit_BoundsRedactionASTSaveAndRace(t *testing.T) {
	t.Parallel()
	var zeroN config.NotifyConfig
	defEv := config.DefaultNotifyEvents()
	if !zeroN.IsEmpty() || !zeroN.IsZero() || zeroN.HasSecret() || zeroN.EffectiveCooldownMinutes() != 15 ||
		zeroN.EffectiveDailyLimit() != 50 || zeroN.EffectiveQuietHours() != "" ||
		zeroN.Channels.Bark.EffectiveServerURL() != "https://api.day.app" || zeroN.EffectiveEvents() != defEv ||
		!defEv.WatchdogHeal || !defEv.SafeCommitRollback || !defEv.ResourceGuard || !defEv.AuditHighRisk || !defEv.NewDevice || !defEv.SubOrNodeFail || !defEv.ServerQuotaOrBan {
		t.Fatal("NotifyConfig defaults mismatch")
	}
	for _, tc := range []struct{ cd, dl, wcd, wdl int }{{-10, -5, 15, 50}, {0, 0, 15, 50}, {1, 1, 1, 1}, {30, 120, 30, 120}, {1440, 1000, 1440, 1000}, {99999, 50000, 1440, 1000}} {
		if n := (config.NotifyConfig{CooldownMinutes: tc.cd, DailyLimit: tc.dl}); n.EffectiveCooldownMinutes() != tc.wcd || n.EffectiveDailyLimit() != tc.wdl {
			t.Fatalf("clamp(%d,%d)", tc.cd, tc.dl)
		}
	}
	if (config.BarkNotifyConfig{ServerURL: "  https://bark.example.com/  "}).EffectiveServerURL() != "https://bark.example.com" {
		t.Fatal("Bark EffectiveServerURL")
	}
	var allOff, partial config.NotifyEventsConfig
	_ = json.Unmarshal([]byte(`{"watchdogHeal":false,"safeCommitRollback":false,"resourceGuard":false,"auditHighRisk":false,"newDevice":false,"subOrNodeFail":false,"serverQuotaOrBan":false}`), &allOff)
	_ = json.Unmarshal([]byte(`{"newDevice":false}`), &partial)
	if allOff.EffectiveEvents().WatchdogHeal || partial.EffectiveEvents().NewDevice || !partial.EffectiveEvents().WatchdogHeal {
		t.Fatal("NotifyEvents JSON failed")
	}

	orig := config.NotifyConfig{
		Enabled: true, CooldownMinutes: 20, DailyLimit: 80, QuietHours: "23:00-07:30",
		Channels: config.NotifyChannelsConfig{
			Telegram: config.TelegramNotifyConfig{Enabled: true, BotToken: "123456789:FakeTelegramTokenValue9876", ChatID: "-1001234567890", APIBaseURL: "https://tg-proxy.example.com"},
			Bark:     config.BarkNotifyConfig{Enabled: true, ServerURL: "https://bark.example.com", DeviceKey: "FakeBarkDeviceKey123456", Group: "singctl"},
			Feishu:   config.FeishuNotifyConfig{Enabled: true, WebhookURL: "https://open.example.com/open-apis/bot/v2/hook/11111111-2222-3333-4444-555555555555", Secret: "FakeFeishuSignSecretKey"},
			WeCom:    config.WeComNotifyConfig{Enabled: true, WebhookURL: "https://qyapi.example.com/cgi-bin/webhook/send?key=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
			Webhook:  config.GenericWebhookConfig{Enabled: true, URL: "https://hooks.example.com/alert?token=SuperSecretQueryToken123", HeaderName: "Authorization", HeaderValue: "Bearer FakeWebhookToken9999"},
		},
	}
	st := orig.SecretStatus()
	red := orig.Redacted()
	redBytes, _ := json.Marshal(red)
	if !orig.HasSecret() || !st.TelegramBotToken || !st.BarkDeviceKey || !st.FeishuWebhookURL || !st.FeishuSecret || !st.WeComWebhookURL || !st.WebhookHeaderValue {
		t.Fatalf("SecretStatus: %+v", st)
	}
	for _, s := range []string{"FakeTelegramTokenValue9876", "FakeBarkDeviceKey123456", "11111111-2222-3333-4444-555555555555", "FakeFeishuSignSecretKey", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "SuperSecretQueryToken123", "FakeWebhookToken9999"} {
		if strings.Contains(string(redBytes), s) {
			t.Fatalf("Redacted leaked %q", s)
		}
	}
	for _, m := range []string{red.Channels.Telegram.BotToken, red.Channels.Bark.DeviceKey, red.Channels.Feishu.WebhookURL, red.Channels.Feishu.Secret, red.Channels.WeCom.WebhookURL, red.Channels.Webhook.URL, red.Channels.Webhook.HeaderValue} {
		if !config.IsMaskedSecret(m) {
			t.Fatalf("not masked: %q", m)
		}
	}
	if red.Redacted() != red || !strings.HasPrefix(red.Channels.Feishu.WebhookURL, "https://open.example.com/open-apis/bot/v2/hook/") || !strings.HasPrefix(red.Channels.WeCom.WebhookURL, "https://qyapi.example.com/cgi-bin/webhook/send?key=") || red.Channels.Telegram.ChatID != orig.Channels.Telegram.ChatID {
		t.Fatal("Redacted structure mismatch")
	}
	shortRed := (config.NotifyConfig{Channels: config.NotifyChannelsConfig{
		Telegram: config.TelegramNotifyConfig{BotToken: "short1"}, Bark: config.BarkNotifyConfig{DeviceKey: "ab"},
		Feishu: config.FeishuNotifyConfig{WebhookURL: "not-a-valid-url-secret-123456"}, WeCom: config.WeComNotifyConfig{WebhookURL: "https://user:TopSecretPass@qyapi.example.com/hook?key=short"},
		Webhook: config.GenericWebhookConfig{URL: "https://hooks.example.com/plain-endpoint"},
	}}).Redacted()
	if shortRed.Channels.Telegram.BotToken != config.NotifySecretMask || shortRed.Channels.Bark.DeviceKey != config.NotifySecretMask ||
		strings.Contains(shortRed.Channels.Feishu.WebhookURL, "secret-123456") || strings.Contains(shortRed.Channels.WeCom.WebhookURL, "TopSecretPass") ||
		!strings.Contains(shortRed.Channels.WeCom.WebhookURL, "****@") || shortRed.Channels.Webhook.URL != "https://hooks.example.com/plain-endpoint" {
		t.Fatalf("shortRed: %+v", shortRed)
	}
	inc := red
	inc.CooldownMinutes, inc.Channels.Telegram.BotToken, inc.Channels.Bark.DeviceKey, inc.Channels.Feishu.Secret = 30, "", "BrandNewBarkDeviceKey999999", config.NotifySecretMask
	if merged := inc.MergePreservingSecrets(orig); merged.CooldownMinutes != 30 || merged.Channels.Telegram.BotToken != orig.Channels.Telegram.BotToken || merged.Channels.Bark.DeviceKey != "BrandNewBarkDeviceKey999999" || merged.Channels.Feishu.Secret != orig.Channels.Feishu.Secret || merged.Channels.Webhook.URL != orig.Channels.Webhook.URL {
		t.Fatalf("MergePreservingSecrets: %+v", merged)
	}

	var zeroSC config.SafeCommitConfig
	if !zeroSC.IsEmpty() || !zeroSC.IsZero() || zeroSC.EffectiveTTLSec() != constant.SafeCommitDefaultTTLSec || !zeroSC.IsProtectTailscaleOOM() {
		t.Fatal("SafeCommit defaults")
	}
	for _, tc := range []struct{ in, want int }{{-5, 180}, {0, 180}, {1, 60}, {59, 60}, {60, 60}, {240, 240}, {600, 600}, {999, 600}} {
		if (config.SafeCommitConfig{DefaultTTLSec: tc.in}).EffectiveTTLSec() != tc.want {
			t.Fatalf("EffectiveTTLSec(%d)", tc.in)
		}
	}
	sc := config.SafeCommitConfig{DefaultTTLSec: 120}
	sc.SetProtectTailscaleOOM(false)
	scCl := sc.Clone()
	*scCl.ProtectTailscaleOOM = true
	if sc.IsProtectTailscaleOOM() || sc.IsEmpty() {
		t.Fatal("SafeCommit clone failed")
	}
	sc.SetProtectTailscaleOOM(true)
	if !sc.IsProtectTailscaleOOM() || sc.ProtectTailscaleOOM != nil {
		t.Fatal("SafeCommit reset nil failed")
	}

	cfg, cfgPath := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/1\"\nnotify:\n  enabled:true\n  cooldown_minutes:\"25\"\n  daily_limit:\"100\"\n  quiet_hours:\"23:00-07:30\"\n  events:\n    watchdog_heal:true\n    new_device:false\n  channels:\n    telegram:\n      enabled:true\n      bot_token:\"123456:TestBotTokenABC123456\"\n      chat_id:\"-100999\"\n      api_base_url:\"https://tg.example.com\"\n    bark:\n      enabled:true\n      server_url:\"https://bark.example.com\"\n      device_key:\"BarkTestKey123456\"\n      group:\"router\"\n    feishu:\n      enabled:false\n      webhook_url:\"https://open.example.com/open-apis/bot/v2/hook/test-hook-token-123\"\n      secret:\"FeishuSecret123456\"\n    wecom:\n      enabled:false\n      webhook_url:\"https://qyapi.example.com/cgi-bin/webhook/send?key=wecom-test-key-123\"\n    webhook:\n      enabled:true\n      url:\"https://hooks.example.com/notify\"\n      header_name:\"X-Token\"\n      header_value:\"WebhookSecretValue123\"\nsafe_commit:\n  default_ttl_sec:\"240\"\n  protect_tailscale_oom:false\n")
	if !cfg.Notify.Enabled || cfg.Notify.EffectiveCooldownMinutes() != 25 || cfg.Notify.EffectiveDailyLimit() != 100 || cfg.Notify.EffectiveEvents().NewDevice || !cfg.Notify.EffectiveEvents().WatchdogHeal || cfg.SafeCommit.EffectiveTTLSec() != 240 || cfg.SafeCommit.IsProtectTailscaleOOM() {
		t.Fatalf("loaded Notify/SafeCommit: %+v", cfg.Notify)
	}
	cleanOut, _ := config.SaveConfigBytesAST(configs.ClientConfigYAML, &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://sub.example.com/1"}}})
	srvOut, _ := config.SaveConfigBytesAST(configs.ServerConfigYAML, &config.Config{Server: config.ServerConfig{NodeDomain: "vps.example.com", CFDNSKey: "cf-fake-key-test"}, Notify: config.NotifyConfig{Enabled: true, Channels: config.NotifyChannelsConfig{Telegram: config.TelegramNotifyConfig{Enabled: true, BotToken: "123:FakeServerBotToken", ChatID: "42"}}}})
	if strings.Contains(string(cleanOut), "\nnotify:") || strings.Contains(string(cleanOut), "\nsafe_commit:") || !strings.Contains(string(srvOut), "notify:") || !strings.Contains(string(srvOut), "bot_token:") {
		t.Fatal("client/server Notify serialization mismatch")
	}
	rel := saveAndReload0600(t, cfgPath, cfg)
	p1, _ := config.SaveConfigBytesAST([]byte(readFileStr(t, cfgPath)), rel)
	p2, _ := config.SaveConfigBytesAST(p1, rel)
	if string(p1) != string(p2) {
		t.Fatal("Notify SaveAST not idempotent")
	}
	rel.Notify, rel.SafeCommit = config.NotifyConfig{}, config.SafeCommitConfig{}
	_ = saveAndReload0600(t, cfgPath, rel)
	if cleared := readFileStr(t, cfgPath); strings.Contains(cleared, "notify:") || strings.Contains(cleared, "safe_commit:") {
		t.Fatal("cleared notify/safe_commit survived")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			cp := cfg.Clone()
			_ = cp.Notify.Redacted().MergePreservingSecrets(cp.Notify)
			_ = cp.Notify.SecretStatus()
			_ = cp.SafeCommit.EffectiveTTLSec()
			_ = cp.SafeCommit.IsProtectTailscaleOOM()
		})
	}
	wg.Wait()
}

func TestWatchdogGuardsAndAutoUpdate(t *testing.T) {
	t.Parallel()
	var zero config.Config
	if au := zero.Watchdog.AutoUpdate; au.SingCtl || au.SingBox || au.AdGuardHome || au.Tailscale || au.AnyEnabled() || !au.IsEmpty() || au.EffectiveIntervalHours() != 24 || au.EffectiveInterval() != 24*time.Hour {
		t.Fatalf("AutoUpdate defaults: %+v", au)
	}
	for _, tc := range []struct{ in, want int }{{0, 24}, {-10, 24}, {1, 6}, {6, 6}, {12, 12}, {168, 168}, {500, 168}} {
		if c := (config.ComponentAutoUpdateConfig{IntervalHours: tc.in}); c.EffectiveIntervalHours() != tc.want || c.EffectiveInterval() != time.Duration(tc.want)*time.Hour {
			t.Fatalf("IntervalHours(%d)", tc.in)
		}
	}
	for _, tc := range []struct {
		id  string
		cfg config.ComponentAutoUpdateConfig
		ok  bool
	}{
		{"singctl", config.ComponentAutoUpdateConfig{SingCtl: true}, true}, {"singbox", config.ComponentAutoUpdateConfig{SingBox: true}, true},
		{"adguard_home", config.ComponentAutoUpdateConfig{AdGuardHome: true}, true}, {"tailscale", config.ComponentAutoUpdateConfig{Tailscale: true}, true},
		{"singctl", config.ComponentAutoUpdateConfig{}, false}, {"unknown", config.ComponentAutoUpdateConfig{SingCtl: true}, false},
	} {
		if tc.cfg.IsEnabled(tc.id) != tc.ok {
			t.Fatalf("IsEnabled(%q)", tc.id)
		}
	}

	auPath := filepath.Join(t.TempDir(), "au.yaml")
	testkit.WriteFile0600(t, auPath, configs.DefaultConfigYAML)
	loaded, _ := config.Load(auPath)
	cl := loaded.Clone()
	wantAU := config.ComponentAutoUpdateConfig{SingCtl: true, SingBox: true, Tailscale: true, IntervalHours: 12}
	cl.Watchdog.AutoUpdate = wantAU
	if loaded.Watchdog.AutoUpdate.AnyEnabled() || saveAndReload0600(t, auPath, cl).Watchdog.AutoUpdate != wantAU || config.MigrateConfig(auPath, configs.DefaultConfigYAML) != nil {
		t.Fatal("AutoUpdate Clone/Save/Migrate failed")
	}
	mig, _ := config.Load(auPath)
	mig.Watchdog.AutoUpdate = config.ComponentAutoUpdateConfig{}
	if off := saveAndReload0600(t, auPath, mig); mig.Watchdog.AutoUpdate != (config.ComponentAutoUpdateConfig{}) || off.Watchdog.AutoUpdate.AnyEnabled() || !off.Watchdog.AutoUpdate.IsEmpty() || strings.Contains(readFileStr(t, auPath), "singbox: true") {
		t.Fatal("AutoUpdate clear failed")
	}

	if !zero.Watchdog.Guards.IsEmpty() || !zero.Watchdog.IsSubSyncEnabled() {
		t.Fatal("zero WatchdogGuards mismatch")
	}
	if en, tot, dis := zero.WatchdogGuardCounts(); en != 9 || tot != 9 || len(dis) != 0 {
		t.Fatalf("WatchdogGuardCounts=(%d,%d,%v)", en, tot, dis)
	}
	delCfg := &config.Config{Gateway: config.GatewayConfig{Mode: "main", SideRouterIP: "192.168.1.2"}}
	if en, tot, _ := delCfg.WatchdogGuardCounts(); en != 10 || tot != 10 {
		t.Fatalf("delegated counts=(%d,%d)", en, tot)
	}
	if en, tot, _ := (&config.Config{Gateway: config.GatewayConfig{Mode: "side", SideRouterIP: "192.168.1.2"}}).WatchdogGuardCounts(); en != 9 || tot != 9 {
		t.Fatalf("side counts=(%d,%d)", en, tot)
	}
	for _, id := range []string{config.GuardSingBoxProcess, config.GuardSingBoxDNS, config.GuardFailover, config.GuardSubSync, config.GuardRuleSetRefresh, config.GuardLocalDNS, config.GuardWebUIGuard, config.GuardResourceGuard, config.GuardTailscaleOOM, config.GuardSideRouterFailover} {
		if !delCfg.SetWatchdogGuard(id, false) || delCfg.WatchdogGuardStates()[id] || !delCfg.SetWatchdogGuard(id, true) || !delCfg.WatchdogGuardStates()[id] {
			t.Fatalf("guard toggle %q", id)
		}
	}
	if delCfg.SetWatchdogGuard("nonexistent", false) {
		t.Fatal("unknown guard true")
	}
	delCfg.SetWatchdogGuard(config.GuardFailover, false)
	delCfg.SetWatchdogGuard(config.GuardTailscaleOOM, false)
	delCfg.SetWatchdogGuard(config.GuardSideRouterFailover, false)
	if delCfg.Watchdog.Failover.IsEnabled() || delCfg.SafeCommit.IsProtectTailscaleOOM() || delCfg.Gateway.IsSideRouterFailoverEnabled() {
		t.Fatal("cross-field delegation failed")
	}
	delCfg.SetAllWatchdogGuards(false)
	if en, tot, dis := delCfg.WatchdogGuardCounts(); en != 0 || tot != 10 || len(dis) != 10 {
		t.Fatalf("all false=(%d,%d,%v)", en, tot, dis)
	}
	delCfg.SetAllWatchdogGuards(true)
	if en, tot, dis := delCfg.WatchdogGuardCounts(); en != 10 || tot != 10 || len(dis) != 0 || !delCfg.Watchdog.Guards.IsEmpty() {
		t.Fatalf("all true=(%d,%d,%v)", en, tot, dis)
	}

	leg, _ := loadFromYAML(t, "watchdog:\n  interval: 180\n  sub_sync_interval: -1\n")
	if leg.Watchdog.IsSubSyncEnabled() || leg.WatchdogGuardStates()[config.GuardSubSync] {
		t.Fatal("legacy sub_sync_interval=-1")
	}
	leg.SetWatchdogGuard(config.GuardSubSync, true)
	if !leg.Watchdog.IsSubSyncEnabled() || leg.Watchdog.SubSyncInterval != 600 {
		t.Fatal("restore 600 failed")
	}
	leg.Watchdog.SubSyncInterval = 1800
	leg.SetWatchdogGuard(config.GuardSubSync, false)
	leg.SetWatchdogGuard(config.GuardSubSync, true)
	if leg.Watchdog.SubSyncInterval != 1800 {
		t.Fatal("custom SubSyncInterval lost")
	}

	gPath := filepath.Join(t.TempDir(), "guards.yaml")
	testkit.WriteFile0600(t, gPath, configs.ClientConfigYAML)
	gOrig, _ := config.Load(gPath)
	gCl := gOrig.Clone()
	gCl.SetWatchdogGuard(config.GuardSingBoxDNS, false)
	gCl.SetWatchdogGuard(config.GuardWebUIGuard, false)
	gRel := saveAndReload0600(t, gPath, gCl)
	_, _, dis := gRel.WatchdogGuardCounts()
	if !gOrig.Watchdog.Guards.IsSingBoxDNSEnabled() || !slices.Equal(dis, []string{config.GuardSingBoxDNS, config.GuardWebUIGuard}) || !strings.Contains(readFileStr(t, gPath), "#") {
		t.Fatalf("saved guards: %v", dis)
	}
	gRel.SetAllWatchdogGuards(true)
	if gClean := saveAndReload0600(t, gPath, gRel); !gClean.Watchdog.Guards.IsEmpty() || strings.Contains(readFileStr(t, gPath), "singbox_dns: false") {
		t.Fatal("cleared guards survived")
	}
}
