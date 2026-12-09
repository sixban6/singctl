// 文件职责：覆盖 YAML AST 无损保存与迁移引擎（角色隔离、OCP 阶段、陈旧键清理、混合缩进自愈、low_memory/auto_start/direct_devices 及并发幂等）测试。
package config_test

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
	"singctl/configs"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestMigrateConfigBytes_RolesOCPGuardsAndErrors(t *testing.T) {
	t.Parallel()
	clientOld := "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/api/v1/client?token=test-sub-token\"\n    include: \"JP|SG\"\n    exclude: \"Expire\"\nhy2:\n  up: 100\n  down: 500\ndns:\n  enabled: false\n  dns_port: 5353\n  web_port: 3000\n  username: \"admin\"\n  password: \"dns-test-password\"\ntailscale:\n  auth_key: \"test-ts-key-placeholder\"\n  subnets: \"192.0.2.0/24\"\n  use_build: true\n  p2p_assist:\n    enabled: true\nwatchdog:\n  interval: 25\n  max_restarts: 6\n  sub_sync_interval: 300\ncustom_rules:\n  direct_domains:\n    - \"direct.example.com\"\ngateway:\n  lan_cidr: \"192.0.2.0/24\"\n"
	out, err := config.MigrateConfigBytes([]byte(clientOld), configs.DefaultConfigYAML)
	var cCfg config.Config
	if err != nil || strings.Contains(string(out), "\nserver:\n") || strings.HasPrefix(string(out), "server:") || yaml.Unmarshal(out, &cCfg) != nil || len(cCfg.Subs) != 1 || cCfg.Subs[0].Include != "JP|SG" || cCfg.DNS.Enabled == nil || *cCfg.DNS.Enabled || cCfg.Watchdog.SubSyncInterval != 300 || !cCfg.Tailscale.UseBuild {
		t.Fatalf("client migrate failed: err=%v", err)
	}

	oldServer := "server:\n  node_tag: \"us-edge-01\"\n  sb_domain: \"node.example.com\"\n  substore_domain: \"sub.example.com\"\n  server_ip: \"198.51.100.10\"\n  cf_dns_key: \"cf-test-token\"\n  hy2_port: 8443\n  vless_port: 443\n  cors_allowed_origins: \"https://panel.example.com\"\n  warp_routing:\n    enabled: true\n  derp:\n    enabled: true\n    domain: \"derp.example.com\"\n    derp_port: 3443\n"
	customApplied := false
	sOut, err := config.MigrateConfigBytes([]byte(oldServer), configs.DefaultConfigYAML, config.ConfigMigrationStage{
		Name: "custom_note", Apply: func(mc *config.MigrationContext) { customApplied = true; mc.SetOrAddField("server", "node_tag", "us-edge-01-ocp") },
	})
	var sCfg config.Config
	if err != nil || !customApplied || strings.Contains(string(sOut), "\nsubs:\n") || strings.Contains(string(sOut), "\nwatchdog:\n") || yaml.Unmarshal(sOut, &sCfg) != nil || sCfg.Server.NodeDomain != "node.example.com" || sCfg.Server.NodeTag != "us-edge-01-ocp" {
		t.Fatalf("server migrate failed: err=%v custom=%v", err, customApplied)
	}

	fullYAML := "low_memory: \"on\"\nsubs:\n  - name: \"main\"\n    url: \"https://sub.example.com/client?token=test-sub-token\"\ngithub:\n  mirror_url: \"https://mirror.example.com\"\nhy2:\n  up: 50\n  down: 300\ndns:\n  enabled: true\n  engine: \"smartdns\"\n  upstreams: [\"https://223.5.5.5/dns-query\", \"tls://1.1.1.1\"]\n  upstream_mode: \"parallel\"\n  whitelist: [\"trusted.example.com\"]\n  rewrites:\n    - domain: \"nas.example.com\"\n      answer: \"192.168.1.20\"\n  block_aaaa: true\n  adblock_disabled_until: -1\n  disabled_ad_rule_sets: [\"geosite-ad2\"]\n  smartdns_filters: [\"https://example.com/ad.conf\"]\ngateway:\n  mode: \"side\"\n  main_router_ip: \"192.168.1.1\"\ntailscale:\n  auth_key: \"test-ts-key\"\nwatchdog:\n  interval: 90\nfirewall:\n  ban_timeout_days: 7\n  ping_limit_per_sec: 12\n  whitelist: [\"198.51.100.1\"]\n  extra_forever_ban: [\"203.0.113.99\"]\n  protected_ports: [443, 8443]\naudit:\n  whitelist: [\"safe.example.com\"]\ncustom_rules:\n  block:\n    - target: \"ads.example.com\"\ntraffic_routing:\n  presets:\n    openai:\n      enabled: true\n      outbound: \"#VPS\"\nhome_domain:\n  suffix: \"home\"\n  devices:\n    - alias: \"nas\"\n      ip: \"192.0.2.10\"\nnotify:\n  enabled: true\n  cooldown_minutes: 30\n  daily_limit: 80\n  quiet_hours: \"23:00-07:30\"\n  events:\n    watchdog_heal: true\n    safe_commit_rollback: true\n    resource_guard: false\n    audit_high_risk: true\n    new_device: false\n    sub_or_node_fail: true\n    server_quota_or_ban: false\n  channels:\n    telegram:\n      enabled: true\n      bot_token: \"123456:test_telegram_bot_token\"\n      chat_id: \"-1001234567890\"\n      api_base_url: \"https://tg-proxy.example.com\"\n    bark:\n      enabled: true\n      server_url: \"https://bark.example.com\"\n      device_key: \"test_bark_device_key\"\n      group: \"RouterAlert\"\n    feishu:\n      enabled: false\n      webhook_url: \"https://open.feishu.cn/open-apis/bot/v2/hook/test_hook\"\n      secret: \"test_feishu_secret\"\n    wecom:\n      enabled: false\n      webhook_url: \"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test_wecom_key\"\n    webhook:\n      enabled: true\n      url: \"https://hooks.example.com/notify\"\n      header_name: \"Authorization\"\n      header_value: \"Bearer test_webhook_token\"\nsafe_commit:\n  default_ttl_sec: 240\n  protect_tailscale_oom: false\nntp:\n  enabled: true\n  profile: \"strict\"\n  servers: [\"ntp.ntsc.ac.cn\", \"ntp.aliyun.com\", \"ntp.tencent.com\"]\n  serve_lan: true\n  dhcp_option42: true\nsqm:\n  enabled: true\n  interface: \"pppoe-wan\"\n  upload_kbps: 80000\nlan_https:\n  enabled: true\n  listen_port: 443\n  cert_mode: \"local_ca\"\n"
	mOut, err := config.MigrateConfigBytes([]byte(fullYAML), configs.DefaultConfigYAML)
	var got config.Config
	if err != nil || yaml.Unmarshal(mOut, &got) != nil || !got.Notify.Enabled || got.Notify.Channels.Telegram.BotToken != "123456:test_telegram_bot_token" || !got.Notify.Channels.Bark.Enabled ||
		got.Notify.Channels.Webhook.HeaderValue != "Bearer test_webhook_token" || got.Notify.Events.ResourceGuard || got.Notify.Events.NewDevice || !got.Notify.Events.WatchdogHeal ||
		got.SafeCommit.EffectiveTTLSec() != 240 || got.SafeCommit.IsProtectTailscaleOOM() || got.Firewall.BanTimeoutDays != 7 || !slices.Equal(got.Firewall.ProtectedPorts, []int{443, 8443}) ||
		got.DNS.Engine != "smartdns" || got.DNS.UpstreamMode != "parallel" || !got.DNS.BlockAAAA || got.DNS.AdblockDisabledUntil != -1 || len(got.DNS.Rewrites) != 1 {
		t.Fatalf("full migrate failed: err=%v", err)
	}
	if mOut2, err := config.MigrateConfigBytes(mOut, configs.DefaultConfigYAML); err != nil || string(mOut) != string(mOut2) {
		t.Fatalf("full migrate not idempotent: %v", err)
	}
	var doc map[string]any
	cFull, _ := config.MigrateConfigBytes([]byte(fullYAML), configs.ClientConfigYAML)
	_ = yaml.Unmarshal(cFull, &doc)
	for i := range reflect.TypeFor[config.Config]().NumField() {
		f := reflect.TypeFor[config.Config]().Field(i)
		tag := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if tag != "" && tag != "-" && tag != "server" {
			if _, ok := doc[tag]; !ok {
				t.Errorf("top-level Config field %s (%q) dropped", f.Name, tag)
			}
		}
	}

	srvMig, err := config.MigrateConfigBytes([]byte("server:\n  node_domain: \"node.example.com\"\n  cf_dns_key: \"cf-test-token\"\nfirewall:\n  ban_timeout_days: 14\nnotify:\n  enabled: true\n  channels:\n    telegram:\n      enabled: true\n      bot_token: \"999999:server_test_token\"\n      chat_id: \"100200300\"\nsafe_commit:\n  default_ttl_sec: 300\n"), configs.DefaultConfigYAML)
	var sGot config.Config
	if err != nil || yaml.Unmarshal(srvMig, &sGot) != nil || !sGot.Notify.Enabled || sGot.Notify.Channels.Telegram.BotToken != "999999:server_test_token" || sGot.Firewall.BanTimeoutDays != 14 || sGot.SafeCommit.EffectiveTTLSec() != 300 {
		t.Fatalf("server notify/firewall/safe_commit failed: err=%v", err)
	}

	if emptyOut, err := config.MigrateConfigBytes([]byte(""), configs.ClientConfigYAML); err != nil || len(emptyOut) == 0 {
		t.Fatalf("empty oldData: %v", err)
	}
	for _, pair := range [][2]string{{":\n  - [unclosed", string(configs.ClientConfigYAML)}, {"hy2:\n  up: 100\n", ":\n  - [broken"}, {"- list-root", string(configs.ClientConfigYAML)}, {"hy2:\n  up: 100\n", ""}} {
		if _, err := config.MigrateConfigBytes([]byte(pair[0]), []byte(pair[1])); err == nil {
			t.Errorf("invalid pair %q allowed", pair[0])
		}
	}
	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	orig := []byte("hy2:\n  up: 100\n  down: 500\n")
	_ = os.WriteFile(cfgPath, orig, 0644)
	if err := config.MigrateConfig(cfgPath, []byte("invalid: [yaml")); err == nil || readFileStr(t, cfgPath) != string(orig) {
		t.Fatal("failed MigrateConfig mutated original")
	}
	if err := config.MigrateConfig(cfgPath, configs.ClientConfigYAML); err != nil {
		t.Fatal(err)
	}
	testkit.AssertPerm0600(t, cfgPath)

	seed := []byte("subs:\n  - name: n1\n    url: https://sub.example.com/1\nhy2:\n  up: 80\n  down: 200\n")
	p1, _ := config.MigrateConfigBytes(seed, configs.ClientConfigYAML)
	p2, _ := config.MigrateConfigBytes(p1, configs.ClientConfigYAML)
	p3, _ := config.MigrateConfigBytes(p2, configs.ClientConfigYAML)
	if string(p2) != string(p3) {
		t.Fatal("migration did not converge")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if res, err := config.MigrateConfigBytes(seed, configs.DefaultConfigYAML); err != nil || len(res) == 0 {
				t.Errorf("concurrent migrate: %v", err)
			}
		})
	}
	wg.Wait()
}

func TestSaveAST_LowMemoryIndentationAndToggles(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://sub.example.com/1"}}, Hy2: config.Hy2Config{Up: 50, Down: 300}}
	customRan := false
	out, err := config.SaveConfigBytesAST(configs.ClientConfigYAML, cfg, config.ASTSubtreeCleanupRule{
		Name: "strip_custom_temp", TargetDoc: "dst", ParentKey: "gateway",
		DropChild: func(_ *config.Config, childKey string) bool {
			if childKey == "main_router_ip" {
				customRan = true
				return true
			}
			return false
		},
	})
	if err != nil || !customRan || strings.Contains(string(out), "\nserver:\n") || !strings.Contains(string(out), "#") {
		t.Fatalf("SaveConfigBytesAST: err=%v custom=%v", err, customRan)
	}

	loaded, path := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/1\"\ncustom_rules:\n  block:\n    - target: \"bad.example.com\"\naudit:\n  whitelist: [\"ok.example.com\"]\n  pcdn_block: false\n  direct_devices: [\"192.168.1.50\"]\nfirewall:\n  whitelist: [\"198.51.100.5\"]\nwatchdog:\n  interval: 120\n  auto_start: false\n  failover:\n    enabled: false\n    groups: [\"Proxy\"]\ntailscale:\n  auth_key: \"\"\n  p2p_assist:\n    enabled: true\n")
	loaded.CustomRules.Block, loaded.Audit.Whitelist, loaded.Firewall.Whitelist = nil, nil, nil
	loaded.Audit.SetPCDNBlock(true)
	loaded.Audit.SetDeviceOverseasAllowed("192.168.1.50", true)
	loaded.Watchdog.AutoStart, loaded.Watchdog.Failover, loaded.Tailscale.P2PAssist = nil, config.WatchdogFailoverConfig{}, config.TailscaleP2PAssistConfig{}
	reloaded := saveAndReload0600(t, path, loaded)
	if len(reloaded.CustomRules.Block) != 0 || len(reloaded.Audit.Whitelist) != 0 || !reloaded.Audit.IsPCDNBlockEnabled() ||
		len(reloaded.Audit.DirectDevices) != 0 || len(reloaded.Firewall.Whitelist) != 0 ||
		reloaded.Watchdog.AutoStart != nil || !reloaded.Watchdog.IsAutoStartEnabled() ||
		!reloaded.Watchdog.Failover.IsEmpty() || !reloaded.Tailscale.P2PAssist.IsZero() {
		t.Fatalf("stale fields survived SaveAST: %+v", reloaded)
	}
	if corOut, err := config.SaveConfigBytesAST([]byte(":\n  - [corrupt"), nil); err != nil || len(corOut) == 0 {
		t.Fatalf("corrupt AST fallback: %v", err)
	}
	hyPath := filepath.Join(t.TempDir(), "hy2.yaml")
	_ = os.WriteFile(hyPath, []byte("hy2:\n  up: 10\n  down: 100\n"), 0644)
	if err := config.UpdateHy2Bandwidth(hyPath, 75, 500); err != nil {
		t.Fatal(err)
	}
	if hCfg, err := config.Load(hyPath); err != nil || hCfg.Hy2.Up != 75 || hCfg.Hy2.Down != 500 {
		t.Fatalf("UpdateHy2Bandwidth: %+v err=%v", hCfg, err)
	}
	p1, _ := config.SaveConfigBytesAST(configs.ClientConfigYAML, cfg)
	p2, _ := config.SaveConfigBytesAST(p1, cfg)
	if string(p1) != string(p2) {
		t.Fatal("SaveConfigBytesAST not idempotent")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if len(config.DeriveGatewayToken("/sr/testpanel")) != 64 {
				t.Error("bad token len")
			}
			if _, err := config.SaveConfigBytesAST(configs.ClientConfigYAML, cfg); err != nil {
				t.Errorf("concurrent SaveAST: %v", err)
			}
		})
	}
	wg.Wait()

	for _, broken := range []string{
		"subs:\n    - name: main\n      url: https://sub.example.com/client\ndns:\n    enabled: true\ngateway: # comment\n  mode: \"side\"\n  main_router_ip: \"192.168.1.1\"\n    # lan_iface: \"\"\n    ipv6_mode: \"off\"\nwatchdog:\n    interval: 180\n",
		"subs:\r\n  - name: \"main\"\r\n    url: \"https://sub.example.com/client\"\r\ngateway:\r\n    mode: \"side\"\r\n    work_mode: \"proxy\"\r\n  main_router_ip: \"192.168.1.1\"\r\n  lan_iface: \"eth0\"\r\n  ipv6_mode: \"off\"\r\nwatchdog:\r\n  interval: 180\r\n",
	} {
		gCfg, _ := loadFromYAML(t, broken)
		mBytes, err := config.MigrateConfigBytes([]byte(broken), configs.ClientConfigYAML)
		var mCfg config.Config
		_ = yaml.Unmarshal(mBytes, &mCfg)
		if err != nil || gCfg.Gateway.Mode != "side" || gCfg.Gateway.MainRouterIP != "192.168.1.1" || gCfg.Gateway.IPv6Mode != "off" || mCfg.Gateway.Mode != "side" || mCfg.Gateway.IPv6Mode != "off" {
			t.Fatalf("mixed indent healing failed: err=%v", err)
		}
	}

	const mib, n60 uint64 = 1024 * 1024, 491040 * 1024
	for _, tc := range []struct {
		raw, want string
		ok        bool
	}{
		{"", config.LowMemoryAuto, true}, {"auto", config.LowMemoryAuto, true}, {"  AUTO  ", config.LowMemoryAuto, true},
		{"on", config.LowMemoryOn, true}, {"true", config.LowMemoryOn, true}, {"1", config.LowMemoryOn, true}, {"yes", config.LowMemoryOn, true}, {"enabled", config.LowMemoryOn, true},
		{"off", config.LowMemoryOff, true}, {"false", config.LowMemoryOff, true}, {"0", config.LowMemoryOff, true}, {"no", config.LowMemoryOff, true}, {"disabled", config.LowMemoryOff, true},
		{"invalid", "", false}, {"on;rm -rf /", "", false}, {strings.Repeat("x", 1024), "", false},
	} {
		if g, ok := config.NormalizeLowMemoryMode(tc.raw); ok != tc.ok || g != tc.want {
			t.Fatalf("NormalizeLowMemoryMode(%q)", tc.raw)
		}
	}
	for _, tc := range []struct {
		mode config.LowMemoryMode
		ram  uint64
		want bool
	}{
		{"", 0, false}, {"", 224 * mib, true}, {"", n60, true}, {"", 512 * mib, true}, {"", 512*mib + 1, false}, {"", math.MaxUint64, false},
		{config.LowMemoryAuto, 512 * mib, true}, {config.LowMemoryAuto, 1024 * mib, false}, {config.LowMemoryOn, 0, true}, {config.LowMemoryOn, 8192 * mib, true},
		{config.LowMemoryOff, 0, false}, {config.LowMemoryOff, 224 * mib, false},
	} {
		if (&config.Config{LowMemory: tc.mode}).EffectiveLowMemory(tc.ram) != tc.want {
			t.Fatalf("EffectiveLowMemory(%q,%d)", tc.mode, tc.ram)
		}
	}
	if !((*config.Config)(nil)).EffectiveLowMemory(512*mib) || ((*config.Config)(nil)).EffectiveLowMemory(512*mib+1) {
		t.Fatal("nil EffectiveLowMemory failed")
	}
	for _, tc := range []struct {
		body        string
		ram         uint64
		low, isErr  bool
	}{
		{"low_memory:true\nsubs:\n  - name: a\n    url: https://example.com/s\n", 4096 * mib, true, false},
		{"low_memory:false\nsubs:\n  - name: a\n    url: https://example.com/s\n", 224 * mib, false, false},
		{"low_memory:\"on\"\nsubs:\n  - name: a\n    url: https://example.com/s\n", 0, true, false},
		{"low_memory: \"off\"\n", 256 * mib, false, false}, {"low_memory: auto\n", n60, true, false},
		{"low_memory: \"on; rm -rf /\"\n", 0, false, true}, {"low_memory:\n  - on\n", 0, false, true}, {"low_memory:\n  nested: true\n", 0, false, true},
	} {
		p := filepath.Join(t.TempDir(), "lm.yaml")
		testkit.WriteFile0600(t, p, []byte(tc.body))
		if lc, err := config.Load(p); (err != nil) != tc.isErr || (!tc.isErr && lc.EffectiveLowMemory(tc.ram) != tc.low) {
			t.Fatalf("LowMemory %q: err=%v", tc.body, err)
		}
	}
	var jt, jf, jb config.Config
	if json.Unmarshal([]byte(`{"low_memory":true}`), &jt) != nil || !jt.EffectiveLowMemory(0) ||
		json.Unmarshal([]byte(`{"low_memory":false}`), &jf) != nil || jf.EffectiveLowMemory(224*mib) ||
		json.Unmarshal([]byte(`{"low_memory":"bad_val"}`), &jb) == nil {
		t.Fatal("JSON low_memory failed")
	}
	lmPath := filepath.Join(t.TempDir(), "lm-rt.yaml")
	lmReloaded := saveAndReload0600(t, lmPath, &config.Config{LowMemory: config.LowMemoryOn, Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}}})
	if !lmReloaded.EffectiveLowMemory(8192 * mib) {
		t.Fatal("Save/Load lost LowMemoryOn")
	}
	lmReloaded.LowMemory = ""
	_ = saveAndReload0600(t, lmPath, lmReloaded)
	if strings.Contains(readFileStr(t, lmPath), "low_memory:") {
		t.Fatal("cleared low_memory survived")
	}

	var z config.Config
	if !z.Watchdog.IsAutoStartEnabled() {
		t.Fatal("default AutoStart false")
	}
	z.Watchdog.SetAutoStart(false)
	zCl := z.Clone()
	zCl.Watchdog.SetAutoStart(true)
	if z.Watchdog.IsAutoStartEnabled() || !zCl.Watchdog.IsAutoStartEnabled() ||
		!z.Audit.IsDeviceOverseasAllowed("192.168.1.50") || !z.Audit.SetDeviceOverseasAllowed("192.168.1.50", false) ||
		z.Audit.SetDeviceOverseasAllowed("192.168.1.50/32", false) || !z.Audit.IsDeviceDirect("192.168.1.50") ||
		z.Audit.IsEmpty() || !z.Audit.SetDeviceOverseasAllowed("192.168.1.50", true) || len(z.Audit.DirectDevices) != 0 {
		t.Fatal("AutoStart / DirectDevices failed")
	}

	// ProfileMerge defaults, clamping, deep clone, and AST save/cleanup roundtrip
	var pmZero config.Config
	if !pmZero.Audit.ProfileMerge.IsEnabled() ||
		pmZero.Audit.ProfileMerge.EffectiveAutoThreshold() != config.DefaultProfileMergeThreshold ||
		config.DefaultProfileMergeThreshold != 88 ||
		!pmZero.Audit.ProfileMerge.IsPolicyFollowEnabled() ||
		pmZero.Audit.ProfileMerge.EffectivePolicyThreshold() != config.DefaultProfilePolicyThreshold ||
		config.DefaultProfilePolicyThreshold != 90 ||
		!pmZero.Audit.ProfileMerge.IsEmpty() {
		t.Fatal("ProfileMerge default values mismatch")
	}
	pmLow := config.AuditProfileMergeConfig{AutoThreshold: 40, PolicyThreshold: 40}
	pmHigh := config.AuditProfileMergeConfig{AutoThreshold: 120, PolicyThreshold: 120}
	if pmLow.EffectiveAutoThreshold() != config.MinProfileMergeThreshold ||
		pmHigh.EffectiveAutoThreshold() != config.MaxProfileMergeThreshold ||
		pmLow.EffectivePolicyThreshold() != config.MinProfilePolicyThreshold ||
		pmHigh.EffectivePolicyThreshold() != config.MaxProfilePolicyThreshold {
		t.Fatal("ProfileMerge clamping failed")
	}
	pmZero.Audit.ProfileMerge.SetEnabled(false)
	pmZero.Audit.ProfileMerge.AutoThreshold = 93
	pmZero.Audit.ProfileMerge.SetPolicyFollow(false)
	pmZero.Audit.ProfileMerge.PolicyThreshold = 94
	pmClone := pmZero.Clone()
	pmClone.Audit.ProfileMerge.SetEnabled(true)
	pmClone.Audit.ProfileMerge.SetPolicyFollow(true)
	if pmZero.Audit.ProfileMerge.IsEnabled() || !pmClone.Audit.ProfileMerge.IsEnabled() ||
		pmZero.Audit.ProfileMerge.IsPolicyFollowEnabled() || !pmClone.Audit.ProfileMerge.IsPolicyFollowEnabled() ||
		pmZero.Audit.ProfileMerge.IsEmpty() {
		t.Fatal("ProfileMerge Clone failed")
	}
	pmPath := filepath.Join(t.TempDir(), "pm-rt.yaml")
	pmSaved := saveAndReload0600(t, pmPath, &pmZero)
	if pmSaved.Audit.ProfileMerge.IsEnabled() || pmSaved.Audit.ProfileMerge.EffectiveAutoThreshold() != 93 ||
		pmSaved.Audit.ProfileMerge.IsPolicyFollowEnabled() || pmSaved.Audit.ProfileMerge.EffectivePolicyThreshold() != 94 ||
		!strings.Contains(readFileStr(t, pmPath), "profile_merge:") {
		t.Fatal("Save/Load lost Audit.ProfileMerge")
	}
	// Resetting PolicyFollow back to true while keeping AutoThreshold=93 must prune stale policy_follow: false from YAML
	pmSaved.Audit.ProfileMerge.SetPolicyFollow(true)
	pmReEnabled := saveAndReload0600(t, pmPath, pmSaved)
	if !pmReEnabled.Audit.ProfileMerge.IsPolicyFollowEnabled() || strings.Contains(readFileStr(t, pmPath), "policy_follow: false") {
		t.Fatal("resetting policy_follow=true left stale policy_follow: false in YAML")
	}
	pmSaved.Audit.ProfileMerge = config.AuditProfileMergeConfig{}
	pmCleared := saveAndReload0600(t, pmPath, pmSaved)
	if !pmCleared.Audit.ProfileMerge.IsEmpty() || strings.Contains(readFileStr(t, pmPath), "\n  profile_merge:") {
		t.Fatal("cleared profile_merge survived")
	}
}
