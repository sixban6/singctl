// 文件职责：覆盖三引擎 ClientDNSConfig、DNSBypassGuardConfig（L1~L4 与源 IP 豁免）及 HomeDomainConfig（后缀/别名规范化、Managed Rewrites、昵称反查、Clone 与 AST 保存）测试。
package config_test

import (
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/constant"
)

func TestClientDNSConfig_AllRulesCloneSaveAndRace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"", true}, {"   ", true}, {constant.DNSEngineAuto, true}, {constant.DNSEngineSmartDNS, true}, {constant.DNSEngineAdGuard, true},
		{"SmartDNS", true}, {"  ADGUARD ", true}, {"singbox", false}, {"  SINGBOX ", false}, {"bind9", false}, {"dnsmasq", false}, {"singbox;rm -rf /", false},
	} {
		if config.IsValidDNSEngine(tc.raw) != tc.want {
			t.Errorf("IsValidDNSEngine(%q) != %v", tc.raw, tc.want)
		}
	}
	var nilCfg *config.ClientDNSConfig
	if nilCfg.GetEngine() != constant.DNSEngineAuto || nilCfg.GetUpstreamMode() != config.DNSUpstreamModeFastestIP || nilCfg.IsAdblockPaused(time.Now()) {
		t.Fatal("nil ClientDNSConfig defaults mismatch")
	}
	nilCfg.SetEngine(constant.DNSEngineSmartDNS)

	var d config.ClientDNSConfig
	for _, tc := range []struct{ set, want string }{{"  SmartDNS ", constant.DNSEngineSmartDNS}, {"invalid", constant.DNSEngineAuto}, {"singbox", constant.DNSEngineAuto}} {
		d.SetEngine(tc.set)
		if d.GetEngine() != tc.want {
			t.Fatalf("SetEngine(%q)=%q", tc.set, d.GetEngine())
		}
	}
	for _, tc := range []struct{ raw, want string }{
		{"", config.DNSUpstreamModeFastestIP}, {"fastest_ip", config.DNSUpstreamModeFastestIP},
		{" PARALLEL ", config.DNSUpstreamModeParallel}, {"load_balance", config.DNSUpstreamModeLoadBalance}, {"unknown", config.DNSUpstreamModeFastestIP},
	} {
		d.UpstreamMode = tc.raw
		if d.GetUpstreamMode() != tc.want {
			t.Fatalf("GetUpstreamMode(%q)=%q", tc.raw, d.GetUpstreamMode())
		}
	}
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		until int64
		want  bool
	}{{0, false}, {-1, true}, {-999, true}, {now.Unix() - 1, false}, {now.Unix(), false}, {now.Unix() + 60, true}} {
		d.AdblockDisabledUntil = tc.until
		if d.IsAdblockPaused(now) != tc.want {
			t.Fatalf("IsAdblockPaused(%d)", tc.until)
		}
	}

	cfg, cfgPath := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://sub.example.com/1\"\ndns:\n  enabled: true\n  engine:\"singbox\"\n  dns_port: \"5353\"\n  web_port: 3000\n  username: \"root\"\n  password: \"TestPassword1234\"\n  upstreams:\n    - \"https://223.5.5.5/dns-query\"\n    - \"tls://223.6.6.6:853\"\n    - \"https://223.5.5.5/dns-query\"\n  upstream_mode:\"parallel\"\n  whitelist:\n    - \"ok.example.com\"\n    - \"  sub.example.com \"\n  rewrites:\n    - domain:\"nas.example.com\"\n      answer:\"192.0.2.10\"\n    - domain: \"*.lab.example.com\"\n      answer: \"2001:db8::10\"\n  block_aaaa:true\n  adblock_disabled_until:\"1893456000\"\n  disabled_ad_rule_sets: [\"geosite-ad2\", \"block-builtin-pcdn\"]\n  smartdns_filters: [\"https://example.com/anti-ad.conf\"]\n")
	if cfg.DNS.GetEngine() != constant.DNSEngineAuto || cfg.DNS.GetUpstreamMode() != config.DNSUpstreamModeParallel ||
		!slices.Equal(cfg.DNS.Upstreams, []string{"https://223.5.5.5/dns-query", "tls://223.6.6.6:853"}) ||
		!slices.Equal(cfg.DNS.Whitelist, []string{"ok.example.com", "sub.example.com"}) ||
		!slices.Equal(cfg.DNS.Rewrites, []config.DNSRewriteRule{{Domain: "nas.example.com", Answer: "192.0.2.10"}, {Domain: "*.lab.example.com", Answer: "2001:db8::10"}}) ||
		!cfg.DNS.BlockAAAA || cfg.DNS.AdblockDisabledUntil != 1893456000 ||
		!slices.Equal(cfg.DNS.DisabledAdRuleSets, []string{"geosite-ad2", "block-builtin-pcdn"}) ||
		!slices.Equal(cfg.DNS.SmartDNSFilters, []string{"https://example.com/anti-ad.conf"}) {
		t.Fatalf("loaded DNS: %+v", cfg.DNS)
	}
	cl := cfg.Clone()
	cl.DNS.Upstreams[0], cl.DNS.Whitelist[0], cl.DNS.Rewrites[0].Answer, cl.DNS.DisabledAdRuleSets[0], cl.DNS.SmartDNSFilters[0] = "x", "y", "z", "a", "b"
	if cfg.DNS.Upstreams[0] != "https://223.5.5.5/dns-query" || cfg.DNS.Whitelist[0] != "ok.example.com" || cfg.DNS.Rewrites[0].Answer != "192.0.2.10" {
		t.Fatal("Clone mutated DNS slices")
	}
	cfg.DNS.Upstreams, cfg.DNS.Whitelist, cfg.DNS.Rewrites, cfg.DNS.DisabledAdRuleSets, cfg.DNS.SmartDNSFilters = nil, nil, nil, nil, nil
	cfg.DNS.BlockAAAA, cfg.DNS.AdblockDisabledUntil, cfg.DNS.Engine, cfg.DNS.UpstreamMode = false, 0, "", ""
	reloaded := saveAndReload0600(t, cfgPath, cfg)
	if reloaded.DNS.GetEngine() != constant.DNSEngineAuto || len(reloaded.DNS.Upstreams) != 0 || len(reloaded.DNS.Rewrites) != 0 || reloaded.DNS.BlockAAAA || reloaded.DNS.AdblockDisabledUntil != 0 {
		t.Fatalf("cleared DNS survived: %+v", reloaded.DNS)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			cp := reloaded.Clone()
			cp.DNS.SetEngine(constant.DNSEngineSmartDNS)
			_ = cp.DNS.GetEngine()
			_ = cp.DNS.GetUpstreamMode()
			_ = cp.DNS.IsAdblockPaused(time.Now())
		})
	}
	wg.Wait()
}

func TestDNSBypassGuard_And_HomeDomain(t *testing.T) {
	t.Parallel()
	var zero config.DNSBypassGuardConfig
	if !zero.IsEnabled() || !zero.LayerDoTDoQ() || !zero.LayerPublicDoH() || !zero.LayerSDKHTTPDNS() || zero.LayerAppHTTPDNS() || zero.IsAppGroupEnabled("wechat") {
		t.Fatal("BypassGuard defaults mismatch")
	}
	for _, id := range []string{"bilibili", "bytedance", "jd", "netease", "meituan", "ctrip", "oem"} {
		if !zero.IsAppGroupEnabled(id) {
			t.Fatalf("group %q default disabled", id)
		}
	}
	if got, err := config.NormalizeExemptSourceIPs([]string{"192.0.2.10", "192.0.2.10/32", "198.51.100.0/24", "2001:db8::5"}); err != nil || !slices.Equal(got, []string{"192.0.2.10/32", "198.51.100.0/24", "2001:db8::5/128"}) {
		t.Fatalf("NormalizeExemptSourceIPs: %v %v", got, err)
	}
	if got, err := config.NormalizeExemptSourceIPs(nil); err != nil || got != nil {
		t.Fatalf("nil exempt IPs: %v %v", got, err)
	}
	for _, bad := range [][]string{{"127.0.0.1"}, {"::1"}, {"0.0.0.0/0"}, {"::/0"}, {"not-an-ip"}, {"192.0.2.1; rm -rf /"}, {"192.0.2.1\n192.0.2.2"}, {"192.0.2.1/33"}} {
		if _, err := config.NormalizeExemptSourceIPs(bad); err == nil {
			t.Errorf("invalid %v allowed", bad)
		}
	}

	orig := &config.Config{DNS: config.ClientDNSConfig{BypassGuard: config.DNSBypassGuardConfig{
		Enabled: boolPtr(true), Layers: config.DNSBypassGuardLayers{DoTDoQ: boolPtr(false), PublicDoH: boolPtr(true), SDKHTTPDNS: boolPtr(true), AppHTTPDNS: boolPtr(true)},
		AppGroups: map[string]bool{"wechat": true, "bilibili": false}, ExemptSourceIPs: []string{"192.0.2.50/32"},
	}}}
	_, p := loadFromYAML(t, "subs: []\n")
	rel := saveAndReload0600(t, p, orig)
	bg := rel.DNS.BypassGuard
	if !bg.IsEnabled() || bg.LayerDoTDoQ() || !bg.LayerAppHTTPDNS() || !bg.IsAppGroupEnabled("wechat") || bg.IsAppGroupEnabled("bilibili") || !bg.IsAppGroupEnabled("jd") || !slices.Equal(bg.ExemptSourceIPs, []string{"192.0.2.50/32"}) {
		t.Fatalf("reloaded BypassGuard: %+v", bg)
	}
	cl := rel.Clone()
	*cl.DNS.BypassGuard.Layers.DoTDoQ, cl.DNS.BypassGuard.AppGroups["wechat"], cl.DNS.BypassGuard.ExemptSourceIPs[0] = true, false, "198.51.100.99/32"
	if rel.DNS.BypassGuard.LayerDoTDoQ() || !rel.DNS.BypassGuard.IsAppGroupEnabled("wechat") || rel.DNS.BypassGuard.ExemptSourceIPs[0] != "192.0.2.50/32" {
		t.Fatal("Clone leaked BypassGuard")
	}

	for _, tc := range []struct {
		raw, want string
		err       bool
	}{
		{"", "home", false}, {"  .HOME. ", "home", false}, {"home.arpa", "home.arpa", false}, {"lan", "lan", false}, {"internal", "internal", false}, {"home.lan", "home.lan", false},
		{"local", "", true}, {"my.local", "", true}, {"localhost", "", true}, {"com", "", true}, {"cn", "", true}, {"net", "", true}, {"org", "", true}, {"bad space", "", true}, {"bad;rm", "", true}, {"-bad", "", true}, {"a.b.c", "", true},
	} {
		if g, e := config.NormalizeHomeDomainSuffix(tc.raw); (e != nil) != tc.err || (!tc.err && g != tc.want) {
			t.Fatalf("NormalizeHomeDomainSuffix(%q)=(%q,%v)", tc.raw, g, e)
		}
	}
	for _, tc := range []struct {
		raw, want string
		err       bool
	}{
		{"ax3000t", "ax3000t", false}, {" N60-Pro ", "n60-pro", false}, {"nas", "nas", false}, {"a", "a", false},
		{"", "", true}, {"localhost", "", true}, {"wpad", "", true}, {"bad.dot", "", true}, {"-leading", "", true}, {"trailing-", "", true}, {"bad_under", "", true}, {"中文", "", true}, {strings.Repeat("a", 64), "", true},
	} {
		if g, e := config.NormalizeDeviceAlias(tc.raw); (e != nil) != tc.err || (!tc.err && g != tc.want) {
			t.Fatalf("NormalizeDeviceAlias(%q)=(%q,%v)", tc.raw, g, e)
		}
	}
	for _, tc := range []struct{ raw, want string }{{"Xiaomi_AX3000T", "xiaomi-ax3000t"}, {"  My--NAS.local  ", "my-nas"}, {"iPhone (15 Pro)", "iphone-15-pro"}, {"中文设备", ""}, {"localhost", ""}} {
		if g := config.SanitizeSuggestedAlias(tc.raw); g != tc.want {
			t.Fatalf("SanitizeSuggestedAlias(%q)=%q", tc.raw, g)
		}
	}

	hd := config.HomeDomainConfig{Suffix: "home", Devices: []config.HomeDomainDevice{
		{Alias: "nas", DisplayName: "家庭NAS", IP: "192.0.2.10", MAC: "AA:BB:CC:DD:EE:01", Source: "lan", Wildcard: true, Services: []config.HomeDomainService{{Label: "DSM", Scheme: "http", Port: 5000}}},
		{Alias: "ax3000t", DisplayName: "书房路由", IP: "100.64.0.22", Source: "tailscale", Services: []config.HomeDomainService{{Label: "WebUI", Scheme: "http", Port: 8090}}},
	}}
	if err := hd.Validate(); err != nil || !hd.IsEnabled() || !hd.IsTailscaleDNSEnabled() || !hd.IsFollowDHCPEnabled() {
		t.Fatalf("HomeDomain Validate: %v", err)
	}
	if !reflect.DeepEqual(hd.BuildManagedRewrites(), []config.DNSRewriteRule{{Domain: "ax3000t.home", Answer: "100.64.0.22"}, {Domain: "nas.home", Answer: "192.0.2.10"}, {Domain: "*.nas.home", Answer: "192.0.2.10"}}) {
		t.Fatal("BuildManagedRewrites mismatch")
	}
	if l, f, ok := hd.LookupFriendlyName("198.51.100.99", "aa:bb:cc:dd:ee:01"); !ok || l != "家庭NAS" || f != "nas.home" {
		t.Fatalf("LookupFriendlyName MAC: %q %q %v", l, f, ok)
	}
	if l, f, ok := hd.LookupFriendlyName("100.64.0.22", ""); !ok || l != "书房路由" || f != "ax3000t.home" {
		t.Fatalf("LookupFriendlyName IP: %q %q %v", l, f, ok)
	}
	dis := hd.Clone()
	dis.SetEnabled(false)
	dup := hd.Clone()
	dup.Devices = append(dup.Devices, config.HomeDomainDevice{Alias: "NAS", IP: "192.0.2.11"})
	badIP := hd.Clone()
	badIP.Devices[0].IP = "not-an-ip"
	if len(dis.BuildManagedRewrites()) != 0 || dup.Validate() == nil || badIP.Validate() == nil {
		t.Fatal("HomeDomain disabled/dup/badIP invariant failed")
	}

	loaded, _ := loadFromYAML(t, "home_domain:\n  suffix:\"home\"\n  tailscale_dns:true\n  follow_dhcp:true\n  devices:\n    - alias:\"nas\"\n      display_name:\"家庭NAS\"\n      ip:\"192.0.2.10\"\n      mac:\"aa:bb:cc:dd:ee:01\"\n      wildcard:true\n      services:\n        - label:\"DSM\"\n          scheme:\"http\"\n          port:5000\n")
	hl := loaded.Clone()
	hl.HomeDomain.Devices[0].Alias, hl.HomeDomain.Devices[0].Services[0].Port = "mutated", 9999
	if loaded.HomeDomain.EffectiveSuffix() != "home" || loaded.HomeDomain.Devices[0].Alias != "nas" || loaded.HomeDomain.Devices[0].Services[0].Port != 5000 {
		t.Fatal("HomeDomain Clone failed")
	}
}
