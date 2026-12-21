// 文件职责：覆盖 AdGuard Home 配置文件生成与 AST 无损同步、加密上游校验与探测、低内存护栏、Control API 与本地 DNS 探活边界测试。
package adguard_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"singctl/internal/adguard"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/testkit"
)

func newTestAGHManager(t *testing.T, cfg *config.Config, singctlYAML, aghYAMLContent string) (*adguard.Manager, string, string) {
	t.Helper()
	dir := t.TempDir()
	fakeBin, aghYAML := filepath.Join(dir, "AdGuardHome"), filepath.Join(dir, "AdGuardHome.yaml")
	testkit.AssertNoErr(t, os.WriteFile(fakeBin, []byte("#!/bin/sh\necho 'AdGuard Home, version v0.107.80'\n"), 0755))
	if aghYAMLContent != "" {
		testkit.WriteFile0600(t, aghYAML, []byte(aghYAMLContent))
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	mgr := adguard.NewManager(cfg, singctlYAML)
	mgr.SetPathsForTest(fakeBin, aghYAML)
	mgr.SetInstallHooksForTest(adguard.InstallHooks{
		IsRunning:    func() bool { return false },
		Stop:         func() error { return nil },
		StartService: func() error { return nil },
		WaitDNSReady: func(time.Duration) error { return nil },
	})
	return mgr, fakeBin, aghYAML
}

func TestConfigGen_InitialAndHardeningSync(t *testing.T) {
	t.Parallel()
	hash, err := config.HashPassword("TestPass123456")
	testkit.AssertNoErr(t, err)

	for _, tc := range []struct {
		name, wantInterval, wantUser, wantAddr string
		params                                 adguard.ConfigParams
		wantErr, wantFileLog                   bool
		wantPort, wantDNSPort                  int
		wantRules                              []string
	}{
		{name: "reject_empty", wantErr: true},
		{name: "reject_plaintext", params: adguard.ConfigParams{PasswordHash: "not-bcrypt"}, wantErr: true},
		{
			name: "openwrt_defaults_and_0000_bind_guard", wantInterval: "24h", wantUser: "root", wantPort: 3000, wantDNSPort: 5353,
			params: adguard.ConfigParams{
				LANIP: "0.0.0.0", WebPort: -1, DNSPort: 70000, Username: "   ", PasswordHash: hash, IsOpenWrt: true,
				SubURLs: []string{"https://sub1.example.com/api?token=abc", "https://SUB1.example.com/dup", "https://198.51.100.10/ip-only", "http://localhost:3001/local", "   ", "://broken-url"},
			},
			wantRules: []string{"@@||sub1.example.com^$important"},
		},
		{
			name: "standard_linux_custom_ports_and_user", wantInterval: "72h", wantUser: "admin_user", wantFileLog: true, wantPort: 3080, wantDNSPort: 5354, wantAddr: "10.0.0.2:3080",
			params: adguard.ConfigParams{LANIP: "10.0.0.2", WebPort: 3080, DNSPort: 5354, Username: "admin_user", PasswordHash: hash},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := adguard.BuildInitialConfigYAML(tc.params)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			testkit.AssertNoErr(t, err)
			if tc.params.LANIP == "0.0.0.0" && strings.Contains(string(out), "0.0.0.0:3000") {
				t.Fatalf("bound Web UI to 0.0.0.0:\n%s", out)
			}
			var parsed struct {
				SchemaVersion int                               `yaml:"schema_version"`
				HTTP          struct{ Address string }          `yaml:"http"`
				Users         []struct{ Name, Password string } `yaml:"users"`
				DNS           struct {
					BindHosts         []string `yaml:"bind_hosts"`
					Port, Ratelimit   int
					UsePrivatePTR     bool `yaml:"use_private_ptr_resolvers"`
					UseHTTP3Upstreams bool `yaml:"use_http3_upstreams"`
					CacheOptimistic   bool `yaml:"cache_optimistic"`
					EDNSClientSubnet  struct{ Enabled bool } `yaml:"edns_client_subnet"`
				} `yaml:"dns"`
				QueryLog struct {
					Interval       string
					FileEnabled    bool     `yaml:"file_enabled"`
					IgnoredEnabled bool     `yaml:"ignored_enabled"`
					Ignored        []string `yaml:"ignored"`
				} `yaml:"querylog"`
				Statistics struct {
					IgnoredEnabled bool     `yaml:"ignored_enabled"`
					Ignored        []string `yaml:"ignored"`
				} `yaml:"statistics"`
				UserRules []string `yaml:"user_rules"`
			}
			testkit.AssertNoErr(t, yaml.Unmarshal(out, &parsed))
			if parsed.SchemaVersion != 29 || (tc.wantAddr != "" && parsed.HTTP.Address != tc.wantAddr) ||
				len(parsed.Users) != 1 || parsed.Users[0].Name != tc.wantUser || parsed.Users[0].Password != hash ||
				!slices.Equal(parsed.DNS.BindHosts, []string{"127.0.0.1"}) || parsed.DNS.Port != tc.wantDNSPort ||
				parsed.DNS.Ratelimit != 0 || parsed.DNS.UsePrivatePTR || parsed.DNS.UseHTTP3Upstreams ||
				!parsed.DNS.CacheOptimistic || !parsed.DNS.EDNSClientSubnet.Enabled ||
				parsed.QueryLog.Interval != tc.wantInterval || parsed.QueryLog.FileEnabled != tc.wantFileLog ||
				!parsed.QueryLog.IgnoredEnabled || !slices.Contains(parsed.QueryLog.Ignored, "localhost") ||
				!parsed.Statistics.IgnoredEnabled || !slices.Contains(parsed.Statistics.Ignored, "localhost") ||
				!slices.Equal(parsed.UserRules, tc.wantRules) {
				t.Fatalf("unexpected parsed YAML: %+v", parsed)
			}
		})
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			raw, bErr := adguard.BuildInitialConfigYAML(adguard.ConfigParams{LANIP: "192.168.1.1", WebPort: 3000 + i, DNSPort: 5353, Username: "root", PasswordHash: hash, IsOpenWrt: i%2 == 0})
			if bErr != nil || !strings.Contains(string(raw), strconv.Itoa(3000+i)) {
				t.Errorf("concurrent BuildInitialConfigYAML: %v", bErr)
			}
		})
	}
	wg.Wait()

	aghYAML := filepath.Join(t.TempDir(), "AdGuardHome.yaml")
	legacy := "http:\n  address: 192.168.180.1:3000\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: 5353\n  use_private_ptr_resolvers: true\n" +
		"querylog:\n  enabled: true\n  ignored_enabled: false\n  ignored:\n    - custom.lan\nstatistics:\n  enabled: true\n  ignored_enabled: false\n  ignored: []\nschema_version: 29\n"
	testkit.WriteFile0600(t, aghYAML, []byte(legacy))
	if !adguard.NeedsHardeningSync(aghYAML) {
		t.Fatal("expected NeedsHardeningSync=true")
	}
	if changed, err := adguard.SyncExistingConfig(aghYAML, adguard.SyncOptions{LANIP: "192.168.180.1", WebPort: 3000, DNSPort: 5353}); err != nil || !changed || adguard.NeedsHardeningSync(aghYAML) {
		t.Fatalf("SyncExistingConfig = (%v, %v)", changed, err)
	}
	healed, _ := os.ReadFile(aghYAML)
	var parsedHealed struct {
		DNS        struct{ UsePrivatePTR bool `yaml:"use_private_ptr_resolvers"` }
		QueryLog   struct{ Ignored []string; IgnoredEnabled bool `yaml:"ignored_enabled"` } `yaml:"querylog"`
		Statistics struct{ Ignored []string; IgnoredEnabled bool `yaml:"ignored_enabled"` } `yaml:"statistics"`
	}
	testkit.AssertNoErr(t, yaml.Unmarshal(healed, &parsedHealed))
	if parsedHealed.DNS.UsePrivatePTR || !parsedHealed.QueryLog.IgnoredEnabled || !slices.Contains(parsedHealed.QueryLog.Ignored, "custom.lan") ||
		!slices.Contains(parsedHealed.QueryLog.Ignored, "localhost") || !parsedHealed.Statistics.IgnoredEnabled || !slices.Contains(parsedHealed.Statistics.Ignored, "localhost") {
		t.Fatalf("healed YAML:\n%s", healed)
	}
	testkit.AssertNoErr(t, adguard.WriteConfigAtomically(aghYAML, healed))
	if ch2, err := adguard.SyncExistingConfig(aghYAML, adguard.SyncOptions{LANIP: "192.168.180.1", WebPort: 3000, DNSPort: 5353}); err != nil || ch2 {
		t.Fatalf("idempotent SyncExistingConfig = (%v, %v)", ch2, err)
	}
}

func TestControlAPI_BlocklistWhitelistRewritesAndOverview(t *testing.T) {
	t.Parallel()
	if _, err := adguard.ValidateFilterURL("HTTPS://example.com/filter.txt"); err != nil {
		t.Fatalf("uppercase HTTPS failed: %v", err)
	}
	for _, bad := range []string{"http://:8080/filter.txt", "ftp://example.com/filter.txt"} {
		if _, err := adguard.ValidateFilterURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	var mu sync.Mutex
	userRules := []string{"@@||sub.example.com^$important", "@@||allow.example.com^$important"}
	filters := []map[string]any{{"id": 1, "enabled": true, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", "name": "Base", "rules_count": 50000}}
	rewrites, protFallback404 := []adguard.RewriteEntry{{Domain: "router.lan", Answer: "192.168.1.1"}}, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "root" || p != "TestPass123456" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock(); defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v0.107.55", "running": true, "protection_enabled": true})
		case "/control/stats":
			_ = json.NewEncoder(w).Encode(map[string]any{"num_dns_queries": 1000, "num_blocked_filtering": 250, "avg_processing_time": 0.012, "top_blocked_domains": []map[string]int64{{"ads.example.com": 80}}, "top_queried_domains": []map[string]int64{{"www.example.com": 300}}})
		case "/control/filtering/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true, "filters": filters, "user_rules": userRules})
		case "/control/filtering/set_rules":
			var body struct{ Rules []string `json:"rules"` }
			_ = json.NewDecoder(r.Body).Decode(&body)
			userRules = body.Rules
		case "/control/filtering/add_url":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			filters = append(filters, map[string]any{"id": 2, "enabled": true, "url": body["url"], "name": body["name"], "rules_count": 1200})
		case "/control/filtering/set_url", "/control/filtering/remove_url", "/control/filtering/refresh", "/control/cache_clear", "/control/dns_config", "/control/rewrite/delete":
		case "/control/protection":
			if protFallback404 {
				http.Error(w, "not found", http.StatusNotFound)
			}
		case "/control/rewrite/list":
			_ = json.NewEncoder(w).Encode(rewrites)
		case "/control/rewrite/add":
			var entry adguard.RewriteEntry
			_ = json.NewDecoder(r.Body).Decode(&entry)
			rewrites = append(rewrites, entry)
		case "/control/dns_info":
			_ = json.NewEncoder(w).Encode(map[string]any{"upstream_dns": []string{"https://223.5.5.5/dns-query"}, "upstream_mode": "parallel"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	hash, _ := config.HashPassword("TestPass123456")
	initYAML, err := adguard.BuildInitialConfigYAML(adguard.ConfigParams{LANIP: "127.0.0.1", WebPort: 3000, DNSPort: 5353, Username: "root", PasswordHash: hash, IsOpenWrt: true, DisablePrivatePTR: true, SubURLs: []string{"https://sub.example.com/api/v1/subscribe?token=test"}})
	testkit.AssertNoErr(t, err)
	cfg := &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://sub.example.com/s"}}, DNS: config.ClientDNSConfig{Username: "root", Password: "TestPass123456"}}
	mgr, _, aghYAML := newTestAGHManager(t, cfg, filepath.Join(t.TempDir(), "singctl.yaml"), string(initYAML))

	ctx := t.Context()
	if applied, mode, err := mgr.SyncBlockRules(ctx, []config.BlockRule{{Target: "tracker.example.com"}, {Target: "198.51.100.7/32", SourceIP: "192.168.1.50"}, {Target: "ruleset:ads"}}); err != nil || !applied || mode != "yaml_file" {
		t.Fatalf("offline SyncBlockRules = (%v, %q, %v)", applied, mode, err)
	}
	testkit.AssertNoErr(t, mgr.SetDomainWhitelist(ctx, "allow.example.com", true))

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	webPort, _ := strconv.Atoi(portStr)
	cfg.DNS.WebPort = webPort
	disablePTR := false
	if ch, err := adguard.SyncExistingConfig(aghYAML, adguard.SyncOptions{LANIP: host, WebPort: webPort, DNSPort: 5353, DisablePrivatePTR: &disablePTR}); err != nil || !ch {
		t.Fatalf("SyncExistingConfig = (%v, %v)", ch, err)
	}
	if applied, mode, err := mgr.SyncBlockRules(ctx, []config.BlockRule{{Target: "hotblock.example.com"}}); err != nil || !applied || mode != "hot_api" {
		t.Fatalf("hot SyncBlockRules = (%v, %q, %v)", applied, mode, err)
	}
	if snap := mgr.Overview(ctx, true); !snap.Installed || !snap.WebHealthy || snap.Stats.NumDNSQueries != 1000 || snap.Stats.BlockedPercent != 25.0 {
		t.Fatalf("Overview: %+v", snap)
	}
	testkit.AssertNoErr(t, mgr.SetProtection(ctx, false, 15))
	mu.Lock(); protFallback404 = false; mu.Unlock()
	testkit.AssertNoErr(t, mgr.SetProtection(ctx, true, 0))
	testkit.AssertNoErr(t, mgr.ClearCache(ctx))
	testkit.AssertNoErr(t, mgr.SetDomainWhitelist(ctx, "cdn.example.com", true))
	testkit.AssertNoErr(t, mgr.SetDomainWhitelist(ctx, "cdn.example.com", false))
	testkit.AssertNoErr(t, mgr.SyncSubscriptionWhitelist(ctx, []string{"https://sub2.example.com/feed"}))
	testkit.AssertNoErr(t, mgr.AddRewrite(ctx, "nas.lan", "192.168.1.20"))
	if mgr.AddRewrite(ctx, "bad domain!", "192.168.1.20") == nil {
		t.Fatal("expected AddRewrite reject invalid domain")
	}
	testkit.AssertNoErr(t, mgr.DeleteRewrite(ctx, "nas.lan", "192.168.1.20"))
	testkit.AssertNoErr(t, mgr.SetFilterState(ctx, "https://anti-ad.net/easylist.txt", "", true))
	testkit.AssertNoErr(t, mgr.SetFilterState(ctx, "https://anti-ad.net/easylist.txt", "Anti-AD", false))
	testkit.AssertNoErr(t, mgr.RefreshFilters(ctx))
	testkit.AssertNoErr(t, mgr.RemoveFilter(ctx, "https://anti-ad.net/easylist.txt"))

	mgr2, _, aghYAML2 := newTestAGHManager(t, &config.Config{
		DNS:         config.ClientDNSConfig{Whitelist: []string{"user-allow.example.com"}},
		CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "dl.weshineapp.com"}}},
	}, "", "schema_version: 29\nhttp:\n  address: 127.0.0.1:1\nuser_rules:\n  - \"@@||existing.example.com^$important\"\n")
	testkit.AssertNoErr(t, mgr2.SyncSubscriptionWhitelist(ctx, []string{"https://sub.example.com/feed"}))
	raw2, _ := os.ReadFile(aghYAML2)
	for _, want := range []string{"@@||existing.example.com^$important", "@@||sub.example.com^$important", "@@||user-allow.example.com^$important", "@@||wxaintpcos.wxqcloud.qq.com.cn^$important", "@@||dns.weixin.qq.com.cn^$important"} {
		if !strings.Contains(string(raw2), want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(string(raw2), "dl.weshineapp.com") {
		t.Fatal("blocked domain whitelisted")
	}
}

func TestLowMemoryGuardrailAndServiceEnv(t *testing.T) {
	t.Parallel()
	const mib uint64 = 1024 * 1024
	for _, totalRAM := range []uint64{128 * mib, 224 * mib, 256 * mib, 288 * mib} {
		mgr, _, aghYAML := newTestAGHManager(t, nil, filepath.Join(t.TempDir(), "singctl.yaml"), "")
		mgr.SetReadMemTotalForTest(func() uint64 { return totalRAM })
		if st, err := mgr.Install(adguard.InstallOptions{NonInteractive: true}); err == nil || st != nil ||
			!strings.Contains(err.Error(), "AdGuard Home") || !strings.Contains(err.Error(), "OOM") || !strings.Contains(err.Error(), "sing-box 纯 IP DoH + geosite-ad1") {
			t.Fatalf("ram=%d: %+v %v", totalRAM, st, err)
		}
		if _, err := os.Stat(aghYAML); !os.IsNotExist(err) {
			t.Fatalf("ram=%d wrote file", totalRAM)
		}
	}
	for _, mem := range []sysinfo.MemInfo{{TotalBytes: 491040 * 1024, AvailableBytes: 210260 * 1024}, {TotalBytes: 512 * mib, AvailableBytes: 256 * mib}} {
		mgr, _, _ := newTestAGHManager(t, nil, filepath.Join(t.TempDir(), "singctl.yaml"), "")
		mgr.SetReadMemInfoForTest(func() sysinfo.MemInfo { return mem })
		if _, err := mgr.Install(adguard.InstallOptions{NonInteractive: true}); err == nil || !strings.Contains(err.Error(), "sing-box 纯 IP DoH + geosite-ad1") {
			t.Fatalf("mem=%+v: %v", mem, err)
		}
	}
	for _, tc := range []struct {
		mem   sysinfo.MemInfo
		force bool
	}{{sysinfo.MemInfo{TotalBytes: 224 * mib, AvailableBytes: 120 * mib}, true}, {sysinfo.MemInfo{}, false}, {sysinfo.MemInfo{TotalBytes: 288*mib + 1, AvailableBytes: 256*mib + 1}, false}} {
		dir := t.TempDir()
		fakeBin := filepath.Join(dir, "AdGuardHome")
		testkit.AssertNoErr(t, os.WriteFile(fakeBin, []byte("#!/bin/sh\necho 'synthetic check stop' >&2\nexit 1\n"), 0755))
		mgr := adguard.NewManager(&config.Config{}, filepath.Join(dir, "singctl.yaml"))
		mgr.SetPathsForTest(fakeBin, filepath.Join(dir, "AdGuardHome.yaml"))
		mgr.SetReadMemInfoForTest(func() sysinfo.MemInfo { return tc.mem })
		if _, err := mgr.Install(adguard.InstallOptions{NonInteractive: true, ForceLowMemory: tc.force}); err == nil || !strings.Contains(err.Error(), "配置语法校验失败") {
			t.Fatalf("expected check-config stop for %+v: %v", tc.mem, err)
		}
	}

	mgrRace, _, _ := newTestAGHManager(t, nil, filepath.Join(t.TempDir(), "singctl.yaml"), "")
	mgrRace.SetReadMemTotalForTest(func() uint64 { return 224 * mib })
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { if _, err := mgrRace.Install(adguard.InstallOptions{NonInteractive: true}); err == nil { t.Errorf("expected blocked") } })
	}
	wg.Wait()

	for _, tc := range []struct {
		ram                 uint64
		wantLimit, wantGOGC string
	}{{0, "", ""}, {224 * mib, "96MiB", "30"}, {479 * mib, "128MiB", "50"}, {1024 * mib, "160MiB", ""}, {2048 * mib, "256MiB", ""}, {4096 * mib, "384MiB", ""}} {
		env := adguard.ComputeMemoryEnv(tc.ram)
		if (tc.wantLimit == "" && len(env) != 0) || (tc.wantLimit != "" && (env["GOMEMLIMIT"] != tc.wantLimit || env["GOGC"] != tc.wantGOGC)) {
			t.Fatalf("ComputeMemoryEnv(%d) = %v", tc.ram, env)
		}
	}
	dir := t.TempDir()
	initd, sysUnit := filepath.Join(dir, "AdGuardHome"), filepath.Join(dir, "AdGuardHome.service")
	_ = os.WriteFile(initd, []byte(adguard.BuildOpenWrtInitScript("/usr/bin/AdGuardHome", "/etc/AdGuardHome/AdGuardHome.yaml", "/etc/AdGuardHome")), 0755)
	_ = os.WriteFile(sysUnit, []byte(adguard.BuildSystemdUnit("/usr/bin/AdGuardHome", "/etc/AdGuardHome/AdGuardHome.yaml", "/etc/AdGuardHome")), 0644)
	if ch, svc, err := adguard.EnsureMemoryLimitServiceEnv(initd, filepath.Join(dir, "missing.service"), 2048*mib); err != nil || !ch || svc != "procd" {
		t.Fatalf("procd reconcile = (%v, %q, %v)", ch, svc, err)
	}
	if body, _ := os.ReadFile(initd); !strings.Contains(string(body), "procd_set_param env GOMEMLIMIT=256MiB") || strings.Contains(string(body), "GOGC=") {
		t.Fatalf("patched procd:\n%s", body)
	}
	if ch2, _, err := adguard.EnsureMemoryLimitServiceEnv(initd, filepath.Join(dir, "missing.service"), 2048*mib); err != nil || ch2 {
		t.Fatalf("repeat procd = (%v, %v)", ch2, err)
	}
	if chS, svcS, err := adguard.EnsureMemoryLimitServiceEnv(filepath.Join(dir, "missing"), sysUnit, 4096*mib); err != nil || !chS || svcS != "systemd" {
		t.Fatalf("systemd reconcile = (%v, %q, %v)", chS, svcS, err)
	}
	if sysBody, _ := os.ReadFile(sysUnit); !strings.Contains(string(sysBody), `Environment="GOMEMLIMIT=384MiB"`) {
		t.Fatalf("patched systemd:\n%s", sysBody)
	}
}

func TestUpstreamValidationDescribeAndProbing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, in, wantNorm, wantIP string
		wantErr                    bool
	}{
		{"pure_ip_doh", "https://223.5.5.5/dns-query", "https://223.5.5.5/dns-query", "223.5.5.5", false},
		{"pure_ip_doh_autopath", "https://1.12.12.12", "https://1.12.12.12/dns-query", "1.12.12.12", false},
		{"pure_ip_dot", "tls://223.6.6.6", "tls://223.6.6.6", "223.6.6.6", false},
		{"pure_ip_doq_autoport", "quic://223.5.5.5", "quic://223.5.5.5:853", "223.5.5.5", false},
		{"pure_ip_doq_port", "quic://223.6.6.6:853", "quic://223.6.6.6:853", "223.6.6.6", false},
		{"domain_doq_autoport", "quic://dns.alidns.com", "quic://dns.alidns.com:853", "", false},
		{"pure_ip_h3_autopath", "h3://223.5.5.5", "h3://223.5.5.5/dns-query", "223.5.5.5", false},
		{"alidns_verbatim", "https://dns.alidns.com/dns-query", "https://dns.alidns.com/dns-query", "", false},
		{"dohpub_verbatim", "https://doh.pub/dns-query", "https://doh.pub/dns-query", "", false},
		{"dotpub_verbatim", "tls://dot.pub", "tls://dot.pub", "", false},
		{"domain_dot", "tls://dot.onedns.net", "tls://dot.onedns.net", "", false},
		{"domain_dot_upper_dot", "tls://DOT.OneDNS.NET.:853", "tls://dot.onedns.net:853", "", false},
		{"domain_doh_autopath", "https://doh.onedns.net", "https://doh.onedns.net/dns-query", "", false},
		{"domain_doh_query", "https://dns.example.com/dns-query?profile=clean", "https://dns.example.com/dns-query?profile=clean", "", false},
		{"reject_plain_ip", "223.5.5.5", "", "", true}, {"reject_loopback", "https://127.0.0.1/dns-query", "", "", true},
		{"reject_private", "https://192.168.1.1/dns-query", "", "", true}, {"reject_port53", "tls://223.5.5.5:53", "", "", true},
		{"reject_localhost", "tls://localhost", "", "", true}, {"reject_lan", "tls://router.lan", "", "", true},
		{"reject_local", "https://nas.local/dns-query", "", "", true}, {"reject_home_arpa", "tls://dns.home.arpa", "", "", true},
		{"reject_bad_ip", "tls://999.999.999.999", "", "", true}, {"reject_newline", "tls://dot.onedns.net\nfoo", "", "", true},
		{"reject_semicolon", "tls://dot.onedns.net;id", "", "", true}, {"reject_userinfo", "https://user:pass@dot.onedns.net/dns-query", "", "", true},
		{"reject_fragment", "https://dot.onedns.net/dns-query#frag", "", "", true}, {"reject_http", "http://dot.onedns.net/dns-query", "", "", true},
	} {
		norm, ip, note, err := adguard.NormalizeAndValidateUpstream(tc.in)
		if (err != nil) != tc.wantErr || (!tc.wantErr && (norm != tc.wantNorm || ip != tc.wantIP || note != "")) {
			t.Fatalf("%s: (%q,%q,%q,%v)", tc.name, norm, ip, note, err)
		}
	}
	if _, _, _, err := adguard.NormalizeAndValidateUpstream("dot.pub"); err == nil || !strings.Contains(err.Error(), "tls://dot.pub") || !strings.Contains(err.Error(), "https://dot.pub/dns-query") {
		t.Fatalf("missing scheme guidance: %v", err)
	}
	if !slices.Equal(adguard.DefaultUpstreams(), []string{"quic://223.5.5.5:853", "quic://223.6.6.6:853", "https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query", "https://1.12.12.12/dns-query"}) {
		t.Fatalf("DefaultUpstreams = %v", adguard.DefaultUpstreams())
	}
	doqFound := map[string]bool{"quic://223.5.5.5:853": false, "quic://223.6.6.6:853": false}
	for _, p := range adguard.CuratedUpstreamPresets() {
		if _, ok := doqFound[p.Address]; ok && p.Protocol == "DoQ" {
			if !p.Recommended {
				t.Fatalf("DoQ preset %q Recommended=false", p.Address)
			}
			doqFound[p.Address] = true
		}
		if p.Protocol == "DoT" && p.Recommended {
			t.Fatalf("DoT preset %q Recommended=true", p.Address)
		}
	}
	if !doqFound["quic://223.5.5.5:853"] || !doqFound["quic://223.6.6.6:853"] {
		t.Fatalf("missing DoQ presets: %v", doqFound)
	}

	for _, tc := range [][3]string{
		{"tls://dot.pub", "DoT", "腾讯云 DNSPod"}, {"https://dns.alidns.com/dns-query", "DoH", "阿里云公共 DNS"},
		{"tls://dot.onedns.net", "DoT", "OneDNS"}, {"https://doh-pure.onedns.net/dns-query", "DoH", "OneDNS"},
		{"https://doh.360.cn/dns-query", "DoH", "360"}, {"tls://dns.quad9.net", "DoT", "Quad9"},
		{"https://cloudflare-dns.com/dns-query", "DoH", "Cloudflare"}, {"tls://dns.google", "DoT", "Google"},
		{"quic://dns.example.com", "DoQ", "自定义加密上游"}, {"h3://dns.example.com/dns-query", "DoH3", "自定义加密上游"},
	} {
		if info := adguard.DescribeUpstream(tc[0]); info.Protocol != tc[1] || !strings.Contains(info.Name, tc[2]) {
			t.Fatalf("DescribeUpstream(%q) = %+v", tc[0], info)
		}
	}

	query, txid, err := adguard.BuildDNSQueryPacket("qq.com")
	testkit.AssertNoErr(t, err)
	resp := slices.Concat(txid[:], []byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0}, query[12:],
		[]byte{0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 0x3C, 0x00, 0x02, 0xC0, 0x0C},
		[]byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0x3C, 0x00, 0x04, 203, 0, 113, 8})
	if ip, err := adguard.ParseDNSFirstARecord(resp, txid); err != nil || ip != "203.0.113.8" {
		t.Fatalf("ParseDNSFirstARecord = (%q, %v)", ip, err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	testkit.AssertNoErr(t, err)
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for attempt := 0; ; {
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			attempt++
			if attempt == 1 || n < 12 {
				continue
			}
			r := slices.Clone(buf[:n]); r[2] |= 0x80; _, _ = pc.WriteTo(r, addr)
		}
	}()
	testkit.AssertNoErr(t, adguard.ProbeDNSWithRetry(pc.LocalAddr().String(), 120*time.Millisecond, 2, 10*time.Millisecond))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	testkit.AssertNoErr(t, err)
	unusedAddr := ln.Addr().String(); _ = ln.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer tlsSrv.Close()
	tlsU, _ := url.Parse(tlsSrv.URL)
	for _, tc := range [][2]string{{"quic://" + unusedAddr, "目标端口拒绝连接"}, {"h3://" + tlsU.Host, "TLS 证书"}} {
		if res := adguard.ProbeSingleUpstream(t.Context(), tc[0], "qq.com", 500*time.Millisecond); res.Healthy || strings.Contains(res.Error, "暂不支持直接探测协议") || !strings.Contains(res.Error, tc[1]) {
			t.Fatalf("ProbeSingleUpstream(%q) = %+v", tc[0], res)
		}
	}
}

func TestSetDNSUpstreams_HotAPIDomainFallbackAndQUIC(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	currentUpstream, currentMode := []string{"https://223.5.5.5/dns-query"}, "parallel"
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock(); defer mu.Unlock()
		switch r.URL.Path {
		case "/control/dns_config":
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			if m, ok := gotPayload["upstream_mode"].(string); ok {
				currentMode = m
			}
		case "/control/dns_info":
			_ = json.NewEncoder(w).Encode(map[string]any{"upstream_dns": currentUpstream, "upstream_mode": currentMode})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	cfg := &config.Config{DNS: config.ClientDNSConfig{Username: "root", Password: "secret123"}}
	mgr, _, aghYAML := newTestAGHManager(t, cfg, "", "http:\n  address: "+u.Host+"\ndns:\n  port: 5353\n  upstream_dns:\n    - https://223.5.5.5/dns-query\n  upstream_mode: parallel\n")

	currentUpstream = []string{"https://223.5.5.5/dns-query", "tls://1.12.12.12"}
	infos, mode, _, err := mgr.SetDNSUpstreams(t.Context(), []string{"https://dns.alidns.com/dns-query", "tls://1.12.12.12"}, "fastest_addr", true)
	if err != nil || mode != "fastest_addr" || len(infos) != 2 || infos[0].Address != "https://dns.alidns.com/dns-query" || gotPayload["upstream_mode"] != "fastest_addr" {
		t.Fatalf("SetDNSUpstreams(skipProbe) = (%+v, %q, %v)", infos, mode, err)
	}
	testkit.AssertPerm0600(t, aghYAML)
	if saved, _ := os.ReadFile(aghYAML); !strings.Contains(string(saved), "tls://1.12.12.12") || !strings.Contains(string(saved), "fastest_addr") {
		t.Fatalf("YAML not updated:\n%s", saved)
	}

	mu.Lock(); currentUpstream = []string{"https://223.5.5.5/dns-query"}; mu.Unlock()
	var bypassedIPs []string
	probeHealthy := map[string]bool{"https://223.5.5.5/dns-query": true, "tls://dot.onedns.net": false}
	mgr.SetUpstreamHooksForTest(
		func(_ context.Context, ups []string, _ string, _ time.Duration) []adguard.UpstreamProbeItem {
			out := make([]adguard.UpstreamProbeItem, 0, len(ups))
			for _, a := range ups {
				ok := probeHealthy[strings.ToLower(a)]
				item := adguard.UpstreamProbeItem{Address: a, Healthy: ok}
				if !ok {
					item.Error = "连接被远端重置"
				}
				out = append(out, item)
			}
			return out
		},
		func(_ context.Context, host string) ([]net.IP, error) {
			if host == "dot.onedns.net" {
				return []net.IP{net.ParseIP("198.51.100.44"), net.ParseIP("127.0.0.1"), net.ParseIP("192.168.1.9")}, nil
			}
			return nil, nil
		},
		func(ips []string) { bypassedIPs = slices.Clone(ips) },
	)
	if _, _, _, err := mgr.SetDNSUpstreams(t.Context(), []string{"tls://dot.onedns.net"}, "parallel", false); err == nil {
		t.Fatal("expected domain-only rejected")
	}
	if _, _, _, err := mgr.SetDNSUpstreams(t.Context(), []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}, "parallel", false); err == nil || !strings.Contains(err.Error(), "tls://dot.onedns.net") {
		t.Fatalf("expected unreachable error, got %v", err)
	}
	probeHealthy["tls://dot.onedns.net"] = true
	infos, mode, _, err = mgr.SetDNSUpstreams(t.Context(), []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}, "parallel", false)
	if err != nil || mode != "parallel" || len(infos) != 2 || !slices.Contains(bypassedIPs, "198.51.100.44") || slices.Contains(bypassedIPs, "127.0.0.1") || slices.Contains(bypassedIPs, "192.168.1.9") {
		t.Fatalf("healthy hybrid = (%+v, %v, %v)", infos, bypassedIPs, err)
	}
	mu.Lock(); currentUpstream = []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}; mu.Unlock()
	if _, _, _, err := mgr.SetDNSUpstreams(t.Context(), []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net", "tls://DOT.ONEDNS.NET"}, "parallel", false); err == nil || !strings.Contains(err.Error(), "已在当前列表中") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
	probeHealthy["tls://dot.onedns.net"] = false
	if _, mode, _, err := mgr.SetDNSUpstreams(t.Context(), []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}, "fastest_addr", false); err != nil || mode != "fastest_addr" {
		t.Fatalf("mode switch failed: %q %v", mode, err)
	}

	probeCalls := 0
	mgr.SetUpstreamHooksForTest(func(context.Context, []string, string, time.Duration) []adguard.UpstreamProbeItem { probeCalls++; return nil }, nil, func(ips []string) { bypassedIPs = slices.Clone(ips) })
	if infos, _, notes, err := mgr.SetDNSUpstreams(t.Context(), []string{"quic://223.5.5.5", "h3://223.6.6.6"}, "parallel", false); err != nil || probeCalls != 0 || len(infos) != 2 ||
		infos[0].Address != "quic://223.5.5.5:853" || infos[1].Address != "h3://223.6.6.6/dns-query" || !slices.Contains(bypassedIPs, "223.5.5.5") || !slices.Contains(bypassedIPs, "223.6.6.6") || len(notes) == 0 {
		t.Fatalf("QUIC/H3 failed: %+v %d %v %v %v", infos, probeCalls, bypassedIPs, notes, err)
	}
}

func buildAdGuardMockArchive(t *testing.T, assetName string, binContent []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	if strings.HasSuffix(assetName, ".zip") {
		zw := zip.NewWriter(&buf)
		hdr := &zip.FileHeader{Name: "AdGuardHome/AdGuardHome", Method: zip.Deflate}
		hdr.SetMode(0755)
		fw, err := zw.CreateHeader(hdr)
		testkit.AssertNoErr(t, err)
		_, err = fw.Write(binContent)
		testkit.AssertNoErr(t, err)
		testkit.AssertNoErr(t, zw.Close())
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		testkit.AssertNoErr(t, tw.WriteHeader(&tar.Header{
			Name:     "AdGuardHome/AdGuardHome",
			Mode:     0755,
			Size:     int64(len(binContent)),
			Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(binContent)
		testkit.AssertNoErr(t, err)
		testkit.AssertNoErr(t, tw.Close())
		testkit.AssertNoErr(t, gw.Close())
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLogBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLogBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *lockedLogBuffer) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
}

func TestParseVersionOutputAndCachedBinaryVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw, want string
	}{
		{"AdGuard Home, version v1.0.2\n", "v1.0.2"},
		{"AdGuard Home, version v0.108.0-b.56", "v0.108.0-b.56"},
		{"1.0.2", "v1.0.2"},
		{"127.0.0.1", ""},
		{"garbage output", ""},
		{"", ""},
	} {
		if got := adguard.ParseVersionOutput(tc.raw); got != tc.want {
			t.Errorf("ParseVersionOutput(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	dir := t.TempDir()
	if got := adguard.CachedBinaryVersion(filepath.Join(dir, "missing")); got != "" {
		t.Fatalf("missing path returned %q", got)
	}
	if got := adguard.CachedBinaryVersion(dir); got != "" {
		t.Fatalf("dir path returned %q", got)
	}

	binA := filepath.Join(dir, "agh-a")
	cntA := filepath.Join(dir, "cnt-a")
	writeVerScript := func(path, cntPath, line string, exitCode int) {
		body := fmt.Sprintf("#!/bin/sh\necho x >> %q\necho %q\nexit %d\n", cntPath, line, exitCode)
		testkit.AssertNoErr(t, os.WriteFile(path, []byte(body), 0755))
	}
	writeVerScript(binA, cntA, "AdGuard Home, version v1.0.2", 0)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got := adguard.CachedBinaryVersion(binA); got != "v1.0.2" {
				t.Errorf("concurrent CachedBinaryVersion = %q, want v1.0.2", got)
			}
		})
	}
	wg.Wait()
	if rawCnt, _ := os.ReadFile(cntA); len(strings.Fields(string(rawCnt))) != 1 {
		t.Fatalf("expected exec count == 1 across concurrent calls, got %d (%q)", len(strings.Fields(string(rawCnt))), string(rawCnt))
	}

	// File update + mtime change invalidates cache
	writeVerScript(binA, cntA, "AdGuard Home, version v1.0.3", 0)
	fut := time.Now().Add(2 * time.Second)
	testkit.AssertNoErr(t, os.Chtimes(binA, fut, fut))
	if got := adguard.CachedBinaryVersion(binA); got != "v1.0.3" {
		t.Fatalf("post-update CachedBinaryVersion = %q, want v1.0.3", got)
	}

	// Failing / garbage script returns "" and is NOT cached
	binBad := filepath.Join(dir, "agh-bad")
	cntBad := filepath.Join(dir, "cnt-bad")
	writeVerScript(binBad, cntBad, "AdGuard Home, version v1.0.4", 1)
	if got := adguard.CachedBinaryVersion(binBad); got != "" {
		t.Fatalf("failing script returned %q", got)
	}
	writeVerScript(binBad, cntBad, "broken garbage output", 0)
	if got := adguard.CachedBinaryVersion(binBad); got != "" {
		t.Fatalf("garbage script returned %q", got)
	}
	writeVerScript(binBad, cntBad, "AdGuard Home, version v1.0.4", 0)
	if got := adguard.CachedBinaryVersion(binBad); got != "v1.0.4" {
		t.Fatalf("recovered script returned %q, want v1.0.4", got)
	}

	// Multi-path concurrent isolation (no single-slot thrashing)
	bin1, cnt1 := filepath.Join(dir, "agh-multi-1"), filepath.Join(dir, "cnt-multi-1")
	bin2, cnt2 := filepath.Join(dir, "agh-multi-2"), filepath.Join(dir, "cnt-multi-2")
	writeVerScript(bin1, cnt1, "AdGuard Home, version v1.0.2", 0)
	writeVerScript(bin2, cnt2, "AdGuard Home, version v1.0.3", 0)
	var wgMulti sync.WaitGroup
	for range 8 {
		wgMulti.Go(func() {
			if got := adguard.CachedBinaryVersion(bin1); got != "v1.0.2" {
				t.Errorf("bin1 = %q, want v1.0.2", got)
			}
			if got := adguard.CachedBinaryVersion(bin2); got != "v1.0.3" {
				t.Errorf("bin2 = %q, want v1.0.3", got)
			}
		})
	}
	wgMulti.Wait()
	c1, _ := os.ReadFile(cnt1)
	c2, _ := os.ReadFile(cnt2)
	if len(strings.Fields(string(c1))) != 1 || len(strings.Fields(string(c2))) != 1 {
		t.Fatalf("multi-path cache thrashing detected: cnt1=%d cnt2=%d", len(strings.Fields(string(c1))), len(strings.Fields(string(c2))))
	}
}

func TestCheckLatestVersion(t *testing.T) {
	t.Parallel()
	var httpHits atomic.Int32
	var remoteTag atomic.Value
	var statusCode atomic.Int32
	remoteTag.Store("v1.0.2")
	statusCode.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		if sc := int(statusCode.Load()); sc != http.StatusOK {
			http.Error(w, "upstream failure", sc)
			return
		}
		_ = json.NewEncoder(w).Encode(releasepkg.Info{TagName: remoteTag.Load().(string)})
	}))
	defer srv.Close()
	relCli := &releasepkg.Client{APIBase: srv.URL, DLBase: srv.URL, HTTP: srv.Client(), DirectFirst: true}

	// 1. Binary missing -> ("", "", false, nil) and zero HTTP hits
	missDir := t.TempDir()
	mgrMiss := adguard.NewManager(&config.Config{}, filepath.Join(missDir, "singctl.yaml"))
	mgrMiss.SetPathsForTest(filepath.Join(missDir, "missing-agh"), filepath.Join(missDir, "AdGuardHome.yaml"))
	mgrMiss.SetReleaseClientForTest(relCli)
	if cur, lat, up, err := mgrMiss.CheckLatestVersion(t.Context()); err != nil || cur != "" || lat != "" || up || httpHits.Load() != 0 {
		t.Fatalf("missing binary: (%q, %q, %v, %v) hits=%d", cur, lat, up, err, httpHits.Load())
	}

	// 2. Binary present + unreadable/garbage version -> explicit error & zero HTTP hits
	badDir := t.TempDir()
	badBin := filepath.Join(badDir, "AdGuardHome")
	testkit.AssertNoErr(t, os.WriteFile(badBin, []byte("#!/bin/sh\necho 'not-a-version'\n"), 0755))
	mgrBad := adguard.NewManager(&config.Config{}, filepath.Join(badDir, "singctl.yaml"))
	mgrBad.SetPathsForTest(badBin, filepath.Join(badDir, "AdGuardHome.yaml"))
	mgrBad.SetReleaseClientForTest(relCli)
	if cur, lat, up, err := mgrBad.CheckLatestVersion(t.Context()); err == nil || cur != "" || lat != "" || up || httpHits.Load() != 0 {
		t.Fatalf("garbage binary: (%q, %q, %v, %v) hits=%d", cur, lat, up, err, httpHits.Load())
	}

	// 3. SemVer comparison matrix
	for _, tc := range []struct {
		name, localBanner, latest string
		wantCur                   string
		wantUpToDate              bool
	}{
		{"equal", "AdGuard Home, version v1.0.2", "v1.0.2", "v1.0.2", true},
		{"local_newer_no_downgrade", "AdGuard Home, version v1.0.3", "v1.0.2", "v1.0.3", true},
		{"upgrade_needed", "AdGuard Home, version v0.107.80", "v1.0.2", "v0.107.80", false},
		{"beta_to_stable", "AdGuard Home, version v0.108.0-b.56", "v0.108.0", "v0.108.0-b.56", false},
		{"beta_newer_than_old_stable", "AdGuard Home, version v0.108.0-b.56", "v0.107.80", "v0.108.0-b.56", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			bin := filepath.Join(d, "AdGuardHome")
			testkit.AssertNoErr(t, os.WriteFile(bin, []byte("#!/bin/sh\necho '"+tc.localBanner+"'\n"), 0755))
			remoteTag.Store(tc.latest)
			statusCode.Store(http.StatusOK)
			m := adguard.NewManager(&config.Config{}, filepath.Join(d, "singctl.yaml"))
			m.SetPathsForTest(bin, filepath.Join(d, "AdGuardHome.yaml"))
			m.SetReleaseClientForTest(relCli)
			cur, lat, up, err := m.CheckLatestVersion(t.Context())
			if err != nil || cur != tc.wantCur || lat != tc.latest || up != tc.wantUpToDate {
				t.Fatalf("CheckLatestVersion = (%q, %q, %v, %v), want (%q, %q, %v, nil)", cur, lat, up, err, tc.wantCur, tc.latest, tc.wantUpToDate)
			}
		})
	}

	// 4. HTTP 500 -> error preserving cur
	d500 := t.TempDir()
	bin500 := filepath.Join(d500, "AdGuardHome")
	testkit.AssertNoErr(t, os.WriteFile(bin500, []byte("#!/bin/sh\necho 'AdGuard Home, version v1.0.2'\n"), 0755))
	statusCode.Store(http.StatusInternalServerError)
	m500 := adguard.NewManager(&config.Config{}, filepath.Join(d500, "singctl.yaml"))
	m500.SetPathsForTest(bin500, filepath.Join(d500, "AdGuardHome.yaml"))
	m500.SetReleaseClientForTest(relCli)
	if cur, lat, up, err := m500.CheckLatestVersion(t.Context()); err == nil || cur != "v1.0.2" || lat != "" || up {
		t.Fatalf("HTTP 500: (%q, %q, %v, %v)", cur, lat, up, err)
	}
}

func TestAdGuardInstall_ContextCancelPreVerifyAndRollback(t *testing.T) {
	t.Parallel()
	assetName, err := adguard.SelectAssetName(runtime.GOOS, runtime.GOARCH)
	testkit.AssertNoErr(t, err)

	origScript := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'AdGuard Home, version v0.107.80'; exit 0; fi\nexit 0\n")
	goodNewScript := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'AdGuard Home, version v1.0.2'; exit 0; fi\nexit 0\n")
	badCheckConfigScript := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'AdGuard Home, version v1.0.2'; exit 0; fi\nif [ \"$1\" = \"--check-config\" ]; then echo 'syntax error' >&2; exit 1; fi\nexit 0\n")
	corruptGarbageScript := []byte("#!/bin/sh\necho 'not-a-valid-version'\nexit 0\n")

	setupMockSrv := func(t *testing.T, payload []byte) (*httptest.Server, *atomic.Int32) {
		t.Helper()
		arc, sha := buildAdGuardMockArchive(t, assetName, payload)
		var dlHits atomic.Int32
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/AdguardTeam/AdGuardHome/releases/latest":
				_ = json.NewEncoder(w).Encode(releasepkg.Info{
					TagName: "v1.0.2",
					Assets: []releasepkg.Asset{{
						Name:               assetName,
						Size:               int64(len(arc)),
						Digest:             "sha256:" + sha,
						BrowserDownloadURL: srvURL + "/dl/" + assetName,
					}},
				})
			case "/dl/" + assetName:
				dlHits.Add(1)
				_, _ = w.Write(arc)
			default:
				http.NotFound(w, r)
			}
		}))
		srvURL = srv.URL
		t.Cleanup(srv.Close)
		return srv, &dlHits
	}

	newIsolatedMgr := func(t *testing.T, srv *httptest.Server, hooks adguard.InstallHooks) (*adguard.Manager, string) {
		t.Helper()
		dir := t.TempDir()
		binPath := filepath.Join(dir, "AdGuardHome")
		aghYAML := filepath.Join(dir, "AdGuardHome.yaml")
		testkit.AssertNoErr(t, os.WriteFile(binPath, origScript, 0755))
		cfg := &config.Config{DNS: config.ClientDNSConfig{Username: "root", Password: "TestInstallPass123"}}
		m := adguard.NewManager(cfg, filepath.Join(dir, "singctl.yaml"))
		m.SetPathsForTest(binPath, aghYAML)
		m.SetReadMemInfoForTest(func() sysinfo.MemInfo { return sysinfo.MemInfo{TotalBytes: 2 << 30, AvailableBytes: 1 << 30} })
		m.SetReleaseClientForTest(&releasepkg.Client{APIBase: srv.URL, DLBase: srv.URL, HTTP: srv.Client(), DirectFirst: true})
		m.SetInstallHooksForTest(hooks)
		return m, binPath
	}

	// 1. Canceled opts.Context aborts download
	t.Run("context_canceled", func(t *testing.T) {
		srv, dlHits := setupMockSrv(t, goodNewScript)
		var stopCalls atomic.Int32
		m, binPath := newIsolatedMgr(t, srv, adguard.InstallHooks{
			IsRunning:    func() bool { return true },
			Stop:         func() error { stopCalls.Add(1); return nil },
			StartService: func() error { return nil },
			WaitDNSReady: func(time.Duration) error { return nil },
		})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := m.Install(adguard.InstallOptions{Context: ctx, NonInteractive: true, ForceDownload: true, SkipAccessSummary: true}); err == nil {
			t.Fatal("expected error for canceled context")
		}
		got, _ := os.ReadFile(binPath)
		if !bytes.Equal(got, origScript) || dlHits.Load() != 0 || stopCalls.Load() != 0 {
			t.Fatalf("canceled install mutated state: dl=%d stop=%d", dlHits.Load(), stopCalls.Load())
		}
	})

	// 2. Corrupt downloaded binary fails pre-check leaving old binary untouched & Stop never called
	t.Run("corrupt_precheck_aborts_before_stop", func(t *testing.T) {
		srv, _ := setupMockSrv(t, corruptGarbageScript)
		var stopCalls atomic.Int32
		m, binPath := newIsolatedMgr(t, srv, adguard.InstallHooks{
			IsRunning:    func() bool { return true },
			Stop:         func() error { stopCalls.Add(1); return nil },
			StartService: func() error { return nil },
			WaitDNSReady: func(time.Duration) error { return nil },
		})
		if _, err := m.Install(adguard.InstallOptions{Context: t.Context(), NonInteractive: true, ForceDownload: true, SkipAccessSummary: true}); err == nil {
			t.Fatal("expected pre-check error for corrupt binary")
		}
		got, _ := os.ReadFile(binPath)
		if !bytes.Equal(got, origScript) {
			t.Fatalf("old binary was modified despite pre-check failure")
		}
		if stopCalls.Load() != 0 {
			t.Fatalf("Stop was called %d times, want 0", stopCalls.Load())
		}
	})

	// 3. Rollback on --check-config, StartService, and WaitDNSReady failures
	for _, tc := range []struct {
		name      string
		payload   []byte
		failStart bool
		failReady bool
		wantErr   string
	}{
		{"check_config_fail", badCheckConfigScript, false, false, "配置语法校验失败"},
		{"start_service_fail", goodNewScript, true, false, "synthetic start failure"},
		{"wait_dns_ready_fail", goodNewScript, false, true, "synthetic dns ready timeout"},
	} {
		t.Run("rollback_"+tc.name, func(t *testing.T) {
			srv, _ := setupMockSrv(t, tc.payload)
			var startCalls, stopCalls atomic.Int32
			m, binPath := newIsolatedMgr(t, srv, adguard.InstallHooks{
				IsRunning: func() bool { return true },
				Stop:      func() error { stopCalls.Add(1); return nil },
				StartService: func() error {
					n := startCalls.Add(1)
					if tc.failStart && n == 1 {
						return errors.New("synthetic start failure")
					}
					return nil
				},
				WaitDNSReady: func(time.Duration) error {
					if tc.failReady {
						return errors.New("synthetic dns ready timeout")
					}
					return nil
				},
			})
			_, err := m.Install(adguard.InstallOptions{Context: t.Context(), NonInteractive: true, ForceDownload: true, SkipAccessSummary: true})
			if err == nil {
				t.Fatalf("expected install error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "已自动回滚旧版 AdGuard Home") {
				t.Fatalf("%s: unexpected error %q, want substrings %q and rollback marker", tc.name, err.Error(), tc.wantErr)
			}
			restored, rErr := os.ReadFile(binPath)
			testkit.AssertNoErr(t, rErr)
			if !bytes.Equal(restored, origScript) {
				t.Fatalf("%s: binary not rolled back to original bytes (got %q)", tc.name, string(restored))
			}
			wantMinStarts := int32(1)
			if tc.failStart || tc.failReady {
				wantMinStarts = 2 // 1 failed/new start + 1 rollback restart
			}
			if startCalls.Load() < wantMinStarts {
				t.Fatalf("%s: expected rollback restart (startCalls=%d, want >= %d)", tc.name, startCalls.Load(), wantMinStarts)
			}
		})
	}
}

func TestAdGuardInstall_SkipAccessSummary(t *testing.T) {
	var logBuf lockedLogBuffer
	logger.SetColor(false)
	logger.SetOutput(&logBuf)
	t.Cleanup(logger.ResetOutput)

	const secretPass = "UnitTestSecretPass999"
	dir := t.TempDir()
	binPath := filepath.Join(dir, "AdGuardHome")
	aghYAML := filepath.Join(dir, "AdGuardHome.yaml")
	testkit.AssertNoErr(t, os.WriteFile(binPath, []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'AdGuard Home, version v1.0.2'; exit 0; fi\nexit 0\n"), 0755))

	cfg := &config.Config{DNS: config.ClientDNSConfig{Username: "root", Password: secretPass}}
	m := adguard.NewManager(cfg, filepath.Join(dir, "singctl.yaml"))
	m.SetPathsForTest(binPath, aghYAML)
	m.SetReadMemInfoForTest(func() sysinfo.MemInfo { return sysinfo.MemInfo{TotalBytes: 2 << 30, AvailableBytes: 1 << 30} })
	m.SetInstallHooksForTest(adguard.InstallHooks{
		IsRunning:    func() bool { return false },
		Stop:         func() error { return nil },
		StartService: func() error { return nil },
		WaitDNSReady: func(time.Duration) error { return nil },
	})

	// 1. SkipAccessSummary: true -> plaintext password MUST NOT appear in logger output
	logBuf.Reset()
	if _, err := m.Install(adguard.InstallOptions{Context: t.Context(), NonInteractive: true, SkipAccessSummary: true}); err != nil {
		t.Fatalf("Install(SkipAccessSummary=true): %v", err)
	}
	if strings.Contains(logBuf.String(), secretPass) {
		t.Fatalf("plaintext password leaked into logger output when SkipAccessSummary=true:\n%s", logBuf.String())
	}

	// 2. SkipAccessSummary: false -> plaintext password appears in summary
	logBuf.Reset()
	if _, err := m.Install(adguard.InstallOptions{Context: t.Context(), NonInteractive: true, SkipAccessSummary: false}); err != nil {
		t.Fatalf("Install(SkipAccessSummary=false): %v", err)
	}
	if !strings.Contains(logBuf.String(), secretPass) {
		t.Fatalf("expected access summary to include password when SkipAccessSummary=false:\n%s", logBuf.String())
	}
}
