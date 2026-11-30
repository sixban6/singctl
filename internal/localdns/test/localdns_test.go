// 文件职责：覆盖 localdns 双引擎硬件选型、24h 滑动统计环、控制接口与级联网关、dnsmasq 遗留桥接还原及零断网原子切换回滚测试。
package localdns_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/localdns"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"singctl/internal/singbox/sboption"
	"singctl/internal/smartdns"
	"singctl/internal/testkit"
)

const mib = 1024 * 1024

func sampleSingBoxConfigJSON() string {
	return `{"dns":{"servers":[{"tag":"dns_local","type":"https","server":"223.5.5.5","server_port":443,"path":"/dns-query"},{"tag":"dns_proxy","type":"https","server":"1.1.1.1","server_port":443,"path":"/dns-query"}],"disable_cache":true,"optimistic":false,"rules":[{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"block-builtin-pcdn","action":"reject"}]},"route":{"rule_set":[{"tag":"geosite-ad1","type":"remote","format":"binary","url":"https://example.com/ad1.srs"},{"tag":"geosite-ad2","type":"remote","format":"binary","url":"https://example.com/ad2.srs"},{"tag":"block-builtin-pcdn","type":"inline","rules":[{"domain_suffix":["pcdn.example.com"]}]}],"rules":[{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"block-builtin-pcdn","action":"reject"}]},"experimental":{"cache_file":{"enabled":true,"store_dns":false,"store_fakeip":false}}}`
}

type localDNSFixture struct {
	dir, cfgPath, sbPath, sdBin, sdConf, sdRules, auditLog, aghBin, aghConf string
	svc                                                                     *servicemgr.MockManager
	sdMgr                                                                   *smartdns.Manager
}

func newLocalDNSFixture(t *testing.T, cfg *config.Config, withAGH bool) *localDNSFixture {
	t.Helper()
	dir := t.TempDir()
	f := &localDNSFixture{
		dir: dir, cfgPath: filepath.Join(dir, "singctl.yaml"), sbPath: filepath.Join(dir, "config.json"),
		sdBin: filepath.Join(dir, "smartdns"), sdConf: filepath.Join(dir, "smartdns.conf"),
		sdRules: filepath.Join(dir, "smartdns-rules.d"), auditLog: filepath.Join(dir, "smartdns-audit.log"),
		aghBin: filepath.Join(dir, "missing-agh"), aghConf: filepath.Join(dir, "missing-agh.yaml"), svc: servicemgr.NewMock(),
	}
	testkit.WriteFile0600(t, f.sbPath, []byte(sampleSingBoxConfigJSON()))
	testkit.AssertNoErr(t, os.WriteFile(f.sdBin, []byte("#!/bin/sh\necho 'smartdns Release48.5'\n"), 0755))
	if withAGH {
		f.aghBin, f.aghConf = filepath.Join(dir, "AdGuardHome"), filepath.Join(dir, "AdGuardHome.yaml")
		testkit.AssertNoErr(t, os.WriteFile(f.aghBin, []byte("#!/bin/sh\necho 'AdGuard Home, version v0.107.74'\n"), 0755))
		testkit.WriteFile0600(t, f.aghConf, []byte("http:\n  address: 127.0.0.1:3000\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: 5353\n"))
	}
	if cfg != nil {
		testkit.AssertNoErr(t, config.Save(f.cfgPath, cfg))
	}
	f.sdMgr = smartdns.NewManager(smartdns.ManagerOptions{
		BinaryPath: f.sdBin, ConfigFile: f.sdConf, RulesDir: f.sdRules, AuditLogPath: f.auditLog,
		LogFilePath: filepath.Join(dir, "smartdns.log"), PIDFilePath: filepath.Join(dir, "smartdns.pid"),
		ServiceName: constant.SmartDNSServiceName, GOOS: "linux", GOARCH: "arm64", ServiceMgr: f.svc,
		ProbeDNSFunc: func(string, time.Duration) error { return nil },
	})
	return f
}

func (f *localDNSFixture) baseDeps() localdns.EngineDeps {
	return localdns.EngineDeps{
		ConfigPath: f.cfgPath, SingBoxConfigPath: f.sbPath, AdGuardBinPath: f.aghBin, AdGuardConfigPath: f.aghConf,
		SmartDNSBinPath: f.sdBin, SmartDNSConfigFile: f.sdConf, SmartDNSRulesDir: f.sdRules, SmartDNSAuditLogPath: f.auditLog,
		ServiceMgr: f.svc, SmartDNSManager: f.sdMgr, ProbeDNSFunc: func(string, time.Duration) error { return nil },
	}
}

func patchSyncFn(onExt func(bool)) func(context.Context, string, string, bool, int) (bool, error) {
	return func(_ context.Context, p, _ string, useExt bool, port int) (bool, error) {
		if onExt != nil {
			onExt(useExt)
		}
		raw, _ := os.ReadFile(p)
		out, ch, err := singbox.PatchDNSLocalJSON(string(raw), useExt, port)
		if err == nil && ch {
			_ = os.WriteFile(p, []byte(out), 0600)
		}
		return ch, err
	}
}

func memDisk(totBytes, avBytes, diskMB uint64) (func() (sysinfo.MemInfo, error), func(string) (sysinfo.DiskSpace, error)) {
	return func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: totBytes, AvailableBytes: avBytes}, nil },
		func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: diskMB * mib}, nil }
}

func TestRecommendAndResolveEngine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                             string
		hw                               localdns.HardwareProfile
		installed                        map[string]bool
		wantRec, wantAct                 string
		aghOK, aghD, aghM, smOK, smD, smM bool
	}{
		{"high_spec_adguard", localdns.HardwareProfile{TotalRAMBytes: 2048 * mib, AvailRAMBytes: 1400 * mib, AvailDiskMB: 512}, map[string]bool{}, constant.DNSEngineAdGuard, constant.DNSEngineAdGuard, true, false, false, true, false, false},
		{"n60pro_smartdns", localdns.HardwareProfile{TotalRAMBytes: 491040 * 1024, AvailRAMBytes: 210260 * 1024, AvailDiskMB: 50}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, true, true, false, false},
		{"ax3000t_256m_smartdns", localdns.HardwareProfile{TotalRAMBytes: 224 * mib, AvailRAMBytes: 72 * mib, AvailDiskMB: 25}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, true, true, false, false},
		{"tiny_8mb_blocks_both", localdns.HardwareProfile{TotalRAMBytes: 2048 * mib, AvailRAMBytes: 1500 * mib, AvailDiskMB: 8}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, false, false, true, false},
		{"boundary_512m_smartdns", localdns.HardwareProfile{TotalRAMBytes: 512 * mib, AvailRAMBytes: 256 * mib, AvailDiskMB: 80}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, false, true, true, false, false},
		{"legacy_128m_blocks_smartdns", localdns.HardwareProfile{TotalRAMBytes: 111 * mib, AvailRAMBytes: 64 * mib, AvailDiskMB: 20}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, true, false, false, true},
		{"exhausted_31m_blocks_smartdns", localdns.HardwareProfile{TotalRAMBytes: 224 * mib, AvailRAMBytes: 31 * mib, AvailDiskMB: 25}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, true, false, false, true},
		{"exact_smartdns_pass", localdns.HardwareProfile{TotalRAMBytes: 112 * mib, AvailRAMBytes: 32 * mib, AvailDiskMB: 10}, map[string]bool{}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, true, true, false, false},
		{"installed_adguard_preserved", localdns.HardwareProfile{TotalRAMBytes: 1024 * mib, AvailRAMBytes: 600 * mib, AvailDiskMB: 200}, map[string]bool{constant.DNSEngineAdGuard: true, constant.DNSEngineSmartDNS: true}, constant.DNSEngineAdGuard, constant.DNSEngineAdGuard, true, false, false, true, false, false},
		{"installed_smartdns_preserved", localdns.HardwareProfile{TotalRAMBytes: 491040 * 1024, AvailRAMBytes: 210260 * 1024, AvailDiskMB: 45}, map[string]bool{constant.DNSEngineSmartDNS: true}, constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, false, true, true, true, false, false},
		{"unknown_nonlinux_adguard", localdns.HardwareProfile{DiskUnknown: true}, map[string]bool{}, constant.DNSEngineAdGuard, constant.DNSEngineAdGuard, true, false, false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := localdns.RecommendEngine(tc.hw, tc.installed)
			if res.RecommendedEngine != tc.wantRec || res.ActiveEngine != tc.wantAct || strings.TrimSpace(res.RecommendedReason) == "" || len(res.Eligibility) != 2 {
				t.Fatalf("RecommendEngine = %+v", res)
			}
			if _, hasSB := res.Eligibility["singbox"]; hasSB {
				t.Fatal("eligibility leaked singbox engine")
			}
			agh, sm := res.Eligibility[constant.DNSEngineAdGuard], res.Eligibility[constant.DNSEngineSmartDNS]
			if agh.Eligible != tc.aghOK || agh.DiskBlocked != tc.aghD || agh.MemoryBlocked != tc.aghM || (!agh.Eligible && agh.BlockedReason == "") ||
				sm.Eligible != tc.smOK || sm.DiskBlocked != tc.smD || sm.MemoryBlocked != tc.smM || (!sm.Eligible && sm.BlockedReason == "") {
				t.Fatalf("eligibility: agh=%+v sm=%+v", agh, sm)
			}
		})
	}

	highHW := localdns.HardwareProfile{TotalRAMBytes: 2048 * mib, AvailRAMBytes: 1200 * mib, AvailDiskMB: 500}
	for _, tc := range []struct {
		name, cfg, want string
		enabled         bool
		inst            map[string]bool
	}{
		{"legacy_singbox_installed_agh", "singbox", constant.DNSEngineAdGuard, true, map[string]bool{constant.DNSEngineAdGuard: true}},
		{"legacy_singbox_fresh_high", "singbox", constant.DNSEngineAdGuard, true, map[string]bool{}},
		{"disabled_keeps_id", constant.DNSEngineAdGuard, constant.DNSEngineAdGuard, false, map[string]bool{constant.DNSEngineAdGuard: true}},
		{"uninstalled_smartdns_kept", constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, true, map[string]bool{}},
		{"uninstalled_agh_kept", constant.DNSEngineAdGuard, constant.DNSEngineAdGuard, true, map[string]bool{constant.DNSEngineSmartDNS: true}},
		{"installed_smartdns_active", constant.DNSEngineSmartDNS, constant.DNSEngineSmartDNS, true, map[string]bool{constant.DNSEngineSmartDNS: true, constant.DNSEngineAdGuard: true}},
		{"unknown_falls_back", "invalid-engine", constant.DNSEngineAdGuard, true, map[string]bool{constant.DNSEngineAdGuard: true}},
	} {
		if res := localdns.ResolveActiveEngine(tc.cfg, tc.enabled, highHW, tc.inst); res.ActiveEngine != tc.want {
			t.Fatalf("%s: ActiveEngine=%q", tc.name, res.ActiveEngine)
		}
	}

	mf, df := memDisk(512*mib, 205*mib, 50)
	if hp := localdns.ProbeHardwareProfile("/usr/bin", mf, df); hp.TotalRAMBytes != 512*mib || hp.AvailRAMBytes != 205*mib || hp.AvailDiskMB != 50 || hp.DiskUnknown {
		t.Fatalf("ProbeHardwareProfile = %+v", hp)
	}
	if hpU := localdns.ProbeHardwareProfile("/usr/bin", func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{}, errors.ErrUnsupported }, func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{}, errors.ErrUnsupported }); !hpU.DiskUnknown || hpU.TotalRAMBytes != 0 {
		t.Fatalf("ProbeHardwareProfile unsupported = %+v", hpU)
	}
}

func TestStatsRing_WindowCapAndConcurrency(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 11, 22, 12, 30, 0, 0, time.UTC)
	ring := localdns.NewStatsRing(false)
	ring.Record(base.Add(-25*time.Hour), "expired.example.com", true, 50)
	ring.Record(base.Add(-23*time.Hour), "edge.example.com", false, 10)
	ring.Record(base, "API.Example.COM.", false, 20)
	ring.Record(base.Add(time.Minute), "api.example.com", false, 30)
	ring.Record(base.Add(90*time.Second), "api.example.com", false, 20)
	ring.Record(base.Add(2*time.Minute), "ads.example.com", true, 0)
	ring.Record(base.Add(3*time.Minute), "ads.example.com", true, 0)
	ring.Record(base, "   ", false, 5)
	ring.Record(base, "192.0.2.10", false, 5)

	snap := ring.Snapshot(base.Add(5*time.Minute), 99)
	if snap.NumDNSQueries != 6 || snap.NumBlockedFiltering != 2 || snap.BlockedPercent != 33.3 || snap.AvgProcessingMs != 20 ||
		len(snap.TopQueriedDomains) == 0 || snap.TopQueriedDomains[0].Domain != "api.example.com" || snap.TopQueriedDomains[0].Count != 3 ||
		len(snap.TopBlockedDomains) != 1 || snap.TopBlockedDomains[0].Domain != "ads.example.com" || snap.TopBlockedDomains[0].Count != 2 {
		t.Fatalf("unexpected snap: %+v", snap)
	}
	ring.Record(base.Add(-24*time.Hour), "stale-same-slot.example.com", true, 100)
	if s2 := ring.Snapshot(base.Add(5*time.Minute), 99); s2.NumDNSQueries != 6 {
		t.Fatalf("stale event corrupted bucket: %d", s2.NumDNSQueries)
	}
	ring.Reset()
	ring.Record(base, "only-no-lat.example.com", false, 0)
	if s3 := ring.Snapshot(base, 14.56); s3.AvgProcessingMs != 14.6 {
		t.Fatalf("fallback AvgProcessingMs = %v", s3.AvgProcessingMs)
	}

	lowRing := localdns.NewStatsRing(true)
	for i := range 600 {
		lowRing.Record(base, fmt.Sprintf("d%04d.example.com", i), i%2 == 0, 12)
	}
	if ls := lowRing.Snapshot(base, 0); ls.NumDNSQueries != 600 || ls.NumBlockedFiltering != 300 || len(ls.TopQueriedDomains) > 8 || len(ls.TopBlockedDomains) > 12 {
		t.Fatalf("low-mem snap: %+v", ls)
	}

	raceRing, now := localdns.NewStatsRingWithCap(64), time.Now()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				ts := now.Add(time.Duration(i%3) * time.Hour)
				raceRing.Record(ts, fmt.Sprintf("host-%d-%d.example.com", g, i%80), i%5 == 0, float64(i%40))
				if i%25 == 0 {
					_ = raceRing.Snapshot(ts, 12.0)
				}
			}
		})
	}
	wg.Wait()
	if raceRing.Snapshot(now.Add(2*time.Hour), 12.0).NumDNSQueries == 0 {
		t.Fatal("expected non-zero queries")
	}
}

func TestRegistry_UninstalledFallbackAndAdGuardEngine(t *testing.T) {
	t.Parallel()
	ctx, tmpDir := t.Context(), t.TempDir()
	sbCfg := filepath.Join(tmpDir, "config.json")
	testkit.WriteFile0600(t, sbCfg, []byte(sampleSingBoxConfigJSON()))

	for _, tc := range []struct {
		name, cfgEng, wantActive, wantLabel, wantSrc string
		ramTotal, ramAvail, diskMB                   uint64
	}{
		{"n60pro_smartdns", "singbox", constant.DNSEngineSmartDNS, "SmartDNS", "smartdns_audit", 491040 * 1024, 210260 * 1024, 50},
		{"high_spec_adguard", constant.DNSEngineAuto, constant.DNSEngineAdGuard, "AdGuard Home", "adguard_api", 2048 * mib, 1500 * mib, 512},
	} {
		mf, df := memDisk(tc.ramTotal, tc.ramAvail, tc.diskMB)
		reg := localdns.NewRegistry(&config.Config{DNS: config.ClientDNSConfig{Engine: tc.cfgEng}}, localdns.EngineDeps{
			SingBoxConfigPath: sbCfg, AdGuardBinPath: filepath.Join(tmpDir, "m-agh"), AdGuardConfigPath: filepath.Join(tmpDir, "m-agh.yaml"),
			SmartDNSBinPath: filepath.Join(tmpDir, "m-sd"), ReadMemInfo: mf, ReadDiskSpace: df,
		})
		if _, ok := reg.Get("singbox"); ok || len(reg.All()) != 2 {
			t.Fatalf("%s: registry engines %d", tc.name, len(reg.All()))
		}
		ov := reg.Overview(ctx)
		if ov.ConfiguredEngine != constant.DNSEngineAuto || ov.ActiveEngine != tc.wantActive || ov.ActiveEngineLabel != tc.wantLabel ||
			ov.Installed || !ov.FallbackDoHActive || ov.StatsSource != tc.wantSrc || len(ov.Engines) != 2 {
			t.Fatalf("%s: overview %+v", tc.name, ov)
		}
		if st := reg.StatusSummary(ctx); st["fallbackDoHActive"] != true || st["activeEngine"] != tc.wantActive {
			t.Fatalf("%s: StatusSummary %+v", tc.name, st)
		}
	}

	mockAGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v0.107.59", "running": true, "protection_enabled": true})
		case "/control/stats":
			_ = json.NewEncoder(w).Encode(map[string]any{"num_dns_queries": 500, "num_blocked_filtering": 50, "avg_processing_time": 0.008})
		case "/control/filtering/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true, "filters": []any{}, "user_rules": []string{}})
		case "/control/rewrite/list":
			_ = json.NewEncoder(w).Encode([]any{})
		case "/control/dns_info":
			_ = json.NewEncoder(w).Encode(map[string]any{"upstream_dns": []string{"https://223.5.5.5/dns-query"}, "upstream_mode": "parallel"})
		}
	}))
	defer mockAGH.Close()
	parsed, _ := url.Parse(mockAGH.URL)
	cfg := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAdGuard, DNSPort: 5353, Username: "root", Password: "TestPassword1234"}}
	f := newLocalDNSFixture(t, cfg, true)
	testkit.WriteFile0600(t, f.aghConf, []byte("http:\n  address: "+parsed.Host+"\nusers:\n  - name: root\n    password: $2a$10$secretbcryptvalue\ndns:\n  port: 5353\n"))
	deps := f.baseDeps(); deps.SmartDNSBinPath = filepath.Join(f.dir, "missing-sd"); deps.SkipProbeForTest = true
	reg := localdns.NewRegistry(cfg, deps)
	eng, ov := reg.ActiveEngine(), reg.Overview(ctx)
	if eng == nil || eng.ID() != constant.DNSEngineAdGuard || ov.StatsSource != "adguard_api" || ov.Stats.NumDNSQueries != 500 || !ov.Capabilities.HasNativeWebPanel || ov.Capabilities.HasBlockAAAA {
		t.Fatalf("adguard overview: %+v", ov)
	}
	if creds, err := eng.(localdns.CredentialManager).Credentials(ctx); err != nil || creds.Username != "root" || creds.Password != "TestPassword1234" {
		t.Fatalf("Credentials = (%+v, %v)", creds, err)
	}
	if prev, err := eng.ConfigPreview(ctx); err != nil || strings.Contains(prev.Content, "secretbcryptvalue") {
		t.Fatalf("ConfigPreview: err=%v content=%s", err, prev.Content)
	}
}

func TestSmartDNSEngine_ControlsUpstreamsAuditAndGateway(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cfg := &config.Config{Subs: []config.Subscription{{Name: "S1", URL: "https://sub.example.com/feed"}}, DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5353, Upstreams: []string{"https://223.5.5.5/dns-query"}}}
	f := newLocalDNSFixture(t, cfg, false)
	sbLinked, _, _ := singbox.PatchDNSLocalJSON(sampleSingBoxConfigJSON(), true, 5353)
	testkit.WriteFile0600(t, f.sbPath, []byte(sbLinked))
	now := time.Now().Truncate(time.Second)
	testkit.WriteFile0600(t, f.auditLog, []byte(
		"["+now.Format("2006-01-02 15:04:05.000")+"] 127.0.0.1 query example.com, type 1, time 12ms, result 192.0.2.10\n"+
			"["+now.Format("2006-01-02 15:04:05.000")+"] 127.0.0.1 query ads.example.com, type 1, time 1ms, result SOA\n"+
			"["+now.Format("2006-01-02 15:04:05.000")+"] 127.0.0.1 query localhost, type 1, time 0ms, speed: -0.1ms, group default, result 127.0.0.1\n"))
	_ = f.svc.Start(ctx, constant.SmartDNSServiceName)

	filterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("address /tracker.example.com/#\n0.0.0.0 banner.example.com\n")) }))
	defer filterSrv.Close()
	f.sdMgr = smartdns.NewManager(smartdns.ManagerOptions{
		BinaryPath: f.sdBin, ConfigFile: f.sdConf, RulesDir: f.sdRules, AuditLogPath: f.auditLog, LogFilePath: filepath.Join(f.dir, "smartdns.log"), PIDFilePath: filepath.Join(f.dir, "smartdns.pid"),
		ServiceName: constant.SmartDNSServiceName, GOOS: "linux", GOARCH: "arm64", ServiceMgr: f.svc, HTTPClient: filterSrv.Client(), ProbeDNSFunc: func(string, time.Duration) error { return nil },
	})

	deps := f.baseDeps(); deps.SkipProbeForTest = true; deps.ReadMemInfo, deps.ReadDiskSpace = memDisk(480*mib, 205*mib, 50)
	reg := localdns.NewRegistry(cfg, deps)
	eng, ov := reg.ActiveEngine(), reg.Overview(ctx)
	if eng.ID() != constant.DNSEngineSmartDNS || ov.FallbackDoHActive || ov.Stats.NumDNSQueries != 2 || ov.Stats.NumBlockedFiltering != 1 ||
		!ov.Capabilities.HasCustomFilterURL || ov.Capabilities.HasBlockAAAA || ov.Capabilities.HasNativeWebPanel || !ov.BlockAAAA {
		t.Fatalf("SmartDNS overview: %+v", ov)
	}
	testkit.AssertNoErr(t, eng.SetWhitelist(ctx, "allow.example.com", true))
	testkit.AssertNoErr(t, eng.AddRewrite(ctx, "nas.example.com", "192.0.2.88"))
	testkit.AssertNoErr(t, eng.SetFilterState(ctx, filterSrv.URL+"/adblock.txt", "Test Filter", true))
	if applied, mode, err := eng.SyncBlockRules(ctx, []config.BlockRule{{Target: "evil.example.com"}}); err != nil || !applied || mode == "" {
		t.Fatalf("SyncBlockRules = (%v, %q, %v)", applied, mode, err)
	}
	if prev, err := eng.ConfigPreview(ctx); err != nil || !strings.Contains(prev.Content, "force-AAAA-SOA yes") || !strings.Contains(prev.Content, "evil.example.com") {
		t.Fatalf("ConfigPreview = (%+v, %v)", prev, err)
	}
	for _, v6Mode := range []string{config.GatewayIPv6CNOnly, config.GatewayIPv6Full} {
		cfg.Gateway.IPv6Mode, cfg.DNS.BlockAAAA = v6Mode, true
		testkit.AssertNoErr(t, eng.SyncCommonConfig(ctx))
		if reg.Overview(ctx).BlockAAAA {
			t.Fatalf("%s: BlockAAAA=true", v6Mode)
		}
		if prev, err := eng.ConfigPreview(ctx); err != nil || strings.Contains(prev.Content, "force-AAAA-SOA yes") {
			t.Fatalf("%s: force-AAAA-SOA present", v6Mode)
		}
	}
	cfg.Gateway.IPv6Mode, cfg.DNS.BlockAAAA = config.GatewayIPv6Off, false
	testkit.AssertNoErr(t, eng.SyncCommonConfig(ctx))
	if prev, err := eng.ConfigPreview(ctx); err != nil || !strings.Contains(prev.Content, "force-AAAA-SOA yes") {
		t.Fatal("ipv6_mode=off missing force-AAAA-SOA")
	}

	utcLog := filepath.Join(f.dir, "smartdns-audit-utc.log")
	testkit.WriteFile0600(t, utcLog, []byte("[2026-11-23 18:00:03,100] 127.0.0.1 query skew.example.com, type 1, time 10ms, speed: 5.0ms, group default, result 192.0.2.55\n"))
	skewDeps := f.baseDeps(); skewDeps.SmartDNSAuditLogPath = utcLog
	skewDeps.NowFunc = func() time.Time { return time.Date(2026, 11, 23, 13, 0, 5, 0, time.FixedZone("EST", -5*3600)) }
	if skewOv := localdns.NewRegistry(cfg, skewDeps).Overview(ctx); skewOv.Stats.NumDNSQueries != 1 {
		t.Fatalf("UTC-skewed queries = %d", skewOv.Stats.NumDNSQueries)
	}

	probeHealthy := map[string]bool{"https://223.5.5.5/dns-query": true, "tls://dot.onedns.net": false}
	var bypassed []string
	upDeps := f.baseDeps()
	upDeps.ProbeUpstreamListFunc = func(_ context.Context, ups []string, _ string, _ time.Duration) []adguard.UpstreamProbeItem {
		out := make([]adguard.UpstreamProbeItem, 0, len(ups))
		for _, a := range ups {
			ok := probeHealthy[strings.ToLower(a)]
			item := adguard.UpstreamProbeItem{Address: a, Healthy: ok}
			if !ok {
				item.Error = "连接超时"
			}
			out = append(out, item)
		}
		return out
	}
	upDeps.LookupIPFunc = func(_ context.Context, host string) ([]net.IP, error) {
		if host == "dot.onedns.net" {
			return []net.IP{net.ParseIP("198.51.100.55"), net.ParseIP("10.0.0.1")}, nil
		}
		return nil, nil
	}
	upDeps.BypassFirewallFunc = func(ips []string) { bypassed = slices.Clone(ips) }
	upEng := localdns.NewRegistry(cfg, upDeps).ActiveEngine()

	if _, err := upEng.SetUpstreams(ctx, []string{"tls://dot.onedns.net"}, "fastest_ip", false); err == nil {
		t.Fatal("expected domain-only rejected")
	}
	if _, err := upEng.SetUpstreams(ctx, []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}, "fastest_ip", false); err == nil || !strings.Contains(err.Error(), "tls://dot.onedns.net") {
		t.Fatalf("expected unreachable domain error, got %v", err)
	}
	probeHealthy["tls://dot.onedns.net"] = true
	if res, err := upEng.SetUpstreams(ctx, []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}, "fastest_ip", false); err != nil || len(res.Upstreams) != 2 || !slices.Contains(bypassed, "198.51.100.55") || slices.Contains(bypassed, "10.0.0.1") {
		t.Fatalf("SetUpstreams hybrid: %+v %v %v", res, bypassed, err)
	}
	if confStr, _ := os.ReadFile(f.sdConf); !strings.Contains(string(confStr), "server-tls dot.onedns.net:853") || !strings.Contains(string(confStr), "-bootstrap-dns") {
		t.Fatalf("smartdns.conf:\n%s", confStr)
	}
	probeHealthy["tls://1.12.12.12"], probeHealthy["tls://dot.pub"] = true, true
	if rDP, err := upEng.SetUpstreams(ctx, []string{"https://223.5.5.5/dns-query", "tls://1.12.12.12", "tls://dot.pub"}, "fastest_ip", false); err != nil || len(rDP.Upstreams) != 3 {
		t.Fatalf("dot.pub: %+v %v", rDP, err)
	}
	if _, err := upEng.SetUpstreams(ctx, []string{"https://223.5.5.5/dns-query", "tls://1.12.12.12", "tls://dot.pub", "tls://DOT.PUB"}, "fastest_ip", false); err == nil || !strings.Contains(err.Error(), "已在当前列表中") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
	if rQ, err := upEng.SetUpstreams(ctx, []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net", "quic://dns.example.com"}, "fastest_ip", false); err != nil || len(rQ.Upstreams) != 3 {
		t.Fatalf("quic upstream: %+v %v", rQ, err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	testkit.AssertNoErr(t, err)
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n >= 12 {
				r := slices.Concat(buf[:2], []byte{0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, buf[12:n], []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0x3c, 0, 4, 203, 0, 113, 8})
				_, _ = pc.WriteTo(r, addr)
			}
		}
	}()
	if pi := adguard.ProbeSingleUpstream(ctx, "udp://"+pc.LocalAddr().String(), "qq.com", time.Second); !pi.Healthy || pi.Resolved != "203.0.113.8" {
		t.Fatalf("UDP probe = %+v", pi)
	}
	if meta := adguard.DescribeUpstream("udp://192.168.1.1:53"); meta.Protocol != "Gateway" || !strings.Contains(meta.Name, "上级") {
		t.Fatalf("DescribeUpstream = %+v", meta)
	}
	if _, _, _, err := adguard.NormalizeAndValidateUpstream("udp://192.168.1.1:53"); err == nil {
		t.Fatal("AdGuard validator must reject plain UDP private IP")
	}
	gwDeps := f.baseDeps(); gwDeps.SkipProbeForTest, gwDeps.UpstreamGatewayIP = true, "192.168.1.1"
	gwReg := localdns.NewRegistry(&config.Config{Gateway: config.GatewayConfig{WorkMode: config.WorkModeAudit}, DNS: config.ClientDNSConfig{Engine: "smartdns", DNSPort: 5354}}, gwDeps)
	if gwOv := gwReg.Overview(ctx); gwOv.UpstreamGatewayIP != "192.168.1.1" || !slices.ContainsFunc(gwOv.UpstreamPresets, func(p adguard.UpstreamPreset) bool { return p.Address == "udp://192.168.1.1:53" && p.Protocol == "Gateway" }) {
		t.Fatalf("missing gateway preset: %+v", gwOv)
	}
	if rGW, err := gwReg.ActiveEngine().SetUpstreams(ctx, []string{"udp://192.168.1.1:53"}, "fastest_ip", false); err != nil || len(rGW.Upstreams) != 1 {
		t.Fatalf("gateway SetUpstreams = (%+v, %v)", rGW, err)
	}
	if cb, _ := os.ReadFile(f.sdConf); !strings.Contains(string(cb), "server 192.168.1.1:53 -set-mark 524288") || strings.Contains(string(cb), "-set-mark 0x") {
		t.Fatalf("gateway smartdns.conf:\n%s", cb)
	}
	sbBase := `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5354}],"final":"dns_local"},"route":{"rules":[]}}`
	if patched, ch, err := singbox.PatchDNSLocalJSONWithFallback(sbBase, false, 5354, "192.168.1.1"); err != nil || !ch ||
		strings.Contains(patched, `"server": "192.168.1.1"`) || !strings.Contains(patched, `"server_port": 53`) || strings.Contains(patched, "223.5.5.5") {
		t.Fatalf("PatchDNSLocalJSONWithFallback = (%v, %v)\n%s", ch, err, patched)
	}
}

func TestDnsmasqLegacyRestoreAndStatusSummary(t *testing.T) {
	t.Parallel()
	backupPath := filepath.Join(t.TempDir(), "dnsmasq-bridge-backup.json")
	testkit.WriteFile0600(t, backupPath, []byte(`{"noresolv":"0","servers":["223.5.5.5","119.29.29.29"]}`))
	state, reloads := map[string]string{"dhcp.@dnsmasq[0].noresolv": "1", "dhcp.@dnsmasq[0].server": "127.0.0.1#5353"}, 0
	deps := localdns.DnsmasqBridgeDeps{
		IsOpenWrt: func() bool { return true }, BackupPath: backupPath, ReloadDnsmasq: func(context.Context) error { reloads++; return nil },
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			switch args[0] {
			case "-q":
				return state[args[2]], nil
			case "set":
				k, v, _ := strings.Cut(args[1], "="); state[k] = v
			case "delete":
				delete(state, args[1])
			case "add_list":
				k, v, _ := strings.Cut(args[1], "="); state[k] = strings.TrimSpace(state[k] + " " + v)
			}
			return "", nil
		},
	}
	if ch, err := localdns.RestoreLegacyOpenWrtDnsmasqBridge(t.Context(), 5353, deps); err != nil || !ch || reloads != 1 ||
		state["dhcp.@dnsmasq[0].noresolv"] != "0" || state["dhcp.@dnsmasq[0].server"] != "223.5.5.5 119.29.29.29" {
		t.Fatalf("restore = (%v, %d, %v) %+v", ch, reloads, err, state)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatal("backup file still exists")
	}
	if ch2, err := localdns.RestoreLegacyOpenWrtDnsmasqBridge(t.Context(), 5353, deps); err != nil || ch2 || reloads != 1 {
		t.Fatalf("second restore = (%v, %d, %v)", ch2, reloads, err)
	}

	f := newLocalDNSFixture(t, nil, false)
	testkit.WriteFile0600(t, f.sdConf, []byte("bind 127.0.0.1:5353\n"))
	sum := localdns.NewRegistry(&config.Config{Gateway: config.GatewayConfig{WorkMode: "basic"}, DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5353}}, localdns.EngineDeps{
		SmartDNSBinPath: f.sdBin, SmartDNSConfigFile: f.sdConf, SingBoxConfigPath: filepath.Join(f.dir, "missing-sb.json"), ProbeDNSFunc: func(string, time.Duration) error { return nil },
	}).StatusSummary(t.Context())
	if sum["workMode"] != config.WorkModeAudit || sum["singboxLinked"] != false {
		t.Fatalf("StatusSummary = %+v", sum)
	}
}

func TestSwitchEngine_MigrationPortShiftGuardsAndRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("auto_to_smartdns_zero_disconnect_migration", func(t *testing.T) {
		cfg := &config.Config{
			Subs: []config.Subscription{{Name: "Main", URL: "https://sub.example.com/s"}}, Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6Off},
			DNS:         config.ClientDNSConfig{Engine: constant.DNSEngineAuto, DNSPort: 5353, Upstreams: []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}, Whitelist: []string{"trusted.example.com"}, Rewrites: []config.DNSRewriteRule{{Domain: "nas.example.com", Answer: "192.0.2.10"}}},
			CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "tracker.example.com"}}},
		}
		f := newLocalDNSFixture(t, cfg, false)
		var steps []string
		deps := f.baseDeps(); deps.ReadMemInfo, deps.ReadDiskSpace = memDisk(480*mib, 205*mib, 50)
		deps.ProbeResolutionFunc = func(addr, domain string, _ time.Duration) ([]string, time.Duration, error) {
			steps = append(steps, "probe:"+domain+"@"+addr)
			return []string{"192.0.2.1"}, 8 * time.Millisecond, nil
		}
		deps.SyncSingBoxDNSLocalFunc = patchSyncFn(func(useExt bool) {
			if useExt {
				steps = append(steps, "link_external")
			} else {
				steps = append(steps, "safe_doh_bridge")
			}
		})
		res, err := localdns.NewRegistry(cfg, deps).SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: constant.DNSEngineSmartDNS})
		if err != nil || !res.OK || !res.Switched || res.ActiveEngine != constant.DNSEngineSmartDNS || len(res.MigratedItems) == 0 {
			t.Fatalf("SwitchEngine = (%+v, %v)", res, err)
		}
		if linked, port := singbox.InspectSingBoxDNSLocal(f.sbPath); !linked || port != 5353 {
			t.Fatalf("InspectSingBoxDNSLocal = (%v, %d)", linked, port)
		}
		sbRaw, _ := os.ReadFile(f.sbPath)
		if doc, _ := sboption.ParseDocument(sbRaw); doc.DNS.Optimistic == nil || *doc.DNS.Optimistic || doc.DNS.DisableCache == nil || !*doc.DNS.DisableCache {
			t.Fatal("optimistic/disable_cache mismatch")
		}
		if cb, _ := os.ReadFile(f.sdConf); !strings.Contains(string(cb), "force-AAAA-SOA yes") {
			t.Fatalf("smartdns.conf:\n%s", cb)
		}
		if rw, _ := os.ReadFile(filepath.Join(f.sdRules, "rewrites.conf")); !strings.Contains(string(rw), "nas.example.com/192.0.2.10") {
			t.Fatalf("rewrites missing:\n%s", rw)
		}
		testkit.AssertPerm0600(t, f.cfgPath)
		if loaded, err := config.Load(f.cfgPath); err != nil || loaded.DNS.GetEngine() != constant.DNSEngineSmartDNS {
			t.Fatalf("persisted engine = (%v, %v)", loaded, err)
		}
		pIdx, lIdx := slices.IndexFunc(steps, func(s string) bool { return strings.HasPrefix(s, "probe:bing.com") }), slices.Index(steps, "link_external")
		if pIdx < 0 || lIdx < 0 || pIdx > lIdx {
			t.Fatalf("probe must precede link_external: %v", steps)
		}
	})

	t.Run("guards_and_rollback", func(t *testing.T) {
		fDisk := newLocalDNSFixture(t, nil, false)
		diskDeps := fDisk.baseDeps(); diskDeps.SmartDNSBinPath = filepath.Join(fDisk.dir, "missing-sd")
		diskDeps.ReadMemInfo, diskDeps.ReadDiskSpace = memDisk(2048*mib, 1500*mib, 5)
		if _, err := localdns.NewRegistry(&config.Config{}, diskDeps).SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: constant.DNSEngineSmartDNS, ForceLowMemory: true}); err == nil {
			t.Fatal("expected disk guard rejection")
		}
		badReg := localdns.NewRegistry(&config.Config{}, localdns.EngineDeps{})
		for _, bad := range []string{"singbox", "SINGBOX", "unbound;rm -rf /"} {
			if _, err := badReg.SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: bad}); err == nil {
				t.Fatalf("expected %q rejected", bad)
			}
		}

		cfg := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAuto, DNSPort: 5353}}
		f := newLocalDNSFixture(t, cfg, false)
		sbWithLocal, _, _ := singbox.PatchDNSLocalJSON(sampleSingBoxConfigJSON(), true, 5353)
		testkit.WriteFile0600(t, f.sbPath, []byte(sbWithLocal))
		var linkedCalls atomic.Int32
		deps := f.baseDeps(); deps.ReadMemInfo, deps.ReadDiskSpace = memDisk(480*mib, 205*mib, 50)
		deps.ProbeResolutionFunc = func(string, string, time.Duration) ([]string, time.Duration, error) { return nil, 0, errors.New("timeout") }
		deps.SyncSingBoxDNSLocalFunc = patchSyncFn(func(useExt bool) { if useExt { linkedCalls.Add(1) } })
		if _, err := localdns.NewRegistry(cfg, deps).SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: constant.DNSEngineSmartDNS}); err == nil ||
			linkedCalls.Load() != 0 || f.svc.IsActive(ctx, constant.SmartDNSServiceName) {
			t.Fatalf("rollback failed: err=%v linked=%d", err, linkedCalls.Load())
		}
		if loaded, _ := config.Load(f.cfgPath); loaded.DNS.GetEngine() != constant.DNSEngineAuto {
			t.Fatalf("rolled back engine = %q", loaded.DNS.GetEngine())
		}
		sbAfter, _ := os.ReadFile(f.sbPath)
		if docAfter, _ := sboption.ParseDocument(sbAfter); docAfter.DNS.Optimistic == nil || *docAfter.DNS.Optimistic || docAfter.DNS.DisableCache == nil || !*docAfter.DNS.DisableCache {
			t.Fatal("rollback DoH bridge flags wrong")
		}
	})

	t.Run("port_shift_rollback_and_grace_wait", func(t *testing.T) {
		cfg := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAuto, DNSPort: 5353}}
		f := newLocalDNSFixture(t, cfg, false)
		var probedAddr string
		deps := f.baseDeps(); deps.ReadMemInfo, deps.ReadDiskSpace = memDisk(480*mib, 205*mib, 20)
		deps.CheckPortAvailableFunc = func(port int) bool { return port != 5353 }
		deps.ProbeDNSFunc = func(a string, _ time.Duration) error { probedAddr = a; return nil }
		deps.ProbeResolutionFunc = func(a, _ string, _ time.Duration) ([]string, time.Duration, error) { probedAddr = a; return []string{"192.0.2.1"}, 5 * time.Millisecond, nil }
		deps.SyncSingBoxDNSLocalFunc = patchSyncFn(nil)
		res, err := localdns.NewRegistry(cfg, deps).SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: constant.DNSEngineSmartDNS})
		if err != nil || probedAddr != "127.0.0.1:5354" || !strings.Contains(strings.Join(res.Warnings, ";"), "5354") {
			t.Fatalf("port shift: %+v %q %v", res, probedAddr, err)
		}
		if linked, lp := singbox.InspectSingBoxDNSLocal(f.sbPath); !linked || lp != 5354 {
			t.Fatalf("InspectSingBoxDNSLocal = (%v, %d)", linked, lp)
		}
		if loaded, _ := config.Load(f.cfgPath); loaded.DNS.GetDNSPort() != 5354 {
			t.Fatalf("persisted dns_port = %d", loaded.DNS.GetDNSPort())
		}

		cfgRB := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAuto, DNSPort: 5353}}
		fRB := newLocalDNSFixture(t, cfgRB, false)
		rbDeps := fRB.baseDeps(); rbDeps.CheckPortAvailableFunc = func(port int) bool { return port != 5353 }
		rbDeps.ProbeResolutionFunc = func(string, string, time.Duration) ([]string, time.Duration, error) { return nil, 0, errors.New("probe failed") }
		rbDeps.SyncSingBoxDNSLocalFunc = func(context.Context, string, string, bool, int) (bool, error) { return true, nil }
		if _, err := localdns.NewRegistry(cfgRB, rbDeps).SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: constant.DNSEngineSmartDNS}); err == nil {
			t.Fatal("expected SwitchEngine failure")
		}
		if loaded, _ := config.Load(fRB.cfgPath); loaded.DNS.GetDNSPort() != 5353 {
			t.Fatalf("rollback dns_port = %d", loaded.DNS.GetDNSPort())
		}

		cfgW := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAdGuard, DNSPort: 5353, Upstreams: []string{"https://223.5.5.5/dns-query"}}}
		fW := newLocalDNSFixture(t, cfgW, true)
		_ = fW.svc.Start(ctx, "AdGuardHome")
		var probes atomic.Int32
		var waitedAddr string
		wDeps := fW.baseDeps(); wDeps.PortReleasePollInterval = time.Millisecond; wDeps.ReadMemInfo, wDeps.ReadDiskSpace = memDisk(2048*mib, 1200*mib, 1024)
		wDeps.CheckPortAvailableFunc = func(port int) bool { return port != 5353 || probes.Add(1) >= 4 }
		wDeps.ProbeDNSFunc = func(a string, _ time.Duration) error { waitedAddr = a; return nil }
		wDeps.ProbeResolutionFunc = func(a, _ string, _ time.Duration) ([]string, time.Duration, error) { waitedAddr = a; return []string{"192.0.2.1"}, 2 * time.Millisecond, nil }
		wDeps.SyncSingBoxDNSLocalFunc = patchSyncFn(nil)
		resW, err := localdns.NewRegistry(cfgW, wDeps).SwitchEngine(ctx, localdns.SwitchRequest{TargetEngine: constant.DNSEngineSmartDNS})
		if err != nil || waitedAddr != "127.0.0.1:5353" || strings.Contains(strings.Join(resW.Warnings, ";"), "5354") {
			t.Fatalf("grace wait: %q %v %v", waitedAddr, resW.Warnings, err)
		}
		if loaded, _ := config.Load(fW.cfgPath); loaded.DNS.GetDNSPort() != 5353 {
			t.Fatalf("persisted dns_port = %d", loaded.DNS.GetDNSPort())
		}
	})
}

func TestDefaultDNSProbeDomain_BingCom(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. SmartDNS 引擎默认探测域名应为 bing.com
	cfg := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5353, Upstreams: []string{"https://223.5.5.5/dns-query"}}}
	f := newLocalDNSFixture(t, cfg, false)
	var probedDomain string
	deps := f.baseDeps()
	deps.ProbeDNSFunc = func(string, time.Duration) error { return nil }
	deps.ProbeResolutionFunc = func(_ string, domain string, _ time.Duration) ([]string, time.Duration, error) {
		probedDomain = domain
		return []string{"192.0.2.10"}, 2 * time.Millisecond, nil
	}
	deps.ProbeUpstreamListFunc = func(_ context.Context, ups []string, domain string, _ time.Duration) []adguard.UpstreamProbeItem {
		return []adguard.UpstreamProbeItem{{Address: ups[0], Healthy: true, Resolved: "192.0.2.10", LatencyMs: 2, Name: domain}}
	}
	rep := localdns.NewRegistry(cfg, deps).ActiveEngine().ProbeUpstreams(ctx, "")
	if rep == nil || rep.Domain != "bing.com" || probedDomain != "bing.com" {
		t.Fatalf("SmartDNS ProbeUpstreams default domain = (%v, probed=%q), want bing.com", rep, probedDomain)
	}

	// 2. Clash API 内部 DNS 探活默认优先探测 bing.com
	var queried []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		queried = append(queried, name)
		_ = json.NewEncoder(w).Encode(map[string]any{"Status": 0, "Answer": []map[string]any{{"Name": name, "Type": 1, "TTL": 60, "data": "198.51.100.10"}}})
	}))
	defer srv.Close()
	ok, _, detail := clashapi.NewClient(clashapi.Options{}).QueryDNSAcross(ctx, []string{srv.URL}, "", nil)
	if !ok || len(queried) == 0 || queried[0] != "bing.com" || !strings.Contains(detail, "bing.com") {
		t.Fatalf("Clash API QueryDNSAcross = (ok=%v, queried=%v, detail=%q), want first bing.com", ok, queried, detail)
	}
}
