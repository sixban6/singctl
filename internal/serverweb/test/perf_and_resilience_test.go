// 文件职责：覆盖服务端 SWR 有界单飞缓存、磁盘/systemd 假死韧性、嗅探版本号失效链路与性能基准测试。
package serverweb_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/fleet"
	"singctl/internal/heal"
	"singctl/internal/serverweb"
	"singctl/internal/sniff"
	"singctl/internal/subhub"
	"singctl/internal/testkit"
)

func TestSniffTrackerAndGeoConcurrency_NonBlockingAndFlush(t *testing.T) {
	ctx, tmpDir := t.Context(), t.TempDir()
	sniffFile, geoFile := filepath.Join(tmpDir, ".serverweb_sniff.json"), filepath.Join(tmpDir, ".serverweb_geo_cache.json")
	staleTmp, freshTmp := filepath.Join(tmpDir, ".serverweb_sniff.json.12345.tmp"), filepath.Join(tmpDir, ".serverweb_sniff.json.99999.tmp")
	testkit.WriteFile0600(t, staleTmp, nil)
	oldTime := time.Now().Add(-5 * time.Minute)
	_ = os.Chtimes(staleTmp, oldTime, oldTime)
	testkit.WriteFile0600(t, freshTmp, []byte("{}"))

	serverweb.CleanupStaleServerWebTmpFiles(tmpDir)
	if _, err := os.Stat(staleTmp); !os.IsNotExist(err) {
		t.Fatalf("stale tmp not cleaned")
	}
	if _, err := os.Stat(freshTmp); err != nil {
		t.Fatalf("fresh tmp removed: %v", err)
	}
	_ = os.Remove(freshTmp)

	geo := serverweb.NewIPGeoResolver(geoFile)
	lim := serverweb.NewIPLimiter(3, 10*time.Minute, 15*time.Minute, filepath.Join(tmpDir, "bans.json"))
	defer lim.Close()
	tracker := serverweb.NewSniffTracker(geo, lim, sniffFile)
	tracker.EnableSystemProbe = false
	geo.SeedCountry("198.51.100.10", "US")
	geo.SeedCountry("203.0.113.20", "JP")
	tracker.Observe("198.51.100.10", "TLS/443 伪装回落嗅探", "masqueraded", 3)
	tracker.Observe("203.0.113.20", "SSH 暴力破解", "banned", 5)

	var wg sync.WaitGroup
	for i := range 8 {
		w := i
		wg.Go(func() {
			for j := range 20 {
				if j%2 == 0 {
					geo.SeedCountry("192.0.2.50", "US")
					tracker.MarkTrustedClientIPs("192.0.2.50")
				} else {
					tracker.Observe("198.51.100.10", "TLS/443 伪装回落嗅探", "masqueraded", 1)
				}
				_ = tracker.Snapshot(ctx, "192.0.2.50")
				if w == 0 && j%10 == 0 {
					tracker.Flush()
					geo.Flush()
				}
			}
		})
	}
	wg.Wait()
	tracker.Flush()
	geo.Flush()

	if rawSniff, err := os.ReadFile(sniffFile); err != nil || bytes.Contains(rawSniff, []byte("\n  ")) {
		t.Fatalf("sniff file compact check failed: %v", err)
	}
	testkit.AssertPerm0600(t, sniffFile, geoFile)
	reloadedGeo := serverweb.NewIPGeoResolver(geoFile)
	reloadedSniff := serverweb.NewSniffTracker(reloadedGeo, nil, sniffFile)
	reloadedSniff.EnableSystemProbe = false
	if reloadedSniff.SnapshotForNode(ctx, "all", false).TotalSniffIPs != 2 || reloadedGeo.Resolve("198.51.100.10").CountryCode != "US" {
		t.Fatal("reload persistence mismatch")
	}
}

func TestParseSystemdShowBatchOutput_And_HealCache(t *testing.T) {
	parsed := serverweb.ParseSystemdShowBatchOutput("Id=caddy.service\nActiveState=active\nMainPID=568\nActiveEnterTimestamp=Mon 2026-11-16 15:06:25 EST\n\nId=sing-box.service\nActiveState=active\nMainPID=571\nActiveEnterTimestamp=\n\nId=singctl-sub.service\nActiveState=inactive\nMainPID=0\nActiveEnterTimestamp=n/a\n\nId=wireproxy.service\nActiveState=active\nMainPID=983\nActiveEnterTimestamp=Mon 2026-11-16 15:07:37 EST\n")
	if len(parsed) != 4 || !parsed["caddy"].Running || parsed["caddy"].PID != "568" || parsed["caddy"].Uptime == "" ||
		!parsed["sing-box"].Running || parsed["sing-box"].Uptime != "" || parsed["singctl-sub"].Running || parsed["wireproxy"].PID != "983" {
		t.Fatalf("parsed=%+v", parsed)
	}
	srv, _ := testkit.NewTestServerWeb(t)
	srv.SetDeps(serverweb.Deps{HealScanner: func(context.Context, string, string) heal.StatusReport {
		return heal.StatusReport{CheckedAt: "2026-11-17T04:01:00Z", Posture: heal.PostureHealthy, PostureLabel: "fresh-scan-label"}
	}})
	srv.SeedHealCache(&heal.StatusReport{CheckedAt: "2026-11-17T04:00:00Z", Posture: heal.PostureHealthy, PostureLabel: "cached-sentinel-label"}, time.Now())
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/heal/status", nil), http.StatusOK, "cached-sentinel-label")
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/heal/status?refresh=1", nil), http.StatusOK, "fresh-scan-label")
}

func TestLoginAndStatus_SurviveTotalDiskAndSystemdStall(t *testing.T) {
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		testkit.WriteFile0600(t, o.ConfigPath, []byte("server:\n  node_domain: \"node.example.com\"\n  substore_domain: \"sub.example.com\"\n  web_admin:\n    path: \"/sr/testpanel\"\n    username: \"opsadmin\"\n    password: \"Password123\"\n"))
	})
	auditPath := filepath.Join(tmpDir, ".serverweb_audit.json")
	srv.SeedStatusCaches(map[string]string{"caddy": "2.9.1", "singbox": "1.12.0", "subhub": "1.14.130", "warp": "1.0.9"},
		[]serverweb.CertHealth{{Domain: "sub.example.com", Status: "healthy", DaysRemaining: 80}})

	blockCh := make(chan struct{})
	stalledWrite := func(path string, data []byte) error { <-blockCh; return fsx.WriteAtomic0600(path, data) }
	srv.AuditManager().SetWriteFunc(stalledWrite)
	srv.Limiter().SetWriteFunc(stalledWrite)
	srv.SetDeps(serverweb.Deps{
		ConfigLoader: func(p string) (*config.Config, error) { <-blockCh; return config.Load(p) },
		StatusProber: func() map[string]serverweb.ServiceProbeSnapshot {
			<-blockCh
			return map[string]serverweb.ServiceProbeSnapshot{"caddy": {Running: true, PID: "101"}, "sing-box": {Running: true, PID: "102"}}
		},
	})
	srv.InvalidateConfigCache()
	srv.AuditManager().Record("127.0.0.1", "WARP 巡检模拟慢盘写入")

	t0 := time.Now()
	if badRec := testkit.DoJSONReq(t, srv.Mux, http.MethodPost, "/api/server/login", `{"username":"opsadmin","password":"WrongPassword"}`, "RemoteAddr", "198.51.100.42:54321"); badRec.Code != http.StatusUnauthorized || time.Since(t0) > 300*time.Millisecond {
		t.Fatalf("bad login %d in %v", badRec.Code, time.Since(t0))
	}
	t1 := time.Now()
	okRec := testkit.DoJSONReq(t, srv.Mux, http.MethodPost, "/api/server/login", `{"username":"opsadmin","password":"Password123"}`, "RemoteAddr", "198.51.100.42:54322")
	cookies := okRec.Result().Cookies()
	if okRec.Code != http.StatusOK || time.Since(t1) > 300*time.Millisecond || len(cookies) == 0 {
		t.Fatalf("ok login %d in %v cookies=%d", okRec.Code, time.Since(t1), len(cookies))
	}

	t2 := time.Now()
	stReq := httptest.NewRequest(http.MethodGet, "/api/server/status", nil)
	stReq.RemoteAddr = "198.51.100.42:54323"
	for _, c := range cookies {
		stReq.AddCookie(c)
	}
	stRec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(stRec, stReq)
	testkit.CheckResp(t, stRec, http.StatusOK, "sub.example.com")
	if time.Since(t2) > 1500*time.Millisecond {
		t.Fatalf("status stalled %v", time.Since(t2))
	}

	close(blockCh)
	srv.AuditManager().Flush()
	srv.Limiter().Close()
	testkit.AssertPerm0600(t, auditPath)
	if len(serverweb.NewAuditManager(auditPath).List()) < 3 {
		t.Fatal("expected 3 flushed audit entries")
	}
}

func TestWarpWatchdogOnce_SWRNonBlocking_And_FleetInvalidation(t *testing.T) {
	srv, _ := testkit.NewTestServerWeb(t)
	srv.SubStore().AllowLoopbackRemote = true
	var legacyChecks atomic.Int32
	srv.SetDeps(serverweb.Deps{WarpWatchdogDeps: &serverweb.WarpWatchdogDeps{
		HasLegacyFscarmen: func() bool { legacyChecks.Add(1); return false },
		ProbeRealTargets:  func(time.Duration) (string, string, error) { return "198.51.100.10", "LAX", nil },
	}})
	for range 5 {
		srv.RunWarpWatchdogTick(t.Context())
	}
	if legacyChecks.Load() != 1 {
		t.Fatalf("HasLegacyFscarmen=%d", legacyChecks.Load())
	}

	cookies := testkit.DoJSONReq(t, srv.Mux, http.MethodPost, "/api/server/login", `{"username":"opsadmin","password":"Password123"}`, "RemoteAddr", "198.51.100.88:50001").Result().Cookies()
	authedGet := func(url string, max time.Duration, want string) {
		t0 := time.Now()
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.RemoteAddr = "198.51.100.88:50002"
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srv.Mux.ServeHTTP(rec, req)
		if want != "" {
			testkit.CheckResp(t, rec, http.StatusOK, want)
		} else {
			testkit.AssertStatus(t, rec, http.StatusOK)
		}
		if d := time.Since(t0); d > max {
			t.Fatalf("GET %s took %v > %v", url, d, max)
		}
	}

	var warpFetchCalls, healCalls atomic.Int32
	srv.SetDeps(serverweb.Deps{
		WarpPortChecker: func() bool { return true },
		WarpExitFetcher: func(time.Duration) (string, string, string, bool) {
			warpFetchCalls.Add(1)
			time.Sleep(450 * time.Millisecond)
			return "198.51.100.200", "SJC", "", true
		},
		HealScanner: func(context.Context, string, string) heal.StatusReport {
			healCalls.Add(1)
			time.Sleep(450 * time.Millisecond)
			return heal.StatusReport{Posture: heal.PostureHealthy, PostureLabel: "fresh-scan"}
		},
	})
	srv.SeedWarpExitCache("198.51.100.100", "LAX", time.Now().Add(-10*time.Minute))
	srv.SeedHealCache(&heal.StatusReport{Posture: heal.PostureHealthy, PostureLabel: "stale-cached"}, time.Now().Add(-10*time.Minute))
	authedGet("/api/server/warp/routing", 120*time.Millisecond, "198.51.100.100")
	authedGet("/api/server/heal/status", 120*time.Millisecond, "stale-cached")

	var slowUpstream atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if slowUpstream.Load() {
			time.Sleep(450 * time.Millisecond)
		}
		_, _ = w.Write([]byte("vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=none#DemoNode\n"))
	}))
	defer upstream.Close()
	_, _ = srv.SubStore().UpsertSource(t.Context(), subhub.SourceUpsertInput{Name: "ext-sub", DisplayName: "Ext Sub", Source: "remote", URL: upstream.URL + "/sub", Enabled: new(true)})
	srv.SubStore().CacheTTL = time.Millisecond
	time.Sleep(5 * time.Millisecond)
	slowUpstream.Store(true)
	authedGet("/api/server/subscriptions", 120*time.Millisecond, "")
	srv.SniffTracker().Observe("198.51.100.222", "TLS/443 握手探测", "masqueraded", 4)
	authedGet("/api/server/security/sniffers", 120*time.Millisecond, "")
	time.Sleep(550 * time.Millisecond)
	authedGet("/api/server/warp/routing", time.Second, "198.51.100.200")
	authedGet("/api/server/heal/status", time.Second, "fresh-scan")
	if warpFetchCalls.Load() != 1 || healCalls.Load() != 1 {
		t.Fatalf("single-flight warp=%d heal=%d", warpFetchCalls.Load(), healCalls.Load())
	}

	tracker := srv.SniffTracker()
	for i := range 200 {
		ip := fmt.Sprintf("198.51.%d.%d", (i/250)+100, (i%250)+1)
		srv.GeoResolver().SeedCountry(ip, "US")
		tracker.Observe(ip, "TLS/443 伪装回落嗅探", "masqueraded", i+1)
	}
	ctx := t.Context()
	if tracker.Snapshot(ctx).TotalSniffIPs != 200 {
		t.Fatal("expected 200 sniff IPs")
	}
	rb := tracker.SnapshotRebuilds()
	for range 10 {
		_ = tracker.Snapshot(ctx)
	}
	if tracker.SnapshotRebuilds() != rb {
		t.Fatal("expected cached Snapshot")
	}
	_, _ = srv.FleetManager().Store.Upsert(fleet.UpsertInput{ID: "tokyo-1", Name: "Tokyo Node", Host: "203.0.113.150", User: "root", Password: "pw"})
	foundTokyo := false
	for _, n := range tracker.Snapshot(ctx).Nodes {
		if n.ID == "tokyo-1" {
			foundTokyo = true
		}
	}
	if !foundTokyo {
		t.Fatal("fleet.Store Upsert did not invalidate sniff snapshot")
	}
	_ = sniff.TimeLayout
}

func BenchmarkSniffTracker_Snapshot_500IPs(b *testing.B) {
	tmpDir := b.TempDir()
	geo := serverweb.NewIPGeoResolver(filepath.Join(tmpDir, "geo.json"))
	limiter := serverweb.NewIPLimiter(3, 10*time.Minute, 15*time.Minute, filepath.Join(tmpDir, "ban.json"))
	defer limiter.Close()
	tracker := serverweb.NewSniffTracker(geo, limiter, filepath.Join(tmpDir, "sniff.json"))
	tracker.EnableSystemProbe = false
	countries := []string{"US", "JP", "SG", "DE", "NL"}
	for i := range 500 {
		ip := fmt.Sprintf("198.51.%d.%d", (i/250)+10, (i%250)+1)
		geo.SeedCountry(ip, countries[i%len(countries)])
		tracker.Observe(ip, "TLS/443 伪装回落嗅探", "masqueraded", (i%20)+1)
	}
	ctx := b.Context()
	_ = tracker.Snapshot(ctx)
	b.ReportAllocs()
	for b.Loop() {
		if snap := tracker.Snapshot(ctx); snap.TotalSniffIPs != 500 {
			b.Fatalf("got %d", snap.TotalSniffIPs)
		}
	}
}
