// 文件职责：覆盖服务端单机 WARP 分流 HTTP 接口、40000 端口防黑洞拦截、三阶段看门狗熔断回切与手动换 IP 横幅清理单测。
package serverweb_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/serverweb"
	"singctl/internal/telemetry"
	"singctl/internal/testkit"
)

func mockClashConnServer(t *testing.T, conns []map[string]any, onDelete func(id string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": conns})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			onDelete(strings.TrimPrefix(r.URL.Path, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWarpRoutingHandlers_GuardAndQuickSwitch(t *testing.T) {
	tpl, _ := deploy.TemplateFiles.ReadFile("templates/server_config.json")
	evicted := 0
	clashMock := mockClashConnServer(t, []map[string]any{{
		"id": "missav-stream-1", "upload": 100, "download": 2048, "chains": []string{"DC"}, "rule": "final",
		"metadata": map[string]any{"type": "hysteria2", "host": "missav.ws", "destinationIP": "198.51.100.30"},
	}}, func(string) { evicted++ })

	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "config.json")
	})
	testkit.WriteFile0600(t, filepath.Join(tmpDir, "config.json"), []byte(strings.ReplaceAll(string(tpl), telemetry.DefaultControllerAddr, strings.TrimPrefix(clashMock.URL, "http://"))))

	warpHealthy := false
	srv.SetDeps(serverweb.Deps{
		WarpApplyDeps: &deploy.LiveWarpApplyDeps{CheckWarpPort: func() bool { return warpHealthy }, ValidateConfig: func(string) error { return nil }, IsServiceActive: func() bool { return false }, ReloadService: func(bool) error { return nil }},
		WarpDaemonProbe: func(bool) serverweb.WarpDaemonStatus {
			return serverweb.WarpDaemonStatus{Installed: true, Running: warpHealthy, TunnelHealthy: warpHealthy, SocksPort: 40000, WarpIP: "198.51.100.88", WarpLoc: "SJC"}
		},
	})

	rec := testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/warp/routing", nil), http.StatusOK)
	statusResp := testkit.DecodeJSON[serverweb.WarpRoutingStatusResponse](t, rec)
	if len(statusResp.Presets) != 16 {
		t.Fatalf("expected 16 presets, got %d", len(statusResp.Presets))
	}
	hkFound := false
	for _, p := range statusResp.Presets {
		if p.ID == "hk_edu" {
			hkFound = true
			if !p.DefaultEnabled || !p.Enabled {
				t.Fatalf("expected hk_edu defaultEnabled=true enabled=true, got %+v", p)
			}
		}
	}
	if !hkFound {
		t.Fatal("missing hk_edu preset in /api/server/warp/routing")
	}
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/warp/quick-switch", `{"target":"https://missav.ws/dm13/cn","outbound":"WARP"}`), http.StatusConflict)
	warpHealthy = true
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/warp/quick-switch", `{"target":"https://missav.ws/dm13/cn","outbound":"WARP"}`), http.StatusOK)
	if loadedCfg, _ := config.Load(filepath.Join(tmpDir, "singctl.yaml")); evicted != 1 || !loadedCfg.Server.WarpRouting.IsPresetEnabled("missav", false) {
		t.Fatalf("evicted=%d preset=%v", evicted, loadedCfg.Server.WarpRouting)
	}
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/warp/connections?q=missav", nil), http.StatusOK, "missav.ws")

	putRec := testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPut, "/api/server/warp/routing", `{"mode":"split","presets":{"hk_edu":false},"warpDomains":[],"warpCidrs":[],"directDomains":[],"directCidrs":[]}`), http.StatusOK)
	putResp := testkit.DecodeJSON[serverweb.WarpRoutingStatusResponse](t, putRec)
	for _, p := range putResp.Presets {
		if p.ID == "hk_edu" && p.Enabled {
			t.Fatalf("expected hk_edu disabled after PUT, got %+v", p)
		}
	}
	if loadedCfg, _ := config.Load(filepath.Join(tmpDir, "singctl.yaml")); loadedCfg.Server.WarpRouting.IsPresetEnabled("hk_edu", true) {
		t.Fatalf("expected hk_edu persisted false in singctl.yaml, got %+v", loadedCfg.Server.WarpRouting)
	}
}

func TestWarpWatchdog_ThreeStageSelfHealAndAutoRecovery(t *testing.T) {
	tpl, _ := deploy.TemplateFiles.ReadFile("templates/server_config.json")
	var evictedIDs []string
	clashMock := mockClashConnServer(t, []map[string]any{
		{"id": "x-stream-1", "upload": 100, "download": 2048, "chains": []string{"WARP"}, "rule": "rule-x", "metadata": map[string]any{"type": "hysteria2", "host": "x.com", "destinationIP": "198.51.100.40"}},
		{"id": "dc-stream-1", "upload": 50, "download": 512, "chains": []string{"DC"}, "rule": "final", "metadata": map[string]any{"type": "vless", "host": "example.com", "destinationIP": "203.0.113.50"}},
	}, func(id string) { evictedIDs = append(evictedIDs, id) })

	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "config.json")
		testkit.WriteFile0600(t, o.ConfigPath, []byte("server:\n  node_domain: \"node.example.com\"\n  substore_domain: \"sub.example.com\"\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\n  warp_routing:\n    mode: split\n    presets:\n      missav: true\n      x: true\n"))
	})
	sbCfgPath := filepath.Join(tmpDir, "config.json")
	testkit.WriteFile0600(t, sbCfgPath, []byte(strings.ReplaceAll(string(tpl), telemetry.DefaultControllerAddr, strings.TrimPrefix(clashMock.URL, "http://"))))

	probeHealthy, switchCalls, rotateCalls := false, 0, 0
	srv.SetDeps(serverweb.Deps{
		WarpApplyDeps: &deploy.LiveWarpApplyDeps{CheckWarpPort: func() bool { return true }, ValidateConfig: func(string) error { return nil }, IsServiceActive: func() bool { return false }, ReloadService: func(bool) error { return nil }},
		WarpWatchdogDeps: &serverweb.WarpWatchdogDeps{
			HasLegacyFscarmen: func() bool { return false },
			ProbeRealTargets: func(time.Duration) (string, string, error) {
				if probeHealthy {
					return "198.51.100.99", "LAX", nil
				}
				return "", "", os.ErrDeadlineExceeded
			},
			SwitchEndpoint: func() (string, string, string, error) { switchCalls++; return "", "", "", os.ErrDeadlineExceeded },
			RotateIdentity: func() (string, string, error) { rotateCalls++; return "", "", os.ErrDeadlineExceeded },
		},
	})

	ctx := t.Context()
	srv.RunWarpWatchdogTick(ctx)
	if switchCalls != 0 || rotateCalls != 0 || srv.ProbeWarpDaemon(false).DegradedFallback {
		t.Fatal("tick 1 should debounce")
	}
	if rawSB, _ := os.ReadFile(sbCfgPath); !strings.Contains(string(rawSB), `"8.8.8.8/32"`) || !strings.Contains(string(rawSB), `"sub.example.com"`) {
		t.Fatal("missing DC exemptions")
	}
	srv.RunWarpWatchdogTick(ctx)
	if switchCalls != 1 || rotateCalls != 1 || !srv.ProbeWarpDaemon(false).DegradedFallback {
		t.Fatalf("stage1/2/3 failed: switch=%d rotate=%d", switchCalls, rotateCalls)
	}
	if rawBypassed, _ := os.ReadFile(sbCfgPath); strings.Contains(string(rawBypassed), `"outbound": "WARP"`) || len(evictedIDs) != 1 || evictedIDs[0] != "x-stream-1" {
		t.Fatalf("circuit break evicted=%v", evictedIDs)
	}
	probeHealthy = true
	srv.RunWarpWatchdogTick(ctx)
	if srv.ProbeWarpDaemon(false).DegradedFallback {
		t.Fatal("DegradedFallback should clear")
	}
	if rawRec, _ := os.ReadFile(sbCfgPath); !strings.Contains(string(rawRec), `"rule-x"`) || !strings.Contains(string(rawRec), `"outbound": "WARP"`) {
		t.Fatal("WARP rules not restored")
	}
}

func TestHandleStatus_And_WarpRekeyClearsStaleBadge(t *testing.T) {
	srv, _ := testkit.NewTestServerWeb(t)
	start := time.Now()
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/status", nil), http.StatusOK)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("status took %v", time.Since(start))
	}
	srv.SeedWarpExitCache("2001:db8::1", "LAX", time.Now())
	healedOnce := false
	srv.SetDeps(serverweb.Deps{WarpWatchdogDeps: &serverweb.WarpWatchdogDeps{
		HasLegacyFscarmen: func() bool { return false },
		ProbeRealTargets: func(time.Duration) (string, string, error) {
			if healedOnce {
				return "2001:db8::1", "LAX", nil
			}
			return "", "", os.ErrDeadlineExceeded
		},
		SwitchEndpoint: func() (string, string, string, error) {
			healedOnce = true
			return "162.159.192.1:2408", "2001:db8::1", "LAX", nil
		},
	}})
	srv.RunWarpWatchdogTick(t.Context())
	srv.RunWarpWatchdogTick(t.Context())

	gotPrevIP := ""
	srv.SetDeps(serverweb.Deps{
		WarpRotateIdentity: func(prev string) (string, string, error) { gotPrevIP = prev; return "2001:db8::2", "SJC", nil },
		WarpPortChecker:    func() bool { return true },
	})
	rec := testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/warp/action", `{"action":"rekey"}`), http.StatusOK, "2001:db8::1 → 2001:db8::2", `"warpIp":"2001:db8::2"`, `"warpLoc":"SJC"`)
	p := testkit.DecodeJSONMap(t, rec)["daemon"].(map[string]any)
	if gotPrevIP != "2001:db8::1" || p["autoHealStatus"] != nil && p["autoHealStatus"] != "" || p["lastHealedAt"] != nil && p["lastHealedAt"] != "" {
		t.Fatalf("rekey prev=%q daemon=%v", gotPrevIP, p)
	}
}
