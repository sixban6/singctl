// 文件职责：验证客户端 WebUI 看门狗参数 DTO、容灾配置持久化与手动保留开关接口。
package webui_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"singctl/internal/webui"
	"slices"
	"testing"

	"singctl/internal/config"
	"singctl/internal/singbox"
)

func TestBuildWatchdogConfigDTO_MatchesModernSingBoxGroups(t *testing.T) {
	dto := webui.BuildWatchdogConfigDTO(&config.Config{})

	if dto.Failover.PatrolInterval != 300 {
		t.Fatalf("expected default patrol_interval=300 (5m), got %d", dto.Failover.PatrolInterval)
	}
	if !dto.Failover.IsDefaultGroups {
		t.Fatal("expected zero-value config to report IsDefaultGroups=true")
	}
	if dto.Failover.ProbeTimeoutMs != 5000 {
		t.Fatalf("expected default probe_timeout_ms=5000, got %d", dto.Failover.ProbeTimeoutMs)
	}
	if dto.Failover.ConfirmRetries != 2 {
		t.Fatalf("expected default confirm_retries=2, got %d", dto.Failover.ConfirmRetries)
	}
	for _, excluded := range []string{"Game", "Game-TCP", "Game-UDP", "#Nodes"} {
		if slices.Contains(dto.Failover.Groups, excluded) {
			t.Fatalf("excluded/idle group %q must not appear in default failover groups: %v", excluded, dto.Failover.Groups)
		}
		if slices.Contains(dto.Failover.DefaultGroups, excluded) {
			t.Fatalf("excluded/idle group %q must not appear in default_groups: %v", excluded, dto.Failover.DefaultGroups)
		}
	}
	for _, expected := range []string{"#VPS", "Proxy", "AI"} {
		if !slices.Contains(dto.Failover.Groups, expected) {
			t.Fatalf("expected core sing-box group %q in default failover groups, got %v", expected, dto.Failover.Groups)
		}
	}
}

func TestHandleWatchdogConfigPut_PersistsAndReloadsFailoverParams(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	if err := os.WriteFile(cfgPath, []byte("mode: router\nwatchdog:\n  interval: 180\n"), 0600); err != nil {
		t.Fatal(err)
	}

	srv := webui.New(webui.Options{
		ConfigPath: cfgPath,
		Listen:     "127.0.0.1:0",
		Password:   "test-pass-123",
		Version:    "v1.14.105",
	})
	token := srv.SessionToken()

	putBody, _ := json.Marshal(map[string]any{
		"failover": map[string]any{
			"enabled":               true,
			"groups":                []string{"#VPS", "Proxy"},
			"has_groups":            true,
			"patrol_interval":       15,
			"probe_timeout_ms":      2000,
			"confirm_retries":       3,
			"auto_failback":         true,
			"failback_cooldown":     120,
			"max_failback_delay_ms": 450,
		},
	})
	req := httptest.NewRequest(http.MethodPut, "/api/watchdog/config", bytes.NewReader(putBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected PUT /api/watchdog/config 200, got %d: %s", rec.Code, rec.Body.String())
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Watchdog.Failover.PatrolInterval != 15 {
		t.Fatalf("expected patrol_interval=15 persisted, got %d", loaded.Watchdog.Failover.PatrolInterval)
	}
	if loaded.Watchdog.Failover.ProbeTimeoutMs != 2000 {
		t.Fatalf("expected probe_timeout_ms=2000 persisted, got %d", loaded.Watchdog.Failover.ProbeTimeoutMs)
	}
	if loaded.Watchdog.Failover.ConfirmRetries != 3 {
		t.Fatalf("expected confirm_retries=3 persisted, got %d", loaded.Watchdog.Failover.ConfirmRetries)
	}
	if !slices.Equal(loaded.Watchdog.Failover.Groups, []string{"#VPS", "Proxy"}) {
		t.Fatalf("expected groups [#VPS Proxy], got %v", loaded.Watchdog.Failover.Groups)
	}

	// Verify subsequent GET /api/watchdog returns the persisted values.
	getReq := httptest.NewRequest(http.MethodGet, "/api/watchdog", nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected GET /api/watchdog 200, got %d", getRec.Code)
	}
	var report struct {
		Config struct {
			Failover struct {
				PatrolInterval int      `json:"patrol_interval"`
				ProbeTimeoutMs int      `json:"probe_timeout_ms"`
				ConfirmRetries int      `json:"confirm_retries"`
				Groups         []string `json:"groups"`
			} `json:"failover"`
		} `json:"config"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Config.Failover.PatrolInterval != 15 || report.Config.Failover.ProbeTimeoutMs != 2000 || report.Config.Failover.ConfirmRetries != 3 {
		t.Fatalf("GET /api/watchdog returned mismatched values: %+v", report.Config.Failover)
	}
}

func TestHandleSbConfigPreserve_ToggleAndInitialBaseSnapshot(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	sbPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte("watchdog:\n  interval: 180\n"), 0600); err != nil {
		t.Fatal(err)
	}
	origJSON := `{"log":{"level":"warn"},"outbounds":[{"tag":"#DC","type":"direct"}]}`
	if err := os.WriteFile(sbPath, []byte(origJSON), 0600); err != nil {
		t.Fatal(err)
	}

	srv := webui.New(webui.Options{
		ConfigPath:        cfgPath,
		SingBoxConfigPath: sbPath,
		Listen:            "127.0.0.1:0",
		Password:          "test-pass-123",
		Version:           "v1.14.132",
	})
	token := srv.SessionToken()

	// 1. 默认开启 preserveManualConfig=true
	getReq := httptest.NewRequest(http.MethodGet, "/api/sbconfig", nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/sbconfig failed: %d", getRec.Code)
	}
	var getResp struct {
		PreserveManualConfig bool `json:"preserveManualConfig"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil || !getResp.PreserveManualConfig {
		t.Fatalf("expected default preserveManualConfig=true, got %+v (err=%v)", getResp, err)
	}

	// 2. 切换为关闭 (false) 并校验 0600 落盘与二次读取
	offBody, _ := json.Marshal(map[string]any{"preserve": false})
	putReq := httptest.NewRequest(http.MethodPut, "/api/sbconfig/preserve", bytes.NewReader(offBody))
	putReq.Header.Set("Authorization", "Bearer "+token)
	putReq.Header.Set("Content-Type", "application/json")
	putRec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/sbconfig/preserve failed: %d %s", putRec.Code, putRec.Body.String())
	}
	loadedCfg, err := config.Load(cfgPath)
	if err != nil || loadedCfg.Watchdog.ShouldPreserveManualConfig() {
		t.Fatalf("expected ShouldPreserveManualConfig=false after toggle off, err=%v", err)
	}

	// 3. 验证 EnsureInitialBaseSnapshot 在首次手动保存前自动固化原配置基线 (0600)
	singbox.EnsureInitialBaseSnapshot(sbPath)
	baseSnap, err := singbox.LoadBaseSnapshot(sbPath)
	if err != nil || baseSnap != origJSON {
		t.Fatalf("expected initial base snapshot %q, got %q (err=%v)", origJSON, baseSnap, err)
	}
}

func TestHandleWatchdogGuards_GetPutBatchAndStatusSummary(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	if err := os.WriteFile(cfgPath, []byte("gateway:\n  mode: main\n  side_router_ip: 192.168.1.2\nwatchdog:\n  interval: 180\n  sub_sync_interval: 1800\n"), 0600); err != nil {
		t.Fatal(err)
	}

	srv := webui.New(webui.Options{
		ConfigPath:              cfgPath,
		Listen:                  "127.0.0.1:0",
		Password:                "test-pass-123",
		Version:                 "v1.14.165",
		SkipAdGuardProbeForTest: true,
	})
	token := srv.SessionToken()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/watchdog returns 10 guardItems (delegated mode) & all true
	getRec := doReq(http.MethodGet, "/api/watchdog", nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/watchdog failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var report struct {
		Config struct {
			SubSyncEnabled  bool            `json:"sub_sync_enabled"`
			SubSyncInterval int             `json:"sub_sync_interval"`
			Guards          map[string]bool `json:"guards"`
			Failover        struct {
				Enabled bool `json:"enabled"`
			} `json:"failover"`
		} `json:"config"`
		GuardItems []struct {
			ID         string `json:"id"`
			Category   string `json:"category"`
			Enabled    bool   `json:"enabled"`
			Applicable bool   `json:"applicable"`
		} `json:"guardItems"`
		WebUI struct {
			Running  bool   `json:"running"`
			Embedded bool   `json:"embedded"`
			Listen   string `json:"listen"`
		} `json:"webui"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode GET /api/watchdog: %v", err)
	}
	if len(report.GuardItems) != 10 {
		t.Fatalf("expected 10 guardItems in delegated mode, got %d", len(report.GuardItems))
	}
	for k, v := range report.Config.Guards {
		if !v {
			t.Fatalf("expected default guard %q to be true", k)
		}
	}

	// 2. Unknown guard ID returns 400
	badRec := doReq(http.MethodPut, "/api/watchdog/config", map[string]any{
		"guards": map[string]bool{"unknown_guard_xyz": false},
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown guard ID, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 3. Individual toggle: disable singbox_dns, webui_guard, sub_sync, failover, tailscale_oom, side_router_failover
	putRec := doReq(http.MethodPut, "/api/watchdog/config", map[string]any{
		"guards": map[string]bool{
			config.GuardSingBoxDNS:         false,
			config.GuardWebUIGuard:         false,
			config.GuardSubSync:            false,
			config.GuardFailover:           false,
			config.GuardTailscaleOOM:       false,
			config.GuardSideRouterFailover: false,
		},
	})
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/watchdog/config guards failed: %d %s", putRec.Code, putRec.Body.String())
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Watchdog.Guards.IsSingBoxDNSEnabled() ||
		loaded.Watchdog.Guards.IsWebUIGuardEnabled() ||
		loaded.Watchdog.IsSubSyncEnabled() ||
		loaded.Watchdog.Failover.IsEnabled() ||
		loaded.SafeCommit.IsProtectTailscaleOOM() ||
		loaded.Gateway.IsSideRouterFailoverEnabled() {
		t.Fatalf("expected toggled guards to persist as false, got %+v", loaded.WatchdogGuardStates())
	}
	if loaded.Watchdog.SubSyncInterval != 1800 {
		t.Fatalf("expected custom sub_sync_interval=1800 preserved when disabling sub_sync, got %d", loaded.Watchdog.SubSyncInterval)
	}

	// Re-enable sub_sync -> sub_sync_enabled=true and interval=1800 preserved
	reRec := doReq(http.MethodPut, "/api/watchdog/config", map[string]any{
		"guards": map[string]bool{config.GuardSubSync: true},
	})
	if reRec.Code != http.StatusOK {
		t.Fatalf("re-enable sub_sync failed: %d", reRec.Code)
	}
	loaded2, _ := config.Load(cfgPath)
	if !loaded2.Watchdog.IsSubSyncEnabled() || loaded2.Watchdog.SubSyncInterval != 1800 {
		t.Fatalf("expected sub_sync re-enabled with preserved 1800s, got enabled=%v interval=%d",
			loaded2.Watchdog.IsSubSyncEnabled(), loaded2.Watchdog.SubSyncInterval)
	}

	// 4. GET /api/status reports enabledGuards and totalGuards
	stRec := doReq(http.MethodGet, "/api/status?fresh=1", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/status failed: %d", stRec.Code)
	}
	var statusResp struct {
		Daemon struct {
			EnabledGuards int `json:"enabledGuards"`
			TotalGuards   int `json:"totalGuards"`
		} `json:"daemon"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if statusResp.Daemon.TotalGuards != 10 || statusResp.Daemon.EnabledGuards != 5 {
		t.Fatalf("expected daemon status enabledGuards=5 totalGuards=10, got %+v", statusResp.Daemon)
	}

	// 5. Batch all_guards=false then all_guards=true restores clean state
	batchOff := doReq(http.MethodPut, "/api/watchdog/config", map[string]any{"all_guards": false})
	if batchOff.Code != http.StatusOK {
		t.Fatalf("batch all_guards=false failed: %d", batchOff.Code)
	}
	loadedOff, _ := config.Load(cfgPath)
	if en, tot, _ := loadedOff.WatchdogGuardCounts(); en != 0 || tot != 10 {
		t.Fatalf("expected 0/10 after all_guards=false, got %d/%d", en, tot)
	}

	batchOn := doReq(http.MethodPut, "/api/watchdog/config", map[string]any{"all_guards": true})
	if batchOn.Code != http.StatusOK {
		t.Fatalf("batch all_guards=true failed: %d", batchOn.Code)
	}
	loadedOn, _ := config.Load(cfgPath)
	if en, tot, _ := loadedOn.WatchdogGuardCounts(); en != 10 || tot != 10 || !loadedOn.Watchdog.Guards.IsEmpty() {
		t.Fatalf("expected 10/10 and clean Guards after all_guards=true, got %d/%d (%+v)", en, tot, loadedOn.Watchdog.Guards)
	}
}
