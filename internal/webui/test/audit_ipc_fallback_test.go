// 文件职责：TDD 回归测试 WebUI 优先走 Unix Socket Audit IPC（零本地状态文件依赖、配置重载联动），以及 IPC 中途停止后无缝降级本地 Collector 返回 200。
package webui_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func newTempWebSock(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "scwebipc-*")
	testkit.AssertNoErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "a.sock")
}

func seedWebCollector(t *testing.T, ip, host string, dn int64) (*audit.Collector, *audit.AppCatalogStore, time.Time) {
	t.Helper()
	dir := t.TempDir()
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 3, 21, 0, 0, 0, loc)
	sTS := now.Format(time.RFC3339)

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{"id": "c-" + ip, "upload": 8192, "download": dn, "start": sTS, "chains": []string{"DIRECT"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "sourceIP": ip, "destinationIP": "203.0.113.55", "destinationPort": "443", "host": host}},
				{"id": "c-peer", "upload": 4096, "download": 65536, "start": sTS, "chains": []string{"DIRECT"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.51", "destinationIP": "203.0.113.56", "destinationPort": "443", "host": "api.github.com"}},
			},
		})
	}))
	t.Cleanup(clashSrv.Close)

	store := audit.NewAppCatalogStore(filepath.Join(dir, "app-catalog.yaml"), audit.WithBaseYAML(configs.DefaultAppCatalogYAML))
	col := audit.NewCollector(&config.Config{})
	col.SetAppCatalogStoreForTest(store)
	col.SetEndpointsForTest([]string{clashSrv.URL}, "", filepath.Join(dir, "audit-state.json"))
	col.SetProfileHistoryPathForTest(filepath.Join(dir, "profile-history.json"), 64<<10)
	col.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	col.SetNowFuncForTest(func() time.Time { return now })
	chk(t, col.SampleActiveConnections(t.Context()), "seed collector for", ip)
	return col, store, now
}

func TestWebUI_AuditIPCDirectServingWithoutLocalCollector(t *testing.T) {
	t.Parallel()
	dmCol, store, _ := seedWebCollector(t, "192.168.1.50", "www.youtube.com", 524288)
	cfgPath := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))
	cfg, err := config.Load(cfgPath)
	testkit.AssertNoErr(t, err)

	sockPath := newTempWebSock(t)
	var reloadCount atomic.Int32
	ipcSrv := audit.NewIPCServer(sockPath, dmCol, func() *config.Config { return cfg }, func() {
		reloadCount.Add(1)
	})
	testkit.AssertNoErr(t, ipcSrv.Start(t.Context()))
	t.Cleanup(func() { _ = ipcSrv.Close(context.Background()) })

	// WebUI 不注入本地 AuditCollector，仅配置 AuditIPCSocketPath！
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "ipc-test-secret"
		o.AuditIPCSocketPath = sockPath
		o.DisableAuditIPC = false
		o.AppCatalogStoreForTest = store
	})
	tk := srv.SessionToken()

	// 1. GET /api/audit 直接从 dm 的 IPC 返回 192.168.1.50 的 www.youtube.com
	auditRep := doJSON[audit.Report](t, srv, http.MethodGet, "/api/audit?fresh=1", nil, tk)
	foundYT := false
	for _, f := range auditRep.Flows {
		if f.DeviceIP == "192.168.1.50" && f.Target == "www.youtube.com" {
			foundYT = true
		}
	}
	chk(t, foundYT, "GET /api/audit must serve live flow from dm via IPC", auditRep.Flows)

	// 2. GET /api/audit/profiles/overview
	ov := doJSON[audit.HouseProfileOverview](t, srv, http.MethodGet, "/api/audit/profiles/overview?range=24h&fresh=1", nil, tk)
	chk(t, len(ov.Devices) >= 2, "overview via IPC must include dm devices", ov.Devices)

	// 3. GET /api/audit/device-profile
	prof := doJSON[audit.DeviceProfileReport](t, srv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range=24h", nil, tk)
	chk(t, prof.DeviceIP == "192.168.1.50" && prof.DownloadBytes >= 524288, "device profile via IPC mismatch", prof)

	// 4. POST /api/audit/profiles/merge（合法返回 200；非法 IP 语义错误返回 400 不触发静默降级）
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge", map[string]any{"primaryIp": "bad", "aliasIp": "192.168.1.51"}, http.StatusBadRequest, tk)
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge", map[string]any{"primaryIp": "192.168.1.50", "aliasIp": "192.168.1.51"}, http.StatusOK, tk)

	// 5. POST /api/audit/profiles/split
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/split", map[string]any{"ipA": "192.168.1.50", "ipB": "192.168.1.51"}, http.StatusOK, tk)

	// 6. 配置变更通知 dm 热重载
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge-config", map[string]any{"enabled": true, "autoThreshold": 85}, http.StatusOK, tk)
	chk(t, reloadCount.Load() >= 1, "config mutation must notify dm via IPC reload", reloadCount.Load())

	// 7. DELETE /api/audit/device-profile
	delBody := doJSON[map[string]any](t, srv, http.MethodDelete, "/api/audit/device-profile", map[string]any{"deviceIp": "192.168.1.50"}, tk)
	chk(t, delBody["cleared"] == true, "DELETE over IPC must clear dm profile", delBody)
}

func TestWebUI_AuditIPCTransparentFallbackWhenServerStopsMidFlight(t *testing.T) {
	t.Parallel()
	dmCol, _, _ := seedWebCollector(t, "192.168.1.50", "www.youtube.com", 524288)
	fallbackCol, _, _ := seedWebCollector(t, "192.168.1.99", "api.bilibili.com", 777777)

	cfgPath := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))
	cfg, err := config.Load(cfgPath)
	testkit.AssertNoErr(t, err)

	sockPath := newTempWebSock(t)
	ipcSrv := audit.NewIPCServer(sockPath, dmCol, func() *config.Config { return cfg }, nil)
	testkit.AssertNoErr(t, ipcSrv.Start(t.Context()))

	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "ipc-fallback-secret"
		o.AuditIPCSocketPath = sockPath
		o.DisableAuditIPC = false
		o.AuditCollector = fallbackCol
	})
	tk := srv.SessionToken()

	// 阶段 1：IPC 存活时，优先命中 dmCol（192.168.1.50），而非 fallbackCol（192.168.1.99）
	rep1 := doJSON[audit.Report](t, srv, http.MethodGet, "/api/audit?fresh=1", nil, tk)
	hasDM, hasFB := false, false
	for _, f := range rep1.Flows {
		if f.DeviceIP == "192.168.1.50" {
			hasDM = true
		}
		if f.DeviceIP == "192.168.1.99" {
			hasFB = true
		}
	}
	chk(t, hasDM && !hasFB, "while IPC is up WebUI must serve dmCol, not fallbackCol", rep1.Flows)

	// 阶段 2：中途停掉 IPCServer -> WebUI 自动无缝降级至本地 fallbackCol，全部返回 HTTP 200！
	testkit.AssertNoErr(t, ipcSrv.Close(context.Background()))

	rep2 := doJSON[audit.Report](t, srv, http.MethodGet, "/api/audit?fresh=1", nil, tk)
	hasFB2 := false
	for _, f := range rep2.Flows {
		if f.DeviceIP == "192.168.1.99" && f.Target == "api.bilibili.com" {
			hasFB2 = true
		}
	}
	chk(t, hasFB2, "fallback /api/audit must serve fallbackCol data", rep2.Flows)

	ov2 := doJSON[audit.HouseProfileOverview](t, srv, http.MethodGet, "/api/audit/profiles/overview?range=24h&fresh=1", nil, tk)
	chk(t, len(ov2.Devices) >= 1, "fallback overview must include local devices")

	prof2 := doJSON[audit.DeviceProfileReport](t, srv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.99&range=24h", nil, tk)
	chk(t, prof2.DeviceIP == "192.168.1.99" && prof2.DownloadBytes >= 777777, "fallback device profile mismatch", prof2)
}
