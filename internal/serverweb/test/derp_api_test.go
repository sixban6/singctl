// 文件职责：覆盖服务端 WebUI Tailscale DERP 中继开关 API 鉴权、配置持久化、冲突拦截、状态快照与证书续签测试。
package serverweb_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"singctl/internal/common/acmedns"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

func TestServerWebDerpAPI_AuthCRUDAndErrors(t *testing.T) {
	t.Parallel()

	tmpCA := t.TempDir()
	bundle, err := acmedns.IssueLocalLeafCert(tmpCA, []string{"derp.example.com"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "derper")
	unitPath := filepath.Join(t.TempDir(), "derper.service")
	mockMgr := servicemgr.NewMock()

	var caddySyncs atomic.Int32
	runner := &fakeServiceCmdRunner{}
	srv, tmpDir := newTestServerWithRunner(t, runner, nil, "")
	cfgPath := filepath.Join(tmpDir, "singctl.yaml")
	// Seed config with NodeDomain + CFDNSKey so DERP can issue cert and render Caddy L4.
	seedCfg := &config.Config{
		Server: config.ServerConfig{
			NodeDomain:     "node.example.com",
			SubstoreDomain: "sub.example.com",
			CFDNSKey:       "cf-test-token",
			Sni:            "swdist.apple.com",
		},
	}
	if err := config.Save(cfgPath, seedCfg); err != nil {
		t.Fatal(err)
	}

	srv.SeedStatusCaches(map[string]string{"caddy": "v2.9.0", "singbox": "v1.12.0", "subhub": "v1.14.0", "wireproxy": ""}, []serverweb.CertHealth{})
	srv.SetDeps(serverweb.Deps{
		StatusProber: func() map[string]serverweb.ServiceProbeSnapshot {
			return map[string]serverweb.ServiceProbeSnapshot{
				"caddy":       {Running: true},
				"sing-box":    {Running: true},
				"singctl-sub": {Running: true},
			}
		},
		DerpDeps: &deploy.DerpDeps{
			StateDir:   stateDir,
			BinPath:    binPath,
			UnitPath:   unitPath,
			ServiceMgr: mockMgr,
			ACMEObtainFunc: func(_ context.Context, _, _ string, _ []string) ([]byte, []byte, error) {
				return bundle.CertPEM, bundle.KeyPEM, nil
			},
			InstallDerperFunc: func(_ context.Context, dest string, _ *config.Config) (string, error) {
				return "v1.0", os.WriteFile(dest, []byte("bin"), 0755)
			},
			CaddySyncFunc: func(_ *config.Config) error {
				caddySyncs.Add(1)
				return nil
			},
		},
	})

	// Unauthorized blocked.
	testkit.AssertStatus(t, testkit.DoJSONReq(t, srv.Mux, http.MethodGet, "/api/server/derp", nil, "RemoteAddr", "127.0.0.1:41000"), http.StatusUnauthorized)

	// Initial GET returns disabled status.
	st0 := testkit.DecodeJSON[deploy.DerpStatus](t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/derp", nil, "opsadmin", "TestPassword123"), http.StatusOK))
	if st0.Enabled || st0.Running {
		t.Fatalf("expected initial DERP disabled, got %+v", st0)
	}

	// Conflicting domain returns 400.
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPut, "/api/server/derp", `{"enabled":true,"domain":"node.example.com"}`, "opsadmin", "TestPassword123"), http.StatusBadRequest)

	// Enable DERP cleanly.
	applyRes := testkit.DecodeJSON[deploy.DerpApplyResult](t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPut, "/api/server/derp", `{"enabled":true,"domain":"derp.example.com","derpPort":3443,"stunEnabled":true,"stunPort":3478,"verifyClients":true,"useCaddyL4":true}`, "opsadmin", "TestPassword123"), http.StatusOK))
	if !applyRes.OK || !applyRes.Status.Enabled || !applyRes.Status.Running || caddySyncs.Load() != 1 {
		t.Fatalf("enable DERP failed: res=%+v caddySyncs=%d", applyRes, caddySyncs.Load())
	}

	// Renew cert endpoint works.
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/derp/renew", `{}`, "opsadmin", "TestPassword123"), http.StatusOK, `"certReady":true`)

	// Verify /api/server/status includes derp summary.
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/status", nil, "opsadmin", "TestPassword123"), http.StatusOK, `"derp":`, `"running":true`)

	// Disable DERP syncs Caddy back and stops service.
	disRes := testkit.DecodeJSON[deploy.DerpApplyResult](t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodPut, "/api/server/derp", `{"enabled":false,"domain":"derp.example.com"}`, "opsadmin", "TestPassword123"), http.StatusOK))
	if !disRes.OK || disRes.Status.Enabled || disRes.Status.Running || caddySyncs.Load() != 2 {
		t.Fatalf("disable DERP failed: res=%+v caddySyncs=%d", disRes, caddySyncs.Load())
	}
}
