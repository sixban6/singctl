// 文件职责：合并验证服务端 Web 面板热路径 config.Store 不可变快照复用/回退及三阶段生命周期启停与逆序落盘。
package serverweb_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/heal"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

func TestServerWeb_ConfigStoreHotPathSnapshotAndMutationIsolation(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath, sbCfgPath := filepath.Join(tmpDir, "singctl.yaml"), filepath.Join(tmpDir, "sing-box.json")
	testkit.WriteFile0600(t, sbCfgPath, []byte(`{"inbounds":[],"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"rules":[]}}`))
	initialYAML := "server:\n  node_domain: \"node.example.com\"\n  substore_domain: \"sub.example.com\"\n  sni: \"www.example.com\"\n  warp_routing:\n    mode: \"split\"\n    warp_domains:\n      - \"chat.example.com\"\n  web_admin:\n    path: \"/sr/initpath\"\n    username: \"opsadmin\"\n    password: \"Password123\"\n    password_pending_ack: true\n"
	testkit.WriteFile0600(t, cfgPath, []byte(initialYAML))

	var loadCalls atomic.Int32
	store := config.NewStore(cfgPath, config.WithLoader(func(p string) (*config.Config, error) {
		loadCalls.Add(1)
		return config.Load(p)
	}))
	if loadCalls.Load() != 1 {
		t.Fatalf("expected 1 initial store load, got %d", loadCalls.Load())
	}

	srv, _ := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.ConfigPath, o.ConfigStore, o.SingBoxConfigPath = cfgPath, store, sbCfgPath
	})
	srv.SeedStatusCaches(map[string]string{"caddy": "2.9.1"}, []serverweb.CertHealth{{Domain: "sub.example.com", Status: "healthy", DaysRemaining: 80}})
	srv.SetDeps(serverweb.Deps{WarpDaemonProbe: func(bool) serverweb.WarpDaemonStatus {
		return serverweb.WarpDaemonStatus{Installed: true, Running: true, TunnelHealthy: true, SocksPort: 40000, WarpIP: "198.51.100.10"}
	}})

	baselineLoads := loadCalls.Load()
	for _, ep := range []string{"/api/server/subscriptions", "/api/server/nodes", "/api/server/certs", "/api/server/warp/routing"} {
		testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodGet, ep, nil), http.StatusOK)
	}
	if got := loadCalls.Load(); got != baselineLoads {
		t.Fatalf("extra YAML disk loads %d -> %d", baselineLoads, got)
	}

	snapBefore, revBefore := store.Get(), store.Revision()
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/credentials/ack", `{}`), http.StatusOK)
	if !snapBefore.Server.WebAdmin.PasswordPendingAck || store.Get().Server.WebAdmin.PasswordPendingAck || store.Revision() <= revBefore {
		t.Fatal("snapshot isolation or revision bump failed")
	}
	testkit.AssertPerm0600(t, cfgPath)

	testkit.WriteFile0600(t, cfgPath, []byte("server:\n  node_domain: [broken"))
	store.Invalidate()
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/warp/routing", nil), http.StatusOK, "chat.example.com")
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/subscriptions", nil), http.StatusOK, "sub.example.com")
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/certs", nil), http.StatusOK)

	testkit.WriteFile0600(t, cfgPath, []byte(initialYAML))
	store.Invalidate()
	cookies := testkit.CheckResp(t, testkit.DoJSONReq(t, srv.Mux, http.MethodPost, "/api/server/login", `{"username":"opsadmin","password":"Password123"}`, "RemoteAddr", "127.0.0.1:41000"), http.StatusOK).Result().Cookies()
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 5 {
				for _, ep := range []string{"/api/server/warp/routing", "/api/server/subscriptions"} {
					req := httptest.NewRequest(http.MethodGet, ep, nil)
					req.RemoteAddr = "127.0.0.1:41000"
					for _, c := range cookies {
						req.AddCookie(c)
					}
					srv.Mux.ServeHTTP(httptest.NewRecorder(), req)
				}
			}
		})
	}
	wg.Wait()
}

func TestServeContext_RejectsEmptyPassword_And_GracefulShutdown(t *testing.T) {
	srvEmpty, _ := testkit.NewTestServerWeb(t, func(o *serverweb.Options) { o.Listen, o.Password, o.ConfigPath = "127.0.0.1:0", "", "" })
	if err := srvEmpty.ServeContext(t.Context()); err == nil || !strings.Contains(err.Error(), "密码为空") {
		t.Fatalf("expected empty password error, got %v", err)
	}

	readyCh := make(chan string, 1)
	var auditPath string
	srv, _ := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.Listen, auditPath = "127.0.0.1:0", o.AuditFilePath
		testkit.WriteFile0600(t, o.ConfigPath, []byte("server:\n  node_domain: \"node.example.com\"\n  web_admin:\n    enabled: true\n    port: 8092\n    path: \"/sr/abcdefghijklmnop\"\n    username: \"opsadmin\"\n    password: \"Password123\"\n"))
		o.OnReady = func(addr string) {
			select {
			case readyCh <- addr:
			default:
			}
		}
	})
	srv.SetDeps(serverweb.Deps{HealScanner: func(context.Context, string, string) heal.StatusReport { return heal.StatusReport{} }})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeContext(ctx) }()

	var listenAddr string
	select {
	case listenAddr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Post("http://"+listenAddr+"/api/server/login", "application/json", strings.NewReader(`{"username":"opsadmin","password":"Password123"}`))
	testkit.AssertNoErr(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status=%d", resp.StatusCode)
	}
	cancel()
	select {
	case serveErr := <-errCh:
		testkit.AssertNoErr(t, serveErr)
	case <-time.After(3 * time.Second):
		t.Fatal("ServeContext shutdown timeout")
	}
	if _, err := os.Stat(filepath.Clean(auditPath)); err != nil {
		t.Fatalf("audit flush err=%v", err)
	}
}
