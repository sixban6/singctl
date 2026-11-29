// 文件职责：覆盖服务端多节点集群 WARP 单点隔离更新、全集群广播快切与 SWR 秒回契约单测。
package serverweb_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

func TestWarpCluster_NodeIsolationAndClusterBroadcast(t *testing.T) {
	tpl, _ := deploy.TemplateFiles.ReadFile("templates/server_config.json")
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "master-config.json")
	})
	masterCfgPath := filepath.Join(tmpDir, "singctl.yaml")
	testkit.WriteFile0600(t, masterCfgPath, []byte("server:\n  node_domain: \"master.example.com\"\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\n"))
	testkit.WriteFile0600(t, filepath.Join(tmpDir, "master-config.json"), tpl)

	type fakeRemoteEnv struct {
		cfgPath, sbPath, warpIP, warpLoc string
		warpHealthy                      bool
	}
	makeRemote := func(id, dom string, healthy bool, ip, loc string) *fakeRemoteEnv {
		cp, sp := filepath.Join(tmpDir, id, "singctl.yaml"), filepath.Join(tmpDir, id, "config.json")
		testkit.WriteFile0600(t, cp, []byte("server:\n  node_domain: \""+dom+"\"\n"))
		testkit.WriteFile0600(t, sp, tpl)
		return &fakeRemoteEnv{cp, sp, ip, loc, healthy}
	}
	sg1Env, fr1Env := makeRemote("sg1", "sg1.example.com", true, "198.51.100.81", "SIN"), makeRemote("fr1", "fr1.example.com", false, "", "")
	remoteEnvs := map[string]*fakeRemoteEnv{"sg1": sg1Env, "fr1": fr1Env}
	for _, n := range []fleet.UpsertInput{
		{ID: "sg1", Name: "新加坡主力", Host: "192.0.2.11", Port: 22, User: "root", AuthType: "ssh_alias", SSHAlias: "sg1", Enabled: new(true)},
		{ID: "fr1", Name: "法国节点", Host: "192.0.2.12", Port: 22, User: "root", AuthType: "ssh_alias", SSHAlias: "fr1", Enabled: new(true)},
	} {
		if _, err := srv.FleetManager().Store.Upsert(n); err != nil {
			t.Fatal(err)
		}
	}

	srv.SetDeps(serverweb.Deps{
		WarpApplyDeps: &deploy.LiveWarpApplyDeps{CheckWarpPort: func() bool { return true }, ValidateConfig: func(string) error { return nil }, IsServiceActive: func() bool { return false }, ReloadService: func(bool) error { return nil }},
		WarpDaemonProbe: func(bool) serverweb.WarpDaemonStatus {
			return serverweb.WarpDaemonStatus{Installed: true, Running: true, TunnelHealthy: true, SocksPort: 40000, WarpIP: "198.51.100.10", WarpLoc: "LAX"}
		},
	})
	srv.FleetManager().Runner = func(ctx context.Context, node fleet.Node, script string) (string, int, error) {
		env := remoteEnvs[node.ID]
		opts := deploy.LocalWarpCLIOptions{
			ConfigPath: env.cfgPath, SingBoxConfigPath: env.sbPath,
			ApplyDeps: &deploy.LiveWarpApplyDeps{CheckWarpPort: func() bool { return env.warpHealthy }, ValidateConfig: func(string) error { return nil }, IsServiceActive: func() bool { return false }, ReloadService: func(bool) error { return nil }},
			DaemonProbe: func(bool) serverweb.WarpDaemonStatus {
				if !env.warpHealthy {
					return serverweb.WarpDaemonStatus{SocksPort: 40000, Error: "未安装 wireproxy"}
				}
				return serverweb.WarpDaemonStatus{Installed: true, Running: true, TunnelHealthy: true, SocksPort: 40000, WarpIP: env.warpIP, WarpLoc: env.warpLoc}
			},
			EnsureWarpFn: func(*config.Config) error {
				env.warpHealthy, env.warpIP, env.warpLoc = true, "198.51.100.92", "CDG"
				return nil
			},
			RotateWarpFn: func(string) (string, string, error) { env.warpIP = "203.0.113.88"; return env.warpIP, env.warpLoc, nil },
		}
		var payload []byte
		if idx := strings.Index(script, "WARPCTL_B64='"); idx >= 0 {
			if rest := script[idx+len("WARPCTL_B64='"):]; strings.IndexByte(rest, '\'') >= 0 {
				payload, _ = base64.StdEncoding.DecodeString(rest[:strings.IndexByte(rest, '\'')])
			}
		}
		for _, sub := range []string{"status", "apply", "quick-switch", "connections", "action"} {
			if strings.Contains(script, "warp-ctl "+sub) {
				out, err := deploy.ExecuteLocalWarpCLI(ctx, sub, payload, opts)
				return string(out), 20, err
			}
		}
		return "", 5, nil
	}

	token := srv.CLIToken()
	doReq := func(m, p, b string) int {
		return testkit.DoJSONReq(t, srv.Mux, m, p, b, "RemoteAddr", "127.0.0.1:54321", "Authorization", "Bearer "+token).Code
	}
	recAll := testkit.DoJSONReq(t, srv.Mux, http.MethodGet, "/api/server/warp/routing?node=all&refresh=1", nil, "RemoteAddr", "127.0.0.1:54321", "Authorization", "Bearer "+token)
	if testkit.AssertStatus(t, recAll, http.StatusOK); func() bool {
		st := testkit.DecodeJSON[serverweb.WarpRoutingStatusResponse](t, recAll)
		return st.SelectedNode != "all" || len(st.Nodes) != 3
	}() {
		t.Fatal("warp/routing node=all mismatch")
	}
	if doReq(http.MethodPut, "/api/server/warp/routing", `{"node":"sg1","mode":"global_warp","warpDomains":[],"warpCidrs":[],"directDomains":["netflix.com"],"directCidrs":[]}`) != http.StatusOK {
		t.Fatal("PUT sg1 failed")
	}
	masterCfg, _ := config.Load(masterCfgPath)
	sg1Cfg, _ := config.Load(sg1Env.cfgPath)
	if masterCfg.Server.WarpRouting.NormalizedMode() != config.WarpModeSplit || sg1Cfg.Server.WarpRouting.NormalizedMode() != config.WarpModeGlobalWarp {
		t.Fatalf("isolation: master=%s sg1=%s", masterCfg.Server.WarpRouting.Mode, sg1Cfg.Server.WarpRouting.Mode)
	}
	if b, _ := os.ReadFile(sg1Env.sbPath); !strings.Contains(string(b), "sg1.example.com") || strings.Contains(string(b), "master.example.com") {
		t.Fatal("sg1 config leaked master domain")
	}
	for _, tc := range [][2]string{
		{"/api/server/warp/quick-switch", `{"target":"https://missav.ws/en","outbound":"WARP","node":"local","syncCluster":true}`},
		{"/api/server/warp/action", `{"action":"ensure","node":"fr1"}`},
	} {
		if doReq(http.MethodPost, tc[0], tc[1]) != http.StatusOK {
			t.Fatalf("POST %s failed", tc[0])
		}
	}
	if doReq(http.MethodPut, "/api/server/warp/routing", `{"node":"all","mode":"split","presets":{"openai":true,"reddit":true},"warpDomains":["custom-ai.example.com"],"warpCidrs":[],"directDomains":[],"directCidrs":[]}`) != http.StatusOK {
		t.Fatal("broadcast PUT failed")
	}
	if fr1Cfg, _ := config.Load(fr1Env.cfgPath); len(fr1Cfg.Server.WarpRouting.WarpDomains) != 1 || fr1Cfg.Server.WarpRouting.WarpDomains[0] != "custom-ai.example.com" {
		t.Fatalf("fr1=%+v", fr1Cfg.Server.WarpRouting)
	}
	start := time.Now()
	if code := doReq(http.MethodGet, "/api/server/warp/routing?node=all", ""); code != http.StatusOK || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("warm SWR GET=%d elapsed=%v", code, time.Since(start))
	}
}
