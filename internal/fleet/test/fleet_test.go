// 文件职责：覆盖 Fleet 存储（迁移、防注入、0600 凭据、指纹缓存与并发竞态）、Cloudflare 向导、WARP 集群广播及自举脚本模板。
package fleet_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"context"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/subhub"
	"singctl/internal/testkit"
)

func TestCloudflareDNSClient_VerifyAndSuggest(t *testing.T) {
	records := map[string][]fleet.CFDNSRecord{
		"los.cdn.example.com": {{ID: "r1", Type: "A", Name: "los.cdn.example.com", Content: "198.51.100.99"}},
	}
	tokenActive := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user/tokens/verify":
			if !tokenActive {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"tok-1","status":"active"}}`))
		case "/zones/z1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": records[r.URL.Query().Get("name")]})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cf := &fleet.CloudflareDNSClient{BaseURL: srv.URL, HTTPClient: srv.Client()}
	if ok, msg := cf.VerifyToken(t.Context(), "cf-test-token-12345"); !ok || !strings.Contains(strings.ToLower(msg), "active") {
		t.Fatalf("active token: ok=%v msg=%q", ok, msg)
	}
	tokenActive = false
	if ok, msg := cf.VerifyToken(t.Context(), "bad-token"); ok || msg == "" {
		t.Fatalf("inactive token: ok=%v msg=%q", ok, msg)
	}
	if recs, err := cf.InspectDomainRecords(t.Context(), "cf-test-token-12345", "z1", "los.cdn.example.com"); err != nil || len(recs) != 1 || recs[0].Content != "198.51.100.99" {
		t.Fatalf("InspectDomainRecords: recs=%+v err=%v", recs, err)
	}
	if c, m, err := cf.SuggestFreeSubdomain(t.Context(), "cf-test-token-12345", "z1", "example.com", "los", "203.0.113.10"); err != nil || c != "los1.cdn.example.com" || m {
		t.Fatalf("conflict fallback: c=%q m=%v err=%v", c, m, err)
	}
	records["los.cdn.example.com"] = []fleet.CFDNSRecord{{ID: "r2", Type: "A", Name: "los.cdn.example.com", Content: "203.0.113.10"}}
	if c, m, err := cf.SuggestFreeSubdomain(t.Context(), "cf-test-token-12345", "z1", "example.com", "los", "203.0.113.10"); err != nil || c != "los.cdn.example.com" || !m {
		t.Fatalf("reuse matching IP: c=%q m=%v err=%v", c, m, err)
	}
	if c, m, err := cf.SuggestFreeSubdomain(t.Context(), "cf-test-token-12345", "z1", "example.com", "sg", "203.0.113.10"); err != nil || c != "sg.cdn.example.com" || m {
		t.Fatalf("free domain: c=%q m=%v err=%v", c, m, err)
	}
}

func TestFleetStore_BoundariesCacheAndConcurrency(t *testing.T) {
	t.Run("legacy_migration_injection_and_auth_strategies", func(t *testing.T) {
		dir := t.TempDir()
		legacyJSON, yamlPath := filepath.Join(dir, "fleet.json"), filepath.Join(dir, "fleet.yaml")
		testkit.WriteFile0600(t, legacyJSON, []byte(`{"version":"1","nodes":[{"id":"jp1","name":"Tokyo","host":"198.51.100.10","port":22,"user":"root","authType":"password","password":"test-password","enabled":true}]}`))
		s := fleet.NewStore(yamlPath)
		nodes, err := s.ListPublic()
		if err != nil || len(nodes) != 1 || nodes[0].ID != "jp1" || !nodes[0].HasCredential || nodes[0].Password != "" {
			t.Fatalf("migration: %+v err=%v", nodes, err)
		}
		if _, err := os.Stat(legacyJSON); !os.IsNotExist(err) {
			t.Fatal("legacy fleet.json not removed")
		}
		testkit.AssertPerm0600(t, yamlPath)
		if _, err := fleet.ParseFleetBytes([]byte(":\n  - [corrupt"), yamlPath); err == nil {
			t.Fatal("expected corrupt YAML error")
		}
		if empty, err := fleet.ParseFleetBytes([]byte("  \n"), yamlPath); err != nil || len(empty) != 0 {
			t.Fatalf("empty bytes: len=%d err=%v", len(empty), err)
		}

		s2 := fleet.NewStore(filepath.Join(t.TempDir(), "fleet.yaml"))
		for _, in := range []fleet.UpsertInput{
			{ID: "bad node!", Host: "198.51.100.1"}, {ID: "us1", Host: "-oProxyCommand=evil"},
			{ID: "us1", Host: "198.51.100.1;rm -rf /"}, {ID: "us1", Host: "198.51.100.1", User: "root`id`"},
			{ID: "us1", Host: "198.51.100.1", AuthType: fleet.AuthInlineKey}, {ID: "us1", Host: "198.51.100.1", AuthType: fleet.AuthPassword},
			{ID: "us1", Host: "198.51.100.1", AuthType: "kerberos"},
		} {
			if _, err := s2.Upsert(in); err == nil {
				t.Errorf("expected Upsert error for %+v", in)
			}
		}

		n1, err := s2.Upsert(fleet.UpsertInput{ID: "n1", Host: "198.51.100.11", AuthType: fleet.AuthInlineKey, PrivateKey: "MOCK-SSH-CREDENTIAL"})
		if err != nil || n1.PublicView().KeyPath != "" || !n1.PublicView().HasCredential {
			t.Fatalf("inline_key: %+v err=%v", n1, err)
		}
		testkit.AssertPerm0600(t, n1.KeyPath)
		if dfi, err := os.Stat(s2.KeysDir); err != nil || dfi.Mode().Perm() != 0700 {
			t.Fatalf("KeysDir perm: %v err=%v", dfi, err)
		}
		if _, err := s2.Upsert(fleet.UpsertInput{ID: "n2", SSHAlias: "vps-sg", AuthType: fleet.AuthSSHAlias}); err != nil {
			t.Fatal(err)
		}
		if _, err := s2.Upsert(fleet.UpsertInput{ID: "n3", Host: "node3.example.com", AuthType: fleet.AuthKeyFile, KeyPath: "/tmp/test_id_ed25519"}); err != nil {
			t.Fatal(err)
		}
		if n4, err := s2.Upsert(fleet.UpsertInput{ID: "n4", Host: "203.0.113.44", AuthType: fleet.AuthPassword, Password: "pw"}); err != nil || n4.PublicView().Password != "" || !n4.PublicView().HasCredential {
			t.Fatalf("password redact: %+v err=%v", n4, err)
		}
		var target fleet.Node
		parsed, _ := fleet.NormalizeUpsertInput(fleet.UpsertInput{ID: "n5", Host: "node5.example.com", AuthType: "custom_sso"})
		if err := fleet.ApplyAuthCredentialWithRegistry(s2, parsed.ID, fleet.UpsertInput{}, parsed, &target, map[string]fleet.AuthCredentialApplier{
			"custom_sso": func(_ *fleet.Store, _ string, _ fleet.UpsertInput, p fleet.Node, dst *fleet.Node) error {
				dst.Host, dst.SSHAlias = p.Host, "sso-alias"
				return nil
			},
		}); err != nil || target.SSHAlias != "sso-alias" {
			t.Fatalf("custom applier: err=%v target=%+v", err, target)
		}
		if err := s2.Delete("n1"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(n1.KeyPath); !os.IsNotExist(err) {
			t.Fatal("deleted pem not removed")
		}
	})

	t.Run("fingerprint_cache_external_edit_and_race", func(t *testing.T) {
		fleetPath := filepath.Join(t.TempDir(), "fleet.yaml")
		s := fleet.NewStore(fleetPath)
		for i := range 10 {
			if _, err := s.Upsert(fleet.UpsertInput{ID: fmt.Sprintf("node-%02d", i), Name: fmt.Sprintf("Edge %02d", i), Host: fmt.Sprintf("198.51.100.%d", 10+i), User: "root", Password: "pw"}); err != nil {
				t.Fatal(err)
			}
		}
		s.ResetDiskParseCount()
		for range 20 {
			if ns, err := s.List(); err != nil || len(ns) != 10 {
				t.Fatalf("cached List: len=%d err=%v", len(ns), err)
			}
		}
		if s.DiskParseCount() > 1 {
			t.Fatalf("DiskParseCount=%d > 1", s.DiskParseCount())
		}
		if _, err := s.UpdateProbeRuntimeState("node-01", func(n *fleet.Node) { n.LatencyMs, n.LastProbeAt = 77, time.Now().Format(time.RFC3339) }, 10*time.Minute); err != nil {
			t.Fatal(err)
		}
		testkit.WriteFile0600(t, fleetPath, []byte("version: \"1\"\nnodes:\n  - id: ext-node\n    name: External Node\n    host: 203.0.113.99\n    port: 22\n    user: root\n    auth_type: password\n    password: pw\n    enabled: true\n"))
		future := time.Now().Add(3 * time.Second)
		_ = os.Chtimes(fleetPath, future, future)
		if ns, err := s.List(); err != nil || len(ns) != 1 || ns[0].ID != "ext-node" {
			t.Fatalf("external reload: %+v err=%v", ns, err)
		}
		_ = s.Delete("ext-node")
		if ns, err := s.List(); err != nil || len(ns) != 0 {
			t.Fatalf("after delete: %+v err=%v", ns, err)
		}
		_ = os.Remove(fleetPath)
		if ns, err := s.List(); err != nil || len(ns) != 0 {
			t.Fatalf("after remove: %+v err=%v", ns, err)
		}

		sRace := fleet.NewStore(filepath.Join(t.TempDir(), "race.yaml"))
		for i := range 8 {
			_, _ = sRace.Upsert(fleet.UpsertInput{ID: fmt.Sprintf("n%d", i), Host: fmt.Sprintf("198.51.100.%d", i+1), Password: "pw"})
		}
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Go(func() {
				for j := range 20 {
					if j%5 == 0 {
						_, _ = sRace.UpdateProbeRuntimeState(fmt.Sprintf("n%d", g), func(n *fleet.Node) { n.LatencyMs, n.LastProbeAt = 20+j, time.Now().Format(time.RFC3339) }, 10*time.Minute)
					}
					if ns, err := sRace.List(); err == nil && len(ns) == 8 {
						ns[0].Name = "mutated-by-caller"
					}
					_, _ = sRace.ListPublic()
				}
			})
		}
		wg.Wait()
		if ns, _ := sRace.List(); ns[0].Name == "mutated-by-caller" {
			t.Fatal("caller mutation leaked into Store cache")
		}
	})
}

func TestFleet_SecurityScriptsAndWarpCluster(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../../etc/passwd", "a/b.key", `a\b.key`} {
		if _, err := fleet.SanitizeKeyFilename(bad); err == nil {
			t.Errorf("expected SanitizeKeyFilename(%q) error", bad)
		}
	}
	if got, err := fleet.SanitizeKeyFilename(" jp1.pem "); err != nil || got != "jp1.pem" {
		t.Fatalf("SanitizeKeyFilename: %q err=%v", got, err)
	}
	if rw := fleet.RewriteRestoredKeyPaths("nodes:\n  - id: jp1\n    key_path: /old/dir/fleet_keys/jp1.key\n", "/new/dir/fleet_keys", map[string][]byte{"jp1.key": []byte("k")}); !strings.Contains(rw, "/new/dir/fleet_keys/jp1.key") {
		t.Fatalf("RewriteRestoredKeyPaths:\n%s", rw)
	}
	for _, badSub := range []string{"", "status; rm -rf /", "$(id)", "unknown"} {
		if _, err := fleet.BuildRemoteWarpCtlScript(badSub, nil); err == nil {
			t.Errorf("expected BuildRemoteWarpCtlScript(%q) error", badSub)
		}
	}
	if s, err := fleet.BuildRemoteWarpCtlScript("status", deploy.WarpCLIStatusArgs{Refresh: true}); err != nil || !strings.Contains(s, "sr warp-ctl status") {
		t.Fatalf("warp-ctl status script: %q err=%v", s, err)
	}

	dir := t.TempDir()
	st, sub := fleet.NewStore(filepath.Join(dir, "fleet.yaml")), subhub.NewStore(filepath.Join(dir, "sub"), "")
	mgr := fleet.NewManager(st, sub)
	_, _ = st.Upsert(fleet.UpsertInput{ID: "sg1", Name: "SG", Host: "192.0.2.11", AuthType: fleet.AuthSSHAlias, SSHAlias: "sg1", Enabled: new(true)})
	_, _ = st.Upsert(fleet.UpsertInput{ID: "fr1", Name: "FR", Host: "192.0.2.12", AuthType: fleet.AuthSSHAlias, SSHAlias: "fr1", Enabled: new(true)})
	mgr.Runner = func(_ context.Context, node fleet.Node, script string) (string, int, error) {
		if idx := strings.Index(script, "WARPCTL_B64='"); idx >= 0 {
			if end := strings.IndexByte(script[idx+13:], '\''); end >= 0 {
				_, _ = base64.StdEncoding.DecodeString(script[idx+13 : idx+13+end])
			}
		}
		if node.ID == "fr1" && strings.Contains(script, "warp-ctl apply") {
			return "", 10, deploy.ErrWarpTunnelUnavailable
		}
		if strings.Contains(script, "warp-ctl status") {
			b, _ := json.Marshal(deploy.WarpRoutingStatusResponse{Daemon: deploy.WarpDaemonStatus{Installed: node.ID == "sg1", Running: node.ID == "sg1", TunnelHealthy: node.ID == "sg1", SocksPort: 40000, WarpIP: "198.51.100.81"}, Routing: config.WarpRoutingConfig{Mode: config.WarpModeSplit}})
			return "WARN banner\n" + string(b), 12, nil
		}
		b, _ := json.Marshal(deploy.WarpCLIApplyResult{Message: "ok", EvictedConnections: 2, Status: deploy.WarpRoutingStatusResponse{Daemon: deploy.WarpDaemonStatus{Installed: true, Running: true, TunnelHealthy: true, SocksPort: 40000}, Routing: config.WarpRoutingConfig{Mode: config.WarpModeSplit}}})
		return string(b), 15, nil
	}
	coord := fleet.NewWarpClusterCoordinator(mgr)
	evicted, items, _, conflict, err := coord.BroadcastRouting(t.Context(), config.WarpRoutingConfig{Mode: config.WarpModeSplit}, func(context.Context) (int, error) { return 1, nil })
	if err != nil || conflict || evicted != 3 || len(items) != 3 || !items[0].Success || !items[1].Success || !items[2].Skipped {
		t.Fatalf("BroadcastRouting: evicted=%d items=%+v conflict=%v err=%v", evicted, items, conflict, err)
	}
	if allSt, err := coord.BuildClusterStatus(t.Context(), deploy.WarpRoutingStatusResponse{Daemon: deploy.WarpDaemonStatus{Installed: true, Running: true, TunnelHealthy: true, SocksPort: 40000}, Routing: config.WarpRoutingConfig{Mode: config.WarpModeSplit}}, "all", true); err != nil || len(allSt.Nodes) != 3 {
		t.Fatalf("BuildClusterStatus: %+v err=%v", allSt, err)
	}

	s1 := fleet.RenderSSHStage1Script("a2V5\n", 2222, "Port 22\nPort 2222")
	fin := fleet.RenderSSHFinalizeScript("Port 22\nPort 15500", 15500, 15500)
	rb := fleet.RenderSSHRollbackScript("Port 22\nPort 15500")
	inst := fleet.RenderBootstrapInstallScript("https://github.com/example/singctl", "c2VydmVyOg==", 15500, 11501, 11502)
	if !strings.Contains(s1, "Port 22\nPort 2222") || strings.Contains(s1, `Port 22\nPort 2222`) || !strings.Contains(fin, "Port 22\nPort 15500\nPermitRootLogin prohibit-password") || !strings.Contains(rb, "Port 22\nPort 15500") || !strings.Contains(inst, "printf '%s' 'c2VydmVyOg==' | base64 -d > /etc/singctl/singctl.yaml") || !strings.Contains(inst, "SSH_PORT=15500 HY2_PORT=11501 VLESS_PORT=11502 singctl sr install") {
		t.Fatal("bootstrap script templates mismatch")
	}
}
