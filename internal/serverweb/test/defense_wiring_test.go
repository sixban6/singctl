// 文件职责：验证 serverweb 集成装配 SSH 连接池、SlowScanEngine 默认配置与告警审计、对端白名单收集及三阶段优雅停机。
package serverweb_test

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/fleet"
	"singctl/internal/heal"
	"singctl/internal/serverweb"
	"singctl/internal/sniff"
	"singctl/internal/testkit"
)

func TestServerWeb_DefenseWiring_SSHPoolAndSlowScan(t *testing.T) {
	cases := []struct {
		name         string
		dailyLimit   string
		wantDailyCap int
	}{
		{name: "default_zero_falls_back_to_64", dailyLimit: "0", wantDailyCap: sniff.DefaultDailySSHCap},
		{name: "custom_limit_respected", dailyLimit: "120", wantDailyCap: 120},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readyCh := make(chan string, 1)
			var cfgDir string
			srv, _ := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
				cfgDir = filepath.Dir(o.ConfigPath)
				o.Listen = "127.0.0.1:0"
				yamlBody := "server:\n  node_domain: \"node.example.com\"\n  web_admin:\n    enabled: true\n    port: 8092\n    path: \"/sr/abcdefghijklmnop\"\n    username: \"opsadmin\"\n    password: \"Password123\"\nfirewall:\n  ssh_daily_limit: " + tc.dailyLimit + "\n"
				testkit.WriteFile0600(t, o.ConfigPath, []byte(yamlBody))
				o.OnReady = func(addr string) {
					select {
					case readyCh <- addr:
					default:
					}
				}
			})
			srv.SetDeps(serverweb.Deps{HealScanner: func(context.Context, string, string) heal.StatusReport { return heal.StatusReport{} }})

			fm := srv.FleetManager()
			if fm == nil || fm.Pool == nil {
				t.Fatalf("expected FleetManager.Pool initialized in serverweb.New")
			}

			disabled := false
			for _, in := range []fleet.UpsertInput{
				{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"},
				{ID: "sg1", Name: "SG-1", Host: "198.51.100.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw2"},
				{ID: "off", Name: "OFF", Host: "203.0.113.20", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw3", Enabled: &disabled},
				{ID: "dom", Name: "DOM", Host: "edge.example.com", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw4"},
			} {
				_, err := fm.Store.Upsert(in)
				testkit.AssertNoErr(t, err)
			}
			gotPeers := fm.PeerIPs("")
			wantPeers := []string{"192.0.2.10", "198.51.100.10"}
			if !slices.Equal(gotPeers, wantPeers) {
				t.Fatalf("FleetManager.PeerIPs = %v, want %v", gotPeers, wantPeers)
			}

			eng := srv.SniffTracker().SlowScanEngine()
			if eng == nil {
				t.Fatal("expected SlowScanEngine wired on SniffTracker")
			}
			if eng.Mode() != sniff.ModeObserve {
				t.Fatalf("expected ModeObserve default, got %q", eng.Mode())
			}
			if eng.DailyCap() != tc.wantDailyCap {
				t.Fatalf("DailyCap = %d, want %d", eng.DailyCap(), tc.wantDailyCap)
			}

			// Verify ProtectedIPs/AntiLockout ignores fleet peer IP while external IP triggers OnAlert -> AuditManager.
			now := time.Now()
			eng.IngestEvents("us1", []sniff.SSHAuthEvent{
				{Timestamp: now.Add(-3 * time.Minute), IP: "198.51.100.10", Username: "admin", EventType: "invalid_user"},
				{Timestamp: now.Add(-2 * time.Minute), IP: "198.51.100.10", Username: "oracle", EventType: "invalid_user"},
				{Timestamp: now.Add(-1 * time.Minute), IP: "198.51.100.10", Username: "ubuntu", EventType: "invalid_user"},
				{Timestamp: now.Add(-3 * time.Minute), IP: "203.0.113.99", Username: "admin", EventType: "invalid_user"},
				{Timestamp: now.Add(-2 * time.Minute), IP: "203.0.113.99", Username: "oracle", EventType: "invalid_user"},
				{Timestamp: now.Add(-1 * time.Minute), IP: "203.0.113.99", Username: "ubuntu", EventType: "invalid_user"},
			})
			signals, err := eng.RunPatrolOnce(t.Context())
			testkit.AssertNoErr(t, err)
			if len(signals) != 1 || signals[0].IP != "203.0.113.99" {
				t.Fatalf("expected only external IP 203.0.113.99 threat signal, got %+v", signals)
			}
			foundAudit := false
			for _, entry := range srv.AuditManager().List() {
				if entry.IP == "203.0.113.99" && strings.Contains(entry.Action, "slow_scan") {
					foundAudit = true
					break
				}
			}
			if !foundAudit {
				t.Fatalf("expected SlowScanEngine OnAlert to record audit log for 203.0.113.99, got %+v", srv.AuditManager().List())
			}

			// Verify ServeContext closes ssh-pool cleanly on graceful shutdown and persists slowscan file in temp dir.
			srv.SniffTracker().EnableSystemProbe = false
			ctx, cancel := context.WithCancel(t.Context())
			errCh := make(chan error, 1)
			go func() { errCh <- srv.ServeContext(ctx) }()
			var listenAddr string
			select {
			case listenAddr = <-readyCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for server ready")
			}
			// Wait until HTTP server accepts connections so lc.Start has finished before canceling ctx.
			resp, reqErr := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + listenAddr + "/api/server/status")
			testkit.AssertNoErr(t, reqErr)
			_ = resp.Body.Close()
			cancel()
			select {
			case sErr := <-errCh:
				testkit.AssertNoErr(t, sErr)
			case <-time.After(3 * time.Second):
				t.Fatal("ServeContext shutdown timed out")
			}

			if _, _, err := fm.Pool.Run(t.Context(), fleet.Node{ID: "us1", Host: "192.0.2.10", Port: 2222, AuthType: fleet.AuthPassword, Password: "pw1"}, "echo ok"); !errors.Is(err, fleet.ErrSSHPoolClosed) {
				t.Fatalf("expected ErrSSHPoolClosed after ServeContext shutdown, got %v", err)
			}
			testkit.AssertPerm0600(t, filepath.Join(cfgDir, ".serverweb_ssh_slowscan.json"))
		})
	}
}
