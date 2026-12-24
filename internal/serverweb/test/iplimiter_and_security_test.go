// 文件职责：覆盖 IPLimiter 防爆破状态机、X-Real-IP 信任边界、全链路拉黑/解封协同、订阅防盗刷评估与审计分类单测。
package serverweb_test

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/netdiag"
	"singctl/internal/serverweb"
	"singctl/internal/sniff"
	"singctl/internal/subhub"
	"singctl/internal/testkit"
)

func TestIPLimiter_BanExpiryTrustBoundaryMigrationAndRace(t *testing.T) {
	dir := t.TempDir()
	lim := serverweb.NewIPLimiter(2, 25*time.Millisecond, 5*time.Second, filepath.Join(dir, "bans.json"))
	defer lim.Close()

	ip := "198.51.100.99"
	if banned, _, _ := lim.RecordFailure(ip); banned {
		t.Fatal("first failure must not ban")
	}
	if banned, _, _ := lim.RecordFailure(ip); !banned {
		t.Fatal("second failure must ban")
	}
	time.Sleep(40 * time.Millisecond)
	_, _, _ = lim.RecordFailure(ip)
	if rem, stillBanned := lim.CheckBan(ip); !stillBanned || rem <= 0 {
		t.Fatalf("active ban wiped: %v %v", stillBanned, rem)
	}

	extReq, _ := http.NewRequest("GET", "/login", nil)
	extReq.RemoteAddr = "203.0.113.50:41234"
	extReq.Header.Set("X-Real-IP", "127.0.0.1")
	extReq.Header.Set("X-Forwarded-For", "127.0.0.1")
	if got := serverweb.GetClientIP(extReq); got != "203.0.113.50" {
		t.Fatalf("trusted spoofed X-Real-IP: %q", got)
	}
	localReq, _ := http.NewRequest("GET", "/login", nil)
	localReq.RemoteAddr = "127.0.0.1:51234"
	localReq.Header.Set("X-Real-IP", "198.51.100.77")
	if got := serverweb.GetClientIP(localReq); got != "198.51.100.77" {
		t.Fatalf("X-Real-IP=%q", got)
	}

	racePath := filepath.Join(dir, "bans_race.json")
	rLim := serverweb.NewIPLimiter(3, time.Minute, 10*time.Minute, racePath)
	var wg sync.WaitGroup
	for g := range 12 {
		id := g
		wg.Go(func() {
			rip := fmt.Sprintf("198.51.100.%d", 10+id)
			for range 5 {
				rLim.RecordFailure(rip)
				_, _ = rLim.CheckBan(rip)
				_ = rLim.ListBans()
			}
			if id%3 == 0 {
				rLim.RecordSuccess(rip)
			}
		})
	}
	wg.Wait()
	rLim.Close()
	testkit.AssertPerm0600(t, racePath)
	reloaded := serverweb.NewIPLimiter(3, time.Minute, 10*time.Minute, racePath)
	defer reloaded.Close()
	if len(reloaded.ListBans()) == 0 {
		t.Fatal("expected bans to survive reload")
	}
	reloaded.Unban("all")
	if len(reloaded.ListBans()) != 0 {
		t.Fatal("Unban('all') failed")
	}

	bansFile := filepath.Join(dir, ".serverweb_bans.json")
	now := time.Now().UTC().Truncate(time.Second)
	testkit.WriteFile0600(t, bansFile, []byte(fmt.Sprintf(
		`{"198.51.100.11":{"fail_count":3,"last_fail":%q,"banned_until":%q},"203.0.113.22":{"fail_count":3,"last_fail":%q,"banned_until":%q}}`,
		now.Add(-2*time.Hour).Format(time.RFC3339), now.Add(166*time.Hour).Format(time.RFC3339),
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(14*time.Minute).Format(time.RFC3339),
	)))
	migLim := serverweb.NewIPLimiter(3, 10*time.Minute, 15*time.Minute, bansFile)
	defer migLim.Close()
	byIP := map[string]serverweb.BanDetail{}
	for _, d := range migLim.ListBanDetails() {
		byIP[d.IP] = d
	}
	if byIP["198.51.100.11"].Source != serverweb.BanSourceManualSniff || byIP["203.0.113.22"].Source != serverweb.BanSourceLoginFail {
		t.Fatalf("migration=%+v", byIP)
	}
	migLim.BanManual("192.0.2.99", 7*24*time.Hour, "订阅拉取异常 IP 手动封禁")
	if len(migLim.ListBanDetails()) != 3 || serverweb.FormatDurationCN(6*24*time.Hour+14*time.Hour) != "6 天 14 小时" || serverweb.FormatDurationCN(12*time.Minute) != "12 分钟" {
		t.Fatal("BanManual/FormatDurationCN mismatch")
	}
}

func TestServerWeb_FullChainUnbanAndSubscriptionAudit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "config.json")
	})
	testkit.WriteFile0600(t, filepath.Join(tmpDir, "singctl.yaml"), []byte("server:\n  node_domain: \"node.example.com\"\n  hy2_port: 20853\n  vless_port: 20443\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\n"))
	testkit.WriteFile0600(t, filepath.Join(tmpDir, "config.json"), []byte(`{"inbounds":[{"type":"hysteria2","listen_port":52021,"users":[{"password":"11111111-1111-1111-1111-111111111111"}]},{"type":"vless","listen_port":18443,"users":[{"uuid":"11111111-1111-1111-1111-111111111111"}],"tls":{"reality":{"private_key":"uLpIe_G30f3L8v5F0T3C8W7N2M1K4H6B9Z0X5V2P1E8","short_id":["abcd1234"]}}}]}`))

	srv.SniffTracker().Observe("198.51.100.44", "TLS/443 伪装回落嗅探", "masqueraded", 4)
	srv.SniffTracker().Observe("203.0.113.10", "HTTP/80 端口嗅探", "masqueraded", 3)
	srv.SniffTracker().Observe("203.0.113.20", "HTTP/80 端口嗅探", "masqueraded", 2)

	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/block", `{"target":"198.51.100.44","node":"local"}`), http.StatusOK)
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/block", `{"target":"203.0.113.0/24","node":"local"}`), http.StatusOK)

	bansM := testkit.DecodeJSONMap(t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/bans", nil), http.StatusOK, `"manualSniffCount":1`, `"loginFailCount":0`, `"source":"`+serverweb.BanSourceManualSniff+`"`))
	if len(bansM["bans"].([]any)) != 1 {
		t.Fatalf("bansM=%v", bansM)
	}
	snap := srv.SniffTracker().SnapshotForNode(t.Context(), "local", false)
	for _, it := range snap.TopIPs {
		if it.IP == "198.51.100.44" && strings.Contains(it.Vector, "Web 管理端密码试探") {
			t.Fatalf("polluted vector: %q", it.Vector)
		}
	}
	if snap.TotalBannedIPs != 3 {
		t.Fatalf("TotalBannedIPs=%d", snap.TotalBannedIPs)
	}
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/unban", `{"ip":"198.51.100.44"}`), http.StatusOK)
	if _, banned := srv.Limiter().CheckBan("198.51.100.44"); banned {
		t.Fatal("still banned")
	}
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/unblock", `{"target":"203.0.113.0/24","node":"local"}`), http.StatusOK)
	if srv.SniffTracker().SnapshotForNode(t.Context(), "local", false).TotalBannedIPs != 0 {
		t.Fatal("expected 0 banned IPs")
	}

	nowStr, countries := time.Now().UTC().Format(time.RFC3339), []string{"US", "NL", "DE", "RU"}
	for i := 1; i <= 11; i++ {
		srv.SubStore().RecordAccess(subhub.AccessLogEntry{Timestamp: nowStr, IP: fmt.Sprintf("203.0.113.%d", i), CountryCode: countries[i%len(countries)], UserAgent: "python-requests/2.31.0", Status: "ok"})
	}
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/subscriptions/audit", nil), http.StatusOK, `"level":"high"`, `"uniqueIps24h":11`)
	testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/subscriptions", nil), http.StatusOK, `"port":20853`, `"port":20443`)
	if serverweb.MaxAuditLogs != 200 {
		t.Fatalf("MaxAuditLogs=%d", serverweb.MaxAuditLogs)
	}
	for _, tc := range [][2]string{
		{"管理员登录成功", "login"}, {"导出加密灾备快照 (共 6 项敏感资产)", "security"},
		{"保存子节点 [jp1]", "fleet"}, {"轮换客户端聚合订阅访问密钥", "subscription"}, {"升级组件 [singctl] 至 v1.14.32", "service"},
	} {
		if got := serverweb.ClassifyAuditCategory(tc[0]); got != tc[1] {
			t.Fatalf("ClassifyAuditCategory(%q)=%q", tc[0], got)
		}
	}
}

func TestSecurityBlockUnifiedConnCtl_AndSniffThreats(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "config.json")
	})
	testkit.WriteFile0600(t, filepath.Join(tmpDir, "singctl.yaml"), []byte("server:\n  node_domain: \"node.example.com\"\n  server_ip: \"192.0.2.1\"\n  web_admin:\n    username: \"opsadmin\"\n    password: \"Password123\"\nfirewall:\n  whitelist:\n    - \"192.0.2.50\"\n"))

	var mu sync.Mutex
	var order []string
	var banCalls []string
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			DisableDefaultSystemSync: true,
			BanApplyFn: func(_ context.Context, target, ttl string, permanent bool) error {
				mu.Lock()
				order = append(order, "ban")
				banCalls = append(banCalls, fmt.Sprintf("%s:%s:%v", target, ttl, permanent))
				mu.Unlock()
				return nil
			},
			Terminator: &recordingTerminator{order: &order},
		},
	})

	// Legacy {ip, node} payload with optional ttl/scope/killActive
	rec := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/block", `{"ip":"198.51.100.55","node":"local","ttl":"30d","killActive":true}`)
	testkit.CheckResp(t, rec, http.StatusOK, `"target":"198.51.100.55"`, `"ttl":"30d"`, `"killedSockets":1`)
	mu.Lock()
	if strings.Join(order, ",") != "ban,ss-K:peer" || len(banCalls) != 1 || banCalls[0] != "198.51.100.55:30d:false" {
		t.Fatalf("expected Ban-FIRST->ss-K ordering and 30d ban, got order=%v calls=%v", order, banCalls)
	}
	mu.Unlock()

	// AntiLockoutCheck must reject whitelisted IP, invalid TTL, and dynamic CIDR
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/block", `{"ip":"192.0.2.50","node":"local"}`), http.StatusBadRequest)
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/block", `{"target":"198.51.100.56","node":"local","ttl":"999d"}`), http.StatusBadRequest)
	testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/security/block", `{"target":"203.0.113.0/24","node":"local","ttl":"7d"}`), http.StatusBadRequest)

	// Slow-scan threats exposed in /api/server/security/sniffers
	now := time.Now()
	srv.SniffTracker().SlowScanEngine().IngestEvents("node-a", []sniff.SSHAuthEvent{
		{Timestamp: now.Add(-3 * time.Minute), IP: "203.0.113.88", Username: "oracle", EventType: "invalid_user"},
		{Timestamp: now.Add(-2 * time.Minute), IP: "203.0.113.88", Username: "postgres", EventType: "invalid_user"},
		{Timestamp: now.Add(-1 * time.Minute), IP: "203.0.113.88", Username: "deploy", EventType: "invalid_user"},
	})
	resp := testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/security/sniffers?node=all", nil)
	testkit.CheckResp(t, resp, http.StatusOK, `"threatType":"slow_scan"`, `"distinctInvalidUsers":3`, `"dailySshCap":64`, `"slowScanMode":"observe"`)
	_ = netdiag.KillSocketSpec{}
}
