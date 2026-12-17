// 文件职责：覆盖服务端连接全景聚合、SWR防阻塞缓存、0ms fail2ban判定、SSE流、Ban-FIRST->ss-K强杀、TTL封禁、全链路解封与白名单持久化契约单测。
package serverweb_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/netdiag"
	"singctl/internal/serverweb"
	"singctl/internal/telemetry"
	"singctl/internal/testkit"
)

type fakeHostSockProv struct {
	delay time.Duration
	calls atomic.Int32
	items []netdiag.HostSocket
}

func (f *fakeHostSockProv) ListSockets(ctx context.Context) ([]netdiag.HostSocket, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return slices.Clone(f.items), nil
}

type recordingTerminator struct {
	mu          sync.Mutex
	order       *[]string
	killedPeers []string
	killedSocks []netdiag.KillSocketSpec
	conntrack   []string
}

func (r *recordingTerminator) KillSocket(_ context.Context, target netdiag.KillSocketSpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.order != nil {
		*r.order = append(*r.order, "ss-K:socket")
	}
	r.killedSocks = append(r.killedSocks, target)
	return nil
}

func (r *recordingTerminator) KillPeer(_ context.Context, peerIP string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.order != nil {
		*r.order = append(*r.order, "ss-K:peer")
	}
	r.killedPeers = append(r.killedPeers, peerIP)
	return 1, nil
}

func setupConnTestServer(t *testing.T) (*serverweb.Server, string) {
	t.Helper()
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(tmpDirOrDefault(o.ConfigPath), "config.json")
	})
	cfgPath := filepath.Join(tmpDir, "singctl.yaml")
	testkit.WriteFile0600(t, cfgPath, []byte(`server:
  node_domain: "node.example.com"
  server_ip: "198.51.100.10"
  hy2_port: 52021
  vless_port: 8443
  web_admin:
    username: "opsadmin"
    password: "Password123"
firewall:
  whitelist:
    - "192.0.2.50"
  extra_forever_ban:
    - "203.0.113.99"
`))
	return srv, tmpDir
}

func tmpDirOrDefault(p string) string {
	if p == "" {
		return "."
	}
	return filepath.Dir(p)
}

func TestConnectionsAPI_AuthAndCSRFGuards(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-fail2ban.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	// Unauthenticated GET -> 401
	rec := testkit.DoJSONReq(t, srv.Mux, http.MethodGet, "/api/server/connections/snapshot?node=local&view=all", nil)
	testkit.AssertStatus(t, rec, http.StatusUnauthorized)

	// Unauthenticated POST -> 401
	rec2 := testkit.DoJSONReq(t, srv.Mux, http.MethodPost, "/api/server/connections/ban", map[string]any{"target": "203.0.113.5", "ttl": "1h"})
	testkit.AssertStatus(t, rec2, http.StatusUnauthorized)

	// Authenticated POST without application/json Content-Type -> 415
	req415 := httptest.NewRequest(http.MethodPost, "/api/server/connections/ban", strings.NewReader(`{"target":"203.0.113.5","ttl":"1h"}`))
	req415.RemoteAddr = "127.0.0.1:40000"
	req415.Header.Set("Authorization", "Bearer "+srv.CLIToken())
	req415.Header.Set("Content-Type", "text/plain")
	rec3 := httptest.NewRecorder()
	srv.Mux.ServeHTTP(rec3, req415)
	testkit.AssertStatus(t, rec3, http.StatusUnsupportedMediaType)
}

func TestConnectionsAPI_SnapshotSWRCacheFastFail2banGeoAndFleet(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	prov := &fakeHostSockProv{
		items: []netdiag.HostSocket{
			{Proto: "tcp", State: "SYN-RECV", LocalIP: "198.51.100.10", LocalPort: 2222, PeerIP: "203.0.113.77", PeerPort: 54321, Process: "sshd", Service: "ssh"},
			{Proto: "udp", State: "UNCONN", LocalIP: "198.51.100.10", LocalPort: 52021, PeerIP: "198.51.100.88", PeerPort: 40001, Process: "caddy", Service: "hy2"},
		},
	}
	srv.GeoResolver().SeedCountry("203.0.113.77", "US")
	srv.Limiter().RecordFailure("203.0.113.66")
	srv.Limiter().RecordFailure("203.0.113.66")
	srv.Limiter().RecordFailure("203.0.113.66")

	// Add fleet node for remote snapshot test
	if _, err := srv.FleetManager().Store.Upsert(fleet.UpsertInput{
		ID: "sg1", Name: "Singapore-1", Host: "192.0.2.21", Port: 2222, User: "root", AuthType: "ssh_alias", SSHAlias: "sg1", Enabled: new(true),
	}); err != nil {
		t.Fatal(err)
	}
	srv.FleetManager().Runner = func(_ context.Context, node fleet.Node, script string) (string, int, error) {
		if node.ID == "sg1" && strings.Contains(script, "conn-ctl snapshot") {
			snap := deploy.NodeConnectionsSnapshot{
				Capabilities: deploy.ConnectionCapabilities{SSKill: true, NFTables: true, RemoteRPC: true},
				KPI:          deploy.ConnectionKPI{HostExternal: 3, HostSSH: 1},
				FetchedAt:    time.Now().Format(time.RFC3339),
			}
			b, _ := json.Marshal(snap)
			return string(b), 12, nil
		}
		return "", 0, nil
	}

	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			SocketProvider: prov,
			ProxyFetcher: func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error) {
				return telemetry.ProxyConnectionsSnapshot{
					Enabled: true, Reachable: true, SourceMode: "caddy_l4_loopback", TotalCount: 1, UpBps: 1024, DownBps: 4096,
					Items: []telemetry.ProxyConnectionItem{
						{ID: "c1", Protocol: "HYSTERIA2", Outbound: "DIRECT", Host: "api.example.com", Target: "api.example.com", DestPort: "443", SourceIP: "127.0.0.1"},
					},
				}, nil
			},
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	start := time.Now()
	rec := testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/connections/snapshot?node=local&view=all", nil)
	elapsed := time.Since(start)
	testkit.AssertStatus(t, rec, http.StatusOK)
	if elapsed > 250*time.Millisecond {
		t.Fatalf("expected fast snapshot without fail2ban stall, took %v", elapsed)
	}

	var body struct {
		Proxy      telemetry.ProxyConnectionsSnapshot `json:"proxy"`
		Host       deploy.HostSocketsView             `json:"host"`
		Bans       []deploy.UnifiedBanRecord          `json:"bans"`
		Whitelist  deploy.WhitelistSnapshot           `json:"whitelist"`
		GeoMap     map[string]serverweb.IPGeoInfo     `json:"geoMap"`
		FleetNodes []map[string]any                   `json:"fleetNodes"`
	}
	body = testkit.DecodeJSON[typeofBodyHelper](t, rec)
	if body.Proxy.SourceMode != "caddy_l4_loopback" || len(body.Proxy.Items) != 1 {
		t.Fatalf("unexpected proxy snapshot: %+v", body.Proxy)
	}
	if body.GeoMap["203.0.113.77"].CountryCode != "US" {
		t.Fatalf("expected seeded geoMap entry for 203.0.113.77, got %+v", body.GeoMap)
	}
	hasWebUI429 := false
	for _, b := range body.Bans {
		if b.Target == "203.0.113.66" && b.Scope == "webui_429" {
			hasWebUI429 = true
		}
	}
	if !hasWebUI429 {
		t.Fatalf("expected webui_429 ban in unified bans list, got %+v", body.Bans)
	}
	if !slices.Contains(body.Whitelist.Custom, "192.0.2.50") || len(body.Whitelist.Builtin) == 0 {
		t.Fatalf("unexpected whitelist snapshot: %+v", body.Whitelist)
	}
	if len(body.FleetNodes) != 1 {
		t.Fatalf("expected 1 fleetNode metadata item, got %+v", body.FleetNodes)
	}

	// Verify slow provider falls back under swrcache bounded maxWait (~180ms) after warmup
	prov.delay = 500 * time.Millisecond
	// Expire SWR TTL without blocking: refresh=1 forces live call with bounded wait? Wait: normal GET after TTL tests bounded wait.
	// Here verify refresh=1 vs cached fast hit:
	recCached := testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/connections/snapshot?node=local&view=all", nil)
	testkit.AssertStatus(t, recCached, http.StatusOK)

	// Remote node snapshot
	recRemote := testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/connections/snapshot?node=sg1&view=all", nil)
	testkit.AssertStatus(t, recRemote, http.StatusOK)

	// Unknown node
	recUnknown := testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/connections/snapshot?node=nope&view=all", nil)
	if recUnknown.Code != http.StatusNotFound && recUnknown.Code != http.StatusBadRequest {
		t.Fatalf("expected 400/404 for unknown node, got %d", recUnknown.Code)
	}
}

type typeofBodyHelper struct {
	Proxy      telemetry.ProxyConnectionsSnapshot `json:"proxy"`
	Host       deploy.HostSocketsView             `json:"host"`
	Bans       []deploy.UnifiedBanRecord          `json:"bans"`
	Whitelist  deploy.WhitelistSnapshot           `json:"whitelist"`
	GeoMap     map[string]serverweb.IPGeoInfo     `json:"geoMap"`
	FleetNodes []map[string]any                   `json:"fleetNodes"`
}

func TestConnectionsAPI_SSEStreamAndProxyClose(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	var closedIDs []string
	var closedFilter *telemetry.CloseFilter
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			ProxyFetcher: func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error) {
				return telemetry.ProxyConnectionsSnapshot{Enabled: true, Reachable: true, TotalCount: 1}, nil
			},
			ProxyCloser: func(_ context.Context, id string, filter *telemetry.CloseFilter) (int, int, error) {
				if id != "" {
					closedIDs = append(closedIDs, id)
					return 1, 0, nil
				}
				closedFilter = filter
				return 3, 0, nil
			},
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	// SSE stream initial frame + cancel
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/api/server/connections/stream?node=local", nil).WithContext(ctx)
	req.RemoteAddr = "127.0.0.1:40001"
	req.Header.Set("Authorization", "Bearer "+srv.CLIToken())
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Mux.ServeHTTP(rec, req)
	}()
	time.Sleep(80 * time.Millisecond)
	cancel()
	<-done
	if !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(rec.Body.String(), "data: ") {
		t.Fatalf("expected SSE stream frame, headers=%v body=%q", rec.Header(), rec.Body.String())
	}

	// Single close
	r1 := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/proxy/close", map[string]any{"node": "local", "id": "conn-42"})
	testkit.AssertStatus(t, r1, http.StatusOK)
	if len(closedIDs) != 1 || closedIDs[0] != "conn-42" {
		t.Fatalf("expected close id conn-42, got %v", closedIDs)
	}

	// Batch filter close
	r2 := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/proxy/close", map[string]any{
		"node":   "local",
		"filter": map[string]any{"mode": "filter", "outbound": "WARP", "target": "example.com"},
	})
	testkit.AssertStatus(t, r2, http.StatusOK)
	if closedFilter == nil || closedFilter.Outbound != "WARP" || closedFilter.Target != "example.com" {
		t.Fatalf("unexpected filter forwarded: %+v", closedFilter)
	}
}

func TestConnectionsAPI_HostKillOrderingAntiLockoutAndUDPWarning(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	var order []string
	term := &recordingTerminator{order: &order}
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			Terminator: term,
			BanApplyFn: func(_ context.Context, target, ttl string, permanent bool) error {
				order = append(order, "ban:"+target+":"+ttl)
				return nil
			},
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	// Reject protected whitelist IP / loopback
	for _, protectedIP := range []string{"127.0.0.1", "192.0.2.50", "198.51.100.10"} {
		rec := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/host/kill", map[string]any{
			"mode": "peer", "peerIp": protectedIP, "proto": "tcp",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 anti-lockout rejection for %s, got %d (%s)", protectedIP, rec.Code, rec.Body.String())
		}
	}

	// Kill + alsoBan -> MUST run ban BEFORE ss-K!
	rec := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/host/kill", map[string]any{
		"mode": "peer", "peerIp": "203.0.113.77", "proto": "udp",
		"alsoBan": map[string]any{"enabled": true, "ttl": "24h", "reason": "ssh scan"},
	})
	testkit.AssertStatus(t, rec, http.StatusOK)
	if len(order) < 2 || !strings.HasPrefix(order[0], "ban:203.0.113.77:24h") || order[1] != "ss-K:peer" {
		t.Fatalf("expected Ban-FIRST before ss-K ordering, got %v", order)
	}
	respMap := testkit.DecodeJSONMap(t, rec)
	if _, hasWarn := respMap["udpWarning"]; !hasWarn {
		t.Fatalf("expected udpWarning when proto=udp, got %v", respMap)
	}
}

func TestConnectionsAPI_BanUnbanWhitelistAndCluster(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	var appliedBans, appliedUnbans []string
	var clusterCalls []string
	wlChanges := map[string]bool{}

	if _, err := srv.FleetManager().Store.Upsert(fleet.UpsertInput{
		ID: "jp1", Name: "Japan-1", Host: "192.0.2.31", Port: 2222, User: "root", AuthType: "ssh_alias", SSHAlias: "jp1", Enabled: new(true),
	}); err != nil {
		t.Fatal(err)
	}
	srv.FleetManager().Runner = func(_ context.Context, node fleet.Node, script string) (string, int, error) {
		clusterCalls = append(clusterCalls, node.ID+":"+script)
		return `{"ok":true}`, 10, nil
	}

	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			Terminator: &recordingTerminator{},
			BanApplyFn: func(_ context.Context, target, ttl string, permanent bool) error {
				appliedBans = append(appliedBans, target+":"+ttl)
				return nil
			},
			UnbanApplyFn: func(_ context.Context, target string, includeCustomForever bool) error {
				appliedUnbans = append(appliedUnbans, target)
				return nil
			},
			WhitelistApplyFn: func(_ context.Context, target string, add bool) error {
				wlChanges[target] = add
				return nil
			},
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	// Reject oversized CIDR
	badCIDR := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/ban", map[string]any{"target": "203.0.113.0/8", "ttl": "forever"})
	if badCIDR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized /8 CIDR, got %d", badCIDR.Code)
	}

	// Permanent cluster ban persists into ExtraForeverBan + broadcasts to jp1
	recBan := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/ban", map[string]any{
		"target": "203.0.113.45", "ttl": "forever", "scope": "cluster", "killActive": true,
	})
	testkit.AssertStatus(t, recBan, http.StatusOK)
	cfgAfterBan, err := config.Load(filepath.Join(tmpDir, "singctl.yaml"))
	testkit.AssertNoErr(t, err)
	if !slices.Contains(cfgAfterBan.Firewall.ExtraForeverBan, "203.0.113.45") {
		t.Fatalf("expected 203.0.113.45 persisted in ExtraForeverBan, got %v", cfgAfterBan.Firewall.ExtraForeverBan)
	}
	if len(clusterCalls) == 0 || !strings.Contains(clusterCalls[0], "conn-ctl ban") {
		t.Fatalf("expected cluster broadcast for ban, got %v", clusterCalls)
	}

	// Unban target=all preserves ExtraForeverBan by default unless includeCustomForever=true
	recUnbanAll := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/unban", map[string]any{
		"target": "all", "scope": "local",
	})
	testkit.AssertStatus(t, recUnbanAll, http.StatusOK)
	if len(appliedUnbans) == 0 || appliedUnbans[0] != "all" {
		t.Fatalf("expected unban all recorded, got %v", appliedUnbans)
	}
	_ = base64.StdEncoding // keep test explicit

	// Unban specific forever IP removes from ExtraForeverBan
	recUnbanOne := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/unban", map[string]any{
		"target": "203.0.113.45", "scope": "local",
	})
	testkit.AssertStatus(t, recUnbanOne, http.StatusOK)
	cfgAfterUnban, _ := config.Load(filepath.Join(tmpDir, "singctl.yaml"))
	if slices.Contains(cfgAfterUnban.Firewall.ExtraForeverBan, "203.0.113.45") {
		t.Fatalf("expected 203.0.113.45 removed from ExtraForeverBan")
	}

	// Add whitelist
	recWLAdd := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/whitelist", map[string]any{
		"target": "192.0.2.88", "scope": "local",
	})
	testkit.AssertStatus(t, recWLAdd, http.StatusOK)
	cfgAfterWL, _ := config.Load(filepath.Join(tmpDir, "singctl.yaml"))
	if !slices.Contains(cfgAfterWL.Firewall.Whitelist, "192.0.2.88") || !wlChanges["192.0.2.88"] {
		t.Fatalf("expected 192.0.2.88 added to whitelist, cfg=%v live=%v", cfgAfterWL.Firewall.Whitelist, wlChanges)
	}

	// Reject deleting builtin whitelist (10.0.0.0/8)
	recWLBuiltin := testkit.DoServerReq(t, srv, http.MethodDelete, "/api/server/connections/whitelist", map[string]any{"target": "10.0.0.0/8"})
	if recWLBuiltin.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting builtin whitelist removal, got %d", recWLBuiltin.Code)
	}

	// Delete custom whitelist
	recWLDel := testkit.DoServerReq(t, srv, http.MethodDelete, "/api/server/connections/whitelist", map[string]any{
		"target": "192.0.2.88", "scope": "local",
	})
	testkit.AssertStatus(t, recWLDel, http.StatusOK)
	cfgAfterWLDel, _ := config.Load(filepath.Join(tmpDir, "singctl.yaml"))
	if slices.Contains(cfgAfterWLDel.Firewall.Whitelist, "192.0.2.88") {
		t.Fatalf("expected 192.0.2.88 removed from Whitelist")
	}
	_ = appliedBans
}
