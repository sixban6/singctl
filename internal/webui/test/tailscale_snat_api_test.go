// 文件职责：验证 GET/PUT /api/tailscale/mesh 对旁路由自动 SNAT、显式 SNAT 切换与失败回滚，以及 client 纯应急节点 accept_routes=false 的完整 API 契约。
package webui_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/tailscale"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

type snatCallRec struct {
	enabled bool
	subnets string
}

type meshFullRec struct {
	mode string
	opts tailscale.SyncLiveMeshOptions
}

func newSNATMeshServer(t *testing.T, yamlBody string, failSNAT *atomic.Bool, meshRecs *[]meshFullRec, snatRecs *[]snatCallRec, mu *sync.Mutex) (*webui.Server, string) {
	t.Helper()
	cfgPath := testkit.NewTempConfigYAML(t, yamlBody)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ctrl := newTestP2PCtrl(t, &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			return &tailscale.StatusSnapshot{
				BackendState: "Running",
				Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "n1", ShortName: "n1", TailscaleIPs: []string{"100.64.0.10"}},
				Peers: []tailscale.PeerStatus{
					{ID: "nRemote", HostName: "office", ShortName: "office", TailscaleIPs: []string{"100.64.0.20"}, PrimaryRoutes: []string{"192.168.88.0/24"}, Online: true},
				},
			}, nil
		},
		netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{}},
	}, newTestMeshFW4(t, nil, nil), now)
	ctrl.DefaultLANCIDR = func() string { return "192.168.31.0/24" }
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.Version = cfgPath, "v1.14.243-test"
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller: ctrl, FW4Available: true, UjailAvailable: true, Now: func() time.Time { return now },
			DefaultLANCIDR: "192.168.31.0/24",
			RouteOutput:    "192.168.31.0/24 dev br-lan scope link src 192.168.31.2",
			MeshSyncFull: func(_ context.Context, opts tailscale.SyncLiveMeshOptions, mode string) error {
				mu.Lock()
				*meshRecs = append(*meshRecs, meshFullRec{mode: mode, opts: opts})
				mu.Unlock()
				return nil
			},
			SNATSync: func(_ context.Context, enabled bool, subnetsCSV string) error {
				mu.Lock()
				*snatRecs = append(*snatRecs, snatCallRec{enabled: enabled, subnets: subnetsCSV})
				mu.Unlock()
				if failSNAT != nil && failSNAT.Load() {
					return errors.New("nft failed")
				}
				return nil
			},
		}
	})
	return srv, cfgPath
}

func TestTailscaleMeshAPI_SideRouterSNAT_Rollback_And_EmergencyClient(t *testing.T) {
	t.Parallel()

	// 1. Side-router defaults: gatewayMode=side, recommendedSnat=true, snatSubnetRoutes=true, configured=null.
	var mu sync.Mutex
	var meshRecs []meshFullRec
	var snatRecs []snatCallRec
	var failSNAT atomic.Bool
	sideSrv, sideCfgPath := newSNATMeshServer(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: side\n  main_router_ip: 192.168.31.1\ntailscale:\n  subnets: 192.168.31.0/24\n", &failSNAT, &meshRecs, &snatRecs, &mu)

	m0 := doMap(t, sideSrv, http.MethodGet, "/api/tailscale/mesh", nil)
	if m0["gatewayMode"] != "side" || m0["recommendedSnat"] != true || m0["snatSubnetRoutes"] != true || m0["snatSubnetRoutesConfigured"] != nil || m0["acceptRoutes"] != false || m0["acceptRoutesConfigured"] != nil {
		t.Fatalf("side defaults mismatch: gw=%v rec=%v snat=%v snatCfg=%v acc=%v accCfg=%v",
			m0["gatewayMode"], m0["recommendedSnat"], m0["snatSubnetRoutes"], m0["snatSubnetRoutesConfigured"], m0["acceptRoutes"], m0["acceptRoutesConfigured"])
	}

	// 2. Side-router PUT without explicit snat_subnet_routes keeps effective SNAT = true and applies nftables SNAT.
	mustCode(t, sideSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.31.0/24"],"peers":[]}`, http.StatusOK)
	mu.Lock()
	if len(meshRecs) != 1 || !meshRecs[0].opts.SNATSubnetRoutes || meshRecs[0].opts.SubnetsCSV != "192.168.31.0/24" {
		mu.Unlock()
		t.Fatalf("side router auto-SNAT mesh sync mismatch: %+v", meshRecs)
	}
	if len(snatRecs) != 1 || !snatRecs[0].enabled || snatRecs[0].subnets != "192.168.31.0/24" {
		mu.Unlock()
		t.Fatalf("side router auto-SNAT nft sync mismatch: %+v", snatRecs)
	}
	mu.Unlock()

	// 3. Explicit toggle snat_subnet_routes=false persists and removes nftables SNAT.
	respOff := doMap(t, sideSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.31.0/24"],"peers":[],"snat_subnet_routes":false}`)
	meshOff := respOff["mesh"].(map[string]any)
	if meshOff["snatSubnetRoutes"] != false || meshOff["snatSubnetRoutesConfigured"] != false {
		t.Fatalf("explicit SNAT off payload mismatch: %v %v", meshOff["snatSubnetRoutes"], meshOff["snatSubnetRoutesConfigured"])
	}
	if c := loadCfg(t, sideCfgPath); c.Tailscale.SNATSubnetRoutes == nil || *c.Tailscale.SNATSubnetRoutes {
		t.Fatalf("persisted SNATSubnetRoutes mismatch: %v", c.Tailscale.SNATSubnetRoutes)
	}
	testkit.AssertPerm0600(t, sideCfgPath)
	mu.Lock()
	lastMesh, lastSNAT := meshRecs[len(meshRecs)-1], snatRecs[len(snatRecs)-1]
	mu.Unlock()
	if lastMesh.opts.SNATSubnetRoutes || lastSNAT.enabled {
		t.Fatalf("expected SNAT disabled live: mesh=%+v snat=%+v", lastMesh, lastSNAT)
	}

	// 4. Rollback when SNATSync fails while toggling SNAT back to true.
	failSNAT.Store(true)
	preMeshCount, preSNATCount := len(meshRecs), len(snatRecs)
	mustCode(t, sideSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.31.0/24"],"peers":[],"snat_subnet_routes":true}`, http.StatusInternalServerError)
	failSNAT.Store(false)
	if c := loadCfg(t, sideCfgPath); c.Tailscale.SNATSubnetRoutes == nil || *c.Tailscale.SNATSubnetRoutes {
		t.Fatalf("rollback failed: SNATSubnetRoutes should remain false, got %v", c.Tailscale.SNATSubnetRoutes)
	}
	mu.Lock()
	if len(meshRecs) < preMeshCount+2 || meshRecs[len(meshRecs)-1].opts.SNATSubnetRoutes {
		mu.Unlock()
		t.Fatalf("expected MeshSync rollback to SNAT=false, recs=%+v", meshRecs[preMeshCount:])
	}
	if len(snatRecs) < preSNATCount+2 || snatRecs[len(snatRecs)-1].enabled {
		mu.Unlock()
		t.Fatalf("expected SNATSync rollback to enabled=false, recs=%+v", snatRecs[preSNATCount:])
	}
	mu.Unlock()

	// 5. Main-router defaults + Pure Emergency Client Node (mode="client" + accept_routes=false even with peers!).
	var mainMu sync.Mutex
	var mainMeshRecs []meshFullRec
	var mainSNATRecs []snatCallRec
	mainSrv, mainCfgPath := newSNATMeshServer(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  subnets: 192.168.55.0/24\n", nil, &mainMeshRecs, &mainSNATRecs, &mainMu)

	mm0 := doMap(t, mainSrv, http.MethodGet, "/api/tailscale/mesh", nil)
	if mm0["gatewayMode"] != "main" || mm0["recommendedSnat"] != false || mm0["snatSubnetRoutes"] != false || mm0["snatSubnetRoutesConfigured"] != nil {
		t.Fatalf("main defaults mismatch: %+v", mm0)
	}

	// Switch ax3000t (main router) to pure emergency client node with accept_routes=false even when a peer exists.
	emResp := doMap(t, mainSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"client","subnets":[],"peers":[{"id":"nRemote","name":"office","tailscale_ip":"100.64.0.20","access_mode":"outbound_only","jit_enabled":false}],"accept_routes":false,"snat_subnet_routes":true}`)
	emMesh := emResp["mesh"].(map[string]any)
	if emMesh["acceptRoutes"] != false || emMesh["acceptRoutesConfigured"] != false || emMesh["roleMode"] != "client" {
		t.Fatalf("emergency client GET/PUT payload mismatch: acc=%v accCfg=%v role=%v", emMesh["acceptRoutes"], emMesh["acceptRoutesConfigured"], emMesh["roleMode"])
	}
	mainMu.Lock()
	if len(mainMeshRecs) != 1 || mainMeshRecs[0].opts.SubnetsCSV != "" || mainMeshRecs[0].opts.AcceptRoutes || (mainMeshRecs[0].opts.AdvertiseExitNode != nil && *mainMeshRecs[0].opts.AdvertiseExitNode) {
		mainMu.Unlock()
		t.Fatalf("emergency client MeshSync mismatch: %+v", mainMeshRecs)
	}
	// In client mode, subnets are not advertised so SNAT table MUST be disabled even if snat_subnet_routes=true!
	if len(mainSNATRecs) != 1 || mainSNATRecs[0].enabled || mainSNATRecs[0].subnets != "" {
		mainMu.Unlock()
		t.Fatalf("client mode must disable SNAT table: %+v", mainSNATRecs)
	}
	mainMu.Unlock()
	if c := loadCfg(t, mainCfgPath); c.Tailscale.AcceptRoutes == nil || *c.Tailscale.AcceptRoutes {
		t.Fatalf("expected persisted AcceptRoutes=false, got %v", c.Tailscale.AcceptRoutes)
	}

	// Backward compat: client mode with peers and omitted accept_routes on fresh config derives acceptRoutes=true.
	var compatMu sync.Mutex
	var compatMeshRecs []meshFullRec
	var compatSNATRecs []snatCallRec
	compatSrv, _ := newSNATMeshServer(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\n", nil, &compatMeshRecs, &compatSNATRecs, &compatMu)
	mustCode(t, compatSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"client","subnets":[],"peers":[{"id":"nRemote","name":"office","tailscale_ip":"100.64.0.20","access_mode":"outbound_only"}]}`, http.StatusOK)
	compatMu.Lock()
	if len(compatMeshRecs) != 1 || !compatMeshRecs[0].opts.AcceptRoutes {
		compatMu.Unlock()
		t.Fatalf("legacy client with peers & nil accept_routes must default to acceptRoutes=true: %+v", compatMeshRecs)
	}
	compatMu.Unlock()

	// IPv4-mapped IPv6 CIDR normalization & rejection in PUT /api/tailscale/mesh.
	mustCode(t, compatSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["::ffff:192.168.1.0/64"],"peers":[]}`, http.StatusBadRequest)
	mustCode(t, compatSrv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["::ffff:192.168.1.0/120"],"peers":[]}`, http.StatusOK)
	compatMu.Lock()
	if got := compatMeshRecs[len(compatMeshRecs)-1].opts.SubnetsCSV; got != "192.168.1.0/24" {
		compatMu.Unlock()
		t.Fatalf("expected ::ffff:192.168.1.0/120 normalized to 192.168.1.0/24, got %q", got)
	}
	compatMu.Unlock()

	// Concurrent GETs under -race.
	raceN(6, func(int) {
		m := doMap(t, sideSrv, http.MethodGet, "/api/tailscale/mesh", nil)
		chk(t, m["gatewayMode"] == "side", m["gatewayMode"])
	})
}

func TestTailscaleMeshAPI_EmergencyDropbearSSHSyncBestEffort(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var sshCalls []bool
	var failSSH atomic.Bool
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  subnets: 192.168.1.0/24\n")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ctrl := newTestP2PCtrl(t, &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			return &tailscale.StatusSnapshot{
				BackendState: "Running",
				Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "router", ShortName: "router", TailscaleIPs: []string{"100.64.0.10"}},
			}, nil
		},
		netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{}},
	}, newTestMeshFW4(t, nil, nil), now)
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.Version = cfgPath, "v1.14.244-test"
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller: ctrl, FW4Available: true, Now: func() time.Time { return now },
			DefaultLANCIDR: "192.168.1.0/24",
			MeshSyncFull:   func(context.Context, tailscale.SyncLiveMeshOptions, string) error { return nil },
			SNATSync:       func(context.Context, bool, string) error { return nil },
			DropbearSSHSync: func(_ context.Context, enabled bool) error {
				mu.Lock()
				sshCalls = append(sshCalls, enabled)
				mu.Unlock()
				if failSSH.Load() {
					return errors.New("non-fatal dropbear sync error")
				}
				return nil
			},
		}
	})

	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"client","subnets":[],"peers":[],"accept_routes":false}`, http.StatusOK)
	failSSH.Store(true)
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"accept_routes":false}`, http.StatusOK)

	mu.Lock()
	defer mu.Unlock()
	if len(sshCalls) != 2 || !sshCalls[0] || !sshCalls[1] {
		t.Fatalf("expected 2 DropbearSSHSync(true) best-effort calls, got %v", sshCalls)
	}
}

func TestTailscaleMeshAPI_DefaultSandboxUjailTrueAndExplicitToggle(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var ujailCalls []bool
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  subnets: 192.168.1.0/24\n")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	ctrl := newTestP2PCtrl(t, &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			return &tailscale.StatusSnapshot{
				BackendState: "Running",
				Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "router", ShortName: "router", TailscaleIPs: []string{"100.64.0.10"}},
			}, nil
		},
		netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{}},
	}, newTestMeshFW4(t, nil, nil), now)
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.Version = cfgPath, "v1.14.246-test"
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller: ctrl, FW4Available: true, UjailAvailable: true, Now: func() time.Time { return now },
			DefaultLANCIDR: "192.168.1.0/24",
			MeshSyncFull:   func(context.Context, tailscale.SyncLiveMeshOptions, string) error { return nil },
			SNATSync:       func(context.Context, bool, string) error { return nil },
			UjailApply: func(_ context.Context, enable bool) (bool, error) {
				mu.Lock()
				ujailCalls = append(ujailCalls, enable)
				mu.Unlock()
				return true, nil
			},
		}
	})

	// 1. Omitting sandbox_ujail in PUT /api/tailscale/mesh must default to true & apply ujail
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"accept_routes":false}`, http.StatusOK)
	// 2. Saving again with sandbox_ujail still true must still reconcile (idempotent ApplyUjail handles no-op when V2 marker present)
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"accept_routes":false}`, http.StatusOK)
	// 3. Explicit sandbox_ujail: false must disable ujail
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"accept_routes":false,"sandbox_ujail":false}`, http.StatusOK)

	mu.Lock()
	defer mu.Unlock()
	if len(ujailCalls) != 3 || !ujailCalls[0] || !ujailCalls[1] || ujailCalls[2] {
		t.Fatalf("expected ujail calls [true, true, false], got %v", ujailCalls)
	}
}

func TestTailscaleMeshAPI_ExitNodeNAT66_And_Rollback(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var exit6Calls []bool
	var meshModes []string
	var failExit6 atomic.Bool
	var failUjail atomic.Bool
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  subnets: 192.168.1.0/24\n")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	ctrl := newTestP2PCtrl(t, &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			return &tailscale.StatusSnapshot{
				BackendState: "Running",
				Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "router", ShortName: "router", TailscaleIPs: []string{"100.64.0.10"}},
			}, nil
		},
		netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{}},
	}, newTestMeshFW4(t, nil, nil), now)
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.Version = cfgPath, "v1.14.247-test"
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller: ctrl, FW4Available: true, UjailAvailable: true, Now: func() time.Time { return now },
			DefaultLANCIDR: "192.168.1.0/24",
			MeshSyncFull: func(_ context.Context, _ tailscale.SyncLiveMeshOptions, mode string) error {
				mu.Lock()
				meshModes = append(meshModes, mode)
				mu.Unlock()
				return nil
			},
			SNATSync: func(context.Context, bool, string) error { return nil },
			ExitNodeNAT66Sync: func(_ context.Context, enabled bool) error {
				mu.Lock()
				exit6Calls = append(exit6Calls, enabled)
				mu.Unlock()
				if failExit6.Load() {
					return errors.New("exit6 nat apply failed")
				}
				return nil
			},
			UjailApply: func(context.Context, bool) (bool, error) {
				if failUjail.Load() {
					return false, errors.New("ujail failed")
				}
				return true, nil
			},
		}
	})

	// 1. Switch to exit -> enables NAT66.
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"exit","subnets":[],"peers":[]}`, http.StatusOK)
	// 2. Switch to gateway -> keeps NAT66 enabled.
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"gateway","subnets":["192.168.1.0/24"],"peers":[]}`, http.StatusOK)
	// 3. Switch to router -> disables NAT66.
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[]}`, http.StatusOK)
	// 4. Switch to client -> disables NAT66.
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"client","subnets":[],"peers":[]}`, http.StatusOK)

	mu.Lock()
	if !slices.Equal(exit6Calls, []bool{true, true, false, false}) {
		mu.Unlock()
		t.Fatalf("exit6Calls = %v, want [true true false false]", exit6Calls)
	}
	mu.Unlock()

	// 5. Failure in ExitNodeNAT66Sync rolls back config RoleMode & live state to previous mode ("client").
	failExit6.Store(true)
	preExitCount := len(exit6Calls)
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"gateway","subnets":["192.168.1.0/24"],"peers":[]}`, http.StatusInternalServerError)
	failExit6.Store(false)
	if c := loadCfg(t, cfgPath); c.Tailscale.P2PAssist.RoleMode != "client" {
		t.Fatalf("expected RoleMode rolled back to client, got %q", c.Tailscale.P2PAssist.RoleMode)
	}
	mu.Lock()
	if len(exit6Calls) < preExitCount+2 || exit6Calls[len(exit6Calls)-1] {
		mu.Unlock()
		t.Fatalf("expected ExitNodeNAT66Sync rollback to false, calls=%v", exit6Calls[preExitCount:])
	}
	if len(meshModes) == 0 || meshModes[len(meshModes)-1] != "client" {
		mu.Unlock()
		t.Fatalf("expected MeshSync rollback to client, modes=%v", meshModes)
	}
	mu.Unlock()

	// 6. Failure in UjailApply after ExitNodeNAT66Sync(true) also rolls back ExitNodeNAT66Sync to false.
	failUjail.Store(true)
	preExitCount = len(exit6Calls)
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"mode":"exit","subnets":[],"peers":[],"sandbox_ujail":true}`, http.StatusInternalServerError)
	failUjail.Store(false)
	mu.Lock()
	if len(exit6Calls) < preExitCount+2 || !exit6Calls[preExitCount] || exit6Calls[len(exit6Calls)-1] {
		mu.Unlock()
		t.Fatalf("expected Ujail failure rollback of ExitNodeNAT66Sync [true -> false], calls=%v", exit6Calls[preExitCount:])
	}
	mu.Unlock()
}

func TestTailscaleUjailCleanupWhenUnavailable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		method     string
		path       string
		body       string
		hasMarker  bool
		wantCalls  []bool
	}{
		{
			name:      "mesh_put_disables_with_stale_marker",
			method:    http.MethodPut,
			path:      "/api/tailscale/mesh",
			body:      `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"sandbox_ujail":false}`,
			hasMarker: true,
			wantCalls: []bool{false},
		},
		{
			name:      "mesh_put_skips_disable_without_marker",
			method:    http.MethodPut,
			path:      "/api/tailscale/mesh",
			body:      `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"sandbox_ujail":false}`,
			hasMarker: false,
		},
		{
			name:      "mesh_put_never_enables_when_unavailable",
			method:    http.MethodPut,
			path:      "/api/tailscale/mesh",
			body:      `{"mode":"router","subnets":["192.168.1.0/24"],"peers":[],"sandbox_ujail":true}`,
			hasMarker: true,
		},
		{
			name:      "p2p_put_disables_with_stale_marker",
			method:    http.MethodPut,
			path:      "/api/tailscale/p2p",
			body:      `{"enabled":true,"jit_window_sec":5,"cooldown_sec":300,"sandbox_ujail":false,"peers":[]}`,
			hasMarker: true,
			wantCalls: []bool{false},
		},
		{
			name:      "p2p_put_skips_disable_without_marker",
			method:    http.MethodPut,
			path:      "/api/tailscale/p2p",
			body:      `{"enabled":true,"jit_window_sec":5,"cooldown_sec":300,"sandbox_ujail":false,"peers":[]}`,
			hasMarker: false,
		},
		{
			name:      "p2p_put_never_enables_when_unavailable",
			method:    http.MethodPut,
			path:      "/api/tailscale/p2p",
			body:      `{"enabled":true,"jit_window_sec":5,"cooldown_sec":300,"sandbox_ujail":true,"peers":[]}`,
			hasMarker: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []bool
			cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  subnets: 192.168.1.0/24\n")
			now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
			ctrl := newTestP2PCtrl(t, &stubTSLocalAPI{
				statusFn: func(int) (*tailscale.StatusSnapshot, error) {
					return &tailscale.StatusSnapshot{
						BackendState: "Running",
						Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "router", ShortName: "router", TailscaleIPs: []string{"100.64.0.10"}},
					}, nil
				},
				netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{}},
			}, newTestMeshFW4(t, nil, nil), now)
			srv := newUI(t, func(o *webui.Options) {
				o.ConfigPath, o.Version = cfgPath, "v1.14.248-test"
				o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
					Controller: ctrl, FW4Available: true, UjailAvailable: false,
					UjailHasMarker: func() bool { return tc.hasMarker },
					Now:            func() time.Time { return now },
					DefaultLANCIDR: "192.168.1.0/24",
					MeshSyncFull:   func(context.Context, tailscale.SyncLiveMeshOptions, string) error { return nil },
					SNATSync:       func(context.Context, bool, string) error { return nil },
					UjailApply: func(_ context.Context, enable bool) (bool, error) {
						mu.Lock()
						calls = append(calls, enable)
						mu.Unlock()
						return true, nil
					},
				}
			})
			mustCode(t, srv, tc.method, tc.path, tc.body, http.StatusOK)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("UjailApply calls = %v, want %v", calls, tc.wantCalls)
			}
		})
	}
}
