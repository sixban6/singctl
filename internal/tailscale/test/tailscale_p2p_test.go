// 文件职责：覆盖 Tailscale P2P 控制器、LocalAPI/ACL 解析、fw4/nftables/iptables 防线与 ujail 沙箱测试。
package tailscale_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

func boolPtr(b bool) *bool { return &b }

type fakeLocalAPI struct {
	mu          sync.Mutex
	status      *tailscale.StatusSnapshot
	statusFn    func(call int) (*tailscale.StatusSnapshot, error)
	netMap      *tailscale.NetMapSnapshot
	pingFn      func(ctx context.Context, ip string) (*tailscale.PingResult, error)
	pingErr     error
	statusCalls int
	pingCalls   int
}

func (f *fakeLocalAPI) Status(context.Context) (*tailscale.StatusSnapshot, error) {
	f.mu.Lock(); f.statusCalls++; c, fn, st := f.statusCalls, f.statusFn, f.status; f.mu.Unlock()
	if fn != nil {
		return fn(c)
	}
	return st, nil
}
func (f *fakeLocalAPI) NetMap(context.Context) (*tailscale.NetMapSnapshot, error) {
	f.mu.Lock(); nm := f.netMap; f.mu.Unlock()
	if nm != nil {
		return nm, nil
	}
	return &tailscale.NetMapSnapshot{PeerEndpoints: map[string][]string{}}, nil
}
func (f *fakeLocalAPI) PingDisco(ctx context.Context, peerTSIP string) (*tailscale.PingResult, error) {
	f.mu.Lock(); f.pingCalls++; fn, perr := f.pingFn, f.pingErr; f.mu.Unlock()
	if fn != nil {
		return fn(ctx, peerTSIP)
	}
	if perr != nil {
		return nil, perr
	}
	return &tailscale.PingResult{IP: peerTSIP, DERPRegionCode: "sfo", LatencySeconds: 0.03}, nil
}
func (f *fakeLocalAPI) PingCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.pingCalls }

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

type recordedNFT struct {
	mu             sync.Mutex
	opens, closes  []string
	applies, rms   int
	live           map[string]bool
}

func newRecordedFW4(t *testing.T) (*tailscale.FW4Manager, *recordedNFT) {
	t.Helper()
	rec := &recordedNFT{live: make(map[string]bool)}
	return &tailscale.FW4Manager{
		BaseDir: t.TempDir(),
		LookPath: func(f string) (string, error) {
			if f == "nft" || f == "fw4" {
				return "/usr/sbin/" + f, nil
			}
			return "", exec.ErrNotFound
		},
		Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
			rec.mu.Lock(); defer rec.mu.Unlock()
			switch {
			case name == "nft" && len(args) >= 3 && args[0] == "list" && args[1] == "chain":
				return []byte("chain singctl_ts_jit_guard {}"), nil
			case name == "fw4" && len(args) == 1 && args[0] == "reload":
				rec.applies++
			case name == "nft" && len(args) >= 2 && args[0] == "-f":
				rec.rms++
			case name == "nft" && len(args) >= 5 && args[0] == "add" && args[1] == "element" && args[4] == tailscale.SetTSJITAllow4Name:
				rec.opens = append(rec.opens, strings.Join(args[5:], " ")); rec.live[args[5]] = true
			case name == "nft" && len(args) >= 5 && args[0] == "delete" && args[1] == "element" && args[4] == tailscale.SetTSJITAllow4Name:
				rec.closes = append(rec.closes, strings.Join(args[5:], " ")); delete(rec.live, args[5])
			}
			return nil, nil
		},
	}, rec
}

func newUnixJSONServer(t *testing.T, handler http.HandlerFunc, onConn func(net.Conn, http.ConnState)) string {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "ts-test-*")
	testkit.AssertNoErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ts.sock")
	ln, err := net.Listen("unix", sockPath)
	testkit.AssertNoErr(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	srv := &http.Server{Handler: handler, ConnState: onConn}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sockPath
}

func assertValidShSyntax(t *testing.T, label, script string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "check.sh")
	testkit.AssertNoErr(t, os.WriteFile(p, []byte(script), 0755))
	if out, err := exec.Command("/bin/sh", "-n", p).CombinedOutput(); err != nil {
		t.Fatalf("%s invalid sh: %v\n%s\n%s", label, err, out, script)
	}
}

func TestP2PACLInspect_And_LocalAPI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, rawJSON, cidr, wantStatus, wantPrefix string
		wantCount                                     int
	}{
		{"allow_full_subnet", `{"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"192.168.31.0/24","Ports":{"First":0,"Last":65535}}]}]}`, "192.168.31.0/24", tailscale.ACLStatusAllowed, "", 0},
		{"allow_supernet_wildcard", `{"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"192.168.0.0/16","Ports":{"First":0,"Last":65535}},{"IP":"*","Ports":{"First":0,"Last":65535}}]}]}`, "192.168.31.0/24", tailscale.ACLStatusAllowed, "", 0},
		{"allow_default_v4_and_v6", `{"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"0.0.0.0/0","Ports":{"First":0,"Last":65535}},{"IP":"::/0","Ports":{"First":0,"Last":65535}}]}]}`, "fd00:10::/64", tailscale.ACLStatusAllowed, "", 0},
		{"blocked_subnet", `{"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"192.168.31.0/24","Ports":{"First":0,"Last":65535}}]}]}`, "192.168.27.0/24", tailscale.ACLStatusBlocked, "", 0},
		{"empty_packet_filter_blocks", `{"PacketFilter":[]}`, "192.168.31.0/24", tailscale.ACLStatusBlocked, "", 0},
		{"partial_host_and_port", `{"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"192.168.28.10/32","Ports":{"First":22,"Last":22}},{"IP":"192.168.28.0/24","Ports":{"First":80,"Last":443}}]}]}`, "192.168.28.0/24", tailscale.ACLStatusPartial, "192.168.28.10/32:22", 2},
		{"fallback_PacketFilterRules_1_104", `{"PacketFilterRules":[{"Srcs":["*"],"Dsts":[{"Net":"192.168.31.0/24","Ports":{"First":0,"Last":65535}},{"Net":"192.168.28.50","Ports":{"First":8080,"Last":8080}},{"Net":"192.168.29.0/24","Ports":{"First":80,"Last":443}}]}]}`, "192.168.31.0/24", tailscale.ACLStatusAllowed, "", 0},
		{"fallback_PacketFilterRules_partial", `{"PacketFilterRules":[{"Srcs":["*"],"Dsts":[{"Net":"192.168.28.50","Ports":{"First":8080,"Last":8080}}]}]}`, "192.168.28.0/24", tailscale.ACLStatusPartial, "192.168.28.50/32:8080", 1},
		{"cap_at_6_matches", `{"PacketFilterRules":[{"Srcs":["*"],"Dsts":[{"Net":"192.168.28.1","Ports":{"First":1,"Last":1}},{"Net":"192.168.28.2","Ports":{"First":2,"Last":2}},{"Net":"192.168.28.3","Ports":{"First":3,"Last":3}},{"Net":"192.168.28.4","Ports":{"First":4,"Last":4}},{"Net":"192.168.28.5","Ports":{"First":5,"Last":5}},{"Net":"192.168.28.6","Ports":{"First":6,"Last":6}},{"Net":"192.168.28.7","Ports":{"First":7,"Last":7}}]}]}`, "192.168.28.0/24", tailscale.ACLStatusPartial, "", 6},
	} {
		snap := tailscale.ParseNetmapPacketFilter([]byte(tc.rawJSON))
		if !snap.Loaded {
			t.Fatalf("%s: expected Loaded=true", tc.name)
		}
		res := tailscale.EvaluateSubnetACL(snap, tc.cidr)
		if res.Status != tc.wantStatus || (tc.wantCount > 0 && len(res.MatchedRanges) != tc.wantCount) || (tc.wantPrefix != "" && !slices.Contains(res.MatchedRanges, tc.wantPrefix)) {
			t.Fatalf("%s: res=%+v", tc.name, res)
		}
	}
	if res := tailscale.EvaluateSubnetACL(nil, "192.168.27.0/24"); res.Status != "" {
		t.Fatalf("nil snap: %+v", res)
	}
	if res := tailscale.EvaluateSubnetACL(&tailscale.PacketFilterSnapshot{Loaded: true}, "bad-cidr"); res.Status != "" {
		t.Fatalf("bad cidr: %+v", res)
	}

	snap := tailscale.ParseNetmapPacketFilter([]byte(`{"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"192.168.31.0/24","Ports":{"First":0,"Last":65535}},{"IP":"192.168.28.10/32","Ports":{"First":22,"Last":22}}]}]}`))
	nets := []tailscale.LocalNetwork{{CIDR: "192.168.27.0/24", Selected: true, Approved: true}, {CIDR: "192.168.180.0/24"}, {CIDR: "192.168.28.0/24", Selected: true, Approved: true}, {CIDR: "192.168.31.0/24", Selected: true, Approved: true}}
	tailscale.AnnotateLocalNetworksACL(nets, snap)
	if nets[0].ACLStatus != tailscale.ACLStatusBlocked || nets[1].ACLStatus != tailscale.ACLStatusBlocked || nets[2].ACLStatus != tailscale.ACLStatusPartial || nets[3].ACLStatus != tailscale.ACLStatusAllowed {
		t.Fatalf("Annotated ACL: %+v", nets)
	}
	if summary := tailscale.SummarizeCloudACL(nets, snap); !summary.Checked || !slices.Equal(summary.BlockedSubnets, []string{"192.168.27.0/24"}) || !slices.Equal(summary.PartialSubnets, []string{"192.168.28.0/24"}) {
		t.Fatalf("SummarizeCloudACL: %+v", summary)
	}
	tailscale.AnnotateLocalNetworksACL(nets[:1], nil)
	if tailscale.SummarizeCloudACL(nets[:1], &tailscale.PacketFilterSnapshot{}).Checked {
		t.Fatal("unloaded summary should have Checked=false")
	}

	var connOpens atomic.Int32
	sockPath := newUnixJSONServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/localapi/v0/status":
			_, _ = w.Write([]byte(`{"BackendState":"Running","Self":{"ID":"self1","HostName":"n4120","DNSName":"n4120.example.ts.net.","TailscaleIPs":["100.64.0.1"],"Online":true,"Relay":"sfo","Addrs":["203.0.113.1:41641"]},"Peer":{"k1":{"ID":"peerA","HostName":"ax3000t","DNSName":"ax3000t.example.ts.net.","TailscaleIPs":["100.64.0.2"],"PrimaryRoutes":["192.168.10.0/24"],"Online":true,"Active":true,"Relay":"hkg","Addrs":["198.51.100.2:41641"],"RxBytes":2048,"TxBytes":4096}}}`))
		case "/localapi/v0/ping":
			_, _ = w.Write([]byte(`{"IP":"100.64.0.2","Endpoint":"198.51.100.2:41641","LatencySeconds":0.012}`))
		default:
			http.NotFound(w, r)
		}
	}, func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			connOpens.Add(1)
		}
	})
	client := &tailscale.UnixLocalAPIClient{
		SocketPath: sockPath,
		NetMapRunner: func(context.Context, string) ([]byte, error) {
			return []byte(`{"Peers":[{"Node":{"StableID":"peerA","Endpoints":["198.51.100.2:41641","192.168.1.5:41641"]}}],"PacketFilterRules":[{"Srcs":["*"],"Dsts":[{"Net":"192.168.31.0/24","Ports":{"First":0,"Last":65535}}]}]}`), nil
		},
	}
	for range 3 {
		st, err := client.Status(t.Context())
		if err != nil || len(st.Peers) != 1 || st.Peers[0].ShortName != "ax3000t" {
			t.Fatalf("Status: %+v %v", st, err)
		}
	}
	if got := connOpens.Load(); got != 1 {
		t.Fatalf("expected HTTP keep-alive reuse (1 conn), got %d", got)
	}
	if nm, err := client.NetMap(t.Context()); err != nil || nm.PacketFilter == nil || tailscale.EvaluateSubnetACL(nm.PacketFilter, "192.168.31.0/24").Status != tailscale.ACLStatusAllowed {
		t.Fatalf("NetMap: %+v %v", nm, err)
	}
	if ping, err := client.PingDisco(t.Context(), "100.64.0.2"); err != nil || ping.Endpoint != "198.51.100.2:41641" {
		t.Fatalf("PingDisco: %+v %v", ping, err)
	}

	v4, v6 := tailscale.FilterPublicCandidateIPs([]string{
		"192.168.1.10:41641", "10.0.0.2:41641", "172.16.1.5:41641", "100.64.10.2:41641", "127.0.0.1:41641",
		"203.0.113.1:41641", "198.51.100.88:41641", "198.51.100.88:55555", "[2001:db8::99]:41641", "[fe80::1]:41641", "[fd7a:115c::1]:41641",
	}, []netip.Addr{netip.MustParseAddr("203.0.113.1")})
	if len(v4) != 1 || v4[0].String() != "198.51.100.88" || len(v6) != 1 || v6[0].String() != "2001:db8::99" {
		t.Fatalf("FilterPublicCandidateIPs: v4=%v v6=%v", v4, v6)
	}

	peers := []tailscale.PeerStatus{
		{ID: "nSelf", ShortName: "n4120", TailscaleIPs: []string{"100.64.0.1"}},
		{ID: "nDup1", HostName: "ImmortalWrt", ShortName: "immortalwrt", TailscaleIPs: []string{"100.64.200.1"}},
		{ID: "nDup2", HostName: "ImmortalWrt", ShortName: "immortalwrt-1", TailscaleIPs: []string{"100.64.200.2"}},
	}
	if m, ok := tailscale.MatchConfiguredPeer(config.TailscaleP2PPeerConfig{ID: "nDup2", Name: "ImmortalWrt"}, peers, "nSelf"); !ok || m.ID != "nDup2" {
		t.Fatalf("match ID: %+v", m)
	}
	if m, ok := tailscale.MatchConfiguredPeer(config.TailscaleP2PPeerConfig{TailscaleIP: "100.64.200.1"}, peers, "nSelf"); !ok || m.ID != "nDup1" {
		t.Fatalf("match IP: %+v", m)
	}
	if m, ok := tailscale.MatchConfiguredPeer(config.TailscaleP2PPeerConfig{ID: "nSelf", Name: "n4120"}, peers, "nSelf"); ok || m != nil {
		t.Fatalf("self matched: %+v", m)
	}
	if (&tailscale.P2PAssistController{}).EffectiveLocalAPI() != tailscale.DefaultLocalAPIClient() {
		t.Fatal("expected reused DefaultLocalAPIClient")
	}
}

func TestP2PAssistController_LifecycleThresholdsAndConcurrency(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	fw4Idle, recIdle := newRecordedFW4(t)
	apiIdle := &fakeLocalAPI{status: &tailscale.StatusSnapshot{
		BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf"},
		Peers: []tailscale.PeerStatus{
			{ID: "pIdle", ShortName: "idle", TailscaleIPs: []string{"100.64.200.2"}, Online: true, Relay: "sfo", Addrs: []string{"198.51.100.10:41641"}},
			{ID: "pDirect", ShortName: "direct", TailscaleIPs: []string{"100.64.200.3"}, Online: true, Active: true, CurAddr: "198.51.100.20:41641"},
			{ID: "pUnauth", ShortName: "unauth", TailscaleIPs: []string{"100.64.200.4"}, Online: true, Active: true, Relay: "sfo", Addrs: []string{"198.51.100.30:41641"}},
		},
	}}
	ctrlIdle := &tailscale.P2PAssistController{LocalAPI: apiIdle, FW4: fw4Idle, Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil }}
	snapIdle, err := ctrlIdle.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{
		Enabled: true, JITWindowSec: 5,
		Peers:   []config.TailscaleP2PPeerConfig{{ID: "pIdle", JITEnabled: true}, {ID: "pDirect", JITEnabled: true}, {ID: "pUnauth"}},
	})
	if err != nil || len(recIdle.opens) != 0 || apiIdle.PingCount() != 0 || !snapIdle.Enabled {
		t.Fatalf("idle/direct/unauth failed: err=%v opens=%v pings=%d", err, recIdle.opens, apiIdle.PingCount())
	}

	fw4Up, recUp := newRecordedFW4(t)
	clk := &fakeClock{now: now}
	curAddr, relay := "", "hkg"
	pingGate, pingStarted, pingDone := make(chan struct{}), make(chan struct{}, 1), make(chan struct{})
	var apiUpMu sync.Mutex
	apiUp := &fakeLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			apiUpMu.Lock(); ca, rl := curAddr, relay; apiUpMu.Unlock()
			return &tailscale.StatusSnapshot{
				BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf", Addrs: []string{"203.0.113.1:41641"}},
				Peers: []tailscale.PeerStatus{{ID: "p1", ShortName: "remote", TailscaleIPs: []string{"100.64.200.2"}, Online: true, Active: true, CurAddr: ca, Relay: rl, RxBytes: 50000, TxBytes: 50000, Addrs: []string{"198.51.100.55:41641"}}},
			}, nil
		},
		pingFn: func(pCtx context.Context, ip string) (*tailscale.PingResult, error) {
			select {
			case pingStarted <- struct{}{}:
			default:
			}
			select {
			case <-pingGate:
			case <-pCtx.Done():
				return nil, pCtx.Err()
			}
			apiUpMu.Lock(); curAddr, relay = "198.51.100.55:41641", ""; apiUpMu.Unlock()
			select {
			case <-pingDone:
			default:
				close(pingDone)
			}
			return &tailscale.PingResult{IP: ip, Endpoint: "198.51.100.55:41641"}, nil
		},
	}
	ctrlUp := &tailscale.P2PAssistController{
		LocalAPI: apiUp, FW4: fw4Up, Now: clk.Now, MinAutoJITBytes: -1, OnEvent: func(string, bool, string) {},
		HostSelfIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.1")} },
		Sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-pingDone:
			case <-ctx.Done():
				return ctx.Err()
			}
			clk.Advance(d); return nil
		},
	}
	cfgUp := config.TailscaleP2PAssistConfig{Enabled: true, JITWindowSec: 5, CooldownSec: 30, Peers: []config.TailscaleP2PPeerConfig{{ID: "p1", Name: "remote", JITEnabled: true, AccessMode: config.TailscaleAccessOutboundOnly}}}
	callCtx, cancelCall := context.WithCancel(t.Context())
	testkit.AssertNoErr(t, func() error { _, err := ctrlUp.Reconcile(callCtx, cfgUp); return err }())
	<-pingStarted
	cancelCall()
	close(pingGate)
	ctrlUp.WaitBackground()
	if len(recUp.opens) != 1 || len(recUp.closes) == 0 || ctrlUp.PeerStates()["p1"].LastResult != "direct" {
		t.Fatalf("upgrade mismatch: opens=%v closes=%v state=%+v", recUp.opens, recUp.closes, ctrlUp.PeerStates()["p1"])
	}

	fw4CD, _ := newRecordedFW4(t)
	var rxBytes atomic.Int64
	rxBytes.Store(1000)
	apiCD := &fakeLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			return &tailscale.StatusSnapshot{BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf"}, Peers: []tailscale.PeerStatus{{ID: "pCD", ShortName: "cd", TailscaleIPs: []string{"100.64.200.9"}, Online: true, Active: true, Relay: "tok", RxBytes: rxBytes.Load(), Addrs: []string{"198.51.100.99:41641"}}}}, nil
		},
		pingErr: errors.New("disco timeout"),
	}
	ctrlCD := &tailscale.P2PAssistController{LocalAPI: apiCD, FW4: fw4CD, Now: clk.Now, MinAutoJITBytes: 10000, OnEvent: func(string, bool, string) {}, Sleep: func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil }}
	cfgCD := config.TailscaleP2PAssistConfig{Enabled: true, JITWindowSec: 5, CooldownSec: 30, Peers: []config.TailscaleP2PPeerConfig{{ID: "pCD", JITEnabled: true, AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: clk.Now().Add(time.Minute).Format(time.RFC3339)}}}
	_, _ = ctrlCD.Reconcile(t.Context(), cfgCD)
	rxBytes.Store(2000)
	_, _ = ctrlCD.Reconcile(t.Context(), cfgCD)
	ctrlCD.WaitBackground()
	if apiCD.PingCount() != 0 {
		t.Fatalf("expected 0 pings below threshold, got %d", apiCD.PingCount())
	}
	for _, b := range []int64{50000, 100000} {
		rxBytes.Store(b); _, _ = ctrlCD.Reconcile(t.Context(), cfgCD); ctrlCD.WaitBackground()
	}
	pingsAfterSpike := apiCD.PingCount()
	if pingsAfterSpike == 0 {
		t.Fatal("expected JIT attempt above threshold")
	}
	_, _ = ctrlCD.Reconcile(t.Context(), cfgCD); ctrlCD.WaitBackground()
	if apiCD.PingCount() != pingsAfterSpike {
		t.Fatalf("cooldown didn't suppress retry: %d -> %d", pingsAfterSpike, apiCD.PingCount())
	}
	clk.Advance(40 * time.Second)
	testkit.AssertNoErr(t, func() error { _, err := ctrlCD.PokePeer(t.Context(), cfgCD, "pCD"); return err }())
	ctrlCD.WaitBackground()
	if apiCD.PingCount() <= pingsAfterSpike {
		t.Fatal("expected PokePeer to bypass cooldown")
	}
	rxBytes.Store(0); _, _ = ctrlCD.Reconcile(t.Context(), cfgCD); clk.Advance(2 * time.Minute)
	apiCD.statusFn = func(int) (*tailscale.StatusSnapshot, error) {
		return &tailscale.StatusSnapshot{BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf"}, Peers: []tailscale.PeerStatus{{ID: "pCD", CurAddr: "198.51.100.99:41641", Online: true, Active: true}}}, nil
	}
	_, _ = ctrlCD.Reconcile(t.Context(), cfgCD)
	if ctrlCD.PeerStates()["pCD"].LastResult != "direct" || ctrlCD.PeerStates()["pCD"].ConsecutiveFails != 0 {
		t.Fatalf("direct didn't clear cooldown: %+v", ctrlCD.PeerStates()["pCD"])
	}
	if _, err := ctrlCD.PokePeer(t.Context(), config.TailscaleP2PAssistConfig{}, "pCD"); err == nil {
		t.Fatal("expected PokePeer error when disabled")
	}
	if _, err := ctrlCD.PokePeer(t.Context(), cfgCD, "unknown"); err == nil {
		t.Fatal("expected PokePeer error for unknown peer")
	}
	if res, err := ctrlCD.PokePeer(t.Context(), cfgCD, "pCD"); err != nil || !res.Direct {
		t.Fatalf("PokePeer direct: %+v %v", res, err)
	}
	if snapDis, err := ctrlCD.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{}); err != nil || snapDis.Enabled {
		t.Fatalf("disable: %+v %v", snapDis, err)
	}

	var lpCalls atomic.Int32
	noBin := func(string) (string, error) { lpCalls.Add(1); return "", exec.ErrNotFound }
	ctrlNFT := &tailscale.P2PAssistController{
		LocalAPI: &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running"}},
		FW4:      &tailscale.FW4Manager{BaseDir: t.TempDir(), LookPath: noBin}, LookPath: noBin, Now: (&fakeClock{now: now}).Now, NFTUnavailableBackoff: 30 * time.Minute,
	}
	if _, err := ctrlNFT.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{Enabled: true}); !errors.Is(err, tailscale.ErrNFTUnavailable) || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("ErrNFTUnavailable: %v", err)
	}
	callsAfterFirst := lpCalls.Load()
	if snapSilent, errSilent := ctrlNFT.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{Enabled: true}); errSilent != nil || snapSilent.LastError == "" || lpCalls.Load() != callsAfterFirst {
		t.Fatalf("backoff skip: %v %+v", errSilent, snapSilent)
	}
	ctrlNFT.ResetNFTUnavailableBackoff()
	if _, err := ctrlNFT.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{Enabled: true}); !errors.Is(err, tailscale.ErrNFTUnavailable) {
		t.Fatalf("expected ErrNFTUnavailable after reset, got %v", err)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { for range 5 { _, _ = ctrlUp.Reconcile(t.Context(), cfgUp); _ = ctrlUp.PeerStates() } })
	}
	wg.Wait()
	ctrlUp.WaitBackground()
}

func TestP2PFirewall_NFT_IPTables_And_Ujail(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 4, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		raw      string
		wantOK   bool
		wantV6   bool
		wantPort int
	}{
		{"192.168.180.0/24", true, false, 0}, {"tcp/192.168.180.10:8445", true, false, 8445},
		{"udp/192.168.180.0/24:5353", true, false, 5353}, {"[2001:db8:1::10]:445", true, true, 445},
		{"", false, false, 0}, {"192.168.180.0/24; counter accept", false, false, 0},
		{"192.168.180.10:70000", false, false, 0}, {"icmp/192.168.180.10:80", false, false, 0}, {"192.168.180.10\naccept", false, false, 0},
	} {
		got, err := tailscale.ParseAllowedLANTarget(tc.raw)
		if tc.wantOK != (err == nil) || (tc.wantOK && (got.IsV6 != tc.wantV6 || got.Port != tc.wantPort)) {
			t.Fatalf("ParseAllowedLANTarget(%q) = (%+v, %v)", tc.raw, got, err)
		}
	}

	cfg := config.TailscaleP2PAssistConfig{Enabled: true, JITWindowSec: 5, PayloadFilter: boolPtr(true), ListenPort: 41641}
	peers := []tailscale.ResolvedPeerACL{
		{Config: config.TailscaleP2PPeerConfig{ID: "pBi", JITEnabled: true, AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: now.Add(time.Hour).Format(time.RFC3339), AllowedLANTargets: []string{"192.168.180.10:8445", "tcp/192.168.180.11:80", "[2001:db8:1::10]:445"}}, TailscaleIPs: []string{"100.64.200.2", "fd7a:115c:a1e0::2"}, PrimaryRoutes: []string{"192.168.55.0/24"}},
		{Config: config.TailscaleP2PPeerConfig{ID: "pExp", JITEnabled: true, AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: now.Add(-time.Minute).Format(time.RFC3339), AllowedLANTargets: []string{"192.168.180.20"}}, TailscaleIPs: []string{"100.64.200.4"}},
		{Config: config.TailscaleP2PPeerConfig{ID: "pFull", JITEnabled: true, AccessMode: config.TailscaleAccessBidirectional}, TailscaleIPs: []string{"100.96.182.83", "fd7a:115c:a1e0::83"}, PrimaryRoutes: []string{"192.168.66.0/24"}},
	}
	dropStopped, err := tailscale.RenderFW4DropInsWithOptions(config.TailscaleP2PAssistConfig{
		Enabled: true, JITWindowSec: 5, PayloadFilter: boolPtr(true), ListenPort: 41641,
		LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.31.88"}}},
	}, peers, "192.168.31.0/24, 192.168.27.0/24, 0.0.0.0/0, ::/0", now, tailscale.FW4RenderOptions{LocalTailscaleRunning: false})
	testkit.AssertNoErr(t, err)
	if !dropStopped.DownstreamV4Active || !dropStopped.DownstreamV6Active || !strings.Contains(dropStopped.TablePre, "TS_LAN_PUNCH4") ||
		!strings.Contains(dropStopped.TablePre, "@th,64,48 0x5453f09f92ac") || !strings.Contains(dropStopped.TablePre, "limit rate over 300/second") {
		t.Fatalf("dropStopped TablePre:\n%s", dropStopped.TablePre)
	}
	if fwdAll := strings.Join(dropStopped.ForwardACLRules, "\n"); strings.Contains(fwdAll, "192.168.180.20") || strings.Contains(fwdAll, "0.0.0.0/0") ||
		!strings.Contains(fwdAll, "ip daddr 192.168.31.0/24 ip daddr != { 192.168.31.88 } counter drop") {
		t.Fatalf("ForwardACLRules:\n%s", fwdAll)
	}
	if !strings.Contains(strings.Join(dropStopped.InputACLRules, "\n"), "ip saddr 100.96.182.83 ip daddr 100.64.0.0/10 counter accept") {
		t.Fatal("expected bidirectional router input accept")
	}
	if !strings.Contains(dropStopped.RenderDryRunCheckScript(), "chain dstnat") {
		t.Fatal("dry-run missing chain dstnat")
	}
	for _, sc := range []string{config.TailscaleScopeAll, config.TailscaleScopeDenylist} {
		if d, err := tailscale.RenderFW4DropIns(config.TailscaleP2PAssistConfig{Enabled: true, RoleMode: "router", LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: sc, Devices: []string{"192.168.31.151"}}}}, peers, "192.168.31.0/24", now); err != nil || len(d.EgressACLRules) == 0 {
			t.Fatalf("RenderFW4DropIns(%s) err=%v", sc, err)
		}
	}

	dropRunning, err := tailscale.RenderFW4DropInsWithOptions(cfg, peers, "192.168.31.0/24", now, tailscale.FW4RenderOptions{LocalTailscaleRunning: true})
	if err != nil || dropRunning.DownstreamV4Active || !dropRunning.DownstreamV6Active || dropRunning.DstnatPre != "" {
		t.Fatalf("v4 mutual exclusion failed: %+v %v", dropRunning, err)
	}

	fwDir := t.TempDir()
	mgr := &tailscale.FW4Manager{BaseDir: fwDir, Runner: func(context.Context, string, string, ...string) ([]byte, error) { return nil, nil }}
	testkit.AssertNoErr(t, func() error { _, err := mgr.Apply(t.Context(), dropStopped); return err }())
	dstnatPath := filepath.Join(fwDir, "chain-pre", "dstnat", "singctl-ts-lan-jit.nft")
	if _, err := os.Stat(dstnatPath); err != nil {
		t.Fatalf("expected dstnat drop-in written: %v", err)
	}
	testkit.AssertNoErr(t, func() error { _, err := mgr.Apply(t.Context(), dropRunning); return err }())
	if _, err := os.Stat(dstnatPath); !os.IsNotExist(err) {
		t.Fatal("expected stale dstnat drop-in removed")
	}
	testkit.AssertNoErr(t, mgr.OpenPinhole(t.Context(), nil, nil, 5))
	testkit.AssertNoErr(t, mgr.ClosePinhole(t.Context(), nil, nil))

	var directScript string
	mgrDirect := &tailscale.FW4Manager{
		BaseDir: t.TempDir(),
		Runner: func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
			if name == "fw4" && len(args) > 0 && args[0] == "check" {
				return nil, errors.New("broken 3p")
			}
			if name == "nft" && len(args) >= 4 && args[0] == "-a" {
				return []byte("table inet fw4 {\n\tchain input_wan { # handle 1\n\t}\n}"), nil
			}
			if name == "nft" && len(args) >= 2 && args[0] == "-f" {
				directScript = stdin
			}
			return nil, nil
		},
	}
	if mode, err := mgrDirect.Apply(t.Context(), dropRunning); err != nil || mode != tailscale.ApplyModeNFTDirect || !strings.Contains(directScript, "add chain inet fw4 singctl_ts_jit_guard") {
		t.Fatalf("nft_direct: %q %v", mode, err)
	}

	rbDir := t.TempDir()
	rbFile := filepath.Join(rbDir, "table-pre", "singctl-ts-jit.nft")
	testkit.WriteFile0600(t, rbFile, []byte("# prev"))
	mgrFail := &tailscale.FW4Manager{
		BaseDir: rbDir,
		Runner: func(_ context.Context, _, name string, args ...string) ([]byte, error) {
			if name == "fw4" || (name == "nft" && len(args) >= 2 && args[0] == "-a") {
				return nil, errors.New("fail")
			}
			return nil, nil
		},
	}
	if _, err := mgrFail.Apply(t.Context(), dropRunning); err == nil {
		t.Fatal("expected Apply failure rollback")
	}
	if got, _ := os.ReadFile(rbFile); string(got) != "# prev" {
		t.Fatalf("rollback failed: %q", got)
	}

	var rmScript string
	mgrPH := &tailscale.FW4Manager{
		BaseDir: t.TempDir(),
		Runner: func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
			if name == "fw4" {
				return nil, errors.New("broken")
			}
			if len(args) >= 4 && args[0] == "-j" && args[1] == "list" && args[2] == "set" && args[5] == tailscale.SetTSJITAllow4Name {
				return []byte(`{"nftables":[{"set":{"name":"TS_JIT_ALLOW4","elem":[{"elem":{"val":"198.51.100.10","timeout":5}}]}}]}`), nil
			}
			if len(args) >= 4 && args[0] == "-a" && args[1] == "list" {
				return []byte("table inet fw4 {\n\tset TS_JIT_ALLOW4 { type ipv4_addr; }\n\tchain singctl_ts_jit_guard { }\n\tchain input_wan {\n\t\tudp dport 41641 jump singctl_ts_jit_guard comment \"singctl-ts-jit\" # handle 88\n\t}\n}"), nil
			}
			if name == "nft" && len(args) >= 2 && args[0] == "-f" {
				rmScript = stdin
			}
			return nil, nil
		},
	}
	v4PH, v6PH := []netip.Addr{netip.MustParseAddr("198.51.100.10")}, []netip.Addr{netip.MustParseAddr("2001:db8::10")}
	testkit.AssertNoErr(t, mgrPH.OpenPinhole(t.Context(), v4PH, v6PH, 5))
	testkit.AssertNoErr(t, mgrPH.ClosePinhole(t.Context(), v4PH, v6PH))
	if cnt, ips := mgrPH.CountOpenPinholes(t.Context()); cnt != 1 || len(ips) != 1 {
		t.Fatalf("CountOpenPinholes = (%d, %v)", cnt, ips)
	}
	if err := mgrPH.Remove(t.Context()); err != nil || !strings.Contains(rmScript, "delete chain inet fw4 singctl_ts_jit_guard") {
		t.Fatalf("FW4 Remove: %v %s", err, rmScript)
	}
	testkit.AssertNoErr(t, (&tailscale.FW4Manager{BaseDir: t.TempDir(), LookPath: func(f string) (string, error) { return "/sbin/" + f, nil }, Runner: func(context.Context, string, string, ...string) ([]byte, error) { return nil, nil }}).Remove(t.Context()))

	rsIPT, err := tailscale.RenderIPTablesP2P(config.TailscaleP2PAssistConfig{
		Enabled: true, JITWindowSec: 5, PayloadFilter: boolPtr(true), ListenPort: 41641,
		LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: config.TailscaleScopeDenylist, Devices: []string{"192.168.31.151"}}},
	}, peers, "192.168.180.0/24,192.168.31.0/24", now)
	testkit.AssertNoErr(t, err)
	testkit.AssertNoErr(t, func() error {
		_, err := tailscale.RenderIPTablesP2P(config.TailscaleP2PAssistConfig{Enabled: true, LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.31.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.31.88"}}}}, peers, "192.168.31.0/24", now)
		return err
	}())
	assertValidShSyntax(t, "firewall.user", rsIPT.RenderFirewallUserBlock())
	if _, err := tailscale.RenderIPTablesP2P(cfg, []tailscale.ResolvedPeerACL{{Config: config.TailscaleP2PPeerConfig{ID: "bad", JITEnabled: true, AccessMode: config.TailscaleAccessBidirectional, AllowedLANTargets: []string{"192.168.1.1; rm -rf /"}}, TailscaleIPs: []string{"100.64.200.9"}}}, "", now); err == nil {
		t.Fatal("expected injection guard error")
	}
	if got := tailscale.ParseIPSetMembers("Name: TS_JIT_ALLOW4\nMembers:\n198.51.100.20 timeout 4\nbad\n203.0.113.5\n"); len(got) != 2 {
		t.Fatalf("ParseIPSetMembers=%v", got)
	}
	iptMgr := &tailscale.IPTablesP2PManager{
		FirewallUserPath: filepath.Join(t.TempDir(), "firewall.user"), LookPath: func(f string) (string, error) { return "/sbin/" + f, nil },
		Runner: func(_ context.Context, _, name string, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "-S" {
				if args[1] == "INPUT" {
					return []byte("-P INPUT ACCEPT\n-A INPUT -p udp -m udp --dport 41641 -m comment --comment \"singctl-ts-jit\" -j " + tailscale.IPTablesChainTSJIT + "\n"), nil
				}
				return []byte("-N " + tailscale.IPTablesChainTSJIT + "\n"), nil
			}
			if name == "ipset" && len(args) >= 2 && args[0] == "list" && args[1] == tailscale.SetTSJITAllow4Name {
				return []byte("Members:\n198.51.100.10 timeout 5\n"), nil
			}
			return nil, nil
		},
	}
	if mode, err := iptMgr.Apply(t.Context(), rsIPT); err != nil || mode != tailscale.ApplyModeIPTablesIPSet {
		t.Fatalf("iptMgr Apply = (%q, %v)", mode, err)
	}
	if mode2, err := iptMgr.Apply(t.Context(), rsIPT); err != nil || mode2 != tailscale.ApplyModeIPTablesIPSet {
		t.Fatalf("iptMgr idempotent Apply = (%q, %v)", mode2, err)
	}
	_ = iptMgr.AddPinhole(t.Context(), v4PH, nil, 5)
	if c, _ := iptMgr.ListActivePinholes(t.Context()); c != 1 {
		t.Fatalf("ListActivePinholes=%d", c)
	}
	_ = iptMgr.RemovePinhole(t.Context(), v4PH, nil)
	testkit.AssertNoErr(t, iptMgr.Remove(t.Context()))

	fwAuto := &tailscale.FW4Manager{
		BaseDir: t.TempDir(), FirewallUserPath: filepath.Join(t.TempDir(), "firewall.user"),
		LookPath: func(f string) (string, error) { if f == "iptables" || f == "ipset" { return "/usr/sbin/" + f, nil }; return "", exec.ErrNotFound },
		Runner:   func(context.Context, string, string, ...string) ([]byte, error) { return nil, nil },
	}
	if snapAuto, err := (&tailscale.P2PAssistController{LocalAPI: &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running"}}, FW4: fwAuto}).Reconcile(t.Context(), config.TailscaleP2PAssistConfig{Enabled: true}); err != nil || snapAuto.ApplyMode != tailscale.ApplyModeIPTablesIPSet || snapAuto.LastError != "" {
		t.Fatalf("iptables_ipset fallback: %v %+v", err, snapAuto)
	}

	ujDir := t.TempDir()
	ujBin, initPath, bakPath, capsPath := filepath.Join(ujDir, "ujail"), filepath.Join(ujDir, "tailscale"), filepath.Join(ujDir, "tailscale.bak"), filepath.Join(ujDir, "capabilities", "tailscale.json")
	_ = os.WriteFile(ujBin, []byte("#!/bin/sh\n"), 0755)
	if res, err := tailscale.ResolveUjailBin(ujBin, nil); err != nil || res != ujBin {
		t.Fatalf("ResolveUjailBin=%q %v", res, err)
	}
	if res2, err := tailscale.ResolveUjailBin("", func(string) (string, error) { return ujBin, nil }); err != nil || res2 != ujBin {
		t.Fatalf("ResolveUjailBin(lookPath)=%q %v", res2, err)
	}
	if tailscale.ParseUjailHelpSupportsCaps("Usage: ujail\n -c run\n") || !tailscale.ParseUjailHelpSupportsCaps("Usage: ujail\n -C <file> capabilities\n") {
		t.Fatal("ParseUjailHelpSupportsCaps mismatch")
	}
	if _, err := tailscale.ApplyUjailSandbox(t.Context(), true, tailscale.UjailOptions{InitScriptPath: "/missing", LookPath: func(string) (string, error) { return "", exec.ErrNotFound }}); err == nil {
		t.Fatal("expected error when ujail missing")
	}
	origInit := "#!/bin/sh /etc/rc.common\nstart_service() {\n    procd_open_instance\n    procd_set_param command /usr/sbin/tailscaled\n    procd_close_instance\n}\n"
	_ = os.WriteFile(initPath, []byte(origInit), 0755)
	ujOpts := tailscale.UjailOptions{
		InitScriptPath: initPath, BackupPath: bakPath, CapsFilePath: capsPath, UjailBin: ujBin,
		CapabilitiesProbe: func(context.Context, string) bool { return true }, ServiceRunner: func(context.Context, string, string) error { return nil },
		ProbeFunc: func(context.Context, string) error { return nil }, ReadyTimeout: time.Second,
	}
	if ch, err := tailscale.ApplyUjailSandbox(t.Context(), true, ujOpts); err != nil || !ch {
		t.Fatalf("ApplyUjailSandbox(true) = (%v, %v)", ch, err)
	}
	scriptBytes, _ := os.ReadFile(initPath)
	assertValidShSyntax(t, "ujail-init", string(scriptBytes))
	if !strings.Contains(string(scriptBytes), tailscale.DefaultUjailMarkerV2) || strings.Contains(string(scriptBytes), "procd_add_jail_mount_rw /tmp") {
		t.Fatalf("ujail init script:\n%s", scriptBytes)
	}
	if _, err := os.Stat(capsPath); err != nil {
		t.Fatalf("caps json missing: %v", err)
	}
	if ch2, err := tailscale.ApplyUjailSandbox(t.Context(), true, ujOpts); err != nil || ch2 {
		t.Fatalf("idempotent enable = (%v, %v)", ch2, err)
	}
	if chDis, err := tailscale.ApplyUjailSandbox(t.Context(), false, ujOpts); err != nil || !chDis {
		t.Fatalf("disable = (%v, %v)", chDis, err)
	}
	if restored, _ := os.ReadFile(initPath); string(restored) != origInit {
		t.Fatalf("disable didn't restore:\n%s", restored)
	}
	v1Init := "#!/bin/sh /etc/rc.common\nstart_service() {\n    procd_open_instance\n    procd_set_param command /usr/sbin/tailscaled\n    " + tailscale.DefaultUjailMarker + "\n    procd_add_jail tailscale log procfs sysfs ronly\n    procd_close_instance\n}\n"
	_ = os.WriteFile(initPath, []byte(v1Init), 0755)
	if chUpg, err := tailscale.ApplyUjailSandbox(t.Context(), true, ujOpts); err != nil || !chUpg {
		t.Fatalf("V1->V2 = (%v, %v)", chUpg, err)
	}
	if upgBytes, _ := os.ReadFile(initPath); !strings.Contains(string(upgBytes), tailscale.DefaultUjailMarkerV2) {
		t.Fatalf("expected V2 marker:\n%s", upgBytes)
	}
	rbInit := filepath.Join(t.TempDir(), "tailscale")
	_ = os.WriteFile(rbInit, []byte(origInit), 0755)
	if _, errRB := tailscale.ApplyUjailSandbox(t.Context(), true, tailscale.UjailOptions{
		InitScriptPath: rbInit, BackupPath: rbInit + ".bak", CapsFilePath: filepath.Join(t.TempDir(), "caps.json"), UjailBin: ujBin,
		CapabilitiesProbe: func(context.Context, string) bool { return false }, ServiceRunner: func(context.Context, string, string) error { return nil },
		ProbeFunc: func(context.Context, string) error { return errors.New("socket missing") }, ReadyTimeout: 10 * time.Millisecond,
	}); errRB == nil {
		t.Fatal("expected rollback error")
	}
	if afterRB, _ := os.ReadFile(rbInit); string(afterRB) != origInit {
		t.Fatal("rollback did not restore init script")
	}
}

func TestRenderFW4DropIns_PostQuantumMLKEM768AndRetryHandshake(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := config.TailscaleP2PAssistConfig{
		Enabled:          true,
		JITWindowSec:     5,
		PayloadFilter:    new(true),
		DownstreamAssist: new(true),
		ListenPort:       41641,
	}
	drop, err := tailscale.RenderFW4DropInsWithOptions(cfg, nil, "192.168.1.0/24", now, tailscale.FW4RenderOptions{LocalTailscaleRunning: false})
	testkit.AssertNoErr(t, err)

	requiredMatchers := []string{
		"@th,64,48 0x5453f09f92ac",
		"@th,64,32 0x04000000 udp length >= 40",
		"@th,64,32 0x01000000 udp length 156",
		"@th,64,32 0x01000000 udp length 1356",
		"@th,64,32 0x01000080 udp length 156",
		"@th,64,32 0x01000080 udp length 1356",
		"@th,64,32 0x02000000 udp length 100",
		"@th,64,32 0x02000000 udp length 1204",
		"@th,64,32 0x02000080 udp length 100",
		"@th,64,32 0x02000080 udp length 1204",
		"@th,64,32 0x03000000 udp length 72",
	}

	chains := []struct {
		name  string
		rules []string
	}{
		{"singctl_ts_jit_guard", drop.JITGuardRules},
		{"singctl_ts_lan_learn4", drop.LanLearn4Rules},
		{"singctl_ts_lan_dnat4", drop.LanDNAT4Rules},
		{"singctl_ts_lan_learn6", drop.LanLearn6Rules},
		{"singctl_ts_lan_fwd", drop.LanFwdRules},
	}
	for _, ch := range chains {
		joined := strings.Join(ch.rules, "\n")
		for _, m := range requiredMatchers {
			if !strings.Contains(joined, m) {
				t.Errorf("chain %s missing required Layer 2 matcher %q\nrules:\n%s", ch.name, m, joined)
			}
		}
		// Ensure handshake types 1/2/3 NEVER match open-ended lengths (would weaken Layer 2 filter against arbitrary payloads).
		for _, r := range ch.rules {
			for _, hsType := range []string{"0x01000000", "0x01000080", "0x02000000", "0x02000080", "0x03000000"} {
				if strings.Contains(r, hsType) && (strings.Contains(r, ">=") || strings.Contains(r, "<=") || !strings.Contains(r, "udp length ")) {
					t.Errorf("chain %s handshake rule %q must enforce exact udp length", ch.name, r)
				}
			}
		}
	}

	// Verify default-deny drop tail in JIT guard and exact length discrimination for classical + ML-KEM-768 packets.
	if len(drop.JITGuardRules) == 0 || drop.JITGuardRules[len(drop.JITGuardRules)-1] != "counter drop" {
		t.Fatalf("JITGuardRules must end with default counter drop, got %v", drop.JITGuardRules)
	}
	matchesJIT := func(typeHex string, udpLen int) bool {
		exact := "@th,64,32 " + typeHex + " udp length " + strconv.Itoa(udpLen) + " "
		for _, r := range drop.JITGuardRules {
			if strings.HasPrefix(r, exact) && strings.HasSuffix(r, "counter accept") {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		typeHex string
		udpLen  int
		want    bool
	}{
		{"0x01000000", 156, true},
		{"0x01000000", 1356, true},
		{"0x01000080", 156, true},
		{"0x01000080", 1356, true},
		{"0x02000000", 100, true},
		{"0x02000000", 1204, true},
		{"0x02000080", 100, true},
		{"0x02000080", 1204, true},
		{"0x03000000", 72, true},
		// Arbitrary / off-by-one lengths must be rejected.
		{"0x01000000", 155, false},
		{"0x01000000", 157, false},
		{"0x01000000", 500, false},
		{"0x01000000", 1355, false},
		{"0x01000000", 1357, false},
		{"0x02000000", 99, false},
		{"0x02000000", 1203, false},
		{"0x02000000", 1205, false},
		{"0x01000001", 156, false},
		{"0x02000001", 1204, false},
	} {
		if got := matchesJIT(tc.typeHex, tc.udpLen); got != tc.want {
			t.Errorf("JIT matcher(%s, udpLen=%d) = %v, want %v", tc.typeHex, tc.udpLen, got, tc.want)
		}
	}

	// Verify PayloadFilter=false disables @th matchers cleanly.
	cfgNoPF := cfg
	cfgNoPF.PayloadFilter = new(false)
	dropNoPF, err := tailscale.RenderFW4DropIns(cfgNoPF, nil, "192.168.1.0/24", now)
	testkit.AssertNoErr(t, err)
	if strings.Contains(strings.Join(dropNoPF.JITGuardRules, "\n"), "@th,") {
		t.Fatalf("PayloadFilter=false must not emit @th matchers: %v", dropNoPF.JITGuardRules)
	}
}
