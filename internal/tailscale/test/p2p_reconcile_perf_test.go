// 文件职责：验证 Tailscale P2P 防线在生产 FW4=nil 懒初始化持久化、稳态零子进程空转（fw4 与 iptables_ipset 双后端）、周期漂移自愈及活跃开孔实时探测。
package tailscale_test

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

func TestP2PAssistController_PersistsNilFW4_And_ZeroForkSteadyState(t *testing.T) {
	t.Parallel()

	// 1. Production nil FW4 lazy-init must persist a single FW4Manager pointer across calls (and be race-safe).
	t.Run("nil_fw4_lazy_init_persists_instance", func(t *testing.T) {
		clk := &fakeClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
		noBin := func(string) (string, error) { return "", exec.ErrNotFound }
		ctrl := &tailscale.P2PAssistController{
			LocalAPI: &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running"}},
			LookPath: noBin,
			Now:      clk.Now,
		}
		if ctrl.FW4 != nil {
			t.Fatal("precondition: FW4 should start nil")
		}
		_, _ = ctrl.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{Enabled: true})
		first := ctrl.FW4
		if first == nil {
			t.Fatal("expected Reconcile to lazily initialize and persist ctrl.FW4")
		}
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() {
				_, _ = ctrl.Reconcile(t.Context(), config.TailscaleP2PAssistConfig{Enabled: true})
			})
		}
		wg.Wait()
		if ctrl.FW4 != first {
			t.Fatal("ctrl.FW4 pointer must stay stable across repeated/concurrent Reconcile calls")
		}
	})

	// 2. fw4/nftables steady state: zero nft/fw4 forks within LiveVerifyInterval, periodic verify + drift heal, immediate apply on digest change.
	t.Run("fw4_nft_zero_fork_steady_state_and_periodic_heal", func(t *testing.T) {
		clk := &fakeClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
		var mu sync.Mutex
		var cmds []string
		var chainMissing atomic.Bool
		fw := &tailscale.FW4Manager{
			BaseDir:            t.TempDir(),
			Now:                clk.Now,
			LiveVerifyInterval: 60 * time.Second,
			Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
				mu.Lock()
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				mu.Unlock()
				if name == "nft" && len(args) >= 4 && args[0] == "list" && args[1] == "chain" && chainMissing.Load() {
					return nil, errors.New("No such file or directory")
				}
				if name == "nft" && len(args) >= 2 && args[0] == "-j" {
					return []byte(`{"nftables":[]}`), nil
				}
				return nil, nil
			},
		}
		ctrl := &tailscale.P2PAssistController{
			LocalAPI: &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running"}},
			FW4:      fw,
			Now:      clk.Now,
		}
		cfg := config.TailscaleP2PAssistConfig{Enabled: true, RoleMode: "router", JITWindowSec: 5, PayloadFilter: new(true)}
		snap1, err := ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		if snap1.ApplyMode != tailscale.ApplyModeFW4Reload {
			t.Fatalf("expected fw4_reload, got %q", snap1.ApplyMode)
		}

		// Reset command log; next 5 steady-state 3s ticks MUST spawn ZERO subprocesses!
		mu.Lock()
		cmds = nil
		mu.Unlock()
		for range 5 {
			clk.Advance(3 * time.Second)
			if snap, rErr := ctrl.Reconcile(t.Context(), cfg); rErr != nil || snap.ApplyMode != tailscale.ApplyModeFW4Reload {
				t.Fatalf("steady tick failed: %v %+v", rErr, snap)
			}
		}
		mu.Lock()
		steadyCmds := append([]string(nil), cmds...)
		cmds = nil
		mu.Unlock()
		if len(steadyCmds) != 0 {
			t.Fatalf("expected ZERO nft/fw4 forks during steady-state 3s ticks, got %d: %v", len(steadyCmds), steadyCmds)
		}

		// Advance past 60s verify interval: should do light liveChainExists + CountOpenPinholes ONLY (NO fw4 reload / NO nft -c).
		clk.Advance(61 * time.Second)
		_, err = ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		mu.Lock()
		verifyCmds := append([]string(nil), cmds...)
		cmds = nil
		mu.Unlock()
		if len(verifyCmds) == 0 {
			t.Fatal("expected periodic live verification after LiveVerifyInterval")
		}
		for _, c := range verifyCmds {
			if strings.HasPrefix(c, "fw4 reload") || strings.Contains(c, "nft -c") {
				t.Fatalf("periodic verify should NOT trigger reload or dry-run when chain exists: %v", verifyCmds)
			}
		}

		// Advance past next verify interval with missing live chain -> must self-heal via fw4 reload!
		chainMissing.Store(true)
		clk.Advance(61 * time.Second)
		_, err = ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		chainMissing.Store(false)
		mu.Lock()
		healCmds := append([]string(nil), cmds...)
		cmds = nil
		mu.Unlock()
		healed := false
		for _, c := range healCmds {
			if strings.HasPrefix(c, "fw4 reload") {
				healed = true
			}
		}
		if !healed {
			t.Fatalf("expected fw4 reload self-heal when live chain disappeared, cmds=%v", healCmds)
		}

		// Config digest change within <60s -> must apply immediately!
		clk.Advance(3 * time.Second)
		cfgChanged := cfg
		cfgChanged.Peers = []config.TailscaleP2PPeerConfig{{ID: "p1", Name: "peer1", TailscaleIP: "100.64.0.20", AccessMode: config.TailscaleAccessOutboundOnly}}
		_, err = ctrl.Reconcile(t.Context(), cfgChanged)
		testkit.AssertNoErr(t, err)
		mu.Lock()
		changeCmds := append([]string(nil), cmds...)
		mu.Unlock()
		applied := false
		for _, c := range changeCmds {
			if strings.HasPrefix(c, "fw4 reload") {
				applied = true
			}
		}
		if !applied {
			t.Fatalf("expected immediate fw4 reload on config change, cmds=%v", changeCmds)
		}
	})

	// 3. OpenWrt 21.02 iptables_ipset steady state: zero iptables/ip6tables/ipset forks within LiveVerifyInterval, periodic verify + drift heal.
	t.Run("iptables_ipset_zero_fork_steady_state_and_periodic_heal", func(t *testing.T) {
		clk := &fakeClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
		var mu sync.Mutex
		var cmds []string
		var chainMissing atomic.Bool
		iptOnly := func(f string) (string, error) {
			if f == "iptables" || f == "ipset" {
				return "/usr/sbin/" + f, nil
			}
			return "", exec.ErrNotFound
		}
		fw := &tailscale.FW4Manager{
			BaseDir:            t.TempDir(),
			FirewallUserPath:   filepath.Join(t.TempDir(), "firewall.user"),
			LookPath:           iptOnly,
			Now:                clk.Now,
			LiveVerifyInterval: 60 * time.Second,
			Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
				mu.Lock()
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				mu.Unlock()
				if name == "iptables" && len(args) >= 2 && args[0] == "-L" && chainMissing.Load() {
					return nil, errors.New("iptables: No chain/target/match by that name")
				}
				return nil, nil
			},
		}
		ctrl := &tailscale.P2PAssistController{
			LocalAPI: &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running"}},
			FW4:      fw,
			LookPath: iptOnly,
			Now:      clk.Now,
		}
		cfg := config.TailscaleP2PAssistConfig{Enabled: true, RoleMode: "client", JITWindowSec: 5, PayloadFilter: new(true)}
		snap1, err := ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		if snap1.ApplyMode != tailscale.ApplyModeIPTablesIPSet {
			t.Fatalf("expected iptables_ipset, got %q", snap1.ApplyMode)
		}

		// Steady-state 3s ticks MUST spawn ZERO iptables/ipset forks!
		mu.Lock()
		cmds = nil
		mu.Unlock()
		for range 5 {
			clk.Advance(3 * time.Second)
			if snap, rErr := ctrl.Reconcile(t.Context(), cfg); rErr != nil || snap.ApplyMode != tailscale.ApplyModeIPTablesIPSet {
				t.Fatalf("steady tick failed: %v %+v", rErr, snap)
			}
		}
		mu.Lock()
		steadyCmds := append([]string(nil), cmds...)
		cmds = nil
		mu.Unlock()
		if len(steadyCmds) != 0 {
			t.Fatalf("expected ZERO iptables/ipset forks during steady-state ticks, got %d: %v", len(steadyCmds), steadyCmds)
		}

		// After 60s with missing chain -> self-heals via iptables -N / -A!
		chainMissing.Store(true)
		clk.Advance(61 * time.Second)
		_, err = ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		chainMissing.Store(false)
		mu.Lock()
		healCmds := append([]string(nil), cmds...)
		mu.Unlock()
		rebuilt := false
		for _, c := range healCmds {
			if strings.HasPrefix(c, "iptables -A "+tailscale.IPTablesChainTSJIT) {
				rebuilt = true
			}
		}
		if !rebuilt {
			t.Fatalf("expected iptables chain rebuild on drift heal, cmds=%v", healCmds)
		}
	})

	// 4. Active pinhole must keep probing CountOpenPinholes every tick until open count returns to 0.
	t.Run("active_pinhole_probes_every_tick_until_closed", func(t *testing.T) {
		clk := &fakeClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
		var pinholeActive atomic.Bool
		pinholeActive.Store(true)
		var listCalls atomic.Int32
		fw := &tailscale.FW4Manager{
			BaseDir:            t.TempDir(),
			Now:                clk.Now,
			LiveVerifyInterval: 60 * time.Second,
			Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
				if name == "nft" && len(args) >= 2 && args[0] == "-j" {
					listCalls.Add(1)
					if pinholeActive.Load() && args[len(args)-1] == tailscale.SetTSJITAllow4Name {
						return []byte(`{"nftables":[{"set":{"name":"TS_JIT_ALLOW4","elem":[{"elem":{"val":"198.51.100.10","timeout":5}}]}}]}`), nil
					}
					return []byte(`{"nftables":[]}`), nil
				}
				return nil, nil
			},
		}
		ctrl := &tailscale.P2PAssistController{
			LocalAPI: &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running"}},
			FW4:      fw,
			Now:      clk.Now,
		}
		cfg := config.TailscaleP2PAssistConfig{Enabled: true, RoleMode: "client", JITWindowSec: 5, PayloadFilter: new(true)}
		snap1, err := ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		if snap1.OpenPinholes != 1 {
			t.Fatalf("expected 1 open pinhole, got %d", snap1.OpenPinholes)
		}
		after1 := listCalls.Load()
		// Next tick 3s later with pinhole still open MUST probe again.
		clk.Advance(3 * time.Second)
		pinholeActive.Store(false)
		snap2, err := ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		if snap2.OpenPinholes != 0 || listCalls.Load() <= after1 {
			t.Fatalf("expected probe while previous OpenPinholes>0: snap=%+v calls=%d->%d", snap2, after1, listCalls.Load())
		}
		// Now OpenPinholes == 0: next tick 3s later MUST NOT fork list set again!
		after2 := listCalls.Load()
		clk.Advance(3 * time.Second)
		snap3, err := ctrl.Reconcile(t.Context(), cfg)
		testkit.AssertNoErr(t, err)
		if snap3.OpenPinholes != 0 || listCalls.Load() != after2 {
			t.Fatalf("expected zero pinhole probes when idle: snap=%+v calls=%d->%d", snap3, after2, listCalls.Load())
		}
	})
}
