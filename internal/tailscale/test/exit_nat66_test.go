// 文件职责：覆盖 OpenWrt Tailscale 出口节点 IPv6 NAT66 伪装（fw4 nftables / fw3 ip6tables + firewall.user）渲染、幂等性、优雅降级、清理与并发安全单测。
package tailscale_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/config"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

func lookPathMap(bins map[string]string) func(string) (string, error) {
	return func(name string) (string, error) {
		if p, ok := bins[name]; ok {
			return p, nil
		}
		return "", exec.ErrNotFound
	}
}

func TestIsExitNodeRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role string
		want bool
	}{
		{"exit", true},
		{"gateway", true},
		{" EXIT ", true},
		{"Gateway", true},
		{"router", false},
		{"client", false},
		{"", false},
		{"unknown", false},
	} {
		if got := tailscale.IsExitNodeRole(tc.role); got != tc.want {
			t.Errorf("IsExitNodeRole(%q) = %v, want %v", tc.role, got, tc.want)
		}
	}
}

func TestResolveStartExitNodeNAT66(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		cfg            *config.TailscaleConfig
		opts           tailscale.StartOptions
		alreadyRunning bool
		liveExitNode   bool
		want           bool
	}{
		{
			name: "explicit_advertise_exit_node_fresh",
			cfg:  &config.TailscaleConfig{},
			opts: tailscale.StartOptions{AdvertiseExitNode: true},
			want: true,
		},
		{
			name:           "reconfigure_disables_exit_node",
			cfg:            &config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "gateway"}},
			opts:           tailscale.StartOptions{AdvertiseExitNode: false, Reconfigure: true},
			alreadyRunning: true,
			liveExitNode:   true,
			want:           false,
		},
		{
			name:           "already_running_no_reconfigure_preserves_live_exit",
			cfg:            &config.TailscaleConfig{},
			opts:           tailscale.StartOptions{AdvertiseExitNode: false, Reconfigure: false},
			alreadyRunning: true,
			liveExitNode:   true,
			want:           true,
		},
		{
			name:           "already_running_no_reconfigure_preserves_config_gateway",
			cfg:            &config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "gateway"}},
			opts:           tailscale.StartOptions{AdvertiseExitNode: false, Reconfigure: false},
			alreadyRunning: true,
			liveExitNode:   false,
			want:           true,
		},
		{
			name:           "already_running_no_reconfigure_router_stays_false",
			cfg:            &config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "router"}},
			opts:           tailscale.StartOptions{AdvertiseExitNode: false, Reconfigure: false},
			alreadyRunning: true,
			liveExitNode:   false,
			want:           false,
		},
		{
			name:           "fresh_start_client_false_even_with_nil_cfg",
			cfg:            nil,
			opts:           tailscale.StartOptions{AdvertiseExitNode: false},
			alreadyRunning: false,
			liveExitNode:   true,
			want:           false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tailscale.ResolveStartExitNodeNAT66(tc.cfg, tc.opts, tc.alreadyRunning, tc.liveExitNode); got != tc.want {
				t.Fatalf("ResolveStartExitNodeNAT66 = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSyncExitNodeNAT66_FW4_NFT_ApplyAndTeardown(t *testing.T) {
	t.Parallel()

	// 1. Enable on fw4 (nft available) renders dedicated table ip6 singctl_ts_exit6.
	var gotCmd, gotStdin string
	err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
		Enabled:   true,
		IsOpenWrt: true,
		LookPath:  lookPathMap(map[string]string{"nft": "/usr/sbin/nft", "ip6tables": "/usr/sbin/ip6tables"}),
		Runner: func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
			gotCmd = name + " " + strings.Join(args, " ")
			gotStdin = stdin
			return nil, nil
		},
	})
	testkit.AssertNoErr(t, err)
	if gotCmd != "nft -f -" {
		t.Fatalf("cmd = %q, want %q", gotCmd, "nft -f -")
	}
	for _, want := range []string{
		"add table ip6 " + tailscale.ExitNodeNAT66TableName,
		"flush table ip6 " + tailscale.ExitNodeNAT66TableName,
		"table ip6 " + tailscale.ExitNodeNAT66TableName + " {",
		"type nat hook postrouting priority srcnat; policy accept;",
		`ip6 saddr fd7a:115c:a1e0::/48 oifname != "tailscale*" masquerade`,
	} {
		if !strings.Contains(gotStdin, want) {
			t.Fatalf("nft exit6 script missing %q:\n%s", want, gotStdin)
		}
	}

	// 2. Apply failure propagates error.
	if err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
		Enabled:   true,
		IsOpenWrt: true,
		LookPath:  lookPathMap(map[string]string{"nft": "/usr/sbin/nft"}),
		Runner: func(context.Context, string, string, ...string) ([]byte, error) {
			return []byte("Error: Operation not permitted"), errors.New("exit status 1")
		},
	}); err == nil {
		t.Fatal("expected nft apply error to propagate")
	}

	// 3. Disable deletes table idempotently (ignores missing errors, propagates real errors).
	for _, tc := range []struct {
		name      string
		runnerOut string
		runnerErr error
		wantErr   bool
	}{
		{"exists", "", nil, false},
		{"missing_enoent", "Error: No such file or directory", errors.New("exit status 1"), false},
		{"missing_dne", "Error: Table does not exist", errors.New("exit status 1"), false},
		{"missing_binary", "", exec.ErrNotFound, false},
		{"perm_denied", "Operation not permitted", errors.New("exit status 1"), true},
	} {
		t.Run("nft_delete_"+tc.name, func(t *testing.T) {
			var cmdArgs []string
			err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
				Enabled:   false,
				IsOpenWrt: true,
				LookPath:  lookPathMap(map[string]string{"nft": "/usr/sbin/nft"}),
				Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
					cmdArgs = append([]string{name}, args...)
					return []byte(tc.runnerOut), tc.runnerErr
				},
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			wantArgs := []string{"nft", "delete", "table", "ip6", tailscale.ExitNodeNAT66TableName}
			if !slices.Equal(cmdArgs, wantArgs) {
				t.Fatalf("delete cmd = %v, want %v", cmdArgs, wantArgs)
			}
		})
	}

	// 4. Non-OpenWrt is strict no-op (both enable & disable).
	for _, en := range []bool{true, false} {
		called := false
		err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
			Enabled:   en,
			IsOpenWrt: false,
			LookPath:  lookPathMap(map[string]string{"nft": "/usr/sbin/nft"}),
			Runner: func(context.Context, string, string, ...string) ([]byte, error) {
				called = true
				return nil, nil
			},
		})
		if err != nil || called {
			t.Fatalf("non-OpenWrt (enabled=%v): err=%v called=%v", en, err, called)
		}
	}
}

type fakeIP6NatState struct {
	mu           sync.Mutex
	chainExists  bool
	chainRules   []string
	postRules    []string
	cmds         []string
	failNatProbe error
	probeOut     string
	failMasqAdd  error
	masqOut      string
}

func (f *fakeIP6NatState) runner(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	if name != "ip6tables" || len(args) < 3 || args[0] != "-t" || args[1] != "nat" {
		return []byte("unexpected cmd: " + line), errors.New("unexpected cmd")
	}
	op := args[2]
	switch op {
	case "-L":
		if f.failNatProbe != nil {
			return []byte(f.probeOut), f.failNatProbe
		}
		return []byte("Chain POSTROUTING (policy ACCEPT)\n"), nil
	case "-S":
		if len(args) >= 4 && args[3] == tailscale.IPTablesChainTSExit6 {
			if !f.chainExists {
				return []byte("ip6tables: No chain/target/match by that name."), errors.New("exit status 1")
			}
			var b strings.Builder
			fmt.Fprintf(&b, "-N %s\n", tailscale.IPTablesChainTSExit6)
			for _, r := range f.chainRules {
				fmt.Fprintf(&b, "-A %s %s\n", tailscale.IPTablesChainTSExit6, r)
			}
			return []byte(b.String()), nil
		}
		if len(args) >= 4 && args[3] == "POSTROUTING" {
			var b strings.Builder
			b.WriteString("-P POSTROUTING ACCEPT\n")
			for _, r := range f.postRules {
				fmt.Fprintf(&b, "-A POSTROUTING %s\n", r)
			}
			return []byte(b.String()), nil
		}
	case "-N":
		if f.chainExists {
			return []byte("ip6tables: Chain already exists."), errors.New("exit status 1")
		}
		f.chainExists = true
		return nil, nil
	case "-F":
		if !f.chainExists {
			return []byte("ip6tables: No chain/target/match by that name."), errors.New("exit status 1")
		}
		f.chainRules = nil
		return nil, nil
	case "-X":
		if !f.chainExists {
			return []byte("ip6tables: No chain/target/match by that name."), errors.New("exit status 1")
		}
		f.chainExists = false
		f.chainRules = nil
		return nil, nil
	case "-A":
		if len(args) >= 4 && args[3] == tailscale.IPTablesChainTSExit6 {
			if f.failMasqAdd != nil {
				return []byte(f.masqOut), f.failMasqAdd
			}
			f.chainRules = append(f.chainRules, strings.Join(args[4:], " "))
			return nil, nil
		}
	case "-I":
		if len(args) >= 5 && args[3] == "POSTROUTING" {
			spec := strings.Join(args[5:], " ")
			f.postRules = append([]string{spec}, f.postRules...)
			return nil, nil
		}
	case "-D":
		if len(args) >= 4 && args[3] == "POSTROUTING" {
			spec := strings.Join(args[4:], " ")
			if idx := slices.Index(f.postRules, spec); idx >= 0 {
				f.postRules = slices.Delete(f.postRules, idx, idx+1)
				return nil, nil
			}
			return []byte("ip6tables: Bad rule (does a matching rule exist in that chain?)."), errors.New("exit status 1")
		}
	case "-C":
		if len(args) >= 4 && args[3] == "POSTROUTING" {
			spec := strings.Join(args[4:], " ")
			if slices.Contains(f.postRules, spec) {
				return nil, nil
			}
			return []byte("ip6tables: Bad rule"), errors.New("exit status 1")
		}
	}
	return nil, nil
}

func TestSyncExitNodeNAT66_FW3_IP6Tables_Idempotency_And_FirewallUser(t *testing.T) {
	t.Parallel()

	// 1. Rendered /etc/firewall.user block must be valid POSIX sh syntax and contain required rules/markers.
	block := tailscale.RenderExitNodeNAT66FirewallUserBlock()
	for _, want := range []string{
		"# BEGIN SINGCTL_TS_EXIT6",
		"# END SINGCTL_TS_EXIT6",
		"command -v ip6tables",
		"-t nat -L POSTROUTING -n",
		"-t nat -N " + tailscale.IPTablesChainTSExit6,
		"-t nat -F " + tailscale.IPTablesChainTSExit6,
		"-t nat -A " + tailscale.IPTablesChainTSExit6 + " -s fd7a:115c:a1e0::/48 ! -o tailscale+ -j MASQUERADE",
		"-t nat -C POSTROUTING -j " + tailscale.IPTablesChainTSExit6,
		"-t nat -I POSTROUTING 1 -j " + tailscale.IPTablesChainTSExit6,
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("firewall.user block missing %q:\n%s", want, block)
		}
	}
	shCheck := exec.CommandContext(t.Context(), "sh", "-n")
	shCheck.Stdin = strings.NewReader(block)
	if out, err := shCheck.CombinedOutput(); err != nil {
		t.Fatalf("rendered firewall.user block failed POSIX sh -n check: %v\n%s\nblock:\n%s", err, string(out), block)
	}

	// 2. Pre-populate temp firewall.user with user rules + P2P marker block to verify zero clobbering.
	fwUserPath := filepath.Join(t.TempDir(), "firewall.user")
	origFWUser := "# custom router rule\niptables -I FORWARD 1 -i br-lan -j ACCEPT\n\n# BEGIN SINGCTL_TS_P2P\n# p2p block\n# END SINGCTL_TS_P2P\n"
	testkit.AssertNoErr(t, os.WriteFile(fwUserPath, []byte(origFWUser), 0o600))

	st := &fakeIP6NatState{}
	fw3LP := lookPathMap(map[string]string{"ip6tables": "/usr/sbin/ip6tables"})
	opts := tailscale.ExitNodeNAT66Options{
		Enabled:          true,
		IsOpenWrt:        true,
		FirewallUserPath: fwUserPath,
		LookPath:         fw3LP,
		Runner:           st.runner,
	}

	// First apply: creates chain, rule, POSTROUTING jump, and appends managed block to firewall.user.
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), opts))
	if !st.chainExists {
		t.Fatal("expected SINGCTL_TS_EXIT6 chain to exist")
	}
	wantRule := "-s fd7a:115c:a1e0::/48 ! -o tailscale+ -j MASQUERADE"
	if !slices.Equal(st.chainRules, []string{wantRule}) {
		t.Fatalf("chainRules = %v, want [%q]", st.chainRules, wantRule)
	}
	wantJump := "-j " + tailscale.IPTablesChainTSExit6
	if !slices.Equal(st.postRules, []string{wantJump}) {
		t.Fatalf("postRules = %v, want [%q]", st.postRules, wantJump)
	}
	gotFWBytes, err := os.ReadFile(fwUserPath)
	testkit.AssertNoErr(t, err)
	gotFW := string(gotFWBytes)
	testkit.AssertPerm0600(t, fwUserPath)
	for _, want := range []string{"# custom router rule", "# BEGIN SINGCTL_TS_P2P", "# END SINGCTL_TS_P2P", "# BEGIN SINGCTL_TS_EXIT6", "# END SINGCTL_TS_EXIT6"} {
		if !strings.Contains(gotFW, want) {
			t.Fatalf("firewall.user missing %q:\n%s", want, gotFW)
		}
	}

	// 3. Second apply (idempotency): zero mutations (-N/-F/-A/-I/-D) and identical firewall.user.
	st.cmds = nil
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), opts))
	for _, c := range st.cmds {
		if strings.Contains(c, " -N ") || strings.Contains(c, " -F ") || strings.Contains(c, " -A ") || strings.Contains(c, " -I ") || strings.Contains(c, " -D ") {
			t.Fatalf("second idempotent apply unexpectedly mutated ip6tables: %q (all=%v)", c, st.cmds)
		}
	}
	gotFW2, err := os.ReadFile(fwUserPath)
	testkit.AssertNoErr(t, err)
	if string(gotFW2) != gotFW {
		t.Fatalf("firewall.user changed on idempotent re-apply:\nbefore:\n%s\nafter:\n%s", gotFW, string(gotFW2))
	}

	// 4. Duplicate POSTROUTING jumps get deduplicated cleanly to exactly 1 jump.
	st.postRules = []string{wantJump, "-s fd7a:115c:a1e0::/48 -j " + tailscale.IPTablesChainTSExit6, wantJump}
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), opts))
	if !slices.Equal(st.postRules, []string{wantJump}) {
		t.Fatalf("duplicate jumps not deduplicated: got %v, want [%q]", st.postRules, wantJump)
	}

	// 5. Teardown (Enabled: false): removes POSTROUTING jump, flushes+deletes chain, removes EXIT6 block while preserving P2P & custom lines.
	opts.Enabled = false
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), opts))
	if st.chainExists || len(st.chainRules) != 0 || len(st.postRules) != 0 {
		t.Fatalf("expected clean teardown, got exists=%v chain=%v post=%v", st.chainExists, st.chainRules, st.postRules)
	}
	afterDelBytes, err := os.ReadFile(fwUserPath)
	testkit.AssertNoErr(t, err)
	afterDel := string(afterDelBytes)
	if strings.Contains(afterDel, "# BEGIN SINGCTL_TS_EXIT6") || strings.Contains(afterDel, tailscale.IPTablesChainTSExit6) {
		t.Fatalf("firewall.user still contains EXIT6 block after teardown:\n%s", afterDel)
	}
	for _, keep := range []string{"# custom router rule", "# BEGIN SINGCTL_TS_P2P", "# END SINGCTL_TS_P2P"} {
		if !strings.Contains(afterDel, keep) {
			t.Fatalf("teardown clobbered unrelated content %q:\n%s", keep, afterDel)
		}
	}

	// 6. Second teardown is idempotent no-op even when chain and firewall.user block are already gone.
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), opts))
}

func TestSyncExitNodeNAT66_GracefulSkipWhenUnavailable(t *testing.T) {
	t.Parallel()

	// 1. Neither nft nor ip6tables installed -> graceful nil; cleans stale firewall.user on disable.
	fwMissing := filepath.Join(t.TempDir(), "firewall.user")
	testkit.AssertNoErr(t, os.WriteFile(fwMissing, []byte("# keep\n\n"+tailscale.RenderExitNodeNAT66FirewallUserBlock()), 0o600))
	called := false
	err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
		Enabled:          true,
		IsOpenWrt:        true,
		FirewallUserPath: fwMissing,
		LookPath:         lookPathMap(nil),
		Runner: func(context.Context, string, string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})
	if err != nil || called {
		t.Fatalf("no firewall binaries (enable): err=%v called=%v", err, called)
	}
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
		Enabled:          false,
		IsOpenWrt:        true,
		FirewallUserPath: fwMissing,
		LookPath:         lookPathMap(nil),
		Runner: func(context.Context, string, string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	}))
	if raw, rErr := os.ReadFile(fwMissing); rErr != nil || strings.Contains(string(raw), "# BEGIN SINGCTL_TS_EXIT6") || !strings.Contains(string(raw), "# keep") {
		t.Fatalf("stale block not cleaned when binaries absent: err=%v body=%q", rErr, string(raw))
	}

	// 2. ip6tables present, but kernel lacks ip6table_nat -> graceful nil and MUST NOT write firewall.user!
	for _, tc := range []struct {
		name string
		out  string
		err  error
	}{
		{"table_missing", "ip6tables v1.8.7 (legacy): can't initialize ip6tables table `nat': Table does not exist (do you need to insmod?)", errors.New("exit status 3")},
		{"proto_unsupported", "ip6tables: Protocol not supported", errors.New("exit status 1")},
		{"op_unsupported", "ip6tables: Operation not supported", errors.New("exit status 1")},
		{"exec_not_found", "", exec.ErrNotFound},
	} {
		t.Run("no_nat6_"+tc.name, func(t *testing.T) {
			fwPath := filepath.Join(t.TempDir(), "firewall.user")
			st := &fakeIP6NatState{failNatProbe: tc.err, probeOut: tc.out}
			err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
				Enabled:          true,
				IsOpenWrt:        true,
				FirewallUserPath: fwPath,
				LookPath:         lookPathMap(map[string]string{"ip6tables": "/usr/sbin/ip6tables"}),
				Runner:           st.runner,
			})
			testkit.AssertNoErr(t, err)
			if _, statErr := os.Stat(fwPath); !os.IsNotExist(statErr) {
				t.Fatalf("must not create firewall.user when ip6table_nat is unavailable, statErr=%v", statErr)
			}
		})
	}

	// 3. ip6table_nat present, but xt_MASQUERADE / ip6t_MASQUERADE target missing -> roll back chain, return nil, do NOT persist firewall.user.
	fwNoMasq := filepath.Join(t.TempDir(), "firewall.user")
	stNoMasq := &fakeIP6NatState{
		failMasqAdd: errors.New("exit status 1"),
		masqOut:     "ip6tables: No chain/target/match by that name.",
	}
	testkit.AssertNoErr(t, tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
		Enabled:          true,
		IsOpenWrt:        true,
		FirewallUserPath: fwNoMasq,
		LookPath:         lookPathMap(map[string]string{"ip6tables": "/usr/sbin/ip6tables"}),
		Runner:           stNoMasq.runner,
	}))
	if stNoMasq.chainExists {
		t.Fatal("expected failed MASQUERADE add to clean up empty SINGCTL_TS_EXIT6 chain")
	}
	if _, statErr := os.Stat(fwNoMasq); !os.IsNotExist(statErr) {
		t.Fatalf("must not write firewall.user when MASQUERADE target is unavailable, statErr=%v", statErr)
	}

	// 4. Genuine permission error on ip6tables probe propagates error (not swallowed).
	stPerm := &fakeIP6NatState{
		failNatProbe: errors.New("exit status 4"),
		probeOut:     "ip6tables v1.8.7: Permission denied (you must be root)",
	}
	if err := tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
		Enabled:   true,
		IsOpenWrt: true,
		LookPath:  lookPathMap(map[string]string{"ip6tables": "/usr/sbin/ip6tables"}),
		Runner:    stPerm.runner,
	}); err == nil {
		t.Fatal("expected permission denied error to propagate")
	}
}

func TestSyncExitNodeNAT66_ConcurrentRace(t *testing.T) {
	t.Parallel()
	fwPath := filepath.Join(t.TempDir(), "firewall.user")
	st := &fakeIP6NatState{}
	fw3LP := lookPathMap(map[string]string{"ip6tables": "/usr/sbin/ip6tables"})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_ = tailscale.SyncExitNodeNAT66(t.Context(), tailscale.ExitNodeNAT66Options{
				Enabled:          i%2 == 0,
				IsOpenWrt:        true,
				FirewallUserPath: fwPath,
				LookPath:         fw3LP,
				Runner:           st.runner,
			})
		})
	}
	wg.Wait()
}
