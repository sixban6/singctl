// 文件职责：覆盖 Tailscale 旁路由子网 SNAT nftables 表渲染/防注入/幂等清理、SyncLiveTailscaleMesh 参数拼装及 BuildTailscaleUpArgs 单元测试。
package tailscale_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/config"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

func TestSyncLiveTailscaleMesh_SNATFlag(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		opts     tailscale.SyncLiveMeshOptions
		wantHas  []string
		wantMiss []string
	}{
		{
			name: "side_router_snat_enabled",
			opts: tailscale.SyncLiveMeshOptions{
				BinPath: "/usr/sbin/tailscale", SubnetsCSV: "192.168.31.0/24",
				AcceptRoutes: true, SNATSubnetRoutes: true, IsOpenWrt: true,
			},
			wantHas:  []string{"--advertise-routes=192.168.31.0/24", "--accept-routes=true", "--snat-subnet-routes=true", "--netfilter-mode=off"},
			wantMiss: []string{"--snat-subnet-routes=false"},
		},
		{
			name: "main_router_default_snat_false",
			opts: tailscale.SyncLiveMeshOptions{
				BinPath: "/usr/sbin/tailscale", SubnetsCSV: "192.168.55.0/24",
				AcceptRoutes: false, IsOpenWrt: true,
			},
			wantHas:  []string{"--advertise-routes=192.168.55.0/24", "--accept-routes=false", "--snat-subnet-routes=false", "--netfilter-mode=off"},
			wantMiss: []string{"--snat-subnet-routes=true"},
		},
		{
			name: "emergency_client_no_subnets",
			opts: tailscale.SyncLiveMeshOptions{
				BinPath: "/usr/sbin/tailscale", SubnetsCSV: "",
				AcceptRoutes: false, SNATSubnetRoutes: true, IsOpenWrt: true, AdvertiseExitNode: new(false),
			},
			wantHas:  []string{"--advertise-routes=", "--accept-routes=false", "--advertise-exit-node=false", "--netfilter-mode=off"},
			wantMiss: []string{"--snat-subnet-routes="},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotArgs []string
			opts := tc.opts
			opts.Runner = func(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
				gotArgs = append([]string(nil), args...)
				return nil, nil
			}
			testkit.AssertNoErr(t, tailscale.SyncLiveTailscaleMesh(t.Context(), opts))
			joined := strings.Join(gotArgs, " ")
			for _, w := range tc.wantHas {
				if !strings.Contains(joined, w) {
					t.Fatalf("args %q missing %q", joined, w)
				}
			}
			for _, bad := range tc.wantMiss {
				if strings.Contains(joined, bad) {
					t.Fatalf("args %q unexpectedly contains %q", joined, bad)
				}
			}
		})
	}
}

func TestBuildTailscaleUpArgs_SNATAndAcceptRoutes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		cfg       *config.TailscaleConfig
		opts      tailscale.StartOptions
		lanSubnet string
		isOpenWrt bool
		wantHas   []string
		wantMiss  []string
	}{
		{
			name:      "side_router_auto_snat",
			cfg:       &config.TailscaleConfig{},
			opts:      tailscale.StartOptions{IsMainRouter: true, GatewayMode: "side"},
			lanSubnet: "192.168.31.0/24",
			isOpenWrt: true,
			wantHas:   []string{"--advertise-routes=192.168.31.0/24", "--snat-subnet-routes=true", "--accept-routes=false", "--netfilter-mode=off"},
		},
		{
			name:      "main_router_auto_no_snat",
			cfg:       &config.TailscaleConfig{},
			opts:      tailscale.StartOptions{IsMainRouter: true, GatewayMode: "main"},
			lanSubnet: "192.168.55.0/24",
			isOpenWrt: true,
			wantHas:   []string{"--advertise-routes=192.168.55.0/24", "--snat-subnet-routes=false", "--accept-routes=false"},
		},
		{
			name:      "side_router_explicit_snat_false",
			cfg:       &config.TailscaleConfig{SNATSubnetRoutes: new(false)},
			opts:      tailscale.StartOptions{IsMainRouter: true, GatewayMode: "side"},
			lanSubnet: "192.168.31.0/24",
			isOpenWrt: true,
			wantHas:   []string{"--snat-subnet-routes=false"},
		},
		{
			name:      "override_snat_wins_over_config",
			cfg:       &config.TailscaleConfig{SNATSubnetRoutes: new(false)},
			opts:      tailscale.StartOptions{IsMainRouter: true, GatewayMode: "main", SNATSubnetRoutesOverride: new(true)},
			lanSubnet: "192.168.55.0/24",
			isOpenWrt: true,
			wantHas:   []string{"--snat-subnet-routes=true"},
		},
		{
			name:      "emergency_client_config_accept_false",
			cfg:       &config.TailscaleConfig{AcceptRoutes: new(false)},
			opts:      tailscale.StartOptions{IsMainRouter: false, AdvertiseExitNode: false},
			lanSubnet: "",
			isOpenWrt: true,
			wantHas:   []string{"--accept-routes=false"},
			wantMiss:  []string{"--advertise-routes=", "--snat-subnet-routes="},
		},
		{
			name:      "client_default_accept_true",
			cfg:       &config.TailscaleConfig{},
			opts:      tailscale.StartOptions{IsMainRouter: false, AdvertiseExitNode: false},
			isOpenWrt: true,
			wantHas:   []string{"--accept-routes=true"},
		},
		{
			name:      "accept_override_wins_over_config",
			cfg:       &config.TailscaleConfig{AcceptRoutes: new(false)},
			opts:      tailscale.StartOptions{IsMainRouter: false, AcceptRoutesOverride: new(true)},
			isOpenWrt: true,
			wantHas:   []string{"--accept-routes=true"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := tailscale.BuildTailscaleUpArgs(tc.cfg, tc.opts, tc.lanSubnet, tc.isOpenWrt)
			joined := strings.Join(args, " ")
			for _, w := range tc.wantHas {
				if !strings.Contains(joined, w) {
					t.Fatalf("BuildTailscaleUpArgs=%q missing %q", joined, w)
				}
			}
			for _, bad := range tc.wantMiss {
				if strings.Contains(joined, bad) {
					t.Fatalf("BuildTailscaleUpArgs=%q unexpectedly contains %q", joined, bad)
				}
			}
		})
	}
}

func TestSyncSubnetSNAT_ValidIPv4IPv6_Injection_And_DeleteIdempotent(t *testing.T) {
	t.Parallel()

	// 1. Valid IPv4 (including normalization & duplicate/overlap coalescing).
	var gotCmd, gotStdin string
	err := tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
		Enabled:    true,
		SubnetsCSV: "192.168.31.5/24, 192.168.28.0/24, 192.168.31.0/24, 0.0.0.0/0",
		IsOpenWrt:  true,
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
		"add table inet singctl_ts_snat",
		"flush table inet singctl_ts_snat",
		"table inet singctl_ts_snat {",
		"type filter hook forward priority -5; policy accept;",
		`iifname "tailscale*" ip daddr { 192.168.31.0/24, 192.168.28.0/24 } accept`,
		`oifname "tailscale*" ct state established,related accept`,
		"type nat hook postrouting priority srcnat; policy accept;",
		`iifname "tailscale*" oifname != "tailscale*" ip daddr { 192.168.31.0/24, 192.168.28.0/24 } masquerade`,
	} {
		if !strings.Contains(gotStdin, want) {
			t.Fatalf("nft script missing %q:\n%s", want, gotStdin)
		}
	}
	if strings.Contains(gotStdin, "ip6 daddr") {
		t.Fatalf("IPv4-only script must not contain ip6 daddr:\n%s", gotStdin)
	}

	// 2. Overlapping prefixes coalesced so nft interval set never conflicts.
	var overlapStdin string
	testkit.AssertNoErr(t, tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
		Enabled:    true,
		SubnetsCSV: "192.168.1.0/24, 192.168.0.0/16",
		IsOpenWrt:  true,
		Runner: func(_ context.Context, stdin, _ string, _ ...string) ([]byte, error) {
			overlapStdin = stdin
			return nil, nil
		},
	}))
	if !strings.Contains(overlapStdin, "ip daddr { 192.168.0.0/16 }") || strings.Contains(overlapStdin, "192.168.1.0/24") {
		t.Fatalf("overlapping prefix was not coalesced:\n%s", overlapStdin)
	}

	// 3. Dual-stack IPv4 + IPv6 CIDRs + IPv4-mapped IPv6 (/120 -> IPv4 /24).
	var dualStdin string
	testkit.AssertNoErr(t, tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
		Enabled:    true,
		SubnetsCSV: "192.168.31.0/24, ::ffff:192.168.1.0/120, fd00:1234::1/64, ::/0",
		IsOpenWrt:  true,
		Runner: func(_ context.Context, stdin, _ string, _ ...string) ([]byte, error) {
			dualStdin = stdin
			return nil, nil
		},
	}))
	for _, want := range []string{
		`iifname "tailscale*" ip daddr { 192.168.31.0/24, 192.168.1.0/24 } accept`,
		`iifname "tailscale*" ip6 daddr { fd00:1234::/64 } accept`,
		`iifname "tailscale*" oifname != "tailscale*" ip daddr { 192.168.31.0/24, 192.168.1.0/24 } masquerade`,
		`iifname "tailscale*" oifname != "tailscale*" ip6 daddr { fd00:1234::/64 } masquerade`,
	} {
		if !strings.Contains(dualStdin, want) {
			t.Fatalf("dual-stack nft script missing %q:\n%s", want, dualStdin)
		}
	}
	if strings.Contains(dualStdin, "invalid Prefix") {
		t.Fatalf("nft script contains invalid Prefix:\n%s", dualStdin)
	}

	// 4. Reject malformed / command-injection / nft-injection / invalid IPv4-mapped IPv6 CIDRs with zero runner invocations.
	for _, bad := range []string{
		"192.168.31.0/24; rm -rf /",
		"192.168.31.0/24 } masquerade; #",
		"not-a-cidr",
		"192.168.31.1",
		"192.168.31.0/33",
		"::ffff:192.168.1.0/64",
		"192.168.31.0/24\nadd rule inet fw4 input accept",
		"192.168.31.0/24,$(id)",
	} {
		called := false
		if err := tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
			Enabled:    true,
			SubnetsCSV: bad,
			IsOpenWrt:  true,
			Runner: func(context.Context, string, string, ...string) ([]byte, error) {
				called = true
				return nil, nil
			},
		}); err == nil || called {
			t.Fatalf("bad CIDR %q: err=%v called=%v (expected error and 0 runner calls)", bad, err, called)
		}
	}

	// 5. Disabled or empty subnets -> idempotent delete table (ignores missing table, propagates real errors).
	for _, tc := range []struct {
		name      string
		enabled   bool
		subnets   string
		runnerOut string
		runnerErr error
		wantErr   bool
	}{
		{"disabled_exists", false, "192.168.31.0/24", "", nil, false},
		{"disabled_already_missing_enoent", false, "", "Error: No such file or directory", errors.New("exit status 1"), false},
		{"disabled_already_missing_dne", false, "", "Error: Table does not exist", errors.New("exit status 1"), false},
		{"enabled_empty_subnets_deletes", true, " , 0.0.0.0/0 ", "No such file or directory", errors.New("exit status 1"), false},
		{"disabled_permission_denied", false, "", "Operation not permitted", errors.New("exit status 1"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cmdArgs []string
			err := tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
				Enabled:    tc.enabled,
				SubnetsCSV: tc.subnets,
				IsOpenWrt:  true,
				Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
					cmdArgs = append([]string{name}, args...)
					return []byte(tc.runnerOut), tc.runnerErr
				},
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			wantArgs := []string{"nft", "delete", "table", "inet", tailscale.SubnetSNATTableName}
			if !slices.Equal(cmdArgs, wantArgs) {
				t.Fatalf("delete cmd = %v, want %v", cmdArgs, wantArgs)
			}
		})
	}

	// 6. Non-OpenWrt -> strict no-op.
	for _, en := range []bool{true, false} {
		called := false
		err := tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
			Enabled: en, SubnetsCSV: "192.168.31.0/24", IsOpenWrt: false,
			Runner: func(context.Context, string, string, ...string) ([]byte, error) { called = true; return nil, nil },
		})
		if err != nil || called {
			t.Fatalf("non-OpenWrt (enabled=%v): err=%v called=%v", en, err, called)
		}
	}

	// 7. Concurrent invocations under -race.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_ = tailscale.SyncSubnetSNAT(t.Context(), tailscale.SubnetSNATOptions{
				Enabled: i%2 == 0, SubnetsCSV: "192.168.31.0/24", IsOpenWrt: true,
				Runner: func(context.Context, string, string, ...string) ([]byte, error) { return nil, nil },
			})
		})
	}
	wg.Wait()
}
