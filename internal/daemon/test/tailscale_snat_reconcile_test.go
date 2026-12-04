// 文件职责：验证看门狗守护进程在启动与配置热重载时按网关拓扑及角色模式幂等对账 OpenWrt Tailscale 子网 SNAT 规则表。
package daemon_test

import (
	"context"
	"sync"
	"testing"

	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/tailscale"
)

func TestDaemon_ReconcileTailscaleSNATOnce(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		cfg         *config.Config
		isOpenWrt   bool
		wantCalled  bool
		wantEnabled bool
		wantSubnets string
	}{
		{
			name: "side_router_auto_snat_on",
			cfg: &config.Config{
				Gateway:   config.GatewayConfig{Mode: "side"},
				Tailscale: config.TailscaleConfig{Subnets: "192.168.31.0/24"},
			},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: true,
			wantSubnets: "192.168.31.0/24",
		},
		{
			name: "main_router_auto_snat_off",
			cfg: &config.Config{
				Gateway:   config.GatewayConfig{Mode: "main"},
				Tailscale: config.TailscaleConfig{Subnets: "192.168.55.0/24"},
			},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: false,
			wantSubnets: "",
		},
		{
			name: "side_router_client_mode_disables_snat",
			cfg: &config.Config{
				Gateway: config.GatewayConfig{Mode: "side"},
				Tailscale: config.TailscaleConfig{
					Subnets:   "192.168.31.0/24",
					P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "client"},
				},
			},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: false,
			wantSubnets: "",
		},
		{
			name: "main_router_explicit_snat_true",
			cfg: &config.Config{
				Gateway: config.GatewayConfig{Mode: "main"},
				Tailscale: config.TailscaleConfig{
					Subnets:          "192.168.55.0/24",
					SNATSubnetRoutes: new(true),
				},
			},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: true,
			wantSubnets: "192.168.55.0/24",
		},
		{
			name: "non_openwrt_skips",
			cfg: &config.Config{
				Gateway:   config.GatewayConfig{Mode: "side"},
				Tailscale: config.TailscaleConfig{Subnets: "192.168.31.0/24"},
			},
			isOpenWrt:  false,
			wantCalled: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []tailscale.SubnetSNATOptions
			d, _ := newTestDaemon(t, tc.cfg, func(o *daemon.DaemonOptions) {
				o.IsOpenWrtForTest = func() bool { return tc.isOpenWrt }
				o.SyncSubnetSNAT = func(_ context.Context, opts tailscale.SubnetSNATOptions) error {
					mu.Lock()
					calls = append(calls, opts)
					mu.Unlock()
					return nil
				}
			})
			d.ReconcileTailscaleSNATOnce(t.Context())
			mu.Lock()
			defer mu.Unlock()
			if !tc.wantCalled {
				if len(calls) != 0 {
					t.Fatalf("expected 0 calls, got %+v", calls)
				}
				return
			}
			if len(calls) != 1 {
				t.Fatalf("expected 1 call, got %d (%+v)", len(calls), calls)
			}
			if calls[0].Enabled != tc.wantEnabled || calls[0].SubnetsCSV != tc.wantSubnets || !calls[0].IsOpenWrt {
				t.Fatalf("got %+v, want enabled=%v subnets=%q isOpenWrt=true", calls[0], tc.wantEnabled, tc.wantSubnets)
			}
		})
	}
}

func TestDaemon_ReconcileTailscaleExitNodeNAT66Once(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		cfg          *config.Config
		isOpenWrt    bool
		liveExitNode bool
		wantCalled   bool
		wantEnabled  bool
	}{
		{
			name:        "exit_role_enables_nat66",
			cfg:         &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "exit"}}},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: true,
		},
		{
			name:        "gateway_role_enables_nat66",
			cfg:         &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "gateway"}}},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: true,
		},
		{
			name:         "router_role_disables_nat66",
			cfg:          &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "router"}}},
			isOpenWrt:    true,
			liveExitNode: true,
			wantCalled:   true,
			wantEnabled:  false,
		},
		{
			name:        "client_role_disables_nat66",
			cfg:         &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "client"}}},
			isOpenWrt:   true,
			wantCalled:  true,
			wantEnabled: false,
		},
		{
			name:         "empty_role_falls_back_to_live_exit_on",
			cfg:          &config.Config{},
			isOpenWrt:    true,
			liveExitNode: true,
			wantCalled:   true,
			wantEnabled:  true,
		},
		{
			name:         "empty_role_falls_back_to_live_exit_off",
			cfg:          &config.Config{},
			isOpenWrt:    true,
			liveExitNode: false,
			wantCalled:   true,
			wantEnabled:  false,
		},
		{
			name:       "non_openwrt_skips",
			cfg:        &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{RoleMode: "gateway"}}},
			isOpenWrt:  false,
			wantCalled: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []tailscale.ExitNodeNAT66Options
			d, _ := newTestDaemon(t, tc.cfg, func(o *daemon.DaemonOptions) {
				o.IsOpenWrtForTest = func() bool { return tc.isOpenWrt }
				o.TailscaleLiveExitNodeForTest = func(context.Context) bool { return tc.liveExitNode }
				o.SyncExitNodeNAT66 = func(_ context.Context, opts tailscale.ExitNodeNAT66Options) error {
					mu.Lock()
					calls = append(calls, opts)
					mu.Unlock()
					return nil
				}
			})
			d.ReconcileTailscaleExitNodeNAT66Once(t.Context())
			mu.Lock()
			defer mu.Unlock()
			if !tc.wantCalled {
				if len(calls) != 0 {
					t.Fatalf("expected 0 calls, got %+v", calls)
				}
				return
			}
			if len(calls) != 1 || calls[0].Enabled != tc.wantEnabled || !calls[0].IsOpenWrt {
				t.Fatalf("got %+v, want enabled=%v isOpenWrt=true", calls, tc.wantEnabled)
			}
		})
	}
}
