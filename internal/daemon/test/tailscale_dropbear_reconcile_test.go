// 文件职责：验证看门狗守护进程在启动与配置热重载时按 OpenWrt 与 Tailscale 启用态安全对账应急 Dropbear SSH 服务。
package daemon_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/tailscale"
)

func TestDaemon_ReconcileTailscaleDropbearSSHOnce(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		isOpenWrt  bool
		tsActive   bool
		wantCalled bool
	}{
		{name: "openwrt_tailscale_active_syncs_enabled", isOpenWrt: true, tsActive: true, wantCalled: true},
		{name: "openwrt_tailscale_inactive_skips_no_destructive_delete", isOpenWrt: true, tsActive: false, wantCalled: false},
		{name: "non_openwrt_skips", isOpenWrt: false, tsActive: true, wantCalled: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []tailscale.DropbearSSHOptions
			d, _ := newTestDaemon(t, &config.Config{}, func(o *daemon.DaemonOptions) {
				o.IsOpenWrtForTest = func() bool { return tc.isOpenWrt }
				o.TailscaleActiveForTest = func() bool { return tc.tsActive }
				o.SyncDropbearSSH = func(_ context.Context, opts tailscale.DropbearSSHOptions) (tailscale.DropbearSSHResult, error) {
					mu.Lock()
					calls = append(calls, opts)
					mu.Unlock()
					return tailscale.DropbearSSHResult{Changed: true, Action: "installed", Port: 2222}, nil
				}
			})
			d.ReconcileTailscaleDropbearSSHOnce(t.Context())
			mu.Lock()
			defer mu.Unlock()
			if !tc.wantCalled {
				if len(calls) != 0 {
					t.Fatalf("expected 0 calls, got %+v", calls)
				}
				return
			}
			if len(calls) != 1 || !calls[0].Enabled || !calls[0].IsOpenWrt {
				t.Fatalf("expected 1 enabled OpenWrt call, got %+v", calls)
			}
		})
	}
}

func TestDaemon_P2PReconcileInterval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		cfg  *config.Config
		want time.Duration
	}{
		{name: "nil_config_idle_60s", cfg: nil, want: 60 * time.Second},
		{name: "disabled_idle_60s", cfg: &config.Config{}, want: 60 * time.Second},
		{
			name: "enabled_no_peers_emergency_client_60s",
			cfg:  &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{Enabled: true, RoleMode: "client"}}},
			want: 60 * time.Second,
		},
		{
			name: "enabled_peers_without_jit_60s",
			cfg: &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled: true,
				Peers:   []config.TailscaleP2PPeerConfig{{ID: "p1", Name: "office", JITEnabled: false}},
			}}},
			want: 60 * time.Second,
		},
		{
			name: "enabled_with_jit_peer_fast_3s",
			cfg: &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled: true,
				Peers:   []config.TailscaleP2PPeerConfig{{ID: "p1", Name: "office", JITEnabled: true}},
			}}},
			want: 3 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := daemon.P2PReconcileInterval(tc.cfg); got != tc.want {
				t.Fatalf("P2PReconcileInterval = %v, want %v", got, tc.want)
			}
		})
	}
}
