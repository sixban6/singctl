// 文件职责：验证 Tailscale Layer 3 ujail 沙盒默认开启（*bool 缺省为 true 且显式 false 可关闭）以及 PokePeer 支持对 Tailnet 在线未纳管节点即时测直连。
package tailscale_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/tailscale"
)

func TestTailscaleP2PAssistConfig_SandboxUjailDefaultTrue(t *testing.T) {
	t.Parallel()

	var zero config.TailscaleP2PAssistConfig
	if !zero.IsZero() {
		t.Fatalf("expected zero TailscaleP2PAssistConfig.IsZero() == true")
	}
	if !zero.EffectiveSandboxUjail() {
		t.Fatalf("expected zero TailscaleP2PAssistConfig.EffectiveSandboxUjail() == true by default")
	}

	normDefault, err := tailscale.NormalizeAndValidateP2PAssistConfig(config.TailscaleP2PAssistConfig{
		Enabled:  true,
		RoleMode: "router",
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidateP2PAssistConfig default err = %v", err)
	}
	if !normDefault.EffectiveSandboxUjail() || normDefault.SandboxUjail == nil || !*normDefault.SandboxUjail {
		t.Fatalf("expected normalized default SandboxUjail == true, got %#v", normDefault.SandboxUjail)
	}

	explicitOff := false
	normOff, err := tailscale.NormalizeAndValidateP2PAssistConfig(config.TailscaleP2PAssistConfig{
		Enabled:      true,
		RoleMode:     "router",
		SandboxUjail: &explicitOff,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidateP2PAssistConfig explicit off err = %v", err)
	}
	if normOff.EffectiveSandboxUjail() {
		t.Fatalf("expected explicit SandboxUjail=false to disable ujail")
	}
	if normOff.IsZero() {
		t.Fatalf("expected config with explicit SandboxUjail=false not to be zero")
	}

	// Verify Config.Clone deep-copies SandboxUjail pointer
	orig := &config.Config{}
	orig.Tailscale.P2PAssist.SandboxUjail = new(true)
	cloned := orig.Clone()
	*cloned.Tailscale.P2PAssist.SandboxUjail = false
	if !orig.Tailscale.P2PAssist.EffectiveSandboxUjail() {
		t.Fatalf("Config.Clone leaked SandboxUjail pointer mutation back to original")
	}
}

func TestPokePeer_AllowsOnlineUnconfiguredTailnetPeer(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var pingCalls atomic.Int32
	api := &fakeLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			curAddr := ""
			if pingCalls.Load() > 0 {
				curAddr = "203.0.113.55:44152"
			}
			return &tailscale.StatusSnapshot{
				BackendState: "Running",
				Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "gw", ShortName: "gw", TailscaleIPs: []string{"100.64.0.1"}},
				Peers: []tailscale.PeerStatus{
					{
						ID:           "nPeerNew",
						HostName:     "remote-side",
						ShortName:    "remote-side",
						TailscaleIPs: []string{"100.64.0.58"},
						Online:       true,
						CurAddr:      curAddr,
						Relay:        "sfo",
						Addrs:        []string{"203.0.113.55:44152"},
					},
					{
						ID:           "nPeerDisabled",
						HostName:     "blocked-peer",
						ShortName:    "blocked-peer",
						TailscaleIPs: []string{"100.64.0.59"},
						Online:       true,
						Relay:        "lax",
						Addrs:        []string{"203.0.113.56:44153"},
					},
				},
			}, nil
		},
		netMap: &tailscale.NetMapSnapshot{
			SelfEndpoints: []string{"198.51.100.10:41641"},
			PeerEndpoints: map[string][]string{
				"nPeerNew":      {"203.0.113.55:44152"},
				"nPeerDisabled": {"203.0.113.56:44153"},
			},
		},
		pingFn: func(ctx context.Context, ip string) (*tailscale.PingResult, error) {
			pingCalls.Add(1)
			return &tailscale.PingResult{IP: ip, Endpoint: "203.0.113.55:44152", LatencySeconds: 0.021}, nil
		},
	}

	fw4 := &tailscale.FW4Manager{
		BaseDir:  t.TempDir(),
		LookPath: func(file string) (string, error) { return "/usr/sbin/" + file, nil },
		Runner: func(_ context.Context, _ string, _ string, _ ...string) ([]byte, error) {
			return []byte("{}"), nil
		},
	}

	ctrl := &tailscale.P2PAssistController{
		LocalAPI:    api,
		FW4:         fw4,
		Now:         func() time.Time { return now },
		Sleep:       func(_ context.Context, _ time.Duration) error { return nil },
		HostSelfIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.1")} },
	}

	cfg := config.TailscaleP2PAssistConfig{
		Enabled:      true,
		JITWindowSec: 5,
		CooldownSec:  300,
		Peers: []config.TailscaleP2PPeerConfig{
			{ID: "nPeerDisabled", Name: "blocked-peer", JITEnabled: false, AccessMode: config.TailscaleAccessOutboundOnly},
		},
	}

	// 1. Online peer not yet saved in cfg.Peers must still be pokeable manually
	res, err := ctrl.PokePeer(t.Context(), cfg, "nPeerNew")
	if err != nil {
		t.Fatalf("PokePeer for online unconfigured peer failed: %v", err)
	}
	if !res.Direct || res.CurAddr != "203.0.113.55:44152" {
		t.Fatalf("expected direct upgrade for online unconfigured peer, got %+v", res)
	}

	// 2. Peer explicitly configured with JITEnabled=false must remain blocked
	if _, err := ctrl.PokePeer(t.Context(), cfg, "nPeerDisabled"); err == nil {
		t.Fatalf("expected PokePeer to reject peer explicitly configured with JITEnabled=false")
	}

	// 3. Unknown peer not in cfg.Peers nor status.Peers must return error
	if _, err := ctrl.PokePeer(t.Context(), cfg, "nDoesNotExist"); err == nil {
		t.Fatalf("expected PokePeer to reject unknown peer")
	}
}
