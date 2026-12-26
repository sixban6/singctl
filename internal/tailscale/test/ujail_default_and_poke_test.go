// 文件职责：验证 Tailscale Layer 3 ujail 沙盒默认开启（*bool 缺省为 true 且显式 false 可关闭）以及 PokePeer 支持对 Tailnet 在线未纳管节点即时测直连。
package tailscale_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestParseUjailHelpSupportsEnv(t *testing.T) {
	t.Parallel()

	help2512 := "ujail <options> -- <binary> <params ...>\n  -C <file>\tcapabilities drop config\n  -e <var>\timport environment variable\n  -E\t\tfail if jail cannot be setup\n"
	help2102 := "ujail <options> -- <binary> <params ...>\n  -C <file>\tcapabilities drop config\n  -c\t\tset PR_SET_NO_NEW_PRIVS\n  -E\t\tfail if jail cannot be setup\n"
	if !tailscale.ParseUjailHelpSupportsEnv(help2512) {
		t.Fatalf("expected OpenWrt 25.12 ujail -h to support -e")
	}
	if tailscale.ParseUjailHelpSupportsEnv(help2102) {
		t.Fatalf("expected OpenWrt 21.02 ujail -h NOT to support -e")
	}
	if !tailscale.ParseUjailHelpSupportsEnv("") {
		t.Fatalf("expected empty help output to conservatively assume env pass support")
	}
}

func TestApplyUjailSandbox_OpenWrt2102EnvWrapper(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ujBin := filepath.Join(dir, "ujail")
	envBin := filepath.Join(dir, "env")
	_ = os.WriteFile(ujBin, []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(envBin, []byte("#!/bin/sh\n"), 0755)

	orig2102 := `#!/bin/sh /etc/rc.common
USE_PROCD=1
START=99
STOP=10

start_service() {
    procd_open_instance
    procd_set_param command /usr/sbin/tailscaled
    procd_append_param command --state=/etc/tailscale/tailscaled.state
    procd_set_param env GOGC=25 GOMEMLIMIT=14MiB TS_FORCE_NOISE_443=true BAD='1;rm'
    procd_close_instance
}
`
	initPath := filepath.Join(dir, "tailscale")
	bakPath := filepath.Join(dir, "tailscale.bak")
	capsPath := filepath.Join(dir, "caps.json")
	_ = os.WriteFile(initPath, []byte(orig2102), 0755)

	var running atomic.Bool
	running.Store(true)
	opts2102 := tailscale.UjailOptions{
		InitScriptPath:    initPath,
		BackupPath:        bakPath,
		CapsFilePath:      capsPath,
		UjailBin:          ujBin,
		EnvBin:            envBin,
		OpenWrtUjailSafe:  func() bool { return true },
		CapabilitiesProbe: func(context.Context, string) bool { return true },
		EnvPassProbe:      func(context.Context, string) bool { return false },
		ServiceRunner: func(_ context.Context, _, action string) error {
			running.Store(action != "stop")
			return nil
		},
		ProbeFunc: func(context.Context, string) error {
			if !running.Load() {
				return errors.New("stopped")
			}
			return nil
		},
		ReadyTimeout: time.Second,
	}

	// Case A: fresh 21.02 script wraps command with envBin and safe env pairs only (drops injection payload)
	changed, err := tailscale.ApplyUjailSandbox(t.Context(), true, opts2102)
	if err != nil || !changed {
		t.Fatalf("ApplyUjailSandbox(21.02 fresh) = (%v, %v)", changed, err)
	}
	got, _ := os.ReadFile(initPath)
	gotStr := string(got)
	wantCmd := "procd_set_param command " + envBin + " GOGC=25 GOMEMLIMIT=14MiB TS_FORCE_NOISE_443=true /usr/sbin/tailscaled"
	if !strings.Contains(gotStr, wantCmd) {
		t.Fatalf("expected wrapped command %q in:\n%s", wantCmd, gotStr)
	}
	if strings.Contains(gotStr, "BAD='1;rm' /usr/sbin/tailscaled") || strings.Contains(gotStr, ";rm /usr/sbin/tailscaled") {
		t.Fatalf("unsafe env token leaked into command wrapper:\n%s", gotStr)
	}
	if !strings.Contains(gotStr, envBin) || !strings.Contains(gotStr, "procd_add_jail_mount") {
		t.Fatalf("expected envBin mount in ujail script:\n%s", gotStr)
	}
	if out, shErr := exec.Command("sh", "-n", initPath).CombinedOutput(); shErr != nil {
		t.Fatalf("generated 21.02 ujail init script invalid sh syntax: %v (%s)", shErr, out)
	}

	// Idempotent second call
	if ch2, err := tailscale.ApplyUjailSandbox(t.Context(), true, opts2102); err != nil || ch2 {
		t.Fatalf("expected idempotent 21.02 enable, got (%v, %v)", ch2, err)
	}

	// Case B: upgrade existing V2 script lacking env wrapper (like v1.14.246 -> v1.14.247 on 21.02)
	v2Unwrapped := `#!/bin/sh /etc/rc.common
start_service() {
    procd_open_instance
    procd_set_param command /usr/sbin/tailscaled
    procd_append_param command --state=/etc/tailscale/tailscaled.state
    # SINGCTL_UJAIL_SANDBOX_V2
    procd_add_jail tailscale log procfs sysfs ronly
    for _singctl_ro in /etc/ssl/certs /bin/busybox; do
        [ -e "$_singctl_ro" ] && procd_add_jail_mount "$_singctl_ro"
    done
    procd_add_jail_mount_rw /etc/tailscale /var/run/tailscale /var/lib/tailscale /dev/net/tun
    procd_set_param env GOGC=25 GOMEMLIMIT=14MiB TS_FORCE_NOISE_443=true
    procd_close_instance
}
`
	_ = os.WriteFile(initPath, []byte(v2Unwrapped), 0755)
	if chUpg, err := tailscale.ApplyUjailSandbox(t.Context(), true, opts2102); err != nil || !chUpg {
		t.Fatalf("expected V2 in-place env wrap upgrade on 21.02, got (%v, %v)", chUpg, err)
	}
	upgBytes, _ := os.ReadFile(initPath)
	if !strings.Contains(string(upgBytes), wantCmd) || !strings.Contains(string(upgBytes), envBin+" /bin/busybox") && !strings.Contains(string(upgBytes), "procd_add_jail_mount \""+envBin+"\"") && !strings.Contains(string(upgBytes), envBin+";") && !strings.Contains(string(upgBytes), envBin+" ") {
		t.Fatalf("V2 upgrade did not wrap command + mount envBin:\n%s", upgBytes)
	}
	if chUpg2, err := tailscale.ApplyUjailSandbox(t.Context(), true, opts2102); err != nil || chUpg2 {
		t.Fatalf("expected idempotent after V2 env wrap upgrade, got (%v, %v)", chUpg2, err)
	}

	// Case E: env update in script refreshes wrapped command
	updatedEnv := strings.Replace(string(upgBytes), "procd_set_param env GOGC=25 GOMEMLIMIT=14MiB", "procd_set_param env GOGC=25 GOMEMLIMIT=22MiB", 1)
	_ = os.WriteFile(initPath, []byte(updatedEnv), 0755)
	if chEnv, err := tailscale.ApplyUjailSandbox(t.Context(), true, opts2102); err != nil || !chEnv {
		t.Fatalf("expected env refresh on 21.02, got (%v, %v)", chEnv, err)
	}
	afterEnv, _ := os.ReadFile(initPath)
	if !strings.Contains(string(afterEnv), "GOMEMLIMIT=22MiB TS_FORCE_NOISE_443=true /usr/sbin/tailscaled") {
		t.Fatalf("expected refreshed GOMEMLIMIT=22MiB in wrapper:\n%s", afterEnv)
	}

	// Disable restores clean backup
	if chDis, err := tailscale.ApplyUjailSandbox(t.Context(), false, opts2102); err != nil || !chDis {
		t.Fatalf("disable 21.02 ujail = (%v, %v)", chDis, err)
	}
	if restored, _ := os.ReadFile(initPath); string(restored) != orig2102 {
		t.Fatalf("disable did not restore original unwrapped script:\n%s", restored)
	}

	// Case C: OpenWrt 25.12 (EnvPassProbe == true) must NOT wrap command with envBin
	init2512 := filepath.Join(dir, "tailscale-2512")
	_ = os.WriteFile(init2512, []byte(orig2102), 0755)
	opts2512 := opts2102
	opts2512.InitScriptPath = init2512
	opts2512.BackupPath = init2512 + ".bak"
	opts2512.EnvPassProbe = func(context.Context, string) bool { return true }
	if ch, err := tailscale.ApplyUjailSandbox(t.Context(), true, opts2512); err != nil || !ch {
		t.Fatalf("ApplyUjailSandbox(25.12) = (%v, %v)", ch, err)
	}
	got2512, _ := os.ReadFile(init2512)
	if strings.Contains(string(got2512), "procd_set_param command "+envBin) {
		t.Fatalf("OpenWrt 25.12 must not wrap command with envBin:\n%s", got2512)
	}
}

func TestApplyUjailSandbox_OpenWrtLegacyGuardAndCleanup(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	origInit := `#!/bin/sh /etc/rc.common
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /usr/sbin/tailscaled
    procd_close_instance
}
`
	markedV1 := strings.Replace(origInit, "    procd_close_instance", "    "+tailscale.DefaultUjailMarker+"\n    procd_close_instance", 1)
	markedV2 := strings.Replace(origInit, "    procd_close_instance", "    "+tailscale.DefaultUjailMarkerV2+"\n    procd_close_instance", 1)

	cleanPath := filepath.Join(dir, "clean")
	v1Path := filepath.Join(dir, "v1")
	v2Path := filepath.Join(dir, "v2")
	missingPath := filepath.Join(dir, "missing")
	_ = os.WriteFile(cleanPath, []byte(origInit), 0755)
	_ = os.WriteFile(v1Path, []byte(markedV1), 0755)
	_ = os.WriteFile(v2Path, []byte(markedV2), 0755)

	for _, tc := range []struct {
		name string
		path string
		want bool
	}{
		{"missing_file", missingPath, false},
		{"clean_script", cleanPath, false},
		{"v1_marker", v1Path, true},
		{"v2_marker", v2Path, true},
	} {
		if got := tailscale.HasUjailSandboxMarker(tc.path); got != tc.want {
			t.Fatalf("HasUjailSandboxMarker(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Legacy OpenWrt <= 21 refuses enable=true without modifying init script or creating caps/backup.
	initPath := filepath.Join(dir, "tailscale")
	bakPath := filepath.Join(dir, "tailscale.bak")
	capsPath := filepath.Join(dir, "caps.json")
	_ = os.WriteFile(initPath, []byte(origInit), 0755)
	var serviceActions []string
	legacyOpts := tailscale.UjailOptions{
		InitScriptPath:   initPath,
		BackupPath:       bakPath,
		CapsFilePath:     capsPath,
		UjailBin:         filepath.Join(dir, "nonexistent-ujail"),
		OpenWrtUjailSafe: func() bool { return false },
		ServiceRunner: func(_ context.Context, _, action string) error {
			serviceActions = append(serviceActions, action)
			return nil
		},
	}
	ch, err := tailscale.ApplyUjailSandbox(t.Context(), true, legacyOpts)
	if err == nil || ch || !strings.Contains(err.Error(), "FS#3943") {
		t.Fatalf("expected FS#3943 refusal on legacy OpenWrt, got (%v, %v)", ch, err)
	}
	if after, _ := os.ReadFile(initPath); string(after) != origInit {
		t.Fatalf("legacy refusal modified init script:\n%s", after)
	}
	if _, statErr := os.Stat(bakPath); !os.IsNotExist(statErr) {
		t.Fatalf("legacy refusal must not create backup file")
	}
	if _, statErr := os.Stat(capsPath); !os.IsNotExist(statErr) {
		t.Fatalf("legacy refusal must not create caps file")
	}
	if len(serviceActions) != 0 {
		t.Fatalf("legacy refusal must not call service runner, got %v", serviceActions)
	}

	// Legacy OpenWrt <= 21 + missing ujail binary still refuses enable=true when init script is missing.
	missingOpts := legacyOpts
	missingOpts.InitScriptPath = missingPath
	if ch, err := tailscale.ApplyUjailSandbox(t.Context(), true, missingOpts); err == nil || ch || !strings.Contains(err.Error(), "FS#3943") {
		t.Fatalf("expected FS#3943 refusal with missing init script, got (%v, %v)", ch, err)
	}

	// disable=false succeeds cleanly even when UjailBin does not exist AND OpenWrtUjailSafe == false.
	_ = os.WriteFile(initPath, []byte(markedV2), 0755)
	_ = os.WriteFile(bakPath, []byte(origInit), 0755)
	_ = os.WriteFile(capsPath, []byte("{}\n"), 0644)
	ch, err = tailscale.ApplyUjailSandbox(t.Context(), false, legacyOpts)
	if err != nil || !ch {
		t.Fatalf("disable without ujail binary on legacy OpenWrt = (%v, %v), want (true, nil)", ch, err)
	}
	if restored, _ := os.ReadFile(initPath); string(restored) != origInit {
		t.Fatalf("disable did not restore clean init script:\n%s", restored)
	}
	if _, statErr := os.Stat(capsPath); !os.IsNotExist(statErr) {
		t.Fatalf("disable did not remove stale caps file")
	}
	if len(serviceActions) != 1 || serviceActions[0] != "restart" {
		t.Fatalf("expected single restart after disable, got %v", serviceActions)
	}

	// Idempotent second disable removes nothing and does not restart again.
	_ = os.WriteFile(capsPath, []byte("{}\n"), 0644)
	ch2, err2 := tailscale.ApplyUjailSandbox(t.Context(), false, legacyOpts)
	if err2 != nil || ch2 {
		t.Fatalf("second disable = (%v, %v), want (false, nil)", ch2, err2)
	}
	if _, statErr := os.Stat(capsPath); !os.IsNotExist(statErr) {
		t.Fatalf("second disable did not remove stale caps file")
	}
	if len(serviceActions) != 1 {
		t.Fatalf("second disable must not restart tailscaled, got %v", serviceActions)
	}
}
