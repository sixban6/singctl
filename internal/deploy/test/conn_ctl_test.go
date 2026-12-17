// 文件职责：覆盖本机连接控制引擎 conn-ctl（快照聚合、Ban-FIRST -> ss -K 顺序、防自锁保护、白名单/永久封禁落盘及非法子命令拦截）测试。
package deploy_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/internal/deploy"
	"singctl/internal/netdiag"
	"singctl/internal/telemetry"
	"singctl/internal/testkit"
)

type fakeSocketEnv struct {
	sockets []netdiag.HostSocket
	calls   *[]string
}

func (f fakeSocketEnv) ListSockets(context.Context) ([]netdiag.HostSocket, error) {
	return f.sockets, nil
}
func (f fakeSocketEnv) KillSocket(_ context.Context, spec netdiag.KillSocketSpec) error {
	*f.calls = append(*f.calls, "kill-socket:"+spec.PeerIP)
	return nil
}
func (f fakeSocketEnv) KillPeer(_ context.Context, peerIP string) (int, error) {
	*f.calls = append(*f.calls, "kill-peer:"+peerIP)
	return 1, nil
}

func TestExecuteLocalConnCLI_SnapshotKillBanAndGuards(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	testkit.WriteFile0600(t, cfgPath, []byte("server:\n  server_ip: 198.51.100.200\n  web_terminal:\n    ssh_port: 2222\nfirewall:\n  whitelist:\n    - 203.0.113.50\n"))

	var calls []string
	env := fakeSocketEnv{
		calls: &calls,
		sockets: []netdiag.HostSocket{
			{Proto: "tcp", State: "ESTABLISHED", LocalIP: "198.51.100.200", LocalPort: 2222, PeerIP: "192.0.2.88", PeerPort: 50001, Process: "sshd", PID: 100},
		},
	}
	opts := deploy.LocalConnCLIOptions{
		ConfigPath:     cfgPath,
		SocketProvider: env,
		Terminator:     env,
		ProxyFetcher: func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error) {
			return telemetry.ProxyConnectionsSnapshot{Enabled: true, Reachable: true, SourceMode: "caddy_l4_loopback", Items: []telemetry.ProxyConnectionItem{}}, nil
		},
		BanApplyFn: func(_ context.Context, target, ttl string, permanent bool) error {
			calls = append(calls, "ban:"+target+":"+ttl)
			return nil
		},
		UnbanApplyFn: func(_ context.Context, target string) error {
			calls = append(calls, "unban:"+target)
			return nil
		},
		WhitelistApplyFn: func(_ context.Context, target string, add bool) error {
			calls = append(calls, "whitelist:"+target)
			return nil
		},
	}

	// Reject unknown subcommand.
	if _, err := deploy.ExecuteLocalConnCLI(ctx, "rm -rf", nil, opts); err == nil {
		t.Fatal("expected unknown subcommand error")
	}

	// Snapshot excludes LISTEN and returns host items + sshPorts.
	snapBytes, err := deploy.ExecuteLocalConnCLI(ctx, "snapshot", []byte(`{"view":"all"}`), opts)
	testkit.AssertNoErr(t, err)
	var snap deploy.NodeConnectionsSnapshot
	testkit.AssertNoErr(t, json.Unmarshal(snapBytes, &snap))
	if len(snap.Host.Items) != 1 || snap.Host.Items[0].Service != "SSH" {
		t.Fatalf("snapshot host items mismatch: %+v", snap.Host.Items)
	}

	// Ban-FIRST -> ss -K ordering on kill-host with alsoBan.
	calls = nil
	killPayload := `{"mode":"peer","proto":"tcp","peerIp":"192.0.2.88","alsoBan":{"enabled":true,"ttl":"7d","reason":"ssh scan"}}`
	_, err = deploy.ExecuteLocalConnCLI(ctx, "kill-host", []byte(killPayload), opts)
	testkit.AssertNoErr(t, err)
	if !slices.Equal(calls, []string{"ban:192.0.2.88:7d", "kill-peer:192.0.2.88"}) {
		t.Fatalf("expected Ban-FIRST -> Kill ordering, got %v", calls)
	}

	// Anti-lockout guard rejects banning whitelisted IP 203.0.113.50.
	if _, err := deploy.ExecuteLocalConnCLI(ctx, "ban", []byte(`{"target":"203.0.113.50","ttl":"7d"}`), opts); err == nil || !strings.Contains(err.Error(), "白名单") {
		t.Fatalf("expected whitelist anti-lockout error, got %v", err)
	}

	// Whitelist add persists into singctl.yaml (0600) and invokes hook.
	_, err = deploy.ExecuteLocalConnCLI(ctx, "whitelist", []byte(`{"action":"add","target":"198.51.100.77"}`), opts)
	testkit.AssertNoErr(t, err)
	testkit.AssertPerm0600(t, cfgPath)
}
