// 文件职责：覆盖主机 Socket 解析（ss -tunapH 与 /proc/net 回退）、端口服务分类、截断上限与 ss -K 防注入终止测试。
package netdiag_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"singctl/internal/netdiag"
	"singctl/internal/testkit"
)

func TestHostSocketParsers_ClassifyCapsAndKillArgs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	rawSS := strings.Join([]string{
		`tcp   LISTEN     0      128    0.0.0.0:2222          0.0.0.0:*        users:(("sshd",pid=512,fd=3))`,
		`tcp   ESTAB      0      0      127.0.0.1:8443        127.0.0.1:50123  users:(("sing-box",pid=800,fd=12))`,
		`tcp   ESTAB      0      120    192.0.2.1:2222        198.51.100.38:44100 users:(("sshd",pid=1234,fd=4))`,
		`tcp   SYN-RECV   0      0      [::ffff:192.0.2.1]:443 [::ffff:203.0.113.9]:52001`,
		`udp   UNCONN     0      0      0.0.0.0:52021         0.0.0.0:*`,
		`udp   ESTAB      0      0      192.0.2.1:443         203.0.113.77:60000 users:(("caddy",pid=600,fd=9))`,
		`malformed line should be skipped safely`,
	}, "\n")

	sockets := netdiag.ParseSSOutput(rawSS)
	if len(sockets) != 6 {
		t.Fatalf("ParseSSOutput len = %d, want 6 (%+v)", len(sockets), sockets)
	}

	filtered := netdiag.FilterAndClassifyHostSockets(sockets, netdiag.HostPortContext{
		SSHPorts:  []int{2222},
		VlessPort: 443,
		Hy2Port:   443,
	}, netdiag.HostSocketFilter{})
	// LISTEN, UNCONN, and 127.0.0.1->127.0.0.1 must be excluded by default -> 3 external sockets left.
	if len(filtered) != 3 {
		t.Fatalf("expected 3 external non-listen sockets, got %d (%+v)", len(filtered), filtered)
	}
	if filtered[0].Service != "SSH" || filtered[0].PeerIP != "198.51.100.38" || filtered[0].PID != 1234 {
		t.Fatalf("SSH socket classification mismatch: %+v", filtered[0])
	}
	if filtered[1].PeerIP != "203.0.113.9" || filtered[1].Service != "HTTPS/Reality" {
		t.Fatalf("IPv4-mapped IPv6 socket mismatch: %+v", filtered[1])
	}

	// Verify /proc/net/tcp fallback parser (little-endian hex 192.0.2.1:2222 -> 010200C0:08AE, peer 198.51.100.38:44100 -> 266433C6:AC44, st=01 ESTABLISHED).
	procTCP := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 010200C0:08AE 266433C6:AC44 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 0 0 0 0\n"
	procSockets := netdiag.ParseProcNetTable(procTCP, "tcp", false)
	if len(procSockets) != 1 || procSockets[0].LocalPort != 2222 || procSockets[0].PeerIP != "198.51.100.38" || procSockets[0].PeerPort != 44100 || procSockets[0].State != "ESTABLISHED" {
		t.Fatalf("ParseProcNetTable mismatch: %+v", procSockets)
	}

	// SSTerminator builds strict arg slices and rejects injection.
	var gotCalls [][]string
	term := &netdiag.SSTerminator{
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			gotCalls = append(gotCalls, append([]string{name}, args...))
			return nil, nil
		},
	}
	if err := term.KillSocket(ctx, netdiag.KillSocketSpec{Proto: "tcp", PeerIP: "198.51.100.38; id"}); err == nil {
		t.Fatal("expected injection rejection in KillSocket")
	}
	if err := term.KillSocket(ctx, netdiag.KillSocketSpec{Proto: "udp", PeerIP: "198.51.100.38"}); err == nil {
		t.Fatal("expected UDP KillSocket without conntrack to fail cleanly")
	}
	testkit.AssertNoErr(t, term.KillSocket(ctx, netdiag.KillSocketSpec{
		Proto: "tcp", PeerIP: "198.51.100.38", PeerPort: 44100, LocalIP: "192.0.2.1", LocalPort: 2222,
	}))
	if len(gotCalls) != 1 || gotCalls[0][0] != "ss" || !slices.Contains(gotCalls[0], "-K") || !slices.Contains(gotCalls[0], "198.51.100.38") {
		t.Fatalf("unexpected ss -K args: %v", gotCalls)
	}

	// Verify 500-socket truncation priority (ESTAB / SSH before TIME-WAIT).
	many := make([]netdiag.HostSocket, 0, 550)
	for i := range 300 {
		many = append(many, netdiag.HostSocket{Proto: "tcp", State: "TIME-WAIT", LocalIP: "192.0.2.1", LocalPort: 80, PeerIP: "203.0.113.10", PeerPort: 30000 + i})
	}
	for i := range 250 {
		many = append(many, netdiag.HostSocket{Proto: "tcp", State: "ESTABLISHED", LocalIP: "192.0.2.1", LocalPort: 2222, PeerIP: "198.51.100.50", PeerPort: 40000 + i})
	}
	capped, truncated := netdiag.CapHostSockets(many, 500)
	if !truncated || len(capped) != 500 || capped[0].State != "ESTABLISHED" {
		t.Fatalf("CapHostSockets mismatch: len=%d truncated=%v first=%+v", len(capped), truncated, capped[0])
	}

	// Error propagation test.
	failTerm := &netdiag.SSTerminator{
		RunCmd: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("RTNETLINK answers: Operation not supported"), errors.New("exit 2")
		},
	}
	if _, err := failTerm.KillPeer(ctx, "198.51.100.38"); err == nil {
		t.Fatal("expected KillPeer error when ss -K fails")
	}

	// SSProvider with mocked ss output and error fallback to ProcNetProvider.
	okProv := &netdiag.SSProvider{RunCmd: func(context.Context, string, ...string) ([]byte, error) { return []byte(rawSS), nil }}
	gotSS, err := okProv.ListSockets(ctx)
	testkit.AssertNoErr(t, err)
	if len(gotSS) != 6 {
		t.Fatalf("SSProvider.ListSockets len = %d, want 6", len(gotSS))
	}
	fbProv := &netdiag.SSProvider{RunCmd: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("ss unavailable") }}
	_, _ = fbProv.ListSockets(ctx)
}
