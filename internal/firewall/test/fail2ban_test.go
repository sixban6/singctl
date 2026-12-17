// 文件职责：覆盖 fail2ban drop-in 渲染、nftables/iptables 内核规则校验、条件金丝雀验证与失败回滚测试。
package firewall_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/constant"
	"singctl/internal/firewall"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func TestRenderFail2banJailLocal_ModesAndIgnoreIP(t *testing.T) {
	t.Parallel()

	rendered := firewall.RenderFail2banJailLocal(firewall.Fail2banConfig{
		Ports:          []int{22, 2222},
		BanAction:      "nftables[type=multiport, blocktype=drop]",
		UseSystemd:     true,
		Whitelist:      []string{"203.0.113.10", "2001:db8::/48", "bad;inject"},
		CallerIPs:      []string{"198.51.100.5", "203.0.113.10"},
	})
	for _, want := range []string{
		"[DEFAULT]",
		"ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10 " + constant.Fail2banCanaryIP,
		"203.0.113.10",
		"2001:db8::/48",
		"198.51.100.5",
		"[sshd]",
		"enabled = true",
		"port = 22,2222",
		"banaction = nftables[type=multiport, blocktype=drop]",
		"backend = systemd",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered jail.local missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "bad;inject") {
		t.Fatalf("injection leaked into jail.local:\n%s", rendered)
	}
}

func TestFail2banVerifyKernel_NFTAndIPTables(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. nftables backend: healthy idle, banned>0 with matching port, banned>0 with wrong port (Bug 1).
	nftOK := `table inet f2b-table {
	set addr-set-sshd {
		type ipv4_addr
		elements = { 198.19.254.254 }
	}
	chain f2b-chain {
		type filter hook input priority filter - 1; policy accept;
		tcp dport { 2222 } ip saddr @addr-set-sshd reject with icmp port-unreachable
	}
}`
	ok, detail := firewall.VerifyFail2banKernel(ctx, "nftables", []int{2222}, 1, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" && slices.Equal(args, []string{"list", "table", "inet", "f2b-table"}) {
			return []byte(nftOK), nil
		}
		return nil, errors.New("unexpected cmd")
	})
	if !ok {
		t.Fatalf("expected nftables verify pass, got detail=%q", detail)
	}

	nftWrongPort := strings.ReplaceAll(nftOK, "2222", "22")
	ok, _ = firewall.VerifyFail2banKernel(ctx, "nftables", []int{2222}, 1, func(_ context.Context, name string, args ...string) ([]byte, error) {
		return []byte(nftWrongPort), nil
	})
	if ok {
		t.Fatal("expected Bug 1 mismatch (port 22 vs 2222) to fail verification")
	}

	// 2. iptables backend: Bug 5 missing jump rule, Bug 1 wrong port, matching port.
	ok, _ = firewall.VerifyFail2banKernel(ctx, "iptables", []int{2222}, 0, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iptables" && slices.Contains(args, "INPUT") {
			return []byte("-P INPUT ACCEPT\n"), nil
		}
		return nil, nil
	})
	if ok {
		t.Fatal("expected Bug 5 missing f2b-sshd jump rule to fail verification")
	}

	ok, _ = firewall.VerifyFail2banKernel(ctx, "iptables", []int{2222}, 0, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iptables" && slices.Contains(args, "INPUT") {
			return []byte("-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n"), nil
		}
		return []byte("-N f2b-sshd\n"), nil
	})
	if ok {
		t.Fatal("expected Bug 1 iptables --dports 22 to fail when SSH port is 2222")
	}

	ok, detail = firewall.VerifyFail2banKernel(ctx, "iptables", []int{2222}, 0, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iptables" && slices.Contains(args, "INPUT") {
			return []byte("-A INPUT -p tcp -m multiport --dports 2222 -j f2b-sshd\n"), nil
		}
		return []byte("-N f2b-sshd\n"), nil
	})
	if !ok {
		t.Fatalf("expected iptables verify pass, got detail=%q", detail)
	}
}

func TestSyncFail2ban_LifecycleCanaryAndRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tmpDir := t.TempDir()
	dropinPath := filepath.Join(tmpDir, "jail.d", "99-singctl-sshd.local")
	systemdDropin := filepath.Join(tmpDir, "systemd", "10-singctl-ordering.conf")
	sockPath := filepath.Join(tmpDir, "fail2ban.sock")
	testkit.WriteFile0600(t, sockPath, []byte{})
	origDropin := "[sshd]\nport = 22\n"
	testkit.WriteFile0600(t, dropinPath, []byte(origDropin))

	mockMgr := servicemgr.NewMock()
	mockMgr.SetEnabled("fail2ban", true)
	var mu sync.Mutex
	var canaryBanned, canaryUnbanned bool

	deps := firewall.Fail2banDeps{
		ServiceMgr:        mockMgr,
		JailDropinPath:    dropinPath,
		SystemdDropinPath: systemdDropin,
		SocketPath:        sockPath,
		IsOpenWrt:         func() bool { return false },
		Stat:              os.Stat,
		LookPath: func(bin string) (string, error) {
			if slices.Contains([]string{"fail2ban-client", "nft", "journalctl"}, bin) {
				return "/usr/bin/" + bin, nil
			}
			return "", errors.New("not found")
		},
		DetectSSHPorts: func(context.Context) []int { return []int{2222} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			joined := name + " " + strings.Join(args, " ")
			switch {
			case joined == "fail2ban-client -t":
				return []byte("OK"), nil
			case joined == "fail2ban-client status sshd":
				return []byte("Status for the jail: sshd\n|- Filter\n`- Actions\n   |- Currently banned:\t0\n   `- Banned IP list:\t\n"), nil
			case joined == "fail2ban-client -d":
				return []byte("['set', 'sshd', 'addport', '2222']\n['set', 'sshd', 'banaction', 'nftables[type=multiport, blocktype=drop]']"), nil
			case joined == "fail2ban-client set sshd banip "+constant.Fail2banCanaryIP:
				canaryBanned = true
				return []byte("1"), nil
			case joined == "fail2ban-client unban "+constant.Fail2banCanaryIP:
				canaryUnbanned = true
				return []byte("1"), nil
			case joined == "nft list table inet f2b-table":
				return []byte("table inet f2b-table {\n\tset addr-set-sshd { type ipv4_addr; elements = { " + constant.Fail2banCanaryIP + " } }\n\tchain f2b-chain {\n\t\ttcp dport { 2222 } ip saddr @addr-set-sshd reject\n\t}\n}"), nil
			default:
				return nil, fmt.Errorf("unexpected cmd: %s", joined)
			}
		},
	}

	res, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{Whitelist: []string{"192.0.2.10"}}, deps)
	testkit.AssertNoErr(t, err)
	if !res.Updated || !res.CanaryVerified || !canaryBanned || !canaryUnbanned {
		t.Fatalf("SyncFail2ban mismatch: res=%+v banned=%v unbanned=%v", res, canaryBanned, canaryUnbanned)
	}
	content, _ := os.ReadFile(dropinPath)
	if !strings.Contains(string(content), "port = 2222") {
		t.Fatalf("dropin missing port = 2222:\n%s", content)
	}

	// Rollback test: fail2ban-client -t fails -> original dropin restored.
	failDeps := deps
	failDeps.JailDropinPath = filepath.Join(tmpDir, "jail-fail", "99-singctl-sshd.local")
	testkit.WriteFile0600(t, failDeps.JailDropinPath, []byte(origDropin))
	failDeps.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "fail2ban-client" && len(args) == 1 && args[0] == "-t" {
			return []byte("syntax error"), errors.New("exit 1")
		}
		return nil, nil
	}
	if _, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{}, failDeps); err == nil {
		t.Fatal("expected SyncFail2ban failure when fail2ban-client -t fails")
	}
	restored, _ := os.ReadFile(failDeps.JailDropinPath)
	if string(restored) != origDropin {
		t.Fatalf("expected dropin rolled back to %q, got %q", origDropin, restored)
	}

	// Uninstalled skip is clean no-op.
	uninst := deps
	uninst.LookPath = func(string) (string, error) { return "", errors.New("missing") }
	skipRes, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{}, uninst)
	testkit.AssertNoErr(t, err)
	if !skipRes.Skipped {
		t.Fatalf("expected Skipped=true when fail2ban not installed: %+v", skipRes)
	}

	// Concurrent InspectFail2ban under -race.
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			_ = firewall.InspectFail2ban(ctx, deps)
		})
	}
	wg.Wait()
}

func TestSyncFail2ban_StartupRaceAndDebian12MultiSetDump(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tmpDir := t.TempDir()
	dropinPath := filepath.Join(tmpDir, "jail.d", "99-singctl-sshd.local")
	systemdDropin := filepath.Join(tmpDir, "systemd", "10-singctl-ordering.conf")
	sockPath := filepath.Join(tmpDir, "fail2ban.sock")
	testkit.WriteFile0600(t, sockPath, []byte{})

	mockMgr := servicemgr.NewMock()
	mockMgr.SetEnabled("fail2ban", true)

	var mu sync.Mutex
	var statusCalls, nftCalls int

	deps := firewall.Fail2banDeps{
		ServiceMgr:        mockMgr,
		JailDropinPath:    dropinPath,
		SystemdDropinPath: systemdDropin,
		SocketPath:        sockPath,
		ReadyPollInterval: time.Millisecond,
		ReadyWaitTimeout:  500 * time.Millisecond,
		IsOpenWrt:         func() bool { return false },
		Stat:              os.Stat,
		LookPath: func(bin string) (string, error) {
			if slices.Contains([]string{"fail2ban-client", "nft", "journalctl"}, bin) {
				return "/usr/bin/" + bin, nil
			}
			return "", errors.New("not found")
		},
		DetectSSHPorts: func(context.Context) []int { return []int{2222} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			joined := name + " " + strings.Join(args, " ")
			switch {
			case joined == "fail2ban-client -t":
				return []byte("OK"), nil
			case joined == "fail2ban-client status sshd":
				statusCalls++
				if statusCalls < 3 {
					return []byte("ERROR Failed to access socket path"), errors.New("exit status 255")
				}
				return []byte("Status for the jail: sshd\n|- Filter\n`- Actions\n   |- Currently banned:\t0\n   `- Banned IP list:\t\n"), nil
			case joined == "fail2ban-client -d":
				// Real Debian 12 multi-set dump format.
				return []byte("['set', 'sshd', 'addaction', 'nftables']\n['multi-set', 'sshd', 'action', 'nftables', [['actionstart', 'nft add table'], ['port', '2222'], ['protocol', 'tcp'], ['name', 'sshd'], ['blocktype', 'drop']]]\n"), nil
			case joined == "fail2ban-client set sshd banip "+constant.Fail2banCanaryIP:
				return []byte("1"), nil
			case joined == "fail2ban-client unban "+constant.Fail2banCanaryIP:
				return []byte("1"), nil
			case joined == "nft list table inet f2b-table":
				nftCalls++
				if nftCalls < 2 {
					return []byte("Error: No such file or directory"), errors.New("exit status 1")
				}
				return []byte("table inet f2b-table {\n\tset addr-set-sshd { type ipv4_addr; elements = { " + constant.Fail2banCanaryIP + " } }\n\tchain f2b-chain {\n\t\ttcp dport { 2222 } ip saddr @addr-set-sshd drop\n\t}\n}"), nil
			default:
				return nil, fmt.Errorf("unexpected cmd: %s", joined)
			}
		},
	}

	res, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{}, deps)
	testkit.AssertNoErr(t, err)
	if !res.Updated || !res.CanaryVerified || statusCalls < 3 || nftCalls < 2 {
		t.Fatalf("expected startup poll & canary success, res=%+v statusCalls=%d nftCalls=%d", res, statusCalls, nftCalls)
	}
	raw, _ := os.ReadFile(dropinPath)
	if !strings.Contains(string(raw), "actionstart_on_demand=false") {
		t.Fatalf("expected actionstart_on_demand=false in dropin:\n%s", raw)
	}
}
