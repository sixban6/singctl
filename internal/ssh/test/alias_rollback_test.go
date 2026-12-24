// 文件职责：覆盖 Bug 6 别名模式 ProxyCommand/WSS 端口锁定、全量配置快照回滚、sshd -T 门禁、死人开关保险丝与下游联动测试。
package ssh_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/ssh"
	"singctl/internal/testkit"
)

func TestResolveEffectiveHardenTargetPort_AliasWSSNoFallback22(t *testing.T) {
	t.Parallel()

	// Alias mode without explicit target_port, where local `ssh -G` defaulted to 22
	// because ~/.ssh/config used `ProxyCommand wstunnel ... -L stdio://127.0.0.1:2222`
	// while remote sshd is actually listening on 2222.
	h := &ssh.Host{
		Name:                  "wss-node",
		Alias:                 "wss-node",
		IsAliasMode:           true,
		CurrentPort:           22,
		TargetPort:            22,
		HasExplicitTargetPort: false,
		ProxyCommand:          "wstunnel client -L stdio://127.0.0.1:2222 wss://node.example.com",
	}
	remote := &ssh.RemoteSshdInfo{Ports: []int{2222}, PubkeyAuth: true}
	got, curPorts, err := ssh.ResolveEffectiveHardenTargetPort(h, 0, remote)
	testkit.AssertNoErr(t, err)
	if got != 2222 {
		t.Fatalf("ResolveEffectiveHardenTargetPort = %d, want 2222 (must never fall back to 22)", got)
	}
	if !slices.Equal(curPorts, []int{2222}) {
		t.Fatalf("curPorts = %v, want [2222]", curPorts)
	}

	// Explicit -p override in alias mode must honor overridePort while preserving remote current ports.
	gotOverride, _, err := ssh.ResolveEffectiveHardenTargetPort(h, 2223, remote)
	testkit.AssertNoErr(t, err)
	if gotOverride != 2223 {
		t.Fatalf("override target = %d, want 2223", gotOverride)
	}

	// ProxyCommand port helper extracts 2222 from wstunnel stdio tunnel.
	if p := ssh.ExtractProxyCommandPort(h.ProxyCommand); p != 2222 {
		t.Fatalf("ExtractProxyCommandPort = %d, want 2222", p)
	}
}

func TestSshdHarden_ScriptPrependIncludeAndPostVerifyGate(t *testing.T) {
	t.Parallel()

	prepScript := ssh.BuildPrepareSshdConfigScript("/tmp/snap-test")
	if shBin, err := exec.LookPath("sh"); err == nil {
		p := filepath.Join(t.TempDir(), "prep.sh")
		testkit.WriteFile0600(t, p, []byte(prepScript))
		if out, err := exec.CommandContext(t.Context(), shBin, "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("sh -n prep.sh failed: %v (%s)", err, out)
		}
	}
	for _, want := range []string{
		"SNAP_DIR=",
		"cp -a /etc/ssh/sshd_config",
		"cp -a /etc/ssh/sshd_config.d",
		"Include /etc/ssh/sshd_config.d/*.conf",
		"ssh.socket",
		"I;", // case-insensitive sed
	} {
		if !strings.Contains(prepScript, want) {
			t.Fatalf("prepare script missing %q:\n%s", want, prepScript)
		}
	}

	// Write+Verify failure when sshd -T omits expected Port 2222 must trigger snapshot restore BEFORE reload.
	execFail := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			if strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T") {
				return "port 22\npubkeyauthentication yes\n", nil
			}
			return "", nil
		},
	}
	harden := ssh.NewSshdHarden(execFail)
	if err := harden.FinalizeHardening(2222, true); err == nil {
		t.Fatal("expected FinalizeHardening to fail when sshd -T lacks Port 2222")
	}
	joined := strings.Join(execFail.cmds, "\n")
	if !strings.Contains(joined, "restore_sshd_snapshot") {
		t.Fatalf("expected snapshot restore helper in failed writeConfAndReload:\n%s", joined)
	}

	// Successful FinalizeHardening emits hardened baseline directives + downstream sync.
	execOK := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			if strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T") {
				return "port 2222\npasswordauthentication no\npubkeyauthentication yes\n", nil
			}
			return "", nil
		},
	}
	hardenOK := ssh.NewSshdHarden(execOK)
	testkit.AssertNoErr(t, hardenOK.FinalizeHardening(2222, true))
	var confWrite string
	for _, c := range execOK.cmds {
		if strings.Contains(c, ssh.HardeningConfPath) && strings.Contains(c, "PermitRootLogin") {
			confWrite = c
		}
	}
	for _, directive := range []string{
		"Port 2222",
		"PubkeyAuthentication yes",
		"PermitRootLogin prohibit-password",
		"MaxAuthTries 3",
		"X11Forwarding no",
		"ClientAliveInterval 60",
		"LoginGraceTime 30",
		"MaxStartups 10:30:60",
		"LogLevel VERBOSE",
		"AuthenticationMethods publickey",
		"PasswordAuthentication no",
	} {
		if !strings.Contains(confWrite, directive) {
			t.Fatalf("hardened conf missing %q:\n%s", directive, confWrite)
		}
	}

	// Dual-port transition MUST NOT include AuthenticationMethods publickey!
	execDual := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			if strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T") {
				return "port 22\nport 2222\npubkeyauthentication yes\n", nil
			}
			return "", nil
		},
	}
	testkit.AssertNoErr(t, ssh.NewSshdHarden(execDual).EnableDualPort(22, 2222))
	for _, c := range execDual.cmds {
		if strings.Contains(c, ssh.HardeningConfPath) && strings.Contains(c, "AuthenticationMethods") {
			t.Fatalf("dual-port transition MUST NOT contain AuthenticationMethods:\n%s", c)
		}
	}

	// FinalizeHardening with disablePassword=false must omit AuthenticationMethods publickey.
	execKeepPw := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			if strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T") {
				return "port 2222\npubkeyauthentication yes\n", nil
			}
			return "", nil
		},
	}
	testkit.AssertNoErr(t, ssh.NewSshdHarden(execKeepPw).FinalizeHardening(2222, false))
	for _, c := range execKeepPw.cmds {
		if strings.Contains(c, ssh.HardeningConfPath) && strings.Contains(c, "AuthenticationMethods") {
			t.Fatalf("disablePassword=false must omit AuthenticationMethods:\n%s", c)
		}
	}

	// Downstream fail2ban fallback snippet must include hardened directives & dbpurgeage.
	dsScript := ssh.BuildDownstreamSyncScript(2222)
	for _, want := range []string{"mode = aggressive", "findtime = 6h", "maxretry = 5", "bantime = 24h", "dbpurgeage = 35d", "99-singctl-db.local"} {
		if !strings.Contains(dsScript, want) {
			t.Fatalf("BuildDownstreamSyncScript fallback missing %q:\n%s", want, dsScript)
		}
	}

	// Static check ssh_finalize.sh and deploy_common.sh baseline consistency.
	finRaw, err := os.ReadFile(filepath.Join("..", "..", "fleet", "scripts", "ssh_finalize.sh"))
	testkit.AssertNoErr(t, err)
	for _, want := range []string{"AuthenticationMethods publickey", "LoginGraceTime 30", "MaxStartups 10:30:60", "LogLevel VERBOSE"} {
		if !strings.Contains(string(finRaw), want) {
			t.Fatalf("ssh_finalize.sh missing %q", want)
		}
	}
	dcRaw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "scripts", "deploy_common.sh"))
	testkit.AssertNoErr(t, err)
	dcStr := string(dcRaw)
	if got := strings.Count(dcStr, "LoginGraceTime 30"); got != 6 {
		t.Fatalf("deploy_common.sh LoginGraceTime 30 count = %d, want 6 (all 3 branches x debian/rhel)", got)
	}
	if got := strings.Count(dcStr, "MaxStartups 10:30:60"); got != 6 {
		t.Fatalf("deploy_common.sh MaxStartups 10:30:60 count = %d, want 6", got)
	}
	if got := strings.Count(dcStr, "LogLevel VERBOSE"); got != 6 {
		t.Fatalf("deploy_common.sh LogLevel VERBOSE count = %d, want 6", got)
	}
	// AuthenticationMethods publickey ONLY in the 4 final single-port branches, NEVER in the 2 dual-port branches.
	if got := strings.Count(dcStr, "AuthenticationMethods publickey"); got != 4 {
		t.Fatalf("deploy_common.sh AuthenticationMethods publickey count = %d, want 4 (final single-port branches only)", got)
	}
	for seg := range strings.SplitSeq(dcStr, "Adopting dual-port transition") {
		if strings.Contains(seg, "Port 22\nPort ${SSH_PORT}") {
			block, _, _ := strings.Cut(seg, "EOF")
			if strings.Contains(block, "AuthenticationMethods") {
				t.Fatalf("deploy_common.sh dual-port transition block MUST NOT contain AuthenticationMethods:\n%s", block)
			}
		}
	}
}

func TestRunHarden_AliasModeDeadManRollbackAndDownstreamSync(t *testing.T) {
	t.Parallel()

	// Case 1: Alias mode post-verify fails -> dead-man fuse armed, NOT disarmed, StatusWarning returned.
	exec1 := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			if strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T") {
				return "port 2222\npubkeyauthentication yes\n", nil
			}
			return "", nil
		},
	}
	probeCalls := 0
	rFail := ssh.NewRunnerWithDeps(ssh.RunnerDeps{
		CreateExecutor: func(*ssh.Host, int, bool) (ssh.Executor, error) { return exec1, nil },
		ProbeKey: func(_ *ssh.Host, _ int, _ time.Duration) (bool, error) {
			probeCalls++
			return probeCalls == 1, nil // pre-check passes, post-verify fails!
		},
	})
	h1 := &ssh.Host{
		Name:                  "wss-fail",
		Alias:                 "wss-fail",
		IsAliasMode:           true,
		CurrentPort:           22,
		TargetPort:            22,
		HasExplicitTargetPort: false,
		ProxyCommand:          "wstunnel client -L stdio://127.0.0.1:2222 wss://node.example.com",
		DisablePasswordAuth:   true,
		ManageFirewall:        true,
		Timeout:               time.Second,
	}
	res1 := rFail.RunHarden([]*ssh.Host{h1}, 1, 0, true, true)
	if len(res1) != 1 || res1[0].Status != ssh.StatusWarning {
		t.Fatalf("expected StatusWarning on post-verify failure, got %+v", res1)
	}
	cmds1 := strings.Join(exec1.cmds, "\n")
	if !strings.Contains(cmds1, "Port 2222") {
		t.Fatalf("expected alias mode to harden Port 2222 instead of 22:\n%s", cmds1)
	}
	if !strings.Contains(cmds1, "COMMIT_MARKER") {
		t.Fatalf("expected dead-man rollback fuse armed:\n%s", cmds1)
	}
	if strings.Contains(cmds1, "DISARM_DEADMAN_OK") {
		t.Fatalf("dead-man fuse must NOT be disarmed when post-verify fails:\n%s", cmds1)
	}

	// Case 2: Alias mode succeeds -> dead-man disarmed + downstream sync invoked.
	exec2 := &recordingExecutor{
		handler: func(cmd string) (string, error) {
			if strings.Contains(cmd, "sshd") && strings.Contains(cmd, "-T") {
				return "port 2222\npasswordauthentication no\npubkeyauthentication yes\n", nil
			}
			return "", nil
		},
	}
	rOK := ssh.NewRunnerWithDeps(ssh.RunnerDeps{
		CreateExecutor: func(*ssh.Host, int, bool) (ssh.Executor, error) { return exec2, nil },
		ProbeKey:       func(*ssh.Host, int, time.Duration) (bool, error) { return true, nil },
	})
	h2 := *h1
	res2 := rOK.RunHarden([]*ssh.Host{&h2}, 1, 0, true, true)
	if len(res2) != 1 || res2[0].Status != ssh.StatusSuccess || res2[0].FinalPort != 2222 {
		t.Fatalf("expected StatusSuccess FinalPort=2222, got %+v", res2[0])
	}
	cmds2 := strings.Join(exec2.cmds, "\n")
	for _, want := range []string{"DISARM_DEADMAN_OK", "wstunnel.service", "fw reconcile", "fw sync-f2b"} {
		if !strings.Contains(cmds2, want) {
			t.Fatalf("expected %q in alias mode success commands:\n%s", want, cmds2)
		}
	}
}
