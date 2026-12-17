// 文件职责：覆盖 UninstallSingbox 定向清理不误删防火墙文件、deploy_common.sh 防覆盖 /etc/nftables.conf 与 fail2ban 自动安装测试。
package deploy_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/testkit"
)

func TestUninstallSingboxDir_PreservesNonSingboxFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	testkit.WriteFile0600(t, filepath.Join(dir, "config.json"), []byte("{}"))
	testkit.WriteFile0600(t, filepath.Join(dir, "cache.db"), []byte("db"))
	testkit.WriteFile0600(t, filepath.Join(dir, ".telemetry_secret"), []byte("sec"))
	testkit.WriteFile0600(t, filepath.Join(dir, "sec_block.nft"), []byte("# keep me"))
	_ = os.MkdirAll(filepath.Join(dir, "rule_sets"), 0755)
	testkit.WriteFile0600(t, filepath.Join(dir, "rule_sets", "a.srs"), []byte("srs"))

	testkit.AssertNoErr(t, deploy.CleanupSingboxArtifacts(dir))

	for _, gone := range []string{"config.json", "cache.db", ".telemetry_secret", "rule_sets"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s should be removed, err=%v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "sec_block.nft")); err != nil {
		t.Fatalf("sibling sec_block.nft must be preserved: %v", err)
	}

	// When directory contains only sing-box artifacts, directory itself can be removed cleanly.
	emptyDir := t.TempDir()
	testkit.WriteFile0600(t, filepath.Join(emptyDir, "config.json"), []byte("{}"))
	testkit.AssertNoErr(t, deploy.CleanupSingboxArtifacts(emptyDir))
	if _, err := os.Stat(emptyDir); !os.IsNotExist(err) {
		t.Fatalf("empty sing-box dir should be removed, err=%v", err)
	}
}

func TestDeployCommonScript_NftablesSafePersistAndFail2banInstall(t *testing.T) {
	t.Parallel()

	p := filepath.Join("..", "scripts", "deploy_common.sh")
	if bash, err := exec.LookPath("bash"); err == nil {
		if out, err := exec.CommandContext(t.Context(), bash, "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("bash -n deploy_common.sh failed: %v\n%s", err, string(out))
		}
	}
	raw, err := os.ReadFile(p)
	testkit.AssertNoErr(t, err)
	dc := string(raw)

	if strings.Contains(dc, "nft list ruleset > /etc/nftables.conf") {
		t.Fatal("deploy_common.sh must NOT dump whole ruleset into /etc/nftables.conf")
	}
	for _, want := range []string{
		"/etc/nftables.d/10-singctl-ports.nft",
		`include "/etc/nftables.d/*.nft"`,
		"install_fail2ban",
		"python3-systemd",
		"ssh.socket",
		"restore_sshd_snapshot",
		"-T",
	} {
		if !strings.Contains(dc, want) {
			t.Fatalf("deploy_common.sh missing %q", want)
		}
	}
}

func TestDeployCommonWithDeps_TriggersFirewallAndFail2banSync(t *testing.T) {
	t.Parallel()

	var calls []string
	cfg := &config.Config{Server: config.ServerConfig{WebTerminal: config.WebTerminalConfig{SSHPort: 2222}}}
	err := deploy.DeployCommonWithDeps(cfg, nil, deploy.CommonDeployDeps{
		RunScript: func(_ string, env []string) error {
			calls = append(calls, "script:"+strings.Join(env, ","))
			return nil
		},
		ReconcileFirewall: func(_ context.Context, _ *config.Config) error {
			calls = append(calls, "reconcile")
			return nil
		},
		SyncFail2ban: func(_ context.Context, _ *config.Config) error {
			calls = append(calls, "sync-f2b")
			return nil
		},
	})
	testkit.AssertNoErr(t, err)
	if len(calls) != 3 || !strings.HasPrefix(calls[0], "script:") || calls[1] != "reconcile" || calls[2] != "sync-f2b" {
		t.Fatalf("unexpected call sequence: %v", calls)
	}
}
