// 文件职责：验证 Web 终端对加固 drop-in、SSH_CONNECTION 环境变量与主 sshd_config 的 SSH 端口优先级识别。
package terminal_test

import (
	"path/filepath"
	"testing"

	"singctl/internal/config"
	"singctl/internal/terminal"
	"singctl/internal/testkit"
)

func TestWebTerminal_SSHPortDetectionAndResolution(t *testing.T) {
	t1 := t.TempDir()
	testkit.WriteFile0600(t, filepath.Join(t1, "00-singctl-hardening.conf"), []byte("# Port 9999\nPort 22\nPort 2222 # hardened\n"))
	main1 := filepath.Join(t1, "sshd_config")
	testkit.WriteFile0600(t, main1, []byte("Port 22\n"))
	if got := terminal.DetectSSHPortFrom("", filepath.Join(t1, "*.conf"), main1); got != 2222 {
		t.Fatalf("drop-in priority: %d want 2222", got)
	}

	t2 := t.TempDir()
	testkit.WriteFile0600(t, filepath.Join(t2, "10-default.conf"), []byte("Port 22\n"))
	if got := terminal.DetectSSHPortFrom("192.0.2.10 54321 198.51.100.1 2222", filepath.Join(t2, "*.conf"), ""); got != 2222 {
		t.Fatalf("SSH_CONNECTION fallback: %d want 2222", got)
	}

	t3 := t.TempDir()
	main3 := filepath.Join(t3, "sshd_config")
	testkit.WriteFile0600(t, main3, []byte("#Port 22\nPort 2022\n"))
	if got := terminal.DetectSSHPortFrom("", filepath.Join(t3, "*.conf"), main3); got != 2022 {
		t.Fatalf("main sshd_config: %d want 2022", got)
	}
	if got := terminal.DetectSSHPortFrom("", filepath.Join(t3, "none/*.conf"), filepath.Join(t3, "missing")); got != 22 {
		t.Fatalf("default 22: %d", got)
	}

	if terminal.ResolveWebTerminalSSHPort(&config.Config{Server: config.ServerConfig{WebTerminal: config.WebTerminalConfig{SSHPort: 2222}}}, func() int { return 22 }) != 2222 ||
		terminal.ResolveWebTerminalSSHPort(&config.Config{}, func() int { return 2200 }) != 2200 ||
		terminal.ResolveWebTerminalSSHPort(nil, func() int { return 0 }) != 22 {
		t.Fatal("ResolveWebTerminalSSHPort mismatch")
	}
}
