// 文件职责：校验防火墙与 SSH/Fail2ban 路径及金丝雀常量定义符合规则 01 与解耦规范。
package constant_test

import (
	"runtime"
	"testing"

	"singctl/internal/constant"
)

func TestSecurityPathConstants(t *testing.T) {
	t.Parallel()

	if constant.Fail2banCanaryIP != "198.19.254.254" {
		t.Fatalf("Fail2banCanaryIP = %q, want 198.19.254.254", constant.Fail2banCanaryIP)
	}
	if runtime.GOOS == "linux" {
		if constant.FirewallNftablesFile != "/etc/singctl/sec_block.nft" {
			t.Fatalf("FirewallNftablesFile = %q, want /etc/singctl/sec_block.nft", constant.FirewallNftablesFile)
		}
		if constant.SingBoxNftablesFile != "/etc/sing-box/sec_block.nft" {
			t.Fatalf("SingBoxNftablesFile = %q, want legacy /etc/sing-box/sec_block.nft", constant.SingBoxNftablesFile)
		}
		if constant.SSHHardeningConfPath != "/etc/ssh/sshd_config.d/00-singctl-hardening.conf" {
			t.Fatalf("SSHHardeningConfPath = %q", constant.SSHHardeningConfPath)
		}
		if constant.Fail2banJailDropinPath != "/etc/fail2ban/jail.d/99-singctl-sshd.local" {
			t.Fatalf("Fail2banJailDropinPath = %q", constant.Fail2banJailDropinPath)
		}
		if constant.Fail2banSystemdDropinPath != "/etc/systemd/system/fail2ban.service.d/10-singctl-ordering.conf" {
			t.Fatalf("Fail2banSystemdDropinPath = %q", constant.Fail2banSystemdDropinPath)
		}
	}
}
