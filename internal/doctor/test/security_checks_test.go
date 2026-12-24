//go:build !lite

// 文件职责：覆盖 doctor 服务端防火墙健康/模板漂移与 SSH/fail2ban 端口/内核链路诊断检查测试。
package doctor_test

import (
	"context"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/doctor"
	"singctl/internal/firewall"
	"singctl/internal/testkit"
)

func TestDoctor_ServerFirewallAndFail2banChecks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	cfg := &config.Config{
		Server: config.ServerConfig{
			NodeTag:     "edge",
			WebTerminal: config.WebTerminalConfig{SSHPort: 2222},
		},
		Firewall: config.FirewallConfig{Mode: "standard"},
	}

	// 1. Missing rule file + failed systemd unit -> fail (-20), fail2ban port mismatch -> fail (-20)
	badDeps := doctor.DefaultDeps()
	badDeps.GOOS = "linux"
	badDeps.InspectFirewall = func(context.Context) firewall.QuickStatus {
		return firewall.QuickStatus{
			Supported: true, Enabled: true, KernelActive: false, AutostartEnabled: true,
			RuleFileExists: false, UnitFailed: true, UnitState: "failed",
			Backend: firewall.BackendNFTables, ExpectedTemplateVersion: 2, Drifted: true,
		}
	}
	badDeps.InspectFail2ban = func(context.Context) firewall.Fail2banStatus {
		return firewall.Fail2banStatus{
			Supported: true, Installed: true, ServiceActive: true, JailActive: true,
			Backend: "iptables", ConfiguredPort: "22", EffectivePorts: []int{2222},
			KernelVerified: false, Drifted: true, DriftReason: "sshd jail port 22 != [2222]",
		}
	}
	badDeps.DetectSSHPorts = func(context.Context, *config.Config) []int { return []int{2222} }

	fwItems := doctor.CheckServerFirewallItemsForTest(ctx, cfg, badDeps)
	if len(fwItems) == 0 || fwItems[0].Status != "fail" {
		t.Fatalf("expected fail for Host-B broken firewall, got %+v", fwItems)
	}
	f2bItems := doctor.CheckServerSSHFail2banItemsForTest(ctx, cfg, badDeps)
	if len(f2bItems) == 0 || f2bItems[0].Status != "fail" {
		t.Fatalf("expected fail for Bug 1 fail2ban port mismatch, got %+v", f2bItems)
	}

	// 2. Host-A v2 template drift -> warn (expects v3 + daily limit)
	driftDeps := badDeps
	driftDeps.InspectFirewall = func(context.Context) firewall.QuickStatus {
		return firewall.QuickStatus{
			Supported: true, Enabled: true, KernelActive: true, AutostartEnabled: true,
			RuleFileExists: true, LegacyPathExists: true, TemplateVersion: 2, ExpectedTemplateVersion: 3,
			TemplateDrifted: true, Drifted: true, SSHRateLimitActive: true, SSHDailyLimitActive: false, Backend: firewall.BackendNFTables,
		}
	}
	driftItems := doctor.CheckServerFirewallItemsForTest(ctx, cfg, driftDeps)
	if len(driftItems) == 0 || driftItems[0].Status != "warn" {
		t.Fatalf("expected warn for v2 drifted firewall, got %+v", driftItems)
	}

	// 3. Weak fail2ban policy (defaults: normal / 10m / no recidive) -> warn
	weakF2BDeps := badDeps
	weakF2BDeps.InspectFail2ban = func(context.Context) firewall.Fail2banStatus {
		return firewall.Fail2banStatus{
			Supported: true, Installed: true, ServiceActive: true, JailActive: true,
			Backend: "nftables", ConfiguredPort: "2222", EffectivePorts: []int{2222},
			KernelVerified: true, Mode: "normal", FindTime: "10m", MaxRetry: 5, BanTime: "10m",
			RecidiveActive: false, DBPurgeAge: "1d", WeakPolicy: true,
		}
	}
	weakF2B := doctor.CheckServerSSHFail2banItemsForTest(ctx, cfg, weakF2BDeps)
	if len(weakF2B) == 0 || weakF2B[0].Status != "warn" {
		t.Fatalf("expected warn for weak fail2ban policy, got %+v", weakF2B)
	}

	// 4. Healthy v3 + fail2ban hardened policy kernel verified -> ok
	okDeps := badDeps
	okDeps.InspectFirewall = func(context.Context) firewall.QuickStatus {
		return firewall.QuickStatus{
			Supported: true, Enabled: true, KernelActive: true, AutostartEnabled: true,
			RuleFileExists: true, TemplateVersion: 3, ExpectedTemplateVersion: 3,
			SSHRateLimitActive: true, SSHDailyLimitActive: true, Backend: firewall.BackendNFTables,
		}
	}
	okDeps.InspectFail2ban = func(context.Context) firewall.Fail2banStatus {
		return firewall.Fail2banStatus{
			Supported: true, Installed: true, ServiceActive: true, JailActive: true,
			Backend: "nftables", ConfiguredPort: "2222", EffectivePorts: []int{2222},
			KernelVerified: true, Mode: "aggressive", FindTime: "6h", MaxRetry: 5, BanTime: "24h",
			IncrementEnabled: true, RecidiveActive: true, DBPurgeAge: "35d",
		}
	}
	okFW := doctor.CheckServerFirewallItemsForTest(ctx, cfg, okDeps)
	okF2B := doctor.CheckServerSSHFail2banItemsForTest(ctx, cfg, okDeps)
	if len(okFW) == 0 || okFW[0].Status != "ok" || !strings.Contains(okFW[0].Summary, "v3") {
		t.Fatalf("expected ok v3 firewall item, got %+v", okFW)
	}
	if len(okF2B) == 0 || okF2B[0].Status != "ok" || !strings.Contains(okF2B[0].Summary, "aggressive") || !strings.Contains(okF2B[0].Summary, "35d") {
		t.Fatalf("expected ok hardened fail2ban item, got %+v", okF2B)
	}
	_ = testkit.AssertNoErr
}
