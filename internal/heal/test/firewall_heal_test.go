// 文件职责：覆盖自愈流水线防火墙/fail2ban 扫描、修复顺序（Firewall->Fail2ban）、升级后新二进制调谐与告警分发测试。
package heal_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/heal"
	"singctl/internal/notify"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func TestHeal_FirewallAndFail2banPipelineAndNotify(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "singctl.yaml")
	testkit.WriteFile0600(t, cfgPath, []byte("server:\n  node_tag: test\nfirewall:\n  mode: standard\n"))

	var order []string
	var emitted []notify.Event
	deps := heal.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return false },
		HasBinary:         func(string) bool { return false },
		ScanStaleServices: func() []string { return nil },
		ServiceMgr:        servicemgr.NewMock(),
		Scan: func(_ context.Context, _, ver string) heal.StatusReport {
			return heal.StatusReport{
				Posture: heal.PostureHealthy,
				Core:    heal.CoreLayerStatus{Healthy: true},
				OS:      heal.OSLayerStatus{Healthy: true},
				Kernel:  heal.KernelLayerStatus{Healthy: true},
				Firewall: &heal.FirewallLayerStatus{
					Enabled: true, Healthy: false, Drifted: true, UnitFailed: true,
				},
			}
		},
		ReconcileFirewall: func(_ context.Context, _ *config.Config, _ bool) (firewall.ReconcileResult, error) {
			order = append(order, "fw-reconcile")
			return firewall.ReconcileResult{Applied: true, RecoveredMissingOrFailed: true}, nil
		},
		SyncFail2ban: func(_ context.Context, _ *config.Config) (firewall.Fail2banSyncResult, error) {
			order = append(order, "f2b-sync")
			return firewall.Fail2banSyncResult{Updated: true, CanaryVerified: true, Backend: "nftables", Ports: []int{2222}}, nil
		},
		NotifyEmit: func(ev notify.Event) {
			emitted = append(emitted, ev)
		},
	}

	res, err := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfgPath, Trigger: "timer"}, deps)
	testkit.AssertNoErr(t, err)
	if !res.Execution.Success {
		t.Fatalf("expected Execution.Success=true, got %+v", res.Execution)
	}
	if !slices.Equal(order, []string{"fw-reconcile", "f2b-sync"}) {
		t.Fatalf("pipeline order = %v, want [fw-reconcile f2b-sync]", order)
	}
	if len(emitted) < 2 || !emitted[0].Resolved || emitted[0].Severity != notify.SeverityWarn {
		t.Fatalf("expected resolved warn notify events for repaired firewall/fail2ban, got %+v", emitted)
	}

	// Failure in ReconcileFirewall must mark execution failed and emit critical alert.
	emitted = nil
	failDeps := deps
	failDeps.ReconcileFirewall = func(context.Context, *config.Config, bool) (firewall.ReconcileResult, error) {
		return firewall.ReconcileResult{}, errors.New("nft apply failed")
	}
	resFail, err := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfgPath, Trigger: "timer"}, failDeps)
	testkit.AssertNoErr(t, err)
	if resFail.Execution.Success {
		t.Fatal("expected Execution.Success=false when ReconcileFirewall fails")
	}
	if len(emitted) == 0 || emitted[0].Severity != notify.SeverityCritical || emitted[0].Resolved {
		t.Fatalf("expected critical alert on firewall heal failure, got %+v", emitted)
	}
}

func TestHeal_MapFail2banServerProcessUnit(t *testing.T) {
	t.Parallel()
	if got := heal.MapProcessToServiceUnit("999999", "fail2ban-server"); got != "fail2ban" {
		t.Fatalf("MapProcessToServiceUnit(fail2ban-server) = %q, want fail2ban", got)
	}
	_ = os.DevNull
}
