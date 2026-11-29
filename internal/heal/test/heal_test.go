// 文件职责：全覆盖测试核心组件金丝雀升级与秒级回滚、自愈流水线、APT/DNF/内核解析器及并发状态 0600 落盘。
package heal_test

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

	"singctl/internal/config"
	"singctl/internal/heal"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func TestCoreHealer_CanaryUpgradeAndRollback(t *testing.T) {
	ctx := t.Context()

	t.Run("upgrade_success_cleans_backup", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "sing-box")
		_ = os.WriteFile(bin, []byte("old-v1"), 0755)
		mgr := servicemgr.NewMock()
		_ = mgr.Start(ctx, "sing-box")
		h := heal.NewCoreHealer(heal.CoreHealerDeps{
			ServiceMgr: mgr, LocateBinaryFn: func([]string, string) string { return bin },
			UpgradeCompFn: func(id string, _ *config.Config) (bool, string, error) {
				if _, err := os.Stat(bin + ".heal.bak"); err != nil || id != "singbox" {
					return false, "", errors.New("missing backup or bad id")
				}
				return true, "1.14.9", os.WriteFile(bin, []byte("new-v2"), 0755)
			},
			ProbeOverride: map[string]heal.BinaryHealthProbe{"singbox": func(context.Context, *heal.CoreHealer, string, bool) error { return nil }},
		})
		act := h.HealComponent(ctx, &config.Config{}, "", heal.ComponentCheck{Name: "singbox", CurrentVersion: "1.14.8", LatestVersion: "1.14.9", Installed: true, HasUpdate: true}, false)
		if got, _ := os.ReadFile(bin); !act.Success || !act.Updated || act.RolledBack || string(got) != "new-v2" {
			t.Fatalf("upgrade failed: act=%+v bin=%q", act, string(got))
		}
		if _, err := os.Stat(bin + ".heal.bak"); !os.IsNotExist(err) {
			t.Fatalf("backup not cleaned: %v", err)
		}
	})

	t.Run("upgrade_error_restores_and_restarts", func(t *testing.T) {
		for _, tc := range []struct{ name, unit string }{{"singbox", "sing-box"}, {"caddy", "caddy"}, {"warp", "wireproxy"}} {
			t.Run(tc.name, func(t *testing.T) {
				bin := filepath.Join(t.TempDir(), tc.unit)
				_ = os.WriteFile(bin, []byte("stable-v1"), 0755)
				mgr := servicemgr.NewMock()
				_ = mgr.Start(ctx, tc.unit)
				h := heal.NewCoreHealer(heal.CoreHealerDeps{
					ServiceMgr: mgr, LocateBinaryFn: func([]string, string) string { return bin },
					UpgradeCompFn: func(string, *config.Config) (bool, string, error) {
						_ = os.WriteFile(bin, []byte("broken"), 0755)
						return false, "", errors.New("checksum mismatch")
					},
				})
				act := h.HealComponent(ctx, &config.Config{}, "", heal.ComponentCheck{Name: tc.name, CurrentVersion: "1.0.0", LatestVersion: "1.0.1"}, false)
				if got, _ := os.ReadFile(bin); act.Success || !act.RolledBack || string(got) != "stable-v1" || !slices.Contains(mgr.Calls(), "restart "+tc.unit) {
					t.Fatalf("rollback failed: act=%+v bin=%q calls=%v", act, string(got), mgr.Calls())
				}
			})
		}
	})

	t.Run("probe_failure_and_missing_binary", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "caddy")
		_ = os.WriteFile(bin, []byte("caddy-v1"), 0755)
		mgr := servicemgr.NewMock()
		_ = mgr.Start(ctx, "caddy")
		h := heal.NewCoreHealer(heal.CoreHealerDeps{
			ServiceMgr: mgr, LocateBinaryFn: func([]string, string) string { return bin },
			UpgradeCompFn: func(string, *config.Config) (bool, string, error) { return true, "2.9.0", os.WriteFile(bin, []byte("caddy-v2"), 0755) },
			ProbeOverride: map[string]heal.BinaryHealthProbe{"caddy": func(context.Context, *heal.CoreHealer, string, bool) error { return errors.New("bad cfg") }},
		})
		act := h.HealComponent(ctx, &config.Config{}, "", heal.ComponentCheck{Name: "caddy", CurrentVersion: "2.8.0", LatestVersion: "2.9.0"}, false)
		if got, _ := os.ReadFile(bin); act.Success || !act.RolledBack || string(got) != "caddy-v1" || !slices.Contains(mgr.Calls(), "restart caddy") {
			t.Fatalf("probe rollback failed: act=%+v bin=%q calls=%v", act, string(got), mgr.Calls())
		}

		hMiss := heal.NewCoreHealer(heal.CoreHealerDeps{
			ServiceMgr: servicemgr.NewMock(), LocateBinaryFn: func([]string, string) string { return "" },
			UpgradeCompFn: func(string, *config.Config) (bool, string, error) { return false, "", errors.New("timeout") },
		})
		if act := hMiss.HealComponent(ctx, &config.Config{}, "", heal.ComponentCheck{Name: "singbox"}, false); act.Success || act.RolledBack {
			t.Fatalf("missing binary must not rollback: %+v", act)
		}
	})

	t.Run("singctl_self_upgrade_and_race", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "singctl")
		_ = os.WriteFile(exe, []byte("singctl-v1"), 0755)
		mgr := servicemgr.NewMock()
		_ = mgr.Start(ctx, "singctl-sub")
		var webRestarted, gotAsync bool
		var upErr error
		h := heal.NewCoreHealer(heal.CoreHealerDeps{
			ServiceMgr: mgr, ResolveSelfExeFn: func() (string, error) { return exe, nil },
			SelfUpgradeFn: func(_, _, _ string) error {
				if upErr != nil {
					_ = os.WriteFile(exe, []byte("corrupt"), 0755)
					return upErr
				}
				return os.WriteFile(exe, []byte("singctl-v2"), 0755)
			},
			RestartWebFn: func(a bool) { webRestarted, gotAsync = true, a },
		})
		act := h.HealComponent(ctx, &config.Config{}, filepath.Join(dir, "singctl.yaml"), heal.ComponentCheck{Name: "singctl", CurrentVersion: "1.14.157", LatestVersion: "1.14.158"}, true)
		if !act.Success || !act.Updated || !webRestarted || !gotAsync || !slices.Contains(mgr.Calls(), "restart singctl-sub") {
			t.Fatalf("self upgrade: act=%+v web=%v async=%v calls=%v", act, webRestarted, gotAsync, mgr.Calls())
		}
		upErr = errors.New("sha256 mismatch")
		fail := h.HealComponent(ctx, &config.Config{}, "", heal.ComponentCheck{Name: "singctl", CurrentVersion: "1.14.158"}, false)
		if got, _ := os.ReadFile(exe); fail.Success || string(got) != "singctl-v2" {
			t.Fatalf("self rollback: fail=%+v bin=%q", fail, string(got))
		}

		hUnk := heal.NewCoreHealer(heal.CoreHealerDeps{ServiceMgr: servicemgr.NewMock()})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if a := hUnk.HealComponent(ctx, nil, "", heal.ComponentCheck{Name: "unknown-svc"}, false); !a.Success || a.Updated || a.Message != "无需变更" {
					t.Errorf("unknown component: %+v", a)
				}
			})
		}
		wg.Wait()
	})
}

func TestRunWithDeps_Pipeline(t *testing.T) {
	ctx := t.Context()
	t.Run("check_only", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "singctl.yaml")
		scans := 0
		res, err := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfg, CurrentSingctlVer: "1.14.0", CheckOnly: true, Trigger: "timer"}, heal.Deps{
			Scan: func(_ context.Context, p, v string) heal.StatusReport {
				scans++
				return heal.StatusReport{CheckedAt: "2026-11-22T04:00:00Z", Posture: heal.PostureRebootRequired, Kernel: heal.KernelLayerStatus{RebootRequired: p == cfg && v == "1.14.0"}}
			},
		})
		if err != nil || scans != 1 || !res.Execution.Success || !res.Execution.RebootRequired || res.Execution.Trigger != "timer" {
			t.Fatalf("CheckOnly: err=%v res=%+v", err, res)
		}
	})

	t.Run("apt_pipeline_and_async_web_restart", func(t *testing.T) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "sing-box")
		_ = os.WriteFile(bin, []byte("sb-v1"), 0755)
		mgr := servicemgr.NewMock()
		_ = mgr.Start(ctx, "sing-box")
		var webAsync, rebooted bool
		pass := 0
		ch := heal.NewCoreHealer(heal.CoreHealerDeps{
			ServiceMgr: mgr, LocateBinaryFn: func([]string, string) string { return bin },
			UpgradeCompFn: func(string, *config.Config) (bool, string, error) { return true, "1.14.10", os.WriteFile(bin, []byte("sb-v2"), 0755) },
			ProbeOverride: map[string]heal.BinaryHealthProbe{"singbox": func(context.Context, *heal.CoreHealer, string, bool) error { return nil }},
		})
		res, err := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: filepath.Join(dir, "singctl.yaml"), CurrentSingctlVer: "1.14.9", AllowReboot: true, AsyncWebRestart: true, Trigger: "manual"}, heal.Deps{
			GOOS: "linux", IsOpenWrt: func() bool { return false }, ServiceMgr: mgr, CoreHealer: ch, LoadConfig: func(string) (*config.Config, error) { return &config.Config{}, nil },
			Scan: func(context.Context, string, string) heal.StatusReport {
				pass++
				if pass == 1 {
					return heal.StatusReport{Core: heal.CoreLayerStatus{Components: []heal.ComponentCheck{{Name: "singbox", CurrentVersion: "1.14.9", LatestVersion: "1.14.10", Installed: true, HasUpdate: true}}}}
				}
				return heal.StatusReport{Core: heal.CoreLayerStatus{Healthy: true}, OS: heal.OSLayerStatus{StaleServices: []string{"singctl-ui"}}, Kernel: heal.KernelLayerStatus{InstalledKernel: "6.1.0-27-amd64", RebootRequired: true}}
			},
			SyncHysteria2Cert: func(*config.Config) (bool, string, error) { return true, "cert synced", nil },
			SyncWarpConfig:    func() (bool, string, error) { return true, "warp ok", nil },
			HasBinary:         func(n string) bool { return n == "apt-get" },
			RunCmd: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
				if name == "apt-get" && slices.Contains(args, "-s") {
					return []byte("Inst libssl3 [3.0.11] (3.0.13 Debian-Security:12/stable-security [amd64])\n"), nil
				}
				return []byte("ok"), nil
			},
			ScanStaleServices: func() []string { return []string{"sshd", "caddy", "singctl-ui", "cron"} },
			VerifySSHD:        func() bool { return true },
			RestartWebDaemon:  func(a bool) { webAsync = a },
			TriggerReboot:     func() { rebooted = true },
		})
		if err != nil || !res.Execution.Success || !rebooted || !webAsync || len(res.Status.OS.StaleServices) != 0 || !res.Status.OS.Healthy || !strings.Contains(res.Execution.Summary, "平滑重启") {
			t.Fatalf("APT pipeline: err=%v res=%+v reboot=%v webAsync=%v", err, res, rebooted, webAsync)
		}
		var targets []string
		for _, a := range res.Execution.Actions {
			targets = append(targets, a.Target)
		}
		for _, want := range []string{"singbox", "hysteria2-cert", "warp-tunnel", "apt-security", "stale-libs", "kernel-reboot"} {
			if !slices.Contains(targets, want) {
				t.Fatalf("missing target %q in %v", want, targets)
			}
		}
	})

	t.Run("openwrt_guard_dnf_error_and_concurrent_reject", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "singctl.yaml")
		owRes, err := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfg}, heal.Deps{
			GOOS: "linux", IsOpenWrt: func() bool { return true },
			Scan:              func(context.Context, string, string) heal.StatusReport { return heal.StatusReport{Core: heal.CoreLayerStatus{Healthy: true}, OS: heal.OSLayerStatus{Healthy: true}, Kernel: heal.KernelLayerStatus{Healthy: true}} },
			SyncHysteria2Cert: func(*config.Config) (bool, string, error) { return false, "", nil },
			SyncWarpConfig:    func() (bool, string, error) { return false, "", nil },
		})
		if err != nil || !owRes.Execution.Success || len(owRes.Execution.Actions) != 1 || owRes.Execution.Actions[0].Target != "openwrt-guard" {
			t.Fatalf("openwrt guard: %+v err=%v", owRes.Execution, err)
		}

		bin := filepath.Join(t.TempDir(), "caddy")
		_ = os.WriteFile(bin, []byte("caddy-v1"), 0755)
		rbRes, err := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfg}, heal.Deps{
			GOOS: "linux", IsOpenWrt: func() bool { return false },
			CoreHealer: heal.NewCoreHealer(heal.CoreHealerDeps{ServiceMgr: servicemgr.NewMock(), LocateBinaryFn: func([]string, string) string { return bin }, UpgradeCompFn: func(string, *config.Config) (bool, string, error) { return false, "", errors.New("bad") }}),
			Scan:       func(context.Context, string, string) heal.StatusReport { return heal.StatusReport{Core: heal.CoreLayerStatus{Components: []heal.ComponentCheck{{Name: "caddy", CurrentVersion: "2.8", LatestVersion: "2.9", Installed: true, HasUpdate: true}}}} },
			SyncHysteria2Cert: func(*config.Config) (bool, string, error) { return false, "", errors.New("cert err") },
			SyncWarpConfig:    func() (bool, string, error) { return false, "", errors.New("warp err") },
			HasBinary:         func(n string) bool { return n == "dnf" },
			RunCmd: func(_ context.Context, _ []string, n string, args ...string) ([]byte, error) {
				if n == "dnf" && slices.Contains(args, "check-update") {
					return []byte("openssl.x86_64 1:3.0.7 baseos\n"), nil
				}
				return []byte("502"), errors.New("exit 1")
			},
			ScanStaleServices: func() []string { return nil },
		})
		if err != nil || rbRes.Execution.Success || !strings.Contains(rbRes.Execution.Summary, "自动回滚") {
			t.Fatalf("DNF rollback: err=%v exec=%+v", err, rbRes.Execution)
		}

		entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		var once sync.Once
		go func() {
			_, e := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfg}, heal.Deps{
				GOOS: "darwin", Scan: func(context.Context, string, string) heal.StatusReport { once.Do(func() { close(entered) }); <-release; return heal.StatusReport{} },
				SyncHysteria2Cert: func(*config.Config) (bool, string, error) { return false, "", nil }, SyncWarpConfig: func() (bool, string, error) { return false, "", nil },
			})
			done <- e
		}()
		<-entered
		_, secErr := heal.RunWithDeps(ctx, heal.RunOptions{ConfigPath: cfg}, heal.Deps{})
		close(release)
		if secErr == nil || !strings.Contains(secErr.Error(), "正在运行") || <-done != nil {
			t.Fatalf("concurrent reject failed: secErr=%v", secErr)
		}
	})
}

func TestScanners_And_ConcurrentState0600(t *testing.T) {
	if got := heal.ParseAptSimulateSecurityUpdates("Inst libssl3 [3.0.11] (3.0.13 Debian-Security:12/stable-security [amd64])\nInst htop [3.2] (3.3 Debian:12 [amd64])\nInst openssh-server [1:9] (1:9+deb12 custom [amd64])\n"); !slices.Equal(got, []string{"libssl3", "openssh-server"}) {
		t.Fatalf("apt=%v", got)
	}
	if got := heal.ParseDnfSecurityCheckUpdate("Last metadata...\nopenssl-libs.x86_64 1:3.0.7 baseos\ncurl.x86_64 7.76.1 appstream\n"); !slices.Equal(got, []string{"curl", "openssl-libs"}) {
		t.Fatalf("dnf=%v", got)
	}
	if !heal.HasDeletedSharedLibInMaps("7f9a r-xp /usr/lib/libssl.so.3 (deleted)\n") || heal.HasDeletedSharedLibInMaps("7f9a rw-s /dev/zero (deleted)\n") {
		t.Fatal("HasDeletedSharedLibInMaps failed")
	}
	if heal.CompareKernelVersions("6.1.0-18-amd64", "6.1.0-21-amd64") >= 0 || heal.CompareKernelVersions("v1.14.134", "1.14.134") != 0 {
		t.Fatal("CompareKernelVersions failed")
	}
	if heal.ValidateSchedule("04:30") != nil || heal.ValidateSchedule("rm -rf /") == nil {
		t.Fatal("ValidateSchedule failed")
	}

	cfg := filepath.Join(t.TempDir(), "singctl.yaml")
	var wg sync.WaitGroup
	for i := range 35 {
		wg.Go(func() {
			_ = heal.SavePolicy(cfg, heal.HealPolicy{AutoHealEnabled: i%2 == 0, Schedule: "03:45"})
			_ = heal.RecordExecution(cfg, heal.HealHistoryItem{Trigger: "auto", Success: true, Summary: fmt.Sprintf("run-%d", i)}, &heal.StatusReport{Posture: heal.PostureHealthy})
		})
	}
	wg.Wait()
	statePath := heal.ResolveStateFilePath(cfg)
	testkit.AssertPerm0600(t, statePath)
	if len(heal.LoadPersistedState(statePath).History) != 30 {
		t.Fatal("expected history capped at 30")
	}
}
