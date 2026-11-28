// 文件职责：测试看门狗细分守护开关（WatchdogGuardsConfig）的默认值、单项/批量切换、向后兼容、Clone 隔离与 YAML AST 持久化。
package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/configs"
	"singctl/internal/config"
)

func TestWatchdogGuards_DefaultsAndCounts(t *testing.T) {
	var zero config.Config
	g := zero.Watchdog.Guards
	if !g.IsEmpty() {
		t.Fatal("expected zero-value WatchdogGuardsConfig.IsEmpty() == true")
	}
	if !g.IsSingBoxProcessEnabled() ||
		!g.IsSingBoxDNSEnabled() ||
		!g.IsSubSyncEnabled() ||
		!g.IsRuleSetRefreshEnabled() ||
		!g.IsLocalDNSEnabled() ||
		!g.IsWebUIGuardEnabled() ||
		!g.IsResourceGuardEnabled() {
		t.Fatal("expected all 7 WatchdogGuardsConfig switches to default to true")
	}
	if !zero.Watchdog.IsSubSyncEnabled() {
		t.Fatal("expected Watchdog.IsSubSyncEnabled() == true by default")
	}

	states := zero.WatchdogGuardStates()
	expectedStandard := []string{
		config.GuardSingBoxProcess,
		config.GuardSingBoxDNS,
		config.GuardFailover,
		config.GuardSubSync,
		config.GuardRuleSetRefresh,
		config.GuardLocalDNS,
		config.GuardWebUIGuard,
		config.GuardResourceGuard,
		config.GuardTailscaleOOM,
	}
	for _, id := range expectedStandard {
		if !states[id] {
			t.Fatalf("expected default guard %q to be true", id)
		}
	}
	if !states[config.GuardSideRouterFailover] {
		t.Fatalf("expected default guard %q to be true", config.GuardSideRouterFailover)
	}

	enabled, total, disabled := zero.WatchdogGuardCounts()
	if enabled != 9 || total != 9 || len(disabled) != 0 {
		t.Fatalf("expected (9, 9, []) without side_router_ip, got (%d, %d, %v)", enabled, total, disabled)
	}

	delegated := config.Config{
		Gateway: config.GatewayConfig{
			Mode:         "main",
			SideRouterIP: "192.168.1.2",
		},
	}
	enabled, total, disabled = delegated.WatchdogGuardCounts()
	if enabled != 10 || total != 10 || len(disabled) != 0 {
		t.Fatalf("expected (10, 10, []) when main router delegates to side router, got (%d, %d, %v)", enabled, total, disabled)
	}

	side := config.Config{
		Gateway: config.GatewayConfig{
			Mode:         "side",
			SideRouterIP: "192.168.1.2",
		},
	}
	enabled, total, _ = side.WatchdogGuardCounts()
	if enabled != 9 || total != 9 {
		t.Fatalf("expected (9, 9) in side router mode, got (%d, %d)", enabled, total)
	}
}

func TestWatchdogGuards_IndividualAndBatchToggle(t *testing.T) {
	cfg := &config.Config{
		Gateway: config.GatewayConfig{
			Mode:         "main",
			SideRouterIP: "192.168.1.2",
		},
	}

	allIDs := []string{
		config.GuardSingBoxProcess,
		config.GuardSingBoxDNS,
		config.GuardFailover,
		config.GuardSubSync,
		config.GuardRuleSetRefresh,
		config.GuardLocalDNS,
		config.GuardWebUIGuard,
		config.GuardResourceGuard,
		config.GuardTailscaleOOM,
		config.GuardSideRouterFailover,
	}

	for _, id := range allIDs {
		if ok := cfg.SetWatchdogGuard(id, false); !ok {
			t.Fatalf("SetWatchdogGuard(%q, false) returned false", id)
		}
		if cfg.WatchdogGuardStates()[id] {
			t.Fatalf("expected guard %q to be false after disabling", id)
		}
		if ok := cfg.SetWatchdogGuard(id, true); !ok {
			t.Fatalf("SetWatchdogGuard(%q, true) returned false", id)
		}
		if !cfg.WatchdogGuardStates()[id] {
			t.Fatalf("expected guard %q to be true after re-enabling", id)
		}
	}

	if cfg.SetWatchdogGuard("nonexistent_guard", false) {
		t.Fatal("expected unknown guard ID to return false")
	}

	// Cross-field delegation checks
	cfg.SetWatchdogGuard(config.GuardFailover, false)
	if cfg.Watchdog.Failover.IsEnabled() {
		t.Fatal("expected GuardFailover=false to disable Watchdog.Failover")
	}
	cfg.SetWatchdogGuard(config.GuardTailscaleOOM, false)
	if cfg.SafeCommit.IsProtectTailscaleOOM() {
		t.Fatal("expected GuardTailscaleOOM=false to disable SafeCommit.ProtectTailscaleOOM")
	}
	cfg.SetWatchdogGuard(config.GuardSideRouterFailover, false)
	if cfg.Gateway.IsSideRouterFailoverEnabled() {
		t.Fatal("expected GuardSideRouterFailover=false to disable Gateway.SideRouterFailover")
	}

	// Batch off / on
	cfg.SetAllWatchdogGuards(false)
	enabled, total, disabled := cfg.WatchdogGuardCounts()
	if enabled != 0 || total != 10 || len(disabled) != 10 {
		t.Fatalf("expected (0, 10, 10 disabled) after SetAllWatchdogGuards(false), got (%d, %d, %v)", enabled, total, disabled)
	}

	cfg.SetAllWatchdogGuards(true)
	enabled, total, disabled = cfg.WatchdogGuardCounts()
	if enabled != 10 || total != 10 || len(disabled) != 0 {
		t.Fatalf("expected (10, 10, []) after SetAllWatchdogGuards(true), got (%d, %d, %v)", enabled, total, disabled)
	}
	if !cfg.Watchdog.Guards.IsEmpty() {
		t.Fatal("expected Watchdog.Guards.IsEmpty() == true after enabling all guards")
	}
}

func TestWatchdogGuards_SubSyncBackwardCompatAndIntervalPreservation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	legacyYAML := "watchdog:\n  interval: 180\n  sub_sync_interval: -1\n"
	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load legacy yaml: %v", err)
	}
	if loaded.Watchdog.IsSubSyncEnabled() {
		t.Fatal("expected legacy sub_sync_interval=-1 to report IsSubSyncEnabled()==false")
	}
	if loaded.WatchdogGuardStates()[config.GuardSubSync] {
		t.Fatal("expected WatchdogGuardStates()[sub_sync]==false for legacy sub_sync_interval=-1")
	}

	// Enabling sub_sync when interval=-1 restores default 600
	loaded.SetWatchdogGuard(config.GuardSubSync, true)
	if !loaded.Watchdog.IsSubSyncEnabled() || loaded.Watchdog.SubSyncInterval != 600 {
		t.Fatalf("expected sub_sync enabled with default 600s, got enabled=%v interval=%d",
			loaded.Watchdog.IsSubSyncEnabled(), loaded.Watchdog.SubSyncInterval)
	}

	// Custom interval 1800 is preserved across disable -> enable cycle
	loaded.Watchdog.SubSyncInterval = 1800
	loaded.SetWatchdogGuard(config.GuardSubSync, false)
	if loaded.Watchdog.IsSubSyncEnabled() || loaded.Watchdog.SubSyncInterval != 1800 {
		t.Fatalf("expected custom interval 1800 preserved when disabling, got enabled=%v interval=%d",
			loaded.Watchdog.IsSubSyncEnabled(), loaded.Watchdog.SubSyncInterval)
	}
	loaded.SetWatchdogGuard(config.GuardSubSync, true)
	if !loaded.Watchdog.IsSubSyncEnabled() || loaded.Watchdog.SubSyncInterval != 1800 {
		t.Fatalf("expected custom interval 1800 preserved on re-enable, got enabled=%v interval=%d",
			loaded.Watchdog.IsSubSyncEnabled(), loaded.Watchdog.SubSyncInterval)
	}
}

func TestWatchdogGuards_CloneAndYAMLASTRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	if err := os.WriteFile(cfgPath, configs.ClientConfigYAML, 0600); err != nil {
		t.Fatal(err)
	}
	orig, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cloned := orig.Clone()
	cloned.SetWatchdogGuard(config.GuardSingBoxDNS, false)
	cloned.SetWatchdogGuard(config.GuardWebUIGuard, false)
	if !orig.Watchdog.Guards.IsSingBoxDNSEnabled() || !orig.Watchdog.Guards.IsWebUIGuardEnabled() {
		t.Fatal("mutating cloned Watchdog.Guards leaked to original Config")
	}

	// Save with 2 disabled guards -> check YAML content & comments & 0600 mode
	if err := config.Save(cfgPath, cloned); err != nil {
		t.Fatalf("save with disabled guards: %v", err)
	}
	fi, err := os.Stat(cfgPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 config permissions, got %v (err=%v)", fi.Mode().Perm(), err)
	}
	rawDisabled, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rawDisabled), "#") {
		t.Fatal("expected YAML comments preserved")
	}
	if !strings.Contains(string(rawDisabled), "singbox_dns: false") || !strings.Contains(string(rawDisabled), "webui_guard: false") {
		t.Fatalf("expected disabled guards in YAML:\n%s", string(rawDisabled))
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _, disabled := reloaded.WatchdogGuardCounts()
	if !slices.Equal(disabled, []string{config.GuardSingBoxDNS, config.GuardWebUIGuard}) {
		t.Fatalf("expected disabled [singbox_dns webui_guard], got %v", disabled)
	}

	// Re-enable all -> AST cleanup removes guards block cleanly
	reloaded.SetAllWatchdogGuards(true)
	if err := config.Save(cfgPath, reloaded); err != nil {
		t.Fatalf("save re-enabled guards: %v", err)
	}
	rawClean, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(rawClean), "singbox_dns: false") || strings.Contains(string(rawClean), "webui_guard: false") {
		t.Fatalf("expected stale false guard keys removed from AST:\n%s", string(rawClean))
	}
	reloadedAllOn, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloadedAllOn.Watchdog.Guards.IsEmpty() {
		t.Fatalf("expected clean Watchdog.Guards after re-enabling all, got %+v", reloadedAllOn.Watchdog.Guards)
	}
}
