// 文件职责：覆盖 Tailscale 子网回程 SNAT 与 accept_routes 配置解析、EffectiveSNATSubnetRoutes 默认策略、knownYAMLKeys 预处理、深拷贝及 AST 落盘迁移测试。
package config_test

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"singctl/configs"
	"singctl/internal/config"
)

func TestTailscaleConfig_SNATAndAcceptRoutes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		configured  *bool
		gatewayMode string
		want        bool
	}{
		{"auto_side", nil, "side", true},
		{"auto_side_case_space", nil, " SIDE ", true},
		{"auto_main", nil, "main", false},
		{"auto_empty", nil, "", false},
		{"auto_unknown", nil, "bridge", false},
		{"explicit_true_on_main", new(true), "main", true},
		{"explicit_true_on_empty", new(true), "", true},
		{"explicit_false_on_side", new(false), "side", false},
		{"explicit_true_on_side", new(true), "side", true},
		{"explicit_false_on_main", new(false), "main", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.TailscaleConfig{SNATSubnetRoutes: tc.configured}
			if got := c.EffectiveSNATSubnetRoutes(tc.gatewayMode); got != tc.want {
				t.Fatalf("EffectiveSNATSubnetRoutes(%q) with configured=%v = %v, want %v", tc.gatewayMode, tc.configured, got, tc.want)
			}
		})
	}

	// Verify knownYAMLKeys colon-space preprocessing handles missing spaces cleanly.
	cfg, cfgPath := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://example.com/sub\"\ngateway:\n  mode: \"side\"\ntailscale:\n  subnets: \"192.168.31.0/24\"\n  snat_subnet_routes:true\n  accept_routes:false\n")
	if cfg.Tailscale.SNATSubnetRoutes == nil || !*cfg.Tailscale.SNATSubnetRoutes {
		t.Fatalf("expected snat_subnet_routes=true after colon-space preprocess, got %v", cfg.Tailscale.SNATSubnetRoutes)
	}
	if cfg.Tailscale.AcceptRoutes == nil || *cfg.Tailscale.AcceptRoutes {
		t.Fatalf("expected accept_routes=false after colon-space preprocess, got %v", cfg.Tailscale.AcceptRoutes)
	}

	// Verify Clone deep-copies *bool fields without aliasing.
	cloned := cfg.Clone()
	*cloned.Tailscale.SNATSubnetRoutes = false
	*cloned.Tailscale.AcceptRoutes = true
	if !*cfg.Tailscale.SNATSubnetRoutes || *cfg.Tailscale.AcceptRoutes {
		t.Fatal("Clone() aliased Tailscale.SNATSubnetRoutes or Tailscale.AcceptRoutes pointers")
	}

	// Verify MigrateConfig preserves both explicit fields.
	if err := config.MigrateConfig(cfgPath, configs.DefaultConfigYAML); err != nil {
		t.Fatalf("MigrateConfig failed: %v", err)
	}
	migrated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load after MigrateConfig failed: %v", err)
	}
	if migrated.Tailscale.SNATSubnetRoutes == nil || !*migrated.Tailscale.SNATSubnetRoutes ||
		migrated.Tailscale.AcceptRoutes == nil || *migrated.Tailscale.AcceptRoutes {
		t.Fatalf("MigrateConfig dropped tailscale bool fields: snat=%v accept=%v", migrated.Tailscale.SNATSubnetRoutes, migrated.Tailscale.AcceptRoutes)
	}

	// Verify Save + AST cleanup clears stale YAML keys when reset back to nil (auto).
	savePath := filepath.Join(t.TempDir(), "singctl.yaml")
	reloaded := saveAndReload0600(t, savePath, migrated)
	if reloaded.Tailscale.SNATSubnetRoutes == nil || !*reloaded.Tailscale.SNATSubnetRoutes ||
		reloaded.Tailscale.AcceptRoutes == nil || *reloaded.Tailscale.AcceptRoutes {
		t.Fatalf("saveAndReload0600 lost values: %+v", reloaded.Tailscale)
	}
	reloaded.Tailscale.SNATSubnetRoutes = nil
	reloaded.Tailscale.AcceptRoutes = nil
	cleared := saveAndReload0600(t, savePath, reloaded)
	if cleared.Tailscale.SNATSubnetRoutes != nil || cleared.Tailscale.AcceptRoutes != nil {
		t.Fatalf("expected nil after clearing bool overrides, got snat=%v accept=%v", cleared.Tailscale.SNATSubnetRoutes, cleared.Tailscale.AcceptRoutes)
	}
	rawSaved := readFileStr(t, savePath)
	if strings.Contains(rawSaved, "\n  snat_subnet_routes:") || strings.Contains(rawSaved, "\n  accept_routes:") {
		t.Fatalf("expected stale YAML keys removed when nil, got:\n%s", rawSaved)
	}

	// Concurrent reads/clones under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			cp := cfg.Clone()
			_ = cp.Tailscale.EffectiveSNATSubnetRoutes("side")
			_ = cp.Tailscale.EffectiveSNATSubnetRoutes("main")
		})
	}
	wg.Wait()
}
