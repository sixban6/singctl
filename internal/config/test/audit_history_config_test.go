// 文件职责：覆盖 AuditConfig 历史存储覆盖项（history_max_mb、history_retention_days）默认值、钳制、knownYAMLKeys、深拷贝与 AST 落盘清理。
package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestAuditHistoryConfig_DefaultsClampYAMLCloneAndSave(t *testing.T) {
	t.Parallel()

	// 1. 零值默认自动分级
	var zero config.AuditConfig
	if zero.EffectiveHistoryMaxMB() != 0 || zero.EffectiveHistoryRetentionDays() != 0 || !zero.IsEmpty() {
		t.Fatalf("zero AuditConfig should default to auto and empty: %+v", zero)
	}

	// 2. 负值回退自动，超范围值按边界钳制
	cases := []struct {
		name      string
		inMB      int
		inDays    int
		wantMB    int
		wantDays  int
		wantEmpty bool
	}{
		{"negative_auto", -5, -10, 0, 0, false},
		{"below_min_days", 1, 7, 1, config.MinAuditHistoryRetentionDays, false},
		{"above_max", 200, 999, config.MaxAuditHistoryMaxMB, config.MaxAuditHistoryRetentionDays, false},
		{"valid_custom", 6, 180, 6, 180, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := config.AuditConfig{HistoryMaxMB: tc.inMB, HistoryRetentionDays: tc.inDays}
			if a.EffectiveHistoryMaxMB() != tc.wantMB {
				t.Fatalf("EffectiveHistoryMaxMB(%d) = %d, want %d", tc.inMB, a.EffectiveHistoryMaxMB(), tc.wantMB)
			}
			if a.EffectiveHistoryRetentionDays() != tc.wantDays {
				t.Fatalf("EffectiveHistoryRetentionDays(%d) = %d, want %d", tc.inDays, a.EffectiveHistoryRetentionDays(), tc.wantDays)
			}
			if a.IsEmpty() != tc.wantEmpty {
				t.Fatalf("IsEmpty() = %v, want %v", a.IsEmpty(), tc.wantEmpty)
			}
		})
	}

	// 3. knownYAMLKeys 冒号补空格预处理 & Load
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	raw := "subs:\n  - name: main\n    url: https://example.com/sub\naudit:\n  history_max_mb:6\n  history_retention_days:180\n"
	testkit.WriteFile0600(t, cfgPath, []byte(raw))
	loaded, err := config.Load(cfgPath)
	testkit.AssertNoErr(t, err)
	if loaded.Audit.HistoryMaxMB != 6 || loaded.Audit.HistoryRetentionDays != 180 {
		t.Fatalf("Load failed to parse audit history fields: %+v", loaded.Audit)
	}

	// 4. Clone 隔离性
	cp := loaded.Clone()
	cp.Audit.HistoryMaxMB = 12
	cp.Audit.HistoryRetentionDays = 90
	if loaded.Audit.HistoryMaxMB != 6 || loaded.Audit.HistoryRetentionDays != 180 {
		t.Fatalf("Clone mutated original: %+v", loaded.Audit)
	}

	// 5. AST Save 保留自定义值，并在清零回 auto 时移除陈旧键且保持 0600
	savePath := filepath.Join(dir, "save.yaml")
	testkit.WriteFile0600(t, savePath, []byte("# keep comment\nsubs:\n  - name: main\n    url: https://example.com/sub\n"))
	testkit.AssertNoErr(t, config.Save(savePath, cp))
	testkit.AssertPerm0600(t, savePath)
	savedBytes, err := os.ReadFile(savePath)
	testkit.AssertNoErr(t, err)
	savedStr := string(savedBytes)
	if !strings.Contains(savedStr, "history_max_mb: 12") || !strings.Contains(savedStr, "history_retention_days: 90") {
		t.Fatalf("saved YAML missing audit history keys:\n%s", savedStr)
	}

	cp.Audit.HistoryMaxMB = 0
	cp.Audit.HistoryRetentionDays = 0
	testkit.AssertNoErr(t, config.Save(savePath, cp))
	testkit.AssertPerm0600(t, savePath)
	clearedBytes, err := os.ReadFile(savePath)
	testkit.AssertNoErr(t, err)
	clearedStr := string(clearedBytes)
	if strings.Contains(clearedStr, "history_max_mb") || strings.Contains(clearedStr, "history_retention_days") {
		t.Fatalf("cleared audit history keys survived AST save:\n%s", clearedStr)
	}
	if !strings.Contains(clearedStr, "# keep comment") {
		t.Fatalf("AST save lost top comment:\n%s", clearedStr)
	}
}
