// 文件职责：提供 config 黑盒测试共享的临时 YAML 读写、0600 权限校验及往返加载辅助函数。
package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"singctl/internal/config"
	"singctl/internal/testkit"
)

func boolPtr(v bool) *bool { return &v }

func loadFromYAML(t *testing.T, raw string) (*config.Config, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "singctl.yaml")
	testkit.WriteFile0600(t, p, []byte(raw))
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	return cfg, p
}

func saveAndReload0600(t *testing.T, path string, cfg *config.Config) *config.Config {
	t.Helper()
	if err := config.Save(path, cfg); err != nil {
		t.Fatalf("config.Save(%s) failed: %v", path, err)
	}
	testkit.AssertPerm0600(t, path)
	out, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load(%s) failed: %v", path, err)
	}
	return out
}

func readFileStr(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
