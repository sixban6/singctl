// 文件职责：验证 CLI 根入口装配（热重启重复首参清洗、早期 -c 解析、无状态命令免写盘及根命令分组构建）。
package cmd_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"singctl/internal/cmd"
)

func TestRootBootstrapHelpers_And_NewRootCmd(t *testing.T) {
	cleaned := cmd.SanitizeLegacyRestartArgs([]string{"/usr/bin/singctl", "/usr/bin/singctl", "--config", "/tmp/c.yaml", "web", "start"})
	if !slices.Equal(cleaned, []string{"/usr/bin/singctl", "--config", "/tmp/c.yaml", "web", "start"}) {
		t.Fatalf("SanitizeLegacyRestartArgs = %v", cleaned)
	}
	normal := []string{"/usr/bin/singctl", "version"}
	if !slices.Equal(cmd.SanitizeLegacyRestartArgs(normal), normal) {
		t.Fatal("mutated normal args")
	}
	if cmd.ParseEarlyConfigPath([]string{"singctl", "-c", "/a/b.yaml", "sb"}, "/def") != "/a/b.yaml" ||
		cmd.ParseEarlyConfigPath([]string{"singctl", "--config=/x/y.yaml"}, "/def") != "/x/y.yaml" ||
		cmd.ParseEarlyConfigPath([]string{"singctl", "version"}, "/def") != "/def" {
		t.Fatal("ParseEarlyConfigPath mismatch")
	}
	for _, s := range [][]string{{"singctl"}, {"singctl", "version"}, {"singctl", "--help"}, {"singctl", "sr", "init"}, {"singctl", "fleet", "list"}} {
		if !cmd.IsStatelessCommand(s) {
			t.Fatalf("expected stateless=true for %v", s)
		}
	}
	if cmd.IsStatelessCommand([]string{"singctl", "sb", "gen"}) {
		t.Fatal("expected sb gen stateful")
	}

	nonExistentCfg := filepath.Join(t.TempDir(), "no-write", "singctl.yaml")
	if err := cmd.ExecuteWithArgs([]string{"singctl", "-c", nonExistentCfg, "version"}, cmd.BuildInfo{Version: "1.99.0-test", BuildTime: "2026-01-01", GitCommit: "abcdef0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nonExistentCfg); !os.IsNotExist(err) {
		t.Fatal("stateless version wrote config file")
	}
}
