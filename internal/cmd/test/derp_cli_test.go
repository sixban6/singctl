//go:build !lite

// 文件职责：覆盖服务端 singctl server derp 子命令树注册校验测试。
package cmd_test

import (
	"testing"

	"singctl/internal/cmd"
)

func TestServerCmd_MountsDerpSubcommands(t *testing.T) {
	t.Parallel()
	sr := cmd.NewServerCmd("/tmp/test-singctl.yaml", "test")
	for _, sub := range []string{"status", "enable", "disable", "renew", "map"} {
		c, _, err := sr.Find([]string{"derp", sub})
		if err != nil || c == nil || c.Name() != sub {
			t.Fatalf("server derp %q lookup failed: %v %v", sub, c, err)
		}
	}
}
