// 文件职责：验证 -tags lite 下 internal/common/netx 彻底剥离 github.com/showwin/speedtest-go 依赖。
package netx_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetxLiteDeps_ExcludeSpeedtest(t *testing.T) {
	repoRoot, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	c := exec.CommandContext(t.Context(), "go", "list", "-tags", "lite", "-deps", "./internal/common/netx")
	c.Dir = repoRoot
	out, err := c.CombinedOutput()
	if err != nil || strings.Contains(string(out), "github.com/showwin/speedtest-go") {
		t.Fatalf("lite deps err=%v out=%s", err, out)
	}
}
