// 文件职责：守卫 sing-box-lite 客户端网关源码裁剪脚本与发布工作流门禁（无 UPX、保留全客户端协议与热路径内联、禁止重型依赖回归及体积上限门禁）。
package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSingBoxLitePruneScriptAndWorkflowGuards(t *testing.T) {
	root := repoRootDir(t)
	scriptPath := filepath.Join(root, "scripts", "prune-singbox-lite.sh")

	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatalf("missing %s: %v", scriptPath, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("%s must have executable permission bits, got mode %v", scriptPath, info.Mode())
	}

	syntaxCmd := exec.CommandContext(t.Context(), "bash", "-n", scriptPath)
	if out, err := syntaxCmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n %s failed: %v\n%s", scriptPath, err, string(out))
	}

	scriptRaw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	scriptText := string(scriptRaw)

	requiredScriptTokens := []string{
		"redirect.RegisterTProxy",
		"redirect.RegisterRedirect",
		"mixed.RegisterInbound",
		"socks.RegisterInbound",
		"http.RegisterInbound",
		"direct.RegisterInbound",
		"vless.RegisterOutbound",
		"vmess.RegisterOutbound",
		"trojan.RegisterOutbound",
		"shadowsocks.RegisterOutbound",
		"anytls.RegisterOutbound",
		"hysteria2.RegisterOutbound",
		"tuic.RegisterOutbound",
		"group.RegisterSelector",
		"group.RegisterURLTest",
		"noopAPIService",
		"C.TypeAPI",
		"reality-keypair",
		"netns-holder",
		"render_lite.go",
	}
	for _, tok := range requiredScriptTokens {
		if !strings.Contains(scriptText, tok) {
			t.Errorf("scripts/prune-singbox-lite.sh missing required token %q", tok)
		}
	}

	wfPath := filepath.Join(root, ".github", "workflows", "singbox-lite-release.yml")
	wfRaw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read %s: %v", wfPath, err)
	}
	wfText := string(wfRaw)

	upxCmdRe := regexp.MustCompile(`(?im)(^|[[:space:];|&])(upx[[:space:]]+(-|\"|\$)|apt-get[^\n]*\bupx\b|apt[^\n]*install[^\n]*\bupx\b)`)
	if m := upxCmdRe.FindString(wfText); m != "" {
		t.Errorf("singbox-lite-release.yml must NOT invoke UPX compression, matched %q", m)
	}

	requiredWorkflowTokens := []string{
		"scripts/prune-singbox-lite.sh",
		`-gcflags="all=-l"`,
		`crypto/...=-l=4`,
		`github.com/sagernet/quic-go/...=-l=4`,
		`github.com/sagernet/sing/common/bufio=-l=4`,
		`github.com/sagernet/sing-shadowsocks2/...=-l=4`,
		`github.com/sagernet/sing-vmess/...=-l=4`,
		"google.golang.org/grpc",
		"google.golang.org/protobuf",
		"github.com/godbus/dbus/v5",
		"github.com/spf13/cobra",
		"github.com/sagernet/sing-snell",
		"net/http/pprof",
		"runtime/pprof",
		"archive/zip",
		"ELF_BYTES",
		"TestSingBoxRealConfigMatrixCompat",
		"/proxies",
		"/configs",
		"/connections",
	}
	for _, tok := range requiredWorkflowTokens {
		if !strings.Contains(wfText, tok) {
			t.Errorf("singbox-lite-release.yml missing required token %q", tok)
		}
	}

	// Verify ELF size gate mentions both amd64 and arm64 limits.
	if !regexp.MustCompile(`(?s)amd64.*22020096|22020096.*amd64`).MatchString(wfText) {
		t.Errorf("singbox-lite-release.yml missing amd64 hard ELF size gate (22020096 bytes)")
	}
	if !regexp.MustCompile(`(?s)arm64.*20447232|20447232.*arm64`).MatchString(wfText) {
		t.Errorf("singbox-lite-release.yml missing arm64 hard ELF size gate (20447232 bytes)")
	}
}

func TestSingBoxLitePruneScriptRejectsInvalidArgs(t *testing.T) {
	root := repoRootDir(t)
	scriptPath := filepath.Join(root, "scripts", "prune-singbox-lite.sh")

	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("missing %s: %v", scriptPath, err)
	}

	emptyDir := t.TempDir()
	canary := filepath.Join(emptyDir, "canary.txt")
	if err := os.WriteFile(canary, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "missing_arg", args: nil},
		{name: "nonexistent_dir", args: []string{filepath.Join(emptyDir, "does-not-exist")}},
		{name: "empty_not_singbox_repo", args: []string{emptyDir}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), scriptPath, tc.args...)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected non-zero exit for %s, succeeded with output:\n%s", tc.name, string(out))
			}
		})
	}

	if got, err := os.ReadFile(canary); err != nil || string(got) != "keep-me" {
		t.Fatalf("canary file in empty temp dir was modified/deleted: err=%v got=%q", err, string(got))
	}
}
