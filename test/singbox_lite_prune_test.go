// 文件职责：守卫 sing-box-lite、tailscale 精简版源码裁剪脚本、Go 链接器瘦身工具与发布工作流门禁（无 UPX、5 协议收敛、零 gvisor 内核 TUN、.tar.xz 8MiB 字典流式归档、禁止重型依赖回归及体积上限门禁）。
package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var forbiddenUPXCmdRe = regexp.MustCompile(`(?im)(^|[[:space:];|&])(upx[[:space:]]+(-|\"|\$)|apt-get[^\n]*\bupx\b|apt[^\n]*install[^\n]*\bupx\b)`)

func TestTinyGoLinkerBuilderGuard(t *testing.T) {
	root := repoRootDir(t)
	scriptPath := filepath.Join(root, "scripts", "build-tiny-go-linker.py")

	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatalf("missing %s: %v", scriptPath, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("%s must have executable permission bits, got mode %v", scriptPath, info.Mode())
	}

	syntaxCmd := exec.CommandContext(t.Context(), "python3", "-B", "-m", "py_compile", scriptPath)
	syntaxCmd.Env = append(os.Environ(), "PYTHONPYCACHEPREFIX="+t.TempDir())
	if out, err := syntaxCmd.CombinedOutput(); err != nil {
		t.Fatalf("python3 -m py_compile %s failed: %v\n%s", scriptPath, err, string(out))
	}

	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	text := string(raw)
	for _, tok := range []string{
		"canonicalTinyFuncName",
		`"runtime.gopanic"`,
		`"runtime.X"`,
		`"runtime.x"`,
		`"reflect.x"`,
		"-V=full",
		"toolexec.sh",
	} {
		if !strings.Contains(text, tok) {
			t.Errorf("scripts/build-tiny-go-linker.py missing required token %q", tok)
		}
	}

	tmp := t.TempDir()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "missing_args", args: nil},
		{name: "missing_out_dir", args: []string{tmp}},
		{name: "nonexistent_src", args: []string{filepath.Join(tmp, "no-such-dir"), filepath.Join(tmp, "out")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "python3", append([]string{"-B", scriptPath}, tc.args...)...)
			cmd.Env = append(os.Environ(), "PYTHONPYCACHEPREFIX="+tmp)
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("expected non-zero exit for %s, succeeded with:\n%s", tc.name, string(out))
			}
		})
	}
}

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
		"trojan.RegisterOutbound",
		"shadowsocks.RegisterOutbound",
		"anytls.RegisterOutbound",
		"hysteria2.RegisterOutbound",
		"group.RegisterSelector",
		"group.RegisterURLTest",
		"noopAPIService",
		"C.TypeAPI",
		"reality-keypair",
		"render_lite.go",
		".vendor-lite/sing-quic",
		".vendor-lite/utls",
		".vendor-lite/fswatch",
		"find .vendor-lite/fswatch -maxdepth 1 -name '*.go' -delete",
		".vendor-lite/sing-tun",
		"func autoRedirectOutputMarkMask(",
	}
	for _, tok := range requiredScriptTokens {
		if !strings.Contains(scriptText, tok) {
			t.Errorf("scripts/prune-singbox-lite.sh missing required token %q", tok)
		}
	}

	forbiddenScriptTokens := []string{
		"vmess.RegisterOutbound",
		"tuic.RegisterOutbound",
		"registerOOMKillerService",
		"quic.RegisterTransport",
		"quic.RegisterHTTP3Transport",
	}
	for _, tok := range forbiddenScriptTokens {
		if strings.Contains(scriptText, tok) {
			t.Errorf("scripts/prune-singbox-lite.sh must NOT register removed component %q", tok)
		}
	}

	if m := regexp.MustCompile(`go list[^\n]*\|[^\n]*\bexit\b`).FindString(scriptText); m != "" {
		t.Errorf("scripts/prune-singbox-lite.sh must NOT pipe go list into an early-exit awk/command under pipefail (SIGPIPE 141), matched %q", m)
	}

	wfPath := filepath.Join(root, ".github", "workflows", "singbox-lite-release.yml")
	wfRaw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read %s: %v", wfPath, err)
	}
	wfText := string(wfRaw)

	if m := regexp.MustCompile(`curl[^\n]*\|[[:space:]]*grep[[:space:]]+-q`).FindString(wfText); m != "" {
		t.Errorf("singbox-lite-release.yml must NOT pipe curl directly into grep -q under pipefail (SIGPIPE risk), matched %q", m)
	}

	if m := forbiddenUPXCmdRe.FindString(wfText); m != "" {
		t.Errorf("singbox-lite-release.yml must NOT invoke UPX compression, matched %q", m)
	}
	if strings.Contains(wfText, "--x86") || strings.Contains(wfText, "--arm64") {
		t.Errorf("singbox-lite-release.yml must NOT enable XZ BCJ filters (--x86/--arm64) incompatible with pure-Go ulikunitz/xz")
	}

	requiredWorkflowTokens := []string{
		"scripts/prune-singbox-lite.sh",
		"scripts/build-tiny-go-linker.py",
		`-toolexec=`,
		`-gcflags="all=-l"`,
		`crypto/...=-l=4`,
		`github.com/sagernet/quic-go/...=-l=4`,
		`github.com/sagernet/sing/common/bufio=-l=4`,
		`github.com/sagernet/sing-shadowsocks2/...=-l=4`,
		`XZ_OPT="--lzma2=preset=9e,dict=8MiB"`,
		"-lite.tar.xz",
		"google.golang.org/grpc",
		"google.golang.org/protobuf",
		"github.com/godbus/dbus/v5",
		"github.com/spf13/cobra",
		"github.com/sagernet/sing-snell",
		"net/http/pprof",
		"runtime/pprof",
		"archive/zip",
		"github.com/huin/goupnp",
		"github.com/klauspost/compress",
		"github.com/fsnotify/fsnotify",
		"github.com/sagernet/nftables",
		"github.com/florianl/go-nfqueue",
		"github.com/hashicorp/yamux",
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

	// Verify tightened ELF size gates for both amd64 (16.5 MiB) and arm64 (15.0 MiB).
	if !regexp.MustCompile(`(?s)amd64.*17301504|17301504.*amd64`).MatchString(wfText) {
		t.Errorf("singbox-lite-release.yml missing amd64 hard ELF size gate (17301504 bytes)")
	}
	if !regexp.MustCompile(`(?s)arm64.*15728640|15728640.*arm64`).MatchString(wfText) {
		t.Errorf("singbox-lite-release.yml missing arm64 hard ELF size gate (15728640 bytes)")
	}
}

func TestTailscaleLitePruneScriptAndWorkflowGuards(t *testing.T) {
	root := repoRootDir(t)
	scriptPath := filepath.Join(root, "scripts", "prune-tailscale-lite.sh")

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
	for _, tok := range []string{
		"wgengine/netstack/gro",
		"net/tstun/wrap_linux.go",
		"probeTCPGRO",
		"util/linuxfw/netfilter_stub.go",
		"type NetfilterRunner = *FakeNetfilterRunner",
		"cmd/tailscale/cli/debug_lite.go",
		"current-netmap",
	} {
		if !strings.Contains(scriptText, tok) {
			t.Errorf("scripts/prune-tailscale-lite.sh missing required token %q", tok)
		}
	}

	emptyDir := t.TempDir()
	canary := filepath.Join(emptyDir, "canary.txt")
	if err := os.WriteFile(canary, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "missing_arg", args: nil},
		{name: "nonexistent_dir", args: []string{filepath.Join(emptyDir, "missing")}},
		{name: "not_tailscale_repo", args: []string{emptyDir}},
	} {
		t.Run("ts_invalid_"+tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), scriptPath, tc.args...)
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("expected non-zero exit for %s, succeeded with:\n%s", tc.name, string(out))
			}
		})
	}
	if got, err := os.ReadFile(canary); err != nil || string(got) != "keep-me" {
		t.Fatalf("canary file modified: err=%v got=%q", err, string(got))
	}

	wfPath := filepath.Join(root, ".github", "workflows", "tailscale-release.yml")
	wfRaw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read %s: %v", wfPath, err)
	}
	wfText := string(wfRaw)

	if m := forbiddenUPXCmdRe.FindString(wfText); m != "" {
		t.Errorf("tailscale-release.yml must NOT invoke UPX compression, matched %q", m)
	}
	if strings.Contains(wfText, "--x86") || strings.Contains(wfText, "--arm64") {
		t.Errorf("tailscale-release.yml must NOT enable XZ BCJ filters (--x86/--arm64)")
	}

	for _, tok := range []string{
		"scripts/prune-tailscale-lite.sh",
		"scripts/build-tiny-go-linker.py",
		`-toolexec=`,
		`-gcflags="all=-l"`,
		`crypto/...=-l=4`,
		`golang.org/x/crypto/...=-l=4`,
		`github.com/tailscale/wireguard-go/...=-l=4`,
		`tailscale.com/wgengine/magicsock/...=-l=4`,
		`XZ_OPT="--lzma2=preset=9e,dict=8MiB"`,
		".tar.xz",
		"gvisor.dev/gvisor",
		"github.com/huin/goupnp",
		"net/http/pprof",
		"runtime/pprof",
		"github.com/google/nftables",
		"github.com/coreos/go-iptables",
		"ELF_BYTES",
	} {
		if !strings.Contains(wfText, tok) {
			t.Errorf("tailscale-release.yml missing required token %q", tok)
		}
	}

	if !regexp.MustCompile(`(?s)amd64.*14155776|14155776.*amd64`).MatchString(wfText) {
		t.Errorf("tailscale-release.yml missing amd64 hard ELF size gate (14155776 bytes)")
	}
	if !regexp.MustCompile(`(?s)arm64.*12897484|12897484.*arm64`).MatchString(wfText) {
		t.Errorf("tailscale-release.yml missing arm64 hard ELF size gate (12897484 bytes)")
	}

	// Guard against Exit Node PeerAPI /dns-query HTTP 404 regression:
	// DESIRED_FEATURES must include exact "dns" feature and CI must fail loudly if TAGS ever contains ts_omit_dns.
	desiredMatch := regexp.MustCompile(`DESIRED_FEATURES="([^"]+)"`).FindStringSubmatch(wfText)
	if len(desiredMatch) != 2 {
		t.Fatalf("tailscale-release.yml missing DESIRED_FEATURES=\"...\" definition")
	}
	hasDNSFeature := false
	for feat := range strings.SplitSeq(desiredMatch[1], ",") {
		if strings.TrimSpace(feat) == "dns" {
			hasDNSFeature = true
			break
		}
	}
	if !hasDNSFeature {
		t.Errorf("tailscale-release.yml DESIRED_FEATURES=%q must include \"dns\" (required for Exit Node PeerAPI /dns-query)", desiredMatch[1])
	}
	if !regexp.MustCompile(`(?s)ts_omit_dns[^\n]*\n.{0,240}exit 1`).MatchString(wfText) {
		t.Errorf("tailscale-release.yml missing build-tag guard failing loudly (exit 1) when TAGS contains ts_omit_dns")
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

func TestSingCtlReleaseWorkflowGuards(t *testing.T) {
	root := repoRootDir(t)
	wfPath := filepath.Join(root, ".github", "workflows", "release.yml")
	wfRaw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read %s: %v", wfPath, err)
	}
	wfText := string(wfRaw)

	if m := forbiddenUPXCmdRe.FindString(wfText); m != "" {
		t.Errorf("release.yml must NOT invoke UPX compression, matched %q", m)
	}
	if strings.Contains(wfText, "--x86") || strings.Contains(wfText, "--arm64") {
		t.Errorf("release.yml must NOT enable XZ BCJ filters (--x86/--arm64) incompatible with pure-Go ulikunitz/xz")
	}

	requiredTokens := []string{
		"xz-utils",
		"GOEXPERIMENT=nojsonv2",
		"scripts/build-tiny-go-linker.py",
		`-toolexec=`,
		`-gcflags="all=-l"`,
		`cp ../configs/*.yaml "${package_name}/configs/"`,
		`XZ_OPT="--lzma2=preset=9e,dict=8MiB"`,
		`tar -cJf "${package_name}.tar.xz"`,
		`sha256sum *.tar.xz *.zip > checksums.txt`,
		`dist/*.tar.xz`,
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(wfText, tok) {
			t.Errorf("release.yml missing required token %q", tok)
		}
	}
	if cnt := strings.Count(wfText, `-toolexec=`); cnt < 8 {
		t.Errorf("release.yml must apply tiny-linker -toolexec across all 8 build targets, found %d", cnt)
	}
	if cnt := strings.Count(wfText, `-gcflags="all=-l"`); cnt < 8 {
		t.Errorf("release.yml must apply -gcflags=\"all=-l\" across all 8 build targets, found %d", cnt)
	}

	if strings.Contains(wfText, `cp -r ../configs "${package_name}/"`) {
		t.Errorf("release.yml must NOT copy configs/*.go source files into release archives")
	}
}
