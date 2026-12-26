// 文件职责：守卫 sing-box-lite、tailscale 精简版源码裁剪脚本、Go 链接器瘦身工具与发布工作流门禁（无 UPX、5 协议收敛、零 gvisor 内核 TUN、.tar.xz 8MiB 字典流式归档、禁止重型依赖回归及体积上限门禁）。
package test

import (
	"go/parser"
	"go/token"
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
		"go-ast-stub.go",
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
		"find .vendor-lite/fswatch -maxdepth 1 -name '*.go' ! -name 'watcher.go' -delete",
		".vendor-lite/sing-tun",
		"func autoRedirectOutputMarkMask(",
	}
	for _, tok := range requiredScriptTokens {
		if !strings.Contains(scriptText, tok) {
			t.Errorf("scripts/prune-singbox-lite.sh missing required token %q", tok)
		}
	}

	if strings.Contains(scriptText, "func startDebugHTTPServer(options option.DebugOptions)") {
		t.Errorf("scripts/prune-singbox-lite.sh must NOT hardcode startDebugHTTPServer signature (must use scripts/go-ast-stub.go)")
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
		"nilOrCall(maybeTailnetLockCmd)",
		"cmd/tailscale/cli/debug_lite.go",
		"current-netmap",
	} {
		if !strings.Contains(scriptText, tok) {
			t.Errorf("scripts/prune-tailscale-lite.sh missing required token %q", tok)
		}
	}

	t.Run("ts_prune_preserves_tailnetlock_subcommand", func(t *testing.T) {
		mockDir := t.TempDir()
		mockFiles := map[string]string{
			"go.mod": "module tailscale.com\n\ngo 1.24\n",
			"cmd/tailscaled/tailscaled.go": "package main\n",
			"cmd/tailscale/cli/cli.go": "package cli\n\nfunc newRoot() {\n\t_ = struct {\n\t\tSubcommands []any\n\t\tFlagSet     any\n\t}{\n\t\tSubcommands: nonNilCmds(\n\t\t\tupCmd,\n\t\t\tnilOrCall(maybeTailnetLockCmd),\n\t\t\tlicensesCmd,\n\t\t),\n\t\tFlagSet: rootfs,\n\t}\n}\n",
			"cmd/tailscale/cli/tailnet-lock.go": "//go:build !ts_omit_tailnetlock\n\npackage cli\n",
			"cmd/tailscale/cli/debug.go":        "package cli\n",
			"net/tstun/wrap_linux.go":           "package tstun\n",
			"wgengine/netstack/gro/gro.go":      "package gro\n",
			"util/linuxfw/nftables.go":          "package linuxfw\n",
			"ipn/localapi/pprof.go":             "package localapi\n",
			"ipn/ipnlocal/c2n_pprof.go":         "package ipnlocal\n",
		}
		for rel, content := range mockFiles {
			full := filepath.Join(mockDir, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		for i := range 2 {
			cmd := exec.CommandContext(t.Context(), scriptPath, mockDir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("prune-tailscale-lite.sh run %d failed: %v\n%s", i+1, err, string(out))
			}
		}

		cliRaw, err := os.ReadFile(filepath.Join(mockDir, "cmd/tailscale/cli/cli.go"))
		if err != nil {
			t.Fatalf("read pruned cli.go: %v", err)
		}
		cliText := string(cliRaw)
		for _, want := range []string{"nilOrCall(maybeTailnetLockCmd)", "upCmd", "statusCmd", "exitNodeCmd()", "debugCmd()"} {
			if !strings.Contains(cliText, want) {
				t.Errorf("pruned cli.go missing %q:\n%s", want, cliText)
			}
		}
		if strings.Contains(cliText, "licensesCmd") {
			t.Errorf("pruned cli.go should not contain licensesCmd:\n%s", cliText)
		}
		if _, err := os.Stat(filepath.Join(mockDir, "cmd/tailscale/cli/tailnet-lock.go")); err != nil {
			t.Errorf("expected tailnet-lock.go to be preserved: %v", err)
		}
		if _, err := os.Stat(filepath.Join(mockDir, "cmd/tailscale/cli/debug.go")); !os.IsNotExist(err) {
			t.Errorf("expected debug.go to be deleted, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(mockDir, "cmd/tailscale/cli/debug_lite.go")); err != nil {
			t.Errorf("expected debug_lite.go to exist: %v", err)
		}

		fset := token.NewFileSet()
		for _, rel := range []string{
			"wgengine/netstack/gro/gro_stub.go",
			"net/tstun/wrap_linux.go",
			"net/tstun/wrap_noop.go",
			"util/linuxfw/netfilter_stub.go",
			"ipn/localapi/debugderp.go",
			"cmd/tailscale/cli/debug_lite.go",
		} {
			full := filepath.Join(mockDir, rel)
			raw, err := os.ReadFile(full)
			if err != nil {
				t.Errorf("read generated %s: %v", rel, err)
				continue
			}
			if _, err := parser.ParseFile(fset, full, raw, parser.ParseComments); err != nil {
				t.Errorf("generated %s failed go/parser: %v\n%s", rel, err, string(raw))
			}
		}
	})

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
		"lock --help",
		"lock status --help",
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

	// Guard against Exit Node PeerAPI /dns-query HTTP 404 and missing `tailscale lock` regressions:
	// DESIRED_FEATURES must include exact "dns" and "tailnetlock" features, and CI must fail loudly if TAGS omits them.
	desiredMatch := regexp.MustCompile(`DESIRED_FEATURES="([^"]+)"`).FindStringSubmatch(wfText)
	if len(desiredMatch) != 2 {
		t.Fatalf("tailscale-release.yml missing DESIRED_FEATURES=\"...\" definition")
	}
	hasDNSFeature, hasTailnetLockFeature := false, false
	for feat := range strings.SplitSeq(desiredMatch[1], ",") {
		switch strings.TrimSpace(feat) {
		case "dns":
			hasDNSFeature = true
		case "tailnetlock":
			hasTailnetLockFeature = true
		}
	}
	if !hasDNSFeature {
		t.Errorf("tailscale-release.yml DESIRED_FEATURES=%q must include \"dns\" (required for Exit Node PeerAPI /dns-query)", desiredMatch[1])
	}
	if !hasTailnetLockFeature {
		t.Errorf("tailscale-release.yml DESIRED_FEATURES=%q must include \"tailnetlock\" (required for tailscale lock subcommand and TKA)", desiredMatch[1])
	}
	if !regexp.MustCompile(`(?s)ts_omit_dns[^\n]*\n.{0,240}exit 1`).MatchString(wfText) {
		t.Errorf("tailscale-release.yml missing build-tag guard failing loudly (exit 1) when TAGS contains ts_omit_dns")
	}
	if !regexp.MustCompile(`(?s)\*,tailnetlock,\*[^\n]*\n.{0,240}exit 1`).MatchString(wfText) {
		t.Errorf("tailscale-release.yml missing build-tag guard failing loudly (exit 1) when KEEP_FEATURES lacks tailnetlock")
	}
	if !regexp.MustCompile(`(?s)ts_omit_tailnetlock[^\n]*\n.{0,240}exit 1`).MatchString(wfText) {
		t.Errorf("tailscale-release.yml missing build-tag guard failing loudly (exit 1) when TAGS contains ts_omit_tailnetlock")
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

func TestGoASTStubTool(t *testing.T) {
	root := repoRootDir(t)
	toolSrc := filepath.Join(root, "scripts", "go-ast-stub.go")
	if _, err := os.Stat(toolSrc); err != nil {
		t.Fatalf("missing %s: %v", toolSrc, err)
	}

	binPath := filepath.Join(t.TempDir(), "go-ast-stub")
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, toolSrc)
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build go-ast-stub.go failed: %v\n%s", err, string(out))
	}

	runStub := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binPath, args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	assertParses := func(t *testing.T, path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		fset := token.NewFileSet()
		if _, err := parser.ParseFile(fset, path, raw, parser.ParseComments); err != nil {
			t.Fatalf("generated file %s failed go/parser: %v\n%s", path, err, string(raw))
		}
		return string(raw)
	}

	t.Run("adaptive_debug_http_signatures", func(t *testing.T) {
		for _, tc := range []struct {
			name, sig string
		}{
			{"one_arg", "func startDebugHTTPServer(options DebugOptions) (*http.Server, error)"},
			{"two_arg_v1_14_10", "func startDebugHTTPServer(logger Logger, options DebugOptions) (*http.Server, error)"},
			{"three_arg_future", "func startDebugHTTPServer(ctx context.Context, logger Logger, options DebugOptions) (*http.Server, error)"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				src := "package box\n\nimport (\n\t\"context\"\n\t\"net/http\"\n\t_ \"net/http/pprof\"\n\n\t\"github.com/go-chi/chi/v5\"\n)\n\n" +
					tc.sig + " {\n\t_ = chi.NewRouter()\n\t_ = context.Background()\n\treturn &http.Server{}, nil\n}\n\nfunc helperUnused() { _ = pprof.Index }\n"
				p := filepath.Join(dir, "debug_http.go")
				if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := runStub(t, "-keep-funcs", "startDebugHTTPServer", "-drop-blank-imports", "-mode", "noop", p); err != nil {
					t.Fatalf("stub failed: %v\n%s", err, out)
				}
				got := assertParses(t, p)
				if !strings.Contains(got, tc.sig) {
					t.Errorf("expected preserved signature %q, got:\n%s", tc.sig, got)
				}
				if strings.Contains(got, "net/http/pprof") || strings.Contains(got, "go-chi/chi/v5") || strings.Contains(got, "helperUnused") {
					t.Errorf("expected forbidden imports and helper removed, got:\n%s", got)
				}
				if tc.name != "three_arg_future" && strings.Contains(got, `"context"`) {
					t.Errorf("expected unused context import pruned, got:\n%s", got)
				}
			})
		}
	})

	t.Run("arbitrary_returns_error_shadow_and_guard", func(t *testing.T) {
		dir := t.TempDir()
		src := `package sample

import (
	"fmt"
	"net/http"
	"net/netip"
)

type ServerOptions struct {
	Options struct{ Enabled bool }
}

func MultiRet(errors string) (*int, []byte, map[string]int, http.Handler, netip.AddrPort, bool, int, string, int, int, error) {
	return nil, nil, nil, nil, netip.AddrPort{}, true, 1, fmt.Sprint(errors), 2, 3, nil
}

func NamedRet() (a, b int, err error) {
	return 1, 2, fmt.Errorf("boom")
}

func NewServerWithOptions(options ServerOptions) (http.Handler, error) {
	if !options.Options.Enabled {
		return nil, nil
	}
	return http.NotFoundHandler(), nil
}
`
		p := filepath.Join(dir, "sample.go")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runStub(t,
			"-funcs", "MultiRet,NamedRet,NewServerWithOptions",
			"-mode", "error",
			"-err", "omitted in lite",
			"-guard", "NewServerWithOptions=!options.Options.Enabled",
			p,
		); err != nil {
			t.Fatalf("stub failed: %v\n%s", err, out)
		}
		got := assertParses(t, p)
		for _, want := range []string{`_stubErrors "errors"`, `_stubErrors.New("omitted in lite")`, "if !options.Options.Enabled {", "return _stubRet0, nil"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in:\n%s", want, got)
			}
		}
		if strings.Contains(got, `"fmt"`) {
			t.Errorf("expected unused fmt import pruned:\n%s", got)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/aststubtest\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		buildCheck := exec.CommandContext(t.Context(), "go", "build", ".")
		buildCheck.Dir = dir
		buildCheck.Env = append(os.Environ(), "GOWORK=off")
		if out, err := buildCheck.CombinedOutput(); err != nil {
			t.Fatalf("generated sample failed go build: %v\n%s\n%s", err, string(out), got)
		}
	})

	t.Run("keep_funcs_drops_helpers_and_zip", func(t *testing.T) {
		dir := t.TempDir()
		src := `package clashapi

import "archive/zip"

type Server struct{}

func (s *Server) checkAndDownloadExternalUI() {
	_ = downloadZIPEntry(nil)
}

func downloadZIPEntry(f *zip.File) error {
	_ = f
	return nil
}
`
		p := filepath.Join(dir, "server_resources.go")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runStub(t, "-keep-funcs", "checkAndDownloadExternalUI", "-mode", "noop", p); err != nil {
			t.Fatalf("stub failed: %v\n%s", err, out)
		}
		got := assertParses(t, p)
		if strings.Contains(got, "archive/zip") || strings.Contains(got, "downloadZIPEntry") {
			t.Errorf("expected zip import and helper dropped:\n%s", got)
		}
		if !strings.Contains(got, "func (s *Server) checkAndDownloadExternalUI()") {
			t.Errorf("expected method signature preserved:\n%s", got)
		}
	})

	t.Run("clear_struct_keep_exported_and_error_func", func(t *testing.T) {
		dir := t.TempDir()
		src := `package realm

import (
	"context"
	"net/netip"
	"runtime/pprof"

	"github.com/huin/goupnp"
)

const DefaultTTL = 60

var globalMapper = &PortMapper{}

type helperState struct{ x int }

type PortMapper struct {
	client *goupnp.MaybeRootDevice
	state  helperState
}

func NewPortMapper(ctx context.Context) (*PortMapper, error) {
	_ = pprof.Profiles()
	_ = ctx
	return &PortMapper{}, nil
}

func (m *PortMapper) ExternalAddr() netip.AddrPort { return netip.AddrPort{} }
func (m *PortMapper) internalHelper() error        { return nil }
func (h *helperState) touch()                      {}
`
		p := filepath.Join(dir, "portmap.go")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runStub(t,
			"-clear-struct-fields", "PortMapper",
			"-keep-exported",
			"-drop-unexported-types",
			"-drop-all-vars",
			"-mode", "noop",
			"-error-funcs", "NewPortMapper",
			"-err", "UPnP omitted",
			p,
		); err != nil {
			t.Fatalf("stub failed: %v\n%s", err, out)
		}
		got := assertParses(t, p)
		for _, want := range []string{"const DefaultTTL = 60", "type PortMapper struct{}", "func NewPortMapper(", `UPnP omitted`, "func (m *PortMapper) ExternalAddr() netip.AddrPort"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q:\n%s", want, got)
			}
		}
		for _, bad := range []string{"goupnp", "runtime/pprof", "globalMapper", "helperState", "internalHelper", "touch()"} {
			if strings.Contains(got, bad) {
				t.Errorf("expected %q removed:\n%s", bad, got)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/realmtest\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		buildCheck := exec.CommandContext(t.Context(), "go", "build", ".")
		buildCheck.Dir = dir
		buildCheck.Env = append(os.Environ(), "GOWORK=off")
		if out, err := buildCheck.CombinedOutput(); err != nil {
			t.Fatalf("generated realm failed go build: %v\n%s\n%s", err, string(out), got)
		}
	})

	t.Run("locale_drop_vars_and_custom", func(t *testing.T) {
		dir := t.TempDir()
		src := `package locale

import "golang.org/x/text/language"

var (
	defaultLocale = &Locale{Locale: "en"}
	localeMatcher = language.NewMatcher(nil)
	localeNames   = []string{"en"}
)

type Locale struct {
	Locale  string
	Unknown string
}

func match(localeID string) (string, bool) {
	_, _ = language.ParseAcceptLanguage(localeID)
	return "en", true
}

func (l *Locale) Text() string { return l.Unknown }
`
		p := filepath.Join(dir, "locale.go")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runStub(t, "-drop-vars", "localeMatcher,localeNames", "-custom", `match=return "en", true`, p); err != nil {
			t.Fatalf("stub failed: %v\n%s", err, out)
		}
		got := assertParses(t, p)
		for _, want := range []string{"defaultLocale", "type Locale struct", "Unknown string", `return "en", true`, "func (l *Locale) Text() string"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q:\n%s", want, got)
			}
		}
		for _, bad := range []string{"golang.org/x/text/language", "localeMatcher", "localeNames"} {
			if strings.Contains(got, bad) {
				t.Errorf("expected %q removed:\n%s", bad, got)
			}
		}
	})

	t.Run("preserves_build_tags", func(t *testing.T) {
		dir := t.TempDir()
		src := "//go:build linux\n// +build linux\n\npackage route\n\nimport \"net\"\n\nfunc newHelper() net.Conn { return nil }\n"
		p := filepath.Join(dir, "neighbor.go")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runStub(t, "-funcs", "newHelper", "-mode", "noop", p); err != nil {
			t.Fatalf("stub failed: %v\n%s", err, out)
		}
		got := assertParses(t, p)
		if !strings.HasPrefix(got, "//go:build linux\n") || !strings.Contains(got, "// +build linux") {
			t.Errorf("build tags lost:\n%s", got)
		}
	})

	t.Run("fails_loudly_without_corrupting", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := runStub(t, "-funcs", "Foo", filepath.Join(dir, "missing.go")); err == nil {
			t.Error("expected error for missing file")
		}
		badPath := filepath.Join(dir, "bad.go")
		badSrc := "package p\nfunc broken( {\n"
		if err := os.WriteFile(badPath, []byte(badSrc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runStub(t, "-funcs", "broken", badPath); err == nil {
			t.Error("expected error for invalid syntax")
		}
		if after, _ := os.ReadFile(badPath); string(after) != badSrc {
			t.Errorf("corrupted invalid file: %q", string(after))
		}
		okPath := filepath.Join(dir, "ok.go")
		okSrc := "package p\nfunc RealFunc() {}\n"
		if err := os.WriteFile(okPath, []byte(okSrc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runStub(t, "-funcs", "DoesNotExist", okPath); err == nil {
			t.Error("expected error for missing target function")
		}
		if after, _ := os.ReadFile(okPath); string(after) != okSrc {
			t.Errorf("modified file on missing target error: %q", string(after))
		}
	})
}
