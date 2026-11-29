//go:build !lite

// 文件职责：验证 CLI 舰队子命令拆解树、离线子节点生命周期管理与显式依赖注入剪贴板复制。
package cmd_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/cmd"
	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

func TestCopyConfigToClipboard_ExplicitDIAndRaceSafe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	captured := filepath.Join(dir, "clipboard.txt")
	testkit.WriteFile0600(t, cfgFile, []byte(`{"outbounds":[{"type":"direct"}]}`))

	if copied, err := cmd.CopyConfigToClipboard(cfgFile, cmd.ClipboardDeps{
		GOOS: "darwin", DefaultSingBoxConfigPath: cfgFile,
		CommandRunner: func(string, ...string) *exec.Cmd { return exec.Command("/bin/sh", "-c", `cat > "$1"`, "--", captured) },
	}); err != nil || !copied {
		t.Fatalf("CopyConfigToClipboard = (%v, %v)", copied, err)
	}
	if got, err := os.ReadFile(captured); err != nil || !strings.Contains(string(got), `"direct"`) {
		t.Fatalf("captured = %q err=%v", string(got), err)
	}

	called := false
	noopRunner := func(string, ...string) *exec.Cmd { called = true; return exec.Command("/bin/true") }
	for _, tc := range []struct {
		goos, p string
	}{{"linux", cfgFile}, {"darwin", filepath.Join(dir, "other.json")}} {
		if copied, err := cmd.CopyConfigToClipboard(tc.p, cmd.ClipboardDeps{GOOS: tc.goos, DefaultSingBoxConfigPath: cfgFile, CommandRunner: noopRunner}); err != nil || copied || called {
			t.Fatalf("skip failed (%s): copied=%v err=%v called=%v", tc.goos, copied, err, called)
		}
	}

	if copied, err := cmd.CopyConfigToClipboard(filepath.Join(dir, "missing.json"), cmd.ClipboardDeps{
		GOOS: "darwin", DefaultSingBoxConfigPath: filepath.Join(dir, "missing.json"), CommandRunner: noopRunner,
	}); err == nil || copied {
		t.Fatalf("expected missing file error")
	}
	if copied, err := cmd.CopyConfigToClipboard(cfgFile, cmd.ClipboardDeps{
		GOOS: "darwin", DefaultSingBoxConfigPath: cfgFile, CommandRunner: func(string, ...string) *exec.Cmd { return exec.Command("/bin/sh", "-c", "exit 1") },
	}); err == nil || copied {
		t.Fatalf("expected pbcopy failure error")
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if copied, err := cmd.CopyConfigToClipboard(cfgFile, cmd.ClipboardDeps{
				GOOS: "darwin", DefaultSingBoxConfigPath: cfgFile, CommandRunner: func(string, ...string) *exec.Cmd { return exec.Command("/bin/sh", "-c", "cat >/dev/null") },
			}); err != nil || !copied {
				t.Errorf("concurrent = (%v, %v)", copied, err)
			}
		})
	}
	wg.Wait()
}

func TestFleetSubcommands_OfflineStoreLifecycleAndArgs(t *testing.T) {
	cfgPath := testkit.NewTempConfigYAML(t, "subs: []\n")
	fleetPath := filepath.Join(filepath.Dir(cfgPath), "fleet.yaml")

	flCmd := cmd.NewFleetCmd(cfgPath)
	var names []string
	for _, sub := range flCmd.Commands() {
		names = append(names, sub.Name())
	}
	for _, want := range []string{"list", "add", "remove", "sync", "probe", "doctor", "reset", "update", "new", "heal"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing fleet subcommand %q in %v", want, names)
		}
	}

	for _, args := range [][]string{
		{"--fleet-file", fleetPath, "add", "us1", "--name", "US-West", "--host", "198.51.100.25", "--port", "2222", "--sync=false"},
		{"--fleet-file", fleetPath, "list"},
		{"--fleet-file", fleetPath, "remove", "us1", "--keep-dns"},
	} {
		c := cmd.NewFleetCmd(cfgPath)
		c.SetArgs(args)
		if err := c.Execute(); err != nil {
			t.Fatalf("fleet %v failed: %v", args, err)
		}
	}
	if info, err := os.Stat(fleetPath); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("fleet.yaml stat=(%v, %v)", info, err)
	}

	cmd.ApplyPositionalFleetNewArgs(nil, nil, false, false)
	bsIPv6 := fleet.BootstrapInput{Port: 22, User: "ubuntu"}
	cmd.ApplyPositionalFleetNewArgs([]string{"root@[2001:db8::10]:2200"}, &bsIPv6, true, true)
	if bsIPv6.Host != "2001:db8::10" || bsIPv6.Port != 22 || bsIPv6.User != "ubuntu" {
		t.Fatalf("IPv6 arg: %+v", bsIPv6)
	}
	if host, port, user, ok := cmd.SplitHostPortUser("ops@node.example.com:2222"); !ok || host != "node.example.com" || port != 2222 || user != "ops" {
		t.Fatalf("SplitHostPortUser: %q %d %q %v", host, port, user, ok)
	}
	if _, _, _, badOK := cmd.SplitHostPortUser("   "); badOK {
		t.Fatal("expected empty SplitHostPortUser ok=false")
	}
}
