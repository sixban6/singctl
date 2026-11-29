// 文件职责：验证 CLI 层 `singctl dm start` 低内存自动内嵌合体装配与 `singctl web status/start/restart` 合体模式无缝兼容。
package cmd_test

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/cmd"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestWebCmd_EmbeddedModeStatusStartRestart(t *testing.T) {
	prevState := webui.WebStatePathOverride
	webui.WebStatePathOverride = filepath.Join(t.TempDir(), "no-standalone.pid")
	defer func() { webui.WebStatePathOverride = prevState }()

	var buf bytes.Buffer
	logger.SetOutput(&buf)
	logger.SetColor(false)
	defer logger.SetOutput(os.Stdout)

	var restartCfg string
	var restartCalled atomic.Int32
	deps := cmd.WebCmdDeps{Background: webui.BackgroundDeps{
		EmbeddedStatus: func() (webui.WebState, bool) {
			return webui.WebState{Pid: 9527, Listen: "127.0.0.1:8090", ConfigPath: "/etc/singctl/singctl.yaml", Embedded: true}, true
		},
		RestartDaemon: func(cfgPath string) error { restartCalled.Add(1); restartCfg = cfgPath; return nil },
	}}
	runWeb := func(cfg string, args ...string) {
		buf.Reset()
		c := cmd.NewWebCmdWithDeps("v1.14.161", deps)
		c.PersistentFlags().String("config", cfg, "")
		c.SetArgs(args)
		if err := c.Execute(); err != nil {
			t.Fatalf("web %v failed: %v", args, err)
		}
	}

	runWeb("/etc/singctl/singctl.yaml", "status")
	if !strings.Contains(buf.String(), "WebUI 运行中 (内嵌于守护进程 pid=9527, 低内存单进程合体模式)") {
		t.Fatalf("status=%s", buf.String())
	}
	runWeb("/etc/singctl/singctl.yaml", "start")
	runWeb("/tmp/test-singctl.yaml", "restart")
	if restartCalled.Load() != 1 || restartCfg != "/tmp/test-singctl.yaml" {
		t.Fatalf("restart calls=%d cfg=%q", restartCalled.Load(), restartCfg)
	}
}

func TestBuildUnifiedDaemon_SharesConfigStoreAndInjectsEmbeddedWebUI(t *testing.T) {
	cfgPath := testkit.NewTempConfigYAML(t, "hy2:\n  up: 88\n  down: 300\n")
	cfg, _ := config.Load(cfgPath)
	lowMem := func() (sysinfo.MemInfo, error) {
		return sysinfo.MemInfo{TotalBytes: 491040 * 1024, AvailableBytes: 210260 * 1024}, nil
	}
	zeroVal, emptyEnv := "0", ""
	if _, unified := cmd.BuildUnifiedDaemon(cfg, cfgPath, "v1.14.161", cmd.DaemonStartDeps{ReadMemInfo: lowMem, UnifiedEnvValue: &zeroVal, SkipSignalSetup: true}); unified {
		t.Fatal("SINGCTL_UNIFIED_DAEMON=0 must disable unified daemon")
	}

	readyCh, paths := make(chan string, 1), testDaemonPaths(t)
	d, unifiedOn := cmd.BuildUnifiedDaemon(cfg, cfgPath, "v1.14.161", cmd.DaemonStartDeps{
		ReadMemInfo: lowMem, UnifiedEnvValue: &emptyEnv, WebListen: "127.0.0.1:0", Paths: paths,
		SkipSignalSetup: true, OnWebReady: func(addr string) { readyCh <- addr },
	})
	if !unifiedOn {
		t.Fatal("expected unified daemon auto-enabled")
	}
	lc := d.BuildForegroundLifecycle()
	if err := lc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer lc.Close()

	var actualAddr string
	select {
	case actualAddr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for embedded WebUI")
	}
	resp, err := http.Get("http://" + actualAddr + "/api/auth/check")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if embSt, ok := daemon.ReadWebEmbeddedStateAt(paths.WebEmbeddedFile, paths.StateFile, paths.PidFile, func(int) bool { return true }); !ok || embSt.Listen != actualAddr {
		t.Fatalf("embSt=(%+v, %v) want=%q", embSt, ok, actualAddr)
	}
}

func TestRestartClientServicesAfterSelfUpdate_And_StopSingbox(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		fromWebUI, dmRun, embedded, web bool
		wantDM, wantWeb                 int
	}{
		{"webui_embedded", true, true, true, true, 0, 0}, {"webui_split", true, true, false, true, 1, 0},
		{"cli_embedded", false, true, true, true, 1, 0}, {"cli_split", false, true, false, true, 1, 1},
	} {
		var dmCalls, webCalls int
		cmd.RestartClientServicesAfterSelfUpdate("/etc/singctl/singctl.yaml", tc.fromWebUI, cmd.SelfUpdateRestartDeps{
			IsDaemonRunning: func() bool { return tc.dmRun }, IsEmbeddedWeb: func() bool { return tc.embedded }, IsWebRunning: func() bool { return tc.web },
			RestartDaemon: func(string) error { dmCalls++; return nil }, RestartWeb: func(string) error { webCalls++; return nil },
		})
		if dmCalls != tc.wantDM || webCalls != tc.wantWeb {
			t.Fatalf("%s got (%d, %d) want (%d, %d)", tc.name, dmCalls, webCalls, tc.wantDM, tc.wantWeb)
		}
	}

	for _, tc := range []struct {
		name                           string
		goos                           string
		dmRun                          bool
		wantStopDM, wantReload, wantSB int
		wantNeedsSB                    bool
	}{
		{"linux_unified", "linux", true, 0, 1, 1, false}, {"linux_no_dm", "linux", false, 0, 0, 1, false}, {"darwin_noop", "darwin", false, 0, 0, 0, true},
	} {
		cfgPath := testkit.NewTempConfig(t, &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}}})
		loaded, _ := config.Load(cfgPath)
		var stopDM, reload, stopSB int
		if err := cmd.RunStopSingboxWithDeps(loaded, cfgPath, cmd.StopSingboxDeps{
			GOOS: tc.goos, IsDaemonRunning: func() bool { return tc.dmRun },
			StopDaemon: func() error { stopDM++; return nil }, NotifyReload: func() bool { reload++; return true },
			StopSingBox: func(*config.Config) error { stopSB++; return nil },
		}); err != nil {
			t.Fatal(err)
		}
		if stopDM != tc.wantStopDM || reload != tc.wantReload || stopSB != tc.wantSB {
			t.Fatalf("%s calls=(%d,%d,%d)", tc.name, stopDM, reload, stopSB)
		}
		testkit.AssertPerm0600(t, cfgPath)
		after, _ := config.Load(cfgPath)
		if after.NeedsSingBox() != tc.wantNeedsSB {
			t.Fatalf("%s NeedsSingBox=%v want=%v", tc.name, after.NeedsSingBox(), tc.wantNeedsSB)
		}
		if tc.goos == "linux" {
			if !cmd.ClearSingBoxStoppedState(after, cfgPath) {
				t.Fatal("ClearSingBoxStoppedState failed")
			}
			if restarted, _ := config.Load(cfgPath); !restarted.Gateway.IsSingBoxEnabled() || !restarted.NeedsSingBox() {
				t.Fatal("expected re-enabled sing-box")
			}
		}
	}
}
