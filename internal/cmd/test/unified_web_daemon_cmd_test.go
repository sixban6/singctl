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
	"singctl/internal/webui"
)

func TestWebCmd_EmbeddedModeStatusStartRestart(t *testing.T) {
	tmpDir := t.TempDir()
	prevState := webui.WebStatePathOverride
	webui.WebStatePathOverride = filepath.Join(tmpDir, "no-standalone.pid")
	defer func() { webui.WebStatePathOverride = prevState }()

	var buf bytes.Buffer
	logger.SetOutput(&buf)
	logger.SetColor(false)
	defer logger.SetOutput(os.Stdout)

	var restartCfg string
	var restartCalled atomic.Int32

	deps := cmd.WebCmdDeps{
		Background: webui.BackgroundDeps{
			EmbeddedStatus: func() (webui.WebState, bool) {
				return webui.WebState{
					Pid:        9527,
					Listen:     "127.0.0.1:8090",
					ConfigPath: "/etc/singctl/singctl.yaml",
					Embedded:   true,
				}, true
			},
			RestartDaemon: func(cfgPath string) error {
				restartCalled.Add(1)
				restartCfg = cfgPath
				return nil
			},
		},
	}

	// 1. `singctl web status` displays exact unified mode message
	statusRoot := cmd.NewWebCmdWithDeps("v1.14.161", deps)
	statusRoot.PersistentFlags().String("config", "/etc/singctl/singctl.yaml", "")
	statusRoot.SetArgs([]string{"status"})
	if err := statusRoot.Execute(); err != nil {
		t.Fatalf("web status failed: %v", err)
	}
	out := buf.String()
	wantStatus := "WebUI 运行中 (内嵌于守护进程 pid=9527, 低内存单进程合体模式)"
	if !strings.Contains(out, wantStatus) {
		t.Fatalf("expected status output containing %q, got:\n%s", wantStatus, out)
	}

	// 2. `singctl web start` returns nil idempotently without spawning a 2nd process
	buf.Reset()
	startRoot := cmd.NewWebCmdWithDeps("v1.14.161", deps)
	startRoot.PersistentFlags().String("config", "/etc/singctl/singctl.yaml", "")
	startRoot.SetArgs([]string{"start"})
	if err := startRoot.Execute(); err != nil {
		t.Fatalf("web start in embedded mode must succeed idempotently: %v", err)
	}

	// 3. `singctl web restart` smoothly delegates to daemon.RestartDaemon
	buf.Reset()
	restartRoot := cmd.NewWebCmdWithDeps("v1.14.161", deps)
	restartRoot.PersistentFlags().String("config", "/tmp/test-singctl.yaml", "")
	restartRoot.SetArgs([]string{"restart"})
	if err := restartRoot.Execute(); err != nil {
		t.Fatalf("web restart in embedded mode failed: %v", err)
	}
	if restartCalled.Load() != 1 || restartCfg != "/tmp/test-singctl.yaml" {
		t.Fatalf("expected RestartDaemon(/tmp/test-singctl.yaml) called once, got calls=%d cfg=%q", restartCalled.Load(), restartCfg)
	}
}

func TestBuildUnifiedDaemon_SharesConfigStoreAndInjectsEmbeddedWebUI(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "singctl.yaml")
	if err := os.WriteFile(cfgPath, []byte("hy2:\n  up: 88\n  down: 300\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Explicit SINGCTL_UNIFIED_DAEMON=0 disables unified mode even on n60pro RAM
	zeroVal := "0"
	_, unifiedOff := cmd.BuildUnifiedDaemon(cfg, cfgPath, "v1.14.161", cmd.DaemonStartDeps{
		ReadMemInfo: func() (sysinfo.MemInfo, error) {
			return sysinfo.MemInfo{TotalBytes: 491040 * 1024, AvailableBytes: 210260 * 1024}, nil
		},
		UnifiedEnvValue: &zeroVal,
		SkipSignalSetup: true,
	})
	if unifiedOff {
		t.Fatal("expected SINGCTL_UNIFIED_DAEMON=0 to disable unified daemon")
	}

	// Case 2: Auto-enabled on n60pro RAM -> starts real embedded WebUI sharing config.Store inside daemon lifecycle!
	readyCh := make(chan string, 1)
	emptyEnv := ""
	paths := daemon.Paths{
		PidFile:         filepath.Join(tmpDir, "dm.pid"),
		StateFile:       filepath.Join(tmpDir, "dm.state"),
		LogFile:         filepath.Join(tmpDir, "dm.log"),
		WebEmbeddedFile: filepath.Join(tmpDir, "web.embedded"),
		WebLogFile:      filepath.Join(tmpDir, "web.log"),
	}
	d, unifiedOn := cmd.BuildUnifiedDaemon(cfg, cfgPath, "v1.14.161", cmd.DaemonStartDeps{
		ReadMemInfo: func() (sysinfo.MemInfo, error) {
			return sysinfo.MemInfo{TotalBytes: 491040 * 1024, AvailableBytes: 210260 * 1024}, nil
		},
		UnifiedEnvValue: &emptyEnv,
		WebListen:       "127.0.0.1:0",
		Paths:           paths,
		SkipSignalSetup: true,
		OnWebReady: func(addr string) {
			readyCh <- addr
		},
	})
	if !unifiedOn {
		t.Fatal("expected unified daemon auto-enabled on n60pro RAM")
	}

	lc := d.BuildForegroundLifecycle()
	if err := lc.Start(t.Context()); err != nil {
		t.Fatalf("unified daemon lifecycle Start failed: %v", err)
	}
	defer lc.Close()

	var actualAddr string
	select {
	case actualAddr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for embedded WebUI inside daemon to bind and signal ready")
	}

	resp, err := http.Get("http://" + actualAddr + "/api/auth/check")
	if err != nil {
		t.Fatalf("HTTP GET to embedded WebUI failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from embedded WebUI, got %d", resp.StatusCode)
	}

	embSt, ok := daemon.ReadWebEmbeddedStateAt(paths.WebEmbeddedFile, paths.StateFile, paths.PidFile, func(int) bool { return true })
	if !ok || embSt.Listen != actualAddr {
		t.Fatalf("expected web.embedded updated with actual bound addr %q, got ok=%v st=%+v", actualAddr, ok, embSt)
	}
}

func TestRestartClientServicesAfterSelfUpdate_TableDriven(t *testing.T) {
	cases := []struct {
		name              string
		fromWebUI         bool
		daemonRunning     bool
		embedded          bool
		webRunning        bool
		wantDaemonRestart int
		wantWebRestart    int
	}{
		{
			name:              "webui_trigger_in_embedded_unified_mode_defers_to_detached_restart",
			fromWebUI:         true,
			daemonRunning:     true,
			embedded:          true,
			webRunning:        true,
			wantDaemonRestart: 0,
			wantWebRestart:    0,
		},
		{
			name:              "webui_trigger_in_split_mode_restarts_daemon_only",
			fromWebUI:         true,
			daemonRunning:     true,
			embedded:          false,
			webRunning:        true,
			wantDaemonRestart: 1,
			wantWebRestart:    0,
		},
		{
			name:              "cli_trigger_in_embedded_unified_mode_restarts_daemon_once",
			fromWebUI:         false,
			daemonRunning:     true,
			embedded:          true,
			webRunning:        true,
			wantDaemonRestart: 1,
			wantWebRestart:    0,
		},
		{
			name:              "cli_trigger_in_split_mode_restarts_both_daemon_and_web",
			fromWebUI:         false,
			daemonRunning:     true,
			embedded:          false,
			webRunning:        true,
			wantDaemonRestart: 1,
			wantWebRestart:    1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dmCalls, webCalls int
			deps := cmd.SelfUpdateRestartDeps{
				IsDaemonRunning: func() bool { return tc.daemonRunning },
				IsEmbeddedWeb:   func() bool { return tc.embedded },
				IsWebRunning:    func() bool { return tc.webRunning },
				RestartDaemon: func(cfgPath string) error {
					if cfgPath != "/etc/singctl/singctl.yaml" {
						t.Fatalf("unexpected cfgPath=%q", cfgPath)
					}
					dmCalls++
					return nil
				},
				RestartWeb: func(cfgPath string) error {
					if cfgPath != "/etc/singctl/singctl.yaml" {
						t.Fatalf("unexpected cfgPath=%q", cfgPath)
					}
					webCalls++
					return nil
				},
			}

			cmd.RestartClientServicesAfterSelfUpdate("/etc/singctl/singctl.yaml", tc.fromWebUI, deps)
			if dmCalls != tc.wantDaemonRestart || webCalls != tc.wantWebRestart {
				t.Fatalf("got (daemonRestarts=%d, webRestarts=%d), want (%d, %d)",
					dmCalls, webCalls, tc.wantDaemonRestart, tc.wantWebRestart)
			}
		})
	}
}

func TestRunStopSingboxWithDeps_PreservesEmbeddedWebUIAndPersistsStop(t *testing.T) {
	cases := []struct {
		name             string
		goos             string
		daemonRunning    bool
		wantStopDaemon   int
		wantNotifyReload int
		wantStopSingBox  int
		wantNeedsSingBox bool
	}{
		{
			name:             "linux_unified_embedded_webui_never_kills_daemon_and_persists_stop",
			goos:             "linux",
			daemonRunning:    true,
			wantStopDaemon:   0,
			wantNotifyReload: 1,
			wantStopSingBox:  1,
			wantNeedsSingBox: false,
		},
		{
			name:             "linux_daemon_not_running_still_persists_stop_without_reload",
			goos:             "linux",
			daemonRunning:    false,
			wantStopDaemon:   0,
			wantNotifyReload: 0,
			wantStopSingBox:  1,
			wantNeedsSingBox: false,
		},
		{
			name:             "darwin_gui_noop_preserves_config",
			goos:             "darwin",
			daemonRunning:    false,
			wantStopDaemon:   0,
			wantNotifyReload: 0,
			wantStopSingBox:  0,
			wantNeedsSingBox: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			cfgPath := filepath.Join(tmpDir, "singctl.yaml")
			initialCfg := &config.Config{
				Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}},
			}
			if err := config.Save(cfgPath, initialCfg); err != nil {
				t.Fatalf("save initial config: %v", err)
			}
			loaded, err := config.Load(cfgPath)
			if err != nil {
				t.Fatalf("load initial config: %v", err)
			}

			var stopDaemonCalls, reloadCalls, stopSBCalls int
			deps := cmd.StopSingboxDeps{
				GOOS:            tc.goos,
				IsDaemonRunning: func() bool { return tc.daemonRunning },
				StopDaemon:      func() error { stopDaemonCalls++; return nil },
				NotifyReload:    func() bool { reloadCalls++; return true },
				StopSingBox:     func(*config.Config) error { stopSBCalls++; return nil },
			}

			if err := cmd.RunStopSingboxWithDeps(loaded, cfgPath, deps); err != nil {
				t.Fatalf("RunStopSingboxWithDeps failed: %v", err)
			}
			if stopDaemonCalls != tc.wantStopDaemon {
				t.Fatalf("StopDaemon called %d times, want %d (must NEVER kill embedded WebUI daemon)", stopDaemonCalls, tc.wantStopDaemon)
			}
			if reloadCalls != tc.wantNotifyReload {
				t.Fatalf("NotifyReload called %d times, want %d", reloadCalls, tc.wantNotifyReload)
			}
			if stopSBCalls != tc.wantStopSingBox {
				t.Fatalf("StopSingBox called %d times, want %d", stopSBCalls, tc.wantStopSingBox)
			}

			st, err := os.Stat(cfgPath)
			if err != nil {
				t.Fatalf("stat config: %v", err)
			}
			if st.Mode().Perm() != 0600 {
				t.Fatalf("expected config perm 0600, got %04o", st.Mode().Perm())
			}

			after, err := config.Load(cfgPath)
			if err != nil {
				t.Fatalf("reload config after stop: %v", err)
			}
			if after.NeedsSingBox() != tc.wantNeedsSingBox {
				t.Fatalf("after stop NeedsSingBox()=%v, want %v (SingBoxEnabled=%v)",
					after.NeedsSingBox(), tc.wantNeedsSingBox, after.Gateway.IsSingBoxEnabled())
			}

			if tc.goos == "linux" {
				if !cmd.ClearSingBoxStoppedState(after, cfgPath) {
					t.Fatalf("expected ClearSingBoxStoppedState to restore enabled state")
				}
				restarted, err := config.Load(cfgPath)
				if err != nil {
					t.Fatalf("reload config after clear: %v", err)
				}
				if !restarted.Gateway.IsSingBoxEnabled() || !restarted.NeedsSingBox() {
					t.Fatalf("expected re-enabled sing-box after ClearSingBoxStoppedState")
				}
			}
		})
	}
}
