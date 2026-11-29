// 文件职责：验证单进程合体守护进程（dm）在由独立 WebUI 触发时的两阶段礼貌等让交接、超时兜底强停、ctx 取消与前台端口重试逻辑。
package cmd_test

import (
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/cmd"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/lifecycle"
	"singctl/internal/testkit"
)

func testDaemonPaths(t *testing.T) daemon.Paths {
	t.Helper()
	dir := t.TempDir()
	return daemon.Paths{
		PidFile: filepath.Join(dir, "dm.pid"), StateFile: filepath.Join(dir, "dm.state"),
		LogFile: filepath.Join(dir, "dm.log"), WebEmbeddedFile: filepath.Join(dir, "web.embedded"), WebLogFile: filepath.Join(dir, "web.log"),
	}
}

func TestBuildUnifiedDaemon_DeferWebHandoff(t *testing.T) {
	lowMem := func() (sysinfo.MemInfo, error) {
		return sysinfo.MemInfo{TotalBytes: 491040 * 1024, AvailableBytes: 210260 * 1024}, nil
	}
	emptyEnv, deferTrue, deferFalse := "", true, false
	cfgPath := testkit.NewTempConfigYAML(t, "hy2:\n  up: 50\n  down: 200\n")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	startHandoff := func(t *testing.T, listen string, deferFlag *bool, timeout time.Duration, isRun func() bool, stopFn func() (bool, error), onReady func(string)) *lifecycle.Group {
		t.Helper()
		d, unified := cmd.BuildUnifiedDaemon(cfg, cfgPath, "v1.14.163-test", cmd.DaemonStartDeps{
			ReadMemInfo: lowMem, UnifiedEnvValue: &emptyEnv, WebListen: listen, Paths: testDaemonPaths(t),
			SkipSignalSetup: true, DeferWebHandoff: deferFlag, WebHandoffTimeout: timeout, WebHandoffPollInterval: 20 * time.Millisecond,
			IsStandaloneWebRunning: isRun, StopStandaloneWeb: stopFn, OnWebReady: onReady,
		})
		if !unified {
			t.Fatal("expected unified daemon enabled")
		}
		lc := d.BuildForegroundLifecycle()
		if err := lc.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		return lc
	}
	waitReady := func(t *testing.T, ch <-chan string, want string) {
		t.Helper()
		select {
		case got := <-ch:
			if want != "" && got != want {
				t.Fatalf("bound=%s want=%s", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for handoff")
		}
	}

	t.Run("polite_wait_until_standalone_exits", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer func() { _ = ln.Close() }()
		var running atomic.Bool
		running.Store(true)
		var stopCalls atomic.Int32
		readyCh := make(chan string, 1)
		startAt := time.Now()
		lc := startHandoff(t, ln.Addr().String(), &deferTrue, 3*time.Second, func() bool { return running.Load() }, func() (bool, error) { stopCalls.Add(1); return true, nil }, func(a string) { readyCh <- a })
		defer lc.Close()
		if time.Since(startAt) > 500*time.Millisecond {
			t.Fatalf("lc.Start blocked %v", time.Since(startAt))
		}
		time.Sleep(120 * time.Millisecond)
		if stopCalls.Load() != 0 {
			t.Fatalf("stopCalls=%d while streaming", stopCalls.Load())
		}
		_ = ln.Close()
		running.Store(false)
		waitReady(t, readyCh, ln.Addr().String())
		if stopCalls.Load() != 0 {
			t.Fatalf("stopCalls=%d after polite handoff", stopCalls.Load())
		}
		resp, err := http.Get("http://" + ln.Addr().String() + "/api/auth/check")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d", resp.StatusCode)
		}
	})

	t.Run("timeout_fallback_and_ctx_cancel_and_immediate_and_addrinuse", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer func() { _ = ln.Close() }()
		var running atomic.Bool
		running.Store(true)
		var stops atomic.Int32
		readyCh := make(chan string, 1)
		lc := startHandoff(t, ln.Addr().String(), &deferTrue, 120*time.Millisecond, func() bool { return running.Load() }, func() (bool, error) { stops.Add(1); _ = ln.Close(); running.Store(false); return true, nil }, func(a string) { readyCh <- a })
		waitReady(t, readyCh, "")
		_ = lc.Close()
		if stops.Load() != 1 {
			t.Fatalf("expected 1 StopStandaloneWeb, got %d", stops.Load())
		}

		var cancelStops atomic.Int32
		lc2 := startHandoff(t, "127.0.0.1:0", &deferTrue, 5*time.Second, func() bool { return true }, func() (bool, error) { cancelStops.Add(1); return true, nil }, nil)
		time.Sleep(60 * time.Millisecond)
		t0 := time.Now()
		if err := lc2.Close(); err != nil || time.Since(t0) > time.Second || cancelStops.Load() != 0 {
			t.Fatalf("lc2.Close err=%v took=%v stops=%d", err, time.Since(t0), cancelStops.Load())
		}

		var immStops atomic.Int32
		immReady := make(chan string, 1)
		lc3 := startHandoff(t, "127.0.0.1:0", &deferFalse, 0, func() bool { return true }, func() (bool, error) { immStops.Add(1); return true, nil }, func(a string) { immReady <- a })
		waitReady(t, immReady, "")
		_ = lc3.Close()
		if immStops.Load() != 1 {
			t.Fatalf("expected 1 immediate stop, got %d", immStops.Load())
		}

		ln4, _ := net.Listen("tcp", "127.0.0.1:0")
		defer func() { _ = ln4.Close() }()
		var fgStops atomic.Int32
		fgReady := make(chan string, 1)
		lc4 := startHandoff(t, ln4.Addr().String(), &deferTrue, 3*time.Second, func() bool { return false }, func() (bool, error) { fgStops.Add(1); return false, nil }, func(a string) { fgReady <- a })
		defer lc4.Close()
		time.Sleep(120 * time.Millisecond)
		_ = ln4.Close()
		waitReady(t, fgReady, ln4.Addr().String())
		if fgStops.Load() != 0 {
			t.Fatalf("fgStops=%d", fgStops.Load())
		}
	})
}
