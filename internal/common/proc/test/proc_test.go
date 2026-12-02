// 文件职责：验证 proc 包的硬链接 PID 锁、跨平台存活/僵尸检测与分离进程属性。
package proc_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/proc"
)

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}

func writeFakeProc(t testing.TB, root string, pid int, comm, state, cmdline string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	_ = os.MkdirAll(dir, 0755)
	_ = os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(strconv.Itoa(pid)+" ("+comm+") "+state+" 1 1 1\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0600)
}

func TestAcquireLinkLock_And_ProcessLifecycle(t *testing.T) {
	lockPath, freshLock := filepath.Join(t.TempDir(), "daemon.pid"), filepath.Join(t.TempDir(), "race.pid")
	_ = os.WriteFile(lockPath, []byte("999999"), 0600)
	chk(t, proc.AcquireLinkLock(lockPath, []byte("1001"), func() bool { return false }) == nil, "stale recovery")
	st, err := os.Stat(lockPath)
	chk(t, err == nil && st.Mode().Perm() == 0600 && errors.Is(proc.AcquireLinkLock(lockPath, []byte("1002"), func() bool { return true }), proc.ErrLockHeld), st, err)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if proc.AcquireLinkLock(freshLock, []byte("winner"), func() bool { return true }) == nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	_ = proc.ReadCmdline(os.Getpid())
	_ = proc.PgrepMatch("definitely-nonexistent-proc-xyz-999")
	chk(t, winners.Load() == 1 && !proc.IsAlive(0) && !proc.IsAlive(-5) && proc.IsAlive(os.Getpid()), winners.Load())
	if runtime.GOOS != "windows" {
		cmd := exec.Command("/bin/sleep", "30")
		proc.SetDetachedAttr(cmd)
		chk(t, cmd.SysProcAttr != nil && cmd.Start() == nil, "SetDetachedAttr/Start")
		pid := cmd.Process.Pid
		go func() { _ = cmd.Wait() }()
		chk(t, proc.IsAlive(pid) && proc.TerminateGracefully(pid, 2*time.Second, time.Second) == nil && proc.WaitExit(pid, time.Second), pid)
	}
}

func BenchmarkPgrepMatch(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = proc.PgrepMatch("definitely-nonexistent-proc-xyz-999")
	}
}

func TestPgrepMatchInProcRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFakeProc(t, root, 101, "sing-box", "Z", "/usr/bin/sing-box\x00run\x00")
	z := proc.PgrepMatchInProcRoot(root, "sing-box")
	writeFakeProc(t, root, 202, "sing-box", "S", "/usr/bin/sing-box\x00run\x00")
	writeFakeProc(t, root, 303, "very-long-daemo", "S", "/usr/bin/very-long-daemon-name\x00--flag\x00")
	m1, m2 := proc.PgrepMatchInProcRoot(root, "sing-box"), proc.PgrepMatchInProcRoot(root, "very-long-daemon-name")
	_ = os.RemoveAll(filepath.Join(root, "202"))
	rm := proc.PgrepMatchInProcRoot(root, "sing-box")
	writeFakeProc(t, root, 404, "sing-box", "R", "/usr/bin/sing-box\x00")
	chk(t, !z && m1 && m2 && !rm && proc.PgrepMatchInProcRoot(root, "sing-box"), z, m1, m2, rm)
}

func BenchmarkPgrepMatchInProcRoot_CachedHit(b *testing.B) {
	root := b.TempDir()
	writeFakeProc(b, root, 202, "sing-box", "S", "/usr/bin/sing-box\x00")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !proc.PgrepMatchInProcRoot(root, "sing-box") {
			b.Fatal("expected match")
		}
	}
}

func TestRaiseNoFileLimit_BoundsFallbackAndRace(t *testing.T) {
	t.Parallel()
	errPerm := errors.New("operation not permitted")
	errGet := errors.New("getrlimit failed")

	type setCall struct{ cur, max uint64 }
	for _, tc := range []struct {
		name             string
		target, fallback uint64
		initCur, initMax uint64
		getErr           error
		failAbove        uint64 // if > 0, fail setLimit whenever max > failAbove || cur > failAbove
		failAll          bool
		wantCur, wantMax uint64
		wantErr          bool
		wantCalls        []setCall
	}{
		{
			name: "openwrt_root_1024_4096_to_65536", target: 65536, fallback: 32768,
			initCur: 1024, initMax: 4096, wantCur: 65536, wantMax: 65536,
			wantCalls: []setCall{{65536, 65536}},
		},
		{
			name: "go_runtime_4095_4096_to_65536", target: 65536, fallback: 32768,
			initCur: 4095, initMax: 4096, wantCur: 65536, wantMax: 65536,
			wantCalls: []setCall{{65536, 65536}},
		},
		{
			name: "zero_target_uses_default_65536", target: 0, fallback: 32768,
			initCur: 1024, initMax: 4096, wantCur: 65536, wantMax: 65536,
			wantCalls: []setCall{{65536, 65536}},
		},
		{
			name: "already_at_65536_noop", target: 65536, fallback: 32768,
			initCur: 65536, initMax: 65536, wantCur: 65536, wantMax: 65536,
		},
		{
			name: "already_higher_1048576_never_lowers", target: 65536, fallback: 32768,
			initCur: 1048576, initMax: 1048576, wantCur: 1048576, wantMax: 1048576,
		},
		{
			name: "high_hard_low_soft_preserves_hard", target: 65536, fallback: 32768,
			initCur: 1024, initMax: 1048576, wantCur: 65536, wantMax: 1048576,
			wantCalls: []setCall{{65536, 1048576}},
		},
		{
			name: "go_off_by_one_65535_65536_raises_soft", target: 65536, fallback: 32768,
			initCur: 65535, initMax: 65536, wantCur: 65536, wantMax: 65536,
			wantCalls: []setCall{{65536, 65536}},
		},
		{
			name: "kernel_caps_at_32768_fallback_succeeds", target: 65536, fallback: 32768,
			initCur: 1024, initMax: 4096, failAbove: 32768, wantCur: 32768, wantMax: 32768,
			wantCalls: []setCall{{65536, 65536}, {32768, 32768}},
		},
		{
			name: "non_root_eperm_raises_soft_to_existing_hard", target: 65536, fallback: 32768,
			initCur: 1024, initMax: 4096, failAbove: 4096, wantCur: 4096, wantMax: 4096,
			wantCalls: []setCall{{65536, 65536}, {32768, 32768}, {4096, 4096}},
		},
		{
			name: "all_setrlimit_blocked_returns_current_and_error", target: 65536, fallback: 32768,
			initCur: 4096, initMax: 4096, failAll: true, wantCur: 4096, wantMax: 4096, wantErr: true,
			wantCalls: []setCall{{65536, 65536}, {32768, 32768}},
		},
		{
			name: "invalid_fallback_skipped", target: 65536, fallback: 65536,
			initCur: 4096, initMax: 4096, failAll: true, wantCur: 4096, wantMax: 4096, wantErr: true,
			wantCalls: []setCall{{65536, 65536}},
		},
		{
			name: "getrlimit_error_propagates", target: 65536, fallback: 32768,
			getErr: errGet, wantCur: 0, wantMax: 0, wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []setCall
			gotCur, gotMax, err := proc.RaiseNoFileLimitWith(
				tc.target, tc.fallback,
				func() (uint64, uint64, error) { return tc.initCur, tc.initMax, tc.getErr },
				func(cur, max uint64) error {
					calls = append(calls, setCall{cur, max})
					if tc.failAll || (tc.failAbove > 0 && (cur > tc.failAbove || max > tc.failAbove)) {
						return errPerm
					}
					return nil
				},
			)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			if gotCur != tc.wantCur || gotMax != tc.wantMax {
				t.Fatalf("got (%d,%d), want (%d,%d)", gotCur, gotMax, tc.wantCur, tc.wantMax)
			}
			if len(calls) != len(tc.wantCalls) {
				t.Fatalf("calls=%v, want %v", calls, tc.wantCalls)
			}
			for i := range calls {
				if calls[i] != tc.wantCalls[i] {
					t.Fatalf("call[%d]=%v, want %v", i, calls[i], tc.wantCalls[i])
				}
			}
		})
	}

	// nil callbacks must be safe no-ops
	c, m, err := proc.RaiseNoFileLimitWith(proc.DefaultNoFileLimit, proc.FallbackNoFileLimit, nil, nil)
	chk(t, c == 0 && m == 0 && err == nil, "nil callbacks", c, m, err)

	// concurrent race check & platform wrapper safety
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			gc, gm, gerr := proc.RaiseNoFileLimitWith(
				proc.DefaultNoFileLimit, proc.FallbackNoFileLimit,
				func() (uint64, uint64, error) { return 1024, 4096, nil },
				func(uint64, uint64) error { return nil },
			)
			if gerr != nil || gc != 65536 || gm != 65536 {
				t.Errorf("concurrent raise got (%d,%d,%v)", gc, gm, gerr)
			}
			_, _, _ = proc.RaiseNoFileLimit(proc.DefaultNoFileLimit)
		})
	}
	wg.Wait()
}
