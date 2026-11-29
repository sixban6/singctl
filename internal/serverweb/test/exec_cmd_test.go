// 文件职责：覆盖服务端服务动作编排、Caddy 热重载回退、配置预检拒绝与重载失败 0600 自动回滚边界单测。
package serverweb_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

type recordedCmdCall struct {
	kind, name string
	args       []string
}

type fakeServiceCmdRunner struct {
	mu          sync.Mutex
	calls       []recordedCmdCall
	runErrFn    func(callIdx int, name string, args []string) error
	outputErrFn func(callIdx int, name string, args []string) ([]byte, error)
}

func (f *fakeServiceCmdRunner) Run(_ context.Context, _ time.Duration, name string, args ...string) error {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, recordedCmdCall{"run", name, append([]string(nil), args...)})
	fn := f.runErrFn
	f.mu.Unlock()
	if fn != nil {
		return fn(idx, name, args)
	}
	return nil
}

func (f *fakeServiceCmdRunner) CombinedOutput(_ context.Context, _ time.Duration, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, recordedCmdCall{"output", name, append([]string(nil), args...)})
	fn := f.outputErrFn
	f.mu.Unlock()
	if fn != nil {
		return fn(idx, name, args)
	}
	return nil, nil
}

func (f *fakeServiceCmdRunner) snapshotCalls() []recordedCmdCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedCmdCall(nil), f.calls...)
}

func newTestServerWithRunner(t *testing.T, runner execx.Runner, cfgPaths map[string]string, sbBin string) (*serverweb.Server, string) {
	t.Helper()
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) { o.Password = "TestPassword123" })
	srv.SetDeps(serverweb.Deps{CmdRunner: runner, ServiceConfigPaths: cfgPaths, SingBoxBin: sbBin})
	return srv, tmpDir
}

func doAuthedServiceJSON(t *testing.T, srv *serverweb.Server, method, path, body string) int {
	t.Helper()
	return testkit.DoServerReq(t, srv, method, path, body, "opsadmin", "TestPassword123").Code
}

func TestServerWebExec_TableDrivenBoundaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}

	t.Run("normal_runner_handleAction_and_caddy_reload_fallback", func(t *testing.T) {
		if out, err := execx.CombinedOutput(t.Context(), 2*time.Second, "/bin/sh", "-c", "printf 'srv-ok'"); err != nil || string(out) != "srv-ok" {
			t.Fatalf("CombinedOutput=(%q,%v)", string(out), err)
		}
		fake := &fakeServiceCmdRunner{runErrFn: func(_ int, name string, args []string) error {
			if name == "caddy" && len(args) > 0 && args[0] == "reload" {
				return errors.New("admin endpoint unavailable")
			}
			return nil
		}}
		srv, _ := newTestServerWithRunner(t, fake, nil, "")
		if code := doAuthedServiceJSON(t, srv, http.MethodPost, "/api/server/action", `{"action":"restart-singbox"}`); code != http.StatusOK {
			t.Fatalf("restart-singbox=%d", code)
		}
		if code := doAuthedServiceJSON(t, srv, http.MethodPost, "/api/server/service/action", `{"service":"caddy","action":"reload"}`); code != http.StatusOK {
			t.Fatalf("caddy reload=%d", code)
		}
		calls := fake.snapshotCalls()
		if len(calls) != 3 || calls[2].name != "systemctl" || strings.Join(calls[2].args, " ") != "reload caddy" {
			t.Fatalf("calls=%+v", calls)
		}
	})

	t.Run("nil_ctx_empty_name_bad_requests_and_timeout", func(t *testing.T) {
		if err := (execx.DefaultRunner{}).Run(nil, 0, "/bin/sh", "-c", "true"); err != nil { //nolint:staticcheck
			t.Fatal(err)
		}
		if err := execx.Run(t.Context(), 0, "   "); err == nil {
			t.Fatal("expected error for empty binary")
		}
		fake := &fakeServiceCmdRunner{}
		srv, _ := newTestServerWithRunner(t, fake, nil, "")
		if code := doAuthedServiceJSON(t, srv, http.MethodPost, "/api/server/action", `{broken`); code != http.StatusBadRequest {
			t.Fatalf("bad json=%d", code)
		}
		if code := doAuthedServiceJSON(t, srv, http.MethodPost, "/api/server/service/action", `{"service":"unknown","action":"restart"}`); code != http.StatusBadRequest {
			t.Fatalf("unknown svc=%d", code)
		}
		if len(fake.snapshotCalls()) != 0 {
			t.Fatal("expected 0 runner calls")
		}
		for _, fn := range []func() error{
			func() error { return execx.Run(t.Context(), 80*time.Millisecond, "/bin/sh", "-c", "sleep 2") },
			func() error {
				_, e := execx.CombinedOutput(t.Context(), 80*time.Millisecond, "/bin/sh", "-c", "sleep 2")
				return e
			},
		} {
			start := time.Now()
			if err := fn(); err == nil || time.Since(start) > 600*time.Millisecond {
				t.Fatalf("timeout check: err=%v elapsed=%v", err, time.Since(start))
			}
		}
	})

	t.Run("update_service_config_precheck_and_rollback", func(t *testing.T) {
		oldCfg, newCfg := `{"log":{"level":"info"},"outbounds":[{"tag":"orig"}]}`, `{"log":{"level":"warn"},"outbounds":[{"tag":"new"}]}`
		body := `{"service":"singbox","content":"` + strings.ReplaceAll(newCfg, `"`, `\"`) + `"}`

		fakeFail := &fakeServiceCmdRunner{outputErrFn: func(int, string, []string) ([]byte, error) { return []byte("invalid syntax"), errors.New("exit 1") }}
		srv1, dir1 := newTestServerWithRunner(t, fakeFail, nil, "")
		sb1 := filepath.Join(dir1, "singbox.json")
		testkit.WriteFile0600(t, sb1, []byte(oldCfg))
		srv1.SetDeps(serverweb.Deps{CmdRunner: fakeFail, ServiceConfigPaths: map[string]string{"singbox": sb1}, SingBoxBin: "/usr/local/bin/fake-sing-box"})
		if code := doAuthedServiceJSON(t, srv1, http.MethodPut, "/api/server/service/config", body); code != http.StatusBadRequest {
			t.Fatalf("precheck=%d", code)
		}
		if got, _ := os.ReadFile(sb1); string(got) != oldCfg {
			t.Fatalf("precheck modified config: %q", string(got))
		}

		runCount := 0
		fakeRollback := &fakeServiceCmdRunner{runErrFn: func(int, string, []string) error {
			runCount++
			if runCount == 1 {
				return context.DeadlineExceeded
			}
			return nil
		}}
		srv2, dir2 := newTestServerWithRunner(t, fakeRollback, nil, "")
		sb2 := filepath.Join(dir2, "singbox.json")
		testkit.WriteFile0600(t, sb2, []byte(oldCfg))
		srv2.SetDeps(serverweb.Deps{CmdRunner: fakeRollback, ServiceConfigPaths: map[string]string{"singbox": sb2}, SingBoxBin: "/usr/local/bin/fake-sing-box"})
		if code := doAuthedServiceJSON(t, srv2, http.MethodPut, "/api/server/service/config", body); code != http.StatusInternalServerError {
			t.Fatalf("reload=%d", code)
		}
		got2, _ := os.ReadFile(sb2)
		testkit.AssertPerm0600(t, sb2)
		if string(got2) != oldCfg || runCount != 2 {
			t.Fatalf("rollback=%q runCount=%d", string(got2), runCount)
		}
	})

	t.Run("concurrent_handlers_race_safe", func(t *testing.T) {
		srv, _ := newTestServerWithRunner(t, &fakeServiceCmdRunner{}, nil, "")
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				testkit.AssertStatus(t, testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/action", `{"action":"restart-caddy"}`, "opsadmin", "TestPassword123"), http.StatusOK)
			})
		}
		wg.Wait()
	})
}
