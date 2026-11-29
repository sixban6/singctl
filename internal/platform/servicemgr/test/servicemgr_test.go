// 文件职责：覆盖平台服务托管适配器（Systemd / Procd / Noop / Mock）、单元名与环境变量防注入校验、批量状态查询与立即启停及并发安全测试。
package servicemgr_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/platform/servicemgr"
)

type fakeCmdRunner struct {
	mu      sync.Mutex
	calls   []string
	failOn  map[string]error
	outText map[string]string
}

func newFakeRunner() *fakeCmdRunner {
	return &fakeCmdRunner{failOn: map[string]error{}, outText: map[string]string{}}
}

func (f *fakeCmdRunner) record(name string, args ...string) string {
	k := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, k)
	return k
}

func (f *fakeCmdRunner) Run(_ context.Context, _ time.Duration, name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failOn[f.record(name, args...)]
}

func (f *fakeCmdRunner) CombinedOutput(_ context.Context, _ time.Duration, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.record(name, args...)
	return []byte(f.outText[k]), f.failOn[k]
}

func (f *fakeCmdRunner) callStrings() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func TestServiceMgr_UnitValidationAndEnvRendering(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, name := range []string{"sing-box", "singctl-sub", "singctl-ui.service", "tailscaled", "caddy@prod", "wireproxy_0"} {
		if err := servicemgr.ValidateUnitName(name); err != nil {
			t.Fatalf("valid %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"", "   ", "../evil", "foo/bar", "a;rm -rf /", "foo bar", "-dash-flag", "a\nb", "foo`id`", "foo$(id)"} {
		if err := servicemgr.ValidateUnitName(name); err == nil {
			t.Fatalf("invalid %q accepted", name)
		}
	}

	// Procd & Systemd deterministic sorted Env rendering + idempotency + empty env preservation
	dir := t.TempDir()
	runner := newFakeRunner()
	pMgr, sMgr := servicemgr.NewProcd(runner, dir), servicemgr.NewSystemdWithDir(runner, dir)
	env := map[string]string{"GOMEMLIMIT": "44MiB", "GOGC": "50"}

	pSpec := servicemgr.UnitSpec{
		Name: "sing-box", ProcdPath: filepath.Join(dir, "sing-box"), Env: env,
		ProcdBody: "#!/bin/sh /etc/rc.common\nSTART=99\nUSE_PROCD=1\nstart_service() {\n    procd_open_instance \"sing-box\"\n    procd_set_param command /usr/bin/sing-box run\n    procd_close_instance\n}\n",
	}
	if err := pMgr.InstallUnit(ctx, pSpec); err != nil {
		t.Fatal(err)
	}
	pBytes, _ := os.ReadFile(pSpec.ProcdPath)
	pGot := string(pBytes)
	if !strings.Contains(pGot, "procd_set_param env GOGC=50 GOMEMLIMIT=44MiB") || strings.Index(pGot, "procd_set_param env") > strings.Index(pGot, "procd_close_instance") {
		t.Fatalf("bad procd env render:\n%s", pGot)
	}
	pSpec.ProcdBody = pGot
	if pAgain, err := servicemgr.RenderProcdBody(pSpec); err != nil || strings.Count(pAgain, "procd_set_param env") != 1 {
		t.Fatalf("procd env not idempotent: err=%v\n%s", err, pAgain)
	}

	sSpec := servicemgr.UnitSpec{
		Name: "sing-box", SystemdPath: filepath.Join(dir, "sing-box.service"), Env: env,
		SystemdBody: "[Unit]\nDescription=sb\n\n[Service]\nType=simple\nExecStart=/usr/bin/sing-box run\n\n[Install]\nWantedBy=multi-user.target\n",
	}
	if err := sMgr.InstallUnit(ctx, sSpec); err != nil {
		t.Fatal(err)
	}
	sBytes, _ := os.ReadFile(sSpec.SystemdPath)
	sGot := string(sBytes)
	if !strings.Contains(sGot, `Environment="GOGC=50"`) || !strings.Contains(sGot, `Environment="GOMEMLIMIT=44MiB"`) ||
		strings.Index(sGot, `Environment="GOGC=50"`) <= strings.Index(sGot, "[Service]") || strings.Index(sGot, `Environment="GOGC=50"`) >= strings.Index(sGot, "[Install]") {
		t.Fatalf("bad systemd env render:\n%s", sGot)
	}
	sSpec.SystemdBody = sGot
	if sAgain, err := servicemgr.RenderSystemdBody(sSpec); err != nil || strings.Count(sAgain, `Environment="GOMEMLIMIT=44MiB"`) != 1 {
		t.Fatalf("systemd env not idempotent: err=%v\n%s", err, sAgain)
	}

	orig := "[Unit]\nDescription=NoEnv\n"
	if g1, err := servicemgr.RenderSystemdBody(servicemgr.UnitSpec{Name: "x", SystemdBody: orig}); err != nil || g1 != orig {
		t.Fatal("empty env mutated systemd body")
	}
	if g2, err := servicemgr.RenderProcdBody(servicemgr.UnitSpec{Name: "x", ProcdBody: orig}); err != nil || g2 != orig {
		t.Fatal("empty env mutated procd body")
	}

	// Malicious Env injection rejection across ValidateEnvMap, Procd, Systemd & Mock without writing files
	mock := servicemgr.NewMock()
	for _, bad := range []map[string]string{
		{"": "1"}, {"1BAD": "1"}, {"BAD KEY": "1"}, {"BAD=KEY": "1"}, {"A;id": "1"}, {"A\nExecStart": "1"},
		{"K": "v\nExecStart=/bin/evil"}, {"K": "v\r\nfoo"}, {"K": "v\x00null"}, {"K": "$(id)"}, {"K": "`id`"}, {"K": "v; rm -rf /"}, {"K": "v' || evil"},
	} {
		bp, bs := filepath.Join(dir, "bad-p"), filepath.Join(dir, "bad-s.service")
		if servicemgr.ValidateEnvMap(bad) == nil ||
			pMgr.InstallUnit(ctx, servicemgr.UnitSpec{Name: "bad-p", ProcdPath: bp, ProcdBody: "#!/bin/sh\n", Env: bad}) == nil ||
			sMgr.InstallUnit(ctx, servicemgr.UnitSpec{Name: "bad-s", SystemdPath: bs, SystemdBody: "[Service]\n", Env: bad}) == nil ||
			mock.InstallUnit(ctx, servicemgr.UnitSpec{Name: "bad-m", Env: bad}) == nil {
			t.Fatalf("expected injection error for %v", bad)
		}
		if _, err := os.Stat(bp); !os.IsNotExist(err) {
			t.Fatal("Procd wrote file on invalid env")
		}
		if _, err := os.Stat(bs); !os.IsNotExist(err) {
			t.Fatal("Systemd wrote file on invalid env")
		}
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _ = servicemgr.RenderSystemdBody(servicemgr.UnitSpec{Name: "sb", SystemdBody: "[Service]\nExecStart=/usr/bin/sing-box\n", Env: env})
			_, _ = servicemgr.RenderProcdBody(servicemgr.UnitSpec{Name: "sb", ProcdBody: "start_service() {\n    procd_close_instance\n}\n", Env: env})
		})
	}
	wg.Wait()
}

func TestServiceMgr_SystemdProcdNoopAndMockLifecycles(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. Systemd lifecycle + missing unit idempotency + injection guard
	sDir := t.TempDir()
	sRun := newFakeRunner()
	sMgr := servicemgr.NewSystemdWithDir(sRun, sDir)
	uPath := filepath.Join(sDir, "singctl-sub.service")
	sSpec := servicemgr.UnitSpec{Name: "singctl-sub", SystemdPath: uPath, SystemdBody: "[Unit]\nDescription=SubHub\n"}
	if sMgr.Kind() != servicemgr.InitSystemd || sMgr.InstallUnit(ctx, sSpec) != nil {
		t.Fatal("Systemd InstallUnit failed")
	}
	if fi, err := os.Stat(uPath); err != nil || fi.Mode().Perm() != 0644 {
		t.Fatalf("unit mode=%v err=%v", fi, err)
	}
	if calls := sRun.callStrings(); len(calls) < 3 || calls[0] != "systemctl daemon-reload" || calls[1] != "systemctl enable singctl-sub" || calls[2] != "systemctl restart singctl-sub" {
		t.Fatalf("unexpected systemd install calls: %v", calls)
	}
	if !sMgr.IsActive(ctx, "singctl-sub") {
		t.Fatal("expected IsActive true")
	}
	sRun.failOn["systemctl is-active --quiet singctl-sub"] = errors.New("inactive")
	if sMgr.IsActive(ctx, "singctl-sub") || sMgr.Start(ctx, "singctl-sub") != nil || sMgr.Reload(ctx, "singctl-sub") != nil ||
		sMgr.ReloadOrRestart(ctx, "singctl-sub") != nil || sMgr.Disable(ctx, "singctl-sub") != nil || sMgr.RemoveUnit(ctx, sSpec) != nil {
		t.Fatal("systemd lifecycle action failed")
	}
	if _, err := os.Stat(uPath); !os.IsNotExist(err) {
		t.Fatal("unit not removed")
	}
	sRun2 := newFakeRunner()
	sMgr2 := servicemgr.NewSystemdWithDir(sRun2, sDir)
	if sMgr2.Stop(ctx, "missing") != nil || sMgr2.Restart(ctx, "missing") != nil || len(sRun2.callStrings()) != 0 || sMgr.Start(ctx, "bad;id") == nil {
		t.Fatal("missing unit idempotency or injection guard failed")
	}

	// 2. Procd lifecycle + rc.d IsEnabled + cleanup
	pRoot := t.TempDir()
	initDir, rcdDir := filepath.Join(pRoot, "init.d"), filepath.Join(pRoot, "rc.d")
	_ = os.MkdirAll(initDir, 0755)
	_ = os.MkdirAll(rcdDir, 0755)
	pRun := newFakeRunner()
	pMgr := servicemgr.NewProcd(pRun, initDir)
	iPath := filepath.Join(initDir, "singctl-sub")
	pSpec := servicemgr.UnitSpec{Name: "singctl-sub", ProcdPath: iPath, ProcdBody: "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\n"}
	if pMgr.Kind() != servicemgr.InitProcd || pMgr.InstallUnit(ctx, pSpec) != nil {
		t.Fatal("Procd InstallUnit failed")
	}
	if fi, err := os.Stat(iPath); err != nil || fi.Mode().Perm() != 0755 {
		t.Fatalf("procd mode=%v err=%v", fi, err)
	}
	pRun.outText[iPath+" status"] = "running\n"
	if !pMgr.IsActive(ctx, "singctl-sub") || pMgr.Start(ctx, "singctl-sub") != nil || pMgr.Reload(ctx, "singctl-sub") != nil ||
		pMgr.ReloadOrRestart(ctx, "singctl-sub") != nil || pMgr.DaemonReload(ctx) != nil || pMgr.IsEnabled(ctx, "singctl-sub") || pMgr.IsEnabled(ctx, "bad;id") {
		t.Fatal("procd lifecycle/IsEnabled failed")
	}
	rcdLink := filepath.Join(rcdDir, "S99singctl-sub")
	_ = os.Symlink(iPath, rcdLink)
	if !pMgr.IsEnabled(ctx, "singctl-sub") || pMgr.RemoveUnit(ctx, pSpec) != nil || pMgr.IsEnabled(ctx, "singctl-sub") {
		t.Fatal("procd rc.d enable/remove failed")
	}
	if _, err := os.Stat(rcdLink); !os.IsNotExist(err) {
		t.Fatal("rc.d symlink not removed")
	}
	if pMgr.IsActive(ctx, "missing-svc") || pMgr.Stop(ctx, "missing-svc") != nil || pMgr.Restart(ctx, "missing-svc") != nil {
		t.Fatal("procd missing script idempotency failed")
	}

	// 3. Noop & Mock managers (including IsEnabled & race safety)
	noop := servicemgr.NewNoop()
	if noop.Kind() != servicemgr.InitUnknown || noop.IsActive(ctx, "sb") || noop.IsEnabled(ctx, "sb") ||
		noop.DaemonReload(ctx) != nil || noop.RemoveUnit(ctx, servicemgr.UnitSpec{Name: "sb"}) != nil ||
		noop.Start(ctx, "sb") == nil || noop.Stop(ctx, "sb") == nil || noop.Restart(ctx, "sb") == nil ||
		noop.Reload(ctx, "sb") == nil || noop.ReloadOrRestart(ctx, "sb") == nil || noop.Enable(ctx, "sb") == nil ||
		noop.Disable(ctx, "sb") == nil || noop.InstallUnit(ctx, servicemgr.UnitSpec{Name: "sb"}) == nil {
		t.Fatal("NoopManager contract mismatch")
	}

	mock := servicemgr.NewMock()
	if mock.Kind() != servicemgr.InitSystemd || mock.IsEnabled(ctx, "a") || mock.Enable(ctx, "a") != nil || !mock.IsEnabled(ctx, "a") ||
		mock.Disable(ctx, "a") != nil || mock.IsEnabled(ctx, "a") || mock.InstallUnit(ctx, servicemgr.UnitSpec{Name: "a"}) != nil || !mock.IsEnabled(ctx, "a") ||
		mock.RemoveUnit(ctx, servicemgr.UnitSpec{Name: "a"}) != nil || mock.IsEnabled(ctx, "a") {
		t.Fatal("MockManager IsEnabled lifecycle mismatch")
	}
	mock.SetEnabled("a", true)
	if !mock.IsEnabled(ctx, "a") {
		t.Fatal("SetEnabled(true) failed")
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			n := "svc-a"
			if i%2 == 1 {
				n = "svc-b"
			}
			_ = mock.Enable(ctx, n)
			_ = mock.Start(ctx, n)
			_ = mock.Reload(ctx, n)
			_ = mock.ReloadOrRestart(ctx, n)
			_ = mock.Restart(ctx, n)
			_ = mock.IsActive(ctx, n)
			_ = mock.Stop(ctx, n)
			_ = mock.Disable(ctx, n)
			_ = mock.DaemonReload(ctx)
			_ = mock.InstallUnit(ctx, servicemgr.UnitSpec{Name: n})
			_ = mock.RemoveUnit(ctx, servicemgr.UnitSpec{Name: n})
		})
	}
	wg.Wait()
	if len(mock.Calls()) == 0 {
		t.Fatal("expected MockManager calls")
	}
}

func TestSystemd_BatchShowPropertiesAndTimers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw := "\nId=caddy.service\nActiveState=active\nMainPID=568\nActiveEnterTimestamp=Mon 2026-11-16 15:06:25 EST\n\nId=sing-box.service\nActiveState=active\nMainPID=571\nActiveEnterTimestamp=\n\nId=singctl-sub.service\nActiveState=inactive\nMainPID=0\nActiveEnterTimestamp=n/a\n\nId=wireproxy.service\nActiveState=active\nMainPID=983\nActiveEnterTimestamp=Mon 2026-11-16 15:07:37 EST\n"
	parsed := servicemgr.ParseSystemdShowBatch(raw)
	if len(parsed) != 4 || !parsed["caddy"].Running || parsed["caddy"].PID != "568" || parsed["sing-box"].ActiveEnterTimestamp != "" || parsed["singctl-sub"].Running || parsed["singctl-sub"].PID != "" {
		t.Fatalf("ParseSystemdShowBatch mismatch: %+v", parsed)
	}
	if len(servicemgr.ParseSystemdShowBatch("   \n\ninvalid\n")) != 0 {
		t.Fatal("expected empty map on invalid input")
	}

	runner := newFakeRunner()
	runner.outText["systemctl show --property=Id,ActiveState,MainPID,ActiveEnterTimestamp caddy sing-box"] = raw
	runner.outText["systemctl show singctl-heal.timer --property=NextElapseUSecRealtime,LastTriggerUSec"] = "NextElapseUSecRealtime=Tue 2026-11-24 04:00:00 UTC\nLastTriggerUSec=n/a\n"
	runner.failOn["systemctl enable --now broken.timer"] = errors.New("exit 1")
	runner.outText["systemctl enable --now broken.timer"] = "not found"
	mgr := servicemgr.NewSystemdWithDir(runner, t.TempDir())

	if got := mgr.ShowUnitsBatch(ctx, time.Second, "caddy", "sing-box"); !got["caddy"].Running || got["caddy"].PID != "568" {
		t.Fatalf("ShowUnitsBatch mismatch: %+v", got)
	}
	prev := len(runner.callStrings())
	if len(mgr.ShowUnitsBatch(ctx, time.Second)) != 0 || len(mgr.ShowUnitsBatch(ctx, time.Second, "caddy", "bad;id")) != 0 || len(runner.callStrings()) != prev {
		t.Fatal("empty or invalid ShowUnitsBatch should make zero systemctl calls")
	}
	failRunner := newFakeRunner()
	failRunner.failOn["systemctl show --property=Id,ActiveState,MainPID,ActiveEnterTimestamp caddy"] = errors.New("down")
	if len(servicemgr.NewSystemdWithDir(failRunner, t.TempDir()).ShowUnitsBatch(ctx, time.Second, "caddy")) != 0 {
		t.Fatal("expected empty map on failed command")
	}

	for _, tc := range []struct {
		out  string
		want bool
	}{{"enabled\n", true}, {"static\n", true}, {"disabled\n", false}} {
		runner.outText["systemctl is-enabled singctl-heal.timer"] = tc.out
		if mgr.IsEnabled(ctx, "singctl-heal.timer") != tc.want {
			t.Fatalf("IsEnabled(%q) mismatch", tc.out)
		}
	}
	if mgr.IsEnabled(ctx, "-bad-flag") || mgr.EnableNow(ctx, "singctl-heal.timer") != nil || mgr.DisableNow(ctx, "singctl-heal.timer") != nil ||
		mgr.EnableNow(ctx, "evil;rm") == nil || mgr.DisableNow(ctx, "../evil") == nil || mgr.EnableNow(ctx, "broken.timer") == nil {
		t.Fatal("EnableNow/DisableNow/IsEnabled checks failed")
	}
	props, err := mgr.ShowProperties(ctx, time.Second, "singctl-heal.timer", "NextElapseUSecRealtime", "LastTriggerUSec")
	if err != nil || props["NextElapseUSecRealtime"] != "Tue 2026-11-24 04:00:00 UTC" || props["LastTriggerUSec"] != "" {
		t.Fatalf("ShowProperties=(%+v,%v)", props, err)
	}
	if _, err := mgr.ShowProperties(ctx, time.Second, "singctl-heal.timer"); err == nil {
		t.Fatal("expected empty props error")
	}
	if _, err := mgr.ShowProperties(ctx, time.Second, "bad;unit", "ActiveState"); err == nil {
		t.Fatal("expected bad unit error")
	}
	if _, err := mgr.ShowProperties(ctx, time.Second, "singctl-heal.timer", "Bad;Prop"); err == nil {
		t.Fatal("expected bad prop error")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_ = mgr.ShowUnitsBatch(ctx, time.Second, "caddy", "sing-box")
			_, _ = mgr.ShowProperties(ctx, time.Second, "singctl-heal.timer", "NextElapseUSecRealtime", "LastTriggerUSec")
			_ = mgr.IsEnabled(ctx, "singctl-heal.timer")
		})
	}
	wg.Wait()
}
