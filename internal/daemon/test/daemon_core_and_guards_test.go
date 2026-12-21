// 文件职责：覆盖守护进程自动更新、开机自启动、三阶段生命周期、进程/状态/环境、旁路由托管、双引擎 DNS 守护、容灾 WAN 门控、Webhook 告警及 WebUI 保活测试。
package daemon_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/audit"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/notify"
	"singctl/internal/ntp"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"singctl/internal/singbox/sboption"
	"singctl/internal/smartdns"
	"singctl/internal/sqm"
	"singctl/internal/testkit"
	"singctl/internal/vlan"
)

const baseSBJSON = `{"dns":{"servers":[{"tag":"dns_local","type":"https","server":"223.5.5.5","server_port":443,"path":"/dns-query"}],"disable_cache":true,"optimistic":false,"rules":[{"rule_set":["geosite-ad1"],"action":"reject"}]},"route":{"rule_set":[{"tag":"geosite-ad1","type":"remote","format":"binary","url":"https://example.com/ad1.srs"}],"rules":[{"rule_set":["geosite-ad1"],"action":"reject"}]},"experimental":{"cache_file":{"enabled":true,"store_dns":false}}}`

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}
func raceN(n int, fn func()) {
	var wg sync.WaitGroup
	for range n {
		wg.Go(fn)
	}
	wg.Wait()
}
func testDaemonPaths(dir string) daemon.Paths {
	return daemon.Paths{PidFile: filepath.Join(dir, "dm.pid"), StateFile: filepath.Join(dir, "dm.state"), LogFile: filepath.Join(dir, "dm.log"), WebLogFile: filepath.Join(dir, "web.log"), WebEmbeddedFile: filepath.Join(dir, "web.embedded")}
}
func newTestDaemon(t *testing.T, cfg *config.Config, muts ...func(*daemon.DaemonOptions)) (*daemon.Daemon, daemon.Paths) {
	t.Helper()
	paths := testDaemonPaths(t.TempDir())
	if cfg == nil {
		cfg = &config.Config{}
	}
	opts := daemon.DaemonOptions{Paths: paths, SkipSignalSetup: true}
	for _, fn := range muts {
		fn(&opts)
	}
	return daemon.NewDaemonWithOptions(cfg, opts), paths
}
func startLC(t *testing.T, d *daemon.Daemon) {
	t.Helper()
	lc := d.BuildForegroundLifecycle()
	testkit.AssertNoErr(t, lc.Start(t.Context()))
	t.Cleanup(func() { _ = lc.Close() })
}
func pidHooks(o *daemon.DaemonOptions) {
	o.PidWriter, o.PidRemover = func() error { return daemon.WritePidFileAt(o.Paths.PidFile) }, func() error { return daemon.RemovePidFileAt(o.Paths.PidFile) }
}
func noopPidHooks(o *daemon.DaemonOptions) {
	o.PidWriter, o.PidRemover = func() error { return nil }, func() error { return nil }
}
func fixedMem(tot, av uint64) func() (sysinfo.MemInfo, error) {
	return func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: tot, AvailableBytes: av}, nil }
}

type stubAutoUpdateTarget struct {
	id        string
	enabledFn func(*config.Config) bool
	runFn     func(context.Context, *config.Config) (daemon.AutoUpdateCheckResult, error)
	calls     atomic.Int32
}

func (s *stubAutoUpdateTarget) ID() string                      { return s.id }
func (s *stubAutoUpdateTarget) DisplayName() string             { return s.id }
func (s *stubAutoUpdateTarget) Enabled(cfg *config.Config) bool { return s.enabledFn(cfg) }
func (s *stubAutoUpdateTarget) Run(ctx context.Context, cfg *config.Config) (daemon.AutoUpdateCheckResult, error) {
	s.calls.Add(1)
	return s.runFn(ctx, cfg)
}

func TestAutoUpdater_DisableOrderCooldownAndDefaults(t *testing.T) {
	t.Parallel()
	t0 := &stubAutoUpdateTarget{id: daemon.AutoUpdateComponentSingBox, enabledFn: func(cfg *config.Config) bool { return cfg.Watchdog.AutoUpdate.SingBox }, runFn: func(context.Context, *config.Config) (daemon.AutoUpdateCheckResult, error) {
		t.Fatal("must not run")
		return daemon.AutoUpdateCheckResult{}, nil
	}}
	u0 := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{Targets: []daemon.AutoUpdateTarget{t0}, StateStore: daemon.NewStateStore(testDaemonPaths(t.TempDir()))})
	now := time.Date(2026, 11, 27, 20, 0, 0, 0, time.UTC)
	var order []string
	var events []daemon.WatchdogEventRecord
	mk := func(id string, res daemon.AutoUpdateCheckResult) *stubAutoUpdateTarget {
		return &stubAutoUpdateTarget{id: id, enabledFn: func(c *config.Config) bool { return c.Watchdog.AutoUpdate.IsEnabled(id) }, runFn: func(context.Context, *config.Config) (daemon.AutoUpdateCheckResult, error) {
			order = append(order, id)
			return res, nil
		}}
	}
	sb, agh := mk(daemon.AutoUpdateComponentSingBox, daemon.AutoUpdateCheckResult{Component: daemon.AutoUpdateComponentSingBox, Installed: true, Updated: true, CurrentVersion: "1.14.0", LatestVersion: "1.14.1", Message: "ok"}), mk(daemon.AutoUpdateComponentAdGuard, daemon.AutoUpdateCheckResult{Component: daemon.AutoUpdateComponentAdGuard, Skipped: true})
	ts, sc := mk(daemon.AutoUpdateComponentTailscale, daemon.AutoUpdateCheckResult{Component: daemon.AutoUpdateComponentTailscale, Installed: true, Skipped: true}), mk(daemon.AutoUpdateComponentSingCtl, daemon.AutoUpdateCheckResult{Component: daemon.AutoUpdateComponentSingCtl, Installed: true, CurrentVersion: "v1.14.206", LatestVersion: "v1.14.206", Message: "latest"})
	store2 := daemon.NewStateStore(testDaemonPaths(t.TempDir()))
	u := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{Targets: []daemon.AutoUpdateTarget{sb, agh, ts, sc}, Now: func() time.Time { return now }, StateStore: store2, OnEvent: func(ev daemon.WatchdogEventRecord) { events = append(events, ev) }})
	cfg := &config.Config{Watchdog: config.WatchdogConfig{AutoUpdate: config.ComponentAutoUpdateConfig{SingBox: true, SingCtl: true, IntervalHours: 12}}}
	res := u.RunOnce(t.Context(), cfg, false)
	ev1, ord1, snap := len(events), slices.Clone(order), store2.Load()
	now = now.Add(6 * time.Hour)
	r6 := u.RunOnce(t.Context(), cfg, false)
	now = now.Add(6*time.Hour + time.Minute)
	r12 := u.RunOnce(t.Context(), cfg, false)
	store3 := daemon.NewStateStore(testDaemonPaths(t.TempDir()))
	var failNext atomic.Bool
	failNext.Store(true)
	tgt := &stubAutoUpdateTarget{
		id: daemon.AutoUpdateComponentTailscale, enabledFn: func(c *config.Config) bool { return c.Watchdog.AutoUpdate.Tailscale },
		runFn: func(context.Context, *config.Config) (daemon.AutoUpdateCheckResult, error) {
			time.Sleep(15 * time.Millisecond)
			if failNext.Load() {
				return daemon.AutoUpdateCheckResult{Component: daemon.AutoUpdateComponentTailscale, Installed: true}, errors.New("timeout")
			}
			return daemon.AutoUpdateCheckResult{Component: daemon.AutoUpdateComponentTailscale, Installed: true, CurrentVersion: "1.94.2", LatestVersion: "1.94.2"}, nil
		},
	}
	u3 := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{Targets: []daemon.AutoUpdateTarget{tgt}, Now: func() time.Time { return now }, StateStore: store3, FailureCooldown: 2 * time.Hour})
	cfgTS := &config.Config{Watchdog: config.WatchdogConfig{AutoUpdate: config.ComponentAutoUpdateConfig{Tailscale: true}}}
	raceN(6, func() { u3.RunOnce(t.Context(), cfgTS, false) })
	cd0 := len(u3.RunOnce(t.Context(), cfgTS, false)) == 0 && tgt.calls.Load() == 1 && store3.Load().AutoUpdate[daemon.AutoUpdateComponentTailscale].Status == "failed"
	now = now.Add(90 * time.Minute)
	cd1 := len(u3.RunOnce(t.Context(), cfgTS, false)) == 0
	failNext.Store(false)
	now = now.Add(45 * time.Minute)
	def := daemon.DefaultAutoUpdateTargets(nil)
	chk(t, len(u0.RunOnce(t.Context(), &config.Config{}, false)) == 0 && t0.calls.Load() == 0 &&
		slices.Equal(ord1, []string{daemon.AutoUpdateComponentSingBox, daemon.AutoUpdateComponentSingCtl}) && len(res) == 2 && res[0].Updated && !res[1].Updated &&
		agh.calls.Load() == 0 && ts.calls.Load() == 0 && snap.AutoUpdate[daemon.AutoUpdateComponentSingBox].Status == "updated" && ev1 == 1 &&
		len(r6) == 0 && len(r12) == 2 && cd0 && cd1 && len(u3.RunOnce(t.Context(), cfgTS, false)) == 1 && store3.Load().AutoUpdate[daemon.AutoUpdateComponentTailscale].LastError == "" &&
		len(def) == 4 && def[0].ID() == daemon.AutoUpdateComponentSingBox && def[3].ID() == daemon.AutoUpdateComponentSingCtl && !def[0].Enabled(&config.Config{}), "autoupdater")
}

type stubCmdRunner struct{ calls []string }

func (s *stubCmdRunner) Run(_ context.Context, _ time.Duration, n string, a ...string) error {
	s.calls = append(s.calls, n+" "+strings.Join(a, " "))
	return nil
}
func (s *stubCmdRunner) CombinedOutput(ctx context.Context, d time.Duration, n string, a ...string) ([]byte, error) {
	return nil, s.Run(ctx, d, n, a...)
}

func TestAutoStart_UnitSpecReconcileAndBootInit(t *testing.T) {
	t.Parallel()
	spec, err := daemon.BuildAutoStartUnitSpec("/usr/bin/singctl", "/etc/singctl/singctl.yaml")
	testkit.AssertNoErr(t, err)
	for _, bad := range [][2]string{{"", "/etc/singctl/singctl.yaml"}, {"/usr/bin/singctl", ""}, {"singctl", "/etc/singctl/singctl.yaml"}, {"/usr/bin/singctl", "singctl.yaml"}, {"/usr/bin/singctl\nrm -rf /", "/etc/singctl/singctl.yaml"}, {"/usr/bin/singctl", "/etc/singctl/singctl.yaml;id"}, {"/usr/bin/`id`", "/etc/singctl/singctl.yaml"}, {"/usr/bin/singctl", "/etc/singctl/$(id).yaml"}, {"/usr/bin/singctl", `/etc/singctl/"evil".yaml`}} {
		_, e := daemon.BuildAutoStartUnitSpec(bad[0], bad[1])
		chk(t, e != nil, bad)
	}
	ctx := t.Context()
	depsMock := daemon.AutoStartDeps{GOOS: "linux", ConfigPath: filepath.Join(t.TempDir(), "singctl.yaml"), ExecutablePath: "/usr/bin/singctl", ServiceMgr: servicemgr.NewMock(), ReadMemInfo: fixedMem(256<<20, 128<<20)}
	cfgMock := &config.Config{}
	st0 := daemon.InspectAutoStartStatus(ctx, cfgMock, depsMock)
	stOn, err := daemon.ReconcileAutoStart(ctx, cfgMock, true, depsMock)
	_, err2 := daemon.ReconcileAutoStart(ctx, cfgMock, true, depsMock)
	stOff, err3 := daemon.ReconcileAutoStart(ctx, cfgMock, false, depsMock)
	root := t.TempDir()
	initDir, rcdDir, rcCommon := filepath.Join(root, "init.d"), filepath.Join(root, "rc.d"), filepath.Join(root, "rc.common")
	writeFiles(root, map[string]string{"init.d/.k": "", "rc.d/.k": "", "rc.common": "#!/bin/sh\n"}, 0755)
	depsProcd := daemon.AutoStartDeps{GOOS: "linux", ConfigPath: filepath.Join(root, "singctl.yaml"), ExecutablePath: "/usr/bin/singctl", ProcdInitDir: initDir, RcCommonPath: rcCommon, ServiceMgr: servicemgr.NewProcd(&stubCmdRunner{}, initDir), ReadMemInfo: fixedMem(2<<30, 1536<<20)}
	cfgP := &config.Config{}
	stP, errP := daemon.ReconcileAutoStart(ctx, cfgP, true, depsProcd)
	initScript := filepath.Join(initDir, daemon.AutoStartServiceName)
	testkit.AssertNoErr(t, os.Symlink(initScript, filepath.Join(rcdDir, "S99"+daemon.AutoStartServiceName)))
	stC := daemon.InspectAutoStartStatus(ctx, cfgP, depsProcd)
	stPOff, errOff := daemon.ReconcileAutoStart(ctx, cfgP, false, depsProcd)
	_, sErr := os.Stat(initScript)
	cfgDis := &config.Config{}
	cfgDis.Watchdog.SetAutoStart(false)
	sbC, dmC, webC, netW := 0, 0, 0, 0
	testkit.AssertNoErr(t, daemon.RunBootInit(ctx, cfgDis, daemon.BootInitDeps{SingBoxConfigExists: func() bool { return true }, StartSingBox: func(context.Context) error { sbC++; return nil }, StartDaemon: func(context.Context) error { dmC++; return nil }, StartWeb: func(context.Context) error { webC++; return nil }}))
	testkit.AssertNoErr(t, daemon.RunBootInit(ctx, &config.Config{}, daemon.BootInitDeps{SingBoxConfigExists: func() bool { return true }, IsSingBoxRunning: func() bool { return true }, IsDaemonRunning: func() bool { return true }, IsLowMemory: func() bool { return true }, WaitNetworkReady: func(context.Context) error { netW++; return nil }, StartSingBox: func(context.Context) error { sbC++; return nil }}))
	chk(t, spec.Name == daemon.AutoStartServiceName && strings.Contains(spec.ProcdBody, "USE_PROCD=1") && strings.Contains(spec.ProcdBody, "ulimit -n 65536") && strings.Contains(spec.ProcdBody, `"/usr/bin/singctl" --config "/etc/singctl/singctl.yaml" dm boot-init`) && strings.Contains(spec.SystemdBody, "LimitNOFILE=65536") && strings.Contains(spec.SystemdBody, `ExecStart="/usr/bin/singctl" --config "/etc/singctl/singctl.yaml" dm boot-init --worker`) &&
		st0.Supported && st0.Mode == "unified_low_memory" && st0.LowMemory && err == nil && stOn.Enabled && stOn.ServiceInstalled && err2 == nil && err3 == nil && !stOff.Enabled && !cfgMock.Watchdog.IsAutoStartEnabled() &&
		errP == nil && stP.InitSystem == "procd" && stP.Mode == "standard" && stC.Enabled && stC.ServiceEnabled && errOff == nil && !stPOff.Enabled && os.IsNotExist(sErr) &&
		sbC+dmC+webC+netW == 0 && daemon.IsBootInitSatisfied(cfgDis, daemon.BootInitDeps{}), "autostart")
	for _, tc := range []struct {
		hasCfg, lowMem, failSB, wantErr bool
		wantSB, wantDM, wantW           int
	}{{true, true, false, false, 1, 0, 0}, {true, false, false, false, 1, 0, 1}, {false, true, false, false, 0, 1, 0}, {false, false, false, false, 0, 0, 1}, {true, true, true, true, 2, 1, 0}} {
		var sbR, dmR, webR bool
		var sbN, dmN, webN int
		err := daemon.RunBootInit(ctx, &config.Config{}, daemon.BootInitDeps{
			SingBoxConfigExists: func() bool { return tc.hasCfg }, IsSingBoxRunning: func() bool { return sbR }, IsDaemonRunning: func() bool { return dmR }, IsStandaloneWebRunning: func() bool { return webR },
			IsLowMemory: func() bool { return tc.lowMem }, WaitNetworkReady: func(context.Context) error { return nil }, RetryAttempts: 2, RetryDelay: time.Millisecond,
			StartSingBox: func(context.Context) error {
				if sbN++; tc.failSB {
					return errors.New("not ready")
				}
				sbR, dmR = true, true
				return nil
			},
			StartDaemon: func(context.Context) error { dmN++; dmR = true; return nil }, StartWeb: func(context.Context) error { webN++; webR = true; return nil },
		})
		chk(t, (err != nil) == tc.wantErr && sbN == tc.wantSB && dmN == tc.wantDM && webN == tc.wantW, tc, sbN, dmN, webN, err)
	}
}

func TestLifecycleStateProcExecAndEnv(t *testing.T) {
	var pidW, pidR bool
	d1, p1 := newTestDaemon(t, nil, func(o *daemon.DaemonOptions) {
		o.Version, o.PidWriter, o.PidRemover = "v1.0.0-test", func() error { pidW = true; return nil }, func() error { pidR = true; return nil }
	})
	lc1 := d1.BuildForegroundLifecycle()
	testkit.AssertNoErr(t, lc1.Start(t.Context()))
	testkit.AssertPerm0600(t, p1.LogFile)
	startOK := pidW && d1.HasOpenLogFile()
	testkit.AssertNoErr(t, lc1.Close())
	sentinel := errors.New("pid lock busy")
	d2, _ := newTestDaemon(t, nil, func(o *daemon.DaemonOptions) {
		o.PidWriter, o.PidRemover = func() error { return sentinel }, func() error { t.Fatal("must not call"); return nil }
	})
	for _, tc := range [][2]string{{"/usr/bin/singctl", "singctl"}, {"/usr/bin/singctl (deleted)", "singctl"}, {"/usr/local/bin/singctl.backup", "singctl"}, {"/usr/local/bin/singctl.backup.backup", "singctl"}, {"/tmp/singctl.exe.backup", "singctl"}, {"", "singctl"}} {
		chk(t, daemon.SanitizeProcName(tc[0]) == tc[1], tc)
	}
	dmArgs, pidPath := []string{"/usr/bin/singctl", "--config", "/etc/singctl/singctl.yaml", "dm", "start"}, filepath.Join(t.TempDir(), daemon.PidFileName)
	testkit.AssertNoErr(t, daemon.WritePidFileAt(pidPath))
	testkit.AssertPerm0600(t, pidPath)
	pid, err := daemon.ReadDaemonPidAt(pidPath)
	pA, pB := testDaemonPaths(t.TempDir()), testDaemonPaths(t.TempDir())
	sA, sB := daemon.NewStateStore(pA), daemon.NewStateStore(pB)
	sA.Update(func(s *daemon.DaemonRuntimeSnapshot) { s.DaemonVersion, s.Total = "vA", 3 })
	sB.Update(func(s *daemon.DaemonRuntimeSnapshot) { s.DaemonVersion, s.Total = "vB", 7 })
	testkit.AssertPerm0600(t, pA.StateFile)
	var idx atomic.Int32
	raceN(8, func() {
		sA.AppendEvent(daemon.WatchdogEventRecord{Action: "TEST", Healthy: true, Summary: string(rune('A' + idx.Add(1)))})
		_ = sA.Load()
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dns-secret" {
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Status": 0, "Answer": []map[string]any{{"Name": "cn.bing.com", "Type": 1, "TTL": 60, "data": "198.51.100.77"}}})
	}))
	defer srv.Close()
	badDNS, _, _ := daemon.CheckDNSHealthAgainstEndpoints([]string{srv.URL}, "wrong")
	okDNS, lat, det := daemon.CheckDNSHealthAgainstEndpoints([]string{srv.URL}, "dns-secret")
	chk(t, startOK && pidR && !d1.HasOpenLogFile() && errors.Is(d2.BuildForegroundLifecycle().Start(t.Context()), sentinel) && !d2.HasOpenLogFile() &&
		daemon.IsDaemonStartCmdline(dmArgs) && !daemon.IsConflictingSingctlSubcommand(dmArgs) && daemon.IsDaemonStartCmdline([]string{"singctl", "-c", "/etc/singctl/singctl.yaml", "daemon", "start"}) &&
		!daemon.IsDaemonStartCmdline([]string{"/usr/bin/singctl", "web", "start", "-l", ":8090"}) && daemon.IsConflictingSingctlSubcommand([]string{"/usr/bin/singctl", "web", "start", "-l", ":8090"}) &&
		daemon.IsConflictingSingctlSubcommand([]string{"/usr/local/bin/singctl", "-c", "/etc/singctl/singctl.yaml", "sr", "ui"}) && err == nil && pid == os.Getpid() &&
		sA.Load().DaemonVersion == "vA" && sB.Load().Total == 7 && daemon.IsKeyWatchdogLogLine("[2026-11-22 12:00:00] [WATCHDOG] action=RESTART") &&
		daemon.IsKeyWatchdogLogLine("2026/11/22 [INFO] [GroupFailover] switched") && !daemon.IsKeyWatchdogLogLine("2026/11/22 [INFO] routine heartbeat debug") && !badDNS && okDNS && lat > 0 && det != "", "lifecycle/state/dns")
	if runtime.GOOS != "windows" {
		out, e1 := daemon.OutputCmdTimeout(t.Context(), 2*time.Second, "/bin/sh", "-c", "printf 'hello-daemon'")
		e2 := daemon.RunCmdTimeoutIO(t.Context(), 2*time.Second, nil, nil, nil, "/bin/sh", "-c", "true")
		//nolint:staticcheck
		outNil, e3 := daemon.CombinedOutputCmdTimeout(nil, 0, "/bin/sh", "-c", "printf 'ok'")
		outInj, e4 := daemon.OutputCmdTimeout(t.Context(), 2*time.Second, "/bin/echo", "safe; echo PWNED")
		_, eEmpty := daemon.OutputCmdTimeout(t.Context(), -time.Second, "")
		_, eEmpty2 := daemon.CombinedOutputCmdTimeout(t.Context(), 0, "")
		eBlank := daemon.RunCmdTimeoutIO(t.Context(), 0, nil, nil, nil, "   ")
		start := time.Now()
		_, eTO := daemon.CombinedOutputCmdTimeout(t.Context(), 80*time.Millisecond, "/bin/sh", "-c", "sleep 2")
		subDir := t.TempDir()
		cfgSB, fakeSB := filepath.Join(subDir, "config.json"), filepath.Join(subDir, "fake-sb.sh")
		testkit.WriteFile0600(t, cfgSB, []byte(`{"outbounds":[{"tag":"orig"}]}`))
		_ = os.WriteFile(fakeSB, []byte("#!/bin/sh\nsleep 2\n"), 0700)
		dSub, _ := newTestDaemon(t, nil, func(o *daemon.DaemonOptions) {
			o.SubSyncCheckTimeout, o.SubSyncBinOverride = 80*time.Millisecond, fakeSB
		})
		tmpOut, _, eSub := dSub.PreValidateSubSyncConfig(cfgSB, `{"outbounds":[{"tag":"new"}]}`)
		gotSB, _ := os.ReadFile(cfgSB)
		chk(t, e1 == nil && string(out) == "hello-daemon" && e2 == nil && e3 == nil && string(outNil) == "ok" && e4 == nil && strings.TrimSpace(string(outInj)) == "safe; echo PWNED" &&
			eEmpty != nil && eEmpty2 != nil && eBlank != nil && eTO != nil && time.Since(start) <= 600*time.Millisecond && eSub != nil && tmpOut == "" && string(gotSB) == `{"outbounds":[{"tag":"orig"}]}`, "cmd/subsync")
	}
	envMap := func(env []string) map[string]string {
		m := map[string]string{}
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		env  []string
		want string
	}{{[]string{"PATH=/usr/bin", "SINGCTL_FROM_WEBUI=1"}, "1"}, {[]string{"PATH=/usr/bin", "SINGCTL_DEFER_WEB_HANDOFF=1", "SINGCTL_DAEMONIZED=0"}, "1"}, {[]string{"PATH=/usr/bin", "SINGCTL_FROM_WEBUI=0"}, ""}, {nil, ""}} {
		gm := envMap(daemon.BuildDaemonSpawnEnv(tc.env))
		chk(t, gm["SINGCTL_DAEMONIZED"] == "1" && gm[daemon.EnvDeferWebHandoff] == tc.want, tc.env)
	}
	t.Setenv(daemon.EnvDaemonized, "1")
	checkEnv := func(env []string, set map[string]string, un ...string) {
		gm := envMap(env)
		for k, v := range set {
			chk(t, gm[k] == v, k)
		}
		for _, k := range un {
			_, p := gm[k]
			chk(t, !p, k)
		}
	}
	checkEnv(daemon.BuildCleanSubprocessEnv([]string{"PATH=/usr/bin", "SINGCTL_DAEMONIZED=1", "HOME=/root"}, "LC_ALL=C"), map[string]string{"PATH": "/usr/bin", "HOME": "/root", "LC_ALL": "C"}, daemon.EnvDaemonized)
	checkEnv(daemon.BuildCleanSubprocessEnv([]string{"PATH=/usr/bin", "REMOVE_ME=secret", "KEEP=yes"}, "REMOVE_ME=", "EXTRA=ok"), map[string]string{"PATH": "/usr/bin", "KEEP": "yes", "EXTRA": "ok"}, daemon.EnvDaemonized, "REMOVE_ME")
	checkEnv(daemon.BuildCleanSubprocessEnv(nil, "LC_ALL=C"), map[string]string{"LC_ALL": "C"}, daemon.EnvDaemonized)
	for _, tc := range [][2]string{{"/etc/singctl/singctl.yaml", "/usr/bin/singctl --config /etc/singctl/singctl.yaml dm restart"}, {"  ", "/usr/bin/singctl dm restart"}} {
		cmd := daemon.BuildDetachedHandoffCmd("/usr/bin/singctl", tc[0], []string{"PATH=/usr/bin", "SINGCTL_DAEMONIZED=1", "CUSTOM_KEEP=1"})
		chk(t, cmd != nil && strings.Join(cmd.Args, " ") == tc[1] && envMap(cmd.Env)[daemon.EnvDaemonized] == "" && envMap(cmd.Env)["CUSTOM_KEEP"] == "1", tc[0])
	}
	var envInside string
	dFG, _ := newTestDaemon(t, nil, func(o *daemon.DaemonOptions) {
		o.PidWriter = func() error { envInside = os.Getenv(daemon.EnvDaemonized); return sentinel }
	})
	chk(t, errors.Is(dFG.Start(), sentinel) && envInside == "" && os.Getenv(daemon.EnvDaemonized) == "", "fg env")
}

type hookEv struct {
	EventType, Severity, DedupKey, Title, Body string
	Resolved                                   bool
}

func startWebhookCollector(t *testing.T) (*httptest.Server, func(int) []hookEv) {
	t.Helper()
	var mu sync.Mutex
	var events []hookEv
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev hookEv
		if json.Unmarshal(raw, &ev) == nil && ev.EventType != "" {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func(want int) []hookEv {
		for dl := time.Now().Add(2 * time.Second); ; time.Sleep(15 * time.Millisecond) {
			mu.Lock()
			out := slices.Clone(events)
			mu.Unlock()
			if len(out) >= want || time.Now().After(dl) {
				return out
			}
		}
	}
}

type failRestartMockSvc struct {
	*servicemgr.MockManager
	failRestart atomic.Bool
}

func (f *failRestartMockSvc) Restart(ctx context.Context, name string) error {
	if f.failRestart.Load() {
		return errors.New("restart failed")
	}
	return f.MockManager.Restart(ctx, name)
}

func TestDelegatedMode_HealthBootAndFailoverGuard(t *testing.T) {
	t.Parallel()
	cfgDel := &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}}, Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeDelegated, SideRouterIP: "192.168.55.88"}}
	hDel, hAudit := daemon.NewMonitor(cfgDel).CheckHealth(), daemon.NewMonitor(&config.Config{Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeAudit}}).CheckHealth()
	dmRun, sbN, dmN, webN := false, 0, 0, 0
	bDeps := daemon.BootInitDeps{SingBoxConfigExists: func() bool { return true }, IsSingBoxRunning: func() bool { return false }, IsDaemonRunning: func() bool { return dmRun }, IsLowMemory: func() bool { return true }, WaitNetworkReady: func(context.Context) error { return nil }, StartSingBox: func(context.Context) error { sbN++; return nil }, StartDaemon: func(context.Context) error { dmN++; dmRun = true; return nil }, StartWeb: func(context.Context) error { webN++; return nil }}
	unsat := !daemon.IsBootInitSatisfied(cfgDel, bDeps)
	testkit.AssertNoErr(t, daemon.RunBootInit(t.Context(), cfgDel, bDeps))
	sideFile := filepath.Join(t.TempDir(), "vlan-side-routes.list")
	testkit.AssertNoErr(t, vlan.WriteSideRouteSpec(sideFile, vlan.VLANSideRouteSpec{SideRouterIP: "192.168.55.88", CIDRs: []string{"192.168.89.0/24"}}))
	var online atomic.Bool
	online.Store(true)
	var mu sync.Mutex
	var suspN, appN int
	var evs []string
	guard := daemon.NewSideRouterFailoverGuard(daemon.SideRouterGuardDeps{
		SideRoutesFile: sideFile, FailThreshold: 2, ProbeOnline: func(_ context.Context, ip string) bool { return online.Load() && ip == "192.168.55.88" },
		SuspendRoutes: func(context.Context) error { mu.Lock(); suspN++; mu.Unlock(); return nil },
		ApplyRoutes:   func(context.Context, vlan.VLANSideRouteSpec) error { mu.Lock(); appN++; mu.Unlock(); return nil },
		OnEvent:       func(a string, _ bool, s string) { mu.Lock(); evs = append(evs, a+":"+s); mu.Unlock() },
	})
	guard.EvaluateOnce(t.Context(), cfgDel)
	online.Store(false)
	guard.EvaluateOnce(t.Context(), cfgDel)
	singleOK := suspN == 0 && !guard.IsSuspended()
	guard.EvaluateOnce(t.Context(), cfgDel)
	guard.EvaluateOnce(t.Context(), cfgDel)
	suspOK := suspN == 1 && guard.IsSuspended() && len(evs) == 1
	online.Store(true)
	guard.EvaluateOnce(t.Context(), cfgDel)
	failG := daemon.NewSideRouterFailoverGuard(daemon.SideRouterGuardDeps{SideRoutesFile: sideFile, FailThreshold: 1, ProbeOnline: func(context.Context, string) bool { return false }, SuspendRoutes: func(context.Context) error { return errors.New("boom") }})
	failG.EvaluateOnce(t.Context(), cfgDel)
	chk(t, hDel.Healthy && hDel.DNSOK && strings.Contains(hDel.Details, "旁路由托管") && !hAudit.Healthy &&
		unsat && sbN == 0 && dmN == 1 && webN == 0 && daemon.IsBootInitSatisfied(cfgDel, bDeps) &&
		singleOK && suspOK && appN == 1 && !guard.IsSuspended() && len(evs) == 2 &&
		strings.HasPrefix(evs[0], "SIDE_ROUTER_FAILOVER:") && strings.HasPrefix(evs[1], "SIDE_ROUTER_RECOVERED:") && !failG.IsSuspended(), "delegated/failover")
	raceN(8, func() { guard.EvaluateOnce(t.Context(), cfgDel) })
}

func TestGuardLocalDNS_NeverProbesSingBoxAndFailoverFailback(t *testing.T) {
	t.Parallel()
	ctx, tmpDir := t.Context(), t.TempDir()
	sbPath := filepath.Join(tmpDir, "config.json")
	testkit.WriteFile0600(t, sbPath, []byte(baseSBJSON))
	now := time.Date(2026, 11, 22, 20, 0, 0, 0, time.UTC)
	for _, eng := range []string{constant.DNSEngineAuto, "singbox"} {
		cfg := &config.Config{DNS: config.ClientDNSConfig{Engine: eng, Upstreams: []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}}}
		cfgPath := testkit.NewTempConfig(t, cfg)
		var probed atomic.Int32
		deps := localdns.EngineDeps{ConfigPath: cfgPath, SingBoxConfigPath: sbPath, AdGuardBinPath: filepath.Join(tmpDir, "m-agh"), SmartDNSBinPath: filepath.Join(tmpDir, "m-sd"), NowFunc: func() time.Time { return now }, ProbeUpstreamListFunc: func(context.Context, []string, string, time.Duration) []adguard.UpstreamProbeItem {
			probed.Add(1)
			return nil
		}}
		d, _ := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) { o.ConfigPath, o.DNSDeps = cfgPath, &deps })
		d.GuardLocalDNSOnce(ctx)
		d.GuardLocalDNSOnce(ctx)
		chk(t, probed.Load() == 0, eng, probed.Load())
	}
	sdDir := t.TempDir()
	sdSB, sdBin, sdConf, sdRules, auditLog := filepath.Join(sdDir, "config.json"), filepath.Join(sdDir, "smartdns"), filepath.Join(sdDir, "smartdns.conf"), filepath.Join(sdDir, "rules"), filepath.Join(sdDir, "smartdns-audit.log")
	sbLinked, _, _ := singbox.PatchDNSLocalJSON(baseSBJSON, true, 5353)
	testkit.WriteFile0600(t, sdSB, []byte(sbLinked))
	_ = os.WriteFile(sdBin, []byte("#!/bin/sh\necho smartdns\n"), 0755)
	nowSD := time.Now().Truncate(time.Second)
	testkit.WriteFile0600(t, auditLog, []byte("["+nowSD.Format("2006-01-02 15:04:05.000")+"] 127.0.0.1 query qq.com, type 1, time 8ms, result 192.0.2.5\n"))
	cfgSD := &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5353, AdblockDisabledUntil: nowSD.Add(-time.Minute).Unix()}}
	cfgSDPath := testkit.NewTempConfig(t, cfgSD)
	var smartHealthy atomic.Bool
	mockSvc := &failRestartMockSvc{MockManager: servicemgr.NewMock()}
	mockSvc.failRestart.Store(true)
	sdMgr := smartdns.NewManager(smartdns.ManagerOptions{BinaryPath: sdBin, ConfigFile: sdConf, RulesDir: sdRules, AuditLogPath: auditLog, ServiceName: constant.SmartDNSServiceName, GOOS: "linux", GOARCH: "arm64", ServiceMgr: mockSvc, ProbeDNSFunc: func(string, time.Duration) error {
		return map[bool]error{false: errors.New("refused")}[smartHealthy.Load()]
	}})
	depsSD := localdns.EngineDeps{
		ConfigPath: cfgSDPath, SingBoxConfigPath: sdSB, AdGuardBinPath: filepath.Join(sdDir, "m-agh"), SmartDNSBinPath: sdBin, SmartDNSConfigFile: sdConf, SmartDNSRulesDir: sdRules, SmartDNSAuditLogPath: auditLog, ServiceMgr: mockSvc, SmartDNSManager: sdMgr, NowFunc: func() time.Time { return nowSD },
		SyncSingBoxDNSLocalFunc: func(_ context.Context, p, _ string, useExt bool, port int) (bool, error) {
			raw, _ := os.ReadFile(p)
			out, ch, err := singbox.PatchDNSLocalJSON(string(raw), useExt, port)
			if err == nil && ch {
				testkit.WriteFile0600(t, p, []byte(out))
			}
			return ch, err
		},
	}
	dSD, _ := newTestDaemon(t, cfgSD, func(o *daemon.DaemonOptions) { o.ConfigPath, o.DNSDeps = cfgSDPath, &depsSD })
	dSD.GuardLocalDNSOnce(ctx)
	linked1, _ := singbox.InspectSingBoxDNSLocal(sdSB)
	rawSB, _ := os.ReadFile(sdSB)
	doc, _ := sboption.ParseDocument(rawSB)
	lc, _ := config.Load(cfgSDPath)
	mockSvc.failRestart.Store(false)
	smartHealthy.Store(true)
	dSD.GuardLocalDNSOnce(ctx)
	linked2, port2 := singbox.InspectSingBoxDNSLocal(sdSB)
	chk(t, !linked1 && *doc.DNS.DisableCache && !*doc.DNS.Optimistic && !*doc.Experimental.CacheFile.StoreDNS && lc.DNS.AdblockDisabledUntil == 0 && dSD.SmartDNSStatsRing().Snapshot(nowSD.Add(time.Minute), 0).NumDNSQueries == 1 && linked2 && port2 == 5353, linked1, linked2, port2)
}

func TestGroupFailover_WANGateSnapshotAndNotify(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	currentNow := "node-primary"
	var primaryUp, wanAlive, allDead atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{"Proxy": map[string]any{"type": "Selector", "now": currentNow, "all": []string{"剩余流量: 100GB", "node-primary", "node-slow", "node-fast"}}, "node-primary": map[string]any{"type": "VLESS"}, "node-slow": map[string]any{"type": "Hysteria2"}, "node-fast": map[string]any{"type": "VLESS"}}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/delay"):
			tgt := strings.Split(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/")[0]
			d := map[string]string{"node-primary": `{"delay":95}`, "node-slow": `{"delay":380}`, "node-fast": `{"delay":110}`}[tgt]
			if allDead.Load() || (tgt == "node-primary" && !primaryUp.Load()) || d == "" {
				http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
				return
			}
			_, _ = w.Write([]byte(d))
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/Proxy":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			currentNow = body.Name
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	clock, enabled := time.Date(2026, 5, 1, 12, 0, 0, 0, time.Local), true
	cfgFO := config.WatchdogFailoverConfig{Enabled: &enabled, Groups: []string{"Proxy"}, ProbeTimeoutMs: 800, ConfirmRetries: -1, FailbackCooldown: 60, MaxFailbackDelayMs: 300, ProbeURLs: []string{"https://www.gstatic.com/generate_204"}}
	st := daemon.NewGroupFailoverState()
	st.ApplyConfig(cfgFO)
	st.NowFn, st.EnableWANGate, st.CheckWANFn = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }, true, func(context.Context) bool { return wanAlive.Load() }
	st.Patrol(t.Context(), []string{srv.URL}, "")
	mu.Lock()
	gateOK := currentNow == "node-primary" && len(st.ActiveSnapshot()) == 0
	mu.Unlock()
	wanAlive.Store(true)
	st.Patrol(t.Context(), []string{srv.URL}, "")
	snap := st.ActiveSnapshot()
	restored := daemon.NewGroupFailoverState()
	restored.ApplyConfig(cfgFO)
	restored.NowFn, restored.CheckWANFn = st.NowFn, st.CheckWANFn
	restored.RestoreSnapshot(snap)
	mu.Lock()
	foOK := currentNow == "node-fast" && len(snap) == 1 && snap[0].Origin == "node-primary" && snap[0].Current == "node-fast"
	clock = clock.Add(2 * time.Minute)
	mu.Unlock()
	primaryUp.Store(true)
	restored.Patrol(t.Context(), []string{srv.URL}, "")
	restored.Patrol(t.Context(), []string{srv.URL}, "")
	mu.Lock()
	fbOK := currentNow == "node-primary" && len(restored.ActiveSnapshot()) == 0
	mu.Unlock()
	allDead.Store(true)
	var emitted []notify.Event
	foDead := daemon.NewGroupFailoverState()
	foDead.WatchedGroups, foDead.ProbeURLs, foDead.ProbeTimeout, foDead.CheckWANFn = []string{"Proxy"}, []string{"http://example.com/generate_204"}, 100*time.Millisecond, func(context.Context) bool { return true }
	foDead.OnNotify = func(ev notify.Event) { mu.Lock(); emitted = append(emitted, ev); mu.Unlock() }
	foDead.Patrol(t.Context(), []string{srv.URL}, "")
	sbCfgF, trimLog := filepath.Join(t.TempDir(), "sb.json"), filepath.Join(t.TempDir(), "dm.log")
	testkit.WriteFile0600(t, sbCfgF, []byte(`{"route":{"final":"Proxy","rules":[{"outbound":"#DC"},{"outbound":"AI"}]}}`))
	testkit.WriteFile0600(t, trimLog, []byte(strings.Repeat("Platform for singgen: noisy\ninfo ok line\n", 30)))
	gSet := daemon.ActiveRouteGroupsFromConfig(sbCfgF, map[string]clashapi.ProxyItem{"Proxy": {All: []string{"#Auto"}}, "#Auto": {All: []string{"node-fast"}}, "AI": {}}, nil)
	ch, err := daemon.CleanAndTrimDaemonLog(trimLog, 256)
	mu.Lock()
	defer mu.Unlock()
	chk(t, gateOK && foOK && fbOK && len(emitted) > 0 && emitted[0].Type == notify.EventSubOrNodeFail && emitted[0].Severity == notify.SeverityCritical && gSet["Proxy"] && gSet["AI"] && err == nil && ch, emitted, gSet)
}

func TestNotifyOOMGuardAndWatchdogSwitches(t *testing.T) {
	t.Parallel()
	hookSrv, waitEvents := startWebhookCollector(t)
	tmpDir := t.TempDir()
	procRoot := filepath.Join(tmpDir, "proc")
	writeFiles(procRoot, map[string]string{"7788/comm": "tailscaled\n", "7788/oom_score_adj": "0\n"}, 0644)
	cfg := &config.Config{Notify: config.NotifyConfig{Enabled: true, CooldownMinutes: 15, DailyLimit: 50, Channels: config.NotifyChannelsConfig{Webhook: config.GenericWebhookConfig{Enabled: true, URL: hookSrv.URL}}}}
	cfgPath := testkit.NewTempConfig(t, cfg)
	var lowRes atomic.Bool
	lowRes.Store(true)
	d, _ := newTestDaemon(t, cfg, noopPidHooks, func(o *daemon.DaemonOptions) {
		o.ConfigPath, o.Version, o.OOMProcRoot, o.NotifyDeps = cfgPath, "v1.0.0-test", procRoot, notify.DispatcherDeps{HTTPClient: hookSrv.Client(), Hostname: "router-test"}
		o.TelemetryDeps = &sysinfo.TelemetryDeps{
			IsOpenWrt: func() bool { return true },
			Statfs: func(p string) (sysinfo.DiskSpace, error) {
				if p != "/overlay" {
					return sysinfo.DiskSpace{TotalBytes: 64 << 20, AvailBytes: 40 << 20, UsedPercent: 37}, nil
				}
				if lowRes.Load() {
					return sysinfo.DiskSpace{TotalBytes: 64 << 20, UsedBytes: 58 << 20, AvailBytes: 6 << 20, UsedPercent: 90}, nil
				}
				return sysinfo.DiskSpace{TotalBytes: 64 << 20, UsedBytes: 29 << 20, AvailBytes: 35 << 20, UsedPercent: 45}, nil
			},
			ReadMemInfo: func() (sysinfo.MemInfo, error) {
				if lowRes.Load() {
					return sysinfo.MemInfo{TotalBytes: 256 << 20, AvailableBytes: 32 << 20}, nil
				}
				return sysinfo.MemInfo{TotalBytes: 256 << 20, AvailableBytes: 128 << 20}, nil
			},
		}
	})
	startLC(t, d)
	dNoTS, _ := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) { o.ConfigPath, o.OOMProcRoot = cfgPath, filepath.Join(tmpDir, "empty") })
	oomOK := d.Notifier() != nil && d.GuardTailscaleOOMOnce() && safecommit.InspectTailscaledOOM(procRoot).ScoreAdj == -1000 && !dNoTS.GuardTailscaleOOMOnce()
	d.CheckHostResourcesOnce()
	evs := waitEvents(2)
	resOpenOK := len(evs) >= 2 && evs[0].EventType == string(notify.EventResourceGuard) && !evs[0].Resolved
	lowRes.Store(false)
	d.CheckHostResourcesOnce()
	evs = waitEvents(4)
	resCnt := 0
	for _, ev := range evs {
		if ev.EventType == string(notify.EventResourceGuard) && ev.Resolved {
			resCnt++
		}
	}
	d.RecordWatchdogHealEvent(false, "process_down", "down")
	d.RecordWatchdogHealEvent(true, "recovered", "up")
	d.ObserveAuditReport(&audit.Report{Reachable: true, Devices: []audit.DeviceSummary{{DeviceIP: "192.168.1.10", DeviceName: "nas", DeviceMAC: "AA:BB:CC:00:00:01"}}})
	d.ObserveAuditReport(&audit.Report{Reachable: true, Devices: []audit.DeviceSummary{{DeviceIP: "192.168.1.10", DeviceName: "nas", DeviceMAC: "AA:BB:CC:00:00:01"}, {DeviceIP: "192.168.1.25", DeviceName: "guest-phone", DeviceMAC: "AA:BB:CC:00:00:02"}}, Flows: []audit.FlowRecord{{DeviceIP: "192.168.1.25", DeviceName: "guest-phone", Target: "bad.example.com", Threat: audit.ThreatHighRisk, State: audit.EnforcementObserved, RiskScore: 92, Reasons: []string{"异常上传"}}}})
	evs = waitEvents(8)
	seen := map[string]bool{}
	for _, ev := range evs {
		seen[ev.EventType+":"+map[bool]string{true: "true", false: "false"}[ev.Resolved]] = true
	}
	chk(t, oomOK && resOpenOK && resCnt == 2 && seen[string(notify.EventWatchdogHeal)+":false"] && seen[string(notify.EventWatchdogHeal)+":true"] && seen[string(notify.EventNewDevice)+":false"] && seen[string(notify.EventAuditHighRisk)+":false"], evs)
	var dnsProbes atomic.Int32
	var dnsOK, procAlive atomic.Bool
	dnsOK.Store(true)
	procAlive.Store(true)
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		dnsProbes.Add(1)
		if !dnsOK.Load() {
			http.Error(w, "stuck", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"Name":"cn.bing.com","Type":1,"TTL":60,"data":"198.51.100.1"}]}`))
	}))
	defer clashSrv.Close()
	mon := daemon.NewMonitorWithOptions(&config.Config{Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeAudit}}, daemon.MonitorOptions{ProcessRunningFn: func() bool { return procAlive.Load() }, ClashEndpoints: []string{clashSrv.URL}})
	m1 := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: true, CheckDNS: false}).Healthy && dnsProbes.Load() == 0
	procAlive.Store(false)
	m2 := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: true, CheckDNS: false}).FailedReason == "sing-box process not running" &&
		mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: false, CheckDNS: true}).Healthy && mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{}).Healthy
	procAlive.Store(true)
	dnsOK.Store(false)
	hook2, waitEv2 := startWebhookCollector(t)
	gDir := t.TempDir()
	gSB, gSD := filepath.Join(gDir, "config.json"), filepath.Join(gDir, "smartdns")
	testkit.WriteFile0600(t, gSB, []byte(baseSBJSON))
	_ = os.WriteFile(gSD, []byte("#!/bin/sh\n"), 0755)
	cfgG := &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}}, DNS: config.ClientDNSConfig{Engine: "smartdns"}, Watchdog: config.WatchdogConfig{Interval: 180, ConfirmWait: 5, MaxRestarts: 3, SubSyncInterval: 600}, Notify: config.NotifyConfig{Enabled: true, CooldownMinutes: 1, DailyLimit: 50, Channels: config.NotifyChannelsConfig{Webhook: config.GenericWebhookConfig{Enabled: true, URL: hook2.URL}}}}
	for _, g := range []string{config.GuardResourceGuard, config.GuardLocalDNS, config.GuardRuleSetRefresh, config.GuardSubSync} {
		cfgG.SetWatchdogGuard(g, false)
	}
	cfgGPath := testkit.NewTempConfig(t, cfgG)
	var telN, syncDN atomic.Int32
	dG, _ := newTestDaemon(t, cfgG, noopPidHooks, func(o *daemon.DaemonOptions) {
		o.ConfigPath, o.NotifyDeps = cfgGPath, notify.DispatcherDeps{HTTPClient: hook2.Client(), Hostname: "guard-test"}
		o.TelemetryDeps = &sysinfo.TelemetryDeps{
			IsOpenWrt: func() bool { return true },
			Statfs: func(string) (sysinfo.DiskSpace, error) {
				telN.Add(1)
				return sysinfo.DiskSpace{TotalBytes: 100 << 20, UsedBytes: 98 << 20, AvailBytes: 2 << 20, UsedPercent: 98}, nil
			},
			ReadMemInfo: fixedMem(256<<20, 16<<20),
		}
		o.DNSDeps = &localdns.EngineDeps{ConfigPath: cfgGPath, SingBoxConfigPath: gSB, SmartDNSBinPath: gSD, ServiceMgr: servicemgr.NewMock(), SyncSingBoxDNSLocalFunc: func(context.Context, string, string, bool, int) (bool, error) { syncDN.Add(1); return true, nil }}
	})
	startLC(t, dG)
	dG.CheckHostResourcesOnce()
	dG.GuardLocalDNSOnce(t.Context())
	offOK := telN.Load() == 0 && syncDN.Load() == 0 && !dG.ShouldRunRuleSetRefresh(cfgG) && !dG.ShouldRunSubSync(cfgG) && len(waitEv2(0)) == 0
	cfgG2 := cfgG.Clone()
	cfgG2.SetWatchdogGuard(config.GuardResourceGuard, true)
	testkit.AssertNoErr(t, config.Save(cfgGPath, cfgG2))
	_, _ = dG.ConfigStore().ReloadIfChanged(true)
	dG.CheckHostResourcesOnce()
	chk(t, m1 && m2 && mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: false, CheckDNS: true}).FailedReason == "dns_stuck" && offOK && telN.Load() > 0 && len(waitEv2(1)) > 0, "mon/guards")
}

func TestWebUIGuard_EmbeddedAndStandalone(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	var d *daemon.Daemon
	recCh := make(chan struct{}, 1)
	d, paths := newTestDaemon(t, &config.Config{Watchdog: config.WatchdogConfig{MaxRestarts: 2}}, pidHooks, func(o *daemon.DaemonOptions) {
		o.WebEmbeddedListen, o.WebUIGuardDeps = ":8090", &daemon.WebUIGuardDeps{EmbeddedRetryBase: 15 * time.Millisecond}
		o.EmbeddedService = func(ctx context.Context, _ *config.Store) error {
			switch attempts.Add(1) {
			case 1:
				panic("boom webui handler")
			case 2:
				d.RecordWebEmbeddedListen("127.0.0.1:18090")
				return errors.New("listener drop")
			default:
				d.RecordWebEmbeddedListen("127.0.0.1:18090")
				select {
				case recCh <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return nil
			}
		}
	})
	startLC(t, d)
	select {
	case <-recCh:
	case <-time.After(3 * time.Second):
		t.Fatal("embedded WebUI timeout")
	}
	snap := daemon.NewStateStore(paths).Load()
	hasAct := func(a string) bool {
		return slices.ContainsFunc(snap.RecentEvents, func(ev daemon.WatchdogEventRecord) bool { return ev.Action == a })
	}
	cfgOff := &config.Config{Watchdog: config.WatchdogConfig{MaxRestarts: 3}}
	cfgOff.SetWatchdogGuard(config.GuardWebUIGuard, false)
	var attOff atomic.Int32
	doneCh := make(chan struct{})
	dOff, _ := newTestDaemon(t, cfgOff, pidHooks, func(o *daemon.DaemonOptions) {
		o.WebEmbeddedListen, o.WebUIGuardDeps = ":8090", &daemon.WebUIGuardDeps{EmbeddedRetryBase: 10 * time.Millisecond}
		o.EmbeddedService = func(context.Context, *config.Store) error { attOff.Add(1); close(doneCh); return errors.New("err") }
	})
	startLC(t, dOff)
	<-doneCh
	time.Sleep(50 * time.Millisecond)
	writeWS := func(listen string) string {
		p := filepath.Join(t.TempDir(), "web.pid")
		b, _ := json.Marshal(map[string]any{"pid": 4242, "listen": listen})
		testkit.WriteFile0600(t, p, b)
		return p
	}
	mkStand := func(cfg *config.Config, sf string, wait time.Duration, pm func(int) bool, ph func(context.Context, string) error, rs func(context.Context, daemon.WebStateSnapshot) error) *daemon.Daemon {
		dm, _ := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) {
			o.WebUIGuardDeps = &daemon.WebUIGuardDeps{StateFilePath: sf, ConfirmWait: wait, ProcessMatches: pm, ProbeHTTP: ph, RestartStandalone: rs}
		})
		return dm
	}
	var res0, hungRes atomic.Int32
	noopRS := func(context.Context, daemon.WebStateSnapshot) error { res0.Add(1); return nil }
	webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer webSrv.Close()
	sp2 := writeWS(":8090")
	var sp2Removed atomic.Bool
	rmSp2OnCheck := func(int) bool {
		if sp2Removed.CompareAndSwap(false, true) {
			_ = os.Remove(sp2)
		}
		return false
	}
	var restarted atomic.Int32
	cfgMR := &config.Config{Watchdog: config.WatchdogConfig{MaxRestarts: 2}}
	d3 := mkStand(cfgMR, writeWS(":8090"), 5*time.Millisecond, func(int) bool { return false }, nil, func(context.Context, daemon.WebStateSnapshot) error { restarted.Add(1); return nil })
	cfgGOff, cfgGOn := cfgMR.Clone(), cfgMR.Clone()
	cfgGOff.SetWatchdogGuard(config.GuardWebUIGuard, false)
	cfgGOn.SetWatchdogGuard(config.GuardWebUIGuard, true)
	d3.ConfigStore().Set(cfgGOff)
	offG3 := !d3.GuardStandaloneWebUIOnce(t.Context())
	d3.ConfigStore().Set(cfgGOn)
	d4 := mkStand(nil, writeWS(":18090"), 5*time.Millisecond, func(int) bool { return true }, func(context.Context, string) error { return errors.New("timeout") }, func(context.Context, daemon.WebStateSnapshot) error { hungRes.Add(1); return nil })
	chk(t, snap.WebEmbedded && hasAct("WEBUI_CRASH") && hasAct("WEBUI_RECOVERED") && attOff.Load() == 1 &&
		!mkStand(nil, filepath.Join(t.TempDir(), "missing"), 5*time.Millisecond, nil, nil, noopRS).GuardStandaloneWebUIOnce(t.Context()) &&
		!mkStand(nil, writeWS(strings.TrimPrefix(webSrv.URL, "http://")), 5*time.Millisecond, func(pid int) bool { return pid == 4242 }, nil, noopRS).GuardStandaloneWebUIOnce(t.Context()) &&
		!mkStand(nil, sp2, 5*time.Millisecond, rmSp2OnCheck, nil, noopRS).GuardStandaloneWebUIOnce(t.Context()) && res0.Load() == 0 &&
		offG3 && d3.GuardStandaloneWebUIOnce(t.Context()) && d3.GuardStandaloneWebUIOnce(t.Context()) && !d3.GuardStandaloneWebUIOnce(t.Context()) && restarted.Load() == 2 &&
		d4.GuardStandaloneWebUIOnce(t.Context()) && hungRes.Load() == 1, snap, restarted.Load())
}

func TestBuildForegroundLifecycle_UsesPathsPidFileWhenWriterNil(t *testing.T) {
	dir := t.TempDir()
	customPid := filepath.Join(dir, "custom-dm.pid")
	d := daemon.NewDaemonWithOptions(&config.Config{}, daemon.DaemonOptions{
		Paths: daemon.Paths{
			PidFile:   customPid,
			StateFile: filepath.Join(dir, "custom-dm.state"),
			LogFile:   filepath.Join(dir, "custom-dm.log"),
		},
		SkipSignalSetup: true,
	})
	lc := d.BuildForegroundLifecycle()
	if err := lc.Start(t.Context()); err != nil {
		t.Fatalf("lc.Start failed: %v", err)
	}
	raw, err := os.ReadFile(customPid)
	if err != nil {
		_ = lc.Close()
		t.Fatalf("expected custom pid file %s to exist: %v", customPid, err)
	}
	if strings.TrimSpace(string(raw)) != strconv.Itoa(os.Getpid()) {
		_ = lc.Close()
		t.Fatalf("pid=%q want=%d", string(raw), os.Getpid())
	}
	if err := lc.Close(); err != nil {
		t.Fatalf("lc.Close failed: %v", err)
	}
	if _, err := os.Stat(customPid); !os.IsNotExist(err) {
		t.Fatalf("expected custom pid file %s removed on close, stat err=%v", customPid, err)
	}
}

func TestBootInit_PureTailscaleStartsDaemon(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		cfg      *config.Config
		wantDM   int
		wantWeb  int
		wantInit bool
	}{
		{
			name: "p2p_assist_enabled_non_lowmem_starts_daemon_and_web",
			cfg: &config.Config{
				Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{Enabled: true}},
			},
			wantDM:   1,
			wantWeb:  1,
			wantInit: false,
		},
		{
			name: "home_domain_enabled_non_lowmem_starts_daemon_and_web",
			cfg: func() *config.Config {
				on := true
				return &config.Config{HomeDomain: config.HomeDomainConfig{Enabled: &on, Devices: []config.HomeDomainDevice{{Alias: "nas", IP: "192.0.2.10"}}}}
			}(),
			wantDM:   1,
			wantWeb:  1,
			wantInit: false,
		},
		{
			name:     "neither_enabled_keeps_web_only",
			cfg:      &config.Config{},
			wantDM:   0,
			wantWeb:  0,
			wantInit: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dmRun, webRun := false, true
			dmCalls, webCalls := 0, 0
			deps := daemon.BootInitDeps{
				SingBoxConfigExists:    func() bool { return false },
				IsSingBoxRunning:       func() bool { return false },
				IsDaemonRunning:        func() bool { return dmRun },
				IsStandaloneWebRunning: func() bool { return webRun },
				IsLowMemory:            func() bool { return false },
				WaitNetworkReady:       func(context.Context) error { return nil },
				StartDaemon:            func(context.Context) error { dmCalls++; dmRun = true; return nil },
				StartWeb:               func(context.Context) error { webCalls++; webRun = true; return nil },
			}
			satBefore := daemon.IsBootInitSatisfied(tc.cfg, deps)
			chk(t, satBefore == tc.wantInit, "IsBootInitSatisfied before:", satBefore, "want:", tc.wantInit)

			if !satBefore {
				webRun = false
				testkit.AssertNoErr(t, daemon.RunBootInit(t.Context(), tc.cfg, deps))
				chk(t, dmCalls == tc.wantDM && webCalls == tc.wantWeb && daemon.IsBootInitSatisfied(tc.cfg, deps),
					dmCalls, webCalls, daemon.IsBootInitSatisfied(tc.cfg, deps))
			}
		})
	}
}

func TestDaemon_GuardNTPRedirectOnce(t *testing.T) {
	t.Parallel()
	mgr := servicemgr.NewMock()
	_ = mgr.Start(t.Context(), "chronyd")
	var nftLoaded atomic.Bool
	var nftApplyCalls atomic.Int32

	ntpSvc := ntp.NewService(ntp.Deps{
		GOOS:              "linux",
		IsOpenWrt:         func() bool { return true },
		StateDir:          t.TempDir(),
		ChronyServiceName: "chronyd",
		ServiceMgr:        mgr,
		LookPath: func(file string) (string, error) {
			if file == "nft" {
				return "/usr/sbin/nft", nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "nft" && len(args) >= 2 && args[0] == "list" {
				if nftLoaded.Load() {
					return []byte("table inet singctl_ntp_lan {}\n"), nil
				}
				return []byte("not found"), errors.New("exit 1")
			}
			if name == "nft" && len(args) >= 2 && args[0] == "-f" {
				nftApplyCalls.Add(1)
				nftLoaded.Store(true)
			}
			return []byte(""), nil
		},
	})

	cfg := &config.Config{
		NTP: config.NTPConfig{Enabled: true, InterceptLAN: false},
	}
	dOff, _ := newTestDaemon(t, cfg, noopPidHooks, func(o *daemon.DaemonOptions) {
		o.NTPService = ntpSvc
	})
	startLC(t, dOff)
	dOff.GuardNTPRedirectOnce(t.Context())
	chk(t, nftApplyCalls.Load() == 0, "expected no restore when intercept_lan disabled, calls:", nftApplyCalls.Load())

	cfgOn := &config.Config{
		NTP: config.NTPConfig{Enabled: true, InterceptLAN: true},
	}
	dOn, _ := newTestDaemon(t, cfgOn, noopPidHooks, func(o *daemon.DaemonOptions) {
		o.NTPService = ntpSvc
	})
	startLC(t, dOn)
	dOn.GuardNTPRedirectOnce(t.Context())
	chk(t, nftApplyCalls.Load() == 1 && nftLoaded.Load(), "expected restore on missing singctl_ntp_lan, calls:", nftApplyCalls.Load())

	dOn.GuardNTPRedirectOnce(t.Context())
	chk(t, nftApplyCalls.Load() == 1, "expected idempotent second guard call, calls:", nftApplyCalls.Load())
}

func TestDaemon_GuardSQMOnce(t *testing.T) {
	t.Parallel()
	var cakeLoaded atomic.Bool
	var tcApplyCalls atomic.Int32

	sqmSvc := sqm.NewService(sqm.Deps{
		GOOS:         "linux",
		IsOpenWrt:    func() bool { return true },
		StateDir:     t.TempDir(),
		WANIfFn:      func() string { return "pppoe-wan" },
		ModuleLoaded: func(string) bool { return true },
		CPUCount:     func() int { return 4 },
		LookPath:     func(file string) (string, error) { return "/sbin/" + file, nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "tc" && slices.Contains(args, "show") {
				if cakeLoaded.Load() {
					return []byte("qdisc cake 8001: dev pppoe-wan root\n"), nil
				}
				return []byte("qdisc fq_codel 0: dev pppoe-wan root\n"), nil
			}
			if name == "tc" && slices.Contains(args, "replace") {
				tcApplyCalls.Add(1)
				cakeLoaded.Store(true)
			}
			return []byte("OK\n"), nil
		},
	})

	dOff, _ := newTestDaemon(t, &config.Config{SQM: config.SQMConfig{Enabled: false}}, noopPidHooks, func(o *daemon.DaemonOptions) {
		o.SQMService = sqmSvc
	})
	startLC(t, dOff)
	dOff.GuardSQMOnce(t.Context())
	chk(t, tcApplyCalls.Load() == 0, "expected no SQM restore when disabled, calls:", tcApplyCalls.Load())

	dOn, _ := newTestDaemon(t, &config.Config{SQM: config.SQMConfig{Enabled: true, Interface: "pppoe-wan", UploadKbps: 42000}}, noopPidHooks, func(o *daemon.DaemonOptions) {
		o.SQMService = sqmSvc
	})
	startLC(t, dOn)
	dOn.GuardSQMOnce(t.Context())
	chk(t, tcApplyCalls.Load() == 1 && cakeLoaded.Load(), "expected SQM CAKE restore when missing, calls:", tcApplyCalls.Load())

	dOn.GuardSQMOnce(t.Context())
	chk(t, tcApplyCalls.Load() == 1, "expected idempotent second SQM guard call, calls:", tcApplyCalls.Load())
}

type syncedLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *syncedLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
func (b *syncedLogBuf) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func buildDaemonAdGuardArchive(t *testing.T, assetName string, binContent []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	if strings.HasSuffix(assetName, ".zip") {
		zw := zip.NewWriter(&buf)
		hdr := &zip.FileHeader{Name: "AdGuardHome/AdGuardHome", Method: zip.Deflate}
		hdr.SetMode(0755)
		fw, err := zw.CreateHeader(hdr)
		testkit.AssertNoErr(t, err)
		_, err = fw.Write(binContent)
		testkit.AssertNoErr(t, err)
		testkit.AssertNoErr(t, zw.Close())
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		testkit.AssertNoErr(t, tw.WriteHeader(&tar.Header{Name: "AdGuardHome/AdGuardHome", Mode: 0755, Size: int64(len(binContent)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(binContent)
		testkit.AssertNoErr(t, err)
		testkit.AssertNoErr(t, tw.Close())
		testkit.AssertNoErr(t, gw.Close())
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestAutoUpdater_AdGuardEndToEnd(t *testing.T) {
	var logBuf syncedLogBuf
	logger.SetColor(false)
	logger.SetOutput(&logBuf)
	t.Cleanup(logger.ResetOutput)

	assetName, err := adguard.SelectAssetName(runtime.GOOS, runtime.GOARCH)
	testkit.AssertNoErr(t, err)
	newBinScript := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'AdGuard Home, version v1.0.2'; exit 0; fi\nexit 0\n")
	arc, sha := buildDaemonAdGuardArchive(t, assetName, newBinScript)

	var metaHits, dlHits atomic.Int32
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/AdguardTeam/AdGuardHome/releases/latest":
			metaHits.Add(1)
			_ = json.NewEncoder(w).Encode(releasepkg.Info{
				TagName: "v1.0.2",
				Assets: []releasepkg.Asset{{
					Name:               assetName,
					Size:               int64(len(arc)),
					Digest:             "sha256:" + sha,
					BrowserDownloadURL: srvURL + "/dl/" + assetName,
				}},
			})
		case "/dl/" + assetName:
			dlHits.Add(1)
			_, _ = w.Write(arc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	relCli := &releasepkg.Client{APIBase: srv.URL, DLBase: srv.URL, HTTP: srv.Client(), DirectFirst: true}

	const secretPass = "AutoUpdateTestPass888"
	mkMgr := func(t *testing.T, cfg *config.Config, binBody string) (*adguard.Manager, string, string) {
		t.Helper()
		dir := t.TempDir()
		binPath := filepath.Join(dir, "AdGuardHome")
		aghYAML := filepath.Join(dir, "AdGuardHome.yaml")
		cfgPath := filepath.Join(dir, "singctl.yaml")
		testkit.AssertNoErr(t, os.WriteFile(binPath, []byte(binBody), 0755))
		m := adguard.NewManager(cfg.Clone(), cfgPath)
		m.SetPathsForTest(binPath, aghYAML)
		m.SetReadMemInfoForTest(func() sysinfo.MemInfo { return sysinfo.MemInfo{TotalBytes: 2 << 30, AvailableBytes: 1 << 30} })
		m.SetReleaseClientForTest(relCli)
		m.SetInstallHooksForTest(adguard.InstallHooks{
			IsRunning:    func() bool { return true },
			Stop:         func() error { return nil },
			StartService: func() error { return nil },
			WaitDNSReady: func(time.Duration) error { return nil },
		})
		return m, binPath, cfgPath
	}

	// 1. v1.0.2 == v1.0.2 -> up_to_date, zero download, zero credential log
	t.Run("up_to_date_no_download", func(t *testing.T) {
		metaHits.Store(0)
		dlHits.Store(0)
		logBuf.Reset()
		cfg := &config.Config{
			DNS:      config.ClientDNSConfig{Username: "root", Password: secretPass},
			Watchdog: config.WatchdogConfig{AutoUpdate: config.ComponentAutoUpdateConfig{AdGuardHome: true}},
		}
		mgr, _, cfgPath := mkMgr(t, cfg, "#!/bin/sh\necho 'AdGuard Home, version v1.0.2'\n")
		d, paths := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) {
			o.ConfigPath = cfgPath
			o.DNSDeps = &localdns.EngineDeps{AdGuardManager: mgr}
		})
		stStore := daemon.NewStateStore(paths)
		u := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{Targets: daemon.DefaultAutoUpdateTargets(d), StateStore: stStore})
		res := u.RunOnce(t.Context(), cfg, false)
		snap := stStore.Load().AutoUpdate[daemon.AutoUpdateComponentAdGuard]
		chk(t, len(res) == 1 && !res[0].Updated && !res[0].Skipped && snap.Status == "up_to_date" &&
			snap.CurrentVersion == "v1.0.2" && snap.LatestVersion == "v1.0.2" && dlHits.Load() == 0 && !strings.Contains(logBuf.String(), secretPass),
			"up_to_date mismatch:", res, snap, dlHits.Load())
	})

	// 2. Unreadable local version -> returns error, enters failure cooldown (2nd RunOnce skipped)
	t.Run("unreadable_version_enters_cooldown", func(t *testing.T) {
		metaHits.Store(0)
		dlHits.Store(0)
		now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		cfg := &config.Config{
			DNS:      config.ClientDNSConfig{Username: "root", Password: secretPass},
			Watchdog: config.WatchdogConfig{AutoUpdate: config.ComponentAutoUpdateConfig{AdGuardHome: true}},
		}
		mgr, _, cfgPath := mkMgr(t, cfg, "#!/bin/sh\necho 'garbage banner'\n")
		d, paths := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) {
			o.ConfigPath = cfgPath
			o.DNSDeps = &localdns.EngineDeps{AdGuardManager: mgr}
		})
		stStore := daemon.NewStateStore(paths)
		u := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{
			Targets:         daemon.DefaultAutoUpdateTargets(d),
			Now:             func() time.Time { return now },
			StateStore:      stStore,
			FailureCooldown: 2 * time.Hour,
		})
		r1 := u.RunOnce(t.Context(), cfg, false)
		r2 := u.RunOnce(t.Context(), cfg, false)
		snap := stStore.Load().AutoUpdate[daemon.AutoUpdateComponentAdGuard]
		chk(t, len(r1) == 1 && !r1[0].Updated && snap.Status == "failed" && snap.LastError != "" &&
			len(r2) == 0 && metaHits.Load() == 0 && dlHits.Load() == 0,
			"cooldown mismatch:", r1, r2, snap, metaHits.Load(), dlHits.Load())
	})

	// 3. SmartDNS active or dns.enabled=false -> Skipped=true with zero network calls
	for _, tc := range []struct {
		name    string
		dns     config.ClientDNSConfig
		wantSub string
	}{
		{"smartdns_active", config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS}, "SmartDNS"},
		{"dns_disabled", config.ClientDNSConfig{Enabled: new(false)}, "已禁用"},
	} {
		t.Run("skip_"+tc.name, func(t *testing.T) {
			metaHits.Store(0)
			dlHits.Store(0)
			cfg := &config.Config{
				DNS:      tc.dns,
				Watchdog: config.WatchdogConfig{AutoUpdate: config.ComponentAutoUpdateConfig{AdGuardHome: true}},
			}
			mgr, _, cfgPath := mkMgr(t, cfg, "#!/bin/sh\necho 'AdGuard Home, version v0.107.80'\n")
			d, paths := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) {
				o.ConfigPath = cfgPath
				o.DNSDeps = &localdns.EngineDeps{AdGuardManager: mgr}
			})
			u := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{Targets: daemon.DefaultAutoUpdateTargets(d), StateStore: daemon.NewStateStore(paths)})
			res := u.RunOnce(t.Context(), cfg, false)
			chk(t, len(res) == 1 && res[0].Skipped && !res[0].Updated && strings.Contains(res[0].Message, tc.wantSub) && metaHits.Load() == 0 && dlHits.Load() == 0,
				tc.name, res, metaHits.Load(), dlHits.Load())
		})
	}

	// 4. Default config (Enabled==nil, Engine=="") with v0.107.80 -> v1.0.2 upgrades cleanly,
	//    passes SkipAccessSummary: true (no plaintext password logged) and does not mutate caller's cfg snapshot.
	t.Run("upgrade_default_cfg_no_password_log_no_mutation", func(t *testing.T) {
		metaHits.Store(0)
		dlHits.Store(0)
		logBuf.Reset()
		cfg := &config.Config{
			DNS:      config.ClientDNSConfig{Username: "root", Password: secretPass}, // Enabled nil, Engine ""
			Watchdog: config.WatchdogConfig{AutoUpdate: config.ComponentAutoUpdateConfig{AdGuardHome: true}},
		}
		mgr, binPath, cfgPath := mkMgr(t, cfg, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'AdGuard Home, version v0.107.80'; exit 0; fi\nexit 0\n")
		d, paths := newTestDaemon(t, cfg, func(o *daemon.DaemonOptions) {
			o.ConfigPath = cfgPath
			o.DNSDeps = &localdns.EngineDeps{AdGuardManager: mgr}
		})
		stStore := daemon.NewStateStore(paths)
		u := daemon.NewComponentAutoUpdater(daemon.AutoUpdaterOptions{Targets: daemon.DefaultAutoUpdateTargets(d), StateStore: stStore})
		res := u.RunOnce(t.Context(), cfg, false)
		snap := stStore.Load().AutoUpdate[daemon.AutoUpdateComponentAdGuard]
		gotBin, _ := os.ReadFile(binPath)
		chk(t, len(res) == 1 && res[0].Updated && !res[0].Skipped && snap.Status == "updated" &&
			res[0].LatestVersion == "v1.0.2" && dlHits.Load() == 1 && bytes.Equal(gotBin, newBinScript) &&
			!strings.Contains(logBuf.String(), secretPass) && cfg.DNS.Enabled == nil && cfg.DNS.WebPort == 0,
			"upgrade mismatch:", res, snap, dlHits.Load(), "leaked:", strings.Contains(logBuf.String(), secretPass), "cfgMutated:", cfg.DNS.Enabled != nil || cfg.DNS.WebPort != 0)
	})
}
