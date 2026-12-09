// 文件职责：覆盖 CLI P0 命令集成测试（safe-commit 子命令族与 _watch 超时回滚、sb start --safe-commit 校验、doctor --mode/--json/--fix 与旧服务端模式兼容）。
package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/cmd"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/doctor"
	"singctl/internal/ntp"
	"singctl/internal/safecommit"
	"singctl/internal/testkit"
)

func TestRootCmd_MountsSafeCommitSubcommand(t *testing.T) {
	root := cmd.NewRootCmd("/tmp/test-singctl.yaml", "/tmp/test-singctl.yaml", cmd.BuildInfo{Version: "test"})
	for _, sub := range []string{"arm", "confirm", "rollback", "status", "_watch"} {
		if c, _, err := root.Find([]string{"safe-commit", sub}); err != nil || c == nil || c.Name() != sub {
			t.Fatalf("safe-commit %q: %v %v", sub, c, err)
		}
	}
}

func TestSafeCommitCLI_And_SingboxStartFlag(t *testing.T) {
	cfgPath := testkit.NewTempConfigYAML(t, "hy2:\n  up: 50\n  down: 200\n")
	dir := filepath.Dir(cfgPath)
	sbPath, stateDir := filepath.Join(dir, "sing-box.json"), filepath.Join(dir, "sc-state")
	testkit.WriteFile0600(t, sbPath, []byte(`{"original":true}`))

	now := time.Unix(1700000000, 0)
	var rbCalled atomic.Bool
	deps := cmd.SafeCommitCmdDeps{
		StateDir: stateDir, SingBoxConfigPath: sbPath, NowFunc: func() time.Time { return now },
		WatchInterval: 5 * time.Millisecond, SpawnWatcher: func(string) (int, error) { return 0, nil },
		KillWatcher: func(int) error { return nil }, BaselineProbe: func() (bool, bool) { return true, false },
		RollbackOps: &safecommit.RollbackOps{StartOrReloadSingBox: func(context.Context) error { rbCalled.Store(true); return nil }},
	}
	run := func(args ...string) (string, error) {
		c := cmd.NewSafeCommitCmdWithDeps(cfgPath, deps)
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs(args)
		err := c.ExecuteContext(t.Context())
		return out.String(), err
	}

	if _, err := run("arm", "--ttl", "10"); err == nil {
		t.Fatal("expected invalid TTL error")
	}
	if out, err := run("arm", "--ttl", "120", "--reason", "cli-test"); err != nil {
		t.Fatalf("arm failed: %v (%s)", err, out)
	}
	stOut, err := run("status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var st safecommit.StatusReport
	if err := json.Unmarshal([]byte(stOut), &st); err != nil || !st.Active || st.State == nil || st.State.TTLSec != 120 || st.State.Reason != "cli-test" {
		t.Fatalf("status=%+v err=%v", st, err)
	}
	if _, err := run("confirm", "--token", "bad-token"); err == nil {
		t.Fatal("expected wrong token error")
	}
	if _, err := run("confirm", "--token", st.State.Token); err != nil {
		t.Fatal(err)
	}
	if stAfter, _ := run("status", "--json"); !strings.Contains(stAfter, `"active": false`) && !strings.Contains(stAfter, `"active":false`) {
		t.Fatalf("expected inactive: %s", stAfter)
	}

	if _, err := run("arm", "--ttl", "60", "--reason", "timeout-test"); err != nil {
		t.Fatal(err)
	}
	st2Out, _ := run("status", "--json")
	var st2 safecommit.StatusReport
	_ = json.Unmarshal([]byte(st2Out), &st2)
	testkit.WriteFile0600(t, sbPath, []byte(`{"broken":true}`))
	now = now.Add(65 * time.Second)
	if _, err := run("_watch", "--token", st2.State.Token); err != nil {
		t.Fatal(err)
	}
	if restored, _ := os.ReadFile(sbPath); !rbCalled.Load() || string(restored) != `{"original":true}` {
		t.Fatalf("rollback=%v restored=%q", rbCalled.Load(), string(restored))
	}

	var started atomic.Bool
	sbDeps := cmd.StartSingboxDeps{
		SafeCommit: cmd.SafeCommitCmdDeps{StateDir: filepath.Join(dir, "sc-sb"), SpawnWatcher: func(string) (int, error) { return 0, nil }, KillWatcher: func(int) error { return nil }, BaselineProbe: func() (bool, bool) { return false, false }},
		StartFunc:  func(*config.Config, string) error { started.Store(true); return nil },
	}
	cBad := cmd.NewSingboxCommandWithDeps(cfgPath, sbDeps)
	cBad.SetArgs([]string{"start", "--safe-commit", "30"})
	if cBad.ExecuteContext(t.Context()) == nil || started.Load() {
		t.Fatal("invalid --safe-commit 30 must fail without StartFunc")
	}
	cOK := cmd.NewSingboxCommandWithDeps(cfgPath, sbDeps)
	var sbOut bytes.Buffer
	cOK.SetOut(&sbOut)
	cOK.SetArgs([]string{"start", "--safe-commit", "120"})
	if err := cOK.ExecuteContext(t.Context()); err != nil || !started.Load() {
		t.Fatalf("sb start --safe-commit 120: err=%v started=%v", err, started.Load())
	}
	if mgrSt := safecommit.NewManager(safecommit.ManagerOptions{StateDir: sbDeps.SafeCommit.StateDir}).Status(); !mgrSt.Active || mgrSt.State == nil || mgrSt.State.TTLSec != 120 {
		t.Fatalf("expected armed TTL=120: %+v", mgrSt)
	}
}

func TestDoctorCLI_ModesJSONAndQuickFix(t *testing.T) {
	cfgPath := testkit.NewTempConfigYAML(t, "hy2:\n  up: 50\n  down: 200\n")
	dir := filepath.Dir(cfgPath)
	sbPath, procRoot := filepath.Join(dir, "sing-box.json"), filepath.Join(dir, "proc")
	testkit.WriteFile0600(t, filepath.Join(procRoot, "9090", "comm"), []byte("tailscaled\n"))
	testkit.WriteFile0600(t, filepath.Join(procRoot, "9090", "oom_score_adj"), []byte("0\n"))
	testkit.WriteFile0600(t, sbPath, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"https","server":"223.5.5.5"}],"disable_cache":true,"optimistic":false}}`))

	var serverCalled atomic.Bool
	deps := cmd.DoctorCmdDeps{
		ProcRoot: procRoot, SingBoxConfigPath: sbPath,
		BuildEnv: func(cfg *config.Config, resolvedPath string) *doctor.Env {
			return &doctor.Env{
				Config: cfg, ConfigPath: resolvedPath, SingBoxConfigPath: sbPath, ProcRoot: procRoot,
				IsOpenWrt: func() bool { return false }, LookPath: func(string) (string, error) { return "", os.ErrNotExist },
				DialTCP: func(context.Context, string) error { return nil }, HTTPProbe: func(context.Context, string) (int, int64, error) { return 204, 10, nil },
				ClockProbe: func(context.Context) (ntp.ClockProbeResult, error) {
					return ntp.ClockProbeResult{Server: "ntp.example.com", OffsetMs: 1.5, RTTMs: 7.0, Stratum: 2}, nil
				},
				Statfs: func(string) (sysinfo.DiskSpace, error) {
					return sysinfo.DiskSpace{TotalBytes: 200 << 20, AvailBytes: 150 << 20, UsedPercent: 25}, nil
				},
				ReadMemInfo: func() (sysinfo.MemInfo, error) {
					return sysinfo.MemInfo{TotalBytes: 512 << 20, AvailableBytes: 300 << 20}, nil
				},
			}
		},
		RunServerDoctor: func(*config.Config) *doctor.DoctorReport {
			serverCalled.Store(true)
			return &doctor.DoctorReport{Score: 100, CheckedAt: "2026-01-01 00:00:00", Summary: "ok", Items: []doctor.DoctorItem{{Name: "test", Status: "ok", Summary: "ok"}}}
		},
	}
	run := func(args ...string) (string, error) {
		c := cmd.NewDoctorCmdWithDeps(cfgPath, deps)
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs(args)
		err := c.ExecuteContext(t.Context())
		return out.String(), err
	}

	clientJSON, err := run("--mode", "client", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var rep doctor.Report
	if err := json.Unmarshal([]byte(clientJSON), &rep); err != nil || len(rep.Checks) != 9 {
		t.Fatalf("client json checks=%d err=%v", len(rep.Checks), err)
	}
	if txt, err := run("--mode", "client"); err != nil || !strings.Contains(txt, "SingCtl 全链路深度体检报告") {
		t.Fatalf("client text err=%v out=%s", err, txt)
	}
	if srvJSON, err := run("--mode", "server", "--json"); err != nil || !serverCalled.Load() || (!strings.Contains(srvJSON, `"score": 100`) && !strings.Contains(srvJSON, `"score":100`)) {
		t.Fatalf("server json err=%v called=%v", err, serverCalled.Load())
	}
	if _, err := run("--mode", "invalid"); err == nil {
		t.Fatal("expected invalid mode error")
	}
	if _, err := run("--fix", "protect-tailscale-oom", "--json"); err != nil || !safecommit.InspectTailscaledOOM(procRoot).Protected {
		t.Fatalf("fix protect-tailscale-oom failed: %v", err)
	}
	if _, err := run("--fix", "unknown-action"); err == nil {
		t.Fatal("expected unknown --fix error")
	}
}
