// 文件职责：覆盖体检调度器、Fix 一键修复、FormatText 及 -tags lite 依赖剥离边界测试。
package doctor_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/doctor"
	"singctl/internal/platform/servicemgr"
)

type stubChecker struct {
	id string
	fn func(context.Context, *doctor.Env) doctor.CheckResult
}

func (s stubChecker) ID() string                                              { return s.id }
func (s stubChecker) Run(ctx context.Context, env *doctor.Env) doctor.CheckResult { return s.fn(ctx, env) }

func TestRunner_OrderConcurrencyTimeoutPanicScoringAndFixes(t *testing.T) {
	t.Parallel()
	wantIDs := []string{"hardware_resources", "remote_lifeline", "firewall_backend", "policy_routing", "hw_offload_conflict", "sandbox_and_config", "dns_anti_hijack", "dual_stack_connectivity", "clock_skew"}
	checkers := doctor.DefaultCheckers()
	if len(checkers) != len(wantIDs) || len(doctor.NewDefaultRunner().Checkers()) != len(wantIDs) {
		t.Fatalf("DefaultCheckers count=%d", len(checkers))
	}
	for i, w := range wantIDs {
		if checkers[i].ID() != w {
			t.Fatalf("checker[%d]=%q want %q", i, checkers[i].ID(), w)
		}
	}

	var inFlight, maxConc atomic.Int32
	track := func() func() {
		cur := inFlight.Add(1)
		for prev := maxConc.Load(); cur > prev && !maxConc.CompareAndSwap(prev, cur); prev = maxConc.Load() {
		}
		return func() { inFlight.Add(-1) }
	}
	rep := doctor.NewRunner(
		stubChecker{"first_slow", func(context.Context, *doctor.Env) doctor.CheckResult { defer track()(); time.Sleep(40 * time.Millisecond); return doctor.CheckResult{ID: "first_slow", Status: doctor.StatusPass, Summary: "ok"} }},
		stubChecker{"second_fast", func(context.Context, *doctor.Env) doctor.CheckResult { defer track()(); time.Sleep(5 * time.Millisecond); return doctor.CheckResult{ID: "second_fast", Status: doctor.StatusWarn, Summary: "warn"} }},
		stubChecker{"third_skip", func(context.Context, *doctor.Env) doctor.CheckResult { defer track()(); time.Sleep(15 * time.Millisecond); return doctor.CheckResult{ID: "third_skip", Status: doctor.StatusSkip, Summary: "skip"} }},
	).Run(t.Context(), &doctor.Env{NowFunc: func() time.Time { return time.Date(2026, 11, 22, 18, 30, 0, 0, time.UTC) }})
	if maxConc.Load() < 2 || len(rep.Checks) != 3 || rep.Checks[0].ID != "first_slow" || rep.Checks[2].ID != "third_skip" || rep.Passed != 1 || rep.Warnings != 1 || rep.Skipped != 1 || rep.Overall != doctor.StatusWarn || rep.CheckedAt == "" {
		t.Fatalf("concurrent runner: conc=%d rep=%+v", maxConc.Load(), rep)
	}

	tpRunner := doctor.NewRunner(
		stubChecker{"hung", func(ctx context.Context, _ *doctor.Env) doctor.CheckResult { <-ctx.Done(); return doctor.CheckResult{ID: "hung", Status: doctor.StatusWarn} }},
		stubChecker{"panicker", func(context.Context, *doctor.Env) doctor.CheckResult { panic("synthetic panic") }},
		stubChecker{"healthy", func(context.Context, *doctor.Env) doctor.CheckResult { return doctor.CheckResult{ID: "healthy", Status: doctor.StatusPass, Summary: "ok"} }},
	)
	tpRunner.SetCheckTimeout(40 * time.Millisecond)
	if tpRep := tpRunner.Run(t.Context(), &doctor.Env{}); len(tpRep.Checks) != 3 || tpRep.Checks[1].Status != doctor.StatusFail || !strings.Contains(tpRep.Checks[1].Detail, "synthetic panic") || tpRep.Checks[2].Status != doctor.StatusPass || tpRep.Overall != doctor.StatusFail {
		t.Fatalf("timeout/panic: %+v", tpRep)
	}

	var failCheckers []doctor.Checker
	for range 8 {
		failCheckers = append(failCheckers, stubChecker{"fail", func(context.Context, *doctor.Env) doctor.CheckResult { return doctor.CheckResult{ID: "fail", Status: doctor.StatusFail} }})
	}
	if fRep := doctor.NewRunner(failCheckers...).Run(t.Context(), &doctor.Env{}); fRep.Score != 0 || fRep.Overall != doctor.StatusFail || fRep.Failed != 8 {
		t.Fatalf("score clamping: %+v", fRep)
	}

	var wg sync.WaitGroup
	concRunner := doctor.NewRunner(stubChecker{"ok", func(context.Context, *doctor.Env) doctor.CheckResult { return doctor.CheckResult{ID: "ok", Status: doctor.StatusPass} }})
	for range 8 {
		wg.Go(func() {
			if cr := concRunner.Run(t.Context(), &doctor.Env{}); cr.Score != 100 || cr.Overall != doctor.StatusPass {
				t.Errorf("concurrent Run: %+v", cr)
			}
		})
	}
	wg.Wait()

	runner := doctor.NewDefaultRunner()
	if msg, err := runner.Fix(t.Context(), &doctor.Env{QuickFixHandlers: map[string]func(context.Context) (string, error){"sync-smartdns-ipv6": func(context.Context) (string, error) { return "已同步 SmartDNS IPv6 策略", nil }}}, "sync-smartdns-ipv6"); err != nil || !strings.Contains(msg, "SmartDNS") {
		t.Fatalf("custom fix: %q %v", msg, err)
	}
	pr := t.TempDir()
	makeProc(t, pr, "1234", "tailscaled", "", "0\n")
	if msg, err := runner.Fix(t.Context(), &doctor.Env{ProcRoot: pr}, "protect-tailscale-oom"); err != nil || msg == "" || strings.Contains(msg, "-1000") || strings.Contains(msg, "oom_score_adj") {
		t.Fatalf("oom fix: %q %v", msg, err)
	}
	if raw, _ := os.ReadFile(filepath.Join(pr, "1234/oom_score_adj")); strings.TrimSpace(string(raw)) != "-1000" {
		t.Fatalf("oom_score_adj=%q", string(raw))
	}
	if _, err := runner.Fix(t.Context(), &doctor.Env{}, "unknown-action"); err == nil {
		t.Fatal("unknown action must fail")
	}

	var cmds []string
	if msg, err := runner.Fix(t.Context(), &doctor.Env{
		LookPath: func(f string) (string, error) { if f == "uci" || f == "fw4" { return "/sbin/" + f, nil }; return "", errors.New("miss") },
		RunCmd:   func(_ context.Context, n string, a ...string) ([]byte, error) { cmds = append(cmds, n+" "+strings.Join(a, " ")); return []byte("ok\n"), nil },
	}, "disable-flow-offload"); err != nil || !strings.Contains(msg, "流量卸载") || !slices.Equal(cmds, []string{"uci set firewall.@defaults[0].flow_offloading=0", "uci set firewall.@defaults[0].flow_offloading_hw=0", "uci commit firewall", "fw4 reload"}) {
		t.Fatalf("disable-flow-offload fw4: %q %v %v", msg, err, cmds)
	}
	mockMgr := servicemgr.NewMock()
	if msg, err := runner.Fix(t.Context(), &doctor.Env{
		LookPath: func(f string) (string, error) { if f == "uci" { return "/sbin/uci", nil }; return "", errors.New("miss") },
		RunCmd:   func(context.Context, string, ...string) ([]byte, error) { return []byte("ok\n"), nil }, ServiceManager: mockMgr,
	}, "disable-flow-offload"); err != nil || !strings.Contains(msg, "firewall") || !slices.Equal(mockMgr.Calls(), []string{"reload firewall"}) {
		t.Fatalf("servicemgr fallback: %q %v %v", msg, err, mockMgr.Calls())
	}
	if _, err := runner.Fix(t.Context(), &doctor.Env{LookPath: func(string) (string, error) { return "", errors.New("miss") }}, "disable-flow-offload"); err == nil {
		t.Fatal("missing uci must fail")
	}

	hnatRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(hnatRoot, "etc/config"), 0755)
	_ = os.WriteFile(filepath.Join(hnatRoot, "etc/config/turboacc"), []byte("config turboacc 'config'\n\toption fastpath 'mediatek_hnat'\n\toption fastpath_mh_eth_hnat '1'\n"), 0644)
	hp := filepath.Join(hnatRoot, "sys/kernel/debug/hnat/hook_toggle")
	_ = os.MkdirAll(filepath.Dir(hp), 0755)
	_ = os.WriteFile(hp, []byte("enabled\n"), 0644)
	var hCmds []string
	if _, err := runner.Fix(t.Context(), &doctor.Env{
		ProcRoot: hnatRoot, LookPath: func(f string) (string, error) { if f == "uci" { return "/sbin/uci", nil }; return "", errors.New("miss") },
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) { hCmds = append(hCmds, n+" "+strings.Join(a, " ")); return []byte("ok\n"), nil }, ServiceManager: servicemgr.NewMock(),
	}, "disable-flow-offload"); err != nil || !slices.Contains(hCmds, "uci set turboacc.config.fastpath=none") || !slices.Contains(hCmds, "uci commit turboacc") {
		t.Fatalf("HNAT fix: %v %v", err, hCmds)
	}
	if raw, _ := os.ReadFile(hp); strings.TrimSpace(string(raw)) != "0" {
		t.Fatalf("hook_toggle=%q", string(raw))
	}

	sfeRoot := t.TempDir()
	_ = os.WriteFile(filepath.Join(sfeRoot, "modules"), []byte("fast_classifier 65536 0\n"), 0644)
	_ = os.MkdirAll(filepath.Join(sfeRoot, "etc/config"), 0755)
	_ = os.WriteFile(filepath.Join(sfeRoot, "etc/config/turboacc"), []byte("config turboacc 'config'\n\toption fastpath 'fast_classifier'\n"), 0644)
	fcp := filepath.Join(sfeRoot, "sys/fast_classifier/skip_to_bridge_ingress")
	_ = os.MkdirAll(filepath.Dir(fcp), 0755)
	_ = os.WriteFile(fcp, []byte("1\n"), 0644)
	var sCmds []string
	if _, err := runner.Fix(t.Context(), &doctor.Env{
		ProcRoot: sfeRoot, LookPath: func(f string) (string, error) { if f == "uci" || f == "rmmod" || f == "fw4" { return "/sbin/" + f, nil }; return "", errors.New("miss") },
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) { sCmds = append(sCmds, n+" "+strings.Join(a, " ")); return []byte("ok\n"), nil },
	}, "disable-flow-offload"); err != nil || !slices.Contains(sCmds, "rmmod fast_classifier") {
		t.Fatalf("SFE fix: %v %v", err, sCmds)
	}
	if raw, _ := os.ReadFile(fcp); strings.TrimSpace(string(raw)) != "0" {
		t.Fatalf("skip_to_bridge_ingress=%q", string(raw))
	}

	out := doctor.FormatText(doctor.Report{
		Score: 72, Overall: doctor.StatusFail, Passed: 1, Warnings: 1, Failed: 1, Skipped: 1, DurationMs: 145, CheckedAt: "2026-11-22 18:30:00",
		Checks: []doctor.CheckResult{
			{ID: "hardware_resources", Title: "硬件资源与内存档位", Status: doctor.StatusPass, Summary: "存储与内存充裕", DurationMs: 2},
			{ID: "remote_lifeline", Title: "远程运维生命线", Status: doctor.StatusWarn, Detail: "oom_score_adj=0", Advice: "建议设为 -1000", FixAction: "protect-tailscale-oom", FixLabel: "一键加 OOM 免疫", DurationMs: 3},
			{ID: "dns_anti_hijack", Title: "DNS 防劫持链路", Status: doctor.StatusFail, Summary: "检测到明文 UDP 53", FixAction: "sync-dns-local", FixLabel: "一键修复 DNS", DurationMs: 5},
			{ID: "extra", Title: "可选检查", Status: doctor.StatusSkip, Summary: "已跳过", DurationMs: 1},
		},
	})
	for _, want := range []string{"72", "[✓]", "[!]", "[✗]", "[-]", "硬件资源与内存档位", "protect-tailscale-oom", "一键加 OOM 免疫", "检测到明文 UDP 53", "2026-11-22 18:30:00"} {
		if !strings.Contains(out, want) {
			t.Fatalf("FormatText missing %q", want)
		}
	}
}

func TestDoctorLiteDeps_ExcludeServerAndRunewidth(t *testing.T) {
	t.Parallel()
	repoRoot, _ := filepath.Abs("../../..")
	cmd := exec.CommandContext(t.Context(), "go", "list", "-tags", "lite", "-deps", "./internal/doctor")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -tags lite -deps: %v\n%s", err, string(out))
	}
	deps := map[string]bool{}
	for line := range strings.SplitSeq(string(out), "\n") {
		if tr := strings.TrimSpace(line); tr != "" {
			deps[tr] = true
		}
	}
	for _, f := range []string{"singctl/internal/deploy", "singctl/internal/subhub", "github.com/mattn/go-runewidth", "github.com/clipperhouse/uax29/v2/graphemes"} {
		if deps[f] {
			t.Errorf("-tags lite ./internal/doctor must NOT depend on %q", f)
		}
	}
	if doctor.IsServerEnvironment(&config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com"}}) || !doctor.IsServerEnvironment(&config.Config{Server: config.ServerConfig{NodeDomain: "prod.example.com"}}) {
		t.Fatal("IsServerEnvironment mismatch")
	}
}
