// 文件职责：覆盖 SQM/CAKE 参数校验、Bufferbloat 压测探针、自动推荐判定、tc 编排/回滚及防回归自愈测试。
package sqm_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/sqm"
)

func startMockTCPListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp mock: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestValidateAndBuildTCArgs_And_ParseStats(t *testing.T) {
	t.Parallel()

	for _, bad := range []config.SQMConfig{
		{Enabled: true, Interface: "pppoe-wan;rm", UploadKbps: 50000},
		{Enabled: true, Interface: "eth0\nid", UploadKbps: 50000},
		{Enabled: true, Interface: "eth0", UploadKbps: 0, DownloadKbps: 0},
		{Enabled: true, Interface: "eth0", UploadKbps: 20000000},
		{Enabled: true, Interface: "eth0", UploadKbps: 50000, Overhead: 999},
	} {
		if err := sqm.ValidateConfig(bad); err == nil {
			t.Errorf("expected ValidateConfig to reject %+v", bad)
		}
	}

	valid := config.SQMConfig{
		Enabled:    true,
		Interface:  "pppoe-wan",
		UploadKbps: 80000,
		DiffServ:   "diffserv4",
		LinkLayer:  "pppoe",
		Overhead:   44,
	}
	if err := sqm.ValidateConfig(valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	egress := sqm.BuildCakeEgressArgs(valid)
	egressLine := strings.Join(egress, " ")
	for _, want := range []string{"replace dev pppoe-wan root cake", "bandwidth 80000kbit", "diffserv4", "nat", "ack-filter", "overhead 44"} {
		if !strings.Contains(egressLine, want) {
			t.Fatalf("egress args missing %q: %s", want, egressLine)
		}
	}
	ingress := sqm.BuildCakeIngressArgs("pppoe-wan", "ifb4singctl", config.SQMConfig{
		Enabled:      true,
		DownloadKbps: 200000,
		Overhead:     44,
	})
	ingressLine := strings.Join(ingress, " ")
	if !strings.Contains(ingressLine, "dev ifb4singctl root cake") || !strings.Contains(ingressLine, "bandwidth 200000kbit") || !strings.Contains(ingressLine, "ingress") {
		t.Fatalf("unexpected ingress args: %s", ingressLine)
	}

	rawTC := `[
  {
    "kind": "cake",
    "handle": "8001:",
    "options": {"bandwidth": 80000000, "diffserv": "diffserv4", "overhead": 44},
    "bytes": 1234567,
    "packets": 8900,
    "drops": 12,
    "overlimits": 345
  }
]`
	st, err := sqm.ParseTCStats(rawTC)
	if err != nil {
		t.Fatalf("ParseTCStats JSON failed: %v", err)
	}
	if st.Kind != "cake" || st.Drops != 12 || st.Packets != 8900 || st.Overlimits != 345 {
		t.Fatalf("unexpected parsed tc stats: %+v", st)
	}
}

func TestEvaluateBufferbloat_DecisionMatrix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		report         sqm.BufferbloatReport
		cpuCores       int
		planUp         int
		planDown       int
		wantValid      bool
		wantEnable     bool
		wantMode       string
		wantUpKbps     int
		wantDownKbps   int
		wantReasonSub  string
		forbidReasonSub string
	}{
		{
			name: "clean_line_no_sqm_needed",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 5, UploadRTTMs: 7, UploadDeltaMs: 2, UploadLossPct: 0, UploadMbps: 90,
				DownloadRTTMs: 8, DownloadDeltaMs: 3, DownloadLossPct: 0, DownloadMbps: 500,
			},
			cpuCores:   4,
			wantValid:  true,
			wantEnable: false,
			wantMode:   "not_needed",
		},
		{
			name: "zero_delta_high_download_loss_is_invalid_probe",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 5, UploadRTTMs: 5, UploadDeltaMs: 0, UploadLossPct: 0, UploadMbps: 35,
				DownloadRTTMs: 5, DownloadDeltaMs: 0, DownloadLossPct: 87.5, DownloadMbps: 96,
			},
			cpuCores:        4,
			wantValid:       false,
			wantEnable:      false,
			wantMode:        "invalid_probe",
			wantUpKbps:      0,
			wantDownKbps:    0,
			forbidReasonSub: "双向",
		},
		{
			name: "high_idle_loss_is_invalid_probe",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 12, IdleLossPct: 35, UploadDeltaMs: 50, UploadMbps: 50,
				DownloadDeltaMs: 60, DownloadMbps: 200,
			},
			cpuCores:   4,
			wantValid:  false,
			wantEnable: false,
			wantMode:   "invalid_probe",
		},
		{
			name: "zero_delta_moderate_loss_does_not_false_trigger",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 5, UploadRTTMs: 5, UploadDeltaMs: 0, UploadLossPct: 16, UploadMbps: 89,
				DownloadRTTMs: 24, DownloadDeltaMs: 19, DownloadLossPct: 2, DownloadMbps: 220,
			},
			cpuCores:   4,
			wantValid:  true,
			wantEnable: false,
			wantMode:   "not_needed",
		},
		{
			name: "real_upload_bloat_only_says_upload_never_bidirectional",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 6, UploadRTTMs: 42, UploadDeltaMs: 36, UploadLossPct: 4, UploadMbps: 80,
				DownloadRTTMs: 14, DownloadDeltaMs: 8, DownloadLossPct: 0, DownloadMbps: 850,
			},
			cpuCores:        4,
			wantValid:       true,
			wantEnable:      true,
			wantMode:        "upload_only",
			wantUpKbps:      70500,
			wantDownKbps:    0,
			wantReasonSub:   "上行",
			forbidReasonSub: "双向",
		},
		{
			name: "bidirectional_bloat_low_cpu_protects_download_when_no_plan",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 10, UploadRTTMs: 180, UploadDeltaMs: 170, UploadLossPct: 5, UploadMbps: 40,
				DownloadRTTMs: 150, DownloadDeltaMs: 140, DownloadLossPct: 4, DownloadMbps: 150,
			},
			cpuCores:      4,
			wantValid:     true,
			wantEnable:    true,
			wantMode:      "upload_only",
			wantUpKbps:    35000,
			wantDownKbps:  0,
			wantReasonSub: "建议下行保持 0（不限速）",
		},
		{
			name: "download_only_bloat_without_plan_never_caps_gigabit_or_says_bidirectional",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 8, UploadRTTMs: 12, UploadDeltaMs: 4, UploadLossPct: 0, UploadMbps: 95,
				DownloadRTTMs: 75, DownloadDeltaMs: 67, DownloadLossPct: 1, DownloadMbps: 120,
			},
			cpuCores:        4,
			wantValid:       true,
			wantEnable:      false,
			wantMode:        "not_needed",
			wantUpKbps:      0,
			wantDownKbps:    0,
			wantReasonSub:   "建议下行保持 0（不限速）",
			forbidReasonSub: "双向",
		},
		{
			name: "bidirectional_bloat_with_explicit_plan_uses_88_percent_of_plan",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 10, UploadRTTMs: 120, UploadDeltaMs: 110, UploadLossPct: 2, UploadMbps: 32,
				DownloadRTTMs: 100, DownloadDeltaMs: 90, DownloadLossPct: 2, DownloadMbps: 95,
			},
			cpuCores:      4,
			planUp:        100,
			planDown:      1000,
			wantValid:     true,
			wantEnable:    true,
			wantMode:      "bidirectional",
			wantUpKbps:    88000,
			wantDownKbps:  880000,
			wantReasonSub: "双向",
		},
		{
			name: "bidirectional_bloat_high_cpu_high_measured_downlink_without_plan",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 8, UploadRTTMs: 95, UploadDeltaMs: 87, UploadLossPct: 3, UploadMbps: 100,
				DownloadRTTMs: 90, DownloadDeltaMs: 82, DownloadLossPct: 2, DownloadMbps: 500,
			},
			cpuCores:      8,
			wantValid:     true,
			wantEnable:    true,
			wantMode:      "bidirectional",
			wantUpKbps:    88000,
			wantDownKbps:  440000,
			wantReasonSub: "双向",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got sqm.BufferbloatReport
			if tc.planUp == 0 && tc.planDown == 0 {
				got = sqm.EvaluateBufferbloat(tc.report, tc.cpuCores)
			} else {
				got = sqm.EvaluateBufferbloatWithPlan(tc.report, tc.cpuCores, tc.planUp, tc.planDown)
			}
			if got.ProbeValid != tc.wantValid || got.ShouldEnable != tc.wantEnable || got.RecommendedMode != tc.wantMode {
				t.Fatalf("verdict mismatch: got={valid:%v enable:%v mode:%s grade:%s up:%d down:%d reason:%s}, want={valid:%v enable:%v mode:%s}",
					got.ProbeValid, got.ShouldEnable, got.RecommendedMode, got.Grade, got.RecommendedUploadKbps, got.RecommendedDownloadKbps, got.Reason,
					tc.wantValid, tc.wantEnable, tc.wantMode)
			}
			if !tc.wantValid && got.Grade != "N/A" {
				t.Fatalf("invalid probe must set Grade=N/A, got %q", got.Grade)
			}
			if tc.wantUpKbps > 0 && got.RecommendedUploadKbps != tc.wantUpKbps {
				t.Fatalf("RecommendedUploadKbps = %d, want %d", got.RecommendedUploadKbps, tc.wantUpKbps)
			}
			if got.RecommendedDownloadKbps != tc.wantDownKbps {
				t.Fatalf("RecommendedDownloadKbps = %d, want %d", got.RecommendedDownloadKbps, tc.wantDownKbps)
			}
			if tc.wantReasonSub != "" && !strings.Contains(got.Reason, tc.wantReasonSub) {
				t.Fatalf("reason missing %q: %s", tc.wantReasonSub, got.Reason)
			}
			if tc.forbidReasonSub != "" && strings.Contains(got.Reason, tc.forbidReasonSub) {
				t.Fatalf("reason must not contain %q: %s", tc.forbidReasonSub, got.Reason)
			}
		})
	}
}

func TestProbeBufferbloat_OfflineTCPAndDialMock(t *testing.T) {
	t.Parallel()

	payload := make([]byte, 256*1024)
	var phase atomic.Int32 // 0=idle, 1=download, 2=upload
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/__down"):
			phase.Store(1)
			w.WriteHeader(http.StatusOK)
			for range 6 {
				_, _ = w.Write(payload)
			}
		case strings.HasPrefix(r.URL.Path, "/__up"):
			phase.Store(2)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer httpSrv.Close()

	// 1. Real local TCP SYN-ACK probe test (default DialRTTFunc == nil against live TCP listener).
	tcpAddr := startMockTCPListener(t)
	realRep, err := sqm.ProbeBufferbloat(t.Context(), sqm.ProbeOptions{
		ProbeAddr:        tcpAddr,
		DownloadURL:      httpSrv.URL + "/__down?bytes=1572864",
		UploadURL:        httpSrv.URL + "/__up",
		PhaseDuration:    200 * time.Millisecond,
		Streams:          2,
		CPUCount:         4,
		HTTPClient:       httpSrv.Client(),
		DisableSysfsRead: true,
	})
	if err != nil {
		t.Fatalf("ProbeBufferbloat real TCP mock failed: %v", err)
	}
	if !realRep.ProbeValid || realRep.ProbeTarget != tcpAddr || realRep.DownloadSource == "" || realRep.IdleLossPct != 0 {
		t.Fatalf("unexpected real TCP probe report: %+v", realRep)
	}

	// 2. Deterministic DialRTTFunc simulating real upload bufferbloat + explicit PlanUploadMbps.
	phase.Store(0)
	var seq atomic.Int64
	bloatRep, err := sqm.ProbeBufferbloat(t.Context(), sqm.ProbeOptions{
		ProbeAddr:        "223.5.5.5:443",
		DownloadURL:      httpSrv.URL + "/__down?bytes=1572864",
		UploadURL:        httpSrv.URL + "/__up",
		PhaseDuration:    250 * time.Millisecond,
		Streams:          2,
		CPUCount:         4,
		PlanUploadMbps:   100,
		HTTPClient:       httpSrv.Client(),
		DisableSysfsRead: true,
		DialRTTFunc: func(_ context.Context, _ string) (time.Duration, error) {
			switch phase.Load() {
			case 1:
				return 12 * time.Millisecond, nil
			case 2:
				if seq.Add(1)%10 == 0 {
					return 0, errors.New("simulated tcp connect timeout")
				}
				return 65 * time.Millisecond, nil
			default:
				return 8 * time.Millisecond, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("ProbeBufferbloat injected DialRTTFunc failed: %v", err)
	}
	if !bloatRep.ProbeValid || bloatRep.UploadDeltaMs < 40 || !bloatRep.ShouldEnable || bloatRep.RecommendedMode != "upload_only" || bloatRep.RecommendedUploadKbps != 88000 || bloatRep.RecommendedDownloadKbps != 0 {
		t.Fatalf("expected upload_only with 88000 kbps from plan: %+v", bloatRep)
	}
	b, _ := json.Marshal(bloatRep)
	for _, field := range []string{"probeValid", "probeTarget", "downloadSource", "recommendedUploadKbps"} {
		if !strings.Contains(string(b), field) {
			t.Fatalf("missing JSON field %q: %s", field, string(b))
		}
	}

	// 3. Auto probe-target fallback (223.5.5.5:443 fails -> 119.29.29.29:443 selected) & corrupted loss detection.
	phase.Store(0)
	var dlSeq atomic.Int64
	invRep, err := sqm.ProbeBufferbloat(t.Context(), sqm.ProbeOptions{
		DownloadURL:      httpSrv.URL + "/__down?bytes=1572864",
		UploadURL:        httpSrv.URL + "/__up",
		PhaseDuration:    200 * time.Millisecond,
		Streams:          2,
		CPUCount:         4,
		HTTPClient:       httpSrv.Client(),
		DisableSysfsRead: true,
		DialRTTFunc: func(_ context.Context, addr string) (time.Duration, error) {
			if addr == "223.5.5.5:443" {
				return 0, errors.New("unreachable")
			}
			if phase.Load() == 1 && dlSeq.Add(1)%4 != 0 {
				return 0, errors.New("simulated probe rate limit")
			}
			return 6 * time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatalf("ProbeBufferbloat fallback+invalid failed: %v", err)
	}
	if invRep.ProbeTarget != "119.29.29.29:443" || invRep.ProbeValid || invRep.RecommendedMode != "invalid_probe" || invRep.Grade != "N/A" || invRep.ShouldEnable || invRep.RecommendedDownloadKbps != 0 {
		t.Fatalf("expected fallback to 119.29.29.29:443 & invalid_probe verdict: %+v", invRep)
	}
}

func TestService_LifecycleOpenWrtRollbackAndSelfHeal(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024
	tmpRoot := t.TempDir()
	stateDir := filepath.Join(tmpRoot, "sqm-state")

	var installed atomic.Bool
	var tcPresent atomic.Bool
	var tcApplyFails atomic.Bool
	var cmds []string
	var cmdMu sync.Mutex

	svc := sqm.NewService(sqm.Deps{
		GOOS:        "linux",
		IsOpenWrt:   func() bool { return true },
		StateDir:    stateDir,
		Statfs:      func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 40 * mib}, nil },
		ReadMemInfo: func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{AvailableBytes: 200 * mib}, nil },
		WANIfFn:     func() string { return "pppoe-wan" },
		CPUCount:    func() int { return 4 },
		LookPath: func(file string) (string, error) {
			if file == "apk" {
				return "/sbin/apk", nil
			}
			if file == "tc" && installed.Load() {
				return "/usr/sbin/tc", nil
			}
			return "", errors.New("not found")
		},
		ModuleLoaded: func(mod string) bool {
			return mod == "sch_cake" && installed.Load()
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmdMu.Lock()
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			cmdMu.Unlock()
			switch name {
			case "apk":
				if slices.Contains(args, "add") {
					installed.Store(true)
				}
				return []byte("OK\n"), nil
			case "tc":
				if slices.Contains(args, "replace") && slices.Contains(args, "cake") {
					if tcApplyFails.Load() {
						return []byte("Error: Unknown qdisc cake"), errors.New("exit 2")
					}
					tcPresent.Store(true)
					return []byte(""), nil
				}
				if slices.Contains(args, "del") && slices.Contains(args, "root") {
					tcPresent.Store(false)
					return []byte(""), nil
				}
				if slices.Contains(args, "-j") && slices.Contains(args, "-s") {
					if !tcPresent.Load() {
						return []byte("[]"), nil
					}
					return []byte(`[{"kind":"cake","handle":"8001:","options":{"bandwidth":75000000,"diffserv":"diffserv4","overhead":44},"bytes":4096,"packets":120,"drops":1,"overlimits":5}]`), nil
				}
			}
			return []byte(""), nil
		},
	})

	// 1. Apply fail on tc error rolls back cleanly.
	installed.Store(true)
	tcApplyFails.Store(true)
	if _, err := svc.Apply(t.Context(), config.SQMConfig{Enabled: true, Interface: "pppoe-wan", UploadKbps: 75000}); err == nil {
		t.Fatal("expected Apply to fail when tc replace fails")
	}
	if tcPresent.Load() {
		t.Fatal("tc state should remain absent after rollback")
	}

	// 2. Fresh install + Apply succeeds, writes 0600 state.json.
	installed.Store(false)
	tcApplyFails.Store(false)
	cfgOn := config.SQMConfig{Enabled: true, Interface: "pppoe-wan", UploadKbps: 75000, DiffServ: "diffserv4", LinkLayer: "pppoe"}
	res, err := svc.Apply(t.Context(), cfgOn)
	if err != nil || !res.OK || !res.Status.Active || res.Status.EgressStats == nil || res.Status.EgressStats.Drops != 1 {
		t.Fatalf("SQM Apply failed: err=%v res=%+v", err, res)
	}
	stInfo, err := os.Stat(filepath.Join(stateDir, "state.json"))
	if err != nil || stInfo.Mode().Perm() != 0600 {
		t.Fatalf("state.json perm = %v (err=%v), want 0600", stInfo.Mode().Perm(), err)
	}

	// 3. EnsureRuntime restores qdisc when dropped after PPPoE redial / reboot, and is idempotent when active.
	tcPresent.Store(false)
	restored, warns := svc.EnsureRuntime(t.Context(), cfgOn)
	if !restored || len(warns) != 0 || !tcPresent.Load() {
		t.Fatalf("EnsureRuntime failed to restore: restored=%v warns=%v", restored, warns)
	}
	restored2, warns2 := svc.EnsureRuntime(t.Context(), cfgOn)
	if restored2 || len(warns2) != 0 {
		t.Fatalf("EnsureRuntime should be idempotent when active: restored=%v warns=%v", restored2, warns2)
	}

	// 4. QuickStatus must not run subprocesses.
	beforeQuick := len(cmds)
	qs := svc.QuickStatus(cfgOn)
	if !qs.Supported || !qs.Enabled || !qs.Installed || len(cmds) != beforeQuick {
		t.Fatalf("QuickStatus invalid or ran commands: qs=%+v cmds=%d->%d", qs, beforeQuick, len(cmds))
	}

	// 5. Disable removes qdisc cleanly.
	disRes, err := svc.Apply(t.Context(), config.SQMConfig{Enabled: false})
	if err != nil || !disRes.OK || tcPresent.Load() {
		t.Fatalf("SQM Disable failed: err=%v res=%+v", err, disRes)
	}
}
