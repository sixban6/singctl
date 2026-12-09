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

func startMockUDPEchoDNS(t *testing.T, extraDelay *atomic.Int64, dropEveryN *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp mock: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var seq atomic.Int64
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			cur := seq.Add(1)
			if d := dropEveryN.Load(); d > 0 && cur%d == 0 {
				continue
			}
			if ms := extraDelay.Load(); ms > 0 {
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			pkt := slices.Clone(buf[:n])
			if len(pkt) >= 4 {
				pkt[2] |= 0x80 // QR response bit
			}
			_, _ = pc.WriteTo(pkt, addr)
		}
	}()
	return pc.LocalAddr().String()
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
		wantEnable     bool
		wantMode       string
		wantGradeFloor string
	}{
		{
			name: "clean_line_no_sqm_needed",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 5, UploadRTTMs: 7, UploadDeltaMs: 2, UploadLossPct: 0, UploadMbps: 90,
				DownloadRTTMs: 8, DownloadDeltaMs: 3, DownloadLossPct: 0, DownloadMbps: 500,
			},
			cpuCores:       4,
			wantEnable:     false,
			wantMode:       "not_needed",
			wantGradeFloor: "A",
		},
		{
			name: "isp_upload_policer_loss_recommends_upload_only",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 5, UploadRTTMs: 5, UploadDeltaMs: 0, UploadLossPct: 16, UploadMbps: 89,
				DownloadRTTMs: 24, DownloadDeltaMs: 19, DownloadLossPct: 2, DownloadMbps: 220,
			},
			cpuCores:   4,
			wantEnable: true,
			wantMode:   "upload_only",
		},
		{
			name: "bidirectional_bloat_low_downlink_recommends_bidirectional",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 10, UploadRTTMs: 180, UploadDeltaMs: 170, UploadLossPct: 5, UploadMbps: 40,
				DownloadRTTMs: 150, DownloadDeltaMs: 140, DownloadLossPct: 4, DownloadMbps: 150,
			},
			cpuCores:   4,
			wantEnable: true,
			wantMode:   "bidirectional",
		},
		{
			name: "high_downlink_low_cpu_keeps_upload_only",
			report: sqm.BufferbloatReport{
				IdleRTTMs: 6, UploadRTTMs: 90, UploadDeltaMs: 84, UploadLossPct: 2, UploadMbps: 50,
				DownloadRTTMs: 95, DownloadDeltaMs: 89, DownloadLossPct: 1, DownloadMbps: 650,
			},
			cpuCores:   2,
			wantEnable: true,
			wantMode:   "upload_only",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sqm.EvaluateBufferbloat(tc.report, tc.cpuCores)
			if got.ShouldEnable != tc.wantEnable || got.RecommendedMode != tc.wantMode {
				t.Fatalf("verdict mismatch: got={enable:%v mode:%s reason:%s}, want={enable:%v mode:%s}",
					got.ShouldEnable, got.RecommendedMode, got.Reason, tc.wantEnable, tc.wantMode)
			}
			if got.ShouldEnable && (got.RecommendedUploadKbps < 10000 || got.Grade == "") {
				t.Fatalf("expected valid recommended kbps & grade: %+v", got)
			}
		})
	}
}

func TestProbeBufferbloat_OfflineLocalMock(t *testing.T) {
	t.Parallel()
	var delayMs, dropEvery atomic.Int64
	dnsAddr := startMockUDPEchoDNS(t, &delayMs, &dropEvery)

	payload := make([]byte, 256*1024)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/__down"):
			delayMs.Store(35)
			w.WriteHeader(http.StatusOK)
			for range 6 {
				_, _ = w.Write(payload)
			}
		case strings.HasPrefix(r.URL.Path, "/__up"):
			delayMs.Store(45)
			dropEvery.Store(5) // 20% packet loss under upload saturation
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer httpSrv.Close()

	rep, err := sqm.ProbeBufferbloat(t.Context(), sqm.ProbeOptions{
		ProbeAddr:        dnsAddr,
		DownloadURL:      httpSrv.URL + "/__down?bytes=1572864",
		UploadURL:        httpSrv.URL + "/__up",
		PhaseDuration:    250 * time.Millisecond,
		Streams:          2,
		CPUCount:         4,
		HTTPClient:       httpSrv.Client(),
		DisableSysfsRead: true,
	})
	if err != nil {
		t.Fatalf("ProbeBufferbloat failed: %v", err)
	}
	if rep.UploadDeltaMs < 20 || !rep.ShouldEnable || rep.RecommendedMode == "not_needed" || rep.Grade == "" {
		t.Fatalf("expected clear bloat verdict from mock probe: %+v", rep)
	}
	b, _ := json.Marshal(rep)
	if !strings.Contains(string(b), "recommendedUploadKbps") {
		t.Fatalf("missing JSON fields: %s", string(b))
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
