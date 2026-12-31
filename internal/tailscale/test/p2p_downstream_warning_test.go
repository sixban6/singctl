// 文件职责：针对 Tailscale P2P 下游设备 IPv4 边界微窗因本机 tailscaled 占用 UDP 端口导致降级告警的全场景表驱动黑盒测试。
package tailscale_test

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

func TestEvaluateDownstreamV4Conflict_Table(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		cfg          config.TailscaleP2PAssistConfig
		localRunning bool
		wantReason   string
		wantWarnSubs []string
	}{
		{
			name:         "downstream_true_local_running_default_port_warns",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)},
			localRunning: true,
			wantReason:   tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnSubs: []string{"41641", "tailscaled", "41642", "IPv4"},
		},
		{
			name:         "downstream_nil_default_true_local_running_warns",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true},
			localRunning: true,
			wantReason:   tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnSubs: []string{"41641", "tailscaled", "41642"},
		},
		{
			name:         "downstream_true_custom_port_warns_with_custom_and_alt_port",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true), ListenPort: 41650},
			localRunning: true,
			wantReason:   tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnSubs: []string{"41650", "41651", "tailscaled"},
		},
		{
			name:         "downstream_true_max_port_65535_suggests_65534",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true), ListenPort: 65535},
			localRunning: true,
			wantReason:   tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnSubs: []string{"65535", "65534"},
		},
		{
			name:         "downstream_true_local_stopped_no_warning",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)},
			localRunning: false,
		},
		{
			name:         "downstream_false_local_running_no_warning",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(false)},
			localRunning: true,
		},
		{
			name:         "downstream_false_local_stopped_no_warning",
			cfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(false)},
			localRunning: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, warn := tailscale.EvaluateDownstreamV4Conflict(tc.cfg, tc.localRunning)
			if reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q (warn=%q)", reason, tc.wantReason, warn)
			}
			if tc.wantReason == "" {
				if warn != "" {
					t.Fatalf("expected empty warning, got %q", warn)
				}
				return
			}
			for _, sub := range tc.wantWarnSubs {
				if !strings.Contains(warn, sub) {
					t.Fatalf("warning %q missing expected substring %q", warn, sub)
				}
			}
			if strings.Contains(warn, "65536") {
				t.Fatalf("warning must not suggest invalid port 65536: %q", warn)
			}
		})
	}
}

func TestRenderFW4DropInsWithOptions_DownstreamV4WarningMatrix(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name         string
		downstream   *bool
		localRunning bool
		listenPort   int
		wantV4Active bool
		wantV6Active bool
		wantReason   string
		wantWarnSub  string
	}{
		{
			name:         "downstream_true_local_running_degrades_v4_with_warning",
			downstream:   new(true),
			localRunning: true,
			wantV4Active: false,
			wantV6Active: true,
			wantReason:   tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnSub:  "41641",
		},
		{
			name:         "downstream_nil_local_running_degrades_v4_with_warning",
			downstream:   nil,
			localRunning: true,
			wantV4Active: false,
			wantV6Active: true,
			wantReason:   tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnSub:  "41641",
		},
		{
			name:         "downstream_true_local_stopped_v4_active_no_warning",
			downstream:   new(true),
			localRunning: false,
			wantV4Active: true,
			wantV6Active: true,
		},
		{
			name:         "downstream_false_local_running_no_warning",
			downstream:   new(false),
			localRunning: true,
			wantV4Active: false,
			wantV6Active: false,
		},
		{
			name:         "downstream_false_local_stopped_no_warning",
			downstream:   new(false),
			localRunning: false,
			wantV4Active: false,
			wantV6Active: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.TailscaleP2PAssistConfig{
				Enabled:          true,
				JITWindowSec:     5,
				PayloadFilter:    new(true),
				DownstreamAssist: tc.downstream,
				ListenPort:       tc.listenPort,
			}
			drop, err := tailscale.RenderFW4DropInsWithOptions(cfg, nil, "192.0.2.0/24", now, tailscale.FW4RenderOptions{
				LocalTailscaleRunning: tc.localRunning,
			})
			testkit.AssertNoErr(t, err)
			if drop.DownstreamV4Active != tc.wantV4Active || drop.DownstreamV6Active != tc.wantV6Active {
				t.Fatalf("active = (v4=%v, v6=%v), want (v4=%v, v6=%v)", drop.DownstreamV4Active, drop.DownstreamV6Active, tc.wantV4Active, tc.wantV6Active)
			}
			if drop.DownstreamV4Reason != tc.wantReason {
				t.Fatalf("DownstreamV4Reason = %q, want %q", drop.DownstreamV4Reason, tc.wantReason)
			}
			if tc.wantReason == "" && drop.DownstreamV4Warning != "" {
				t.Fatalf("expected empty DownstreamV4Warning, got %q", drop.DownstreamV4Warning)
			}
			if tc.wantWarnSub != "" && !strings.Contains(drop.DownstreamV4Warning, tc.wantWarnSub) {
				t.Fatalf("DownstreamV4Warning %q missing %q", drop.DownstreamV4Warning, tc.wantWarnSub)
			}
		})
	}
}

func TestReconcileAndBuildP2PReport_DownstreamV4DegradationWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	type reportPayload struct {
		TailscaleRunning bool                         `json:"tailscaleRunning"`
		Warnings         []string                     `json:"warnings"`
		Runtime          tailscale.P2PRuntimeSnapshot `json:"runtime"`
	}

	decodeReport := func(t *testing.T, raw map[string]any) reportPayload {
		t.Helper()
		b, err := json.Marshal(raw)
		testkit.AssertNoErr(t, err)
		var parsed reportPayload
		testkit.AssertNoErr(t, json.Unmarshal(b, &parsed))
		return parsed
	}

	cases := []struct {
		name           string
		enabled        bool
		downstream     *bool
		backendState   string
		statusErr      error
		reconcileFirst bool
		staleDaemonRT  *tailscale.P2PRuntimeSnapshot
		wantV4Active   bool
		wantReason     string
		wantWarnCount  int
	}{
		{
			name:           "enabled_downstream_true_local_running_reconciled",
			enabled:        true,
			downstream:     new(true),
			backendState:   "Running",
			reconcileFirst: true,
			wantV4Active:   false,
			wantReason:     tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnCount:  1,
		},
		{
			name:           "enabled_downstream_true_local_running_without_reconcile_still_warns",
			enabled:        true,
			downstream:     new(true),
			backendState:   "Running",
			reconcileFirst: false,
			wantV4Active:   false,
			wantReason:     tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnCount:  1,
		},
		{
			name:           "enabled_downstream_true_local_running_overrides_stale_daemon_v4_active",
			enabled:        true,
			downstream:     new(true),
			backendState:   "Running",
			staleDaemonRT:  &tailscale.P2PRuntimeSnapshot{Enabled: true, DownstreamV4Active: true, DownstreamV6Active: true},
			wantV4Active:   false,
			wantReason:     tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantWarnCount:  1,
		},
		{
			name:           "enabled_downstream_true_local_stopped_reconciled_v4_active_no_warning",
			enabled:        true,
			downstream:     new(true),
			backendState:   "Stopped",
			reconcileFirst: true,
			wantV4Active:   true,
			wantReason:     "",
			wantWarnCount:  0,
		},
		{
			name:           "enabled_downstream_true_local_err_reconciled_v4_active_no_warning",
			enabled:        true,
			downstream:     new(true),
			statusErr:      os.ErrNotExist,
			reconcileFirst: true,
			wantV4Active:   true,
			wantReason:     "",
			wantWarnCount:  0,
		},
		{
			name:          "enabled_downstream_true_local_stopped_clears_stale_daemon_warning",
			enabled:       true,
			downstream:    new(true),
			backendState:  "Stopped",
			staleDaemonRT: &tailscale.P2PRuntimeSnapshot{Enabled: true, DownstreamV4Active: false, DownstreamV6Active: true, DownstreamV4Reason: tailscale.DownstreamV4ReasonLocalTailscaleConflict, DownstreamV4Warning: "stale"},
			wantV4Active:  false,
			wantReason:    "",
			wantWarnCount: 0,
		},
		{
			name:           "enabled_downstream_false_local_running_no_warning",
			enabled:        true,
			downstream:     new(false),
			backendState:   "Running",
			reconcileFirst: true,
			wantV4Active:   false,
			wantReason:     "",
			wantWarnCount:  0,
		},
		{
			name:           "p2p_disabled_downstream_true_local_running_no_warning",
			enabled:        false,
			downstream:     new(true),
			backendState:   "Running",
			reconcileFirst: true,
			wantV4Active:   false,
			wantReason:     "",
			wantWarnCount:  0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fw4, _ := newRecordedFW4(t)
			api := &fakeLocalAPI{
				statusFn: func(int) (*tailscale.StatusSnapshot, error) {
					if tc.statusErr != nil {
						return nil, tc.statusErr
					}
					return &tailscale.StatusSnapshot{
						BackendState: tc.backendState,
						Self:         tailscale.PeerStatus{ID: "nSelf"},
					}, nil
				},
			}
			ctrl := &tailscale.P2PAssistController{
				LocalAPI: api,
				FW4:      fw4,
				Now:      func() time.Time { return now },
			}
			p2pCfg := config.TailscaleP2PAssistConfig{
				Enabled:          tc.enabled,
				JITWindowSec:     5,
				PayloadFilter:    new(true),
				DownstreamAssist: tc.downstream,
			}

			var recSnap tailscale.P2PRuntimeSnapshot
			if tc.reconcileFirst {
				var err error
				recSnap, err = ctrl.Reconcile(t.Context(), p2pCfg)
				testkit.AssertNoErr(t, err)
				if recSnap.DownstreamV4Active != tc.wantV4Active {
					t.Fatalf("Reconcile DownstreamV4Active = %v, want %v", recSnap.DownstreamV4Active, tc.wantV4Active)
				}
				if recSnap.DownstreamV4Reason != tc.wantReason {
					t.Fatalf("Reconcile DownstreamV4Reason = %q, want %q", recSnap.DownstreamV4Reason, tc.wantReason)
				}
				if (tc.wantReason != "") != (recSnap.DownstreamV4Warning != "") {
					t.Fatalf("Reconcile DownstreamV4Warning = %q mismatch with wantReason=%q", recSnap.DownstreamV4Warning, tc.wantReason)
				}
			}

			rawRep := tailscale.BuildP2PReport(t.Context(), tailscale.P2PReportOptions{
				Config:        &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: p2pCfg}},
				Controller:    ctrl,
				DaemonRuntime: tc.staleDaemonRT,
				Supported:     true,
				IsOpenWrt:     true,
				FW4Available:  true,
				Now:           now,
			})
			rep := decodeReport(t, rawRep)
			if rep.Runtime.DownstreamV4Active != tc.wantV4Active {
				t.Fatalf("BuildP2PReport runtime.downstreamV4Active = %v, want %v (rep=%+v)", rep.Runtime.DownstreamV4Active, tc.wantV4Active, rep)
			}
			if rep.Runtime.DownstreamV4Reason != tc.wantReason {
				t.Fatalf("BuildP2PReport runtime.downstreamV4Reason = %q, want %q", rep.Runtime.DownstreamV4Reason, tc.wantReason)
			}
			if len(rep.Warnings) != tc.wantWarnCount {
				t.Fatalf("BuildP2PReport warnings count = %d (%v), want %d", len(rep.Warnings), rep.Warnings, tc.wantWarnCount)
			}
			if tc.wantWarnCount == 0 {
				if _, exists := rawRep["warnings"]; exists {
					t.Fatalf("expected warnings key omitted when empty, got %v", rawRep["warnings"])
				}
				if rep.Runtime.DownstreamV4Warning != "" {
					t.Fatalf("expected empty runtime.downstreamV4Warning, got %q", rep.Runtime.DownstreamV4Warning)
				}
			} else {
				for _, sub := range []string{"41641", "tailscaled", "41642"} {
					if !strings.Contains(rep.Warnings[0], sub) || !strings.Contains(rep.Runtime.DownstreamV4Warning, sub) {
						t.Fatalf("warning missing %q: warnings=%q runtimeWarn=%q", sub, rep.Warnings[0], rep.Runtime.DownstreamV4Warning)
					}
				}
			}
		})
	}

	// 并发竞态验证：Reconcile 与 BuildP2PReport 并发读写安全（-race 门禁）。
	t.Run("concurrent_reconcile_and_report_race_free", func(t *testing.T) {
		fw4, _ := newRecordedFW4(t)
		api := &fakeLocalAPI{status: &tailscale.StatusSnapshot{BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf"}}}
		ctrl := &tailscale.P2PAssistController{LocalAPI: api, FW4: fw4, Now: func() time.Time { return now }}
		cfg := &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)}}}

		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 6 {
					_, _ = ctrl.Reconcile(t.Context(), cfg.Tailscale.P2PAssist)
					_ = tailscale.BuildP2PReport(t.Context(), tailscale.P2PReportOptions{
						Config: cfg, Controller: ctrl, Supported: true, FW4Available: true, Now: now,
					})
				}
			})
		}
		wg.Wait()
	})
}
