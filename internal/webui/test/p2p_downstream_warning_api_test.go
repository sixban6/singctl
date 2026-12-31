// 文件职责：覆盖 WebUI `/api/tailscale/p2p` 与 `/api/tailscale/mesh` 接口在下游 IPv4 边界微窗降级时的告警契约测试。
package webui_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"singctl/internal/tailscale"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestTailscaleP2PAPI_DownstreamV4DegradationWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name           string
		p2pYAML        string
		backendState   string
		wantV4Active   bool
		wantReason     string
		wantHasWarning bool
	}{
		{
			name: "downstream_true_local_running_surfaces_warning",
			p2pYAML: "  p2p_assist:\n" +
				"    enabled: true\n" +
				"    downstream_assist: true\n",
			backendState:   "Running",
			wantV4Active:   false,
			wantReason:     tailscale.DownstreamV4ReasonLocalTailscaleConflict,
			wantHasWarning: true,
		},
		{
			name: "downstream_true_local_stopped_active_no_warning",
			p2pYAML: "  p2p_assist:\n" +
				"    enabled: true\n" +
				"    downstream_assist: true\n",
			backendState:   "Stopped",
			wantV4Active:   true,
			wantReason:     "",
			wantHasWarning: false,
		},
		{
			name: "downstream_false_local_running_no_warning",
			p2pYAML: "  p2p_assist:\n" +
				"    enabled: true\n" +
				"    downstream_assist: false\n",
			backendState:   "Running",
			wantV4Active:   false,
			wantReason:     "",
			wantHasWarning: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  subnets: 192.0.2.0/24\n"+tc.p2pYAML)
			api := &stubTSLocalAPI{
				statusFn: func(int) (*tailscale.StatusSnapshot, error) {
					return &tailscale.StatusSnapshot{
						BackendState: tc.backendState,
						Self:         tailscale.PeerStatus{ID: "nSelf", HostName: "router-main"},
					}, nil
				},
			}
			ctrl := newTestP2PCtrl(t, api, newTestMeshFW4(t, nil, nil), now)
			cfg := loadCfg(t, cfgPath)
			_, err := ctrl.Reconcile(t.Context(), cfg.Tailscale.P2PAssist)
			ok(t, err)

			srv := newUI(t, func(o *webui.Options) {
				o.ConfigPath = cfgPath
				o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
					Controller:     ctrl,
					FW4Available:   true,
					UjailAvailable: true,
					Now:            func() time.Time { return now },
					DefaultLANCIDR: "192.0.2.0/24",
					DaemonRunning:  func() bool { return false },
				}
			})

			p2p := doMap(t, srv, http.MethodGet, "/api/tailscale/p2p", nil)
			mesh := doMap(t, srv, http.MethodGet, "/api/tailscale/mesh", nil)
			meshP2P, _ := mesh["p2p"].(map[string]any)
			chk(t, meshP2P != nil, "mesh.p2p missing")

			for label, payload := range map[string]map[string]any{"/api/tailscale/p2p": p2p, "/api/tailscale/mesh.p2p": meshP2P} {
				rt, _ := payload["runtime"].(map[string]any)
				chk(t, rt != nil, label+": runtime missing")
				gotV4, _ := rt["downstreamV4Active"].(bool)
				gotReason, _ := rt["downstreamV4Reason"].(string)
				gotWarn, _ := rt["downstreamV4Warning"].(string)
				warnings, _ := payload["warnings"].([]any)

				if gotV4 != tc.wantV4Active {
					t.Fatalf("%s downstreamV4Active=%v, want %v (rt=%+v)", label, gotV4, tc.wantV4Active, rt)
				}
				if gotReason != tc.wantReason {
					t.Fatalf("%s downstreamV4Reason=%q, want %q", label, gotReason, tc.wantReason)
				}
				if tc.wantHasWarning {
					if len(warnings) == 0 || gotWarn == "" {
						t.Fatalf("%s expected warning, got warnings=%v runtimeWarn=%q", label, warnings, gotWarn)
					}
					w0, _ := warnings[0].(string)
					if !strings.Contains(w0, "41641") || !strings.Contains(gotWarn, "41641") {
						t.Fatalf("%s warning should mention UDP 41641: warnings=%q runtimeWarn=%q", label, w0, gotWarn)
					}
				} else {
					if len(warnings) != 0 || gotWarn != "" {
						t.Fatalf("%s unexpected warning: warnings=%v runtimeWarn=%q", label, warnings, gotWarn)
					}
				}
			}
		})
	}
}
