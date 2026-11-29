// 文件职责：覆盖独立 WebUI 在守护进程 (singctl dm) 停止时的 Tailscale P2P 懒加载自动打洞兜底与退让契约测试。
package webui_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/config"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestWebUI_StandaloneP2PFallbackReconcileAndYield(t *testing.T) {
	t.Parallel()
	cfgYAML := strings.Replace(string(configs.ClientConfigYAML), "    p2p_assist:\n        enabled: false", "    p2p_assist:\n        enabled: true", 1)
	if !strings.Contains(cfgYAML, "enabled: true") {
		t.Fatal("failed to toggle p2p_assist enabled in test config")
	}
	cfgPath := testkit.NewTempConfigYAML(t, cfgYAML)
	cfg, err := config.Load(cfgPath)
	ok(t, err)
	cfg.Tailscale.P2PAssist.Enabled = true
	cfg.Tailscale.P2PAssist.RoleMode = "gateway"
	ok(t, config.Save(cfgPath, cfg))

	var dmRunning atomic.Bool
	var reconcileHits atomic.Int32
	api := &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			reconcileHits.Add(1)
			return &tailscale.StatusSnapshot{
				BackendState: "Running",
				Self:         tailscale.PeerStatus{ID: "self-id", HostName: "n60pro", Online: true},
			}, nil
		},
	}
	ctrl := newTestP2PCtrl(t, api, newTestMeshFW4(t, nil, nil), time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC))

	readyCh := make(chan string, 1)
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "p2p-fallback-secret"
		o.Listen = "127.0.0.1:0"
		o.OnReady = func(addr string) { readyCh <- addr }
		o.EmbeddedInDaemon = false
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller:       ctrl,
			FW4Available:     true,
			DaemonRunning:    func() bool { return dmRunning.Load() },
			FallbackInterval: 20 * time.Millisecond,
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	doneErr := make(chan error, 1)
	go func() { doneErr <- srv.ServeContext(ctx) }()
	defer func() {
		cancel()
		<-doneErr
	}()
	<-readyCh
	tk := srv.SessionToken()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && reconcileHits.Load() < 2 {
		time.Sleep(15 * time.Millisecond)
	}
	chk(t, reconcileHits.Load() >= 2, "expected standalone fallback to trigger Reconcile >= 2 times, got", reconcileHits.Load())

	rep := doMap(t, srv, http.MethodGet, "/api/tailscale/p2p", nil, tk)
	chk(t, rep["daemonRunning"] == false && rep["webuiFallbackActive"] == true, rep)

	// 模拟守护进程恢复上线：兜底协程必须立即退让，停止调用 Reconcile
	dmRunning.Store(true)
	time.Sleep(80 * time.Millisecond)
	frozen := reconcileHits.Load()
	time.Sleep(100 * time.Millisecond)
	chk(t, reconcileHits.Load() == frozen, "expected fallback to yield when daemon starts, before=", frozen, "after=", reconcileHits.Load())

	rep2 := doMap(t, srv, http.MethodGet, "/api/tailscale/p2p", nil, tk)
	chk(t, rep2["daemonRunning"] == true && rep2["webuiFallbackActive"] == false, rep2)
}

func TestWebUI_StandaloneP2PFallbackDisabledNoOp(t *testing.T) {
	t.Parallel()
	cfgPath := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))
	cfg, err := config.Load(cfgPath)
	ok(t, err)
	cfg.Tailscale.P2PAssist.Enabled = false
	ok(t, config.Save(cfgPath, cfg))

	var hits atomic.Int32
	api := &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			hits.Add(1)
			return &tailscale.StatusSnapshot{BackendState: "Running"}, nil
		},
	}
	readyCh := make(chan string, 1)
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "p2p-noop-secret"
		o.Listen = "127.0.0.1:0"
		o.OnReady = func(addr string) { readyCh <- addr }
		o.EmbeddedInDaemon = false
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller:       newTestP2PCtrl(t, api, newTestMeshFW4(t, nil, nil), time.Now()),
			DaemonRunning:    func() bool { return false },
			FallbackInterval: 20 * time.Millisecond,
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	doneErr := make(chan error, 1)
	go func() { doneErr <- srv.ServeContext(ctx) }()
	defer func() {
		cancel()
		<-doneErr
	}()
	<-readyCh
	_ = srv
	time.Sleep(100 * time.Millisecond)
	chk(t, hits.Load() == 0, "expected 0 fallback hits when P2PAssist disabled, got", hits.Load())
}
