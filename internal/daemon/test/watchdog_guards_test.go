// 文件职责：验证看门狗细粒度开关门控（进程/内部 DNS 独立检测、资源告警、本地 DNS、规则集与订阅同步）及 WebUI 保活自愈（合体协程退避恢复 + 独立后台探活重启）。
package daemon_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/localdns"
	"singctl/internal/notify"
	"singctl/internal/platform/servicemgr"
)

func TestMonitorCheckHealthWithOptions_FineGrained(t *testing.T) {
	var dnsProbes atomic.Int32
	var dnsHealthy atomic.Bool
	dnsHealthy.Store(true)

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dnsProbes.Add(1)
		if !dnsHealthy.Load() {
			http.Error(w, "dns stuck", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Status": 0,
			"Answer": []map[string]any{{"Name": "cn.bing.com", "Type": 1, "TTL": 60, "data": "198.51.100.1"}},
		})
	}))
	defer clashSrv.Close()

	cfg := &config.Config{
		Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeAudit},
	}

	var procAlive atomic.Bool
	procAlive.Store(true)

	// 1. CheckProcess=true, CheckDNS=false: alive -> Healthy without probing DNS; dead -> fail
	mon := daemon.NewMonitorWithOptions(cfg, daemon.MonitorOptions{
		ProcessRunningFn: func() bool { return procAlive.Load() },
		ClashEndpoints:   []string{clashSrv.URL},
	})
	res := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: true, CheckDNS: false})
	if !res.Healthy {
		t.Fatalf("expected healthy when process alive and DNS check disabled, got %+v", res)
	}
	if dnsProbes.Load() != 0 {
		t.Fatalf("expected 0 Clash DNS probes when CheckDNS=false, got %d", dnsProbes.Load())
	}

	procAlive.Store(false)
	resDead := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: true, CheckDNS: false})
	if resDead.Healthy || resDead.FailedReason != "sing-box process not running" {
		t.Fatalf("expected process not running failure, got %+v", resDead)
	}

	// 2. CheckProcess=false, CheckDNS=true: dead -> Healthy (process guard off); alive + dns stuck -> fail
	resSkipProc := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: false, CheckDNS: true})
	if !resSkipProc.Healthy {
		t.Fatalf("expected Healthy=true when process guard off even if process stopped, got %+v", resSkipProc)
	}

	procAlive.Store(true)
	dnsHealthy.Store(false)
	resDNSFail := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: false, CheckDNS: true})
	if resDNSFail.Healthy || resDNSFail.FailedReason != "dns_stuck" {
		t.Fatalf("expected dns_stuck failure when process alive and DNS fails, got %+v", resDNSFail)
	}

	// 3. CheckProcess=false, CheckDNS=false: skips both
	beforeProbes := dnsProbes.Load()
	procAlive.Store(false)
	resBothOff := mon.CheckHealthWithOptions(daemon.MonitorCheckOptions{CheckProcess: false, CheckDNS: false})
	if !resBothOff.Healthy || dnsProbes.Load() != beforeProbes {
		t.Fatalf("expected Healthy=true and no DNS probes when both off, got %+v", resBothOff)
	}
}

func TestWatchdogGuards_ResourceAndLocalDNSAndSyncGates(t *testing.T) {
	hookSrv, getEvents := startWebhookCollector(t)
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "singctl.yaml")
	sbPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(sbPath, []byte(baseSBJSONForDaemon()), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Subs: []config.Subscription{{Name: "main", URL: "https://example.com/sub"}},
		DNS: config.ClientDNSConfig{
			Engine: constantOrDefault("smartdns"),
		},
		Watchdog: config.WatchdogConfig{
			Interval:        180,
			ConfirmWait:     5,
			MaxRestarts:     3,
			SubSyncInterval: 600,
		},
		Notify: config.NotifyConfig{
			Enabled:         true,
			CooldownMinutes: 1,
			DailyLimit:      50,
			Channels: config.NotifyChannelsConfig{
				Webhook: config.GenericWebhookConfig{Enabled: true, URL: hookSrv.URL},
			},
		},
	}
	cfg.SetWatchdogGuard(config.GuardResourceGuard, false)
	cfg.SetWatchdogGuard(config.GuardLocalDNS, false)
	cfg.SetWatchdogGuard(config.GuardRuleSetRefresh, false)
	cfg.SetWatchdogGuard(config.GuardSubSync, false)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	var telCalls atomic.Int32
	var syncDNSLocalCalls atomic.Int32
	mockMgr := servicemgr.NewMock()
	sdBin := filepath.Join(tmpDir, "smartdns")
	if err := os.WriteFile(sdBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	d := daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
		ConfigPath:      cfgPath,
		SkipSignalSetup: true,
		Paths: daemon.Paths{
			PidFile:   filepath.Join(tmpDir, "dm.pid"),
			StateFile: filepath.Join(tmpDir, "dm.state"),
			LogFile:   filepath.Join(tmpDir, "dm.log"),
		},
		PidWriter:  func() error { return nil },
		PidRemover: func() error { return nil },
		NotifyDeps: notify.DispatcherDeps{HTTPClient: hookSrv.Client(), Hostname: "guard-test"},
		TelemetryDeps: &sysinfo.TelemetryDeps{
			IsOpenWrt: func() bool { return true },
			Statfs: func(string) (sysinfo.DiskSpace, error) {
				telCalls.Add(1)
				return sysinfo.DiskSpace{TotalBytes: 100 << 20, UsedBytes: 98 << 20, AvailBytes: 2 << 20, UsedPercent: 98}, nil
			},
			ReadMemInfo: func() (sysinfo.MemInfo, error) {
				return sysinfo.MemInfo{TotalBytes: 256 << 20, AvailableBytes: 16 << 20}, nil
			},
		},
		DNSDeps: &localdns.EngineDeps{
			ConfigPath:        cfgPath,
			SingBoxConfigPath: sbPath,
			SmartDNSBinPath:   sdBin,
			ServiceMgr:        mockMgr,
			SyncSingBoxDNSLocalFunc: func(context.Context, string, string, bool, int) (bool, error) {
				syncDNSLocalCalls.Add(1)
				return true, nil
			},
		},
	})

	lc := d.BuildForegroundLifecycle()
	if err := lc.Start(t.Context()); err != nil {
		t.Fatalf("lc.Start: %v", err)
	}
	defer lc.Close()

	// Disabled resource_guard skips telemetry & emits no notify
	d.CheckHostResourcesOnce()
	if telCalls.Load() != 0 {
		t.Fatalf("expected 0 telemetry calls when resource_guard=false, got %d", telCalls.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if len(getEvents()) != 0 {
		t.Fatalf("expected 0 resource notifications when resource_guard=false, got %+v", getEvents())
	}

	// Disabled local_dns skips EnsureHealthy/fallback sync
	d.GuardLocalDNSOnce(t.Context())
	if syncDNSLocalCalls.Load() != 0 {
		t.Fatalf("expected 0 SyncSingBoxDNSLocal calls when local_dns=false, got %d", syncDNSLocalCalls.Load())
	}

	// Verify helper gates for ruleset_refresh & sub_sync
	if d.ShouldRunRuleSetRefresh(cfg) {
		t.Fatal("expected ShouldRunRuleSetRefresh==false when ruleset_refresh=false")
	}
	if d.ShouldRunSubSync(cfg) {
		t.Fatal("expected ShouldRunSubSync==false when sub_sync=false")
	}

	// Re-enable resource_guard & verify alert triggers
	cfg2 := cfg.Clone()
	cfg2.SetWatchdogGuard(config.GuardResourceGuard, true)
	if err := config.Save(cfgPath, cfg2); err != nil {
		t.Fatal(err)
	}
	_, _ = d.ConfigStore().ReloadIfChanged(true)
	d.CheckHostResourcesOnce()
	if telCalls.Load() == 0 {
		t.Fatal("expected telemetry call once resource_guard re-enabled")
	}
	evs := waitForEvents(t, getEvents, 1)
	if len(evs) == 0 {
		t.Fatal("expected resource alert notification when resource_guard=true")
	}
}

func constantOrDefault(v string) string { return v }

func TestWebUIGuard_EmbeddedSupervisor_RecoveryPanicAndToggle(t *testing.T) {
	t.Run("recovers_from_error_and_panic_and_enforces_rate_limit", func(t *testing.T) {
		tmpDir := t.TempDir()
		paths := daemon.Paths{
			PidFile:         filepath.Join(tmpDir, "dm.pid"),
			StateFile:       filepath.Join(tmpDir, "dm.state"),
			LogFile:         filepath.Join(tmpDir, "dm.log"),
			WebEmbeddedFile: filepath.Join(tmpDir, "web.embedded"),
		}
		cfg := &config.Config{
			Watchdog: config.WatchdogConfig{MaxRestarts: 2},
		}

		var attempts atomic.Int32
		var d *daemon.Daemon
		recoveredCh := make(chan struct{}, 1)

		d = daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
			Paths:             paths,
			SkipSignalSetup:   true,
			WebEmbeddedListen: ":8090",
			PidWriter:         func() error { return daemon.WritePidFileAt(paths.PidFile) },
			PidRemover:        func() error { return daemon.RemovePidFileAt(paths.PidFile) },
			WebUIGuardDeps: &daemon.WebUIGuardDeps{
				EmbeddedRetryBase: 15 * time.Millisecond,
			},
			EmbeddedService: func(ctx context.Context, _ *config.Store) error {
				n := attempts.Add(1)
				switch n {
				case 1:
					panic("boom webui handler")
				case 2:
					d.RecordWebEmbeddedListen("127.0.0.1:18090")
					return errors.New("unexpected listener drop")
				default:
					d.RecordWebEmbeddedListen("127.0.0.1:18090")
					select {
					case recoveredCh <- struct{}{}:
					default:
					}
					<-ctx.Done()
					return nil
				}
			},
		})

		lc := d.BuildForegroundLifecycle()
		if err := lc.Start(t.Context()); err != nil {
			t.Fatalf("lc.Start failed: %v", err)
		}
		defer lc.Close()

		select {
		case <-recoveredCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for embedded WebUI supervisor recovery (attempts=%d)", attempts.Load())
		}

		snap := daemon.NewStateStore(paths).Load()
		if !snap.WebEmbedded {
			t.Fatal("expected WebEmbedded=true after recovery")
		}
		var hasCrash, hasRecovered bool
		for _, ev := range snap.RecentEvents {
			if ev.Action == "WEBUI_CRASH" {
				hasCrash = true
			}
			if ev.Action == "WEBUI_RECOVERED" {
				hasRecovered = true
			}
		}
		if !hasCrash || !hasRecovered {
			t.Fatalf("expected WEBUI_CRASH and WEBUI_RECOVERED events, got %+v", snap.RecentEvents)
		}
	})

	t.Run("stops_restarting_when_webui_guard_disabled", func(t *testing.T) {
		tmpDir := t.TempDir()
		paths := daemon.Paths{
			PidFile:         filepath.Join(tmpDir, "dm.pid"),
			StateFile:       filepath.Join(tmpDir, "dm.state"),
			LogFile:         filepath.Join(tmpDir, "dm.log"),
			WebEmbeddedFile: filepath.Join(tmpDir, "web.embedded"),
		}
		cfg := &config.Config{
			Watchdog: config.WatchdogConfig{MaxRestarts: 3},
		}
		cfg.SetWatchdogGuard(config.GuardWebUIGuard, false)

		var attempts atomic.Int32
		doneCh := make(chan struct{})
		d := daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
			Paths:             paths,
			SkipSignalSetup:   true,
			WebEmbeddedListen: ":8090",
			PidWriter:         func() error { return daemon.WritePidFileAt(paths.PidFile) },
			PidRemover:        func() error { return daemon.RemovePidFileAt(paths.PidFile) },
			WebUIGuardDeps:    &daemon.WebUIGuardDeps{EmbeddedRetryBase: 10 * time.Millisecond},
			EmbeddedService: func(context.Context, *config.Store) error {
				attempts.Add(1)
				close(doneCh)
				return errors.New("listener error")
			},
		})

		lc := d.BuildForegroundLifecycle()
		if err := lc.Start(t.Context()); err != nil {
			t.Fatalf("lc.Start failed: %v", err)
		}
		defer lc.Close()

		<-doneCh
		time.Sleep(80 * time.Millisecond)
		if attempts.Load() != 1 {
			t.Fatalf("expected exactly 1 attempt when webui_guard=false, got %d", attempts.Load())
		}
	})
}

func TestWebUIGuard_StandaloneGuard_TableDriven(t *testing.T) {
	writeWebState := func(t *testing.T, path string, pid int, listen string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"pid":    pid,
			"listen": listen,
		})
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no_state_file_is_noop", func(t *testing.T) {
		tmpDir := t.TempDir()
		var restarts atomic.Int32
		d := daemon.NewDaemonWithOptions(&config.Config{}, daemon.DaemonOptions{
			SkipSignalSetup: true,
			Paths:           daemon.Paths{StateFile: filepath.Join(tmpDir, "dm.state"), LogFile: filepath.Join(tmpDir, "dm.log")},
			WebUIGuardDeps: &daemon.WebUIGuardDeps{
				StateFilePath:     filepath.Join(tmpDir, "missing-web.pid"),
				ConfirmWait:       5 * time.Millisecond,
				RestartStandalone: func(context.Context, daemon.WebStateSnapshot) error { restarts.Add(1); return nil },
			},
		})
		if d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected false (no restart) when web state file absent")
		}
		if restarts.Load() != 0 {
			t.Fatal("must never auto-start WebUI when user intentionally stopped it (state file missing)")
		}
	})

	t.Run("alive_and_http_401_is_healthy", func(t *testing.T) {
		tmpDir := t.TempDir()
		webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer webSrv.Close()
		listen := strings.TrimPrefix(webSrv.URL, "http://")

		statePath := filepath.Join(tmpDir, "web.pid")
		writeWebState(t, statePath, 4242, listen)

		var restarts atomic.Int32
		d := daemon.NewDaemonWithOptions(&config.Config{}, daemon.DaemonOptions{
			SkipSignalSetup: true,
			Paths:           daemon.Paths{StateFile: filepath.Join(tmpDir, "dm.state"), LogFile: filepath.Join(tmpDir, "dm.log")},
			WebUIGuardDeps: &daemon.WebUIGuardDeps{
				StateFilePath:     statePath,
				ConfirmWait:       5 * time.Millisecond,
				ProcessMatches:    func(pid int) bool { return pid == 4242 },
				RestartStandalone: func(context.Context, daemon.WebStateSnapshot) error { restarts.Add(1); return nil },
			},
		})
		if d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected no restart when standalone WebUI responds with HTTP 401")
		}
		if restarts.Load() != 0 {
			t.Fatalf("expected 0 restarts, got %d", restarts.Load())
		}
	})

	t.Run("dead_process_aborts_if_state_removed_during_confirm_wait", func(t *testing.T) {
		tmpDir := t.TempDir()
		statePath := filepath.Join(tmpDir, "web.pid")
		writeWebState(t, statePath, 4242, ":8090")

		var restarts atomic.Int32
		d := daemon.NewDaemonWithOptions(&config.Config{}, daemon.DaemonOptions{
			SkipSignalSetup: true,
			Paths:           daemon.Paths{StateFile: filepath.Join(tmpDir, "dm.state"), LogFile: filepath.Join(tmpDir, "dm.log")},
			WebUIGuardDeps: &daemon.WebUIGuardDeps{
				StateFilePath:     statePath,
				ConfirmWait:       30 * time.Millisecond,
				ProcessMatches:    func(int) bool { return false },
				RestartStandalone: func(context.Context, daemon.WebStateSnapshot) error { restarts.Add(1); return nil },
			},
		})
		go func() {
			time.Sleep(10 * time.Millisecond)
			_ = os.Remove(statePath)
		}()
		if d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected abort when state file removed during confirm wait")
		}
		if restarts.Load() != 0 {
			t.Fatal("expected 0 restarts when state file removed intentionally")
		}
	})

	t.Run("dead_process_restarts_and_respects_hourly_limit_and_guard_switch", func(t *testing.T) {
		tmpDir := t.TempDir()
		statePath := filepath.Join(tmpDir, "web.pid")
		writeWebState(t, statePath, 4242, ":8090")

		cfg := &config.Config{
			Watchdog: config.WatchdogConfig{MaxRestarts: 2},
		}
		var mu sync.Mutex
		var restarted []string
		d := daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
			SkipSignalSetup: true,
			Paths:           daemon.Paths{StateFile: filepath.Join(tmpDir, "dm.state"), LogFile: filepath.Join(tmpDir, "dm.log")},
			WebUIGuardDeps: &daemon.WebUIGuardDeps{
				StateFilePath:  statePath,
				ConfirmWait:    5 * time.Millisecond,
				ProcessMatches: func(int) bool { return false },
				RestartStandalone: func(_ context.Context, st daemon.WebStateSnapshot) error {
					mu.Lock()
					restarted = append(restarted, st.Listen)
					mu.Unlock()
					return nil
				},
			},
		})

		// Disabled guard skips completely
		cfgOff := cfg.Clone()
		cfgOff.SetWatchdogGuard(config.GuardWebUIGuard, false)
		d.ConfigStore().Set(cfgOff)
		if d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected skip when webui_guard=false")
		}

		// Enabled guard restarts up to MaxRestarts=2, blocks 3rd
		cfgOn := cfg.Clone()
		cfgOn.SetWatchdogGuard(config.GuardWebUIGuard, true)
		d.ConfigStore().Set(cfgOn)
		if !d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected 1st restart")
		}
		if !d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected 2nd restart")
		}
		if d.GuardStandaloneWebUIOnce(t.Context()) {
			t.Fatal("expected 3rd restart blocked by MaxRestarts=2")
		}
		if len(restarted) != 2 {
			t.Fatalf("expected 2 restarts, got %v", restarted)
		}
	})

	t.Run("hung_http_probe_triggers_restart", func(t *testing.T) {
		tmpDir := t.TempDir()
		statePath := filepath.Join(tmpDir, "web.pid")
		writeWebState(t, statePath, 4242, ":18090")

		var restarts atomic.Int32
		d := daemon.NewDaemonWithOptions(&config.Config{}, daemon.DaemonOptions{
			SkipSignalSetup: true,
			Paths:           daemon.Paths{StateFile: filepath.Join(tmpDir, "dm.state"), LogFile: filepath.Join(tmpDir, "dm.log")},
			WebUIGuardDeps: &daemon.WebUIGuardDeps{
				StateFilePath:     statePath,
				ConfirmWait:       5 * time.Millisecond,
				ProcessMatches:    func(int) bool { return true },
				ProbeHTTP:         func(context.Context, string) error { return errors.New("timeout") },
				RestartStandalone: func(context.Context, daemon.WebStateSnapshot) error { restarts.Add(1); return nil },
			},
		})
		if !d.GuardStandaloneWebUIOnce(t.Context()) || restarts.Load() != 1 {
			t.Fatalf("expected hung HTTP probe to trigger 1 restart, got %d", restarts.Load())
		}
	})
}
