// 文件职责：全面测试 Safe Commit 保险丝状态机、0600 快照与原子回滚、并发安全及 tailscaled OOM 免疫保护。
package safecommit_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/safecommit"
	"singctl/internal/testkit"
)

func makeFakeProcEntry(t *testing.T, procRoot, pid, comm, oomAdj string, adjPerm os.FileMode) string {
	t.Helper()
	pidDir := filepath.Join(procRoot, pid)
	_ = os.MkdirAll(pidDir, 0755)
	_ = os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0644)
	adjPath := filepath.Join(pidDir, "oom_score_adj")
	if oomAdj != "" {
		_ = os.WriteFile(adjPath, []byte(oomAdj), 0644)
		if adjPerm != 0 {
			_ = os.Chmod(adjPath, adjPerm)
		}
	}
	return adjPath
}

func newTestMgr(t *testing.T, opts safecommit.ManagerOptions) *safecommit.Manager {
	t.Helper()
	if opts.StateDir == "" {
		opts.StateDir = filepath.Join(t.TempDir(), "state")
	}
	if opts.ProcRoot == "" {
		opts.ProcRoot = t.TempDir()
	}
	if opts.SpawnWatcher == nil {
		var pid atomic.Int32
		pid.Store(5000)
		opts.SpawnWatcher = func(string) (int, error) { return int(pid.Add(1)), nil }
	}
	if opts.KillWatcher == nil {
		opts.KillWatcher = func(int) error { return nil }
	}
	return safecommit.NewManager(opts)
}

func TestTailscaledOOM_InspectAndProtect(t *testing.T) {
	if runtime.GOOS != "linux" {
		if st := safecommit.InspectTailscaledOOM(""); st.Found || st.Protected {
			t.Fatalf("non-linux empty procRoot: %+v", st)
		}
	}
	if st := safecommit.InspectTailscaledOOM(filepath.Join(t.TempDir(), "missing")); st.Found || st.Protected {
		t.Fatalf("missing procRoot: %+v", st)
	}
	for _, tc := range []struct {
		name        string
		setup       func(string)
		found, prot bool
		pid, score  int
	}{
		{"none", func(r string) { makeFakeProcEntry(t, r, "1", "procd", "0", 0644); makeFakeProcEntry(t, r, "42", "sing-box", "0", 0644); _ = os.WriteFile(filepath.Join(r, "meminfo"), []byte("MemTotal: 524288 kB\n"), 0644) }, false, false, 0, 0},
		{"zero", func(r string) { makeFakeProcEntry(t, r, "100", "dnsmasq", "0", 0644); makeFakeProcEntry(t, r, "512", "tailscaled", "0\n", 0644) }, true, false, 512, 0},
		{"prot", func(r string) { makeFakeProcEntry(t, r, "777", "tailscaled", "-1000\n", 0644) }, true, true, 777, -1000},
		{"pos", func(r string) { makeFakeProcEntry(t, r, "888", "tailscaled", "300", 0644) }, true, false, 888, 300},
		{"no_adj", func(r string) { makeFakeProcEntry(t, r, "999", "tailscaled", "", 0644) }, true, false, 999, 0},
	} {
		root := t.TempDir()
		tc.setup(root)
		got := safecommit.InspectTailscaledOOM(root)
		if got.Found != tc.found || got.PID != tc.pid || got.ScoreAdj != tc.score || got.Protected != tc.prot || got.Message == "" || strings.Contains(got.Message, "-1000") || strings.Contains(got.Message, "oom_score_adj") {
			t.Fatalf("%s: %+v", tc.name, got)
		}
	}

	r1 := t.TempDir()
	adj1 := makeFakeProcEntry(t, r1, "404", "tailscaled", "0\n", 0644)
	if st, err := safecommit.ProtectTailscaledOOM(r1); err != nil || !st.Found || !st.Protected || st.PID != 404 || st.ScoreAdj != -1000 {
		t.Fatalf("protect write: %+v err=%v", st, err)
	}
	if raw, _ := os.ReadFile(adj1); strings.TrimSpace(string(raw)) != "-1000" {
		t.Fatalf("adj=%q", string(raw))
	}
	r2 := t.TempDir()
	makeFakeProcEntry(t, r2, "405", "tailscaled", "-1000\n", 0444)
	if st, err := safecommit.ProtectTailscaledOOM(r2); err != nil || !st.Protected || st.ScoreAdj != -1000 {
		t.Fatalf("idempotent -1000: %+v err=%v", st, err)
	}
	if st, err := safecommit.ProtectTailscaledOOM(t.TempDir()); !errors.Is(err, safecommit.ErrTailscaledNotFound) || st.Found {
		t.Fatalf("missing tailscaled: %+v err=%v", st, err)
	}
	if os.Geteuid() != 0 {
		r4 := t.TempDir()
		makeFakeProcEntry(t, r4, "406", "tailscaled", "100\n", 0444)
		if _, err := safecommit.ProtectTailscaledOOM(r4); err == nil {
			t.Fatal("read-only oom_score_adj must error")
		}
	}
}

func TestManager_ArmValidationAndState(t *testing.T) {
	goodFile := filepath.Join(t.TempDir(), "singctl.yaml")
	testkit.WriteFile0600(t, goodFile, []byte("dns:\n  engine: smartdns\n"))
	for _, tc := range []struct {
		name    string
		req     safecommit.ArmRequest
		wantTTL int
		wantErr error
	}{
		{"zero_default", safecommit.ArmRequest{TTLSec: 0, Reason: "default"}, safecommit.DefaultTTLSec, nil},
		{"min_60", safecommit.ArmRequest{TTLSec: safecommit.MinTTLSec, Reason: "min"}, safecommit.MinTTLSec, nil},
		{"max_600", safecommit.ArmRequest{TTLSec: safecommit.MaxTTLSec, Reason: "max"}, safecommit.MaxTTLSec, nil},
		{"below_min", safecommit.ArmRequest{TTLSec: 59}, 0, safecommit.ErrInvalidTTL},
		{"negative", safecommit.ArmRequest{TTLSec: -10}, 0, safecommit.ErrInvalidTTL},
		{"above_max", safecommit.ArmRequest{TTLSec: 601}, 0, safecommit.ErrInvalidTTL},
		{"traversal", safecommit.ArmRequest{TTLSec: 120, SnapshotFiles: map[string]string{"../escape": goodFile}}, 0, errors.New("invalid")},
		{"relative", safecommit.ArmRequest{TTLSec: 120, SnapshotFiles: map[string]string{"singctl.yaml": "relative/singctl.yaml"}}, 0, errors.New("invalid")},
	} {
		now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
		mgr := newTestMgr(t, safecommit.ManagerOptions{NowFunc: func() time.Time { return now }, SpawnWatcher: func(string) (int, error) { return 4242, nil }})
		st, err := mgr.Arm(t.Context(), tc.req)
		if tc.wantErr != nil {
			if err == nil || (errors.Is(tc.wantErr, safecommit.ErrInvalidTTL) && !errors.Is(err, safecommit.ErrInvalidTTL)) {
				t.Fatalf("%s: st=%+v err=%v", tc.name, st, err)
			}
			continue
		}
		if err != nil || st.TTLSec != tc.wantTTL || st.ArmedAt != now.Unix() || st.DeadlineUnix != now.Unix()+int64(tc.wantTTL) || len(st.Token) != 32 || st.WatcherPID != 4242 {
			t.Fatalf("%s: st=%+v err=%v", tc.name, st, err)
		}
	}

	work := t.TempDir()
	stateDir, procRoot := filepath.Join(work, "state"), filepath.Join(work, "proc")
	makeFakeProcEntry(t, procRoot, "901", "tailscaled", "-1000\n", 0644)
	cfgPath, sbPath := filepath.Join(work, "singctl.yaml"), filepath.Join(work, "config.json")
	testkit.WriteFile0600(t, cfgPath, []byte("gateway:\n  mode: main\n"))
	testkit.WriteFile0600(t, sbPath, []byte(`{"dns":{"disable_cache":true}}`))
	curTime := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	var spawnedTokens []string
	var killedPIDs []int
	nextPID := 5000
	mgr := safecommit.NewManager(safecommit.ManagerOptions{
		StateDir: stateDir, ProcRoot: procRoot, NowFunc: func() time.Time { return curTime },
		SpawnWatcher: func(tok string) (int, error) { spawnedTokens = append(spawnedTokens, tok); nextPID++; return nextPID, nil },
		KillWatcher:  func(pid int) error { killedPIDs = append(killedPIDs, pid); return nil },
	})
	if ok, err := mgr.Confirm(""); err != nil || ok {
		t.Fatalf("inactive Confirm: %v %v", ok, err)
	}
	st1, err := mgr.Arm(t.Context(), safecommit.ArmRequest{
		TTLSec: 180, Reason: "switch firewall", SingBoxWasRunning: true, FirewallWasActive: true, DNSEngine: "smartdns",
		SnapshotFiles: map[string]string{"singctl.yaml": cfgPath, "config.json": sbPath, "smartdns.conf": filepath.Join(work, "missing")},
	})
	if err != nil || len(st1.Snapshots) != 2 || st1.Snapshots["singctl.yaml"] != cfgPath || st1.Snapshots["smartdns.conf"] != "" {
		t.Fatalf("Arm #1: %+v err=%v", st1, err)
	}
	if runtime.GOOS != "windows" {
		if di, err := os.Stat(stateDir); err != nil || di.Mode().Perm() != 0700 {
			t.Fatalf("stateDir perm: %v %v", di, err)
		}
		testkit.AssertPerm0600(t, filepath.Join(stateDir, "state.json"))
	}
	curTime = curTime.Add(30 * time.Second)
	if status := mgr.Status(); !status.Active || status.State.Token != st1.Token || status.RemainingSec != 150 || !status.TailscaleOOM.Protected {
		t.Fatalf("active Status: %+v", status)
	}
	testkit.WriteFile0600(t, cfgPath, []byte("unconfirmed-v2"))
	st2, err := mgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 240, Reason: "renew", SnapshotFiles: map[string]string{"singctl.yaml": cfgPath}})
	if err != nil || st2.Token == st1.Token || !slices.Equal(killedPIDs, []int{st1.WatcherPID}) {
		t.Fatalf("Arm #2: %+v %v %v", st2, killedPIDs, err)
	}
	if ok, err := mgr.Confirm("wrong-token"); !errors.Is(err, safecommit.ErrTokenMismatch) || ok || !mgr.Status().Active {
		t.Fatalf("wrong token: %v %v", ok, err)
	}
	if ok, err := mgr.Confirm(st2.Token); err != nil || !ok || mgr.Status().Active || !slices.Equal(killedPIDs, []int{st1.WatcherPID, st2.WatcherPID}) || len(spawnedTokens) != 2 {
		t.Fatal("valid Confirm failed")
	}

	baseCfg := filepath.Join(t.TempDir(), "network.cfg")
	testkit.WriteFile0600(t, baseCfg, []byte("known-good-v1"))
	tBase := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	baseMgr := newTestMgr(t, safecommit.ManagerOptions{NowFunc: func() time.Time { return tBase }})
	for _, content := range []string{"unconfirmed-v2", "unconfirmed-v3"} {
		_, _ = baseMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 180, Reason: "edit", SnapshotFiles: map[string]string{"uci_network": baseCfg}})
		testkit.WriteFile0600(t, baseCfg, []byte(content))
		tBase = tBase.Add(30 * time.Second)
	}
	if rec, err := baseMgr.Rollback(t.Context(), "timeout"); err != nil || rec == nil {
		t.Fatalf("baseline rollback: %+v %v", rec, err)
	}
	if got, _ := os.ReadFile(baseCfg); string(got) != "known-good-v1" {
		t.Fatalf("got %q want known-good-v1", string(got))
	}

	defMgr := safecommit.NewManager(safecommit.ManagerOptions{StateDir: filepath.Join(t.TempDir(), "def"), ProcRoot: t.TempDir()})
	if defMgr.Status().Active || defMgr.Watch(t.Context(), "") == nil {
		t.Fatal("default manager failed")
	}
	failMgr := newTestMgr(t, safecommit.ManagerOptions{SpawnWatcher: func(string) (int, error) { return 0, errors.New("fork failed") }})
	if _, err := failMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 120}); err == nil || failMgr.Status().Active {
		t.Fatal("SpawnWatcher error should clean state")
	}
}

func TestManager_RollbackAndWatchLifecycle(t *testing.T) {
	work := t.TempDir()
	stateDir, cfgPath, sbPath := filepath.Join(work, "state"), filepath.Join(work, "singctl.yaml"), filepath.Join(work, "config.json")
	origCfg, origSB := "gateway:\n  ipv6_mode: off\n", `{"dns":{"optimistic":false,"disable_cache":true}}`
	testkit.WriteFile0600(t, cfgPath, []byte(origCfg))
	testkit.WriteFile0600(t, sbPath, []byte(origSB))

	var calls []string
	var cbRec *safecommit.RollbackRecord
	now := time.Date(2026, 11, 22, 14, 0, 0, 0, time.UTC)
	mgr := newTestMgr(t, safecommit.ManagerOptions{
		StateDir: stateDir, NowFunc: func() time.Time { return now },
		RollbackOps: safecommit.RollbackOps{
			StopSingBox: func(context.Context) error { calls = append(calls, "stop_sb"); return nil }, StartOrReloadSingBox: func(context.Context) error { calls = append(calls, "reload_sb"); return nil },
			DisableFirewall: func(context.Context) error { calls = append(calls, "disable_fw"); return nil }, ReloadFirewall: func(context.Context) error { calls = append(calls, "reload_fw"); return nil },
			ReloadDNS: func(_ context.Context, e string) error { calls = append(calls, "reload_dns:"+e); return nil }, OnRolledBack: func(r safecommit.RollbackRecord) { cp := r; cbRec = &cp },
		},
	})
	st, _ := mgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 120, SingBoxWasRunning: true, FirewallWasActive: true, DNSEngine: "smartdns", SnapshotFiles: map[string]string{"singctl.yaml": cfgPath, "config.json": sbPath}})
	_ = os.WriteFile(cfgPath, []byte("BROKEN"), 0644)
	_ = os.WriteFile(sbPath, []byte("{}"), 0644)
	now = now.Add(125 * time.Second)
	if rec, err := mgr.Rollback(t.Context(), "timeout"); err != nil || rec == nil || !rec.Success || rec.Token != st.Token || rec.Trigger != "timeout" {
		t.Fatalf("rollback: %+v err=%v", rec, err)
	}
	if gc, _ := os.ReadFile(cfgPath); string(gc) != origCfg {
		t.Fatalf("cfg=%q", string(gc))
	}
	if gs, _ := os.ReadFile(sbPath); string(gs) != origSB {
		t.Fatalf("sb=%q", string(gs))
	}
	if runtime.GOOS != "windows" {
		testkit.AssertPerm0600(t, cfgPath, filepath.Join(stateDir, "last_rollback.json"))
	}
	if strings.Join(calls, ",") != "reload_sb,reload_fw,reload_dns:smartdns" || cbRec == nil || !cbRec.Success || mgr.Status().Active || mgr.Status().LastRollback == nil {
		t.Fatalf("ops/status mismatch: calls=%v cb=%+v", calls, cbRec)
	}
	if rec2, err := mgr.Rollback(t.Context(), "manual"); err != nil || rec2 != nil || len(calls) != 3 {
		t.Fatalf("idempotency failed: %+v %v", rec2, err)
	}

	for _, tc := range []struct {
		key, orig         string
		wantNet, wantWifi bool
	}{
		{"uci_network", "config interface 'lan'\n\toption ipaddr '192.168.29.1'\n", true, false},
		{"uci_wireless", "config wifi-device 'MT7981_1_1'\n\toption channel '1'\n", false, true},
	} {
		cfg := filepath.Join(t.TempDir(), tc.key)
		testkit.WriteFile0600(t, cfg, []byte(tc.orig))
		var gotNet, gotWifi bool
		uMgr := newTestMgr(t, safecommit.ManagerOptions{RollbackOps: safecommit.RollbackOps{
			ReloadOpenWrtNetwork: func(context.Context) error { gotNet = true; return nil }, ReloadOpenWrtWireless: func(context.Context) error { gotWifi = true; return nil },
		}})
		_, _ = uMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 120, SnapshotFiles: map[string]string{tc.key: cfg}})
		testkit.WriteFile0600(t, cfg, []byte("broken"))
		if rec, err := uMgr.Rollback(t.Context(), "timeout"); err != nil || rec == nil || !rec.Success || gotNet != tc.wantNet || gotWifi != tc.wantWifi {
			t.Fatalf("%s: %+v %v %v %v", tc.key, rec, gotNet, gotWifi, err)
		}
		if g, _ := os.ReadFile(cfg); string(g) != tc.orig {
			t.Fatalf("%s not restored", tc.key)
		}
	}

	var pCalls []string
	var cbFailed bool
	pMgr := newTestMgr(t, safecommit.ManagerOptions{RollbackOps: safecommit.RollbackOps{
		StopSingBox:     func(context.Context) error { pCalls = append(pCalls, "stop_sb"); return errors.New("stop failed") },
		DisableFirewall: func(context.Context) error { pCalls = append(pCalls, "disable_fw"); return nil },
		OnRolledBack:    func(r safecommit.RollbackRecord) { cbFailed = !r.Success && strings.Contains(r.Error, "stop failed") },
	}})
	_, _ = pMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 60})
	if rec, err := pMgr.Rollback(t.Context(), "manual"); err == nil || rec == nil || rec.Success || strings.Join(pCalls, ",") != "stop_sb,disable_fw" || !cbFailed {
		t.Fatalf("partial err: %+v %v %v %v", rec, err, pCalls, cbFailed)
	}

	for _, mode := range []string{"deadline", "confirm", "supersede_and_cancel"} {
		var nowUnix atomic.Int64
		nowUnix.Store(1_700_000_000)
		var rb atomic.Int32
		wMgr := newTestMgr(t, safecommit.ManagerOptions{WatchInterval: 10 * time.Millisecond, NowFunc: func() time.Time { return time.Unix(nowUnix.Load(), 0) }, RollbackOps: safecommit.RollbackOps{StopSingBox: func(context.Context) error { rb.Add(1); return nil }}})
		stW, _ := wMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 60})
		done := make(chan error, 1)
		go func() { done <- wMgr.Watch(t.Context(), stW.Token) }()
		time.Sleep(25 * time.Millisecond)
		if mode == "supersede_and_cancel" {
			stW2, _ := wMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 120})
			if err := <-done; err != nil || rb.Load() != 0 {
				t.Fatalf("supersede: %v %d", err, rb.Load())
			}
			cCtx, cancel := context.WithCancel(t.Context())
			done2 := make(chan error, 1)
			go func() { done2 <- wMgr.Watch(cCtx, stW2.Token) }()
			time.Sleep(20 * time.Millisecond)
			cancel()
			if err := <-done2; !errors.Is(err, context.Canceled) {
				t.Fatalf("cancel: %v", err)
			}
			continue
		}
		if mode == "deadline" {
			nowUnix.Add(65)
		} else if ok, err := wMgr.Confirm(stW.Token); err != nil || !ok {
			t.Fatalf("confirm: %v %v", ok, err)
		}
		want := int32(0)
		if mode == "deadline" {
			want = 1
		}
		if err := <-done; err != nil || rb.Load() != want {
			t.Fatalf("watch %s: %v %d", mode, err, rb.Load())
		}
	}

	var rbOps, cWins, rWins atomic.Int32
	raceMgr := newTestMgr(t, safecommit.ManagerOptions{RollbackOps: safecommit.RollbackOps{StopSingBox: func(context.Context) error { rbOps.Add(1); return nil }}})
	stR, _ := raceMgr.Arm(t.Context(), safecommit.ArmRequest{TTLSec: 120})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { if ok, err := raceMgr.Confirm(stR.Token); err == nil && ok { cWins.Add(1) } })
		wg.Go(func() { if rec, err := raceMgr.Rollback(t.Context(), "race"); err == nil && rec != nil { rWins.Add(1) } })
		wg.Go(func() { _ = raceMgr.Status() })
	}
	wg.Wait()
	if cWins.Load()+rWins.Load() != 1 || rbOps.Load() != rWins.Load() {
		t.Fatalf("race: c=%d r=%d ops=%d", cWins.Load(), rWins.Load(), rbOps.Load())
	}
}
