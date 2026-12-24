// 文件职责：覆盖 SSH 慢速字典扫描、跨节点同源慢扫、单日累计上限、去重、7d 0600 持久化、防误杀、observe/auto_ban 升级封禁与高并发竞态测试。
package sniff_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/sniff"
	"singctl/internal/testkit"
)

type customProbeDetector struct{}

func (customProbeDetector) ID() sniff.ThreatType { return sniff.ThreatType("custom_kex_burst") }
func (customProbeDetector) Evaluate(stats sniff.IPSlowScanStats) (sniff.ThreatSignal, bool) {
	if stats.Events24h >= 2 && stats.IP == "198.51.100.222" {
		return sniff.ThreatSignal{
			IP:         stats.IP,
			ThreatType: sniff.ThreatType("custom_kex_burst"),
			Severity:   "medium",
			Reason:     "custom detector matched",
			Events24h:  stats.Events24h,
		}, true
	}
	return sniff.ThreatSignal{}, false
}

func makeAuthEvent(ts time.Time, ip, user, evType string) sniff.SSHAuthEvent {
	return sniff.SSHAuthEvent{Timestamp: ts, IP: ip, Username: user, EventType: evType}
}

func TestSlowScan_SingleNodeCrossNodeAndDailyCapDetectors(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	t.Run("single_node_distinct_invalid_users", func(t *testing.T) {
		t.Parallel()
		now := base
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{Now: func() time.Time { return now }})

		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-20*time.Hour), "198.51.100.10", "admin", "invalid_user"),
			makeAuthEvent(base.Add(-10*time.Hour), "198.51.100.10", "oracle", "invalid_user"),
		})
		if got := eng.Evaluate(t.Context()); len(got) != 0 {
			t.Fatalf("expected 0 threats for 2 distinct invalid users, got %+v", got)
		}

		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-1*time.Hour), "198.51.100.10", "git", "invalid_user"),
		})
		got := eng.Evaluate(t.Context())
		if len(got) != 1 || got[0].IP != "198.51.100.10" || !slices.Contains(got[0].ThreatTypes, sniff.ThreatSlowScan) || got[0].DistinctInvalidUsers != 3 {
			t.Fatalf("expected slow_scan with 3 distinct users, got %+v", got)
		}
	})

	t.Run("single_node_failure_count_threshold", func(t *testing.T) {
		t.Parallel()
		now := base
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{Now: func() time.Time { return now }})
		var evs []sniff.SSHAuthEvent
		for i := range 9 {
			evs = append(evs, makeAuthEvent(base.Add(-time.Duration(i*15+1)*time.Minute), "198.51.100.11", "root", "preauth_disconnect"))
		}
		eng.IngestEvents("node-a", evs)
		if got := eng.Evaluate(t.Context()); len(got) != 0 {
			t.Fatalf("expected 0 threats for 9 preauth disconnects, got %+v", got)
		}
		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-1*time.Minute), "198.51.100.11", "root", "failed_auth"),
		})
		got := eng.Evaluate(t.Context())
		if len(got) != 1 || !slices.Contains(got[0].ThreatTypes, sniff.ThreatSlowScan) || got[0].Events24h != 10 {
			t.Fatalf("expected slow_scan at 10 failures, got %+v", got)
		}
	})

	t.Run("cross_node_slow_scan", func(t *testing.T) {
		t.Parallel()
		now := base
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{Now: func() time.Time { return now }})
		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-6*time.Hour), "203.0.113.50", "root", "preauth_disconnect"),
			makeAuthEvent(base.Add(-4*time.Hour), "203.0.113.50", "root", "preauth_disconnect"),
		})
		eng.IngestEvents("node-b", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-3*time.Hour), "203.0.113.50", "root", "preauth_disconnect"),
			makeAuthEvent(base.Add(-2*time.Hour), "203.0.113.50", "root", "preauth_disconnect"),
		})
		if got := eng.Evaluate(t.Context()); len(got) != 0 {
			t.Fatalf("expected 0 threats for 4 cross-node hits, got %+v", got)
		}
		eng.IngestEvents("node-b", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-30*time.Minute), "203.0.113.50", "root", "failed_auth"),
		})
		got := eng.Evaluate(t.Context())
		if len(got) != 1 || got[0].ThreatType != sniff.ThreatCrossNodeSlowScan || got[0].NodeCount != 2 || got[0].Severity != "critical" {
			t.Fatalf("expected critical cross_node_slow_scan, got %+v", got)
		}
	})

	t.Run("daily_ssh_cap_default_64_and_custom", func(t *testing.T) {
		t.Parallel()
		now := base
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{Now: func() time.Time { return now }})
		if eng.DailyCap() != 64 {
			t.Fatalf("default daily cap=%d want 64", eng.DailyCap())
		}
		var evs []sniff.SSHAuthEvent
		for i := range 63 {
			evs = append(evs, makeAuthEvent(base.Add(-time.Duration(i+1)*time.Minute), "192.0.2.77", "", "kex_probe"))
		}
		eng.IngestEvents("node-a", evs)
		if got := eng.Evaluate(t.Context()); len(got) != 0 {
			t.Fatalf("63 kex_probe events must not trigger daily_ssh_cap, got %+v", got)
		}
		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-5*time.Second), "192.0.2.77", "", "kex_probe"),
		})
		got := eng.Evaluate(t.Context())
		if len(got) != 1 || !slices.Contains(got[0].ThreatTypes, sniff.ThreatDailySSHCap) || got[0].Events24h != 64 {
			t.Fatalf("64th event must trigger daily_ssh_cap, got %+v", got)
		}

		custom := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			DailySSHCap: 12,
			Now:         func() time.Time { return now },
		})
		if custom.DailyCap() != 12 {
			t.Fatalf("custom daily cap=%d want 12", custom.DailyCap())
		}
		for i := range 11 {
			custom.IngestEvents("node-a", []sniff.SSHAuthEvent{
				makeAuthEvent(base.Add(-time.Duration(i+1)*time.Minute), "192.0.2.88", "", "kex_probe"),
			})
		}
		if len(custom.Evaluate(t.Context())) != 0 {
			t.Fatal("11 events must not trigger custom cap 12")
		}
		custom.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-1*time.Second), "192.0.2.88", "", "kex_probe"),
		})
		if gotCustom := custom.Evaluate(t.Context()); len(gotCustom) != 1 || !slices.Contains(gotCustom[0].ThreatTypes, sniff.ThreatDailySSHCap) {
			t.Fatalf("expected daily_ssh_cap at custom 12, got %+v", gotCustom)
		}
	})

	t.Run("deduplicates_replayed_window_lines", func(t *testing.T) {
		t.Parallel()
		now := base
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{Now: func() time.Time { return now }})
		ev := makeAuthEvent(base.Add(-10*time.Minute), "198.51.100.33", "root", "preauth_disconnect")
		for range 15 {
			eng.IngestEvents("node-a", []sniff.SSHAuthEvent{ev})
		}
		if got := eng.Evaluate(t.Context()); len(got) != 0 {
			t.Fatalf("replayed identical event must deduplicate, got %+v", got)
		}
	})

	t.Run("custom_ocp_detector", func(t *testing.T) {
		t.Parallel()
		now := base
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			Detectors: append(sniff.DefaultThreatDetectors(64), customProbeDetector{}),
			Now:       func() time.Time { return now },
		})
		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(base.Add(-2*time.Minute), "198.51.100.222", "", "kex_probe"),
			makeAuthEvent(base.Add(-1*time.Minute), "198.51.100.222", "", "kex_probe"),
		})
		got := eng.Evaluate(t.Context())
		if len(got) != 1 || got[0].ThreatType != sniff.ThreatType("custom_kex_burst") {
			t.Fatalf("expected custom detector hit, got %+v", got)
		}
	})
}

func TestSlowScan_Persistence7d_AntiLockout_ObserveAndAutoBanEscalation(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "slowscan.json")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	t.Run("retention_7d_0600_and_24h_window", func(t *testing.T) {
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath: stateFile,
			Now:      func() time.Time { return now },
		})
		// 3d ago: should survive 7d persistence but NOT trigger 24h window alone
		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(now.Add(-72*time.Hour), "198.51.100.60", "u1", "invalid_user"),
			makeAuthEvent(now.Add(-71*time.Hour), "198.51.100.60", "u2", "invalid_user"),
			makeAuthEvent(now.Add(-70*time.Hour), "198.51.100.60", "u3", "invalid_user"),
		})
		// 8d ago: should be pruned
		eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(now.Add(-8*24*time.Hour), "198.51.100.61", "u1", "invalid_user"),
		})
		if _, err := eng.RunPatrolOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		testkit.AssertPerm0600(t, stateFile)
		raw, err := os.ReadFile(stateFile)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains([]byte(raw), '6') || string(raw) == "" {
			t.Fatalf("empty state file")
		}
		if got := string(raw); contains(got, "198.51.100.61") || !contains(got, "198.51.100.60") {
			t.Fatalf("expected 3d event kept and 8d event pruned, got:\n%s", got)
		}

		reloaded := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath: stateFile,
			Now:      func() time.Time { return now },
		})
		if got := reloaded.Evaluate(t.Context()); len(got) != 0 {
			t.Fatalf("3d-old events must not trigger 24h detector, got %+v", got)
		}
	})

	t.Run("anti_lockout_skips_protected_ips", func(t *testing.T) {
		var alerted atomic.Int32
		var banned atomic.Int32
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			Mode:         sniff.ModeAutoBan,
			Now:          func() time.Time { return now },
			ProtectedIPs: func() []string { return []string{"198.51.100.99", "203.0.113.0/24"} },
			AntiLockout: func(ip string) error {
				if ip == "192.0.2.200" {
					return errors.New("anti-lockout denied")
				}
				return nil
			},
			OnAlert:  func(context.Context, sniff.ThreatSignal) { alerted.Add(1) },
			Enforcer: func(context.Context, sniff.ThreatSignal, time.Duration) error { banned.Add(1); return nil },
		})
		for _, ip := range []string{"127.0.0.1", "10.0.0.5", "100.64.0.12", "198.51.100.99", "203.0.113.42", "192.0.2.200"} {
			eng.IngestEvents("node-a", []sniff.SSHAuthEvent{
				makeAuthEvent(now.Add(-3*time.Minute), ip, "a", "invalid_user"),
				makeAuthEvent(now.Add(-2*time.Minute), ip, "b", "invalid_user"),
				makeAuthEvent(now.Add(-1*time.Minute), ip, "c", "invalid_user"),
			})
		}
		threats, err := eng.RunPatrolOnce(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(threats) != 0 || alerted.Load() != 0 || banned.Load() != 0 {
			t.Fatalf("protected IPs leaked: threats=%+v alerted=%d banned=%d", threats, alerted.Load(), banned.Load())
		}
	})

	t.Run("observe_default_never_bans_and_auto_ban_escalates_7d_to_30d", func(t *testing.T) {
		var alerts []sniff.ThreatSignal
		var enforcerCalls []time.Duration
		obsPath := filepath.Join(dir, "observe.json")
		obs := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath: obsPath,
			Now:      func() time.Time { return now },
			OnAlert:  func(_ context.Context, s sniff.ThreatSignal) { alerts = append(alerts, s) },
			Enforcer: func(_ context.Context, _ sniff.ThreatSignal, ttl time.Duration) error {
				enforcerCalls = append(enforcerCalls, ttl)
				return nil
			},
		})
		if obs.Mode() != sniff.ModeObserve {
			t.Fatalf("default mode=%q want observe", obs.Mode())
		}
		obs.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(now.Add(-3*time.Minute), "198.51.100.70", "admin", "invalid_user"),
			makeAuthEvent(now.Add(-2*time.Minute), "198.51.100.70", "oracle", "invalid_user"),
			makeAuthEvent(now.Add(-1*time.Minute), "198.51.100.70", "postgres", "invalid_user"),
		})
		if _, err := obs.RunPatrolOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || len(enforcerCalls) != 0 || alerts[0].ActionTaken != "observed" {
			t.Fatalf("observe mode must alert without banning: alerts=%+v enforcer=%v", alerts, enforcerCalls)
		}

		// Auto-ban escalation: 1st offense 7d, enforcer error does NOT advance offense, 2nd offense after reload 30d
		banPath := filepath.Join(dir, "autoban.json")
		failOnce := true
		var gotTTLs []time.Duration
		auto := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath:      banPath,
			Mode:          sniff.ModeAutoBan,
			AlertCooldown: 30 * time.Minute,
			Now:           func() time.Time { return now },
			Enforcer: func(_ context.Context, _ sniff.ThreatSignal, ttl time.Duration) error {
				if failOnce {
					failOnce = false
					return errors.New("temporary ssh error")
				}
				gotTTLs = append(gotTTLs, ttl)
				return nil
			},
		})
		auto.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(now.Add(-3*time.Minute), "198.51.100.80", "a1", "invalid_user"),
			makeAuthEvent(now.Add(-2*time.Minute), "198.51.100.80", "a2", "invalid_user"),
			makeAuthEvent(now.Add(-1*time.Minute), "198.51.100.80", "a3", "invalid_user"),
		})
		if _, err := auto.RunPatrolOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(gotTTLs) != 0 {
			t.Fatalf("expected failed enforcer not recorded, got %v", gotTTLs)
		}
		// Retry succeeds -> 7d first offense
		if _, err := auto.RunPatrolOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(gotTTLs) != 1 || gotTTLs[0] != 7*24*time.Hour {
			t.Fatalf("first offense TTL=%v want 7d", gotTTLs)
		}
		// Immediate re-run within cooldown without new events must not storm
		if _, err := auto.RunPatrolOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(gotTTLs) != 1 {
			t.Fatalf("cooldown must prevent immediate re-ban, got %v", gotTTLs)
		}
		// Advance past cooldown, reload from 0600 file, add new event -> repeat offense 30d
		now = now.Add(2 * time.Hour)
		auto2 := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath:      banPath,
			Mode:          sniff.ModeAutoBan,
			AlertCooldown: 30 * time.Minute,
			Now:           func() time.Time { return now },
			Enforcer: func(_ context.Context, _ sniff.ThreatSignal, ttl time.Duration) error {
				gotTTLs = append(gotTTLs, ttl)
				return nil
			},
		})
		auto2.IngestEvents("node-a", []sniff.SSHAuthEvent{
			makeAuthEvent(now.Add(-1*time.Minute), "198.51.100.80", "a4", "invalid_user"),
		})
		got2, err := auto2.RunPatrolOnce(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(gotTTLs) != 2 || gotTTLs[1] != 30*24*time.Hour || len(got2) != 1 || got2[0].ActionTaken != "banned_30d" {
			t.Fatalf("repeat offense must escalate to 30d: ttls=%v threats=%+v", gotTTLs, got2)
		}
		testkit.AssertPerm0600(t, banPath)
	})

	t.Run("patrol_honors_cancel_harvest_and_local_reader", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var harvested atomic.Bool
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			HarvestFunc: func(context.Context) error { harvested.Store(true); return nil },
		})
		if _, err := eng.RunPatrolOnce(ctx); !errors.Is(err, context.Canceled) || harvested.Load() {
			t.Fatalf("cancelled ctx must abort before harvest: err=%v harvested=%v", err, harvested.Load())
		}

		eng2 := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			Now: func() time.Time { return now },
			LocalAuthReader: func(context.Context) (string, error) {
				return "2026-12-24T11:55:00Z host sshd[1]: Invalid user alpha from 203.0.113.90 port 50001\n" +
					"2026-12-24T11:56:00Z host sshd[2]: Invalid user beta from 203.0.113.90 port 50002\n" +
					"2026-12-24T11:57:00Z host sshd[3]: Invalid user gamma from 203.0.113.90 port 50003\n", nil
			},
		})
		got, err := eng2.RunPatrolOnce(t.Context())
		if err != nil || len(got) != 1 || got[0].IP != "203.0.113.90" {
			t.Fatalf("LocalAuthReader patrol got=%+v err=%v", got, err)
		}
	})

	t.Run("concurrent_race_safety", func(t *testing.T) {
		eng := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath: filepath.Join(dir, "race.json"),
			Now:      func() time.Time { return now },
		})
		var wg sync.WaitGroup
		for g := range 8 {
			id := g
			wg.Go(func() {
				ip := fmt.Sprintf("198.51.100.%d", 100+id)
				for i := range 20 {
					eng.IngestEvents(fmt.Sprintf("n%d", i%3), []sniff.SSHAuthEvent{
						makeAuthEvent(now.Add(-time.Duration(i)*time.Minute), ip, fmt.Sprintf("u%d", i%5), "invalid_user"),
					})
					_ = eng.Evaluate(t.Context())
					var s sniff.Summary
					eng.ApplyToSummary(&s)
				}
				eng.Flush()
			})
		}
		wg.Wait()
	})

	t.Run("tracker_set_slowscan_engine_and_node_scope", func(t *testing.T) {
		tr := sniff.NewTracker(nil, nil, filepath.Join(dir, "custom_tr.json"))
		t.Cleanup(tr.Flush)
		tr.EnableSystemProbe = false
		custom := sniff.NewSlowScanEngine(sniff.SlowScanOptions{
			FilePath:    filepath.Join(dir, "custom_eng.json"),
			DailySSHCap: 20,
			Now:         func() time.Time { return now },
		})
		tr.SetSlowScanEngine(custom)
		if tr.SlowScanEngine() != custom || tr.SnapshotForNode(t.Context(), "node-b", false).DailySSHCap != 20 {
			t.Fatal("SetSlowScanEngine did not wire custom engine")
		}
	})

	t.Run("harvest_script_empty_or_no_entries_fallback", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "scripts", "harvest.sh"))
		if err != nil {
			t.Fatalf("read harvest.sh: %v", err)
		}
		script := string(raw)
		if !contains(script, "-- No entries --") {
			t.Fatalf("harvest.sh must treat '-- No entries --' / empty journalctl output as fallback trigger:\n%s", script)
		}
		// Execute the extracted journalctl fallback branch using POSIX sh with temp stubs.
		binDir := t.TempDir()
		stubJournal := filepath.Join(binDir, "journalctl")
		if err := os.WriteFile(stubJournal, []byte("#!/bin/sh\necho '-- No entries --'\n"), 0700); err != nil {
			t.Fatal(err)
		}
		fakeAuth := filepath.Join(t.TempDir(), "auth.log")
		if err := os.WriteFile(fakeAuth, []byte("2026-12-24T11:55:00Z host sshd[1]: Invalid user alpha from 203.0.113.77 port 50001\n"), 0600); err != nil {
			t.Fatal(err)
		}
		// Run the SSH auth section with /var/log/auth.log substituted to fakeAuth.
		idx := indexOf(script, "echo \"===SINGCTL_SSH_AUTH===\"")
		endIdx := indexOf(script, "echo \"===SINGCTL_SS===\"")
		if idx < 0 || endIdx <= idx {
			t.Fatal("harvest.sh missing SINGCTL_SSH_AUTH section markers")
		}
		sec := script[idx:endIdx]
		sec = strings.ReplaceAll(sec, "/var/log/auth.log", fakeAuth)
		sec = strings.ReplaceAll(sec, "/var/log/secure", filepath.Join(t.TempDir(), "missing"))
		cmd := exec.CommandContext(t.Context(), "sh", "-c", sec)
		cmd.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("harvest fallback sh failed: %v (%s)", err, out)
		}
		if !contains(string(out), "203.0.113.77") {
			t.Fatalf("expected fallback to fakeAuth when journalctl outputs '-- No entries --', got:\n%s", out)
		}
	})
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
