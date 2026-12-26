// 文件职责：覆盖 sniff 封禁防自锁与注入校验、nft 批处理与自举、日志解析/OCP 规则、缓存失效及 Fuzz 安全测试。
package sniff_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/sniff"
	"singctl/internal/testkit"
)

type fakeBanLimiter struct {
	mu       sync.Mutex
	rev      atomic.Uint64
	attempts map[string]sniff.LimiterAttempt
}

func (f *fakeBanLimiter) Revision() uint64 { return f.rev.Load() }
func (f *fakeBanLimiter) ListAllAttempts() []sniff.LimiterAttempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sniff.LimiterAttempt, 0, len(f.attempts))
	for _, v := range f.attempts {
		out = append(out, v)
	}
	return out
}
func (f *fakeBanLimiter) BanManual(ip string, _ time.Duration, _ ...string) {
	f.mu.Lock()
	f.attempts[ip] = sniff.LimiterAttempt{IP: ip, FailCount: 3, LastFail: time.Now(), Banned: true, Source: sniff.BanSourceManualSniff}
	f.rev.Add(1)
	f.mu.Unlock()
}
func (f *fakeBanLimiter) Unban(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ip == "all" {
		clear(f.attempts)
	} else {
		delete(f.attempts, ip)
	}
	f.rev.Add(1)
	return true
}
func (f *fakeBanLimiter) recordLoginFail(ip string) {
	f.mu.Lock()
	f.attempts[ip] = sniff.LimiterAttempt{IP: ip, FailCount: 2, LastFail: time.Now(), Source: "login_fail"}
	f.rev.Add(1)
	f.mu.Unlock()
}

func TestSniffEnforcer_And_NFTBatch(t *testing.T) {
	protected := map[string]struct{}{"198.51.100.10": {}, "203.0.113.25": {}}
	for _, raw := range []string{"", "   ", "198.51.100.1;rm -rf /", "$(whoami)", "198.51.100.999", "127.0.0.1", "192.168.1.5", "100.64.0.5", "198.51.100.10", "203.0.113.0/24", "198.51.0.0/8", "2001:db8::/16", "192.168.1.0/24"} {
		if _, err := sniff.ValidateBlockTarget(raw, protected, true); err == nil {
			t.Errorf("ValidateBlockTarget(%q) should fail", raw)
		}
	}
	if s, err := sniff.ValidateBlockTarget(" 198.51.100.55 ", protected, true); err != nil || s.IsCIDR || !s.IsIPv4 || s.Canonical != "198.51.100.55" {
		t.Fatalf("IPv4 spec: %+v err=%v", s, err)
	}
	if s, err := sniff.ValidateBlockTarget("[2001:db8::1]", protected, true); err != nil || s.IsCIDR || s.IsIPv4 || s.Canonical != "2001:db8::1" {
		t.Fatalf("IPv6 spec: %+v err=%v", s, err)
	}
	if s, err := sniff.ValidateBlockTarget("203.0.114.99/24", protected, true); err != nil || !s.IsCIDR || !s.IsIPv4 || s.Canonical != "203.0.114.0/24" || s.ParsedNet == nil {
		t.Fatalf("CIDR spec: %+v err=%v", s, err)
	}
	if _, err := sniff.ValidateBlockTarget("192.168.1.5;id", protected, false); err == nil {
		t.Fatal("unblock must reject injection")
	}
	if s, err := sniff.ValidateBlockTarget("198.51.100.10", protected, false); err != nil || s.Canonical != "198.51.100.10" {
		t.Fatalf("unblock valid: %+v err=%v", s, err)
	}

	batch, err := sniff.BuildNFTBlockBatchScript([]sniff.NFTBlockOp{
		{Action: sniff.NFTActionBlockIP, Target: "203.0.113.10", IsIPv4: true, Timeout: 7 * 24 * time.Hour},
		{Action: sniff.NFTActionBlockIP, Target: "2001:db8::99", Timeout: 7 * 24 * time.Hour},
		{Action: sniff.NFTActionBlockCIDR, Target: "198.51.100.0/24", IsIPv4: true},
		{Action: sniff.NFTActionUnblock, Target: "192.0.2.55", IsIPv4: true},
		{Action: sniff.NFTActionUnblockCIDR, Target: "203.0.113.0/24", IsIPv4: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"add element inet security blocklist_ip4 { 203.0.113.10 timeout 604800s }", "add element inet security blocklist_ip6 { 2001:db8::99 timeout 604800s }", "add element inet security blocklist_ip4_forever { 198.51.100.0/24 }", "delete element inet security blocklist_ip4 { 192.0.2.55 }", "delete element inet security blocklist_ip4_forever { 203.0.113.0/24 }"} {
		if !strings.Contains(batch, want) {
			t.Fatalf("batch missing %q:\n%s", want, batch)
		}
	}
	flush, err := sniff.BuildNFTBlockBatchScript([]sniff.NFTBlockOp{{Action: sniff.NFTActionFlushAll}})
	if err != nil || !strings.Contains(flush, "flush set inet security blocklist_ip4") || !strings.Contains(flush, "flush set inet security blocklist_ip6") || !strings.Contains(flush, "flush set inet security ssh_rate_v4") || strings.Contains(flush, "blocklist_ip4_forever") {
		t.Fatalf("flush batch: %q err=%v", flush, err)
	}
	for _, bad := range []string{"", "203.0.113.1; flush ruleset", "203.0.113.1\ndrop", "not-an-ip"} {
		if _, err := sniff.BuildNFTBlockBatchScript([]sniff.NFTBlockOp{{Action: sniff.NFTActionBlockIP, Target: bad, IsIPv4: true}}); err == nil {
			t.Errorf("batch should reject %q", bad)
		}
	}

	t.Run("enforcer_remote_and_0600", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		sniffPath := filepath.Join(t.TempDir(), "sniff.json")
		tr := sniff.NewTracker(nil, &fakeBanLimiter{attempts: map[string]sniff.LimiterAttempt{}}, sniffPath)
		tr.EnableSystemProbe = false
		var remoteCalls atomic.Int32
		tr.SetRemoteProvider(&sniff.RemoteProvider{
			ListTargets: func() ([]sniff.RemoteTarget, error) {
				return []sniff.RemoteTarget{{ID: "sg1", Name: "SG", Host: "192.0.2.50", Enabled: true, Online: true}}, nil
			},
			Revision: func() uint64 { return 1 },
			Exec: func(_ context.Context, _ sniff.RemoteTarget, script string) (string, int, error) {
				if strings.Contains(script, "203.0.114.88") {
					remoteCalls.Add(1)
				}
				return "", 5, nil
			},
		})
		if _, _, err := tr.BlockTargetForNode(t.Context(), "192.0.2.50", "all", "198.51.100.10"); err == nil {
			t.Fatal("anti-lockout failed for cluster host")
		}
		if canon, n, err := tr.BlockTargetForNode(t.Context(), "203.0.114.88", "all", "198.51.100.10"); err != nil || canon != "203.0.114.88" || n != 2 || remoteCalls.Load() != 1 {
			t.Fatalf("BlockTargetForNode: %q %d %d err=%v", canon, n, remoteCalls.Load(), err)
		}
		testkit.AssertPerm0600(t, sniffPath)
		if canon, n, err := tr.UnblockTargetForNode(t.Context(), "203.0.114.88", "all"); err != nil || canon != "203.0.114.88" || n != 2 {
			t.Fatalf("UnblockTargetForNode: %q %d err=%v", canon, n, err)
		}
	})

	if s := sniff.BuildRemoteNFTBlockScript("203.0.113.88", false, true); !strings.Contains(s, "nft list table inet security") || !strings.Contains(s, "modprobe nf_tables") || !strings.Contains(s, "blocklist_ip4") || !strings.Contains(s, "203.0.113.88") {
		t.Fatalf("remote block script:\n%s", s)
	}
	if !strings.Contains(sniff.BuildRemoteNFTUnblockScript("203.0.113.0/24", true, true), "203.0.113.0/24") || sniff.BuildRemoteNFTFlushScript() == "" {
		t.Fatal("remote unblock/flush script mismatch")
	}

	binDir := t.TempDir()
	stateFile, logFile := filepath.Join(binDir, "loaded"), filepath.Join(binDir, "nft.log")
	_ = os.WriteFile(filepath.Join(binDir, "nft"), []byte(fmt.Sprintf(`#!/bin/sh
echo "$@" >> %q
if [ "$1" = "list" ]; then
  [ -f %q ] && exit 0 || exit 1
fi
if [ "$1" = "-f" ]; then
  [ "$2" = "-" ] && cat >> %q
  touch %q
  exit 0
fi
if [ "$1" = "add" ]; then
  [ -f %q ] && exit 0 || exit 1
fi
exit 0
`, logFile, stateFile, logFile, stateFile, stateFile)), 0755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	if err := sniff.ApplyNFTBlockIP("203.0.113.77", true); err != nil {
		t.Fatalf("ApplyNFTBlockIP bootstrap: %v", err)
	}
	calls, _ := os.ReadFile(logFile)
	if !strings.Contains(string(calls), "list table inet security") || !strings.Contains(string(calls), "-f") || !strings.Contains(string(calls), "add element inet security blocklist_ip4") {
		t.Fatalf("nft sequence:\n%s", string(calls))
	}
}

func TestSniffParsersAndTrackerCache(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"198.51.100.42:54321", "198.51.100.42"}, {"[::ffff:198.51.100.42]:54321", "198.51.100.42"}, {"::ffff:198.51.100.42:54321", "198.51.100.42"},
		{"[::FFFF:203.0.113.9]:443", "203.0.113.9"}, {"::FFFF:203.0.113.9:443", "203.0.113.9"}, {"198.51.100.42%eth0:54321", "198.51.100.42"},
		{"[2001:db8::1%eth0]:54321", "2001:db8::1"}, {"not-an-ip:443", ""}, {"", ""},
	} {
		if got := sniff.NormalizeIPString(tc.raw); got != tc.want {
			t.Errorf("NormalizeIPString(%q)=%q want %q", tc.raw, got, tc.want)
		}
	}
	if sniff.MatchScannerTag("162.142.125.12", "") != "Censys 测绘" || sniff.MatchScannerTag("198.51.100.1", "Shodan.io LLC") != "Shodan 扫描" {
		t.Fatal("MatchScannerTag mismatch")
	}

	rawSS := "State Recv-Q Send-Q Local:Port Peer:Port\nLISTEN 0 128 0.0.0.0:443 0.0.0.0:*\nSYN-RECV 0 0 192.0.2.1:443 198.51.100.11:40100\nESTAB 0 0 192.0.2.1:443 198.51.100.12:40101\nTIME-WAIT 0 0 192.0.2.1:2222 198.51.100.13:40102\nESTAB 0 0 192.0.2.1:2222 198.51.100.14:40103\nTIME-WAIT 0 0 192.0.2.1:80 198.51.100.15:40104\nTIME-WAIT 0 0 192.0.2.1:9445 198.51.100.15:40105\nSYN-RECV 0 0 192.0.2.1:80 127.0.0.1:40106\nSYN-RECV 0 0 192.0.2.1:8443 203.0.113.55:40107\n"
	byIP := map[string]sniff.SSProbeItem{}
	for _, it := range sniff.ParseSSExternalProbes(rawSS) {
		byIP[it.IP] = it
	}
	if len(byIP) != 4 || byIP["198.51.100.11"].Vector != "TLS/443 握手探测" || byIP["198.51.100.12"].Vector != "TLS/443 伪装回落嗅探" || byIP["198.51.100.13"].Status != "observing" || byIP["198.51.100.15"].Hits != 2 {
		t.Fatalf("ParseSSExternalProbes: %+v", byIP)
	}
	ext := sniff.ParseSSExternalProbesWithRules(rawSS, append(sniff.DefaultSSPortProbeRules(), sniff.SSPortProbeRule{Port: 8443, OnlyStates: []string{"SYN-RECV"}, Vector: "自定义蜜罐端口探测", Status: "observing"}))
	if !strings.Contains(fmt.Sprintf("%+v", ext), "自定义蜜罐端口探测") {
		t.Fatalf("OCP ss rule missed: %+v", ext)
	}

	if sniff.ParseNFTDuration("-5m") != 0 || sniff.ParseNFTDuration("99999d") != 3650*24*time.Hour || sniff.ParseNFTDuration("2d3h") != 51*time.Hour {
		t.Fatal("ParseNFTDuration failed")
	}
	entries := sniff.ParseNFTSetEntries("table inet security {\nset blocklist_ip4 {\ntype ipv4_addr\nelements = { 198.51.100.20 timeout 7d expires 6d23h, 198.51.100.20 timeout 7d expires 6d22h, 198.51.100.0/24 timeout 7d expires 6d23h, 203.0.113.99 timeout 7d expires 1d }\n}\n}", time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC))
	if len(entries) != 1 || entries[0].IP != "198.51.100.20" || entries[0].ObservedAt.IsZero() {
		t.Fatalf("ParseNFTSetEntries: %+v", entries)
	}
	if sniff.ParseLogLineTimestamp("Dec 31 23:59:50 host kernel: [NFT] DROP", time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)).Year() != 2025 {
		t.Fatal("year rollover failed")
	}
	logFile := filepath.Join(t.TempDir(), "kern.log")
	l1 := "2026-05-01T10:00:00Z host kernel: [NFT] DROP IN=eth0 SRC=198.51.100.123 DST=203.0.113.1 PROTO=TCP DPT=23\n"
	l2 := "2026-05-01T10:00:01Z host kernel: [NFT] DROP IN=eth0 SRC=203.0.113.88 DST=203.0.113.1 PROTO=TCP DPT=3389\n"
	testkit.WriteFile0600(t, logFile, []byte(l1+l2))
	if tail, err := sniff.ReadTailBytes(logFile, int64(len(l1)+len(l2))-int64(strings.Index(l1, "198.51.100.123")+1)); err != nil || strings.Contains(string(tail), "98.51.100.123") || !strings.Contains(string(tail), "203.0.113.88") {
		t.Fatalf("ReadTailBytes: %q err=%v", string(tail), err)
	}

	lim := &fakeBanLimiter{attempts: map[string]sniff.LimiterAttempt{}}
	var fleetRev atomic.Uint64
	fleetRev.Store(1)
	var mu sync.Mutex
	var targets []sniff.RemoteTarget
	tr := sniff.NewTracker(nil, lim, filepath.Join(t.TempDir(), "sniff.json"))
	tr.EnableSystemProbe = false
	tr.SetRemoteProvider(&sniff.RemoteProvider{
		ListTargets: func() ([]sniff.RemoteTarget, error) { mu.Lock(); defer mu.Unlock(); return append([]sniff.RemoteTarget(nil), targets...), nil },
		Revision:    func() uint64 { return fleetRev.Load() },
		Exec:        func(context.Context, sniff.RemoteTarget, string) (string, int, error) { return "", 1, nil },
	})
	for i := range 60 {
		tr.Observe("198.51.100."+[]string{"10", "11", "12", "13", "14", "15"}[i%6], "TLS/443 伪装回落嗅探", "masqueraded", 1)
	}
	if s1 := tr.Snapshot(t.Context()); s1.TotalSniffIPs != 6 {
		t.Fatalf("TotalSniffIPs=%d want 6", s1.TotalSniffIPs)
	}
	rb := tr.SnapshotRebuilds()
	for range 5 {
		_ = tr.Snapshot(t.Context())
	}
	if tr.SnapshotRebuilds() != rb {
		t.Fatal("cached Snapshot caused rebuilds")
	}
	lim.recordLoginFail("203.0.113.105")
	if s := tr.Snapshot(t.Context()); s.TotalSniffIPs != 7 {
		t.Fatalf("limiter invalidation: %d", s.TotalSniffIPs)
	}
	mu.Lock()
	targets = append(targets, sniff.RemoteTarget{ID: "tokyo-1", Name: "Tokyo", Host: "203.0.113.150", Enabled: true, Online: true})
	fleetRev.Add(1)
	mu.Unlock()
	if s := tr.Snapshot(t.Context()); !strings.Contains(fmt.Sprintf("%+v", s.Nodes), "tokyo-1") {
		t.Fatalf("fleet invalidation missed tokyo-1: %+v", s.Nodes)
	}
}

func FuzzSniffParsers(f *testing.F) {
	f.Add("elements = { 198.51.100.5 timeout 7d expires 6d23h59m, 198.51.100.0/24 }")
	f.Add("2026-05-01 12:30:45,123 fail2ban.actions [123]: NOTICE [sshd] Ban 203.0.113.45")
	f.Add("SYN-RECV 0 0 [::ffff:203.0.113.1]:443 ::ffff:198.51.100.77:51234")
	f.Add("Mar  7 03:15:22 vps kernel: [NFT] SRC=198.51.100.9 DST=203.0.113.1 DPT=445")
	f.Add("   `- Banned IP list:\t198.51.100.11 2001:db8::2 invalid_tok")

	refNow := time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, raw string) {
		_ = sniff.NormalizeIPString(raw)
		_ = sniff.ComputeSubnetCIDR(raw)
		_ = sniff.MatchScannerTag(raw, raw)
		_ = sniff.ParseNFTDuration(raw)
		_ = sniff.ParseNFTSetEntries(raw, refNow)
		_ = sniff.ParseFail2banLogTimestamps(raw, refNow)
		_ = sniff.ParseFail2banBannedIPs(raw)
		_ = sniff.ParseSSExternalProbes(raw)
		_ = sniff.ParseLogLineTimestamp(raw, refNow)
		_ = sniff.ParseSSHAuthEvents(raw, refNow)
	})
}

func TestHarvestScriptAndSSHAuthDailyLimitParsers(t *testing.T) {
	t.Parallel()

	rawScript, err := os.ReadFile(filepath.Join("..", "scripts", "harvest.sh"))
	testkit.AssertNoErr(t, err)
	script := string(rawScript)
	for _, want := range []string{
		"===SINGCTL_SSH_AUTH===",
		`journalctl -u ssh -u sshd --since "-1 hour" -n 500 -o short-iso --no-pager`,
		"/var/log/auth.log",
		"/var/log/secure",
		"blocklist_ip6",
		"journalctl -u fail2ban",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("harvest.sh missing %q", want)
		}
	}

	refNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	authLog := strings.Join([]string{
		"2026-12-24T11:10:00+00:00 node1 sshd[101]: Invalid user oracle from 198.51.100.12 port 54321",
		"2026-12-24T11:11:00+00:00 node1 sshd[102]: Failed password for invalid user deploy from 198.51.100.12 port 54322 ssh2",
		"2026-12-24T11:12:00+00:00 node1 sshd[103]: Connection closed by invalid user git 198.51.100.12 port 54323 [preauth]",
		"2026-12-24T11:13:00+00:00 node1 sshd[104]: Connection closed by authenticating user root 203.0.113.45 port 40001 [preauth]",
		"2026-12-24T11:14:00+00:00 node1 sshd[105]: Did not receive identification string from 2001:db8::99 port 40002",
		"2026-12-24T11:15:00+00:00 node1 sshd[106]: kex_exchange_identification: banner line contains invalid characters connection from ::ffff:192.0.2.80 port 40003",
		"2026-12-24T11:16:00+00:00 node1 sshd[107]: Unable to negotiate with 192.0.2.81 port 40004: no matching key exchange",
		"2026-12-24T11:17:00+00:00 node1 sshd[108]: Invalid user test from 100.64.0.10 port 40005",
		"2026-12-24T11:18:00+00:00 node1 sshd[109]: Accepted publickey for root from 198.51.100.200 port 40006 ssh2",
	}, "\n")
	evs := sniff.ParseSSHAuthEvents(authLog, refNow)
	if len(evs) != 7 {
		t.Fatalf("ParseSSHAuthEvents len=%d want 7: %+v", len(evs), evs)
	}
	if evs[0].IP != "198.51.100.12" || evs[0].Username != "oracle" || evs[0].EventType != "invalid_user" {
		t.Fatalf("evs[0]=%+v", evs[0])
	}
	if evs[1].Username != "deploy" || evs[1].EventType != "invalid_user" {
		t.Fatalf("evs[1]=%+v", evs[1])
	}
	if evs[2].Username != "git" || evs[2].EventType != "invalid_user" {
		t.Fatalf("evs[2]=%+v", evs[2])
	}
	if evs[3].IP != "203.0.113.45" || evs[3].Username != "root" || evs[3].EventType != "preauth_disconnect" {
		t.Fatalf("evs[3]=%+v", evs[3])
	}
	if evs[4].IP != "2001:db8::99" || evs[4].EventType != "kex_probe" {
		t.Fatalf("evs[4]=%+v", evs[4])
	}
	if evs[5].IP != "192.0.2.80" || evs[5].EventType != "kex_probe" {
		t.Fatalf("evs[5]=%+v", evs[5])
	}

	// Multi-set NFT output (blocklist_ip4 + blocklist_ip6)
	multiNFT := "table inet security {\n set blocklist_ip4 {\n  elements = { 198.51.100.20 timeout 7d expires 6d23h }\n }\n}\ntable inet security {\n set blocklist_ip6 {\n  elements = { 2001:db8::42 timeout 7d expires 6d23h }\n }\n}\n"
	nftEntries := sniff.ParseNFTSetEntries(multiNFT, refNow)
	if len(nftEntries) != 2 || nftEntries[0].IP != "198.51.100.20" || nftEntries[1].IP != "2001:db8::42" {
		t.Fatalf("multiNFT entries=%+v", nftEntries)
	}

	// journalctl -u fail2ban -o short-iso timestamp
	f2bISO := "2026-12-24T11:30:00+00:00 node1 fail2ban.actions[99]: NOTICE [sshd] Ban 203.0.113.77\n"
	f2bMap := sniff.ParseFail2banLogTimestamps(f2bISO, refNow)
	if f2bMap["203.0.113.77"].Hits != 1 {
		t.Fatalf("journalctl fail2ban timestamp parse failed: %+v", f2bMap)
	}

	// Remote ingest with SSH DailyLimit IPv4/IPv6 + ===SINGCTL_SSH_AUTH=== feeding SlowScanEngine
	tr := sniff.NewTracker(nil, nil, filepath.Join(t.TempDir(), "sniff.json"))
	t.Cleanup(tr.Flush)
	tr.EnableSystemProbe = false
	now := time.Now().UTC()
	ts1 := now.Add(-3 * time.Minute).Format(time.RFC3339)
	ts2 := now.Add(-2 * time.Minute).Format(time.RFC3339)
	ts3 := now.Add(-1 * time.Minute).Format(time.RFC3339)
	remoteOut := strings.Join([]string{
		"===SINGCTL_KERN===",
		ts1 + " node1 kernel: [NFT] SSH DailyLimit IPv4: IN=eth0 SRC=198.51.100.64 DST=192.0.2.1 PROTO=TCP DPT=2222",
		ts2 + " node1 kernel: [NFT] SSH DailyLimit IPv6: IN=eth0 SRC=2001:db8::64 DST=2001:db8::1 PROTO=TCP DPT=2222",
		"===SINGCTL_SSH_AUTH===",
		ts1 + " node1 sshd[1]: Invalid user u1 from 203.0.113.88 port 51001",
		ts2 + " node1 sshd[2]: Invalid user u2 from 203.0.113.88 port 51002",
		ts3 + " node1 sshd[3]: Invalid user u3 from 203.0.113.88 port 51003",
	}, "\n")
	tr.IngestRemoteSniffOutput("sg1", "SG1", remoteOut)
	snap := tr.SnapshotForNode(t.Context(), "all", false)
	var sawDailyV4, sawDailyV6 bool
	for _, it := range snap.TopIPs {
		if it.IP == "198.51.100.64" && strings.Contains(it.Vector, "DailyLimit") || (it.IP == "198.51.100.64" && strings.Contains(it.Vector, "单日")) {
			sawDailyV4 = true
		}
		if it.IP == "2001:db8::64" && (strings.Contains(it.Vector, "DailyLimit") || strings.Contains(it.Vector, "单日")) {
			sawDailyV6 = true
		}
	}
	if !sawDailyV4 || !sawDailyV6 {
		t.Fatalf("expected SSH DailyLimit IPv4/IPv6 vectors in TopIPs: %+v", snap.TopIPs)
	}
	if len(snap.Threats) != 1 || snap.Threats[0].IP != "203.0.113.88" || snap.Threats[0].DistinctInvalidUsers != 3 {
		t.Fatalf("expected slow-scan threat surfaced in Summary: %+v", snap.Threats)
	}
}

func TestHarvestTimeoutAndMinInterval(t *testing.T) {
	var calls atomic.Int32
	tr := sniff.NewTracker(nil, nil, filepath.Join(t.TempDir(), "sniff_timing.json"))
	t.Cleanup(tr.Flush)
	tr.EnableSystemProbe = true
	tr.SetRemoteProvider(&sniff.RemoteProvider{
		ListTargets: func() ([]sniff.RemoteTarget, error) {
			return []sniff.RemoteTarget{{ID: "slow-1", Name: "Slow", Host: "198.51.100.250", Enabled: true, Online: true}}, nil
		},
		Revision: func() uint64 { return 1 },
		Exec: func(ctx context.Context, _ sniff.RemoteTarget, _ string) (string, int, error) {
			n := calls.Add(1)
			if n == 1 {
				select {
				case <-time.After(3800 * time.Millisecond):
					ts := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
					return "===SINGCTL_KERN===\n" + ts + " slow kernel: [NFT] SSH DailyLimit IPv4: IN=eth0 SRC=198.51.100.65 DST=192.0.2.1 PROTO=TCP DPT=2222\n", 3800, nil
				case <-ctx.Done():
					return "", 0, ctx.Err()
				}
			}
			return "", 1, nil
		},
	})
	snap1 := tr.SnapshotForNode(t.Context(), "slow-1", true)
	if len(snap1.TopIPs) != 1 || snap1.TopIPs[0].IP != "198.51.100.65" {
		t.Fatalf("expected 3.8s remote harvest to succeed with 10s timeout, got %+v", snap1)
	}
	// Trigger background non-force refresh immediately; fleetHarvestMinDT=5m must suppress duplicate harvest
	_ = tr.SnapshotForNode(t.Context(), "slow-1", false)
	time.Sleep(150 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("expected 5m harvest cooldown to suppress 2nd call, got %d calls", calls.Load())
	}
}
