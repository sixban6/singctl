// 文件职责：覆盖 nftables Template v3 每日 SSH 上限、burst 公式、动态封禁剩余有效期持久化、iptables 防二次计桶修复与 Reconcile 状态持久化测试。
package firewall_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func TestComputeSSHDailyBurst(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		limit int
		want  int
	}{
		{-1, 0},
		{0, 0},
		{1, 1},
		{5, 5},
		{10, 8},
		{16, 8},
		{64, 24},
		{100, 32},
		{2000, 32},
	} {
		if got := firewall.ComputeSSHDailyBurst(tc.limit); got != tc.want {
			t.Fatalf("ComputeSSHDailyBurst(%d) = %d, want %d", tc.limit, got, tc.want)
		}
	}
}

func TestNFTTemplateV3_DailyLimitAndDisable(t *testing.T) {
	t.Parallel()

	nft := firewall.BuildSecurityNFTWithOptions(firewall.BuildOptions{
		Mode:           "standard",
		ActiveSSHPorts: []int{2222},
	})
	for _, want := range []string{
		"# singctl-fw-template-version: 3",
		"set ssh_daily_v4",
		"set ssh_daily_v6",
		"timeout 24h",
		"limit rate over 64/day burst 24 packets",
		"[NFT] SSH DailyLimit IPv4: ",
		"[NFT] SSH DailyLimit IPv6: ",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("template v3 missing %q:\n%s", want, nft)
		}
	}
	wlIdx := strings.Index(nft, "ip saddr @whitelist_ip counter accept")
	dailyIdx := strings.Index(nft, "update @ssh_daily_v4")
	if wlIdx < 0 || dailyIdx < 0 || dailyIdx <= wlIdx {
		t.Fatalf("ssh_daily_v4 rule must appear AFTER @whitelist_ip accept (wl=%d daily=%d)", wlIdx, dailyIdx)
	}

	// Custom limit clamping and explicit -1 disable.
	nft100 := firewall.BuildSecurityNFTWithOptions(firewall.BuildOptions{
		Mode:           "standard",
		ActiveSSHPorts: []int{2222},
		SSHDailyLimit:  100,
	})
	if !strings.Contains(nft100, "limit rate over 100/day burst 32 packets") {
		t.Fatalf("expected 100/day burst 32:\n%s", nft100)
	}
	nftOff := firewall.BuildSecurityNFTWithOptions(firewall.BuildOptions{
		Mode:           "standard",
		ActiveSSHPorts: []int{2222},
		SSHDailyLimit:  -1,
	})
	if strings.Contains(nftOff, "ssh_daily_v4") || !strings.Contains(nftOff, "ssh_rate_v4") {
		t.Fatalf("SSHDailyLimit=-1 should disable only daily limit:\n%s", nftOff)
	}

	// Snapshot JSON + log parsing for daily limit.
	snapJSON := `{"nftables":[{"table":{"family":"inet","name":"security"}},{"set":{"name":"ssh_ports","elem":[2222]}},{"set":{"name":"ssh_daily_v4","elem":["198.51.100.77"]}},{"rule":{"chain":"input","expr":[{"log":{"prefix":"[NFT] SSH DailyLimit IPv4: "}},{"counter":{"packets":7,"bytes":420}},{"drop":null}]}}]}`
	snap, err := firewall.ParseSecurityTableJSON([]byte(snapJSON))
	testkit.AssertNoErr(t, err)
	if !snap.SSHDailyLimitActive || snap.Stats.SSHDailyLimitedV4.Packets != 7 || snap.Stats.TotalBlockedPackets != 7 {
		t.Fatalf("daily limit snapshot mismatch: %+v", snap)
	}
	evs := firewall.ParseNFTLogLines("[123.45] [NFT] SSH DailyLimit IPv4: IN=eth0 SRC=198.51.100.77 DST=192.0.2.1 PROTO=TCP DPT=2222", 10)
	if len(evs) != 1 || evs[0].Category != "IPv4 SSH 每日上限封禁" || evs[0].SrcIP != "198.51.100.77" {
		t.Fatalf("daily limit log event mismatch: %+v", evs)
	}

	// OptionsFromConfig maps -1 properly.
	optsOff := firewall.OptionsFromConfig(&config.Config{Firewall: config.FirewallConfig{SSHDailyLimit: -1}}, "")
	if optsOff.SSHDailyLimit != -1 {
		t.Fatalf("OptionsFromConfig should preserve -1, got %d", optsOff.SSHDailyLimit)
	}
}

func TestDynamicBansStatePersistenceAndSystemdUnit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "sec_bans_state.nft")

	v4 := []firewall.BanItem{
		{Target: "203.0.113.10", Scope: "dynamic_v4", ExpiresSec: 3600},    // <= 24h: excluded
		{Target: "203.0.113.20", Scope: "dynamic_v4", ExpiresSec: 172800},  // 48h: included with remaining 172800s
		{Target: "bad;inject", Scope: "dynamic_v4", ExpiresSec: 259200},    // malformed: rejected
	}
	v6 := []firewall.BanItem{
		{Target: "2001:db8::20", Scope: "dynamic_v6", ExpiresSec: 200000},
	}
	testkit.AssertNoErr(t, firewall.SaveDynamicBansState(statePath, v4, v6))
	testkit.AssertPerm0600(t, statePath)
	raw, _ := os.ReadFile(statePath)
	s := string(raw)
	if strings.Contains(s, "203.0.113.10") || strings.Contains(s, "bad;inject") {
		t.Fatalf("state file should exclude <=24h and invalid entries:\n%s", s)
	}
	if !strings.Contains(s, "203.0.113.20 timeout 172800s") || !strings.Contains(s, "2001:db8::20 timeout 200000s") {
		t.Fatalf("state file must persist remaining TTL:\n%s", s)
	}

	unit := firewall.BuildFirewallSystemdUnitV3("/etc/singctl/sec_block.nft", "/etc/singctl/sec_bans_state.nft")
	if !strings.Contains(unit, "ExecStartPost=-") || !strings.Contains(unit, "/etc/singctl/sec_bans_state.nft") {
		t.Fatalf("systemd unit missing best-effort state restore:\n%s", unit)
	}

	// Reconcile writes state file with >24h entries when BansStatePath is supplied.
	nftPath := filepath.Join(dir, "sec_block.nft")
	unitPath := filepath.Join(dir, "singctl-firewall.service")
	reconcileState := filepath.Join(dir, "reconcile_state.nft")
	_, err := firewall.Reconcile(t.Context(), firewall.ReconcileOptions{
		ConfigPath:       filepath.Join(dir, "singctl.yaml"),
		NFTPath:          nftPath,
		LegacyNFTPath:    filepath.Join(dir, "legacy.nft"),
		SystemdUnitPath:  unitPath,
		BansStatePath:    reconcileState,
		ServiceMgr:       servicemgr.NewMock(),
		BackendOverride:  firewall.BackendNFTables,
		DetectSSHPortsFn: func() []int { return []int{2222} },
		ReadSnapshotFn: func(bool) (*firewall.KernelSnapshot, error) {
			return &firewall.KernelSnapshot{
				Active:    true,
				DynamicV4: v4,
				DynamicV6: v6,
			}, nil
		},
		ApplyNFTFn:  func(context.Context, string) error { return nil },
		ExecBatchFn: func(string) error { return nil },
	})
	testkit.AssertNoErr(t, err)
	testkit.AssertPerm0600(t, reconcileState)
	rRaw, _ := os.ReadFile(reconcileState)
	if !strings.Contains(string(rRaw), "203.0.113.20 timeout 172800s") {
		t.Fatalf("Reconcile did not persist >24h ban state:\n%s", rRaw)
	}
}

func TestIPTablesBackend_DailyLimitAndNoDoubleBucket(t *testing.T) {
	t.Parallel()
	b := &firewall.IPTablesBackend{}
	script := b.RenderScript(firewall.BuildOptions{
		Mode:           "standard",
		ActiveSSHPorts: []int{2222},
		SSHRatePerHour: 20,
		SSHRateBurst:   15,
		SSHDailyLimit:  64,
	})
	for _, must := range []string{
		"--hashlimit-above 64/day --hashlimit-burst 24",
		"--hashlimit-name singctl_ssh_day_v4",
		"--hashlimit-name singctl_ssh_day_v6",
		"--hashlimit-htable-expire 86400000",
		`--log-prefix "[NFT] SSH DailyLimit IPv4: "`,
		`--log-prefix "[NFT] SSH DailyLimit IPv6: "`,
	} {
		if !strings.Contains(script, must) {
			t.Fatalf("iptables script missing %q:\n%s", must, script)
		}
	}
	// Double-counting bug fix: singctl_ssh_v4 and singctl_ssh_v6 must each appear ONLY ONCE (not reused for LOG!).
	if c := strings.Count(script, "--hashlimit-name singctl_ssh_v4"); c != 1 {
		t.Fatalf("singctl_ssh_v4 counted %d times (must be 1 to prevent double-bucketing):\n%s", c, script)
	}
	if c := strings.Count(script, "--hashlimit-name singctl_ssh_v6"); c != 1 {
		t.Fatalf("singctl_ssh_v6 counted %d times (must be 1 to prevent double-bucketing):\n%s", c, script)
	}
	for line := range strings.SplitSeq(script, "\n") {
		if _, after, ok := strings.Cut(line, `--log-prefix "`); ok {
			if pfx, _, closed := strings.Cut(after, `"`); closed && len(pfx) > 29 {
				t.Fatalf("xt_LOG prefix > 29 bytes (%d): %q", len(pfx), pfx)
			}
		}
	}
	if shBin, err := exec.LookPath("sh"); err == nil {
		p := filepath.Join(t.TempDir(), "ipt_v3.sh")
		testkit.AssertNoErr(t, os.WriteFile(p, []byte(script), 0700))
		if out, err := exec.CommandContext(t.Context(), shBin, "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed: %v (%s)", err, out)
		}
	}

	snap := firewall.ParseIPTablesSecuritySnapshot(
		"Chain SINGCTL_SECURITY (1 references)\n pkts bytes target prot opt in out source destination\n 9 540 DROP tcp -- * * 0.0.0.0/0 0.0.0.0/0 match-set blocklist_ip4 src /* singctl-fw:ssh_daily_v4 */\n",
		"Chain SINGCTL_SECURITY (1 references)\n pkts bytes target prot opt in out source destination\n 3 180 DROP tcp * * ::/0 ::/0 match-set blocklist_ip6 src /* singctl-fw:ssh_daily_v6 */\n",
		nil,
	)
	if snap.Stats.SSHDailyLimitedV4.Packets != 9 || snap.Stats.SSHDailyLimitedV6.Packets != 3 || snap.Stats.TotalBlockedPackets != 12 {
		t.Fatalf("iptables daily snapshot mismatch: %+v", snap.Stats)
	}
}

func TestMinimalMode_DisablesSSHDailyLimitByDefault(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{Firewall: config.FirewallConfig{Mode: "minimal"}}
	opts := firewall.OptionsFromConfig(cfg, "")
	opts.ActiveSSHPorts = []int{2222}
	if opts.SSHDailyLimit != 0 {
		t.Fatalf("OptionsFromConfig should preserve SSHDailyLimit=0 for minimal mode decision, got %d", opts.SSHDailyLimit)
	}
	nft := firewall.BuildSecurityNFTWithOptions(opts)
	if strings.Contains(nft, "ssh_daily_v4") || strings.Contains(nft, "ssh_daily_v6") {
		t.Fatalf("minimal mode with default SSHDailyLimit=0 must not render ssh_daily sets:\n%s", nft)
	}
	ipt := (&firewall.IPTablesBackend{}).RenderScript(opts)
	if strings.Contains(ipt, "singctl_ssh_day_v4") || strings.Contains(ipt, "singctl_ssh_day_v6") {
		t.Fatalf("minimal mode iptables with default SSHDailyLimit=0 must not render daily hashlimit:\n%s", ipt)
	}
	if firewall.EvaluateDrift(firewall.QuickStatus{
		Supported: true, Enabled: true, KernelActive: true, RuleFileExists: true,
		Backend: firewall.BackendNFTables, Mode: "minimal",
		TemplateVersion: firewall.CurrentTemplateVersion, ExpectedTemplateVersion: firewall.CurrentTemplateVersion,
		SSHRateLimitActive: false, SSHDailyLimitActive: false,
	}, cfg) {
		t.Fatal("minimal mode without daily limit must not report drift")
	}
}
