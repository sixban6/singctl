// 文件职责：覆盖防火墙 SSH 端口探测、nftables/iptables 后端渲染与自锁防护、内核快照/日志解析、xt_SET 降级与 OpenWrt 持久化测试。
package firewall_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/testkit"
)

func TestDetectSSHPortsAndBackend(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sshdCfg, dropbearCfg := filepath.Join(dir, "sshd_config"), filepath.Join(dir, "dropbear")
	testkit.WriteFile0600(t, sshdCfg, []byte("# comment\nPort 2200\nPort 22\n"))
	testkit.WriteFile0600(t, dropbearCfg, []byte("config dropbear\n\toption PasswordAuth 'off'\n\toption Port '2222'\n"))

	ports := firewall.DetectSSHPortsFrom("192.0.2.10 54321 192.0.2.1 2222", []string{sshdCfg}, dropbearCfg)
	for _, want := range []int{2222, 2200, 22} {
		if !slices.Contains(ports, want) {
			t.Fatalf("ports %v missing %d", ports, want)
		}
	}
	if fb := firewall.DetectSSHPortsFrom("", []string{filepath.Join(dir, "missing")}, filepath.Join(dir, "missing-db")); !slices.Equal(fb, []int{22}) {
		t.Fatalf("fallback = %v", fb)
	}
	has := func(bins ...string) func(string) (string, error) {
		return func(f string) (string, error) {
			if slices.Contains(bins, f) {
				return "/usr/sbin/" + f, nil
			}
			return "", &exec.Error{Name: f, Err: exec.ErrNotFound}
		}
	}
	for _, tc := range []struct {
		goos, want string
		bins       []string
	}{
		{"darwin", firewall.BackendNone, []string{"nft", "iptables", "ipset"}},
		{"linux", firewall.BackendNFTables, []string{"nft", "iptables", "ipset"}},
		{"linux", firewall.BackendIPTables, []string{"iptables", "ipset"}},
		{"linux", firewall.BackendNone, []string{"iptables"}},
	} {
		if got := firewall.DetectBackendWith(tc.goos, has(tc.bins...)); got != tc.want {
			t.Fatalf("DetectBackendWith(%s, %v) = %q", tc.goos, tc.bins, got)
		}
	}
}

func TestBuildSecurityScripts_ModesClampingAndSyntax(t *testing.T) {
	t.Parallel()
	if len(firewall.DefaultProtectedPorts()) == 0 || len(firewall.PortCatalog()) == 0 ||
		!slices.Contains(firewall.DefaultWhitelistV4(), "100.64.0.0/10") ||
		!slices.Contains(firewall.DefaultForeverBlocklistV4(), "167.94.145.0/24") {
		t.Fatal("empty firewall defaults/catalog")
	}

	ports18 := []int{20, 21, 23, 25, 110, 143, 465, 587, 993, 995, 1080, 1433, 1434, 1521, 3306, 3389, 5432, 6379}
	opts := firewall.BuildOptions{
		SSHConnection: "192.0.2.55 51234 192.0.2.1 2222", CallerIP: "198.51.100.77", ActiveSSHPorts: []int{2222},
		Mode: "standard", BanTimeoutDays: 14, PingLimitPerSec: 25,
		CustomWhitelist:      []string{"203.0.113.10", "2001:db8:cafe::/48", "bad;inject"},
		ExtraForeverBan:      []string{"198.51.100.0/24", "10.0.0.0/8", "invalid-cidr"},
		CustomProtectedPorts: append(slices.Clone(ports18), 5900, 443, 8090, -1, 70000, 23, 2222),
	}

	nft := firewall.BuildSecurityNFTWithOptions(opts)
	for _, want := range []string{
		"#!/usr/sbin/nft -f", "add table inet security", "flush table inet security", "table inet security",
		"# singctl-fw-template-version: 2", "# singctl-fw-template-hash: ",
		"set blocklist_ip6_forever", "set ssh_ports", "set ssh_rate_v4", "set ssh_rate_v6",
		"limit rate over 20/hour burst 15 packets",
		"[NFT] SSH RateLimit IPv4: ", "[NFT] SSH RateLimit IPv6: ", "[NFT] Ban Forever IPv6: ",
		"meta nfproto ipv4 meta l4proto tcp tcp dport @protected_ports",
		"meta nfproto ipv6 meta l4proto udp udp dport @protected_ports",
		"timeout 14d", "limit rate 25/second counter accept", "192.0.2.55", "198.51.100.77", "203.0.113.10",
		"2001:db8:cafe::/48", "198.51.100.0/24", "set whitelist_ip6", "set protected_ports", "23,", "5900",
		"[NFT] Blocked IPv4 TCP: ", "[NFT] Blocked IPv6 UDP: ",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("nft missing %q", want)
		}
	}
	if strings.Contains(nft, "bad;inject") {
		t.Fatal("malformed whitelist leaked")
	}
	idx := strings.Index(nft, "set protected_ports")
	portBlock := nft[idx : idx+strings.Index(nft[idx:], "\n    }")]
	for _, forbidden := range []string{"2222", "443", "8090"} {
		if strings.Contains(portBlock, forbidden) {
			t.Fatalf("protected_ports leaked %s", forbidden)
		}
	}

	// Empty ActiveSSHPorts guard: must not emit empty `elements = { }` for ssh_ports.
	noSSHNFT := firewall.BuildSecurityNFTWithOptions(firewall.BuildOptions{Mode: "standard"})
	if strings.Contains(noSSHNFT, "set ssh_ports") || strings.Contains(noSSHNFT, "set ssh_rate_v4") {
		t.Fatalf("empty ActiveSSHPorts must omit ssh_ports/ssh_rate sets:\n%s", noSSHNFT)
	}

	minNFT := firewall.BuildSecurityNFTWithOptions(firewall.BuildOptions{Mode: "minimal", BanTimeoutDays: 999, PingLimitPerSec: 999})
	if strings.Contains(minNFT, "set protected_ports") || strings.Contains(minNFT, "Blocked IPv4 TCP") ||
		!strings.Contains(minNFT, "timeout 30d") || !strings.Contains(minNFT, "limit rate 100/second") ||
		strings.Contains(minNFT, "set whitelist_ip6 {\n        type ipv6_addr\n        flags interval\n        auto-merge\n        elements") {
		t.Fatalf("unexpected minimal nft:\n%s", minNFT)
	}
	if minBoot := firewall.BuildMinimalBlocklistNFT(); !strings.Contains(minBoot, "add table inet security") || !strings.Contains(minBoot, "flush table inet security") || strings.Contains(minBoot, "protected_ports") {
		t.Fatalf("unexpected minimal boot nft")
	}
	if unit := firewall.BuildFirewallSystemdUnit("/etc/sing-box/sec_block.nft"); strings.Count(unit, "/etc/sing-box/sec_block.nft") != 2 {
		t.Fatalf("systemd unit:\n%s", unit)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if !strings.Contains(firewall.BuildSecurityNFT("198.51.100.5 12345 192.0.2.1 22", []int{22}), "198.51.100.5") {
				t.Errorf("concurrent BuildSecurityNFT missing IP")
			}
		})
	}
	wg.Wait()

	iptOpts := opts; iptOpts.PingLimitPerSec = 20; iptOpts.CustomProtectedPorts = ports18
	b := &firewall.IPTablesBackend{}
	script := b.RenderScript(iptOpts)
	for _, must := range []string{
		"#!/bin/sh", "ipset create blocklist_ip4_forever hash:net", "ipset create blocklist_ip4 hash:ip family inet timeout 1209600 -exist",
		"ipset create blocklist_ip6 hash:ip family inet6 timeout 1209600 -exist", "ipset create whitelist_ip hash:net family inet -exist",
		"ipset create whitelist_ip6 hash:net family inet6 -exist", "SINGCTL_SECURITY", "iptables -w 5 -N SINGCTL_SECURITY",
		"ip6tables -w 5 -N SINGCTL_SECURITY", "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-i lo -j ACCEPT", "-i tailscale0 -j ACCEPT", "-i wg+ -j ACCEPT", "-i tun+ -j ACCEPT", "-i docker0 -j ACCEPT",
		"--limit 20/sec", "-m set --match-set whitelist_ip src -j ACCEPT", "-m set --match-set blocklist_ip4_forever src",
		"-m set --match-set blocklist_ip4 src", "-m multiport --dports 20,21,23,25,110,143,465,587,993,995,1080,1433,1434,1521,3306",
		"-m multiport --dports 3389,5432,6379", "-j SET --add-set blocklist_ip4 src", "|| true",
		"192.0.2.55", "198.51.100.77", "203.0.113.10", "2001:db8:cafe::/48", "198.51.100.0/24",
	} {
		if !strings.Contains(script, must) {
			t.Fatalf("iptables missing %q", must)
		}
	}
	for line := range strings.SplitSeq(script, "\n") {
		if _, after, ok := strings.Cut(line, `--log-prefix "`); ok {
			if pfx, _, closed := strings.Cut(after, `"`); closed && len(pfx) > 29 {
				t.Fatalf("xt_LOG prefix > 29 bytes (%d): %q", len(pfx), pfx)
			}
		}
	}
	if shBin, err := exec.LookPath("sh"); err == nil {
		p := filepath.Join(t.TempDir(), "security-iptables.sh")
		testkit.AssertNoErr(t, os.WriteFile(p, []byte(script), 0700))
		if out, err := exec.CommandContext(t.Context(), shBin, "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed: %v (%s)", err, out)
		}
	}
	if minScript := b.RenderScript(firewall.BuildOptions{Mode: "minimal"}); strings.Contains(minScript, "--dports") || strings.Contains(minScript, "honeypot_") {
		t.Fatalf("minimal iptables has honeypot")
	}
}

func TestParseSnapshotsAndLogs(t *testing.T) {
	t.Parallel()
	if _, err := firewall.ParseSecurityTableJSON([]byte("{invalid")); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	fullFixture := `{"nftables":[{"metainfo":{"version":"1.0.9","json_schema_version":1}},{"table":{"family":"inet","name":"security","handle":10}},{"set":{"family":"inet","name":"whitelist_ip","table":"security","type":"ipv4_addr","elem":[{"prefix":{"addr":"10.0.0.0","len":8}},{"prefix":{"addr":"100.64.0.0","len":10}},"203.0.113.10"]}},{"set":{"family":"inet","name":"whitelist_ip6","table":"security","type":"ipv6_addr","elem":[{"prefix":{"addr":"fd00::","len":8}}]}},{"set":{"family":"inet","name":"blocklist_ip4_forever","table":"security","type":"ipv4_addr","elem":[{"range":["167.94.145.0","167.94.146.255"]},{"prefix":{"addr":"198.51.100.0","len":24}}]}},{"set":{"family":"inet","name":"blocklist_ip4","table":"security","type":"ipv4_addr","timeout":604800,"elem":[{"elem":{"val":"203.0.113.99","timeout":604800,"expires":518400}}]}},{"set":{"family":"inet","name":"blocklist_ip6","table":"security","type":"ipv6_addr","timeout":604800,"elem":[{"elem":{"val":"2001:db8::99","timeout":604800,"expires":3600}}]}},{"set":{"family":"inet","name":"protected_ports","table":"security","type":"inet_service","elem":[{"range":[20,23]},3389]}},{"rule":{"family":"inet","table":"security","chain":"input","handle":20,"expr":[{"limit":{"rate":15,"per":"second"}},{"counter":{"packets":4,"bytes":336}},{"accept":null}]}},{"rule":{"family":"inet","table":"security","chain":"input","handle":21,"expr":[{"log":{"prefix":"[NFT] Ban Forever IPv4: "}},{"counter":{"packets":120,"bytes":7200}},{"drop":null}]}},{"rule":{"family":"inet","table":"security","chain":"input","handle":22,"expr":[{"log":{"prefix":"[NFT] Blocked IPv4 (listed): "}},{"counter":{"packets":80,"bytes":4800}},{"drop":null}]}},{"rule":{"family":"inet","table":"security","chain":"input","handle":23,"expr":[{"log":{"prefix":"[NFT] Blocked IPv4 TCP: "}},{"counter":{"packets":35,"bytes":2100}},{"drop":null}]}}]}`
	snap, err := firewall.ParseSecurityTableJSON([]byte(fullFixture))
	testkit.AssertNoErr(t, err)
	if !snap.Active || snap.Mode != "standard" || snap.BanTimeoutDays != 7 || snap.PingLimitPerSec != 15 ||
		!slices.Contains(snap.ForeverV4, "167.94.145.0-167.94.146.255") || !slices.Contains(snap.ForeverV4, "198.51.100.0/24") ||
		len(snap.DynamicV4) != 1 || snap.DynamicV4[0].Target != "203.0.113.99" || snap.DynamicV4[0].ExpiresSec != 518400 ||
		len(snap.DynamicV6) != 1 || snap.DynamicV6[0].Target != "2001:db8::99" ||
		!slices.Equal(snap.ProtectedPorts, []int{20, 21, 22, 23, 3389}) || snap.Stats.TotalBlockedPackets != 235 || snap.Stats.TotalBlockedBytes != 14100 {
		t.Fatalf("full nft snapshot: %+v", snap)
	}

	var elems []string
	for i := 1; i <= 15; i++ {
		elems = append(elems, fmt.Sprintf("203.0.113.%d", i))
	}
	if collapsed := firewall.CollapseLargeSetsInNFTText("table inet security {\n    set blocklist_ip4 {\n        type ipv4_addr\n        elements = { "+strings.Join(elems, ", ")+" }\n    }\n}", &firewall.KernelSnapshot{DynamicV4: make([]firewall.BanItem, 15)}); !strings.Contains(collapsed, "共 15 条动态封禁 IP") || strings.Contains(collapsed, "203.0.113.15") {
		t.Fatalf("collapse failed:\n%s", collapsed)
	}
	for _, tc := range [][3]string{
		{"terse_standard", `{"nftables":[{"table":{"family":"inet","name":"security"}},{"set":{"name":"blocklist_ip4_forever"}},{"set":{"name":"blocklist_ip4","timeout":604800}},{"set":{"name":"blocklist_ip6","timeout":604800}},{"set":{"name":"whitelist_ip"}},{"set":{"name":"protected_ports"}}]}`, "standard"},
		{"terse_minimal", `{"nftables":[{"table":{"family":"inet","name":"security"}},{"set":{"name":"blocklist_ip4_forever"}},{"set":{"name":"blocklist_ip4","timeout":604800}},{"set":{"name":"blocklist_ip6","timeout":604800}},{"set":{"name":"whitelist_ip"}}]}`, "minimal"},
	} {
		if s, err := firewall.ParseSecurityTableJSON([]byte(tc[1])); err != nil || !s.Active || s.Mode != tc[2] {
			t.Fatalf("%s: %+v %v", tc[0], s, err)
		}
	}

	v4Out := "Chain SINGCTL_SECURITY (1 references)\n pkts bytes target prot opt in out source destination\n 1500 120000 ACCEPT all -- * * 0.0.0.0/0 0.0.0.0/0 ctstate RELATED,ESTABLISHED\n 12 840 ACCEPT icmp -- * * 0.0.0.0/0 0.0.0.0/0 icmptype 8 limit: avg 15/sec burst 30\n 9 540 LOG all -- * * 0.0.0.0/0 0.0.0.0/0 match-set blocklist_ip4_forever src LOG flags 0 level 4 prefix \"[NFT] Ban Forever IPv4: \"\n 120 7200 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 match-set blocklist_ip4_forever src /* singctl-fw:forever_v4 */\n 80 4800 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 match-set blocklist_ip4 src /* singctl-fw:dynamic_v4 */\n 35 2100 DROP tcp -- * * 0.0.0.0/0 0.0.0.0/0 multiport dports 23,3389 /* singctl-fw:honeypot_tcp_v4 */\n 10 600 DROP udp -- * * 0.0.0.0/0 0.0.0.0/0 multiport dports 23,3389 /* singctl-fw:honeypot_udp_v4 */\n"
	v6Out := "Chain SINGCTL_SECURITY (1 references)\n pkts bytes target prot opt in out source destination\n 15 900 DROP all * * ::/0 ::/0 match-set blocklist_ip6 src /* singctl-fw:dynamic_v6 */\n 5 300 DROP tcp * * ::/0 ::/0 multiport dports 23,3389 /* singctl-fw:honeypot_tcp_v6 */\n 2 120 DROP udp * * ::/0 ::/0 multiport dports 23,3389 /* singctl-fw:honeypot_udp_v6 */\n"
	ipsets := map[string]string{
		"blocklist_ip4_forever": "Members:\n167.94.138.0/24\n198.51.100.0/24\n", "blocklist_ip4": "Header: family inet timeout 604800\nMembers:\n203.0.113.99 timeout 518400\n",
		"blocklist_ip6": "Header: family inet6 timeout 604800\nMembers:\n2001:db8::99 timeout 3600\n", "whitelist_ip": "Members:\n10.0.0.0/8\n203.0.113.10\n",
		"whitelist_ip6": "Members:\n2001:db8:cafe::/48\n",
	}
	iptSnap := firewall.ParseIPTablesSecuritySnapshot(v4Out, v6Out, ipsets)
	if !iptSnap.Active || iptSnap.Mode != "standard" || iptSnap.BanTimeoutDays != 7 || iptSnap.PingLimitPerSec != 15 ||
		iptSnap.Stats.ForeverCount != 2 || iptSnap.Stats.DynamicV4Count != 1 || iptSnap.Stats.DynamicV6Count != 1 || iptSnap.Stats.WhitelistCount != 3 ||
		!slices.Equal(iptSnap.ProtectedPorts, []int{23, 3389}) || iptSnap.Stats.ForeverBlocked.Packets != 120 || iptSnap.Stats.DynamicV4Blocked.Packets != 80 ||
		iptSnap.Stats.DynamicV6Blocked.Packets != 15 || iptSnap.Stats.HoneypotTCPV4.Packets != 35 || iptSnap.Stats.HoneypotUDPv4.Packets != 10 ||
		iptSnap.Stats.HoneypotTCPV6.Packets != 5 || iptSnap.Stats.HoneypotUDPv6.Packets != 2 || iptSnap.Stats.TotalBlockedPackets != 267 ||
		iptSnap.Stats.TotalBlockedBytes != 16020 || len(iptSnap.DynamicV4) != 1 || iptSnap.DynamicV4[0].ExpiresSec != 518400 {
		t.Fatalf("iptables snapshot: %+v", iptSnap)
	}

	rawLogs := "[12345.678901] [NFT] Blocked IPv4 TCP: IN=pppoe-wan OUT= MAC=00:00:00:00:00:00 SRC=203.0.113.99 DST=198.51.100.1 LEN=44 PROTO=TCP SPT=54321 DPT=3389 SYN\n[12346.100000] [NFT] Ban Forever IPv4: IN=eth1 OUT= SRC=198.51.100.55 DST=192.0.2.1 PROTO=UDP DPT=1434\n[12347.000000] unrelated kernel line"
	events := firewall.ParseNFTLogLines(rawLogs, 10)
	if len(events) != 2 || events[0].SrcIP != "198.51.100.55" || events[0].Category != "永久黑段拦截" || events[0].DstPort != 1434 ||
		events[1].SrcIP != "203.0.113.99" || events[1].Category != "IPv4 高危 TCP 诱捕" || events[1].Iface != "pppoe-wan" || events[1].Proto != "TCP" || events[1].DstPort != 3389 {
		t.Fatalf("log events: %+v", events)
	}
	encoded, _ := json.Marshal(events)
	for _, wanIP := range []string{"198.51.100.1", "192.0.2.1"} {
		if strings.Contains(string(encoded), wanIP) {
			t.Fatalf("log leaked WAN IP %s", wanIP)
		}
	}
}

func TestValidateTargets_SelfLockGuard(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Server: config.ServerConfig{ServerIP: "198.51.100.200"}}
	for _, tc := range [][2]string{
		{"", "dynamic"}, {"192.168.1.50", "dynamic"}, {"10.0.0.5", "dynamic"}, {"100.64.1.2", "dynamic"},
		{"127.0.0.1", "dynamic"}, {"8.8.8.8", "dynamic"}, {"1.1.1.1", "forever"}, {"203.0.113.88", "dynamic"},
		{"198.51.100.200", "dynamic"}, {"203.0.0.0/8", "forever"}, {"203.0.113.0/24", "dynamic"},
		{"2001:db8::/16", "forever"}, {"not-an-ip", "dynamic"},
	} {
		if norm, _, err := firewall.ValidateBanTarget(tc[0], tc[1], "203.0.113.88", cfg); err == nil {
			t.Fatalf("expected ValidateBanTarget(%q, %q) error, got %q", tc[0], tc[1], norm)
		}
	}
	for _, tc := range []struct {
		target, scope, caller, want string
		wantV6                      bool
	}{{"203.0.113.42", "dynamic", "203.0.113.88", "203.0.113.42", false}, {"2001:db8::42", "dynamic", "203.0.113.88", "2001:db8::42", true}, {"203.0.113.0/24", "forever", "198.51.100.1", "203.0.113.0/24", false}, {"2001:db8::/48", "forever", "198.51.100.1", "2001:db8::/48", true}} {
		if norm, isV6, err := firewall.ValidateBanTarget(tc.target, tc.scope, tc.caller, cfg); err != nil || isV6 != tc.wantV6 || norm != tc.want {
			t.Fatalf("ValidateBanTarget(%q) = (%q, %v, %v)", tc.target, norm, isV6, err)
		}
	}
	if wNorm, wV6, err := firewall.ValidateWhitelistTarget("2001:db8:1::/48"); err != nil || !wV6 || wNorm != "2001:db8:1::/48" {
		t.Fatalf("whitelist norm = (%q, %v, %v)", wNorm, wV6, err)
	}
	if !firewall.IsBuiltinWhitelist("10.0.0.0/8") || !firewall.IsBuiltinWhitelist("100.64.0.0/10") || firewall.IsBuiltinWhitelist("203.0.113.10") {
		t.Fatal("IsBuiltinWhitelist mismatch")
	}
}

func TestIPTablesBackend_EnableXtSetFallbackLiveOpsAndDisable(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	scriptPath, fwUserPath := filepath.Join(tmpDir, "security-iptables.sh"), filepath.Join(tmpDir, "firewall.user")
	testkit.WriteFile0600(t, fwUserPath, []byte("# existing user rule\n"))

	var mu sync.Mutex
	sets, chainActive := map[string]map[string]int64{}, false
	b := &firewall.IPTablesBackend{
		ScriptPath: scriptPath, FirewallUserPath: fwUserPath, IsOpenWrt: func() bool { return true },
		LookPath: func(f string) (string, error) {
			if slices.Contains([]string{"iptables", "ip6tables", "ipset"}, f) {
				return "/usr/sbin/" + f, nil
			}
			return "", &exec.Error{Name: f, Err: exec.ErrNotFound}
		},
		Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
			mu.Lock(); defer mu.Unlock()
			if (name == "iptables" || name == "ip6tables") && slices.Contains(args, "SET") {
				return []byte("iptables: No chain/target/match by that name."), errors.New("exit 1")
			}
			if name == "ipset" && len(args) >= 2 {
				switch args[0] {
				case "create":
					if sets[args[1]] == nil {
						sets[args[1]] = map[string]int64{}
					}
				case "add":
					if sets[args[1]] == nil {
						sets[args[1]] = map[string]int64{}
					}
					if len(args) >= 3 {
						sets[args[1]][args[2]] = 604800
					}
				case "del":
					if len(args) >= 3 {
						delete(sets[args[1]], args[2])
					}
				case "flush":
					sets[args[1]] = map[string]int64{}
				case "destroy":
					delete(sets, args[1])
				case "list":
					m, ok := sets[args[1]]
					if !ok {
						return []byte("ipset v7: The set with the given name does not exist"), errors.New("exit 1")
					}
					var sb strings.Builder
					sb.WriteString("Name: " + args[1] + "\nHeader: family inet timeout 604800\nMembers:\n")
					for k := range m {
						if (strings.Contains(args[1], "blocklist_ip4") && !strings.Contains(args[1], "forever")) || args[1] == "blocklist_ip6" {
							sb.WriteString(k + " timeout 518400\n")
						} else {
							sb.WriteString(k + "\n")
						}
					}
					return []byte(sb.String()), nil
				}
				return nil, nil
			}
			if (name == "iptables" || name == "ip6tables") && len(args) >= 2 {
				switch args[0] {
				case "-N":
					if args[1] == firewall.IPTablesSecurityChain {
						chainActive = true
					}
				case "-L":
					if !chainActive {
						return nil, errors.New("exit 1")
					}
					return []byte("Chain SINGCTL_SECURITY (1 references)\n pkts bytes target prot opt in out source destination\n"), nil
				case "-C":
					return nil, errors.New("exit 1")
				case "-X":
					if args[1] == firewall.IPTablesSecurityChain {
						chainActive = false
					}
				}
			}
			return nil, nil
		},
	}

	testkit.AssertNoErr(t, b.EnableWithOptions(firewall.BuildOptions{SSHConnection: "192.0.2.55 51234 192.0.2.1 22", ActiveSSHPorts: []int{22}, Mode: "standard", BanTimeoutDays: 7}, true))
	if info, err := os.Stat(scriptPath); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("scriptPath stat=(%v,%v)", info, err)
	}
	if fwRaw, _ := os.ReadFile(fwUserPath); !strings.Contains(string(fwRaw), firewall.SecurityFirewallUserBegin) || !strings.Contains(string(fwRaw), scriptPath) || !strings.Contains(string(fwRaw), "# existing user rule") {
		t.Fatalf("firewall.user:\n%s", fwRaw)
	}
	if !b.IsSecurityTableActive() {
		t.Fatal("expected IsSecurityTableActive=true")
	}
	if stats, err := b.InspectSecurityStats(); err != nil || stats.ForeverCount == 0 || stats.WhitelistCount == 0 {
		t.Fatalf("InspectSecurityStats = (%+v, %v)", stats, err)
	}
	_ = firewall.IsSecurityTableActive(); _, _ = firewall.InspectSecurityStats()

	cfg := &config.Config{Server: config.ServerConfig{ServerIP: "198.51.100.200"}}
	if norm, isV6, err := b.AddLiveBan("203.0.113.42", "dynamic", 7, "198.51.100.1", cfg); err != nil || isV6 || norm != "203.0.113.42" {
		t.Fatalf("AddLiveBan v4 = (%q, %v, %v)", norm, isV6, err)
	}
	if _, _, err := b.AddLiveBan("192.168.1.50", "dynamic", 7, "198.51.100.1", cfg); err == nil {
		t.Fatal("expected AddLiveBan reject LAN IP")
	}
	if _, _, err := b.AddLiveBan("2001:db8::42", "dynamic", 7, "198.51.100.1", cfg); err != nil {
		t.Fatalf("AddLiveBan v6: %v", err)
	}
	if _, _, err := b.AddLiveBan("203.0.113.0/24", "forever", 0, "198.51.100.1", cfg); err != nil {
		t.Fatalf("AddLiveBan forever: %v", err)
	}
	testkit.AssertNoErr(t, b.RemoveLiveBan("203.0.113.42", "dynamic_v4"))
	testkit.AssertNoErr(t, b.FlushDynamicBans("all"))
	if _, _, err := b.AddWhitelist("203.0.113.99"); err != nil {
		t.Fatalf("AddWhitelist: %v", err)
	}
	if _, _, err := b.RemoveWhitelist("203.0.113.99"); err != nil {
		t.Fatalf("RemoveWhitelist: %v", err)
	}
	if _, _, err := b.RemoveWhitelist("10.0.0.0/8"); err == nil {
		t.Fatal("expected RemoveWhitelist reject builtin")
	}
	testkit.AssertNoErr(t, b.Disable())
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Fatalf("scriptPath exists after Disable")
	}
	if fwAfter, _ := os.ReadFile(fwUserPath); strings.Contains(string(fwAfter), firewall.SecurityFirewallUserBegin) || !strings.Contains(string(fwAfter), "# existing user rule") {
		t.Fatalf("Disable corrupted firewall.user")
	}
	if b.IsSecurityTableActive() {
		t.Fatal("expected IsSecurityTableActive=false")
	}
}
