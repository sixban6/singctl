// 文件职责：测试 RFC 1035 本地域名 DNS 报文、Tailscale Split-DNS 应答器、设备发现/DHCP 跟随及 dnsmasq/重写同步。
package homedomain_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/homedomain"
	"singctl/internal/localdns"
)

func buildTestDNSQuery(t *testing.T, id uint16, name string, qtype uint16) []byte {
	t.Helper()
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	pkt = homedomain.AppendDNSNameForTest(pkt, name)
	pkt = binary.BigEndian.AppendUint16(pkt, qtype)
	return binary.BigEndian.AppendUint16(pkt, 1)
}

func TestDNSWire_LookupAndWireReply(t *testing.T) {
	idx := homedomain.NewRecordIndex("home", []config.DNSRewriteRule{
		{Domain: "nas.home", Answer: "192.0.2.10"},
		{Domain: "*.nas.home", Answer: "192.0.2.10"},
		{Domain: "ax3000t.home", Answer: "100.64.0.22"},
		{Domain: "v6box.home", Answer: "2001:db8::10"},
	})

	for _, tc := range []struct {
		name, qname string
		qtype       uint16
		wantRcode   byte
		wantAn      uint16
		wantIP      string
	}{
		{"exact_a_ci", "AX3000T.HOME", homedomain.TypeA, homedomain.RcodeNoError, 1, "100.64.0.22"},
		{"wildcard_a", "jellyfin.nas.home", homedomain.TypeA, homedomain.RcodeNoError, 1, "192.0.2.10"},
		{"nodata_aaaa", "nas.home", homedomain.TypeAAAA, homedomain.RcodeNoError, 0, ""},
		{"exact_aaaa", "v6box.home", homedomain.TypeAAAA, homedomain.RcodeNoError, 1, "2001:db8::10"},
		{"nxdomain", "unknown.home", homedomain.TypeA, homedomain.RcodeNXDomain, 0, ""},
		{"refused_ext", "example.com", homedomain.TypeA, homedomain.RcodeRefused, 0, ""},
	} {
		resp, ok := idx.AnswerPacket(buildTestDNSQuery(t, 0x1234, tc.qname, tc.qtype))
		if !ok || (resp[3]&0x0f) != tc.wantRcode || binary.BigEndian.Uint16(resp[6:8]) != tc.wantAn {
			t.Fatalf("%s: ok=%v rcode=%d an=%d", tc.name, ok, resp[3]&0x0f, binary.BigEndian.Uint16(resp[6:8]))
		}
		if tc.wantIP != "" {
			sz := 4
			if tc.qtype == homedomain.TypeAAAA {
				sz = 16
			}
			if ip, _ := netip.AddrFromSlice(resp[len(resp)-sz:]); ip.String() != tc.wantIP {
				t.Fatalf("%s: got ip=%s want %s", tc.name, ip, tc.wantIP)
			}
		}
	}

	for i, bp := range [][]byte{nil, {}, {1, 2, 3}, {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}, {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, 'a', 'b'}} {
		if _, ok := idx.AnswerPacket(bp); ok {
			t.Fatalf("malformed #%d answered", i)
		}
	}
}

func TestTailscaleDNSResponder_UDPAndTCPAndHotReload(t *testing.T) {
	srv := homedomain.NewResponder(homedomain.ResponderDeps{
		AllowSource: func(ip netip.Addr) bool { return ip.IsLoopback() || homedomain.IsTailscaleSourceIP(ip) },
	})
	srv.UpdateRecords("home", []config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.0.2.10"}})
	if err := srv.Start(t.Context(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	addr := srv.ListenAddr()

	if ips, _, err := homedomain.ProbeDNSRecord(t.Context(), addr, "nas.home", 2*time.Second); err != nil || !slices.Equal(ips, []string{"192.0.2.10"}) {
		t.Fatalf("UDP probe: %v err=%v", ips, err)
	}

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	q := buildTestDNSQuery(t, 0xabcd, "nas.home", homedomain.TypeA)
	lb := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	_, _ = c.Write(append(lb, q...))
	rl := make([]byte, 2)
	if _, err := io.ReadFull(c, rl); err != nil {
		t.Fatal(err)
	}
	rb := make([]byte, binary.BigEndian.Uint16(rl))
	_, _ = io.ReadFull(c, rb)
	_ = c.Close()
	if ip, _ := netip.AddrFromSlice(rb[len(rb)-4:]); ip.String() != "192.0.2.10" {
		t.Fatalf("TCP answer=%s", ip)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 10 {
			srv.UpdateRecords("home", []config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.0.2.20"}})
		}
	})
	wg.Go(func() {
		for range 10 {
			_, _, _ = homedomain.ProbeDNSRecord(t.Context(), addr, "nas.home", time.Second)
		}
	})
	wg.Wait()

	if ips, _, err := homedomain.ProbeDNSRecord(t.Context(), addr, "nas.home", 2*time.Second); err != nil || !slices.Equal(ips, []string{"192.0.2.20"}) {
		t.Fatalf("hot-reload: %v err=%v", ips, err)
	}
	if st := srv.Status(); !st.Running || st.Suffix != "home" || st.RecordCount != 1 || st.QueryCount < 2 {
		t.Fatalf("status: %+v", st)
	}
	if homedomain.IsTailscaleSourceIP(netip.MustParseAddr("203.0.113.5")) || !homedomain.IsTailscaleSourceIP(netip.MustParseAddr("100.64.1.2")) {
		t.Fatal("Tailscale source IP allowlist mismatch")
	}
}

func TestDiscovery_DnsmasqAndRewriteSync(t *testing.T) {
	dir := t.TempDir()
	leases, arp := filepath.Join(dir, "dhcp.leases"), filepath.Join(dir, "arp")
	_ = os.WriteFile(leases, []byte("1799999999 aa:bb:cc:dd:ee:01 192.0.2.10 My_NAS 01:aa\n1799999999 aa:bb:cc:dd:ee:02 192.0.2.25 MacBook-Pro 01:bb\n"), 0644)
	_ = os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n192.0.2.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n192.0.2.30 0x1 0x2 aa:bb:cc:dd:ee:03 * br-lan\n"), 0644)
	tsJSON := `{"BackendState":"Running","Self":{"HostName":"n4120","TailscaleIPs":["100.64.0.1"],"AdvertisedRoutes":["192.0.2.0/24"],"Online":true},"Peer":{"k1":{"HostName":"ax3000t","DNSName":"ax3000t.tailnet.ts.net.","TailscaleIPs":["100.64.0.22"],"Online":true,"OS":"linux"}}}`

	disc := homedomain.DiscoverDevices(t.Context(), homedomain.DiscoveryDeps{
		LeaseFiles: []string{leases}, ARPFile: arp,
		HostnameFunc: func() (string, error) { return "n4120", nil }, PrimaryLANIP: func() string { return "192.0.2.1" },
		TailscaleStatus: func(context.Context) ([]byte, error) { return []byte(tsJSON), nil },
	})
	if disc.Self.Hostname != "n4120" || disc.Self.LANIP != "192.0.2.1" || disc.Self.TailscaleIP != "100.64.0.1" || len(disc.LANDevices) < 3 || len(disc.TailscalePeers) != 1 || disc.TailscalePeers[0].SuggestedAlias != "ax3000t" {
		t.Fatalf("DiscoverDevices mismatch: %+v", disc)
	}

	adv := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if homedomain.EvaluateReachability(config.HomeDomainDevice{Alias: "n60pro", IP: "100.64.0.20"}, adv, disc.TailscalePeers).Status != "tailscale" ||
		homedomain.EvaluateReachability(config.HomeDomainDevice{Alias: "nas", IP: "192.0.2.10"}, adv, disc.TailscalePeers).Status != "subnet" {
		t.Fatal("reachability tailscale/subnet mismatch")
	}
	if r := homedomain.EvaluateReachability(config.HomeDomainDevice{Alias: "ax3000t", IP: "198.51.100.1"}, adv, disc.TailscalePeers); r.Status != "lan_only" || r.SuggestedTailscaleIP != "100.64.0.22" {
		t.Fatalf("lan_only reachability: %+v", r)
	}

	cfg := &config.Config{HomeDomain: config.HomeDomainConfig{Suffix: "home", Devices: []config.HomeDomainDevice{{Alias: "nas", IP: "192.0.2.99", MAC: "aa:bb:cc:dd:ee:01", Source: "lan"}}}}
	if changed, updates := homedomain.ReconcileDHCPAddresses(cfg, disc.LANDevices); !changed || len(updates) != 1 || cfg.HomeDomain.Devices[0].IP != "192.0.2.10" {
		t.Fatalf("ReconcileDHCPAddresses: %v %v %s", changed, updates, cfg.HomeDomain.Devices[0].IP)
	}

	lists, reloads, cmds := map[string][]string{}, 0, []string{}
	deps := homedomain.DnsmasqDeps{
		IsOpenWrt: func() bool { return true },
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			cmds = append(cmds, strings.Join(args, " "))
			if len(args) >= 2 && args[0] == "-q" && args[1] == "get" {
				return strings.Join(lists[args[2]], " "), nil
			}
			if len(args) >= 2 && (args[0] == "add_list" || args[0] == "del_list") {
				k, v, _ := strings.Cut(args[1], "=")
				if args[0] == "add_list" {
					lists[k] = append(lists[k], v)
				} else {
					lists[k] = slices.DeleteFunc(lists[k], func(x string) bool { return x == v })
				}
			}
			return "", nil
		},
		ReloadDnsmasq: func(context.Context) error { reloads++; return nil },
	}
	desired := homedomain.DnsmasqDesired{Enabled: true, Suffix: "home", LocalDNSPort: 5353, ExcludeTailscale: true}
	if ch, err := homedomain.ReconcileOpenWrtDnsmasq(t.Context(), desired, deps); err != nil || !ch || reloads != 1 ||
		!slices.Contains(lists["dhcp.@dnsmasq[0].rebind_domain"], "home") ||
		!slices.Contains(lists["dhcp.@dnsmasq[0].server"], "/home/127.0.0.1#5353") ||
		!slices.Contains(lists["dhcp.@dnsmasq[0].notinterface"], "tailscale0") {
		t.Fatalf("ReconcileOpenWrtDnsmasq #1: ch=%v err=%v rel=%d lists=%v", ch, err, reloads, lists)
	}
	for _, c := range cmds {
		if strings.Contains(c, "localservice") || strings.Contains(c, "rebind_protection") {
			t.Fatalf("forbidden global dnsmasq edit: %s", c)
		}
	}
	if ch2, err := homedomain.ReconcileOpenWrtDnsmasq(t.Context(), desired, deps); err != nil || ch2 || reloads != 1 {
		t.Fatalf("idempotency failed: ch2=%v rel=%d err=%v", ch2, reloads, err)
	}

	merged, add, del := homedomain.ComputeRewriteDiff(
		[]config.DNSRewriteRule{{Domain: "custom.example.com", Answer: "198.51.100.5"}, {Domain: "old.home", Answer: "192.0.2.88"}, {Domain: "*.old.home", Answer: "192.0.2.88"}},
		[]config.DNSRewriteRule{{Domain: "old.home", Answer: "192.0.2.88"}, {Domain: "*.old.home", Answer: "192.0.2.88"}},
		[]config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.0.2.10"}, {Domain: "*.nas.home", Answer: "192.0.2.10"}},
	)
	if len(del) != 2 || len(add) != 2 || len(merged) != 3 || merged[0].Domain != "custom.example.com" {
		t.Fatalf("ComputeRewriteDiff: merged=%+v add=%v del=%v", merged, add, del)
	}
}

type mockDNSEngine struct {
	localdns.Engine
	id        string
	name      string
	installed bool
	mu        sync.Mutex
	added     []config.DNSRewriteRule
	deleted   []config.DNSRewriteRule
}

func (m *mockDNSEngine) ID() string                 { return m.id }
func (m *mockDNSEngine) Meta() localdns.EngineMeta  { return localdns.EngineMeta{ID: m.id, Name: m.name} }
func (m *mockDNSEngine) IsInstalled() bool          { return m.installed }
func (m *mockDNSEngine) AddRewrite(_ context.Context, d, a string) error {
	m.mu.Lock()
	m.added = append(m.added, config.DNSRewriteRule{Domain: d, Answer: a})
	m.mu.Unlock()
	return nil
}
func (m *mockDNSEngine) DeleteRewrite(_ context.Context, d, a string) error {
	m.mu.Lock()
	m.deleted = append(m.deleted, config.DNSRewriteRule{Domain: d, Answer: a})
	m.mu.Unlock()
	return nil
}

func TestLANHTTPS_DNSOverrideRestoreAndSyncAll(t *testing.T) {
	t.Parallel()

	// 1. Device nas.home (192.168.1.20) upgraded to router lanIP (192.168.1.1) when proxied, restored when excluded or disabled.
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix: "home",
			Devices: []config.HomeDomainDevice{
				{Alias: "nas", IP: "192.168.1.20", Wildcard: true},
			},
		},
		DNS: config.ClientDNSConfig{
			Engine: "adguard",
			Rewrites: []config.DNSRewriteRule{
				{Domain: "custom.example.com", Answer: "198.51.100.5"},
				{Domain: "nas.home", Answer: "192.168.1.20"},
				{Domain: "*.nas.home", Answer: "192.168.1.20"},
			},
		},
	}

	prevManaged := homedomain.BuildCombinedManagedRewrites(cfg, "http://127.0.0.1:8090", "192.168.1.1")
	if !slices.Contains(prevManaged, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}) {
		t.Fatalf("expected direct nas.home before LANHTTPS enabled: %+v", prevManaged)
	}

	// Enable LAN HTTPS -> nas.home upgrades from 192.168.1.20 to 192.168.1.1; *.nas.home remains 192.168.1.20; singctl.home added.
	cfg.LANHTTPS = config.LANHTTPSConfig{Enabled: true, CertMode: config.LANHTTPSCertModeLocalCA}
	eng := &mockDNSEngine{id: "adguard", name: "AdGuard Home", installed: true}
	sbPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(sbPath, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[]},"route":{"rules":[{"protocol":"dns","action":"hijack-dns"}],"final":"#VPS"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	lists := map[string][]string{}
	dmDeps := homedomain.DnsmasqDeps{
		IsOpenWrt: func() bool { return true },
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "-q" && args[1] == "get" {
				return strings.Join(lists[args[2]], " "), nil
			}
			if len(args) >= 2 && (args[0] == "add_list" || args[0] == "del_list") {
				k, v, _ := strings.Cut(args[1], "=")
				if args[0] == "add_list" {
					lists[k] = append(lists[k], v)
				} else {
					lists[k] = slices.DeleteFunc(lists[k], func(x string) bool { return x == v })
				}
			}
			return "", nil
		},
		ReloadDnsmasq: func(context.Context) error { return nil },
	}

	res1 := homedomain.SyncAllReconcile(t.Context(), cfg, prevManaged, "home", homedomain.SyncAllDeps{
		Engine: eng, SingBoxConfigPath: sbPath, DnsmasqDeps: dmDeps, LANIP: "192.168.1.1", WebUIUpstream: "http://127.0.0.1:8090",
	})
	if len(res1.Warnings) > 0 || !res1.SingBoxPatched || !res1.DnsmasqChanged {
		t.Fatalf("SyncAllReconcile enable failed: %+v", res1)
	}
	if !slices.Contains(eng.deleted, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}) {
		t.Fatalf("expected old direct nas.home -> 192.168.1.20 to be deleted, deleted=%+v", eng.deleted)
	}
	if !slices.Contains(eng.added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.1"}) ||
		!slices.Contains(eng.added, config.DNSRewriteRule{Domain: "singctl.home", Answer: "192.168.1.1"}) {
		t.Fatalf("expected proxied nas.home and singctl.home -> 192.168.1.1 to be added, added=%+v", eng.added)
	}
	if !slices.Contains(cfg.DNS.Rewrites, config.DNSRewriteRule{Domain: "custom.example.com", Answer: "198.51.100.5"}) ||
		!slices.Contains(cfg.DNS.Rewrites, config.DNSRewriteRule{Domain: "*.nas.home", Answer: "192.168.1.20"}) {
		t.Fatalf("manual and wildcard rewrites must be preserved: %+v", cfg.DNS.Rewrites)
	}

	// Exclude nas.home from LAN HTTPS -> nas.home must revert to direct 192.168.1.20!
	prev2 := homedomain.BuildCombinedManagedRewrites(cfg, "http://127.0.0.1:8090", "192.168.1.1")
	eng.added, eng.deleted = nil, nil
	cfg.LANHTTPS.ExcludedHosts = []string{"nas.home"}
	homedomain.SyncAllReconcile(t.Context(), cfg, prev2, "home", homedomain.SyncAllDeps{
		Engine: eng, SingBoxConfigPath: sbPath, DnsmasqDeps: dmDeps, LANIP: "192.168.1.1", WebUIUpstream: "http://127.0.0.1:8090",
	})
	if !slices.Contains(eng.deleted, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.1"}) ||
		!slices.Contains(eng.added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}) {
		t.Fatalf("excluding nas.home must revert DNS to 192.168.1.20: del=%+v add=%+v", eng.deleted, eng.added)
	}

	// Test ComputeRewriteDiff cleans conflicting stale answer even when prevManaged was empty.
	mergedStale, addStale, delStale := homedomain.ComputeRewriteDiff(
		[]config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.168.1.20"}, {Domain: "custom.example.com", Answer: "198.51.100.5"}},
		nil,
		[]config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.168.1.1"}},
	)
	if !slices.Equal(delStale, []config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.168.1.20"}}) ||
		!slices.Equal(addStale, []config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.168.1.1"}}) ||
		len(mergedStale) != 2 {
		t.Fatalf("stale override diff failed: merged=%+v add=%+v del=%+v", mergedStale, addStale, delStale)
	}

	// 2. LANHTTPS enabled with ZERO home_domain devices + acme_cf domain still reconciles dnsmasq & sing-box and cleans up on disable.
	cfgNoDev := &config.Config{
		HomeDomain: config.HomeDomainConfig{Suffix: "home"},
		LANHTTPS:   config.LANHTTPSConfig{Enabled: true, CertMode: config.LANHTTPSCertModeACMECF, Domain: "lan.example.com", CFDNSKey: "cf-test-token"},
	}
	lists2 := map[string][]string{}
	dmDeps2 := homedomain.DnsmasqDeps{
		IsOpenWrt: func() bool { return true },
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "-q" && args[1] == "get" {
				return strings.Join(lists2[args[2]], " "), nil
			}
			if len(args) >= 2 && (args[0] == "add_list" || args[0] == "del_list") {
				k, v, _ := strings.Cut(args[1], "=")
				if args[0] == "add_list" {
					lists2[k] = append(lists2[k], v)
				} else {
					lists2[k] = slices.DeleteFunc(lists2[k], func(x string) bool { return x == v })
				}
			}
			return "", nil
		},
		ReloadDnsmasq: func(context.Context) error { return nil },
	}
	eng2 := &mockDNSEngine{id: "adguard", name: "AdGuard Home", installed: true}
	homedomain.SyncAllReconcile(t.Context(), cfgNoDev, nil, "home", homedomain.SyncAllDeps{
		Engine: eng2, SkipSingBoxPatch: true, DnsmasqDeps: dmDeps2, LANIP: "192.168.1.1", WebUIUpstream: "http://127.0.0.1:8090",
	})
	if !slices.Contains(lists2["dhcp.@dnsmasq[0].rebind_domain"], "home") ||
		!slices.Contains(lists2["dhcp.@dnsmasq[0].rebind_domain"], "lan.example.com") ||
		!slices.Contains(lists2["dhcp.@dnsmasq[0].server"], "/lan.example.com/127.0.0.1#5353") {
		t.Fatalf("expected dnsmasq rebind & server for home + lan.example.com, got %+v", lists2)
	}
	prevNoDev := homedomain.BuildCombinedManagedRewrites(cfgNoDev, "http://127.0.0.1:8090", "192.168.1.1")
	cfgNoDev.LANHTTPS.Enabled = false
	homedomain.SyncAllReconcile(t.Context(), cfgNoDev, prevNoDev, "home", homedomain.SyncAllDeps{
		Engine: eng2, SkipSingBoxPatch: true, DnsmasqDeps: dmDeps2, LANIP: "192.168.1.1", WebUIUpstream: "http://127.0.0.1:8090",
		PrevExtraDomains: []string{"lan.example.com"},
	})
	if len(cfgNoDev.DNS.Rewrites) != 0 || len(lists2["dhcp.@dnsmasq[0].rebind_domain"]) != 0 || len(lists2["dhcp.@dnsmasq[0].server"]) != 0 {
		t.Fatalf("disable should clean rewrites and dnsmasq entries: rewrites=%+v lists=%+v", cfgNoDev.DNS.Rewrites, lists2)
	}

	// 3. RecordIndex answers explicit acme_cf LAN HTTPS hosts outside .home suffix while still refusing unknown public domains.
	idx := homedomain.NewRecordIndex("home", []config.DNSRewriteRule{
		{Domain: "singctl.home", Answer: "100.64.0.1"},
		{Domain: "singctl.lan.example.com", Answer: "100.64.0.1"},
	})
	respOK, ok1 := idx.AnswerPacket(buildTestDNSQuery(t, 0x2222, "singctl.lan.example.com", homedomain.TypeA))
	if !ok1 || (respOK[3]&0x0f) != homedomain.RcodeNoError || binary.BigEndian.Uint16(respOK[6:8]) != 1 {
		t.Fatalf("expected explicit acme_cf host to answer RcodeNoError, ok=%v rcode=%d", ok1, respOK[3]&0x0f)
	}
	respRef, ok2 := idx.AnswerPacket(buildTestDNSQuery(t, 0x2223, "other.example.com", homedomain.TypeA))
	if !ok2 || (respRef[3]&0x0f) != homedomain.RcodeRefused {
		t.Fatalf("expected unknown public domain to be RcodeRefused, ok=%v rcode=%d", ok2, respRef[3]&0x0f)
	}
}
