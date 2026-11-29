// 文件职责：覆盖 VLAN DHCPv4/procd 重启编排、Bridge L2 直通、旁路由 PBR 与 fw4/fw3/runtime 防火墙同步、Sibling 隔离及并发安全测试。
package vlan_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
	"singctl/internal/vlan"
)

type procdMockManager struct {
	*servicemgr.MockManager
	reloadErr  map[string]error
	restartErr error
}

func (p *procdMockManager) Kind() servicemgr.InitKind { return servicemgr.InitProcd }
func (p *procdMockManager) Reload(ctx context.Context, name string) error {
	_ = p.MockManager.Reload(ctx, name)
	return p.reloadErr[name]
}
func (p *procdMockManager) Restart(ctx context.Context, name string) error {
	_ = p.MockManager.Restart(ctx, name)
	if name == "dnsmasq" && p.restartErr != nil {
		return p.restartErr
	}
	return nil
}

func TestVLAN_DHCPv4ReloadAndSiblingIsolation(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	svc := vlan.NewService(vlan.Env{
		IsOpenWrt: func() bool { return true }, SideRouterIP: "192.168.55.88", ProxyBypassFile: filepath.Join(tmpDir, "vlan-proxy-bypass.list"),
		ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth0", "br-lan", "lan1", "lan2", "lan3", "lan4"}, nil },
		BatchUCI:      func(context.Context, []string) error { return nil }, ReloadNetwork: func(context.Context) error { return nil },
		RunUCI: uciShowFn(map[string]string{
			"network":  "network.loopback=interface\nnetwork.loopback.device='lo'\nnetwork.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='lan1' 'lan2' 'lan3' 'lan4'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.55.1'\nnetwork.lan.netmask='255.255.255.0'\nnetwork.wan=interface\nnetwork.wan.device='eth0'\nnetwork.wan.proto='dhcp'\n",
			"firewall": "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.@zone[0].network='lan'\n",
			"dhcp":     "dhcp.lan=dhcp\ndhcp.lan.interface='lan'\n",
		}),
	})
	prev, err := svc.PreviewSave(t.Context(), "192.168.55.50", vlan.SaveSegmentRequest{
		ID: "baidu_lan", VLANID: 8, IPAddr: "192.168.89.1", Netmask: "255.255.255.0", DHCPStart: 100, DHCPLimit: 150, LeaseTime: "12h",
		ProxyMode: vlan.ProxyModeDirect, Ports: map[string]string{"lan3": vlan.PortModeAccess}, Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true},
	})
	if err != nil || !prev.Valid || !slices.Contains(prev.UCICommands, "set dhcp.baidu_lan.dhcpv4='server'") {
		t.Fatalf("PreviewSave = (%+v, %v)", prev, err)
	}
	_, err = svc.CommitSave(t.Context(), "192.168.55.50", vlan.SaveSegmentRequest{
		ID: "baidu_lan", VLANID: 8, IPAddr: "192.168.89.1", Netmask: "255.255.255.0", DHCPStart: 100, DHCPLimit: 150, LeaseTime: "12h",
		ProxyMode: vlan.ProxyModeSideRouter, DHCPDNS: []string{"192.168.55.88", "223.5.5.5"}, Ports: map[string]string{"lan3": vlan.PortModeAccess},
		Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true},
	})
	testkit.AssertNoErr(t, err)
	testkit.AssertPerm0600(t, filepath.Join(tmpDir, "vlan-proxy-bypass.list"), filepath.Join(tmpDir, "vlan-dns-bypass.list"), filepath.Join(tmpDir, "vlan-side-routes.list"))

	m1 := &procdMockManager{MockManager: servicemgr.NewMock()}
	testkit.AssertNoErr(t, vlan.ReloadOpenWrtServices(t.Context(), m1, time.Millisecond))
	if !slices.Equal(m1.Calls(), []string{"reload network", "reload firewall", "restart dnsmasq"}) {
		t.Fatalf("calls = %v", m1.Calls())
	}
	m2 := &procdMockManager{MockManager: servicemgr.NewMock(), reloadErr: map[string]error{"firewall": errors.New("fw boom")}, restartErr: errors.New("dns boom")}
	if err := vlan.ReloadOpenWrtServices(t.Context(), m2, time.Millisecond); err == nil || !strings.Contains(err.Error(), "fw boom") || !strings.Contains(err.Error(), "dns boom") ||
		!slices.Equal(m2.Calls(), []string{"reload network", "reload firewall", "restart dnsmasq"}) {
		t.Fatalf("aggregated error = %v calls=%v", err, m2.Calls())
	}
	m3 := servicemgr.NewMock()
	testkit.AssertNoErr(t, vlan.ReloadOpenWrtServices(t.Context(), m3, time.Millisecond))
	if len(m3.Calls()) != 0 {
		t.Fatalf("non-procd calls = %v", m3.Calls())
	}
}

func TestVLAN_FW4AndFW3Includes_BridgeL2DNSAndNoMasq(t *testing.T) {
	t.Parallel()
	fw4Root := t.TempDir()
	var cmds, cmdsFW3 []string
	rFW4 := func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		switch line {
		case "nft --version":
			return []byte("nftables v1.0.9"), nil
		case "nft -a list chain inet fw4 forward":
			return []byte("table inet fw4 {\n\tchain forward {\n\t\tiifname \"br-lan\" oifname \"br-lan\" accept comment \"singctl-vlan-br-l2\" # handle 77\n\t}\n}\n"), nil
		}
		return nil, nil
	}
	testkit.AssertNoErr(t, vlan.SyncBridgeVLANL2Forward(t.Context(), true, fw4Root, filepath.Join(t.TempDir(), "unused.fw3.sh"), rFW4))
	l2NFT := filepath.Join(fw4Root, "chain-pre", "forward", "singctl-vlan-br-l2.nft")
	testkit.AssertPerm0600(t, l2NFT)
	if raw, _ := os.ReadFile(l2NFT); !strings.Contains(string(raw), `iifname "br-lan" oifname "br-lan" accept comment "singctl-vlan-br-l2"`) {
		t.Fatalf("l2 nft:\n%s", raw)
	}
	if j := strings.Join(cmds, "\n"); !strings.Contains(j, "nft delete rule inet fw4 forward handle 77") || !strings.Contains(j, "nft insert rule inet fw4 forward iifname br-lan oifname br-lan accept comment singctl-vlan-br-l2") {
		t.Fatalf("l2 fw4 cmds:\n%s", j)
	}

	fw3L2 := filepath.Join(t.TempDir(), "etc", "singctl", "vlan-br-l2.fw3.sh")
	uciSet := map[string]bool{}
	rFW3 := func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmdsFW3 = append(cmdsFW3, line)
		switch {
		case line == "nft --version":
			return nil, errors.New("no nft")
		case name == "uci" && len(args) == 3 && args[0] == "-q" && args[1] == "get" && !uciSet[args[2]]:
			return nil, os.ErrNotExist
		case name == "uci" && len(args) >= 2 && args[0] == "set" && strings.HasSuffix(args[1], "=include"):
			k, _, _ := strings.Cut(args[1], "=")
			uciSet[k] = true
		case name == "uci" && len(args) >= 2 && args[0] == "delete":
			delete(uciSet, args[1])
		case line == "iptables -w 2 -S FORWARD":
			return []byte("-A FORWARD -i br-lan -o br-lan -m comment --comment singctl-vlan-br-l2 -j ACCEPT\n"), nil
		}
		return nil, nil
	}
	testkit.AssertNoErr(t, vlan.SyncBridgeVLANL2Forward(t.Context(), true, filepath.Join(t.TempDir(), "no-fw4"), fw3L2, rFW3))
	testkit.AssertPerm0600(t, fw3L2)
	if raw, _ := os.ReadFile(fw3L2); strings.Contains(string(raw), "exit ") || strings.Contains(string(raw), "\nexit\n") || !strings.Contains(string(raw), "for ipt in iptables ip6tables") {
		t.Fatalf("fw3 L2 script:\n%s", raw)
	}
	if j := strings.Join(cmdsFW3, "\n"); !strings.Contains(j, "uci set firewall.singctl_vlan_br_l2=include") || !strings.Contains(j, "uci commit firewall") {
		t.Fatalf("fw3 L2 cmds:\n%s", j)
	}

	_ = os.WriteFile(fw3L2, []byte("# stale\n"), 0600)
	cmds = nil
	testkit.AssertNoErr(t, vlan.SyncBridgeVLANL2Forward(t.Context(), false, fw4Root, fw3L2, func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		switch line {
		case "nft --version":
			return []byte("nftables v1.0.9"), nil
		case "nft -a list chain inet fw4 forward":
			return []byte("\t\tiifname \"br-lan\" oifname \"br-lan\" accept comment \"singctl-vlan-br-l2\" # handle 99\n"), nil
		case "iptables -w 2 -S FORWARD", "ip6tables -w 2 -S FORWARD":
			return []byte("-A FORWARD -i br-lan -o br-lan -m comment --comment singctl-vlan-br-l2 -j ACCEPT\n"), nil
		case "uci -q get firewall.singctl_vlan_br_l2":
			return []byte("include"), nil
		}
		return nil, nil
	}))
	for _, p := range []string{l2NFT, fw3L2} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s not deleted", p)
		}
	}

	dnsRules := []vlan.VLANDNSBypassRule{{CIDR: "192.168.89.0/24", DNSIPs: []string{"192.168.55.88"}}, {CIDR: "192.168.34.0/24", DNSIPs: []string{"223.5.5.5", "192.168.55.88"}}}
	missingRoot := filepath.Join(t.TempDir(), "missing-nft.d")
	testkit.AssertNoErr(t, vlan.SyncFW4DNSBypassInclude(missingRoot, dnsRules))
	testkit.AssertNoErr(t, vlan.SyncFW4SideNoMasqInclude(missingRoot, []string{"192.168.89.0/24"}))
	if _, err := os.Stat(missingRoot); !os.IsNotExist(err) {
		t.Fatal("missingRoot created")
	}

	fw4 := filepath.Join(t.TempDir(), "nft.d")
	_ = os.MkdirAll(fw4, 0755)
	cidrs := []string{"192.168.89.0/24", "192.168.34.0/24"}
	testkit.AssertNoErr(t, vlan.SyncFW4DNSBypassInclude(fw4, dnsRules))
	testkit.AssertNoErr(t, vlan.SyncFW4SideDNSBypassInclude(fw4, "192.168.55.88", cidrs))
	testkit.AssertNoErr(t, vlan.SyncFW4SideNoMasqInclude(fw4, append(slices.Clone(cidrs), "192.168.89.0/24")))

	dnsNFT, sideDNSNFT, noMasqNFT := filepath.Join(fw4, "chain-pre", "dstnat", "singctl-vlan-dns.nft"), filepath.Join(fw4, "chain-pre", "dstnat", "singctl-side-dns.nft"), filepath.Join(fw4, "chain-pre", "srcnat_lan", "singctl-side-nomasq.nft")
	testkit.AssertPerm0600(t, dnsNFT, sideDNSNFT, noMasqNFT)
	if r, _ := os.ReadFile(dnsNFT); !strings.Contains(string(r), `ip saddr 192.168.89.0/24 ip daddr 192.168.55.88 meta l4proto { tcp, udp } th dport 53 accept comment "singctl-vlan-dns"`) {
		t.Fatalf("dnsNFT:\n%s", r)
	}
	if r, _ := os.ReadFile(sideDNSNFT); !strings.Contains(string(r), `ip saddr { 192.168.34.0/24, 192.168.89.0/24 }`) || !strings.Contains(string(r), `ip daddr 192.168.55.88`) {
		t.Fatalf("sideDNSNFT:\n%s", r)
	}
	if r, _ := os.ReadFile(noMasqNFT); !strings.Contains(string(r), `ip saddr { 192.168.34.0/24, 192.168.89.0/24 } accept comment "singctl-side-nomasq"`) {
		t.Fatalf("noMasqNFT:\n%s", r)
	}

	fw3Dir := t.TempDir()
	dnsFW3, sideDNSFW3, noMasqFW3 := filepath.Join(fw3Dir, "vlan-dns.fw3.sh"), filepath.Join(fw3Dir, "side-dns.fw3.sh"), filepath.Join(fw3Dir, "nomasq.fw3.sh")
	testkit.AssertNoErr(t, vlan.SyncFW3DNSBypassInclude(dnsFW3, dnsRules, rFW3))
	testkit.AssertNoErr(t, vlan.SyncFW3SideDNSBypassInclude(sideDNSFW3, "192.168.55.88", cidrs, rFW3))
	testkit.AssertNoErr(t, vlan.SyncFW3SideNoMasqInclude(noMasqFW3, cidrs, rFW3))
	testkit.AssertPerm0600(t, dnsFW3, sideDNSFW3, noMasqFW3)
	if r, _ := os.ReadFile(dnsFW3); !strings.Contains(string(r), "iptables -w 2 -t nat -I PREROUTING 1 -s 192.168.89.0/24 -d 192.168.55.88 -p udp --dport 53") || !strings.Contains(string(r), "iptables -w 2 -t mangle -I SING_BOX 1") {
		t.Fatalf("dnsFW3:\n%s", r)
	}
	if r, _ := os.ReadFile(sideDNSFW3); !strings.Contains(string(r), "-s 192.168.55.88/32") || !strings.Contains(string(r), "-d 192.168.55.88/32") {
		t.Fatalf("sideDNSFW3:\n%s", r)
	}
	if r, _ := os.ReadFile(noMasqFW3); !strings.Contains(string(r), "postrouting_lan_rule") || !strings.Contains(string(r), "singctl-side-nomasq") {
		t.Fatalf("noMasqFW3:\n%s", r)
	}

	testkit.AssertNoErr(t, vlan.SyncFW4SideDNSBypassInclude(fw4, "192.168.55.88", nil))
	if r, _ := os.ReadFile(sideDNSNFT); !strings.Contains(string(r), "ip saddr 192.168.55.88") || strings.Contains(string(r), "192.168.89.0/24") {
		t.Fatalf("delegated sideDNSNFT:\n%s", r)
	}
	testkit.AssertNoErr(t, vlan.SyncFW3SideDNSBypassInclude(sideDNSFW3, "192.168.55.88", nil, rFW3))

	for _, bad := range [][]vlan.VLANDNSBypassRule{{{CIDR: "192.168.89.0/24; id", DNSIPs: []string{"192.168.55.88"}}}, {{CIDR: "192.168.89.0/24", DNSIPs: []string{"127.0.0.1"}}}, {{CIDR: "192.168.89.0/24", DNSIPs: []string{"192.168.55.88$(id)"}}}} {
		if vlan.SyncFW4DNSBypassInclude(fw4, bad) == nil || vlan.SyncFW3DNSBypassInclude(dnsFW3, bad, rFW3) == nil {
			t.Fatalf("expected DNS bypass error for %+v", bad)
		}
	}
	for _, tc := range []struct {
		ip    string
		cidrs []string
	}{{"192.168.55.88;rm", cidrs}, {"127.0.0.1", cidrs}, {"192.168.55.88", []string{"192.168.89.0/24;id"}}} {
		if vlan.SyncFW4SideDNSBypassInclude(fw4, tc.ip, tc.cidrs) == nil || vlan.SyncFW3SideDNSBypassInclude(sideDNSFW3, tc.ip, tc.cidrs, rFW3) == nil {
			t.Fatalf("expected side DNS error for %+v", tc)
		}
	}
	if vlan.SyncFW4SideNoMasqInclude(fw4, []string{"192.168.89.0/24; rm -rf /"}) == nil || vlan.SyncFW3SideNoMasqInclude(noMasqFW3, []string{"192.168.89.0/24; id"}, rFW3) == nil {
		t.Fatal("expected no-masq injection rejected")
	}
	allInc := []string{dnsNFT, sideDNSNFT, noMasqNFT, dnsFW3, sideDNSFW3, noMasqFW3}
	for _, f := range allInc {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("valid file %s vanished", f)
		}
	}

	cmdsFW3 = nil
	testkit.AssertNoErr(t, vlan.SyncFW4DNSBypassInclude(fw4, nil))
	testkit.AssertNoErr(t, vlan.SyncFW4SideDNSBypassInclude(fw4, "", nil))
	testkit.AssertNoErr(t, vlan.SyncFW4SideNoMasqInclude(fw4, nil))
	testkit.AssertNoErr(t, vlan.SyncFW3DNSBypassInclude(dnsFW3, nil, rFW3))
	testkit.AssertNoErr(t, vlan.SyncFW3SideDNSBypassInclude(sideDNSFW3, "", nil, rFW3))
	testkit.AssertNoErr(t, vlan.SyncFW3SideNoMasqInclude(noMasqFW3, nil, rFW3))
	for _, f := range allInc {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("file %s not removed", f)
		}
	}
	if jf := strings.Join(cmdsFW3, "\n"); !strings.Contains(jf, "uci delete firewall.singctl_vlan_dns") ||
		!strings.Contains(jf, "uci delete firewall.singctl_vlan_side_dns") || !strings.Contains(jf, "uci delete firewall.singctl_vlan_nomasq") {
		t.Fatalf("missing UCI delete in:\n%s", jf)
	}
}

func TestVLAN_RuntimeSideRoutesDNSBypassAndRetry(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var cmds []string
	runnerPBR := func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		mu.Lock(); cmds = append(cmds, line); mu.Unlock()
		if line == "ip -4 rule show" {
			return []byte("0:\tfrom all lookup local\n18810:\tfrom 192.168.89.0/24 lookup 188\n32766:\tfrom all lookup main\n"), nil
		}
		return nil, nil
	}
	spec := vlan.VLANSideRouteSpec{SideRouterIP: "192.168.55.88", CIDRs: []string{"192.168.89.0/24", "192.168.34.0/24"}}
	testkit.AssertNoErr(t, vlan.ApplyRuntimeSideRoutes(t.Context(), spec, runnerPBR))
	jp := strings.Join(cmds, "\n")
	for _, w := range []string{"ip -4 rule del pref 18810", "ip -4 route flush table 188", "ip -4 route replace throw 10.0.0.0/8 table 188", "ip -4 route replace default via 192.168.55.88 table 188", "ip -4 rule add from 192.168.34.0/24 lookup 188 pref 18810", "ip -4 rule add from 192.168.89.0/24 lookup 188 pref 18811"} {
		if !strings.Contains(jp, w) {
			t.Fatalf("missing PBR cmd %q:\n%s", w, jp)
		}
	}
	cmds = nil
	testkit.AssertNoErr(t, vlan.SuspendRuntimeSideRoutes(t.Context(), runnerPBR))
	if !strings.Contains(strings.Join(cmds, "\n"), "ip -4 rule del pref 18810") || strings.Contains(strings.Join(cmds, "\n"), "default via") {
		t.Fatalf("SuspendRuntimeSideRoutes:\n%s", strings.Join(cmds, "\n"))
	}
	for _, bad := range []vlan.VLANSideRouteSpec{{SideRouterIP: "192.168.55.88;rm -rf /", CIDRs: []string{"192.168.89.0/24"}}, {SideRouterIP: "192.168.55.88", CIDRs: []string{"127.0.0.0/8"}}} {
		if _, err := vlan.NormalizeSideRouteSpec(bad); err == nil {
			t.Fatalf("expected NormalizeSideRouteSpec error for %+v", bad)
		}
	}
	srFile := filepath.Join(t.TempDir(), "vlan-side-routes.list")
	var wgFile sync.WaitGroup
	for range 6 {
		wgFile.Go(func() {
			if err := vlan.WriteSideRouteSpec(srFile, spec); err != nil {
				t.Errorf("write failed: %v", err)
			}
			if got := vlan.ReadSideRouteSpec(srFile); got.SideRouterIP != "192.168.55.88" {
				t.Errorf("read failed: %+v", got)
			}
		})
	}
	wgFile.Wait()

	var nftCmds []string
	testkit.AssertNoErr(t, vlan.ApplyRuntimeSideDNSBypass(t.Context(), "192.168.55.88", []string{"192.168.89.0/24"}, func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		nftCmds = append(nftCmds, line)
		switch line {
		case "nft -a list chain inet dnsmasq prerouting":
			return []byte("table inet dnsmasq {\n\tchain prerouting {\n\t\tip saddr 192.168.99.0/24 meta l4proto { tcp, udp } th dport 53 accept comment \"singctl-side-dns\" # handle 11\n\t\tip saddr 192.168.77.0/24 ip daddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 accept comment \"singctl-vlan-dns\" # handle 12\n\t\tmeta nfproto { ipv4, ipv6 } udp dport 53 counter redirect to :53 comment \"DNSMASQ HIJACK\" # handle 99\n\t}\n}\n"), nil
		case "nft -a list chain inet fw4 dstnat":
			return []byte("table inet fw4 {\n\tchain dstnat {\n\t\tip saddr 192.168.99.0/24 meta l4proto { tcp, udp } th dport 53 accept comment \"singctl-side-dns\" # handle 21\n\t}\n}\n"), nil
		case "nft -a list chain inet sing-box prerouting":
			return []byte("table inet sing-box {\n\tchain prerouting {\n\t\tmeta l4proto { tcp, udp } th dport 53 tproxy to :7895 # handle 55\n\t}\n}\n"), nil
		}
		return nil, context.DeadlineExceeded
	}))
	testkit.AssertNoErr(t, vlan.ApplyRuntimeDNSBypass(t.Context(), []vlan.VLANDNSBypassRule{{CIDR: "192.168.34.0/24", DNSIPs: []string{"223.5.5.5"}}}, func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		nftCmds = append(nftCmds, line)
		if line == "nft -a list chain inet dnsmasq prerouting" {
			return []byte("table inet dnsmasq {\n\tchain prerouting {\n\t\tip saddr 192.168.77.0/24 ip daddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 accept comment \"singctl-vlan-dns\" # handle 12\n\t}\n}\n"), nil
		}
		if line == "nft -a list chain inet fw4 dstnat" {
			return []byte("table inet fw4 {\n\tchain dstnat {\n\t}\n}\n"), nil
		}
		return nil, context.DeadlineExceeded
	}))
	jn := strings.Join(nftCmds, "\n")
	for _, w := range []string{"nft delete rule inet dnsmasq prerouting handle 11", "nft delete rule inet fw4 dstnat handle 21", "nft delete rule inet dnsmasq prerouting handle 12", "nft insert rule inet dnsmasq prerouting ip saddr 192.168.89.0/24", "nft insert rule inet fw4 dstnat ip saddr 192.168.89.0/24", "nft insert rule inet sing-box prerouting ip saddr 192.168.89.0/24", "nft insert rule inet fw4 dstnat ip saddr 192.168.34.0/24 ip daddr 223.5.5.5"} {
		if !strings.Contains(jn, w) {
			t.Fatalf("missing nft dns cmd %q", w)
		}
	}
	if strings.Contains(jn, "handle 99") || strings.Contains(jn, "handle 55") {
		t.Fatalf("deleted non-singctl handle:\n%s", jn)
	}

	for _, tc := range []struct {
		name, nftSrc, nftFwd, iptOut string
		wantApply, forbid, wantSusp  []string
	}{
		{"fw3_postrouting", "", "", "-N postrouting_lan_rule\n-A postrouting_lan_rule -s 192.168.99.0/24 -m comment --comment \"singctl-side-nomasq\" -j ACCEPT\n-A postrouting_lan_rule -s 192.168.10.0/24 -j ACCEPT\n",
			[]string{"iptables -t nat -D postrouting_lan_rule -s 192.168.99.0/24", "iptables -t nat -I postrouting_lan_rule 1 -s 192.168.34.0/24", "iptables -t nat -I postrouting_lan_rule 1 -s 192.168.89.0/24"},
			[]string{"-D postrouting_lan_rule -s 192.168.10.0/24"}, []string{"iptables -t nat -D postrouting_lan_rule -s 192.168.99.0/24"}},
		{"fw4_srcnat_lan", "table inet fw4 {\n\tchain srcnat_lan {\n\t\tip saddr 192.168.99.0/24 accept comment \"singctl-side-nomasq\" # handle 42\n\t\tip saddr 192.168.10.0/24 masquerade # handle 99\n\t}\n}\n", "", "",
			[]string{"nft delete rule inet fw4 srcnat_lan handle 42", "nft insert rule inet fw4 srcnat_lan ip saddr 192.168.89.0/24 accept comment singctl-side-nomasq"},
			[]string{"handle 99"}, []string{"nft delete rule inet fw4 srcnat_lan handle 42"}},
		{"fw4_forward_offload", "table inet fw4 {\n\tchain srcnat_lan {\n\t}\n}\n", "table inet fw4 {\n\tchain forward {\n\t\tct state established,related accept comment \"singctl-side-nomasq\" # handle 77\n\t\tmeta l4proto { tcp, udp } flow add @ft # handle 88\n\t}\n}\n", "",
			[]string{"nft delete rule inet fw4 forward handle 77", "nft insert rule inet fw4 forward ip daddr 192.168.89.0/24 ct state established,related accept comment singctl-side-nomasq", "nft insert rule inet fw4 forward ip saddr 192.168.89.0/24 ct state established,related accept comment singctl-side-nomasq"},
			[]string{"handle 88"}, []string{"nft delete rule inet fw4 forward handle 77"}},
		{"fw4_forward_no_offload", "table inet fw4 {\n\tchain srcnat_lan {\n\t}\n}\n", "table inet fw4 {\n\tchain forward {\n\t\tip daddr 192.168.99.0/24 ct state established,related accept comment \"singctl-side-nomasq\" # handle 75\n\t\tct state established,related accept # handle 55\n\t}\n}\n", "",
			[]string{"nft delete rule inet fw4 forward handle 75"}, []string{"nft insert rule inet fw4 forward", "handle 55"}, []string{"nft delete rule inet fw4 forward handle 75"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m sync.Mutex
			var log []string
			retErr := func(s string) ([]byte, error) { if s == "" { return nil, context.DeadlineExceeded }; return []byte(s), nil }
			r := func(_ context.Context, name string, args ...string) ([]byte, error) {
				line := name + " " + strings.Join(args, " ")
				m.Lock(); log = append(log, line); m.Unlock()
				switch line {
				case "ip -4 rule show":
					return []byte("18810:\tfrom 192.168.89.0/24 lookup 188\n"), nil
				case "nft -a list chain inet fw4 srcnat_lan":
					return retErr(tc.nftSrc)
				case "nft -a list chain inet fw4 forward":
					return retErr(tc.nftFwd)
				case "iptables -t nat -S postrouting_lan_rule":
					return retErr(tc.iptOut)
				}
				return nil, nil
			}
			testkit.AssertNoErr(t, vlan.ApplyRuntimeSideRoutes(t.Context(), vlan.VLANSideRouteSpec{SideRouterIP: "192.168.55.88", CIDRs: []string{"192.168.89.0/24", "192.168.34.0/24"}}, r))
			ja := strings.Join(log, "\n")
			for _, w := range tc.wantApply {
				if !strings.Contains(ja, w) {
					t.Fatalf("missing %q in:\n%s", w, ja)
				}
			}
			for _, f := range tc.forbid {
				if strings.Contains(ja, f) {
					t.Fatalf("forbidden %q in:\n%s", f, ja)
				}
			}
			log = nil
			testkit.AssertNoErr(t, vlan.SuspendRuntimeSideRoutes(t.Context(), r))
			for _, w := range tc.wantSusp {
				if !strings.Contains(strings.Join(log, "\n"), w) {
					t.Fatalf("suspend missing %q", w)
				}
			}
		})
	}

	var rMu sync.Mutex
	var natRules, chainRules []string
	var inFlight atomic.Int32
	var overlap atomic.Bool
	serRunner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if inFlight.Add(1) > 1 {
			overlap.Store(true)
		}
		defer inFlight.Add(-1)
		time.Sleep(time.Millisecond)
		line := name + " " + strings.Join(args, " ")
		switch {
		case line == "ip -4 rule show":
			return []byte("18810:\tfrom 192.168.89.0/24 lookup 188\n"), nil
		case strings.HasPrefix(line, "ip -4 "):
			return nil, nil
		case line == "iptables -t nat -S PREROUTING":
			rMu.Lock(); defer rMu.Unlock()
			return []byte(strings.Join(append([]string{"-P PREROUTING ACCEPT"}, natRules...), "\n") + "\n"), nil
		case strings.HasPrefix(line, "iptables -t nat -D PREROUTING "):
			rule := "-A PREROUTING " + strings.Replace(strings.TrimPrefix(line, "iptables -t nat -D PREROUTING "), "singctl-side-dns", `"singctl-side-dns"`, 1)
			rMu.Lock(); if i := slices.Index(natRules, rule); i >= 0 { natRules = append(natRules[:i], natRules[i+1:]...) }; rMu.Unlock()
			return nil, nil
		case strings.HasPrefix(line, "iptables -t nat -I PREROUTING 1 "):
			rule := "-A PREROUTING " + strings.Replace(strings.TrimPrefix(line, "iptables -t nat -I PREROUTING 1 "), "singctl-side-dns", `"singctl-side-dns"`, 1)
			rMu.Lock(); natRules = append([]string{rule}, natRules...); rMu.Unlock()
			return nil, nil
		case line == "iptables -t nat -S postrouting_lan_rule":
			rMu.Lock(); defer rMu.Unlock()
			return []byte(strings.Join(append([]string{"-N postrouting_lan_rule"}, chainRules...), "\n") + "\n"), nil
		case strings.HasPrefix(line, "iptables -t nat -D postrouting_lan_rule "):
			rule := "-A postrouting_lan_rule " + strings.TrimPrefix(line, "iptables -t nat -D postrouting_lan_rule ")
			rMu.Lock(); if i := slices.Index(chainRules, rule); i >= 0 { chainRules = append(chainRules[:i], chainRules[i+1:]...) }; rMu.Unlock()
			return nil, nil
		case strings.HasPrefix(line, "iptables -t nat -I postrouting_lan_rule 1 "):
			rule := "-A postrouting_lan_rule " + strings.TrimPrefix(line, "iptables -t nat -I postrouting_lan_rule 1 ")
			rMu.Lock(); chainRules = append([]string{rule}, chainRules...); rMu.Unlock()
			return nil, nil
		}
		return nil, context.DeadlineExceeded
	}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			switch i % 3 {
			case 0:
				_ = vlan.ApplyRuntimeSideRoutes(t.Context(), vlan.VLANSideRouteSpec{SideRouterIP: "192.168.55.88", CIDRs: []string{"192.168.89.0/24"}}, serRunner)
			case 1:
				_ = vlan.SuspendRuntimeSideRoutes(t.Context(), serRunner)
			default:
				_ = vlan.ApplyRuntimeDNSBypass(t.Context(), []vlan.VLANDNSBypassRule{{CIDR: "192.168.34.0/24", DNSIPs: []string{"223.5.5.5"}}}, serRunner)
			}
		})
	}
	wg.Wait()
	if overlap.Load() {
		t.Fatal("runtime firewall mutations overlapped")
	}
	testkit.AssertNoErr(t, vlan.ApplyRuntimeSideRoutes(t.Context(), vlan.VLANSideRouteSpec{SideRouterIP: "192.168.55.88"}, serRunner))
	if rMu.Lock(); strings.Contains(strings.Join(natRules, "\n"), "192.168.89.0/24") || !strings.Contains(strings.Join(natRules, "\n"), "192.168.55.88/32") {
		rMu.Unlock(); t.Fatalf("delegated mode natRules = %v", natRules)
	}
	rMu.Unlock()

	att := 0
	testkit.AssertNoErr(t, vlan.ApplySideRoutesWithRetry(t.Context(), spec, 5, 2*time.Millisecond, func(context.Context, vlan.VLANSideRouteSpec) error {
		att++; if att < 3 { return os.ErrInvalid }; return nil
	}))
	if att != 3 {
		t.Fatalf("retry attempts = %d", att)
	}
	ctxC, cancel := context.WithCancel(t.Context())
	attC := 0
	if err := vlan.ApplySideRoutesWithRetry(ctxC, spec, 5, time.Second, func(context.Context, vlan.VLANSideRouteSpec) error { attC++; cancel(); return os.ErrInvalid }); err == nil || attC != 1 {
		t.Fatalf("cancel abort failed: %d %v", attC, err)
	}
	attE := 0
	if err := vlan.ApplySideRoutesWithRetry(t.Context(), spec, 3, time.Millisecond, func(context.Context, vlan.VLANSideRouteSpec) error { attE++; return os.ErrInvalid }); err == nil || attE != 3 {
		t.Fatalf("exhaust failed: %d %v", attE, err)
	}
}
