// 文件职责：覆盖网关旁路由拓扑/回程路由/fw4/fw3/firewalld/RTNL/resolv 自愈、IPv6 主旁路由探测与托管协同测试。
package gateway_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/gateway"
	"singctl/internal/platform/rtnl"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func newTestCtrl(t *testing.T, mutators ...func(*gateway.Controller)) *gateway.Controller {
	t.Helper()
	c := &gateway.Controller{
		StateDir: t.TempDir(), FW4IncludeRoot: t.TempDir(),
		Prober: func() gateway.TopologyInfo {
			return gateway.TopologyInfo{LANIP: "192.168.100.2", LANCIDR: "192.168.100.0/24", LANIface: "br-lan", CurrentGatewayIP: "192.168.100.1", SuggestedMainRouterIP: "192.168.100.1"}
		},
		Exec: func(string, ...string) ([]byte, error) { return nil, nil },
	}
	for _, fn := range mutators {
		fn(c)
	}
	return c
}

func uciMapExec(state map[string]string, cmds *[]string, extra func(name string, args []string) ([]byte, error, bool)) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		line := strings.TrimSpace(name + " " + strings.Join(args, " "))
		if cmds != nil {
			*cmds = append(*cmds, line)
		}
		if extra != nil {
			if out, err, ok := extra(name, args); ok {
				return out, err
			}
		}
		if name == "uci" && len(args) >= 3 && args[0] == "-q" && args[1] == "get" {
			if v, ok := state[args[2]]; ok {
				return []byte(v + "\n"), nil
			}
			return []byte(""), os.ErrNotExist
		}
		if name == "uci" && len(args) >= 2 && args[0] == "set" {
			if k, v, ok := strings.Cut(args[1], "="); ok {
				state[k] = v
			}
		}
		if name == "uci" && len(args) >= 3 && args[0] == "-q" && args[1] == "delete" {
			delete(state, args[2])
		}
		return nil, nil
	}
}

func TestTopologyValidationAndNFTRender(t *testing.T) {
	t.Parallel()
	proc := "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0164A8C0\t0003\neth0\t0064A8C0\t00000000\t0001\n"
	if iface, gw, ok := gateway.ParseProcNetRouteDefault(proc); !ok || iface != "eth0" || gw != "192.168.100.1" {
		t.Fatalf("ParseProcNetRouteDefault = (%q, %q, %v)", iface, gw, ok)
	}
	for _, tc := range []struct {
		cidr, gw, want string
		looped         bool
	}{
		{"192.168.100.2/24", "192.168.100.1", "192.168.100.1", false},
		{"192.168.100.2/24", "192.168.100.2", "192.168.100.1", true},
		{"192.168.100.1/24", "", "192.168.100.254", false},
	} {
		if s, l := gateway.DeriveSuggestedMainRouterIP(tc.cidr, tc.gw); s != tc.want || l != tc.looped {
			t.Fatalf("DeriveSuggestedMainRouterIP(%q,%q) = (%q, %v)", tc.cidr, tc.gw, s, l)
		}
	}

	topo := gateway.TopologyInfo{LANIP: "192.168.100.2", LANCIDR: "192.168.100.0/24", LANIface: "eth0", CurrentGatewayIP: "192.168.100.1", SuggestedMainRouterIP: "192.168.100.1"}
	if _, err := gateway.ResolveAndValidate(config.GatewayConfig{}, topo); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []config.GatewayConfig{
		{Mode: "auto"}, {Mode: gateway.ModeSide, MainRouterIP: "192.168.100.2"}, {Mode: gateway.ModeSide, MainRouterIP: "127.0.0.1"},
		{Mode: gateway.ModeSide, MainRouterIP: "224.0.0.1"}, {Mode: gateway.ModeSide, MainRouterIP: "fe80::1"},
		{Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1; id"}, {Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1", LANIface: "eth0; rm -rf /"},
	} {
		if _, err := gateway.ResolveAndValidate(bad, topo); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
	plan, err := gateway.ResolveAndValidate(config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1"}, topo)
	if err != nil || plan.Mode != gateway.ModeSide || plan.MainRouterIP != "192.168.100.1" || plan.LANIface != "eth0" {
		t.Fatalf("ResolveAndValidate = (%+v, %v)", plan, err)
	}

	nftInt := gateway.BuildSideRouterNFT(gateway.ResolvedPlan{Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1", LANIP: "192.168.100.2", LANCIDR: "192.168.100.0/24", LANIface: "eth0", InterceptLocalDNS: true})
	for _, w := range []string{"add table inet singctl-side", "flush table inet singctl-side", "th dport 53 tproxy to :7895 meta mark set 0x1 accept", "tcp flags syn tcp option maxseg size set rt mtu", `oifname "eth0" ip saddr { 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 } ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 } masquerade`} {
		if !strings.Contains(nftInt, w) {
			t.Fatalf("nft missing %q:\n%s", w, nftInt)
		}
	}
	nftOWRT := gateway.BuildSideRouterNFT(gateway.ResolvedPlan{Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1", LANIP: "192.168.100.2", LANCIDR: "192.168.100.0/24", LANIface: "br-lan"})
	if strings.Contains(nftOWRT, "dport 53") || strings.Contains(nftOWRT, "chain prerouting") || !strings.Contains(nftOWRT, `oifname "br-lan"`) {
		t.Fatalf("unexpected OpenWrt nft:\n%s", nftOWRT)
	}

	var kvs []string
	for _, kv := range gateway.BuildSideRouterSysctls("br-lan", true) {
		kvs = append(kvs, kv.Key+"="+kv.Value)
	}
	for _, w := range []string{"net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.br-lan.rp_filter=0", "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.br-lan.send_redirects=0", "net.bridge.bridge-nf-call-iptables=0", "net.bridge.bridge-nf-call-ip6tables=0"} {
		if !slices.Contains(kvs, w) {
			t.Fatalf("missing sysctl %q", w)
		}
	}
}

func TestController_MainFW4ThrowRoutesAndResolvSelfHeal(t *testing.T) {
	t.Parallel()
	var cmds []string
	cMain := newTestCtrl(t, func(c *gateway.Controller) { c.Exec = uciMapExec(nil, &cmds, nil) })
	testkit.AssertNoErr(t, cMain.Apply(t.Context(), config.GatewayConfig{Mode: gateway.ModeMain}))
	for _, cmd := range cmds {
		if strings.Contains(cmd, "route replace default") || strings.Contains(cmd, "nft -f") {
			t.Fatalf("main mode executed %q", cmd)
		}
	}

	cmds = nil
	cSide := newTestCtrl(t, func(c *gateway.Controller) {
		c.Exec = uciMapExec(nil, &cmds, func(name string, args []string) ([]byte, error, bool) {
			if name+" "+strings.Join(args, " ") == "ip -4 route show table 100" {
				return []byte("local default dev lo scope host\n"), nil, true
			}
			return nil, nil, false
		})
	})
	testkit.AssertNoErr(t, cSide.Apply(t.Context(), config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1"}))
	for _, w := range []string{"ip -4 route replace throw 192.168.0.0/16 table 100", "ip -4 route replace throw 100.64.0.0/10 table 100", "ip -4 route replace throw 192.168.100.0/24 table 100", "ip -4 route replace local default dev lo table 101"} {
		if !slices.Contains(cmds, w) {
			t.Fatalf("missing %q in %v", w, cmds)
		}
	}
	fw4Checks := map[string][]string{
		"input":   {`meta mark 0x1 accept comment "singctl-side"`, `meta mark 0x2 accept comment "singctl-side"`, `iifname "br-lan" accept comment "singctl-side"`},
		"forward": {`iifname "br-lan" accept comment "singctl-side"`, `oifname "br-lan" accept comment "singctl-side"`},
	}
	for ch, wants := range fw4Checks {
		p := filepath.Join(cSide.FW4IncludeRoot, "chain-pre", ch, gateway.FW4IncludeFileName)
		testkit.AssertPerm0600(t, p)
		raw, _ := os.ReadFile(p)
		for _, w := range wants {
			if !strings.Contains(string(raw), w) {
				t.Fatalf("%s missing %q", p, w)
			}
		}
	}
	testkit.AssertNoErr(t, cSide.Teardown(t.Context()))
	for ch := range fw4Checks {
		if _, err := os.Stat(filepath.Join(cSide.FW4IncludeRoot, "chain-pre", ch, gateway.FW4IncludeFileName)); !os.IsNotExist(err) {
			t.Fatalf("fw4 include %s not removed", ch)
		}
	}

	if gateway.ParseProcNetUDPHasLANPort53("192.168.100.2", "  sl  local_address rem_address   st\n   1: 3500007F:0035 00000000:0000 07\n", "") ||
		!gateway.ParseProcNetUDPHasLANPort53("192.168.100.2", "  sl  local_address rem_address   st\n   1: 00000000:0035 00000000:0000 07\n", "") {
		t.Fatal("ParseProcNetUDPHasLANPort53 mismatch")
	}
	for _, tc := range []struct {
		name, fname, orig, wantSub, forbidSub string
		hasLocalDNS                           bool
	}{
		{"self_ip_poisoned", "resolv.conf.auto", "nameserver 192.168.100.2\nnameserver 127.0.0.1\n", "223.5.5.5", "", true},
		{"private_gw_converged", "resolv.conf.auto", "nameserver 192.168.100.1\n", "223.5.5.5", "192.168.100.1", true},
		{"cgnat_magicdns_preserved", "resolv.conf.auto", "nameserver 100.100.100.100\n", "100.100.100.100", "", true},
		{"debian_private_converged", "resolv.conf", "nameserver 192.168.100.1\n", "223.5.5.5", "192.168.100.1", false},
		{"debian_stub_preserved", "resolv.conf", "nameserver 127.0.0.53\n", "127.0.0.53", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolvPath := filepath.Join(t.TempDir(), tc.fname)
			_ = os.WriteFile(resolvPath, []byte(tc.orig), 0644)
			c := newTestCtrl(t, func(c *gateway.Controller) {
				c.ResolvGuardPath = resolvPath
				c.Prober = func() gateway.TopologyInfo {
					return gateway.TopologyInfo{LANIP: "192.168.100.2", LANCIDR: "192.168.100.0/24", LANIface: "br-lan", CurrentGatewayIP: "192.168.100.1", HasLocalDNSListener: tc.hasLocalDNS}
				}
			})
			testkit.AssertNoErr(t, c.Apply(t.Context(), config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.168.100.1"}))
			healed, _ := os.ReadFile(resolvPath)
			if !strings.Contains(string(healed), tc.wantSub) || (tc.forbidSub != "" && strings.Contains(string(healed), tc.forbidSub)) {
				t.Fatalf("healed = %q", healed)
			}
			testkit.AssertNoErr(t, c.Teardown(t.Context()))
			if rest, _ := os.ReadFile(resolvPath); string(rest) != tc.orig {
				t.Fatalf("restored = %q", rest)
			}
		})
	}
}

func TestController_FW3FirewalldCrossSubnetAndRTNL(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	fw3Script := filepath.Join(tmp, "etc", "singctl", "singctl-side.fw3.sh")
	var fw3Cmds []string
	hasInclude := false
	cFW3 := newTestCtrl(t, func(c *gateway.Controller) {
		c.FW4IncludeRoot, c.FW3IncludePath = filepath.Join(tmp, "missing-fw4"), fw3Script
		c.IsOpenWrt, c.HasCommand = func() bool { return true }, func(n string) bool { return n == "iptables" || n == "uci" || n == "ip" }
		c.Prober = func() gateway.TopologyInfo { return gateway.TopologyInfo{LANIP: "192.168.55.88", LANCIDR: "192.168.55.0/24", LANIface: "br-lan", CurrentGatewayIP: "192.168.55.1", HasLocalDNSListener: true} }
		c.Exec = func(name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			fw3Cmds = append(fw3Cmds, cmd)
			if name == "iptables" && len(args) > 0 && args[0] == "-C" {
				return nil, os.ErrNotExist
			}
			if cmd == "uci set firewall.singctl_side=include" {
				hasInclude = true
			}
			if cmd == "uci -q get firewall.singctl_side" && !hasInclude {
				return nil, os.ErrNotExist
			}
			return nil, nil
		}
	})
	testkit.AssertNoErr(t, cFW3.Apply(t.Context(), config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.168.55.1"}))
	joinedFW3 := strings.Join(fw3Cmds, "\n")
	for _, w := range []string{"iptables -I INPUT 1 -i br-lan -m comment --comment singctl-side -j ACCEPT", "iptables -I FORWARD 1 -i br-lan -m comment --comment singctl-side -j ACCEPT", "iptables -I FORWARD 1 -o br-lan -m comment --comment singctl-side -j ACCEPT", "uci set firewall.singctl_side=include", "uci set firewall.singctl_side.path=" + fw3Script, "uci commit firewall"} {
		if !strings.Contains(joinedFW3, w) {
			t.Fatalf("fw3 missing %q", w)
		}
	}
	testkit.AssertPerm0600(t, fw3Script)
	if sc, _ := os.ReadFile(fw3Script); !strings.Contains(string(sc), "SINGCTL_SIDE_FWD") || !strings.Contains(string(sc), "SINGCTL_SIDE_NAT") || !strings.Contains(string(sc), "MASQUERADE") {
		t.Fatalf("fw3 script:\n%s", sc)
	}
	fw3Cmds = nil
	testkit.AssertNoErr(t, cFW3.Teardown(t.Context()))
	if _, err := os.Stat(fw3Script); !os.IsNotExist(err) || !strings.Contains(strings.Join(fw3Cmds, "\n"), "uci delete firewall.singctl_side") {
		t.Fatalf("fw3 teardown: %v", fw3Cmds)
	}

	var fwdCmds []string
	cFWD := newTestCtrl(t, func(c *gateway.Controller) {
		c.FW4IncludeRoot, c.FW3IncludePath = filepath.Join(tmp, "m-fw4"), filepath.Join(tmp, "m-fw3")
		c.HasCommand = func(n string) bool { return n == "nft" || n == "ip" || n == "sysctl" }
		c.Prober = func() gateway.TopologyInfo { return gateway.TopologyInfo{LANIP: "192.168.50.10", LANCIDR: "192.168.50.0/24", LANIface: "eth0", CurrentGatewayIP: "192.168.50.1"} }
		c.Exec = func(name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			fwdCmds = append(fwdCmds, cmd)
			switch cmd {
			case "nft list table inet fw4":
				return nil, os.ErrNotExist
			case "nft list table inet firewalld":
				return []byte("table inet firewalld {\n\tchain filter_INPUT {\n\t}\n\tchain filter_FORWARD {\n\t}\n}\n"), nil
			case "nft -a list chain inet firewalld filter_INPUT":
				return []byte("table inet firewalld {\n\tchain filter_INPUT {\n\t\tmeta mark 0x1 accept comment \"singctl-side\" # handle 101\n\t}\n}\n"), nil
			case "nft -a list chain inet firewalld filter_FORWARD":
				return []byte("table inet firewalld {\n\tchain filter_FORWARD {\n\t\tiifname \"eth0\" accept comment \"singctl-side\" # handle 202\n\t}\n}\n"), nil
			case "sysctl -n net.ipv4.ip_forward":
				return []byte("1\n"), nil
			}
			return nil, nil
		}
	})
	testkit.AssertNoErr(t, cFWD.Apply(t.Context(), config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.168.50.1"}))
	joinedFWD := strings.Join(fwdCmds, "\n")
	for _, w := range []string{"nft insert rule inet firewalld filter_INPUT meta mark 0x1 accept comment singctl-side", "nft insert rule inet firewalld filter_FORWARD iifname eth0 accept comment singctl-side", "nft insert rule inet firewalld filter_FORWARD oifname eth0 accept comment singctl-side"} {
		if !strings.Contains(joinedFWD, w) {
			t.Fatalf("firewalld missing %q", w)
		}
	}
	fwdCmds = nil
	testkit.AssertNoErr(t, cFWD.Teardown(t.Context()))
	if jf := strings.Join(fwdCmds, "\n"); !strings.Contains(jf, "nft delete rule inet firewalld filter_INPUT handle 101") || !strings.Contains(jf, "nft delete rule inet firewalld filter_FORWARD handle 202") {
		t.Fatalf("firewalld teardown:\n%s", jf)
	}

	mockMgr, uciCS := servicemgr.NewMock(), map[string]string{"dhcp.@dnsmasq[0].localservice": "1"}
	var csCmds, nonOWRTCmds, rtnlCmds []string
	cCS := newTestCtrl(t, func(c *gateway.Controller) {
		c.ServiceMgr, c.IsOpenWrt = mockMgr, func() bool { return true }
		c.Prober = func() gateway.TopologyInfo { return gateway.TopologyInfo{LANIP: "192.168.55.88", LANCIDR: "192.168.55.0/24", LANIface: "eth0", CurrentGatewayIP: "192.168.55.1", HasLocalDNSListener: true} }
		c.Exec = uciMapExec(uciCS, &csCmds, nil)
	})
	gwCS := config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.168.55.1"}
	testkit.AssertNoErr(t, cCS.Apply(t.Context(), gwCS))
	for _, w := range []string{"ip -4 route replace 10.0.0.0/8 via 192.168.55.1 dev eth0 metric 200", "ip -4 route replace 172.16.0.0/12 via 192.168.55.1 dev eth0 metric 200", "ip -4 route replace 192.168.0.0/16 via 192.168.55.1 dev eth0 metric 200", "uci set dhcp.@dnsmasq[0].localservice=0", "uci commit dhcp"} {
		if !slices.Contains(csCmds, w) {
			t.Fatalf("cross-subnet missing %q", w)
		}
	}
	testkit.AssertPerm0600(t, filepath.Join(cCS.StateDir, "return_routes.json"), filepath.Join(cCS.StateDir, "dnsmasq.orig.json"))
	csCmds = nil
	testkit.AssertNoErr(t, cCS.Apply(t.Context(), gwCS))
	if strings.Contains(strings.Join(csCmds, "\n"), "uci set dhcp.@dnsmasq[0].localservice") || len(mockMgr.Calls()) != 1 {
		t.Fatalf("second cross-subnet Apply not idempotent: %v", csCmds)
	}
	csCmds = nil
	testkit.AssertNoErr(t, cCS.Teardown(t.Context()))
	if uciCS["dhcp.@dnsmasq[0].localservice"] != "1" || len(mockMgr.Calls()) != 2 || !slices.Contains(csCmds, "ip -4 route del 192.168.0.0/16 via 192.168.55.1 dev eth0 metric 200") {
		t.Fatalf("cross-subnet teardown: %v %v", uciCS, mockMgr.Calls())
	}
	cNonO := newTestCtrl(t, func(c *gateway.Controller) {
		c.IsOpenWrt = func() bool { return false }
		c.Prober = func() gateway.TopologyInfo { return gateway.TopologyInfo{LANIP: "192.168.55.88", LANCIDR: "192.168.55.0/24", LANIface: "eth0"} }
		c.Exec = uciMapExec(nil, &nonOWRTCmds, nil)
	})
	testkit.AssertNoErr(t, cNonO.Apply(t.Context(), gwCS))
	if strings.Contains(strings.Join(nonOWRTCmds, "\n"), "uci ") || !slices.Contains(nonOWRTCmds, "ip -4 route replace 192.168.0.0/16 via 192.168.55.1 dev eth0 metric 200") {
		t.Fatalf("non-OpenWrt cmds: %v", nonOWRTCmds)
	}

	mockRTNL := rtnl.NewMockClient()
	mockRTNL.DefaultRoutes[4] = rtnl.DefaultRoute{Family: 4, Gateway: netip.MustParseAddr("192.0.2.1"), IfIndex: 2, IfName: "br-lan"}
	mockRTNL.DefaultRoutes[6] = rtnl.DefaultRoute{Family: 6, Gateway: netip.MustParseAddr("fe80::1"), IfIndex: 3, IfName: "pppoe-wan"}
	mockRTNL.Addresses = []rtnl.InterfaceAddr{{IfIndex: 2, IfName: "br-lan", IsUp: true, Prefix: netip.MustParsePrefix("2001:db8:cafe:1::1/64")}}
	mockRTNL.LocalTables[[2]int{4, 100}], mockRTNL.LocalTables[[2]int{6, 100}] = true, true
	cRTNL := newTestCtrl(t, func(c *gateway.Controller) {
		c.RTNL, c.IsOpenWrt, c.IPv6KernelProbe = mockRTNL, func() bool { return false }, func() (bool, bool) { return true, true }
		c.Prober = func() gateway.TopologyInfo { return gateway.TopologyInfo{LANIP: "192.0.2.2", LANCIDR: "192.0.2.0/24", LANIface: "br-lan", CurrentGatewayIP: "192.0.2.1", SuggestedMainRouterIP: "192.0.2.1"} }
		c.Exec = uciMapExec(nil, &rtnlCmds, nil)
	})
	testkit.AssertNoErr(t, cRTNL.Apply(t.Context(), config.GatewayConfig{Mode: gateway.ModeSide, MainRouterIP: "192.0.2.1"}))
	if def, ok, _ := mockRTNL.GetDefaultRoute(4); !ok || def.Gateway.String() != "192.0.2.1" || !slices.Contains(mockRTNL.EnsuredThrows(), netip.MustParsePrefix("192.0.2.0/24")) || len(mockRTNL.ReplacedUnicastRoutes()) < 3 {
		t.Fatalf("RTNL state mismatch: %+v", def)
	}
	if v6 := cRTNL.ProbeIPv6Status(t.Context(), config.GatewayConfig{Mode: "main", IPv6Mode: "cn_only"}, gateway.TopologyInfo{LANIP: "192.0.2.2", LANCIDR: "192.0.2.0/24", LANIface: "br-lan"}); !v6.WANHasDefaultV6 || len(v6.LANPrefixes) == 0 || v6.LANPrefixes[0] != "2001:db8:cafe:1::/64" {
		t.Fatalf("RTNL IPv6 status: %+v", v6)
	}
	testkit.AssertNoErr(t, cRTNL.Teardown(t.Context()))
	if len(mockRTNL.DeletedUnicastRoutes()) != 3 {
		t.Fatalf("expected 3 deleted RTNL routes, got %+v", mockRTNL.DeletedUnicastRoutes())
	}
	for _, cmd := range rtnlCmds {
		if strings.HasPrefix(cmd, "ip ") {
			t.Fatalf("RTNL mode spawned `ip`: %q", cmd)
		}
	}
}

func TestIPv6_PDHostSyncMTKSafetyAndStatus(t *testing.T) {
	t.Parallel()
	if pfx, mask, ok := gateway.ParseOpenWrtIfstatusPDPrefix([]byte(`{"up":true,"ipv6-prefix":[{"address":"2001:db8:abcd::","mask":60}]}`)); !ok || pfx != "2001:db8:abcd::/60" || mask != 60 {
		t.Fatalf("ParseOpenWrtIfstatusPDPrefix = (%q, %d, %v)", pfx, mask, ok)
	}
	if _, _, ok := gateway.ParseOpenWrtIfstatusPDPrefix([]byte(`{"up":true}`)); ok {
		t.Fatal("expected ok=false when ipv6-prefix missing")
	}

	for _, tc := range []struct {
		name, lanIP, lanCIDR string
		mtk, alreadyMatched  bool
	}{
		{"standard_openwrt", "192.168.1.1", "192.168.1.0/24", false, false},
		{"mtk_mt_wifi_safe", "192.168.29.1", "192.168.29.0/24", true, false},
		{"idempotent_uci_noop", "192.168.31.1", "192.168.31.0/24", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			backup := filepath.Join(dir, "ipv6-uci-backup.json")
			uci := map[string]string{"network.lan.delegate": "0", "network.lan.ip6assign": "64", "dhcp.@dnsmasq[0].filter_aaaa": "1"}
			if tc.alreadyMatched {
				uci["network.lan.delegate"], uci["dhcp.@dnsmasq[0].filter_aaaa"] = "1", "0"
			}
			var cmds []string
			c := newTestCtrl(t, func(c *gateway.Controller) {
				c.StateDir, c.IPv6BackupPath, c.IsOpenWrt, c.HasProprietaryMTKWifi = dir, backup, func() bool { return true }, func() bool { return tc.mtk }
				c.Prober = func() gateway.TopologyInfo { return gateway.TopologyInfo{LANIP: tc.lanIP, LANCIDR: tc.lanCIDR, LANIface: "br-lan"} }
				c.Exec = uciMapExec(uci, &cmds, func(name string, args []string) ([]byte, error, bool) {
					if name+" "+strings.Join(args, " ") == "ifstatus wan_6" {
						return []byte(`{"up":true,"ipv6-prefix":[{"address":"2001:db8:10::","mask":60}]}`), nil, true
					}
					return nil, nil, false
				})
			})
			if _, err := c.SyncIPv6Host(t.Context(), config.GatewayConfig{Mode: "side", MainRouterIP: "192.168.1.254", IPv6Mode: "cn_only"}); err == nil {
				t.Fatal("side router must reject non-off IPv6")
			}
			resOn, err := c.SyncIPv6Host(t.Context(), config.GatewayConfig{Mode: "main", IPv6Mode: "cn_only"})
			testkit.AssertNoErr(t, err)
			testkit.AssertPerm0600(t, backup)
			if tc.alreadyMatched && (slices.Contains(cmds, "uci commit network") || slices.Contains(cmds, "ubus call network reload")) {
				t.Fatalf("idempotent UCI ran reload: %v", cmds)
			} else if tc.mtk && (slices.Contains(cmds, "ubus call network reload") || !slices.Contains(cmds, "ubus call network.interface.lan renew") || !slices.ContainsFunc(resOn.Actions, func(a string) bool { return strings.Contains(a, "MediaTek") })) {
				t.Fatalf("MTK reload failed: %v %v", cmds, resOn.Actions)
			} else if !tc.alreadyMatched && !tc.mtk && (!resOn.OpenWrtAutoApplied || !slices.Contains(cmds, "ubus call network reload") || !slices.Contains(cmds, "uci set dhcp.@dnsmasq[0].dnsforwardmax=1024")) {
				t.Fatalf("standard enable: %+v %v", resOn, cmds)
			}

			cmds = nil
			resOff, err := c.SyncIPv6Host(t.Context(), config.GatewayConfig{Mode: "main", IPv6Mode: "off"})
			testkit.AssertNoErr(t, err)
			if !resOff.RestoredFromBackup {
				t.Fatal("expected RestoredFromBackup=true")
			}
			if _, err := os.Stat(backup); !os.IsNotExist(err) {
				t.Fatal("backup not removed")
			}
			if tc.mtk && (slices.Contains(cmds, "ubus call network reload") || !slices.Contains(cmds, "/etc/init.d/odhcpd reload")) {
				t.Fatalf("MTK restore: %v", cmds)
			}
			if tc.alreadyMatched && (slices.Contains(cmds, "uci commit network") || slices.Contains(cmds, "ubus call network reload")) {
				t.Fatalf("idempotent restore reload: %v", cmds)
			}
		})
	}

	dirBF := t.TempDir()
	bfPath := filepath.Join(dirBF, "ipv6-uci-backup.json")
	testkit.WriteFile0600(t, bfPath, []byte(`{"keys":{"network.lan.delegate":{"set":true,"value":"0"}}}`))
	raDNS, topoBF := "1", gateway.TopologyInfo{LANIP: "192.168.1.1", LANCIDR: "192.168.1.0/24", LANIface: "br-lan"}
	cBF := newTestCtrl(t, func(c *gateway.Controller) {
		c.StateDir, c.IPv6BackupPath, c.IsOpenWrt, c.Prober = dirBF, bfPath, func() bool { return true }, func() gateway.TopologyInfo { return topoBF }
		c.Exec = func(name string, args ...string) ([]byte, error) {
			switch strings.TrimSpace(name + " " + strings.Join(args, " ")) {
			case "uci -q get dhcp.lan.ra", "uci -q get dhcp.lan.dhcpv6":
				return []byte("server\n"), nil
			case "uci -q get dhcp.lan.ra_dns":
				return []byte(raDNS + "\n"), nil
			case "uci -q get dhcp.lan.dns_service":
				return []byte("0\n"), nil
			case "uci -q get dhcp.@dnsmasq[0].dnsforwardmax":
				return []byte("1024\n"), nil
			case "ifstatus wan_6":
				return []byte(`{"up":true,"ipv6-prefix":[{"address":"2001:db8:10::","mask":60}]}`), nil
			}
			return nil, os.ErrNotExist
		}
	})
	gwBF := config.GatewayConfig{Mode: "main", IPv6Mode: "cn_only"}
	if st := cBF.ProbeIPv6Status(t.Context(), gwBF, topoBF); !st.RADNSAnnounce || st.DnsmasqForwardMax != "1024" {
		t.Fatalf("RADNSAnnounce = %+v", st)
	}
	raDNS = "0"
	if cBF.ProbeIPv6Status(t.Context(), gwBF, topoBF).RADNSAnnounce {
		t.Fatal("expected RADNSAnnounce=false")
	}
	_, err := cBF.SyncIPv6Host(t.Context(), gwBF)
	testkit.AssertNoErr(t, err)
	if raw, _ := os.ReadFile(bfPath); !strings.Contains(string(raw), `"network.lan.delegate"`) || !strings.Contains(string(raw), `"dhcp.@dnsmasq[0].dnsforwardmax"`) {
		t.Fatalf("backfill missing:\n%s", raw)
	}

	for _, tc := range []struct {
		name, mode, wantWarn string
		kernel               func() (bool, bool)
		probe                func(string) (bool, string, []string)
		wantAvail            bool
	}{
		{"side_lan_gua", "side", "已通过 LAN 口", nil, func(string) (bool, string, []string) { return false, "2001:db8:10::2", []string{"2001:db8:10::/64"} }, true},
		{"side_no_gua", "side", "LAN 口未检测到公网 IPv6", nil, func(string) (bool, string, []string) { return false, "", nil }, false},
		{"side_kernel_off", "side", "系统内核已禁用 IPv6", func() (bool, bool) { return false, false }, func(string) (bool, string, []string) { return false, "", nil }, false},
		{"main_needs_wan", "main", "WAN 口暂未检测到公网 IPv6", nil, func(string) (bool, string, []string) { return false, "2001:db8:10::2", []string{"2001:db8:10::/64"} }, false},
	} {
		c := &gateway.Controller{
			IsOpenWrt: func() bool { return false }, IPv6IfaceProbe: tc.probe, IPv6KernelProbe: tc.kernel,
			Exec: func(name string, args ...string) ([]byte, error) {
				if strings.TrimSpace(name+" "+strings.Join(args, " ")) == "ip -6 route show default" {
					return []byte("default via fe80::1 dev eth0 proto static\n"), nil
				}
				return nil, os.ErrNotExist
			},
		}
		st := c.ProbeIPv6Status(t.Context(), config.GatewayConfig{Mode: tc.mode, MainRouterIP: "192.168.1.1"}, gateway.TopologyInfo{LANIface: "eth0"})
		if st.HasPublicIPv6 != tc.wantAvail || !slices.ContainsFunc(st.Warnings, func(w string) bool { return strings.Contains(w, tc.wantWarn) }) {
			t.Fatalf("%s: status=%+v", tc.name, st)
		}
	}
}

func TestDelegatedSideRouter_ValidationProbeAndCleanup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw, want string
		wantErr   bool
	}{
		{"  ", "", false}, {" 192.168.55.88 ", "192.168.55.88", false},
		{"192.168.55.1", "", true}, {"127.0.0.1", "", true}, {"0.0.0.0", "", true}, {"255.255.255.255", "", true},
		{"224.0.0.1", "", true}, {"fe80::1", "", true}, {"8.8.8.8", "", true}, {"192.168.55.88;id", "", true},
	} {
		got, err := gateway.ValidateSideRouterIP(tc.raw, "192.168.55.1")
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Fatalf("ValidateSideRouterIP(%q) = (%q, %v)", tc.raw, got, err)
		}
	}

	if st := gateway.ProbeSideRouterStatus(t.Context(), "", gateway.SideRouterProbeDeps{}); st.Configured || st.Online {
		t.Fatalf("empty side router: %+v", st)
	}
	stFull := gateway.ProbeSideRouterStatus(t.Context(), "192.168.55.88", gateway.SideRouterProbeDeps{
		DialTCP: func(_ context.Context, addr string) (time.Duration, error) {
			if strings.HasSuffix(addr, ":8090") {
				return 2 * time.Millisecond, nil
			}
			return time.Millisecond, nil
		},
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			if len(args) >= 2 && args[1] == "dhcp.lan.ignore" {
				return "1\n", nil
			}
			return "", errors.New("not found")
		},
	})
	if !stFull.Configured || !stFull.Online || !stFull.WebUIReady || !stFull.DNSReady || stFull.LatencyMs != 1 || stFull.LANDHCPMode != "side_dhcp" {
		t.Fatalf("stFull = %+v", stFull)
	}
	stDNS := gateway.ProbeSideRouterStatus(t.Context(), "192.168.55.88", gateway.SideRouterProbeDeps{
		DialTCP: func(_ context.Context, addr string) (time.Duration, error) {
			if strings.HasSuffix(addr, ":53") {
				return 3 * time.Millisecond, nil
			}
			return 0, errors.New("refused")
		},
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			if len(args) >= 2 && args[1] == "dhcp.lan.dhcp_option" {
				return "3,192.168.55.88 6,192.168.55.88\n", nil
			}
			return "", errors.New("not set")
		},
	})
	if !stDNS.Online || !stDNS.DNSReady || stDNS.WebUIReady || stDNS.LANDHCPMode != "main_dhcp_option" {
		t.Fatalf("stDNS = %+v", stDNS)
	}
	if stOff := gateway.ProbeSideRouterStatus(t.Context(), "192.168.55.88", gateway.SideRouterProbeDeps{
		DialTCP: func(context.Context, string) (time.Duration, error) { return 0, errors.New("timeout") },
		RunUCI:  func(context.Context, ...string) (string, error) { return "0\n", nil },
	}); !stOff.Configured || stOff.Online || stOff.LANDHCPMode != "main_local" {
		t.Fatalf("stOff = %+v", stOff)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if !gateway.ProbeSideRouterStatus(t.Context(), "192.168.55.88", gateway.SideRouterProbeDeps{
				DialTCP: func(context.Context, string) (time.Duration, error) { return 2 * time.Millisecond, nil },
				RunUCI:  func(context.Context, ...string) (string, error) { return "1\n", nil },
			}).Online {
				t.Error("concurrent probe expected online")
			}
		})
	}
	wg.Wait()

	var mu sync.Mutex
	var calls []string
	gateway.CleanupLocalTProxyTables(t.Context(), func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock(); calls = append(calls, name+" "+strings.Join(args, " ")); mu.Unlock()
		return nil, nil
	})
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "nft delete table inet sing-box") || !strings.Contains(joined, "iptables -t mangle -D PREROUTING -j SING_BOX") {
		t.Fatalf("CleanupLocalTProxyTables:\n%s", joined)
	}
}
