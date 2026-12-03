// 文件职责：以表驱动 TDD 覆盖 VLAN 上级私网与 Tailscale 全量隔离规则（fw3/fw4 add_list、IPv6 fc00::/7、PPPoE/公网 WAN、重复保存幂等、自定义私网/Tailscale DNS 放行顺序、回读解析及旁路由隔离规则）。
package vlan_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/internal/testkit"
	"singctl/internal/vlan"
)

func newIsolationTestEnv(t *testing.T, wanIP string, extraFW string, extraNet string) vlan.Env {
	t.Helper()
	dir := t.TempDir()
	addrs := map[string]string{
		"br-lan":    "192.168.29.1/24",
		"br-lan.28": "192.168.20.1/24",
	}
	if wanIP != "" {
		addrs["eth1"] = wanIP
	}
	netUCI := "network.loopback=interface\nnetwork.loopback.device='lo'\nnetwork.loopback.proto='static'\nnetwork.loopback.ipaddr='127.0.0.1'\n" +
		"network.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='lan1' 'lan2' 'lan3' 'lan4'\n" +
		"network.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.29.1'\nnetwork.lan.netmask='255.255.255.0'\n" +
		"network.wan=interface\nnetwork.wan.proto='pppoe'\nnetwork.wan.device='eth1'\n" +
		"network.@bridge-vlan[0]=bridge-vlan\nnetwork.@bridge-vlan[0].device='br-lan'\nnetwork.@bridge-vlan[0].vlan='28'\nnetwork.@bridge-vlan[0].ports='lan3:u*'\n" +
		"network.iot=interface\nnetwork.iot.proto='static'\nnetwork.iot.device='br-lan.28'\nnetwork.iot.ipaddr='192.168.20.1'\nnetwork.iot.netmask='255.255.255.0'\n" +
		extraNet
	fwUCI := "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.@zone[0].network='lan'\n" +
		"firewall.@zone[1]=zone\nfirewall.@zone[1].name='wan'\nfirewall.@zone[1].network='wan' 'wan6'\n" +
		"firewall.singctl_zone_iot=zone\nfirewall.singctl_zone_iot.name='iot'\nfirewall.singctl_zone_iot.network='iot'\n" +
		"firewall.singctl_fwd_wan_iot=forwarding\nfirewall.singctl_fwd_wan_iot.src='iot'\nfirewall.singctl_fwd_wan_iot.dest='wan'\n" +
		extraFW
	dhcpUCI := "dhcp.lan=dhcp\ndhcp.lan.interface='lan'\ndhcp.iot=dhcp\ndhcp.iot.interface='iot'\n"
	return vlan.Env{
		IsOpenWrt:       func() bool { return true },
		ProxyBypassFile: filepath.Join(dir, "vlan-proxy-bypass.list"),
		DNSBypassFile:   filepath.Join(dir, "vlan-dns-bypass.list"),
		SideRoutesFile:  filepath.Join(dir, "vlan-side-routes.list"),
		BoardJSONPath:   "/etc/board.json",
		ReadFile: func(p string) ([]byte, error) {
			if p == "/etc/board.json" {
				return []byte(n60BoardJSON), nil
			}
			return nil, os.ErrNotExist
		},
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth1", "lan1", "lan2", "lan3", "lan4", "br-lan", "br-lan.28"}, nil },
		ReadIPv4Addrs: func() (map[string]string, error) { return addrs, nil },
		RunUCI:        uciShowFn(map[string]string{"network": netUCI, "wireless": "", "dhcp": dhcpUCI, "firewall": fwUCI}),
		BatchUCI:      func(context.Context, []string) error { return nil },
		ReloadNetwork: func(context.Context) error { return nil },
	}
}

func TestVLAN_BlockUpstreamLAN_AllWANModesAndFW3ListFormat(t *testing.T) {
	t.Parallel()
	wantCIDRs := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	for _, tc := range []struct {
		name      string
		wanIP     string
		forbidStr string
	}{
		{"pppoe_empty_wan_subnet", "", ""},
		{"private_dhcp_wan", "192.168.1.151/24", ""},
		{"public_isp_wan_never_blocked", "203.0.113.10/24", "dest_ip='203.0.113.0/24'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := vlan.NewService(newIsolationTestEnv(t, tc.wanIP, "", ""))
			prev, err := svc.PreviewSave(t.Context(), "192.168.29.50", vlan.SaveSegmentRequest{
				ID: "guest", DisplayName: "访客网", VLANID: 30, IPAddr: "192.168.30.1", ProxyMode: vlan.ProxyModeDirect,
				Ports:  map[string]string{"lan4": vlan.PortModeAccess},
				Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
			})
			testkit.AssertNoErr(t, err)
			if !prev.Valid {
				t.Fatalf("expected valid preview, errors=%v", prev.Errors)
			}
			joined := strings.Join(prev.UCICommands, "\n")
			for _, want := range []string{
				"set firewall.singctl_block_up_guest=rule",
				"set firewall.singctl_block_up_guest.name='SingCtl-Block-Upstream-guest'",
				"set firewall.singctl_block_up_guest.src='guest'",
				"set firewall.singctl_block_up_guest.dest='wan'",
				"set firewall.singctl_block_up_guest.family='ipv4'",
				"set firewall.singctl_block_up_guest.proto='all'",
				"set firewall.singctl_block_up_guest.target='REJECT'",
				"set firewall.singctl_block_up6_guest=rule",
				"set firewall.singctl_block_up6_guest.name='SingCtl-Block-Upstream6-guest'",
				"set firewall.singctl_block_up6_guest.src='guest'",
				"set firewall.singctl_block_up6_guest.dest='wan'",
				"set firewall.singctl_block_up6_guest.family='ipv6'",
				"set firewall.singctl_block_up6_guest.dest_ip='fc00::/7'",
				"set firewall.singctl_block_up6_guest.proto='all'",
				"set firewall.singctl_block_up6_guest.target='REJECT'",
			} {
				if !slices.Contains(prev.UCICommands, want) {
					t.Fatalf("missing UCI cmd %q in:\n%s", want, joined)
				}
			}
			for _, cidr := range wantCIDRs {
				wantList := "add_list firewall.singctl_block_up_guest.dest_ip='" + cidr + "'"
				if !slices.Contains(prev.UCICommands, wantList) {
					t.Fatalf("missing list dest_ip %q in:\n%s", wantList, joined)
				}
			}
			if strings.Contains(joined, "set firewall.singctl_block_up_guest.dest_ip=") {
				t.Fatalf("must use add_list (not option set) for IPv4 dest_ip:\n%s", joined)
			}
			if tc.forbidStr != "" && strings.Contains(joined, tc.forbidStr) {
				t.Fatalf("public WAN subnet must NOT be blocked (%s):\n%s", tc.forbidStr, joined)
			}
			summary := strings.Join(prev.PlainSummary, "\n")
			if !strings.Contains(summary, "禁止访问上级主网、私网与 Tailscale 组网") {
				t.Fatalf("PlainSummary missing updated isolation text: %v", prev.PlainSummary)
			}
		})
	}
}

func TestVLAN_BlockUpstreamLAN_RepeatedSaveIdempotency_And_DNSOrdering(t *testing.T) {
	t.Parallel()
	existingRules := "firewall.singctl_block_up_iot=rule\n" +
		"firewall.singctl_block_up_iot.name='SingCtl-Block-Upstream-iot'\n" +
		"firewall.singctl_block_up_iot.src='iot'\n" +
		"firewall.singctl_block_up_iot.dest='wan'\n" +
		"firewall.singctl_block_up_iot.family='ipv4'\n" +
		"firewall.singctl_block_up_iot.dest_ip='10.0.0.0/8' '172.16.0.0/12' '192.168.0.0/16' '100.64.0.0/10'\n" +
		"firewall.singctl_block_up_iot.proto='all'\n" +
		"firewall.singctl_block_up_iot.target='REJECT'\n" +
		"firewall.singctl_block_up6_iot=rule\n" +
		"firewall.singctl_block_up6_iot.name='SingCtl-Block-Upstream6-iot'\n" +
		"firewall.singctl_block_up6_iot.src='iot'\n" +
		"firewall.singctl_block_up6_iot.dest='wan'\n" +
		"firewall.singctl_block_up6_iot.family='ipv6'\n" +
		"firewall.singctl_block_up6_iot.dest_ip='fc00::/7'\n" +
		"firewall.singctl_block_up6_iot.proto='all'\n" +
		"firewall.singctl_block_up6_iot.target='REJECT'\n"

	// PPPoE (WANSubnet == "") with private upstream DNS, Tailscale CGNAT DNS, in-segment DNS, and public DNS.
	svc := vlan.NewService(newIsolationTestEnv(t, "", existingRules, ""))
	prev, err := svc.PreviewSave(t.Context(), "192.168.29.50", vlan.SaveSegmentRequest{
		ID: "iot", DisplayName: "IoT", VLANID: 28, IPAddr: "192.168.20.1", ProxyMode: vlan.ProxyModeDirect,
		DHCPDNS: []string{"192.168.55.1", "100.100.100.100", "192.168.20.53", "223.5.5.5"},
		Ports:   map[string]string{"lan3": vlan.PortModeAccess},
		Policy:  vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	})
	testkit.AssertNoErr(t, err)
	if !prev.Valid {
		t.Fatalf("expected valid preview, errors=%v", prev.Errors)
	}
	cmds := prev.UCICommands
	joined := strings.Join(cmds, "\n")

	// Existing v4 & v6 rules must be deleted BEFORE recreation so add_list never accumulates duplicates.
	idxDelV4 := slices.Index(cmds, "delete firewall.singctl_block_up_iot")
	idxSetV4 := slices.Index(cmds, "set firewall.singctl_block_up_iot=rule")
	idxDelV6 := slices.Index(cmds, "delete firewall.singctl_block_up6_iot")
	idxSetV6 := slices.Index(cmds, "set firewall.singctl_block_up6_iot=rule")
	if idxDelV4 < 0 || idxSetV4 < 0 || idxDelV4 >= idxSetV4 {
		t.Fatalf("expected delete before set for singctl_block_up_iot: del=%d set=%d\n%s", idxDelV4, idxSetV4, joined)
	}
	if idxDelV6 < 0 || idxSetV6 < 0 || idxDelV6 >= idxSetV6 {
		t.Fatalf("expected delete before set for singctl_block_up6_iot: del=%d set=%d\n%s", idxDelV6, idxSetV6, joined)
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		want := "add_list firewall.singctl_block_up_iot.dest_ip='" + cidr + "'"
		if count := strings.Count(joined, want); count != 1 {
			t.Fatalf("expected exactly 1 occurrence of %q, got %d:\n%s", want, count, joined)
		}
	}

	// Private upstream DNS (192.168.55.1) and Tailscale DNS (100.100.100.100) must get ACCEPT rules BEFORE block_up.
	idxPrivDNS := slices.Index(cmds, "set firewall.singctl_allow_dns_iot_0.dest_ip='192.168.55.1'")
	idxTSDNS := slices.Index(cmds, "set firewall.singctl_allow_dns_iot_1.dest_ip='100.100.100.100'")
	if idxPrivDNS < 0 || idxTSDNS < 0 || idxPrivDNS >= idxSetV4 || idxTSDNS >= idxSetV4 {
		t.Fatalf("custom private/Tailscale DNS allow rules must precede singctl_block_up_iot: priv=%d ts=%d block=%d\n%s", idxPrivDNS, idxTSDNS, idxSetV4, joined)
	}
	if !slices.Contains(cmds, "set firewall.singctl_allow_dns_iot_0.dest='wan'") || !slices.Contains(cmds, "set firewall.singctl_allow_dns_iot_1.dest='wan'") {
		t.Fatalf("expected dest='wan' for upstream private and Tailscale DNS rules:\n%s", joined)
	}
	// In-segment DNS (192.168.20.53) and public DNS (223.5.5.5) must NOT create wan allow rules.
	if strings.Contains(joined, "dest_ip='192.168.20.53'") || strings.Contains(joined, "dest_ip='223.5.5.5'") {
		t.Fatalf("in-segment/public DNS must not emit wan allow rules:\n%s", joined)
	}

	// Toggle OFF removes both v4 and v6 rules cleanly.
	offPrev, err := svc.PreviewSave(t.Context(), "192.168.29.50", vlan.SaveSegmentRequest{
		ID: "iot", DisplayName: "IoT", VLANID: 28, IPAddr: "192.168.20.1", ProxyMode: vlan.ProxyModeDirect,
		Ports:  map[string]string{"lan3": vlan.PortModeAccess},
		Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: false},
	})
	testkit.AssertNoErr(t, err)
	offJoined := strings.Join(offPrev.UCICommands, "\n")
	if !slices.Contains(offPrev.UCICommands, "delete firewall.singctl_block_up_iot") ||
		!slices.Contains(offPrev.UCICommands, "delete firewall.singctl_block_up6_iot") ||
		strings.Contains(offJoined, "set firewall.singctl_block_up") {
		t.Fatalf("toggle OFF must delete both v4 and v6 rules without recreating:\n%s", offJoined)
	}

	// DeleteSegment removes both singctl_block_up_iot and singctl_block_up6_iot.
	delPrev, err := svc.PreviewDelete(t.Context(), "192.168.29.50", "iot")
	testkit.AssertNoErr(t, err)
	if !delPrev.Valid ||
		!slices.Contains(delPrev.UCICommands, "delete firewall.singctl_block_up_iot") ||
		!slices.Contains(delPrev.UCICommands, "delete firewall.singctl_block_up6_iot") {
		t.Fatalf("PreviewDelete must delete both v4 and v6 rules: %v", delPrev.UCICommands)
	}
}

func TestVLAN_ParseSegmentFirewallPolicy_RoundTripAndLegacy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		wanIP     string
		extraFW   string
		wantBlock bool
	}{
		{
			name:  "new_list_dest_ip_v4_and_v6",
			wanIP: "",
			extraFW: "firewall.singctl_block_up_iot=rule\n" +
				"firewall.singctl_block_up_iot.src='iot'\n" +
				"firewall.singctl_block_up_iot.dest='wan'\n" +
				"firewall.singctl_block_up_iot.family='ipv4'\n" +
				"firewall.singctl_block_up_iot.dest_ip='10.0.0.0/8' '172.16.0.0/12' '192.168.0.0/16' '100.64.0.0/10'\n" +
				"firewall.singctl_block_up_iot.target='REJECT'\n" +
				"firewall.singctl_block_up6_iot=rule\n" +
				"firewall.singctl_block_up6_iot.src='iot'\n" +
				"firewall.singctl_block_up6_iot.dest='wan'\n" +
				"firewall.singctl_block_up6_iot.family='ipv6'\n" +
				"firewall.singctl_block_up6_iot.dest_ip='fc00::/7'\n" +
				"firewall.singctl_block_up6_iot.target='REJECT'\n",
			wantBlock: true,
		},
		{
			name:  "anonymous_list_tailscale_cgnat",
			wanIP: "203.0.113.10/24",
			extraFW: "firewall.@rule[0]=rule\n" +
				"firewall.@rule[0].src='iot'\n" +
				"firewall.@rule[0].dest='wan'\n" +
				"firewall.@rule[0].dest_ip='10.0.0.0/8' '100.64.0.0/10'\n" +
				"firewall.@rule[0].target='DROP'\n",
			wantBlock: true,
		},
		{
			name:  "legacy_single_wan_subnet",
			wanIP: "192.168.1.151/24",
			extraFW: "firewall.@rule[0]=rule\n" +
				"firewall.@rule[0].name='Block-IoT-to-MainLAN'\n" +
				"firewall.@rule[0].src='iot'\n" +
				"firewall.@rule[0].dest='wan'\n" +
				"firewall.@rule[0].dest_ip='192.168.1.0/24'\n" +
				"firewall.@rule[0].target='REJECT'\n",
			wantBlock: true,
		},
		{
			name:  "public_ip_reject_not_upstream_isolation",
			wanIP: "203.0.113.10/24",
			extraFW: "firewall.@rule[0]=rule\n" +
				"firewall.@rule[0].name='Block-Public-Host'\n" +
				"firewall.@rule[0].src='iot'\n" +
				"firewall.@rule[0].dest='wan'\n" +
				"firewall.@rule[0].dest_ip='198.51.100.5'\n" +
				"firewall.@rule[0].target='REJECT'\n",
			wantBlock: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ov, err := vlan.NewService(newIsolationTestEnv(t, tc.wanIP, tc.extraFW, "")).Overview(t.Context(), "192.168.29.50")
			testkit.AssertNoErr(t, err)
			idx := slices.IndexFunc(ov.Segments, func(s vlan.Segment) bool { return s.ID == "iot" })
			if idx < 0 {
				t.Fatalf("iot segment missing: %+v", ov.Segments)
			}
			iot := ov.Segments[idx]
			if iot.Policy.BlockUpstreamLAN != tc.wantBlock {
				t.Fatalf("BlockUpstreamLAN = %v, want %v", iot.Policy.BlockUpstreamLAN, tc.wantBlock)
			}
			hasBadge := slices.ContainsFunc(iot.Relations, func(b vlan.RelationBadge) bool { return b.Text == "已隔离私网与组网" })
			if hasBadge != tc.wantBlock {
				t.Fatalf("badge 已隔离私网与组网 = %v (want %v), relations=%+v", hasBadge, tc.wantBlock, iot.Relations)
			}
		})
	}
}

func TestVLAN_SideRouterIsolation_UsesFW3CompatibleAddList(t *testing.T) {
	t.Parallel()
	existingSideIso := "firewall.singctl_side_iso_iot=rule\n" +
		"firewall.singctl_side_iso_iot.name='SingCtl-Side-Isolate-LAN-iot'\n" +
		"firewall.singctl_side_iso_iot.src='iot'\n" +
		"firewall.singctl_side_iso_iot.dest='lan'\n" +
		"firewall.singctl_side_iso_iot.dest_ip='10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10'\n" +
		"firewall.singctl_side_iso_iot.target='REJECT'\n" +
		"firewall.singctl_side_fwd_iot=rule\n" +
		"firewall.singctl_side_fwd_iot.src='iot'\n" +
		"firewall.singctl_side_fwd_iot.dest='lan'\n" +
		"firewall.singctl_side_fwd_iot.target='ACCEPT'\n"
	env := newIsolationTestEnv(t, "", existingSideIso, "")
	env.SideRouterIP = "192.168.29.88"
	prev, err := vlan.NewService(env).PreviewSave(t.Context(), "192.168.29.50", vlan.SaveSegmentRequest{
		ID: "iot", DisplayName: "IoT", VLANID: 28, IPAddr: "192.168.20.1", ProxyMode: vlan.ProxyModeSideRouter,
		Ports:  map[string]string{"lan3": vlan.PortModeAccess},
		Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	})
	testkit.AssertNoErr(t, err)
	if !prev.Valid {
		t.Fatalf("expected valid side_router preview, errors=%v", prev.Errors)
	}
	cmds := prev.UCICommands
	joined := strings.Join(cmds, "\n")
	idxDel := slices.Index(cmds, "delete firewall.singctl_side_iso_iot")
	idxSet := slices.Index(cmds, "set firewall.singctl_side_iso_iot=rule")
	if idxDel < 0 || idxSet < 0 || idxDel >= idxSet {
		t.Fatalf("expected delete before set for singctl_side_iso_iot: del=%d set=%d\n%s", idxDel, idxSet, joined)
	}
	if !slices.Contains(cmds, "set firewall.singctl_side_iso_iot.family='ipv4'") {
		t.Fatalf("missing family='ipv4' on singctl_side_iso_iot:\n%s", joined)
	}
	if strings.Contains(joined, "set firewall.singctl_side_iso_iot.dest_ip=") {
		t.Fatalf("must use add_list (not space-separated set) for singctl_side_iso_iot.dest_ip:\n%s", joined)
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		want := "add_list firewall.singctl_side_iso_iot.dest_ip='" + cidr + "'"
		if count := strings.Count(joined, want); count != 1 {
			t.Fatalf("expected exactly 1 occurrence of %q, got %d:\n%s", want, count, joined)
		}
	}
}

func TestVLAN_ReconcileManagedIsolationRules(t *testing.T) {
	t.Parallel()

	baseZones := "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.@zone[0].network='lan'\n" +
		"firewall.@zone[1]=zone\nfirewall.@zone[1].name='wan'\nfirewall.@zone[1].network='wan' 'wan6'\n" +
		"firewall.@zone[2]=zone\nfirewall.@zone[2].name='wifi'\nfirewall.@zone[2].network='wifi'\n" +
		"firewall.singctl_zone_iot=zone\nfirewall.singctl_zone_iot.name='iot'\nfirewall.singctl_zone_iot.network='iot'\n" +
		"firewall.singctl_zone_baidu_lan=zone\nfirewall.singctl_zone_baidu_lan.name='baidu_lan'\nfirewall.singctl_zone_baidu_lan.network='baidu_lan'\n"

	// 1. Non-OpenWrt -> 0ms no-op (zero RunUCI/BatchUCI/ReloadFirewall calls).
	t.Run("non_openwrt_noop", func(t *testing.T) {
		called := false
		upgraded, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return false },
			RunUCI:         func(context.Context, ...string) (string, error) { called = true; return "", nil },
			BatchUCI:       func(context.Context, []string) error { called = true; return nil },
			ReloadFirewall: func(context.Context) error { called = true; return nil },
		})
		testkit.AssertNoErr(t, err)
		if called || len(upgraded) != 0 {
			t.Fatalf("expected 0 calls and empty upgraded, got called=%v upgraded=%v", called, upgraded)
		}
	})

	// 2. Legacy singctl_block_up_iot -> upgrades v4+v6 without touching wifi/lan.
	t.Run("legacy_block_up_upgrades_only_managed_segment", func(t *testing.T) {
		fw := baseZones +
			"firewall.singctl_allow_dns_iot_0=rule\nfirewall.singctl_allow_dns_iot_0.src='iot'\nfirewall.singctl_allow_dns_iot_0.dest='wan'\nfirewall.singctl_allow_dns_iot_0.dest_ip='192.168.3.1'\nfirewall.singctl_allow_dns_iot_0.target='ACCEPT'\n" +
			"firewall.singctl_block_up_iot=rule\nfirewall.singctl_block_up_iot.name='SingCtl-Block-Upstream-iot'\nfirewall.singctl_block_up_iot.src='iot'\nfirewall.singctl_block_up_iot.dest='wan'\nfirewall.singctl_block_up_iot.dest_ip='192.168.3.0/24'\nfirewall.singctl_block_up_iot.proto='all'\nfirewall.singctl_block_up_iot.target='REJECT'\n"
		var gotCmds []string
		reloads := 0
		upgraded, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return true },
			RunUCI:         uciShowFn(map[string]string{"firewall": fw}),
			BatchUCI:       func(_ context.Context, cmds []string) error { gotCmds = append(gotCmds, cmds...); return nil },
			ReloadFirewall: func(context.Context) error { reloads++; return nil },
		})
		testkit.AssertNoErr(t, err)
		if !slices.Equal(upgraded, []string{"iot"}) || reloads != 1 {
			t.Fatalf("upgraded=%v reloads=%d", upgraded, reloads)
		}
		joined := strings.Join(gotCmds, "\n")
		idxDel := slices.Index(gotCmds, "delete firewall.singctl_block_up_iot")
		idxSet := slices.Index(gotCmds, "set firewall.singctl_block_up_iot=rule")
		if idxDel < 0 || idxSet < 0 || idxDel >= idxSet {
			t.Fatalf("expected delete before recreate:\n%s", joined)
		}
		for _, want := range []string{
			"set firewall.singctl_block_up_iot.family='ipv4'",
			"add_list firewall.singctl_block_up_iot.dest_ip='10.0.0.0/8'",
			"add_list firewall.singctl_block_up_iot.dest_ip='172.16.0.0/12'",
			"add_list firewall.singctl_block_up_iot.dest_ip='192.168.0.0/16'",
			"add_list firewall.singctl_block_up_iot.dest_ip='100.64.0.0/10'",
			"set firewall.singctl_block_up6_iot=rule",
			"set firewall.singctl_block_up6_iot.family='ipv6'",
			"set firewall.singctl_block_up6_iot.dest_ip='fc00::/7'",
		} {
			if !slices.Contains(gotCmds, want) {
				t.Fatalf("missing %q in:\n%s", want, joined)
			}
		}
		if strings.Contains(joined, "wifi") || strings.Contains(joined, "singctl_block_up_lan") {
			t.Fatalf("must never touch wifi or lan:\n%s", joined)
		}
	})

	// 3. Legacy singctl_side_iso_baidu_lan + singctl_side_fwd_baidu_lan -> upgrades BOTH in strict REJECT-before-ACCEPT order.
	t.Run("legacy_side_iso_preserves_reject_before_accept", func(t *testing.T) {
		fw := baseZones +
			"firewall.singctl_side_iso_baidu_lan=rule\nfirewall.singctl_side_iso_baidu_lan.name='SingCtl-Side-Isolate-LAN-baidu_lan'\nfirewall.singctl_side_iso_baidu_lan.src='baidu_lan'\nfirewall.singctl_side_iso_baidu_lan.dest='lan'\nfirewall.singctl_side_iso_baidu_lan.dest_ip='10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10'\nfirewall.singctl_side_iso_baidu_lan.proto='all'\nfirewall.singctl_side_iso_baidu_lan.target='REJECT'\n" +
			"firewall.singctl_side_fwd_baidu_lan=rule\nfirewall.singctl_side_fwd_baidu_lan.name='SingCtl-Side-Forward-baidu_lan'\nfirewall.singctl_side_fwd_baidu_lan.src='baidu_lan'\nfirewall.singctl_side_fwd_baidu_lan.dest='lan'\nfirewall.singctl_side_fwd_baidu_lan.proto='all'\nfirewall.singctl_side_fwd_baidu_lan.target='ACCEPT'\n"
		var gotCmds []string
		reloads := 0
		upgraded, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return true },
			RunUCI:         uciShowFn(map[string]string{"firewall": fw}),
			BatchUCI:       func(_ context.Context, cmds []string) error { gotCmds = append(gotCmds, cmds...); return nil },
			ReloadFirewall: func(context.Context) error { reloads++; return nil },
		})
		testkit.AssertNoErr(t, err)
		if !slices.Equal(upgraded, []string{"baidu_lan"}) || reloads != 1 {
			t.Fatalf("upgraded=%v reloads=%d", upgraded, reloads)
		}
		joined := strings.Join(gotCmds, "\n")
		idxDelIso := slices.Index(gotCmds, "delete firewall.singctl_side_iso_baidu_lan")
		idxDelFwd := slices.Index(gotCmds, "delete firewall.singctl_side_fwd_baidu_lan")
		idxSetIso := slices.Index(gotCmds, "set firewall.singctl_side_iso_baidu_lan=rule")
		idxSetFwd := slices.Index(gotCmds, "set firewall.singctl_side_fwd_baidu_lan=rule")
		if idxDelIso < 0 || idxDelFwd < 0 || idxSetIso < 0 || idxSetFwd < 0 ||
			!(idxDelIso < idxSetIso && idxDelFwd < idxSetIso && idxSetIso < idxSetFwd) {
			t.Fatalf("strict delete -> REJECT -> ACCEPT order violated: delIso=%d delFwd=%d setIso=%d setFwd=%d\n%s",
				idxDelIso, idxDelFwd, idxSetIso, idxSetFwd, joined)
		}
		if !slices.Contains(gotCmds, "set firewall.singctl_side_iso_baidu_lan.family='ipv4'") ||
			strings.Contains(joined, "set firewall.singctl_side_iso_baidu_lan.dest_ip=") {
			t.Fatalf("expected family='ipv4' and add_list:\n%s", joined)
		}
		for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
			if !slices.Contains(gotCmds, "add_list firewall.singctl_side_iso_baidu_lan.dest_ip='"+cidr+"'") {
				t.Fatalf("missing add_list %s:\n%s", cidr, joined)
			}
		}
	})

	// 4. Already-upgraded rules -> 100% idempotent no-op (zero BatchUCI / ReloadFirewall).
	t.Run("already_upgraded_noop", func(t *testing.T) {
		fw := baseZones +
			"firewall.singctl_block_up_iot=rule\nfirewall.singctl_block_up_iot.src='iot'\nfirewall.singctl_block_up_iot.dest='wan'\nfirewall.singctl_block_up_iot.family='ipv4'\nfirewall.singctl_block_up_iot.dest_ip='10.0.0.0/8' '172.16.0.0/12' '192.168.0.0/16' '100.64.0.0/10'\nfirewall.singctl_block_up_iot.target='REJECT'\n" +
			"firewall.singctl_block_up6_iot=rule\nfirewall.singctl_block_up6_iot.src='iot'\nfirewall.singctl_block_up6_iot.dest='wan'\nfirewall.singctl_block_up6_iot.family='ipv6'\nfirewall.singctl_block_up6_iot.dest_ip='fc00::/7'\nfirewall.singctl_block_up6_iot.target='REJECT'\n" +
			"firewall.singctl_side_iso_baidu_lan=rule\nfirewall.singctl_side_iso_baidu_lan.src='baidu_lan'\nfirewall.singctl_side_iso_baidu_lan.dest='lan'\nfirewall.singctl_side_iso_baidu_lan.family='ipv4'\nfirewall.singctl_side_iso_baidu_lan.dest_ip='10.0.0.0/8' '172.16.0.0/12' '192.168.0.0/16' '100.64.0.0/10'\nfirewall.singctl_side_iso_baidu_lan.target='REJECT'\n" +
			"firewall.singctl_side_fwd_baidu_lan=rule\nfirewall.singctl_side_fwd_baidu_lan.src='baidu_lan'\nfirewall.singctl_side_fwd_baidu_lan.dest='lan'\nfirewall.singctl_side_fwd_baidu_lan.target='ACCEPT'\n"
		mutated := false
		upgraded, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return true },
			RunUCI:         uciShowFn(map[string]string{"firewall": fw}),
			BatchUCI:       func(context.Context, []string) error { mutated = true; return nil },
			ReloadFirewall: func(context.Context) error { mutated = true; return nil },
		})
		testkit.AssertNoErr(t, err)
		if mutated || len(upgraded) != 0 {
			t.Fatalf("already-upgraded rules must be 100%% no-op, got mutated=%v upgraded=%v", mutated, upgraded)
		}
	})

	// 5. Unmanaged / non-isolated router (only lan, wifi, manual Block-IoT-to-MainLAN) -> 100% no-op.
	t.Run("unmanaged_router_noop", func(t *testing.T) {
		fw := baseZones +
			"firewall.@rule[14]=rule\nfirewall.@rule[14].name='Block-IoT-to-MainLAN'\nfirewall.@rule[14].src='iot'\nfirewall.@rule[14].dest='wan'\nfirewall.@rule[14].dest_ip='192.168.1.0/24'\nfirewall.@rule[14].target='REJECT'\n"
		mutated := false
		upgraded, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return true },
			RunUCI:         uciShowFn(map[string]string{"firewall": fw}),
			BatchUCI:       func(context.Context, []string) error { mutated = true; return nil },
			ReloadFirewall: func(context.Context) error { mutated = true; return nil },
		})
		testkit.AssertNoErr(t, err)
		if mutated || len(upgraded) != 0 {
			t.Fatalf("unmanaged rules must never be modified: mutated=%v upgraded=%v", mutated, upgraded)
		}
	})

	// 6. Malformed section name (singctl_block_up_bad;id) -> safely ignored.
	t.Run("malformed_section_name_ignored", func(t *testing.T) {
		fw := baseZones +
			"firewall.singctl_block_up_bad;id=rule\nfirewall.singctl_block_up_bad;id.src='iot'\nfirewall.singctl_block_up_bad;id.dest='wan'\nfirewall.singctl_block_up_bad;id.dest_ip='192.168.1.0/24'\nfirewall.singctl_block_up_bad;id.target='REJECT'\n" +
			"firewall.singctl_side_iso_bad$(id)=rule\nfirewall.singctl_side_iso_bad$(id).src='iot'\nfirewall.singctl_side_iso_bad$(id).dest='lan'\nfirewall.singctl_side_iso_bad$(id).dest_ip='10.0.0.0/8'\nfirewall.singctl_side_iso_bad$(id).target='REJECT'\n"
		mutated := false
		upgraded, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return true },
			RunUCI:         uciShowFn(map[string]string{"firewall": fw}),
			BatchUCI:       func(context.Context, []string) error { mutated = true; return nil },
			ReloadFirewall: func(context.Context) error { mutated = true; return nil },
		})
		testkit.AssertNoErr(t, err)
		if mutated || len(upgraded) != 0 {
			t.Fatalf("malformed section names must be ignored: mutated=%v upgraded=%v", mutated, upgraded)
		}
	})

	// 7. BatchUCI failure -> aborts before ReloadFirewall and returns error.
	t.Run("batch_uci_failure_skips_reload", func(t *testing.T) {
		fw := baseZones +
			"firewall.singctl_block_up_iot=rule\nfirewall.singctl_block_up_iot.src='iot'\nfirewall.singctl_block_up_iot.dest='wan'\nfirewall.singctl_block_up_iot.dest_ip='192.168.3.0/24'\nfirewall.singctl_block_up_iot.target='REJECT'\n"
		reloaded := false
		_, err := vlan.ReconcileManagedIsolationRules(t.Context(), vlan.IsolationReconcileDeps{
			IsOpenWrt:      func() bool { return true },
			RunUCI:         uciShowFn(map[string]string{"firewall": fw}),
			BatchUCI:       func(context.Context, []string) error { return errors.New("uci write failed") },
			ReloadFirewall: func(context.Context) error { reloaded = true; return nil },
		})
		if err == nil || reloaded {
			t.Fatalf("expected error without reload, got err=%v reloaded=%v", err, reloaded)
		}
	})
}
