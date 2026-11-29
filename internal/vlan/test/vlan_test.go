// 文件职责：覆盖 VLAN 设备能力探测（QuickSupported）、DSA/swconfig/软路由拓扑解析、防锁死校验、无线密钥脱敏、Wi-Fi 脏检测、自定义 DNS 与旁路由分流业务编排测试。
package vlan_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/testkit"
	"singctl/internal/vlan"
)

const (
	n60BoardJSON = `{"model":{"id":"netcore,n60pro","name":"Netcore N60 Pro"},"network":{"lan":{"ports":["lan0","lan1","lan2","lan3","lan4","lan5"],"protocol":"static"},"wan":{"device":"eth1","protocol":"dhcp"}}}`
	n60NetUCI    = "network.loopback=interface\nnetwork.loopback.device='lo'\nnetwork.loopback.proto='static'\nnetwork.loopback.ipaddr='127.0.0.1'\n" +
		"network.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='lan1' 'lan2' 'lan3' 'lan4'\n" +
		"network.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.29.1'\nnetwork.lan.netmask='255.255.255.0'\n" +
		"network.wan=interface\nnetwork.wan.proto='dhcp'\nnetwork.wan.device='eth1'\n" +
		"network.@bridge-vlan[0]=bridge-vlan\nnetwork.@bridge-vlan[0].device='br-lan'\nnetwork.@bridge-vlan[0].vlan='27'\nnetwork.@bridge-vlan[0].ports='lan1' 'lan2:u*' 'lan3:t' 'lan4'\n" +
		"network.@bridge-vlan[1]=bridge-vlan\nnetwork.@bridge-vlan[1].device='br-lan'\nnetwork.@bridge-vlan[1].vlan='28'\nnetwork.@bridge-vlan[1].ports='lan1' 'lan2' 'lan3:t' 'lan4:u*'\n" +
		"network.wifi=interface\nnetwork.wifi.proto='static'\nnetwork.wifi.device='br-lan.27'\nnetwork.wifi.ipaddr='192.168.10.1'\nnetwork.wifi.netmask='255.255.255.0'\nnetwork.wifi.ip6assign='64'\n" +
		"network.iot=interface\nnetwork.iot.proto='static'\nnetwork.iot.device='br-lan.28'\nnetwork.iot.ipaddr='192.168.20.1'\nnetwork.iot.netmask='255.255.255.0'\n" +
		"network.tailscale=interface\nnetwork.tailscale.device='tailscale0'\nnetwork.tailscale.proto='unmanaged'\n"
	n60WifiUCI = "wireless.MT7986_1_1=wifi-device\nwireless.MT7986_1_1.type='mtwifi'\nwireless.MT7986_1_1.phy='ra0'\nwireless.MT7986_1_1.band='2g'\n" +
		"wireless.default_MT7986_1_1=wifi-iface\nwireless.default_MT7986_1_1.device='MT7986_1_1'\nwireless.default_MT7986_1_1.mode='ap'\nwireless.default_MT7986_1_1.network='iot'\nwireless.default_MT7986_1_1.ssid='IoT-Example'\nwireless.default_MT7986_1_1.key='SuperSecretWiFiPass123'\nwireless.default_MT7986_1_1.isolate='1'\nwireless.default_MT7986_1_1.encryption='psk2'\n" +
		"wireless.MT7986_1_2=wifi-device\nwireless.MT7986_1_2.type='mtwifi'\nwireless.MT7986_1_2.phy='rax0'\nwireless.MT7986_1_2.band='5g'\n" +
		"wireless.default_MT7986_1_2=wifi-iface\nwireless.default_MT7986_1_2.device='MT7986_1_2'\nwireless.default_MT7986_1_2.mode='ap'\nwireless.default_MT7986_1_2.network='wifi'\nwireless.default_MT7986_1_2.ssid='Home-5G-Example'\nwireless.default_MT7986_1_2.key='AnotherSecret456'\nwireless.default_MT7986_1_2.encryption='sae-mixed'\n"
	n60DHCP = "dhcp.lan=dhcp\ndhcp.lan.interface='lan'\ndhcp.lan.start='100'\ndhcp.lan.limit='150'\ndhcp.lan.leasetime='12h'\ndhcp.lan.ra='server'\ndhcp.lan.dhcpv6='server'\n" +
		"dhcp.wifi=dhcp\ndhcp.wifi.interface='wifi'\ndhcp.wifi.start='100'\ndhcp.wifi.limit='150'\ndhcp.wifi.leasetime='12h'\ndhcp.wifi.ra='relay'\ndhcp.wifi.dhcpv6='relay'\n" +
		"dhcp.iot=dhcp\ndhcp.iot.interface='iot'\ndhcp.iot.start='100'\ndhcp.iot.limit='150'\ndhcp.iot.leasetime='12h'\n"
	n60FW = "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.@zone[0].input='ACCEPT'\nfirewall.@zone[0].output='ACCEPT'\nfirewall.@zone[0].forward='ACCEPT'\nfirewall.@zone[0].network='lan'\n" +
		"firewall.@zone[1]=zone\nfirewall.@zone[1].name='wan'\nfirewall.@zone[1].network='wan' 'wan6'\n" +
		"firewall.@zone[2]=zone\nfirewall.@zone[2].name='wifi'\nfirewall.@zone[2].input='ACCEPT'\nfirewall.@zone[2].output='ACCEPT'\nfirewall.@zone[2].forward='REJECT'\nfirewall.@zone[2].network='wifi'\n" +
		"firewall.@forwarding[1]=forwarding\nfirewall.@forwarding[1].src='wifi'\nfirewall.@forwarding[1].dest='wan'\n" +
		"firewall.@zone[3]=zone\nfirewall.@zone[3].name='iot'\nfirewall.@zone[3].input='ACCEPT'\nfirewall.@zone[3].output='ACCEPT'\nfirewall.@zone[3].forward='REJECT'\nfirewall.@zone[3].network='iot'\n" +
		"firewall.@forwarding[2]=forwarding\nfirewall.@forwarding[2].src='iot'\nfirewall.@forwarding[2].dest='wan'\n" +
		"firewall.wifi_to_iot=forwarding\nfirewall.wifi_to_iot.src='wifi'\nfirewall.wifi_to_iot.dest='iot'\n" +
		"firewall.@rule[11]=rule\nfirewall.@rule[11].name='Allow-HA-to-IoT'\nfirewall.@rule[11].src='wan'\nfirewall.@rule[11].dest='iot'\nfirewall.@rule[11].src_ip='192.168.1.0/24'\nfirewall.@rule[11].target='ACCEPT'\n" +
		"firewall.@rule[13]=rule\nfirewall.@rule[13].name='Allow-mDNS-WAN'\nfirewall.@rule[13].src='wan'\nfirewall.@rule[13].proto='udp'\nfirewall.@rule[13].dest_port='5353'\nfirewall.@rule[13].target='ACCEPT'\n" +
		"firewall.@rule[14]=rule\nfirewall.@rule[14].name='Block-IoT-to-MainLAN'\nfirewall.@rule[14].src='iot'\nfirewall.@rule[14].dest='wan'\nfirewall.@rule[14].dest_ip='192.168.1.0/24'\nfirewall.@rule[14].target='REJECT'\n" +
		"firewall.@rule[15]=rule\nfirewall.@rule[15].name='Block-IoT-to-Router-Mgmt'\nfirewall.@rule[15].src='iot'\nfirewall.@rule[15].dest_port='22 80 443'\nfirewall.@rule[15].proto='tcp'\nfirewall.@rule[15].target='REJECT'\n"
	axNetUCI = "network.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='eth0.1'\n" +
		"network.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.50.1'\nnetwork.lan.netmask='255.255.255.0'\n" +
		"network.wan=interface\nnetwork.wan.device='eth0.2'\nnetwork.wan.proto='dhcp'\n" +
		"network.@switch[0]=switch\nnetwork.@switch[0].name='switch0'\nnetwork.@switch[0].enable_vlan='1'\n" +
		"network.@switch_vlan[0]=switch_vlan\nnetwork.@switch_vlan[0].device='switch0'\nnetwork.@switch_vlan[0].vlan='1'\nnetwork.@switch_vlan[0].vid='1'\nnetwork.@switch_vlan[0].ports='5t 1'\n" +
		"network.@switch_vlan[1]=switch_vlan\nnetwork.@switch_vlan[1].device='switch0'\nnetwork.@switch_vlan[1].vlan='2'\nnetwork.@switch_vlan[1].vid='2'\nnetwork.@switch_vlan[1].ports='5t 0'\n" +
		"network.@switch_vlan[2]=switch_vlan\nnetwork.@switch_vlan[2].device='switch0'\nnetwork.@switch_vlan[2].vlan='3'\nnetwork.@switch_vlan[2].vid='3'\nnetwork.@switch_vlan[2].ports='5t 3'\n" +
		"network.@device[3]=device\nnetwork.@device[3].type='bridge'\nnetwork.@device[3].name='iot-br'\nnetwork.@device[3].ports='eth0.3'\n" +
		"network.iot=interface\nnetwork.iot.proto='static'\nnetwork.iot.device='iot-br'\nnetwork.iot.ipaddr='192.168.34.1'\nnetwork.iot.netmask='255.255.255.0'\n" +
		"network.@switch_vlan[3]=switch_vlan\nnetwork.@switch_vlan[3].device='switch0'\nnetwork.@switch_vlan[3].vlan='4'\nnetwork.@switch_vlan[3].vid='8'\nnetwork.@switch_vlan[3].ports='5t 2'\n" +
		"network.@device[4]=device\nnetwork.@device[4].type='bridge'\nnetwork.@device[4].name='br-v8'\nnetwork.@device[4].ports='eth0.8'\n" +
		"network.baidu_lan=interface\nnetwork.baidu_lan.proto='static'\nnetwork.baidu_lan.device='br-v8'\nnetwork.baidu_lan.ipaddr='192.168.89.1'\nnetwork.baidu_lan.netmask='255.255.255.0'\n"
	axWifiUCI = "wireless.MT7981_1_1=wifi-device\nwireless.MT7981_1_1.type='mtwifi'\nwireless.MT7981_1_1.phy='ra0'\nwireless.MT7981_1_1.band='2g'\n" +
		"wireless.default_MT7981_1_1=wifi-iface\nwireless.default_MT7981_1_1.device='MT7981_1_1'\nwireless.default_MT7981_1_1.mode='ap'\nwireless.default_MT7981_1_1.ssid='Office-2.4G'\nwireless.default_MT7981_1_1.network='baidu_lan'\nwireless.default_MT7981_1_1.encryption='sae-mixed'\nwireless.default_MT7981_1_1.key='SecretKey1'\n" +
		"wireless.wifinet2=wifi-iface\nwireless.wifinet2.device='MT7981_1_1'\nwireless.wifinet2.mode='ap'\nwireless.wifinet2.ssid='IoT-Net'\nwireless.wifinet2.network='iot'\nwireless.wifinet2.isolate='1'\nwireless.wifinet2.encryption='psk2'\nwireless.wifinet2.key='SecretKey2'\n"
)

func uciShowFn(m map[string]string) func(context.Context, ...string) (string, error) {
	return func(_ context.Context, args ...string) (string, error) {
		if len(args) == 2 && args[0] == "show" {
			return m[args[1]], nil
		}
		return "", errors.New("unexpected uci call")
	}
}

func newN60Env(t *testing.T) (vlan.Env, *[]string, *[]string, *bool) {
	t.Helper()
	dir := t.TempDir()
	bypassFile, leasesFile := filepath.Join(dir, "vlan-proxy-bypass.list"), filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, bypassFile, []byte("192.168.20.0/24\n"))
	leases := "1795500000 aa:bb:cc:dd:ee:01 192.168.10.105 laptop *\n1795500000 aa:bb:cc:dd:ee:02 192.168.10.106 phone *\n1795500000 aa:bb:cc:dd:ee:03 192.168.20.110 camera *\n"
	testkit.WriteFile0600(t, leasesFile, []byte(leases))

	var batchLog, syncedBypass []string
	reloaded := false
	files := map[string]string{
		"/etc/board.json": n60BoardJSON, "/sys/class/net/eth1/carrier": "1\n", "/sys/class/net/eth1/speed": "2500\n",
		"/sys/class/net/lan1/carrier": "1\n", "/sys/class/net/lan1/speed": "1000\n",
		"/sys/class/net/lan2/carrier": "1\n", "/sys/class/net/lan2/speed": "1000\n",
		"/sys/class/net/lan3/carrier": "0\n", "/sys/class/net/lan3/speed": "-1\n",
		"/sys/class/net/lan4/carrier": "0\n", "/sys/class/net/lan4/speed": "-1\n", leasesFile: leases,
	}
	env := vlan.Env{
		IsOpenWrt: func() bool { return true }, ProxyBypassFile: bypassFile, BoardJSONPath: "/etc/board.json", DHCPLeasesPath: leasesFile,
		RunUCI:        uciShowFn(map[string]string{"network": n60NetUCI, "wireless": n60WifiUCI, "dhcp": n60DHCP, "firewall": n60FW}),
		BatchUCI:      func(_ context.Context, cmds []string) error { batchLog = append(batchLog, cmds...); return nil },
		ReloadNetwork: func(context.Context) error { reloaded = true; return nil },
		SyncProxyBypass: func(_ context.Context, cidrs []string) error {
			syncedBypass = slices.Clone(cidrs)
			return vlan.WriteProxyBypassList(bypassFile, cidrs)
		},
		ReadFile:      func(p string) ([]byte, error) { if v, ok := files[p]; ok { return []byte(v), nil }; return os.ReadFile(p) },
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth0", "eth1", "lan1", "lan2", "lan3", "lan4", "br-lan", "br-lan.27", "br-lan.28", "ra0", "rax0"}, nil },
		ReadIPv4Addrs: func() (map[string]string, error) { return map[string]string{"eth1": "192.168.1.151/24", "br-lan": "192.168.29.1/24", "br-lan.27": "192.168.10.1/24", "br-lan.28": "192.168.20.1/24"}, nil },
	}
	return env, &batchLog, &syncedBypass, &reloaded
}

func TestQuickSupported_ZeroExec(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, net, wifi string
		isOWRT, want    bool
	}{
		{"non_openwrt", "config switch 'switch0'\n", "", false, false},
		{"single_nic_no_bridge_wifi", "config interface 'lan'\n\toption device 'eth0'\n\toption ipaddr '192.168.1.2'\n", "", true, false},
		{"dsa_bridge", "config device 'br_lan'\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n", "", true, true},
		{"swconfig", "config switch 'switch0'\n\toption name 'switch0'\nconfig switch_vlan\n\toption vlan '1'\n", "", true, true},
		{"single_port_plus_wifi", "config interface 'lan'\n\toption device 'eth0'\n", "config wifi-device 'radio0'\n", true, true},
	} {
		uciCalls := 0
		env := vlan.Env{
			IsOpenWrt: func() bool { return tc.isOWRT }, NetworkFile: "/tmp/mock-network", WirelessFile: "/tmp/mock-wireless",
			RunUCI: func(context.Context, ...string) (string, error) { uciCalls++; return "", errors.New("forbidden") },
			ReadFile: func(p string) ([]byte, error) {
				if p == "/tmp/mock-network" && tc.net != "" {
					return []byte(tc.net), nil
				}
				if p == "/tmp/mock-wireless" && tc.wifi != "" {
					return []byte(tc.wifi), nil
				}
				return nil, os.ErrNotExist
			},
		}
		if got := vlan.QuickSupported(env); got != tc.want || uciCalls != 0 {
			t.Fatalf("%s: QuickSupported=%v uciCalls=%d", tc.name, got, uciCalls)
		}
	}
}

func TestOverview_DriversRedactionAndSecrets(t *testing.T) {
	t.Parallel()
	env, _, _, _ := newN60Env(t)
	svc := vlan.NewService(env)
	ov, err := svc.Overview(t.Context(), "192.168.10.179")
	if err != nil || !ov.Supported || ov.Driver != vlan.DriverDSA || ov.BoardModel != "Netcore N60 Pro" ||
		ov.WANSubnet != "192.168.1.0/24" || ov.CallerSegmentID != "wifi" || len(ov.Ports) != 5 || !ov.Ports[0].IsWAN || ov.Ports[0].SpeedMbps != 2500 || len(ov.Presets) != 4 {
		t.Fatalf("n60 Overview = (%+v, %v)", ov, err)
	}
	for _, ssid := range ov.ExistingSSIDs {
		if !ssid.PasswordConfigured {
			t.Fatalf("expected PasswordConfigured for %q", ssid.SSID)
		}
	}
	segByID := map[string]vlan.Segment{}
	for _, s := range ov.Segments {
		segByID[s.ID] = s
		if s.Wireless != nil && s.Wireless.Password != "" {
			t.Fatalf("segment %s leaked password", s.ID)
		}
	}
	if w := segByID["wifi"]; w.VLANID != 27 || !w.IsCallerMgmt || w.OnlineClients != 2 || w.ProxyMode != vlan.ProxyModeFollow {
		t.Fatalf("wifi segment = %+v", w)
	}
	if iot := segByID["iot"]; iot.VLANID != 28 || iot.OnlineClients != 1 || iot.ProxyMode != vlan.ProxyModeDirect || !iot.Policy.BlockRouterMgmt || !iot.Policy.BlockUpstreamLAN || !iot.Policy.AllowMDNS || iot.Wireless == nil || iot.Wireless.SSID != "IoT-Example" || !iot.Wireless.Isolate {
		t.Fatalf("iot segment = %+v", iot)
	}
	for _, p := range ov.Presets {
		if p.SuggestedVLANID == 27 || p.SuggestedVLANID == 28 || slices.Contains([]string{"192.168.10.1", "192.168.20.1", "192.168.29.1", "192.168.1.1"}, p.SuggestedIPAddr) {
			t.Fatalf("preset %s conflicts: %+v", p.ID, p)
		}
	}
	if sec, err := svc.WirelessSecret(t.Context(), "iot"); err != nil || !sec.PasswordConfigured || sec.SSID != "IoT-Example" || sec.Password != "SuperSecretWiFiPass123" {
		t.Fatalf("WirelessSecret(iot) = (%+v, %v)", sec, err)
	}
	if lanSec, err := svc.WirelessSecret(t.Context(), "lan"); err != nil || lanSec.PasswordConfigured || lanSec.Password != "" {
		t.Fatalf("WirelessSecret(lan) = (%+v, %v)", lanSec, err)
	}
	for _, badID := range []string{"", "iot;id", "guest\nrm", "../etc"} {
		if _, err := svc.WirelessSecret(t.Context(), badID); !errors.Is(err, vlan.ErrInvalidSegmentID) {
			t.Fatalf("WirelessSecret(%q) err=%v", badID, err)
		}
	}
	if _, err := svc.WirelessSecret(t.Context(), "nonexistent"); !errors.Is(err, vlan.ErrSegmentNotFound) {
		t.Fatalf("WirelessSecret(nonexistent) err=%v", err)
	}

	axEnv := vlan.Env{
		IsOpenWrt: func() bool { return true }, ProxyBypassFile: filepath.Join(t.TempDir(), "b.list"),
		ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth0", "eth0.1", "eth0.2", "eth0.3", "eth0.8", "br-lan", "iot-br", "br-v8"}, nil },
		ReadIPv4Addrs: func() (map[string]string, error) { return map[string]string{"eth0.2": "192.168.3.181/24", "br-lan": "192.168.50.1/24", "iot-br": "192.168.34.1/24", "br-v8": "192.168.89.1/24"}, nil },
		RunUCI:        uciShowFn(map[string]string{"network": axNetUCI, "wireless": axWifiUCI}),
	}
	if axOv, err := vlan.NewService(axEnv).Overview(t.Context(), "192.168.50.10"); err != nil || !axOv.Supported || axOv.Driver != vlan.DriverSwconfig || len(axOv.Ports) != 4 ||
		!slices.ContainsFunc(axOv.Segments, func(s vlan.Segment) bool { return s.ID == "baidu_lan" && s.VLANID == 8 && s.IPAddr == "192.168.89.1" }) {
		t.Fatalf("ax3000t Overview = (%+v, %v)", axOv, err)
	}

	n4Env := vlan.Env{
		IsOpenWrt: func() bool { return true }, ProxyBypassFile: filepath.Join(t.TempDir(), "b.list"),
		ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth0", "eth1", "eth2", "eth3", "br-lan"}, nil },
		ReadIPv4Addrs: func() (map[string]string, error) { return map[string]string{"br-lan": "192.168.1.1/24"}, nil },
		RunUCI:        uciShowFn(map[string]string{"network": "network.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='eth0' 'eth2' 'eth3'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.1.1'\nnetwork.lan.netmask='255.255.255.0'\nnetwork.wan=interface\nnetwork.wan.proto='pppoe'\nnetwork.wan.device='eth1'\n"}),
	}
	if n4Ov, err := vlan.NewService(n4Env).Overview(t.Context(), "192.168.1.50"); err != nil || !n4Ov.Supported || n4Ov.Driver != vlan.DriverSoftRouter || len(n4Ov.Radios) != 0 {
		t.Fatalf("n4120 Overview = (%+v, %v)", n4Ov, err)
	}

	snOv, err := vlan.NewService(vlan.Env{
		IsOpenWrt: func() bool { return true }, BoardJSONPath: "/etc/board.json", ProxyBypassFile: filepath.Join(t.TempDir(), "b.list"),
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth0", "docker0"}, nil },
		ReadIPv4Addrs: func() (map[string]string, error) { return map[string]string{"eth0": "192.168.1.2/24"}, nil },
		ReadFile: func(p string) ([]byte, error) {
			if p == "/etc/board.json" {
				return []byte(`{"model":{"id":"sample,single-nic","name":"Sample"},"network":{"lan":{"device":"eth0","protocol":"static"}}}`), nil
			}
			return nil, os.ErrNotExist
		},
		RunUCI: uciShowFn(map[string]string{"network": "network.docker=interface\nnetwork.docker.device='docker0'\nnetwork.lan=interface\nnetwork.lan.proto='static'\nnetwork.lan.device='eth0'\nnetwork.lan.ipaddr='192.168.1.2'\nnetwork.@device[0]=device\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].name='docker0'\n"}),
	}).Overview(t.Context(), "127.0.0.1")
	testkit.AssertNoErr(t, err)
	if snOv.Supported || snOv.Driver != vlan.DriverUnsupported || snOv.DriverLabel != "单网口旁路由" || !strings.Contains(snOv.UnsupportedReason, "单网口") {
		t.Fatalf("single-NIC Overview = %+v", snOv)
	}
	rawJSON, _ := json.Marshal(snOv)
	for _, nf := range []string{`"ports":null`, `"radios":null`, `"existingSsids":null`, `"segments":null`, `"presets":null`} {
		if strings.Contains(string(rawJSON), nf) {
			t.Fatalf("Overview JSON leaked %s", nf)
		}
	}
	if nonOv, err := vlan.NewService(vlan.Env{IsOpenWrt: func() bool { return false }}).Overview(t.Context(), "192.168.1.10"); err != nil || nonOv.Supported || nonOv.Driver != vlan.DriverUnsupported {
		t.Fatalf("non-OpenWrt Overview = (%+v, %v)", nonOv, err)
	}
}

func TestSaveDelete_AntiLockoutDedupCustomDNSAndSideRouter(t *testing.T) {
	t.Parallel()
	env, batchLog, syncedBypass, reloaded := newN60Env(t)
	svc := vlan.NewService(env)
	for _, req := range []vlan.SaveSegmentRequest{
		{ID: "wan", VLANID: 30, IPAddr: "192.168.30.1"}, {ID: "guest;rm", VLANID: 30, IPAddr: "192.168.30.1"},
		{ID: "guest", VLANID: 1, IPAddr: "192.168.30.1"}, {ID: "guest", VLANID: 30, IPAddr: "192.168.1.1"},
		{ID: "guest", VLANID: 30, IPAddr: "100.64.10.1"}, {ID: "guest", VLANID: 30, IPAddr: "203.0.113.1"},
		{ID: "guest", VLANID: 30, IPAddr: "192.168.30.1", Ports: map[string]string{"eth1": vlan.PortModeAccess}},
		{ID: "guest", VLANID: 30, IPAddr: "192.168.30.1", Wireless: &vlan.WirelessSpec{Enabled: true, Radio: "MT7986_1_1", SSID: "Guest\nEvil", Password: "password123"}},
		{ID: "guest", VLANID: 30, IPAddr: "192.168.30.1", Wireless: &vlan.WirelessSpec{Enabled: true, Radio: "MT7986_1_1", SSID: "Guest-WiFi", Password: "123"}},
		{ID: "wifi", VLANID: 27, IPAddr: "192.168.40.1"},
	} {
		if prev, err := svc.PreviewSave(t.Context(), "192.168.10.179", req); err != nil || prev.Valid || len(prev.Errors) == 0 {
			t.Fatalf("expected invalid preview for %+v", req)
		}
		if _, err := svc.ApplySave(t.Context(), "192.168.10.179", req); err == nil {
			t.Fatalf("expected ApplySave error for %+v", req)
		}
	}
	if prevDel, err := svc.PreviewDelete(t.Context(), "192.168.10.179", "wifi"); err != nil || prevDel.Valid {
		t.Fatalf("PreviewDelete(wifi) = (%+v, %v)", prevDel, err)
	}
	if _, err := svc.ApplyDelete(t.Context(), "192.168.10.179", "wifi"); err == nil {
		t.Fatal("expected ApplyDelete(wifi) rejected")
	}

	goodReq := vlan.SaveSegmentRequest{
		ID: "guest", DisplayName: "访客隔离网", Preset: vlan.PresetGuest, VLANID: 30, IPAddr: "192.168.30.1", Netmask: "255.255.255.0",
		DHCPStart: 100, DHCPLimit: 100, LeaseTime: "2h", IPv6Mode: vlan.IPv6Off, ProxyMode: vlan.ProxyModeDirect,
		Ports:    map[string]string{"lan3": vlan.PortModeAccess},
		Wireless: &vlan.WirelessSpec{Enabled: true, Radio: "MT7986_1_1", SSID: "Guest-Example", Password: "GuestPass1234", Encryption: "psk2", Isolate: true},
		Policy:   vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	}
	prev, err := svc.PreviewSave(t.Context(), "192.168.10.179", goodReq)
	if err != nil || !prev.Valid || !slices.Contains(prev.ProxyBypassCIDRs, "192.168.30.0/24") || !slices.Contains(prev.ProxyBypassCIDRs, "192.168.20.0/24") ||
		!strings.Contains(prev.UpstreamRouteHint, "192.168.30.0/24") || !slices.Contains(prev.UCICommands, "set network.singctl_bv_guest.local='1'") ||
		!slices.Contains(prev.UCICommands, "set network.guest.type='bridge'") || !slices.Contains(prev.UCICommands, "set network.singctl_bv_lan.vlan='1'") ||
		!slices.Contains(prev.UCICommands, "set network.lan.device='br-lan.1'") ||
		slices.Contains(prev.UCICommands, "add_list network.singctl_bv_lan.ports='lan3:u*'") || !slices.Contains(prev.UCICommands, "add_list network.singctl_bv_lan.ports='lan1:u*'") {
		t.Fatalf("guest preview check failed: %v %+v", err, prev)
	}
	if res, err := svc.ApplySave(t.Context(), "192.168.10.179", goodReq); err != nil || !res.OK || !*reloaded || !slices.Contains(*syncedBypass, "192.168.30.0/24") {
		t.Fatalf("guest ApplySave failed: %+v %v", res, err)
	}
	joinedCmds := strings.Join(*batchLog, "\n")
	for _, w := range []string{"network.guest=interface", "network.guest.device='br-lan.30'", "dhcp.guest=dhcp", "wireless.singctl_vlan_guest=wifi-iface", "firewall.singctl_zone_guest=zone", "firewall.singctl_block_mgmt_guest=rule", "firewall.singctl_block_up_guest=rule"} {
		if !strings.Contains(joinedCmds, w) {
			t.Fatalf("BatchUCI missing %q", w)
		}
	}
	testkit.AssertPerm0600(t, env.ProxyBypassFile)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() { _, _ = svc.Overview(t.Context(), "192.168.10.179"); _, _ = svc.PreviewSave(t.Context(), "192.168.10.179", goodReq) })
	}
	wg.Wait()

	axDupNet := "network.loopback=interface\nnetwork.loopback.device='lo'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.50.1'\nnetwork.lan.netmask='255.255.255.0'\nnetwork.wan=interface\nnetwork.wan.device='eth0.2'\nnetwork.wan.proto='dhcp'\nnetwork.@switch[0]=switch\nnetwork.@switch[0].name='switch0'\nnetwork.@switch[0].enable_vlan='1'\nnetwork.@switch_vlan[0]=switch_vlan\nnetwork.@switch_vlan[0].device='switch0'\nnetwork.@switch_vlan[0].vlan='1'\nnetwork.@switch_vlan[0].vid='1'\nnetwork.@switch_vlan[0].ports='0 1 2 6t'\nnetwork.@switch_vlan[1]=switch_vlan\nnetwork.@switch_vlan[1].device='switch0'\nnetwork.@switch_vlan[1].vlan='3'\nnetwork.@switch_vlan[1].vid='3'\nnetwork.@switch_vlan[1].ports='3 6t'\nnetwork.@device[3]=device\nnetwork.@device[3].name='iot-br'\nnetwork.@device[3].type='bridge'\nnetwork.@device[3].ports='eth0.3'\nnetwork.singctl_br_iot=device\nnetwork.singctl_br_iot.name='iot-br'\nnetwork.singctl_br_iot.type='bridge'\nnetwork.singctl_br_iot.ports='eth0.3'\nnetwork.iot=interface\nnetwork.iot.proto='static'\nnetwork.iot.device='iot-br'\nnetwork.iot.type='bridge'\nnetwork.iot.ipaddr='192.168.34.1'\nnetwork.iot.netmask='255.255.255.0'\n"
	axDupWifi := "wireless.MT7981_1_1=wifi-device\nwireless.MT7981_1_1.type='mtwifi'\nwireless.MT7981_1_1.band='2g'\nwireless.iot_2g=wifi-iface\nwireless.iot_2g.device='MT7981_1_1'\nwireless.iot_2g.mode='ap'\nwireless.iot_2g.network='iot'\nwireless.iot_2g.ssid='IoT-2G'\nwireless.iot_2g.encryption='psk2'\nwireless.iot_2g.disabled='0'\nwireless.iot_2g.isolate='1'\nwireless.iot_2g.key='ExistingSecret123'\n"
	axDupFW := "firewall.@zone[2]=zone\nfirewall.@zone[2].name='iot'\nfirewall.@zone[2].network='iot'\nfirewall.@forwarding[1]=forwarding\nfirewall.@forwarding[1].src='iot'\nfirewall.@forwarding[1].dest='wan'\nfirewall.singctl_fwd_wan_iot=forwarding\nfirewall.singctl_fwd_wan_iot.src='iot'\nfirewall.singctl_fwd_wan_iot.dest='wan'\nfirewall.@forwarding[2]=forwarding\nfirewall.@forwarding[2].src='lan'\nfirewall.@forwarding[2].dest='iot'\nfirewall.singctl_fwd_main_iot=forwarding\nfirewall.singctl_fwd_main_iot.src='lan'\nfirewall.singctl_fwd_main_iot.dest='iot'\n"
	var reloadLog []vlan.ReloadOptions
	var dmaCalls int
	axSvc := vlan.NewService(vlan.Env{
		IsOpenWrt: func() bool { return true }, BatchUCI: func(context.Context, []string) error { return nil },
		ReloadNetworkWithOpts: func(_ context.Context, o vlan.ReloadOptions) error { reloadLog = append(reloadLog, o); return nil },
		PrepareDMAHeadroom:    func() { dmaCalls++ }, SyncProxyBypass: func(context.Context, []string) error { return nil },
		SyncDNSBypass: func(context.Context, []vlan.VLANDNSBypassRule) error { return nil }, ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ListNetDevs:   func() ([]string, error) { return []string{"lo", "eth0", "eth0.1", "eth0.2", "eth0.3", "br-lan", "iot-br"}, nil },
		ReadIPv4Addrs: func() (map[string]string, error) { return map[string]string{"eth0.2": "192.168.3.181/24", "br-lan": "192.168.50.1/24", "iot-br": "192.168.34.1/24"}, nil },
		ProxyBypassFile: filepath.Join(t.TempDir(), "b.list"), DNSBypassFile: filepath.Join(t.TempDir(), "d.list"),
		RunUCI: uciShowFn(map[string]string{"network": axDupNet, "wireless": axDupWifi, "firewall": axDupFW}),
	})
	iotReq := vlan.SaveSegmentRequest{
		ID: "iot", VLANID: 3, IPAddr: "192.168.34.1", Netmask: "255.255.255.0", ProxyMode: vlan.ProxyModeDirect,
		Ports:    map[string]string{"lan4": vlan.PortModeAccess},
		Wireless: &vlan.WirelessSpec{Enabled: true, Section: "iot_2g", Radio: "MT7981_1_1", SSID: "IoT-2G", Encryption: "psk2", Isolate: true},
		Policy:   vlan.SecurityPolicy{AllowWAN: true, AllowFromMainLAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true, AllowMDNS: true},
	}
	c1, err := axSvc.CommitSave(t.Context(), "192.168.50.10", iotReq)
	testkit.AssertNoErr(t, err)
	j1 := strings.Join(c1.UCICommands, "\n")
	if strings.Contains(j1, "wireless.") || c1.ReloadOpts.WirelessChanged ||
		!slices.Contains(c1.UCICommands, "delete network.singctl_br_iot") || !slices.Contains(c1.UCICommands, "delete network.iot.type") ||
		strings.Contains(j1, "set network.@device[3]=device") || !slices.Contains(c1.UCICommands, "set network.@device[3].name='iot-br'") ||
		!slices.Contains(c1.UCICommands, "delete firewall.singctl_fwd_wan_iot") || !slices.Contains(c1.UCICommands, "delete firewall.singctl_fwd_main_iot") ||
		slices.Contains(vlan.DirtyUCIPackages(c1.UCICommands), "wireless") {
		t.Fatalf("dedup/no-wifi commit:\n%s", j1)
	}
	testkit.AssertNoErr(t, axSvc.ReloadWithOptions(t.Context(), c1.ReloadOpts))
	if len(reloadLog) != 1 || reloadLog[0].WirelessChanged || dmaCalls != 0 {
		t.Fatalf("reloadLog/dma: %+v %d", reloadLog, dmaCalls)
	}
	iotSamePwd := iotReq
	wSame := *iotReq.Wireless; wSame.Password = "ExistingSecret123"; iotSamePwd.Wireless = &wSame
	if cSame, err := axSvc.CommitSave(t.Context(), "192.168.50.10", iotSamePwd); err != nil || cSame.ReloadOpts.WirelessChanged || strings.Contains(strings.Join(cSame.UCICommands, "\n"), "wireless.") {
		t.Fatalf("same password triggered wireless reload: %+v", cSame)
	}
	iotNewPwd := iotReq
	wNew := *iotReq.Wireless; wNew.Password = "NewStrong-2026"; iotNewPwd.Wireless = &wNew
	c2, err := axSvc.CommitSave(t.Context(), "192.168.50.10", iotNewPwd)
	testkit.AssertNoErr(t, err)
	testkit.AssertNoErr(t, axSvc.ReloadWithOptions(t.Context(), c2.ReloadOpts))
	if !c2.ReloadOpts.WirelessChanged || !slices.Contains(vlan.DirtyUCIPackages(c2.UCICommands), "wireless") || len(reloadLog) != 2 || !reloadLog[1].WirelessChanged {
		t.Fatalf("wifi changed reload: %+v %+v", c2.ReloadOpts, reloadLog)
	}

	envDNS, _, _, _ := newN60Env(t)
	origUCI, clearOpt6 := envDNS.RunUCI, false
	envDNS.RunUCI = func(ctx context.Context, args ...string) (string, error) {
		if len(args) == 2 && args[0] == "show" && args[1] == "dhcp" {
			if clearOpt6 {
				return n60DHCP + "dhcp.guest=dhcp\ndhcp.guest.interface='guest'\ndhcp.guest.start='100'\ndhcp.guest.limit='150'\ndhcp.guest.leasetime='12h'\ndhcp.guest.dhcp_option='3,192.168.30.1' '6,192.168.29.88,192.168.1.53,223.5.5.5'\n", nil
			}
			return n60DHCP + "dhcp.iot.dhcp_option='3,192.168.20.1' '6,192.168.29.88,223.5.5.5'\ndhcp.guest=dhcp\ndhcp.guest.interface='guest'\ndhcp.guest.start='100'\ndhcp.guest.limit='150'\ndhcp.guest.leasetime='12h'\ndhcp.guest.dhcp_option='3,192.168.30.1' '6,1.2.3.4'\n", nil
		}
		if len(args) == 2 && args[0] == "show" && args[1] == "firewall" && clearOpt6 {
			return n60FW + "firewall.singctl_allow_dns_guest_0=rule\nfirewall.singctl_allow_dns_guest_0.src='guest'\n", nil
		}
		return origUCI(ctx, args...)
	}
	ovDNS, err := vlan.NewService(envDNS).Overview(t.Context(), "192.168.10.179")
	testkit.AssertNoErr(t, err)
	if !slices.ContainsFunc(ovDNS.Segments, func(s vlan.Segment) bool { return s.ID == "iot" && slices.Equal(s.DHCPDNS, []string{"192.168.29.88", "223.5.5.5"}) }) {
		t.Fatalf("iot DHCPDNS not parsed")
	}
	svcDNS := vlan.NewService(envDNS)
	for _, bad := range [][]string{{"not-an-ip"}, {"127.0.0.1"}, {"0.0.0.0"}, {"224.0.0.1"}, {"255.255.255.255"}, {"223.5.5.5;rm"}, {"223.5.5.5", "119.29.29.29", "114.114.114.114", "1.1.1.1", "8.8.8.8"}} {
		if p, err := svcDNS.PreviewSave(t.Context(), "192.168.10.179", vlan.SaveSegmentRequest{ID: "guest", VLANID: 30, IPAddr: "192.168.30.1", DHCPDNS: bad}); err != nil || p.Valid {
			t.Fatalf("expected invalid DHCPDNS %v", bad)
		}
	}
	dnsBypassFile := filepath.Join(t.TempDir(), "vlan-dns-bypass.list")
	envDNS.DNSBypassFile = dnsBypassFile
	reqDNS := vlan.SaveSegmentRequest{
		ID: "guest", VLANID: 30, IPAddr: "192.168.30.1", ProxyMode: vlan.ProxyModeDirect,
		DHCPDNS: []string{"192.168.29.88", "192.168.1.53", "223.5.5.5"},
		Ports:   map[string]string{"lan3": vlan.PortModeAccess}, Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	}
	resDNS, err := vlan.NewService(envDNS).CommitSave(t.Context(), "192.168.10.179", reqDNS)
	testkit.AssertNoErr(t, err)
	jDNS := strings.Join(resDNS.UCICommands, "\n")
	if !strings.Contains(jDNS, "add_list dhcp.guest.dhcp_option='3,192.168.30.1'") || !strings.Contains(jDNS, "add_list dhcp.guest.dhcp_option='6,192.168.29.88,192.168.1.53,223.5.5.5'") ||
		!strings.Contains(jDNS, "set dhcp.guest.ra_dns='0'") || !strings.Contains(jDNS, "set dhcp.guest.dns_service='0'") ||
		strings.Index(jDNS, "dest_ip='192.168.1.53'") < 0 || strings.Index(jDNS, "dest_ip='192.168.1.53'") > strings.Index(jDNS, "singctl_block_up_guest=") {
		t.Fatalf("custom DNS commit:\n%s", jDNS)
	}
	testkit.AssertPerm0600(t, dnsBypassFile)
	if raw, _ := os.ReadFile(dnsBypassFile); !strings.Contains(string(raw), "192.168.30.0/24 192.168.29.88,192.168.1.53,223.5.5.5") {
		t.Fatalf("dns bypass file:\n%s", raw)
	}
	clearOpt6, reqDNS.DHCPDNS = true, nil
	resClear, err := vlan.NewService(envDNS).CommitSave(t.Context(), "192.168.10.179", reqDNS)
	testkit.AssertNoErr(t, err)
	jc := strings.Join(resClear.UCICommands, "\n")
	if strings.Contains(jc, "'6,") || !strings.Contains(jc, "add_list dhcp.guest.dhcp_option='3,192.168.30.1'") || !strings.Contains(jc, "delete firewall.singctl_allow_dns_guest_0") {
		t.Fatalf("clear DNS:\n%s", jc)
	}
	if rawC, _ := os.ReadFile(dnsBypassFile); strings.Contains(string(rawC), "192.168.30.0/24") {
		t.Fatalf("dns bypass not cleared:\n%s", rawC)
	}

	sDir := t.TempDir()
	sbPath, sdPath, srPath := filepath.Join(sDir, "vlan-proxy-bypass.list"), filepath.Join(sDir, "vlan-dns-bypass.list"), filepath.Join(sDir, "vlan-side-routes.list")
	var syncedSide vlan.VLANSideRouteSpec
	var syncedBypass2 []string
	var syncedDNS2 []vlan.VLANDNSBypassRule
	sEnv := vlan.Env{
		IsOpenWrt: func() bool { return true }, SideRouterIP: "192.168.55.88",
		ProxyBypassFile: sbPath, DNSBypassFile: sdPath, SideRoutesFile: srPath,
		ReadFile:    func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ListNetDevs: func() ([]string, error) { return []string{"lo", "eth0", "eth0.1", "eth0.2", "eth0.3", "eth0.8", "br-lan", "iot-br", "br-v8"}, nil },
		BatchUCI:    func(context.Context, []string) error { return nil }, ReloadNetwork: func(context.Context) error { return nil },
		SyncProxyBypass: func(_ context.Context, c []string) error { syncedBypass2 = slices.Clone(c); return vlan.WriteProxyBypassList(sbPath, c) },
		SyncDNSBypass:   func(_ context.Context, r []vlan.VLANDNSBypassRule) error { syncedDNS2 = slices.Clone(r); return vlan.WriteDNSBypassRules(sdPath, r) },
		SyncSideRoutes:  func(_ context.Context, s vlan.VLANSideRouteSpec) error { syncedSide = s; return vlan.WriteSideRouteSpec(srPath, s) },
		RunUCI: uciShowFn(map[string]string{
			"network": strings.ReplaceAll(axNetUCI, "192.168.50.1", "192.168.55.1"), "wireless": axWifiUCI,
			"dhcp":     "dhcp.lan=dhcp\ndhcp.lan.interface='lan'\ndhcp.lan.ignore='1'\ndhcp.baidu_lan=dhcp\ndhcp.baidu_lan.interface='baidu_lan'\n",
			"firewall": "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.@zone[0].network='lan'\n",
		}),
		ReadIPv4Addrs: func() (map[string]string, error) { return map[string]string{"eth0.2": "192.168.3.181/24", "br-lan": "192.168.55.1/24", "iot-br": "192.168.34.1/24", "br-v8": "192.168.89.1/24"}, nil },
	}
	sNoIP := sEnv; sNoIP.SideRouterIP = ""
	if p, err := vlan.NewService(sNoIP).PreviewSave(t.Context(), "192.168.55.10", vlan.SaveSegmentRequest{ID: "baidu_lan", VLANID: 8, IPAddr: "192.168.89.1", ProxyMode: vlan.ProxyModeSideRouter, Policy: vlan.SecurityPolicy{AllowWAN: true}}); err != nil || p.Valid {
		t.Fatal("expected missing SideRouterIP invalid")
	}
	sSvc := vlan.NewService(sEnv)
	if p, err := sSvc.PreviewSave(t.Context(), "192.168.55.10", vlan.SaveSegmentRequest{ID: "baidu_lan", VLANID: 8, IPAddr: "192.168.89.1", ProxyMode: vlan.ProxyModeSideRouter}); err != nil || p.Valid {
		t.Fatal("expected AllowWAN=false invalid")
	}
	srReq := vlan.SaveSegmentRequest{
		ID: "baidu_lan", DisplayName: "办公分流网", VLANID: 8, IPAddr: "192.168.89.1", Netmask: "255.255.255.0",
		DHCPStart: 100, DHCPLimit: 150, LeaseTime: "12h", ProxyMode: vlan.ProxyModeSideRouter,
		Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	}
	srPrev, err := sSvc.PreviewSave(t.Context(), "192.168.55.10", srReq)
	testkit.AssertNoErr(t, err)
	idxDNS := slices.Index(srPrev.UCICommands, "set firewall.singctl_allow_dns_baidu_lan_0=rule")
	idxIso := slices.Index(srPrev.UCICommands, "set firewall.singctl_side_iso_baidu_lan=rule")
	idxFwd := slices.Index(srPrev.UCICommands, "set firewall.singctl_side_fwd_baidu_lan=rule")
	if !srPrev.Valid || !slices.Contains(srPrev.UCICommands, "add_list dhcp.baidu_lan.dhcp_option='6,192.168.55.88'") || idxDNS < 0 || idxIso < 0 || idxFwd < 0 || !(idxDNS < idxIso && idxIso < idxFwd) {
		t.Fatalf("side_router preview: %+v", srPrev)
	}
	if r, err := sSvc.ApplySave(t.Context(), "192.168.55.10", srReq); err != nil || !r.OK || syncedSide.SideRouterIP != "192.168.55.88" ||
		!slices.Equal(syncedSide.CIDRs, []string{"192.168.89.0/24"}) || !slices.Contains(syncedBypass2, "192.168.89.0/24") || len(syncedDNS2) == 0 || !slices.Equal(syncedDNS2[0].DNSIPs, []string{"192.168.55.88"}) {
		t.Fatalf("side_router ApplySave: (%+v, %v)", r, err)
	}
	testkit.AssertPerm0600(t, srPath)
	srOv, err := sSvc.Overview(t.Context(), "192.168.55.10")
	testkit.AssertNoErr(t, err)
	if srOv.SideRouterIP != "192.168.55.88" || !slices.ContainsFunc(srOv.Segments, func(s vlan.Segment) bool {
		return s.ID == "baidu_lan" && s.ProxyMode == vlan.ProxyModeSideRouter && slices.ContainsFunc(s.Relations, func(b vlan.RelationBadge) bool { return strings.Contains(b.Text, "旁路由分流") })
	}) {
		t.Fatalf("side_router Overview: %+v", srOv)
	}
	if _, err := sSvc.ApplyDelete(t.Context(), "192.168.55.10", "baidu_lan"); err != nil || len(syncedSide.CIDRs) != 0 {
		t.Fatalf("ApplyDelete: %v %+v", err, syncedSide)
	}
}
