// 文件职责：覆盖流量卸载（fw4/TurboACC/HNAT/SFE）、光猫拓扑与指纹识别、桥接接口托管、凭据保险箱及休眠反向代理测试。
package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/gateway"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func syncTurboFile(t *testing.T, path string, opts map[string]string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("config turboacc 'config'\n")
	for k, v := range opts {
		b.WriteString("\toption " + k + " '" + v + "'\n")
	}
	testkit.AssertNoErr(t, os.WriteFile(path, []byte(b.String()), 0644))
}

func TestFlowOffload_AllEnginesAndGuards(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	backupPath, procMod := filepath.Join(dir, "flow-offload-backup.json"), filepath.Join(dir, "proc-modules")
	swOff, hwOff := "1", "1"
	var cmds []string
	fw4Deps := gateway.FlowOffloadDeps{
		BackupPath: backupPath, TurboACCConfigPath: filepath.Join(dir, "no-turbo"), ProcModulesPath: procMod,
		HNATHookTogglePath: filepath.Join(dir, "no-hook"), HNATSettingPath: filepath.Join(dir, "no-setting"), FastClassifierPath: filepath.Join(dir, "no-sfe"),
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" || n == "fw4" }, ReadFile: os.ReadFile,
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			line := strings.TrimSpace(name + " " + strings.Join(args, " "))
			cmds = append(cmds, line)
			switch line {
			case "uci -q get firewall.@defaults[0].flow_offloading":
				return []byte(swOff + "\n"), nil
			case "uci -q get firewall.@defaults[0].flow_offloading_hw":
				return []byte(hwOff + "\n"), nil
			case "uci -q get firewall.@defaults[0].fullcone":
				return nil, os.ErrNotExist
			case "uci set firewall.@defaults[0].flow_offloading=0":
				swOff = "0"
			case "uci set firewall.@defaults[0].flow_offloading=1":
				swOff = "1"
			case "uci set firewall.@defaults[0].flow_offloading_hw=0":
				hwOff = "0"
			case "uci set firewall.@defaults[0].flow_offloading_hw=1":
				hwOff = "1"
			case "fw4 reload":
				modLine := "nft_flow_offload 12288 0 - Live 0x0\n"
				if swOff == "1" || hwOff == "1" {
					modLine = "nft_flow_offload 12288 1 nf_tables, Live 0x0\n"
				}
				_ = os.WriteFile(procMod, []byte(modLine), 0644)
			}
			return []byte("ok\n"), nil
		},
	}
	_ = os.WriteFile(procMod, []byte("nft_flow_offload 12288 1 nf_tables, Live 0x0\n"), 0644)
	if st := gateway.ProbeFlowOffloadStatus(t.Context(), fw4Deps); !st.Supported || !st.Enabled || !st.UCISoftware || !st.UCIHardware || !st.KernelFlowActive {
		t.Fatalf("fw4 initial probe = %+v", st)
	}
	resOff, err := gateway.ApplyFlowOffload(t.Context(), false, fw4Deps)
	if err != nil || resOff.Enabled || !resOff.AppliedLive || resOff.RebootRequired || !slices.Contains(cmds, "fw4 reload") {
		t.Fatalf("fw4 disable = (%+v, %v)", resOff, err)
	}
	testkit.AssertPerm0600(t, backupPath)
	origBak, _ := os.ReadFile(backupPath)
	_, err = gateway.ApplyFlowOffload(t.Context(), false, fw4Deps)
	testkit.AssertNoErr(t, err)
	if afterBak, _ := os.ReadFile(backupPath); string(afterBak) != string(origBak) {
		t.Fatal("idempotent disable overwrote 0600 backup")
	}
	_ = os.WriteFile(procMod, []byte("nft_flow_offload 12288 1 nf_tables, Live 0x0\n"), 0644)
	if resOn, err := gateway.ApplyFlowOffload(t.Context(), true, fw4Deps); err != nil || !resOn.Enabled || !resOn.RestoredBackup || !resOn.AppliedLive || swOff != "1" || hwOff != "1" {
		t.Fatalf("fw4 re-enable = (%+v, %v)", resOn, err)
	}

	hDir := t.TempDir()
	hTurbo, hMod, hHook, hSet := filepath.Join(hDir, "turboacc"), filepath.Join(hDir, "modules"), filepath.Join(hDir, "hook_toggle"), filepath.Join(hDir, "hnat_setting")
	turboOpts := map[string]string{"fastpath": "mediatek_hnat", "fastpath_mh_eth_hnat": "1", "fastpath_mh_eth_hnat_v6": "1", "fastpath_mh_eth_hnat_bind_rate": "30", "fastpath_mh_eth_hnat_macvlan": "0", "tcpcca": "bbr", "fullcone": "1"}
	syncTurboFile(t, hTurbo, turboOpts)
	_ = os.WriteFile(hMod, []byte("mtkhnat 102400 1 mt_wifi, Live 0x0\nxt_FLOWOFFLOAD 16384 0 - Live 0x0\n"), 0644)
	_ = os.WriteFile(hHook, []byte("enabled\n"), 0644)
	var setWrites []string
	mockMgr := servicemgr.NewMock()
	hDeps := gateway.FlowOffloadDeps{
		BackupPath: filepath.Join(hDir, "bak.json"), TurboACCConfigPath: hTurbo, ProcModulesPath: hMod,
		HNATHookTogglePath: hHook, HNATSettingPath: hSet, FastClassifierPath: filepath.Join(hDir, "no-sfe"),
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" }, ServiceMgr: mockMgr, ReadFile: os.ReadFile,
		WriteFile: func(p string, d []byte) error {
			switch p {
			case hHook:
				v := "enabled\n"
				if strings.TrimSpace(string(d)) == "0" {
					v = "disabled\n"
				}
				return os.WriteFile(hHook, []byte(v), 0644)
			case hSet:
				setWrites = append(setWrites, strings.TrimSpace(string(d)))
				return nil
			}
			return os.WriteFile(p, d, 0644)
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "uci" && len(args) >= 2 && args[0] == "set" {
				if k, v, ok := strings.Cut(args[1], "="); ok && strings.HasPrefix(k, "turboacc.config.") {
					turboOpts[strings.TrimPrefix(k, "turboacc.config.")] = v
					syncTurboFile(t, hTurbo, turboOpts)
				}
			}
			if name == "uci" && len(args) == 3 && args[0] == "-q" && args[1] == "get" {
				if args[2] == "firewall.@defaults[0].fullcone" {
					return []byte("1\n"), nil
				}
				return nil, os.ErrNotExist
			}
			return []byte("ok\n"), nil
		},
	}
	if st := gateway.ProbeFlowOffloadStatus(t.Context(), hDeps); !st.Supported || !st.Enabled || !st.HNATActive || st.KernelFlowActive ||
		st.TurboACCFastpath != "mediatek_hnat" || !slices.Contains(st.PreservedFeatures, "TCP BBR 拥塞控制") || !slices.Contains(st.PreservedFeatures, "FullCone NAT") {
		t.Fatalf("HNAT probe = %+v", st)
	}
	if off, err := gateway.ApplyFlowOffload(t.Context(), false, hDeps); err != nil || off.Enabled || !off.AppliedLive || off.RebootRequired ||
		off.Status.HNATActive || turboOpts["fastpath"] != "none" || turboOpts["tcpcca"] != "bbr" || turboOpts["fullcone"] != "1" || !slices.Contains(mockMgr.Calls(), "reload firewall") {
		t.Fatalf("HNAT disable = (%+v, %v) %+v", off, err, turboOpts)
	}
	if on, err := gateway.ApplyFlowOffload(t.Context(), true, hDeps); err != nil || !on.Enabled || !on.RestoredBackup || !on.AppliedLive ||
		!on.Status.HNATActive || !slices.Contains(setWrites, "8 1") || !slices.Contains(setWrites, "11 30") {
		t.Fatalf("HNAT re-enable = (%+v, %v) %v", on, err, setWrites)
	}

	sDir := t.TempDir()
	sTurbo, sMod, sFast := filepath.Join(sDir, "turboacc"), filepath.Join(sDir, "modules"), filepath.Join(sDir, "skip_to_bridge_ingress")
	sOpts := map[string]string{"fastpath": "fast_classifier", "fastpath_fc_br": "1", "tcpcca": "bbr"}
	syncTurboFile(t, sTurbo, sOpts)
	_ = os.WriteFile(sMod, []byte("fast_classifier 65536 0 - Live 0x0\n"), 0644)
	_ = os.WriteFile(sFast, []byte("1\n"), 0644)
	var sCmds []string
	sDeps := gateway.FlowOffloadDeps{
		BackupPath: filepath.Join(sDir, "bak.json"), TurboACCConfigPath: sTurbo, ProcModulesPath: sMod,
		HNATHookTogglePath: filepath.Join(sDir, "no-hook"), HNATSettingPath: filepath.Join(sDir, "no-set"), FastClassifierPath: sFast,
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" || n == "fw4" || n == "rmmod" || n == "modprobe" },
		ReadFile: os.ReadFile, WriteFile: func(p string, d []byte) error { return os.WriteFile(p, d, 0644) },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			sCmds = append(sCmds, strings.TrimSpace(name+" "+strings.Join(args, " ")))
			if name == "uci" && len(args) >= 2 && args[0] == "set" {
				if k, v, ok := strings.Cut(args[1], "="); ok && strings.HasPrefix(k, "turboacc.config.") {
					sOpts[strings.TrimPrefix(k, "turboacc.config.")] = v
					syncTurboFile(t, sTurbo, sOpts)
				}
			} else if name == "rmmod" {
				_ = os.WriteFile(sMod, nil, 0644)
			} else if name == "modprobe" {
				_ = os.WriteFile(sMod, []byte("fast_classifier 65536 0 - Live 0x0\n"), 0644)
			} else if name == "uci" && len(args) == 3 && args[0] == "-q" {
				return nil, os.ErrNotExist
			}
			return []byte("ok\n"), nil
		},
	}
	if st := gateway.ProbeFlowOffloadStatus(t.Context(), sDeps); !st.Enabled || !st.SFEActive || !slices.Contains(st.ActiveEngines, "SFE 快捷转发") {
		t.Fatalf("SFE probe = %+v", st)
	}
	if off, err := gateway.ApplyFlowOffload(t.Context(), false, sDeps); err != nil || !off.AppliedLive || off.RebootRequired || !slices.Contains(sCmds, "rmmod fast_classifier") || sOpts["tcpcca"] != "bbr" {
		t.Fatalf("SFE disable = (%+v, %v) %v", off, err, sCmds)
	}
	if fc, _ := os.ReadFile(sFast); strings.TrimSpace(string(fc)) != "0" {
		t.Fatalf("skip_to_bridge_ingress = %q", fc)
	}
	if on, err := gateway.ApplyFlowOffload(t.Context(), true, sDeps); err != nil || !on.AppliedLive || !on.RestoredBackup || !on.Status.SFEActive || !slices.Contains(sCmds, "modprobe fast_classifier") {
		t.Fatalf("SFE restore = (%+v, %v)", on, err)
	}

	nbDir := t.TempDir()
	nbTurbo, nbHook := filepath.Join(nbDir, "turboacc"), filepath.Join(nbDir, "hook_toggle")
	_ = os.WriteFile(nbTurbo, []byte("config turboacc 'config'\n\toption fastpath 'none'\n"), 0644)
	_ = os.WriteFile(nbHook, []byte("disabled\n"), 0644)
	var nbSets []string
	nbHNAT := gateway.FlowOffloadDeps{
		BackupPath: filepath.Join(nbDir, "none.json"), TurboACCConfigPath: nbTurbo, ProcModulesPath: filepath.Join(nbDir, "nm"),
		HNATHookTogglePath: nbHook, HNATSettingPath: filepath.Join(nbDir, "hs"), FastClassifierPath: filepath.Join(nbDir, "ns"),
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" }, ServiceMgr: servicemgr.NewMock(),
		ReadFile: os.ReadFile, WriteFile: func(p string, d []byte) error {
			if p == nbHook {
				return os.WriteFile(nbHook, []byte("enabled\n"), 0644)
			}
			return os.WriteFile(p, d, 0644)
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "uci" && len(args) >= 2 && args[0] == "set" {
				nbSets = append(nbSets, args[1])
				return nil, nil
			}
			if (name == "uci" && len(args) >= 1 && args[0] == "commit") || name == "fw4" {
				return nil, nil
			}
			return nil, os.ErrNotExist
		},
	}
	if r, err := gateway.ApplyFlowOffload(t.Context(), true, nbHNAT); err != nil || r.RestoredBackup || !r.Enabled || !slices.Contains(nbSets, "turboacc.config.fastpath=mediatek_hnat") {
		t.Fatalf("HNAT enable without backup = (%+v, %v) %v", r, err, nbSets)
	}
	uciSW := "0"
	if r, err := gateway.ApplyFlowOffload(t.Context(), true, gateway.FlowOffloadDeps{
		BackupPath: filepath.Join(nbDir, "none2.json"), TurboACCConfigPath: filepath.Join(nbDir, "nt"), ProcModulesPath: filepath.Join(nbDir, "nm"),
		HNATHookTogglePath: filepath.Join(nbDir, "nh"), FastClassifierPath: filepath.Join(nbDir, "ns"),
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" || n == "fw4" }, ReadFile: os.ReadFile,
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name + " " + strings.Join(args, " ") {
			case "uci set firewall.@defaults[0].flow_offloading=1":
				uciSW = "1"; return nil, nil
			case "uci commit firewall", "fw4 reload":
				return nil, nil
			case "uci -q get firewall.@defaults[0].flow_offloading":
				return []byte(uciSW + "\n"), nil
			}
			return nil, os.ErrNotExist
		},
	}); err != nil || !r.Enabled || !r.AppliedLive || r.RebootRequired {
		t.Fatalf("UCI enable without backup = (%+v, %v)", r, err)
	}

	_ = os.WriteFile(nbHook, []byte("enabled\n"), 0644)
	stubDeps := nbHNAT
	stubDeps.TurboACCConfigPath, stubDeps.WriteFile = filepath.Join(nbDir, "nt"), func(string, []byte) error { return nil }
	stubDeps.RunCmd = func(context.Context, string, ...string) ([]byte, error) { return []byte("0\n"), nil }
	if r, err := gateway.ApplyFlowOffload(t.Context(), false, stubDeps); err != nil || r.AppliedLive || !r.RebootRequired || !strings.Contains(r.Message, "重启") {
		t.Fatalf("stubborn hook = (%+v, %v)", r, err)
	}
	unsup := gateway.FlowOffloadDeps{TurboACCConfigPath: nbHook + "x", ProcModulesPath: nbHook + "x", HNATHookTogglePath: nbHook + "x", FastClassifierPath: nbHook + "x", IsOpenWrt: func() bool { return false }, HasCommand: func(string) bool { return false }, ReadFile: os.ReadFile}
	if gateway.ProbeFlowOffloadStatus(t.Context(), unsup).Supported {
		t.Fatal("expected Supported=false")
	}
	if _, err := gateway.ApplyFlowOffload(t.Context(), false, unsup); err == nil {
		t.Fatal("expected error on unsupported host")
	}
	_ = os.WriteFile(filepath.Join(nbDir, "race_mods"), []byte("xt_FLOWOFFLOAD 16384 0 - Live 0x0\n"), 0644)
	raceDeps := gateway.FlowOffloadDeps{
		BackupPath: filepath.Join(nbDir, "r.json"), TurboACCConfigPath: nbHook + "x", ProcModulesPath: filepath.Join(nbDir, "race_mods"),
		HNATHookTogglePath: nbHook + "x", FastClassifierPath: nbHook + "x", IsOpenWrt: func() bool { return true },
		HasCommand: func(n string) bool { return n == "uci" }, ReadFile: os.ReadFile, RunCmd: func(context.Context, string, ...string) ([]byte, error) { return []byte("0\n"), nil },
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if st := gateway.ProbeFlowOffloadStatus(t.Context(), raceDeps); !st.Supported || st.Enabled {
				t.Errorf("concurrent probe = %+v", st)
			}
		})
	}
	wg.Wait()
}

func TestModem_ValidateClassifyProbeBridgeAndVault(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw, want string
		wantErr   bool
	}{
		{"", "", false}, {"  192.168.3.1  ", "192.168.3.1", false}, {"192.168.100.1", "192.168.100.1", false},
		{"10.0.0.1", "10.0.0.1", false}, {"172.16.1.1", "172.16.1.1", false},
		{"127.0.0.1", "", true}, {"100.64.0.1", "", true}, {"203.0.113.1", "", true}, {"169.254.1.1", "", true},
		{"224.0.0.1", "", true}, {"255.255.255.255", "", true}, {"192.168.55.1", "", true}, {"192.168.55.88", "", true},
		{"192.168.3.1;reboot", "", true}, {"not-an-ip", "", true}, {"2001:db8::1", "", true},
	} {
		got, err := gateway.ValidateModemIP(tc.raw, "192.168.55.1", "192.168.55.88")
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Fatalf("ValidateModemIP(%q) = (%q, %v)", tc.raw, got, err)
		}
	}

	for _, tc := range []struct {
		name, body, wantKind, wantHint string
		hdrs                           http.Header
	}{
		{"huawei_router_r3", `<html><script>xmlHttp.open("GET", "/api/system/routerstatus", true);</script></html>`, gateway.DeviceKindRouter, "华为家用路由器", http.Header{"Set-Cookie": {"SessionID_R3=abc; path=/"}}},
		{"openwrt_luci", `<title>OpenWrt - LuCI</title><form action="/cgi-bin/luci"></form>`, gateway.DeviceKindRouter, "OpenWrt", nil},
		{"xiaomi_router", `<title>MiWiFi 管理</title>`, gateway.DeviceKindRouter, "小米", nil},
		{"telecom_tianyi", `<title>中国电信智能网关</title><img src="/luci-static/resources/image/logo_tianyi.png"><input type="hidden" name="username" value="telecomadmin"><script>window.localStorage.setItem("hasPots", 1);</script>`, gateway.DeviceKindModem, "电信", nil},
		{"telecom_boa_8080", `<form action=/boaform/admin/formLogin method=POST><input onclick="location.href='/usereg.asp'"></form>`, gateway.DeviceKindModem, "电信", http.Header{"Server": {"Boa/0.93.15"}}},
		{"huawei_ont", `<title>OptiXstar HN8145X6</title><script>fetch("/asp/GetRandCount.asp")</script>`, gateway.DeviceKindModem, "华为", nil},
		{"zte_ont", `<title>ZXHN F7607P</title>`, gateway.DeviceKindModem, "中兴", nil},
		{"fiberhome_ont", `<title>烽火智能网关 HG6143D</title>`, gateway.DeviceKindModem, "烽火", nil},
		{"cmcc_ont", `<div>中国移动宽带网关</div><input value="CMCCAdmin">`, gateway.DeviceKindModem, "移动", nil},
		{"unicom_ont", `<div>中国联通</div><input value="CUAdmin">`, gateway.DeviceKindModem, "联通", nil},
		{"huawei_router_zte_regex", `<html><script>xmlHttp.open("GET", "/api/system/routerstatus", true);var ismobile = /mobile|netfront|yas\-|your|zeto|zte\-/i.test(useragent.substr(0,4));</script></html>`, gateway.DeviceKindRouter, "华为家用路由器", http.Header{"Set-Cookie": {"SessionID_R3=045cf663f460hg8145deadbeef; path=/"}}},
		{"zte_f460", `<title>ZTE F460 GPON</title>`, gateway.DeviceKindModem, "中兴", nil},
	} {
		kind, hint := gateway.ClassifyGatewayEndpoint(tc.hdrs, tc.body)
		if kind != tc.wantKind || (tc.wantHint != "" && !strings.Contains(hint, tc.wantHint)) {
			t.Fatalf("%s: (%q, %q)", tc.name, kind, hint)
		}
	}

	if hops := gateway.ParseTraceroutePrivateHops("traceroute to 223.5.5.5\n 1 192.168.3.1 3ms\n 2 192.168.1.1 1ms\n 3 * * *\n 4 203.0.113.9 4ms\n 5 192.168.99.1 8ms\n"); !slices.Equal(hops, []string{"192.168.3.1", "192.168.1.1"}) {
		t.Fatalf("ParseTraceroutePrivateHops = %v", hops)
	}
	dhcpWANRun := func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name + " " + strings.Join(args, " ") {
		case "ifstatus wan":
			return []byte(`{"up":true,"proto":"dhcp","device":"eth0.2","l3_device":"eth0.2","ipv4-address":[{"address":"192.168.3.181","mask":24}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"192.168.3.1"}]}`), nil
		case "uci -q get network.wan.proto":
			return []byte("dhcp\n"), nil
		case "uci -q get network.wan.device":
			return []byte("eth0.2\n"), nil
		}
		return nil, os.ErrNotExist
	}
	stHua := gateway.ProbeModemStatus(t.Context(), config.GatewayConfig{Mode: "main"}, gateway.TopologyInfo{LANIP: "192.168.55.1", LANCIDR: "192.168.55.0/24", LANIface: "br-lan", CurrentGatewayIP: "192.168.3.1"}, gateway.ModemDeps{
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "ifstatus" || n == "uci" }, RunCmd: dhcpWANRun,
		HTTPProbe: func(_ context.Context, s, ip string, p int) (int, http.Header, string, int, error) {
			if s == "http" && ip == "192.168.3.1" && p == 80 {
				return 200, http.Header{"X-Frame-Options": {"SAMEORIGIN"}}, `<html><script>xmlHttp.open("GET", "/api/system/routerstatus", true);</script></html>`, 2, nil
			}
			return 0, nil, "", 0, os.ErrNotExist
		},
	})
	if !stHua.Supported || stHua.AccessMode != gateway.ModemAccessRouterNAT || stHua.WANExitType != gateway.WANExitPrivate || !stHua.Online || !strings.Contains(stHua.VendorHint, "华为家用路由器") || stHua.DeviceKind != gateway.DeviceKindRouter || stHua.BridgeHelperCapable {
		t.Fatalf("stHua = %+v", stHua)
	}
	stPPPoE := gateway.ProbeModemStatus(t.Context(), config.GatewayConfig{Mode: "main", ModemIP: "192.168.1.1"}, gateway.TopologyInfo{LANIP: "192.168.1.1", LANCIDR: "192.168.1.0/24", LANIface: "br-lan"}, gateway.ModemDeps{
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "ifstatus" || n == "uci" },
		LocalSubnets: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name + " " + strings.Join(args, " ") {
			case "ifstatus wan":
				return []byte(`{"up":true,"proto":"pppoe","device":"eth0.2","l3_device":"pppoe-wan","ipv4-address":[{"address":"100.64.10.5","mask":32}]}`), nil
			case "uci -q get network.wan.proto":
				return []byte("pppoe\n"), nil
			case "uci -q get network.wan.device":
				return []byte("eth0.2\n"), nil
			}
			return nil, os.ErrNotExist
		},
		HTTPProbe: func(context.Context, string, string, int) (int, http.Header, string, int, error) { return 0, nil, "", 0, os.ErrNotExist },
	})
	if stPPPoE.AccessMode != gateway.ModemAccessPPPoEBridge || stPPPoE.WANExitType != gateway.WANExitCGNAT || !stPPPoE.BridgeHelperCapable || stPPPoE.SubnetConflict == "" {
		t.Fatalf("stPPPoE = %+v", stPPPoE)
	}
	stSide := gateway.ProbeModemStatus(t.Context(), config.GatewayConfig{Mode: "side", MainRouterIP: "192.168.55.1"}, gateway.TopologyInfo{LANIP: "192.168.55.88", LANCIDR: "192.168.55.0/24", LANIface: "eth0", CurrentGatewayIP: "192.168.55.1"}, gateway.ModemDeps{
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" }, RunCmd: func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
		HTTPProbe: func(_ context.Context, s, ip string, p int) (int, http.Header, string, int, error) {
			if ip == "192.168.55.1" {
				t.Fatal("must skip mainRouterIP")
			}
			if s == "http" && ip == "192.168.3.1" && p == 80 {
				return 200, http.Header{}, `<title>ZXHN F663N</title>`, 3, nil
			}
			return 0, nil, "", 0, os.ErrNotExist
		},
	})
	if stSide.AccessMode != gateway.ModemAccessSideViaMain || stSide.EffectiveModemIP != "192.168.3.1" || !strings.Contains(stSide.VendorHint, "中兴") {
		t.Fatalf("stSide = %+v", stSide)
	}
	stTriple := gateway.ProbeModemStatus(t.Context(), config.GatewayConfig{Mode: "main"}, gateway.TopologyInfo{LANIP: "192.168.55.1", LANCIDR: "192.168.55.0/24", LANIface: "br-lan", CurrentGatewayIP: "192.168.3.1"}, gateway.ModemDeps{
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "ifstatus" || n == "uci" || n == "traceroute" },
		TraceHops: func(context.Context) []string { return []string{"192.168.3.1", "192.168.1.1"} }, RunCmd: dhcpWANRun,
		HTTPProbe: func(_ context.Context, s, ip string, p int) (int, http.Header, string, int, error) {
			if s == "http" && ip == "192.168.3.1" && p == 80 {
				return 200, http.Header{"Set-Cookie": {"SessionID_R3=test; path=/"}}, `<html><script>xmlHttp.open("GET","/api/system/routerstatus",true);</script></html>`, 1, nil
			}
			if s == "http" && ip == "192.168.1.1" && p == 80 {
				return 200, http.Header{"X-Frame-Options": {"SAMEORIGIN"}}, `<html><title>中国电信智能网关</title><input value="telecomadmin"><script>localStorage.setItem("hasPots", 1)</script></html>`, 2, nil
			}
			if s == "http" && ip == "192.168.1.1" && p == 8080 {
				return 200, http.Header{"Server": {"Boa/0.93.15"}}, `<form action=/boaform/admin/formLogin method=POST></form>`, 2, nil
			}
			return 0, nil, "", 0, os.ErrNotExist
		},
	})
	if stTriple.EffectiveModemIP != "192.168.1.1" || stTriple.AdminPort != 8080 || stTriple.NATLayers != 3 || !strings.Contains(stTriple.DoubleNATHint, "三层 NAT") || len(stTriple.UpstreamHops) != 2 {
		t.Fatalf("stTriple = %+v", stTriple)
	}

	if _, err := gateway.ApplyModemBridgeHelper(t.Context(), true, "192.168.1.1", gateway.TopologyInfo{LANIP: "192.168.1.1", LANCIDR: "192.168.1.0/24"}, gateway.ModemDeps{
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return n == "uci" || n == "ifstatus" },
		LocalSubnets: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "uci" && strings.Join(args, " ") == "-q get network.wan.proto" {
				return []byte("pppoe\n"), nil
			}
			return []byte("eth0.2\n"), nil
		},
	}); err == nil {
		t.Fatal("expected bridge subnet conflict")
	}
	var bCmds, wanNets []string
	bDeps := gateway.ModemDeps{
		IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return slices.Contains([]string{"uci", "ifstatus", "ifup", "ifdown", "fw4"}, n) },
		LocalSubnets: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.55.0/24")} }, ServiceMgr: servicemgr.NewMock(),
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			bCmds = append(bCmds, cmd)
			switch cmd {
			case "uci -q get network.wan.proto":
				return []byte("pppoe\n"), nil
			case "uci -q get network.wan.device":
				return []byte("eth0.2\n"), nil
			case "uci -q get firewall.@zone[1].name":
				return []byte("wan\n"), nil
			case "uci -q get firewall.@zone[1].network":
				if len(wanNets) == 0 {
					return []byte("wan wan6\n"), nil
				}
				return []byte(strings.Join(wanNets, " ") + "\n"), nil
			case "uci add_list firewall.@zone[1].network=singctl_modem":
				wanNets = []string{"wan", "wan6", gateway.ModemBridgeUCISection}
			case "uci del_list firewall.@zone[1].network=singctl_modem":
				wanNets = []string{"wan", "wan6"}
			}
			return []byte("ok\n"), nil
		},
	}
	topoB := gateway.TopologyInfo{LANIP: "192.168.55.1", LANCIDR: "192.168.55.0/24"}
	_, err := gateway.ApplyModemBridgeHelper(t.Context(), true, "192.168.100.1", topoB, bDeps)
	testkit.AssertNoErr(t, err)
	for _, w := range []string{"uci set network.singctl_modem.device=eth0.2", "uci set network.singctl_modem.ipaddr=192.168.100.254", "uci add_list firewall.@zone[1].network=singctl_modem", "ifup singctl_modem", "fw4 reload"} {
		if !slices.Contains(bCmds, w) {
			t.Fatalf("bridge enable missing %q", w)
		}
	}
	bCmds = nil
	_, err = gateway.ApplyModemBridgeHelper(t.Context(), false, "", topoB, bDeps)
	testkit.AssertNoErr(t, err)
	for _, w := range []string{"ifdown singctl_modem", "uci -q delete network.singctl_modem", "uci -q del_list firewall.@zone[1].network=singctl_modem", "fw4 reload"} {
		if !slices.Contains(bCmds, w) {
			t.Fatalf("bridge disable missing %q", w)
		}
	}

	vp := gateway.ModemVaultPath(filepath.Join(t.TempDir(), "singctl.yaml"))
	if filepath.Base(vp) != "modem-auth.json" || gateway.LoadModemCredentialsSummary(vp).Super.Saved {
		t.Fatalf("vault init: %q", vp)
	}
	now := time.Unix(1732600000, 0).UTC()
	for _, bad := range []struct{ slot, u, p string }{
		{"admin", "u", "p"}, {"super", "telecomadmin", ""}, {"super", "telecom\nadmin", "secret"}, {"super", "telecomadmin", strings.Repeat("x", 129)},
	} {
		if _, err := gateway.SaveModemCredentialSlot(vp, bad.slot, bad.u, bad.p, false, now); err == nil {
			t.Fatalf("expected vault error for %+v", bad)
		}
	}
	sum, err := gateway.SaveModemCredentialSlot(vp, "super", "telecomadmin", "Sup3r!Pass", false, now)
	testkit.AssertNoErr(t, err)
	testkit.AssertPerm0600(t, vp)
	sum, err = gateway.SaveModemCredentialSlot(vp, "super", "telecomadmin2", "", false, now.Add(time.Minute))
	testkit.AssertNoErr(t, err)
	if u, p, err := gateway.ReadModemCredentialSecret(vp, "super"); err != nil || u != "telecomadmin2" || p != "Sup3r!Pass" {
		t.Fatalf("ReadModemCredentialSecret = (%q, %q, %v)", u, p, err)
	}
	if sj, _ := json.Marshal(sum); strings.Contains(string(sj), "Sup3r!Pass") {
		t.Fatalf("vault summary leaked password")
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() { _, _ = gateway.SaveModemCredentialSlot(vp, "user", "useradmin", "UserPass#"+strconv.Itoa(i), false, now); _ = gateway.LoadModemCredentialsSummary(vp) })
	}
	wg.Wait()
	if sum, err = gateway.SaveModemCredentialSlot(vp, "super", "", "", true, now.Add(2*time.Minute)); err != nil || sum.Super.Saved {
		t.Fatalf("clearSlot = (%+v, %v)", sum, err)
	}
	if _, _, err := gateway.ReadModemCredentialSecret(vp, "super"); err == nil {
		t.Fatal("expected error reading cleared slot")
	}
}

func TestModemProxy_SecurityIdleSleepAndFramebusterRewrite(t *testing.T) {
	t.Parallel()
	var seenOrigin, seenReferer, seenCookie string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrigin, seenReferer, seenCookie = r.Header.Get("Origin"), r.Header.Get("Referer"), r.Header.Get("Cookie")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'; script-src 'self'")
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "modem-sid-1", Path: "/", Secure: true})
		switch r.URL.Path {
		case "/api/system/routerstatus":
			_, _ = w.Write([]byte(`{"guide":true}`))
		case "/login.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`if (window != top) top.location.href = "/cgi-bin/luci";`))
		case "/admin/login.asp":
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			_, _ = w.Write([]byte(`<html><head><script>if (window.top != window.self) { window.top.location.href = "/admin/login.asp"; }</script></head><body><form id="login_form"><input id="login_username"><input id="login_password" type="password"></form></body></html>`))
		default:
			_, _ = w.Write([]byte(`<html>ok</html>`))
		}
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	port, _ := strconv.Atoi(u.Port())

	mgr := gateway.NewModemProxyManager(gateway.ModemProxyOptions{IdleTimeout: 120 * time.Millisecond, AllowLoopbackTargetForTest: true, Authorizer: func(*http.Request) bool { return false }})
	defer func() { _ = mgr.Close() }()
	sess, err := mgr.Open(gateway.ModemProxyTarget{Scheme: "http", IP: u.Hostname(), Port: port}, 0)
	if err != nil || !sess.Running || sess.Port == 0 || sess.Ticket == "" {
		t.Fatalf("Open = (%+v, %v)", sess, err)
	}
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	proxyBase := "http://127.0.0.1:" + strconv.Itoa(sess.Port)
	if resp, err := noRedir.Get(proxyBase + "/"); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = (%v, %v)", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	for _, tc := range []struct {
		remote string
		want   int
	}{{"203.0.113.9:12345", http.StatusForbidden}, {"100.64.0.5:4321", http.StatusUnauthorized}} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remote
		rec := httptest.NewRecorder()
		mgr.ServeHTTP(rec, req)
		testkit.AssertStatus(t, rec, tc.want)
	}
	tResp, err := noRedir.Get(proxyBase + "/?_sc_modem_ticket=" + url.QueryEscape(sess.Ticket))
	testkit.AssertNoErr(t, err)
	_ = tResp.Body.Close()
	if tResp.StatusCode != http.StatusFound || len(tResp.Cookies()) == 0 {
		t.Fatalf("ticket exchange failed: %d", tResp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, proxyBase+"/api/system/routerstatus", nil)
	for _, c := range tResp.Cookies() {
		req.AddCookie(c)
	}
	req.AddCookie(&http.Cookie{Name: "singctl_session", Value: "secret-singctl-tok"})
	req.AddCookie(&http.Cookie{Name: "SID", Value: "modem-sid-1"})
	req.Header.Set("Origin", "http://192.168.55.1:8090")
	req.Header.Set("Referer", "http://192.168.55.1:8090/net/modem")
	apiResp, err := noRedir.Do(req)
	testkit.AssertNoErr(t, err)
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != 200 || apiResp.Header.Get("X-Frame-Options") != "" ||
		strings.Contains(strings.ToLower(apiResp.Header.Get("Content-Security-Policy")), "frame-ancestors") ||
		seenOrigin != up.URL || !strings.HasPrefix(seenReferer, up.URL) ||
		strings.Contains(seenCookie, "singctl_session") || !strings.Contains(seenCookie, "SID=modem-sid-1") {
		t.Fatalf("headers/cookies mismatch: origin=%q ref=%q cookie=%q", seenOrigin, seenReferer, seenCookie)
	}
	for deadline := time.Now().Add(800 * time.Millisecond); time.Now().Before(deadline) && mgr.Status().Running; time.Sleep(25 * time.Millisecond) {
	}
	if mgr.Status().Running {
		t.Fatal("modem proxy did not auto-sleep")
	}

	mgr2 := gateway.NewModemProxyManager(gateway.ModemProxyOptions{IdleTimeout: time.Second, AllowLoopbackTargetForTest: true, Authorizer: func(*http.Request) bool { return true }})
	defer func() { _ = mgr2.Close() }()
	sess2, err := mgr2.Open(gateway.ModemProxyTarget{Scheme: "http", IP: u.Hostname(), Port: port}, 0)
	testkit.AssertNoErr(t, err)
	if sess2.AutofillNonce == "" {
		t.Fatal("missing AutofillNonce")
	}
	p2 := "http://127.0.0.1:" + strconv.Itoa(sess2.Port)
	hResp, err := http.Get(p2 + "/admin/login.asp")
	testkit.AssertNoErr(t, err)
	rawHTML, _ := io.ReadAll(hResp.Body)
	_ = hResp.Body.Close()
	htmlStr := string(rawHTML)
	idx := strings.Index(htmlStr, `<script data-sc-modem-helper="1">`)
	if strings.Contains(htmlStr, "window.top != window.self") || idx < 0 || !strings.Contains(htmlStr[idx:], sess2.AutofillNonce) || !strings.Contains(htmlStr[idx:], "captcha_required") {
		t.Fatalf("HTML rewrite failed:\n%s", htmlStr)
	}
	for _, b := range rawHTML[idx:] {
		if b >= 128 {
			t.Fatalf("helper script non-ASCII byte 0x%02x", b)
		}
	}
	jResp, err := http.Get(p2 + "/login.js")
	testkit.AssertNoErr(t, err)
	rawJS, _ := io.ReadAll(jResp.Body)
	_ = jResp.Body.Close()
	if strings.Contains(string(rawJS), "window != top") {
		t.Fatalf("JS framebuster not neutralized: %s", rawJS)
	}
}
