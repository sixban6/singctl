// 文件职责：合并验证 Wi-Fi/Chassis、VLAN/Modem、网关拓扑与零订阅 WorkMode、审计限流/规则/PCDN/画像、分流/防火墙/本地域名/策略组及 Tailscale Mesh/P2P/CloudACL/安全头 API。
package webui_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"singctl/configs"
	"singctl/internal/adguard"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/firewall"
	"singctl/internal/gateway"
	"singctl/internal/homedomain"
	"singctl/internal/netdiag"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"singctl/internal/singbox"
	"singctl/internal/singbox/sboption"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
	"singctl/internal/vlan"
	"singctl/internal/webui"
	"singctl/internal/wifiopt"
)

func newTestWifiWebServer(t *testing.T, password string, muts ...func(*webui.Options, *wifiopt.Env, map[string][]byte)) (*webui.Server, *atomic.Int32, chan struct{}) {
	t.Helper()
	tmp := t.TempDir()
	wifiFile, sysctlFile, rcLocalFile, quicSysctl := filepath.Join(tmp, "wireless"), filepath.Join(tmp, "sysctl.conf"), filepath.Join(tmp, "rc.local"), filepath.Join(tmp, "99-quic-buffer.conf")
	writeFiles0600(t, map[string][]byte{wifiFile: []byte("config wifi-device 'MT7986_1_1'\n\toption channel '1'\n"), sysctlFile: []byte("# sysctl\n")})
	_ = os.WriteFile(rcLocalFile, []byte("#!/bin/sh\nexit 0\n"), 0700)
	var mu sync.Mutex
	var reloads atomic.Int32
	reloadDone, rpsPath := make(chan struct{}, 4), "/sys/class/net/eth0/queues/rx-0/rps_cpus"
	files := map[string][]byte{
		"/proc/net/dev": []byte("  ra0: 100 1000 10 0 0 0 0 0 100 1000 0 0 0 0 0 0\n rax0: 100 2000 0 0 0 0 0 0 100 2000 0 0 0 0 0 0\n"), "/tmp/dhcp.leases": []byte("1795550000 02:aa:bb:cc:dd:ee 192.168.89.137 dev-mbp *\n"),
		"/proc/meminfo": []byte("MemTotal:         235520 kB\n"), "/proc/sys/net/netfilter/nf_conntrack_max": []byte("16384\n"), "/proc/sys/net/netfilter/nf_conntrack_count": []byte("250\n"),
		"/proc/sys/net/core/rmem_max": []byte("212992\n"), "/proc/sys/net/core/wmem_max": []byte("212992\n"), "/proc/sys/net/core/rmem_default": []byte("212992\n"), "/proc/sys/net/core/wmem_default": []byte("212992\n"),
		"/proc/sys/net/core/default_qdisc": []byte("fq_codel\n"), "/proc/sys/net/ipv4/tcp_congestion_control": []byte("cubic\n"), "/proc/sys/net/ipv4/tcp_available_congestion_control": []byte("reno cubic bbr\n"),
		"/proc/net/snmp": []byte("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 100 0 0 80 15 0\n"), rpsPath: []byte("1\n"),
	}
	uciW := "wireless.MT7986_1_1=wifi-device\nwireless.MT7986_1_1.type='mtwifi'\nwireless.MT7986_1_1.phy='ra0'\nwireless.MT7986_1_1.band='2g'\nwireless.MT7986_1_1.channel='4'\nwireless.MT7986_1_1.htmode='HE40'\nwireless.MT7986_1_1.txpower='100'\nwireless.default_MT7986_1_1=wifi-iface\nwireless.default_MT7986_1_1.device='MT7986_1_1'\nwireless.default_MT7986_1_1.mode='ap'\nwireless.default_MT7986_1_1.ssid='homewifi'\nwireless.default_MT7986_1_1.encryption='sae-mixed'\nwireless.default_MT7986_1_1.key='TopSecretWifiKey'\nwireless.default_MT7986_1_1.network='lan'\nwireless.MT7986_1_2=wifi-device\nwireless.MT7986_1_2.type='mtwifi'\nwireless.MT7986_1_2.phy='rax0'\nwireless.MT7986_1_2.band='5g'\nwireless.MT7986_1_2.channel='auto'\nwireless.MT7986_1_2.htmode='HE160'\nwireless.MT7986_1_2.txpower='100'\nwireless.default_MT7986_1_2=wifi-iface\nwireless.default_MT7986_1_2.device='MT7986_1_2'\nwireless.default_MT7986_1_2.mode='ap'\nwireless.default_MT7986_1_2.ssid='homewifi-5G'\nwireless.default_MT7986_1_2.encryption='sae-mixed'\nwireless.default_MT7986_1_2.network='lan'\n"
	iwAll := "ra0       ESSID: \"homewifi\"\n          Mode: Master  Channel: 4 (2.427 GHz)\n          Tx-Power: 23 dBm\n          Bit Rate: 286.0 MBit/s\n          Hardware: 14C3:7986 14C3:7986 [MediaTek MT7986]\nrax0      ESSID: \"homewifi-5G\"\n          Mode: Master  Channel: 52 (5.260 GHz)\n          Tx-Power: 23 dBm\n          Bit Rate: 4803.0 MBit/s\n          Hardware: 14C3:7986 14C3:7986 [MediaTek MT7986]\n"
	env := wifiopt.Env{
		GOOS:         "linux",
		WirelessFile: wifiFile, SysctlFile: sysctlFile, QuicSysctlFile: quicSysctl, RCLocalFile: rcLocalFile, PollInterval: time.Millisecond, VerifyTimeout: 20 * time.Millisecond, CPUCount: 2,
		Now: func() time.Time { return time.Unix(1795552000, 0) }, Sleep: func(context.Context, time.Duration) error { return nil }, LookPath: func(n string) (string, error) { return "/usr/sbin/" + n, nil },
		ReadFile: func(p string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if b, ok := files[p]; ok {
				return slices.Clone(b), nil
			}
			if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") {
				return nil, os.ErrNotExist
			}
			return os.ReadFile(p)
		},
		WriteFile0600: func(p string, d []byte) error {
			mu.Lock()
			defer mu.Unlock()
			if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") {
				files[p] = slices.Clone(d)
				return nil
			}
			return os.WriteFile(p, d, 0600)
		},
		Glob: func(p string) ([]string, error) {
			return map[bool][]string{true: {rpsPath}}[strings.Contains(p, "rps_cpus")], nil
		},
		ReloadWifi: func(context.Context) error {
			reloads.Add(1)
			select {
			case reloadDone <- struct{}{}:
			default:
			}
			return nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch name {
			case "uci":
				return []byte(map[bool]string{true: uciW, false: "network.lan=interface\nnetwork.lan.device='br-lan'\n"}[len(args) >= 2 && args[1] == "wireless"]), nil
			case "iwinfo":
				if len(args) == 0 {
					return []byte(iwAll), nil
				}
				return []byte(map[bool]string{true: "Cell 01 - Address: AA:BB:CC:DD:EE:01\nESSID: \"HiddenNeighbor\"\nMode: Master  Channel: 11\nSignal: -52 dBm\n", false: "Cell 01 - Address: AA:BB:CC:DD:EE:02\nESSID: \"Hidden5G\"\nMode: Master  Channel: 36\nSignal: -55 dBm\n"}[args[0] == "ra0"]), nil
			case "brctl":
				return []byte("bridge name\tbridge id\t\tSTP enabled\tinterfaces\nbr-lan\t\t7fff.1\tno\t\teth0.1\n\t\t\t\t\t\t\tra0\n\t\t\t\t\t\t\trax0\n"), nil
			case "sysctl":
				if len(args) >= 2 && args[0] == "-w" && strings.HasPrefix(args[1], "net.netfilter.nf_conntrack_max=") {
					files["/proc/sys/net/netfilter/nf_conntrack_max"] = []byte(strings.TrimPrefix(args[1], "net.netfilter.nf_conntrack_max=") + "\n")
				} else if len(args) >= 2 && args[0] == "-p" {
					for line := range strings.SplitSeq(readStr(t, args[1]), "\n") {
						if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
							files["/proc/sys/"+strings.ReplaceAll(strings.TrimSpace(k), ".", "/")] = []byte(strings.TrimSpace(v) + "\n")
						}
					}
				}
			}
			return nil, nil
		},
	}
	opts := &webui.Options{ConfigPath: testkit.NewTempConfigYAML(t, "subs: []\n"), Password: password}
	withMockSafeCommit(tmp, &safecommit.RollbackOps{ReloadOpenWrtWireless: func(context.Context) error { return nil }})(opts)
	opts.SafeCommitBaselineForTest = func() (bool, bool) { return true, true }
	for _, fn := range muts {
		fn(opts, &env, files)
	}
	return newUI(t, func(o *webui.Options) { *o = *opts; o.WifiOptServiceForTest = wifiopt.NewService(env) }), &reloads, reloadDone
}

func TestWifiAndChassisAPI_AuthOverviewApplyAsync(t *testing.T) {
	srvAuth, _, _ := newTestWifiWebServer(t, "secret-pass")
	runReqs(t, srvAuth, "", []rc{{http.MethodGet, "/api/wifi/overview", nil, 401, nil}, {http.MethodPost, "/api/wifi/retest", `{}`, 401, nil}})
	srv, reloads, _ := newTestWifiWebServer(t, "")
	ovRec, scRec := mustCode(t, srv, http.MethodGet, "/api/wifi/overview", nil, http.StatusOK), mustCode(t, srv, http.MethodPost, "/api/wifi/scan", `{}`, http.StatusOK)
	ov, sc := testkit.DecodeJSON[wifiopt.Overview](t, ovRec), testkit.DecodeJSON[wifiopt.ScanResult](t, scRec)
	mustCode(t, srv, http.MethodPost, "/api/wifi/apply", `{"action":"auto_optimize","recommended2gChannel":1,"recommended5gChannel":149,"dryRun":true}`, http.StatusOK)
	dry0 := reloads.Load() == 0
	runReqs(t, srv, "", []rc{
		{http.MethodPost, "/api/wifi/apply", `{"action":"auto_optimize","recommended2gChannel":1,"recommended5gChannel":149}`, 200, []string{`"ok":true`, `"safeCommitToken":"`}},
		{http.MethodPost, "/api/wifi/apply", `{"action":"rm -rf"}`, 400, nil}, {http.MethodPost, "/api/wifi/retest", `{}`, 200, []string{`"supported":true`, `"statsScope":"retest"`}}, {http.MethodGet, "/api/wifi/overview?fresh=1", nil, 200, []string{`"statsScope":"retest"`}},
	})
	chk(t, !strings.Contains(ovRec.Body.String(), "TopSecretWifiKey") && ov.Supported && len(ov.Radios) == 2 && !strings.Contains(scRec.Body.String(), "HiddenNeighbor") &&
		sc.Recommended2GCh == 1 && sc.Recommended5GCh == 149 && dry0 && doJSON[wifiopt.ChassisApplyResult](t, srv, http.MethodPost, "/api/wifi/chassis", `{"enableRps":true,"tuneConntrack":true,"tuneSocketBuffer":true}`).Chassis.Optimal, ov, sc)
	delay := 25 * time.Millisecond
	asyncSrv, aReloads, done := newTestWifiWebServer(t, "", func(o *webui.Options, _ *wifiopt.Env, _ map[string][]byte) { o.WifiAsyncReloadDelayForTest = &delay })
	mustResp(t, asyncSrv, http.MethodPost, "/api/wifi/apply", `{"action":"auto_optimize","recommended5gChannel":149}`, http.StatusOK, `"ok":true`, `"asyncReload":true`, `"safeCommitToken":"`)
	chk(t, aReloads.Load() == 0, aReloads.Load())
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("async reload timeout")
	}
	srv479, _, _ := newTestWifiWebServer(t, "", func(_ *webui.Options, e *wifiopt.Env, files map[string][]byte) {
		e.GOOS, files["/proc/meminfo"] = "linux", []byte("MemTotal:       490496 kB\n")
	})
	r479 := doJSON[wifiopt.ChassisApplyResult](t, srv479, http.MethodPost, "/api/wifi/chassis", `{"tuneSocketBuffer":true}`)
	caps := webui.HostCapabilities{Firewall: true, Chassis: true}
	mut1800 := func(o *webui.Options, e *wifiopt.Env, files map[string][]byte) {
		o.HostCapabilitiesForTest, e.GOOS, e.CPUCount, e.IsOpenWrt = &caps, "linux", 4, func() bool { return false }
		files["/proc/meminfo"], files["/proc/net/snmp"] = []byte("MemTotal:       1843200 kB\n"), []byte("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 100 0 0 80 0 0\n")
	}
	sAuth, _, _ := newTestWifiWebServer(t, "pass1234", mut1800)
	mustCode(t, sAuth, http.MethodGet, "/api/chassis", nil, http.StatusUnauthorized)
	s1800, _, _ := newTestWifiWebServer(t, "", mut1800)
	st := doMap(t, s1800, http.MethodGet, "/api/status", nil)["host"].(map[string]any)["capabilities"].(map[string]any)
	ch18, resp := doJSON[wifiopt.ChassisStatus](t, s1800, http.MethodGet, "/api/chassis", nil), doJSON[wifiopt.ChassisApplyResult](t, s1800, http.MethodPost, "/api/chassis", `{"tuneSocketBuffer":true}`)
	chk(t, r479.OK && r479.RestartSingBoxRecommended && r479.Chassis.SocketBuffer.RmemMax == 4194304 && st["firewall"] == true && st["wifi"] != true && st["chassis"] == true && ch18.SocketBuffer.RecommendedRmemMax == 16777216 && resp.Chassis.SocketBuffer.RmemMax == 16777216, "chassis")
}

func TestVLANAPI_And_ModemAPI(t *testing.T) {
	newVLAN := func(withIOT bool, reloadFn func(context.Context, vlan.ReloadOptions) error, delay *time.Duration) (*webui.Server, *[]string, *bool, string) {
		tmpDir := t.TempDir()
		bypass, dnsBypass := filepath.Join(tmpDir, "vlan-proxy-bypass.list"), filepath.Join(tmpDir, "vlan-dns-bypass.list")
		var cmds []string
		var reloaded bool
		uciN := "network.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='lan1' 'lan2' 'lan3' 'lan4'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.168.29.1'\nnetwork.lan.netmask='255.255.255.0'\nnetwork.wan=interface\nnetwork.wan.device='eth1'\nnetwork.wan.proto='dhcp'\n"
		devs, addrs := []string{"lo", "eth1", "lan1", "lan2", "lan3", "lan4", "br-lan"}, map[string]string{"eth1": "192.168.1.151/24", "br-lan": "192.168.29.1/24"}
		if withIOT {
			uciN += "network.@bridge-vlan[0]=bridge-vlan\nnetwork.@bridge-vlan[0].device='br-lan'\nnetwork.@bridge-vlan[0].vlan='28'\nnetwork.@bridge-vlan[0].ports='lan3:u*'\nnetwork.iot=interface\nnetwork.iot.device='br-lan.28'\nnetwork.iot.proto='static'\nnetwork.iot.ipaddr='192.168.20.1'\nnetwork.iot.netmask='255.255.255.0'\n"
			devs, addrs["br-lan.28"] = append(devs, "br-lan.28"), "192.168.20.1/24"
		}
		svc := vlan.NewService(vlan.Env{
			IsOpenWrt: func() bool { return true }, ProxyBypassFile: bypass, DNSBypassFile: dnsBypass, ReadFile: os.ReadFile,
			ListNetDevs: func() ([]string, error) { return devs, nil }, ReadIPv4Addrs: func() (map[string]string, error) { return addrs, nil },
			BatchUCI: func(_ context.Context, c []string) error { cmds = append(cmds, c...); return nil }, ReloadNetwork: func(context.Context) error { reloaded = true; return nil }, ReloadNetworkWithOpts: reloadFn,
			SyncProxyBypass: func(_ context.Context, c []string) error { return vlan.WriteProxyBypassList(bypass, c) },
			RunUCI: func(_ context.Context, args ...string) (string, error) {
				if len(args) == 2 && args[0] == "show" {
					switch args[1] {
					case "network":
						return uciN, nil
					case "wireless":
						if withIOT {
							return "wireless.radio0=wifi-device\nwireless.radio0.type='mac80211'\nwireless.radio0.band='2g'\nwireless.singctl_vlan_iot=wifi-iface\nwireless.singctl_vlan_iot.device='radio0'\nwireless.singctl_vlan_iot.mode='ap'\nwireless.singctl_vlan_iot.network='iot'\nwireless.singctl_vlan_iot.ssid='IoT-Test'\nwireless.singctl_vlan_iot.key='SecretWifi-2026'\n", nil
						}
					}
				}
				return "", nil
			},
		})
		s := newUI(t, withMockSafeCommit(tmpDir, &safecommit.RollbackOps{}), func(o *webui.Options) {
			o.SafeCommitSpawnWatcher, o.SafeCommitBaselineForTest, o.VLANServiceForTest, o.VLANAsyncReloadDelayForTest = func(string) (int, error) { return 4242, nil }, func() (bool, bool) { return false, false }, svc, delay
		})
		return s, &cmds, &reloaded, dnsBypass
	}
	vSrv, vCmds, vRel, _ := newVLAN(false, nil, nil)
	doV := func(s *webui.Server, m, p string, b any) *httptest.ResponseRecorder {
		return testkit.DoJSONReq(t, s.Mux, m, p, b, "RemoteAddr", "192.168.29.50:54321")
	}
	iot := vlan.SaveSegmentRequest{ID: "iot", DisplayName: "IoT", Preset: vlan.PresetIoT, VLANID: 28, IPAddr: "192.168.20.1", ProxyMode: vlan.ProxyModeDirect, Ports: map[string]string{"lan3": vlan.PortModeAccess}, Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true}}
	testkit.CheckResp(t, doV(vSrv, http.MethodGet, "/api/vlan/overview", nil), 200, `"driver":"dsa"`)
	testkit.CheckResp(t, doV(vSrv, http.MethodPost, "/api/vlan/preview", iot), 200, `"valid":true`)
	testkit.CheckResp(t, doV(vSrv, http.MethodPost, "/api/vlan/apply", iot), 200, `"safeCommitToken"`)
	testkit.AssertStatus(t, doV(vSrv, http.MethodDelete, "/api/vlan/segment/lan", nil), 400)
	chk(t, *vRel && len(*vCmds) > 0, "vlan apply")
	var reqCtx, cancelReq = context.WithCancel(t.Context())
	var aRel atomic.Bool
	done, delay := make(chan error, 1), 40*time.Millisecond
	aSrv, _, _, _ := newVLAN(false, func(ctx context.Context, _ vlan.ReloadOptions) error { aRel.Store(true); done <- ctx.Err(); return nil }, &delay)
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(iot)
	req, rec := httptest.NewRequest(http.MethodPost, "/api/vlan/apply", &buf).WithContext(reqCtx), httptest.NewRecorder()
	req.RemoteAddr, req.Header = "192.168.29.50:54321", http.Header{"Content-Type": {"application/json"}}
	aSrv.Mux.ServeHTTP(rec, req)
	testkit.CheckResp(t, rec, http.StatusOK, `"active":true`)
	chk(t, !aRel.Load(), "early")
	cancelReq()
	ok(t, <-done)
	secSrv, _, _, dnsBypass := newVLAN(true, nil, nil)
	secRec := testkit.CheckResp(t, doV(secSrv, http.MethodGet, "/api/vlan/segment/iot/wifi-secret", nil), 200, `"password":"SecretWifi-2026"`)
	testkit.AssertStatus(t, doV(secSrv, http.MethodGet, "/api/vlan/segment/iot;bad/wifi-secret", nil), 400)
	testkit.AssertStatus(t, doV(secSrv, http.MethodGet, "/api/vlan/segment/nonexistent/wifi-secret", nil), 404)
	iot.DHCPDNS = []string{"192.168.29.88", "223.5.5.5"}
	testkit.CheckResp(t, doV(secSrv, http.MethodPost, "/api/vlan/apply", iot), 200, `"safeCommitToken"`)
	chk(t, strings.Contains(secRec.Header().Get("Cache-Control"), "no-store") && strings.Contains(readStr(t, dnsBypass), "192.168.20.0/24 192.168.29.88,223.5.5.5"), "vlan secret/dnsBypass")
	upModem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		_, _ = w.Write([]byte(map[bool]string{true: `{"guide":true,"isrepeater":false}`, false: `<html><script>xmlHttp.open("GET","/api/system/routerstatus",true);</script></html>`}[r.URL.Path == "/api/system/routerstatus"]))
	}))
	defer upModem.Close()
	u, _ := url.Parse(upModem.URL)
	modemPort, _ := strconv.Atoi(u.Port())
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\n")
	mDir, uciCmds, bridgeEn, ephPort := filepath.Dir(cfgPath), []string(nil), false, 0
	uciMap := map[string]string{"uci -q get network.wan.proto": "pppoe\n", "uci -q get network.wan.device": "eth0.2\n", "uci -q get firewall.@zone[1].name": "wan\n", "uci -q get firewall.@zone[1].network": "wan wan6\n"}
	mSrv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.ModemConsolePort = cfgPath, filepath.Join(mDir, "singbox.json"), &ephPort
		o.GatewayProberForTest, o.ModemProxyOptionsForTest = gwTopo("192.168.55.1", "192.168.55.0/24", "", "br-lan"), &gateway.ModemProxyOptions{IdleTimeout: 5 * time.Second, AllowLoopbackTargetForTest: true}
		o.ModemDepsForTest = &gateway.ModemDeps{
			IsOpenWrt: func() bool { return true }, HasCommand: func(n string) bool { return slices.Contains([]string{"uci", "ifstatus", "ifup", "ifdown", "fw4"}, n) }, LocalSubnets: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.55.0/24")} },
			RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
				cmd := name + " " + strings.Join(args, " ")
				uciCmds = append(uciCmds, cmd)
				if out, ok := uciMap[cmd]; ok {
					return []byte(out), nil
				}
				if cmd == "uci -q get network.singctl_modem.ipaddr" {
					return map[bool][]byte{true: []byte("192.168.100.254\n")}[bridgeEn], map[bool]error{false: os.ErrNotExist}[bridgeEn]
				}
				if cmd == "ifup singctl_modem" || cmd == "ifdown singctl_modem" {
					bridgeEn = cmd == "ifup singctl_modem"
				}
				return []byte("ok\n"), nil
			},
			HTTPProbe: func(_ context.Context, sc, ip string, pt int) (int, http.Header, string, int, error) {
				if sc == "http" && ip == "192.168.100.1" && pt == 80 {
					return http.StatusOK, http.Header{"X-Frame-Options": []string{"SAMEORIGIN"}}, `/api/system/routerstatus`, 2, nil
				}
				return 0, nil, "", 0, os.ErrNotExist
			},
		}
	})
	csp := mustCode(t, mSrv, http.MethodGet, "/", nil, http.StatusOK).Header().Get("Content-Security-Policy")
	runReqs(t, mSrv, "", []rc{
		{http.MethodPut, "/api/modem/config", `{"modemIP":"127.0.0.1"}`, 400, nil}, {http.MethodPut, "/api/modem/config", `{"modemIP":"192.168.100.1"}`, 200, nil},
		{http.MethodPut, "/api/gateway", `{"mode":"main","ipv6Mode":"off"}`, 200, nil}, {http.MethodGet, "/api/modem/status", nil, 200, []string{`"accessMode":"pppoe_bridge"`, `"effectiveModemIp":"192.168.100.1"`}},
		{http.MethodPut, "/api/modem/bridge", `{"enabled":true,"modemIP":"192.168.100.1"}`, 200, nil},
	})
	brOnOK := bridgeEn && slices.Contains(uciCmds, "ifup singctl_modem")
	mustCode(t, mSrv, http.MethodPut, "/api/modem/bridge", `{"enabled":false}`, http.StatusOK)
	openM := doMap(t, mSrv, http.MethodPost, "/api/modem/console/open", map[string]any{"scheme": "http", "ip": u.Hostname(), "port": modemPort})["session"].(map[string]any)
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	baseProxy := "http://127.0.0.1:" + strconv.Itoa(int(openM["port"].(float64)))
	respTicket, err := noRedir.Get(baseProxy + "/?_sc_modem_ticket=" + url.QueryEscape(openM["ticket"].(string)))
	chk(t, err == nil && respTicket.StatusCode == http.StatusFound, "ticket")
	_ = respTicket.Body.Close()
	apiReq, _ := http.NewRequest(http.MethodGet, baseProxy+"/api/system/routerstatus", nil)
	for _, c := range respTicket.Cookies() {
		apiReq.AddCookie(c)
	}
	apiResp, err := noRedir.Do(apiReq)
	chk(t, err == nil && apiResp.StatusCode == http.StatusOK && apiResp.Header.Get("X-Frame-Options") == "", "proxy api")
	_ = apiResp.Body.Close()
	mustResp(t, mSrv, http.MethodPost, "/api/modem/console/close", `{}`, http.StatusOK, `"running":false`)
	mustCode(t, mSrv, http.MethodPut, "/api/modem/credentials", `{"slot":"root","username":"a","password":"b"}`, http.StatusBadRequest)
	credSave := mustCode(t, mSrv, http.MethodPut, "/api/modem/credentials", `{"slot":"super","username":"telecomadmin","password":"Sup3r!Secret"}`, http.StatusOK)
	testkit.AssertPerm0600(t, filepath.Join(mDir, "modem-auth.json"))
	credGet := mustResp(t, mSrv, http.MethodGet, "/api/modem/status", nil, http.StatusOK, `"username":"telecomadmin"`)
	runReqs(t, mSrv, "", []rc{{http.MethodPost, "/api/modem/credentials/use", `{"slot":"super"}`, 200, []string{`"password":"Sup3r!Secret"`}}, {http.MethodPut, "/api/modem/credentials", `{"slot":"super","clear":true}`, 200, nil}, {http.MethodPost, "/api/modem/credentials/use", `{"slot":"super"}`, 404, nil}})
	noSub(t, credSave.Body.String()+credGet.Body.String(), "Sup3r!Secret")
	chk(t, strings.Contains(csp, "frame-src 'self' http: https:") && strings.Contains(csp, "frame-ancestors 'none'") && loadCfg(t, cfgPath).Gateway.ModemIP == "192.168.100.1" && brOnOK && !bridgeEn, "modem")
}

func TestGatewayTopology_FlowOffload_And_ZeroSubWorkMode(t *testing.T) {
	dir := t.TempDir()
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\n")
	aghPath, sbPath := filepath.Join(dir, "AdGuardHome.yaml"), filepath.Join(dir, "singbox.json")
	aghYAML, _ := adguard.BuildInitialConfigYAML(adguard.ConfigParams{LANIP: "192.168.100.2", WebPort: 3000, DNSPort: 5353, Username: "root", PasswordHash: "$2a$10$111111111111111111111u1111111111111111111111111111111"})
	writeFiles0600(t, map[string][]byte{aghPath: aghYAML, sbPath: []byte(`{"dns":{"strategy":"ipv4_only","servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1"},{"tag":"dns_proxy","type":"https","server":"8.8.8.8","detour":"proxy-out"}],"rules":[{"rule_set":"geosite-cn","server":"dns_local"},{"rule_set":"geosite-geolocation-!cn","server":"dns_proxy"}],"final":"dns_proxy"},"outbounds":[{"tag":"proxy-out","type":"direct"},{"tag":"direct","type":"direct"}],"route":{"final":"direct","default_domain_resolver":"dns_local","rule_set":[{"tag":"geosite-cn","type":"inline","rules":[{"domain_suffix":["cn"]}]},{"tag":"geosite-private","type":"inline","rules":[{"domain_suffix":["local"]}]},{"tag":"geosite-geolocation-!cn","type":"inline","rules":[{"domain_suffix":["example.org"]}]}]}}`)})
	var capMode string
	var capRounds int
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.AdGuardConfigPath, o.Version, o.GatewayProberForTest = cfgPath, sbPath, aghPath, "v1.14.122-test", gwTopo("192.168.100.2", "192.168.100.0/24", "192.168.100.1", "eth0")
		o.DNSLeakRunnerForTest = func(_ context.Context, opts netdiag.DNSLeakTestOptions) *netdiag.DNSLeakReport {
			capMode, capRounds = opts.IPv6Mode, opts.GatewayRounds
			return &netdiag.DNSLeakReport{Verdict: "safe", IPv6Mode: opts.IPv6Mode, GatewayRounds: opts.GatewayRounds, Checks: []netdiag.DNSLeakCheckItem{{ID: "overseas_egress", Status: "pass"}}}
		}
	})
	runReqs(t, srv, "", []rc{{http.MethodGet, "/api/gateway", nil, 200, []string{`"mode":"main"`, `"suggestedMainRouterIP":"192.168.100.1"`}}, {http.MethodPut, "/api/gateway", `{"mode":"side","mainRouterIP":"192.168.100.2"}`, 400, nil}, {http.MethodPut, "/api/gateway", `{"mode":"side","mainRouterIP":"192.168.100.1","ipv6Mode":"cn_only"}`, 400, nil}})
	for _, tc := range [][2]string{{`{"mode":"side","mainRouterIP":"192.168.100.1"}`, "side"}, {`{"mode":"main"}`, "main"}} {
		mustCode(t, srv, http.MethodPut, "/api/gateway", tc[0], http.StatusOK)
		chk(t, loadCfg(t, cfgPath).Gateway.EffectiveMode() == tc[1] && strings.Contains(readStr(t, aghPath), "use_private_ptr_resolvers: false"), tc[1])
	}
	mustCode(t, srv, http.MethodPut, "/api/gateway", `{"mode":"main","ipv6Mode":"cn_only"}`, http.StatusOK)
	mustCode(t, srv, http.MethodPost, "/api/dns/leak-test", `{}`, http.StatusOK)
	r8 := capRounds
	mustCode(t, srv, http.MethodPost, "/api/dns/leak-test", `{"mode":"deep"}`, http.StatusOK)
	hasAll(t, readStr(t, sbPath), `"prefer_ipv4"`, `"predefined"`)
	chk(t, capMode == "cn_only" && r8 == 8 && capRounds == 16, capMode, r8, capRounds)
	sdDir := t.TempDir()
	sdConf, mockSvc := filepath.Join(sdDir, "smartdns.conf"), servicemgr.NewMock()
	_ = mockSvc.Start(t.Context(), constant.SmartDNSServiceName)
	sdSrv := newUI(t, withMockSmartDNS(sdDir, true, mockSvc), func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath = testkit.NewTempConfig(t, &config.Config{Gateway: config.GatewayConfig{Mode: gateway.ModeMain, IPv6Mode: config.GatewayIPv6Off}, DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5353}}), filepath.Join(sdDir, "sb.json")
		o.GatewayProberForTest = gwTopo("192.0.2.2", "192.0.2.0/24", "192.0.2.1", "eth0")
	})
	for _, tc := range []struct {
		m    string
		want bool
	}{{"cn_only", false}, {"full", false}, {"off", true}} {
		mustCode(t, sdSrv, http.MethodPut, "/api/gateway", `{"mode":"main","ipv6Mode":"`+tc.m+`"}`, http.StatusOK)
		chk(t, strings.Contains(readStr(t, sdConf), "force-AAAA-SOA yes") == tc.want, tc.m)
	}
	curEn, applyCalls := true, []bool(nil)
	fSrv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.GatewayProberForTest = testkit.NewTempConfigYAML(t, "gateway:\n  mode: main\n  side_router_ip: 192.0.2.88\n"), gwTopo("192.0.2.1", "192.0.2.0/24", "", "br-lan")
		o.FlowOffloadProberForTest = func(context.Context) gateway.FlowOffloadStatus {
			return gateway.FlowOffloadStatus{Supported: true, IsOpenWrt: true, Enabled: curEn, TurboACCPresent: true, TurboACCFastpath: "mediatek_hnat", HNATSupported: true, HNATActive: curEn}
		}
		o.FlowOffloadApplyForTest = func(_ context.Context, en bool) (gateway.FlowOffloadApplyResult, error) {
			applyCalls, curEn = append(applyCalls, en), en
			return gateway.FlowOffloadApplyResult{Enabled: en, RebootRequired: en, RestoredBackup: en, AppliedLive: !en, Status: gateway.FlowOffloadStatus{Supported: true}}, nil
		}
	})
	runReqs(t, fSrv, "", []rc{
		{http.MethodGet, "/api/gateway", nil, 200, []string{`"flowOffloadStatus"`, `"hnatActive":true`}}, {http.MethodPut, "/api/gateway/flow-offload", "{broken", 400, nil}, {http.MethodPut, "/api/gateway/flow-offload", `{}`, 400, nil},
		{http.MethodPut, "/api/gateway/flow-offload", `{"enabled":false}`, 200, []string{`"ok":true`, `"appliedLive":true`, `"rebootRequired":false`}}, {http.MethodPut, "/api/gateway/flow-offload", `{"enabled":true}`, 200, []string{`"rebootRequired":true`, `"restoredBackup":true`}},
		{http.MethodPost, "/api/doctor/fix", `{"action":"disable-flow-offload"}`, 200, nil},
	})
	chk(t, slices.Equal(applyCalls, []bool{false, true, false}), applyCalls)
	var applied []string
	sbRunning := true
	wmSrv, wmCfg := testkit.NewTestWebUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath = testkit.NewTempConfig(t, &config.Config{Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeAudit}}), filepath.Join(t.TempDir(), "singbox.json")
		o.GatewayProberForTest, o.SingBoxRunningForTest = gwTopo("192.168.55.1", "", "", "br-lan"), func() bool { return sbRunning }
		o.WorkModeApplyForTest = func(_ context.Context, _ *config.Config, m string) (bool, string, error) {
			applied, sbRunning = append(applied, m), m != config.WorkModeDelegated
			return true, "mock " + m, nil
		}
	})
	runReqs(t, wmSrv, "", []rc{
		{http.MethodGet, "/api/gateway", nil, 200, []string{`"effectiveWorkMode":"audit"`, `"hasSubs":false`}}, {http.MethodPut, "/api/gateway", `{"mode":"main","workMode":"proxy"}`, 400, []string{"订阅"}},
		{http.MethodPut, "/api/gateway", `{"mode":"main","workMode":"audit"}`, 200, []string{`"effectiveWorkMode":"audit"`}}, {http.MethodPut, "/api/gateway", `{"mode":"main","workMode":"basic"}`, 200, []string{`"effectiveWorkMode":"audit"`}},
		{http.MethodGet, "/api/status", nil, 200, []string{`"effectiveWorkMode":"audit"`}}, {http.MethodPut, "/api/gateway", `{"mode":"side","mainRouterIP":"192.168.55.1","workMode":"delegated"}`, 400, nil},
	})
	for _, badIP := range []string{"127.0.0.1", "192.168.55.1", "8.8.8.8", "192.168.55.88;id"} {
		mustCode(t, wmSrv, http.MethodPut, "/api/gateway", `{"mode":"main","workMode":"delegated","sideRouterIP":"`+badIP+`"}`, http.StatusBadRequest)
	}
	mustResp(t, wmSrv, http.MethodPut, "/api/gateway", `{"mode":"main","sideRouterIP":"192.168.55.88","sideRouterFailover":false}`, http.StatusOK, `"effectiveWorkMode":"delegated"`, `"sideRouterFailover":false`)
	delOff := !sbRunning
	mustResp(t, wmSrv, http.MethodGet, "/api/gateway", nil, http.StatusOK, `"sideRouterStatus"`)
	mustResp(t, wmSrv, http.MethodPut, "/api/gateway", `{"mode":"main","sideRouterIP":""}`, http.StatusOK, `"effectiveWorkMode":"audit"`)
	unbOK := sbRunning && loadCfg(t, wmCfg).Gateway.SideRouterIP == "" && loadCfg(t, wmCfg).Gateway.WorkMode == ""
	_ = testkit.DoWebUIReq(t, wmSrv, http.MethodPut, "/api/gateway", `{"mode":"main","sideRouterIP":"192.168.55.88"}`)
	runReqs(t, wmSrv, "", []rc{
		{http.MethodPut, "/api/gateway", `{"mode":"side","mainRouterIP":"192.168.55.254"}`, 200, []string{`"effectiveWorkMode":"audit"`}}, {http.MethodPut, "/api/sb/subs", `{"subs":[{"name":"main","url":"https://example.com/sub"}],"hy2":{"up":0,"down":0}}`, 200, nil},
		{http.MethodGet, "/api/gateway", nil, 200, []string{`"effectiveWorkMode":"proxy"`}}, {http.MethodGet, "/api/status", nil, 200, []string{`"effectiveWorkMode":"proxy"`}},
	})
	sideStart, prevLen := sbRunning, len(applied)
	runReqs(t, wmSrv, "", []rc{{http.MethodPut, "/api/sb/subs", `{"subs":[],"hy2":{"up":0,"down":0}}`, 200, nil}, {http.MethodGet, "/api/gateway", nil, 200, []string{`"effectiveWorkMode":"audit"`}}})
	chk(t, delOff && unbOK && sideStart && len(applied) == prevLen+1 && applied[len(applied)-1] == config.WorkModeAudit, applied)
	for _, tc := range []struct {
		init, p string
		run     bool
		want    int
	}{{config.WorkModeAudit, `{"mode":"main","workMode":"audit"}`, false, 1}, {config.WorkModeAudit, `{"mode":"main","workMode":"audit"}`, true, 0}, {"", `{"mode":"main","workMode":"audit","ipv6Mode":"off"}`, false, 1}} {
		sbBad := filepath.Join(t.TempDir(), "config.json")
		testkit.WriteFile0600(t, sbBad, []byte(`{invalid-json`))
		var n int
		s := newUI(t, func(o *webui.Options) {
			o.ConfigPath, o.SingBoxConfigPath, o.GatewayProberForTest, o.SingBoxRunningForTest = testkit.NewTempConfig(t, &config.Config{Gateway: config.GatewayConfig{WorkMode: tc.init}}), sbBad, gwTopo("192.168.1.1", "", "", "br-lan"), func() bool { return tc.run }
			o.WorkModeApplyForTest = func(context.Context, *config.Config, string) (bool, string, error) { n++; return true, "ok", nil }
		})
		mustCode(t, s, http.MethodPut, "/api/gateway", tc.p, http.StatusOK)
		chk(t, n == tc.want, tc, n)
	}
}

func TestAuditLimiterWhitelistSingletonAndBlockBatch(t *testing.T) {
	lim := webui.NewAuditRateLimiter()
	mk := func(m, p, port, ua string) *http.Request {
		r := httptest.NewRequest(m, p, nil)
		r.RemoteAddr, r.Header = "192.0.2.10:"+port, http.Header{"User-Agent": {ua}}
		return r
	}
	for i := range 310 {
		if i < 200 {
			chk(t, lim.Allow(mk(http.MethodGet, "/api/audit", "40000", "Mozilla/5.0"), "read", 180) == (i < 180), i)
		}
		chk(t, lim.Allow(mk(http.MethodPost, "/api/audit/ai-review", "40001", "Mozilla/5.0"), "ai", 300) == (i < 300), i)
		if i < 120 {
			chk(t, lim.Allow(mk(http.MethodPost, "/api/audit/whitelist", "40002", "Mozilla/5.0"), "write", 120), i)
		}
	}
	chk(t, !lim.Allow(mk(http.MethodPost, "/api/audit/whitelist", "50000", "sqlmap/1.7.2"), "write", 120), "bot UA")
	dir := t.TempDir()
	cfgPath, leasePath := testkit.NewTempConfigYAML(t, "mode: router\n"), filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte("1799999999 aa:bb:cc:dd:ee:01 192.168.1.50 iphone-old *\n"))
	var clashHits atomic.Int32
	var deletedIDs []string
	var deletedAll bool
	var mu sync.Mutex
	clashSrv := newMockAuditClash(t, "test-secret", `{"connections":[{"id":"conn-gh-1","upload":1200,"download":54000,"chains":["sec_san_hy2","#VPS","Proxy"],"rule":"RuleSet","rulePayload":"geosite-github","metadata":{"network":"tcp","sourceIP":"192.168.1.50","destinationIP":"198.51.100.44","destinationPort":"443","host":"github.com"}}]}`, &clashHits, &deletedIDs, &deletedAll, &mu)
	srv := newUI(t, func(o *webui.Options) { o.ConfigPath, o.Password = cfgPath, "test-pass-123" })
	srv.AuditCollector().SetEndpointsForTest([]string{clashSrv.URL}, "test-secret", filepath.Join(dir, "audit-state.json"))
	srv.AuditCollector().SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	tok := srv.SessionToken()
	doA := func(m, p string, body any, port string) *httptest.ResponseRecorder {
		return doReqUA(t, srv, m, p, body, "192.0.2.30:"+port, tok)
	}
	for i := range 180 {
		chk(t, srv.AuditLimiter().Allow(mk(http.MethodGet, "/api/audit", "51000", "Mozilla/5.0"), "read", 180), i)
	}
	testkit.AssertStatus(t, doReqUA(t, srv, http.MethodGet, "/api/audit", nil, "192.0.2.10:51000", tok), http.StatusTooManyRequests)
	testkit.AssertStatus(t, doReqUA(t, srv, http.MethodPost, "/api/audit/whitelist", map[string]string{"target": "whitelist.example.com", "reason": "test"}, "192.0.2.10:51001", tok), http.StatusOK)
	fetch := func(q string) audit.Report {
		return testkit.DecodeJSON[audit.Report](t, testkit.CheckResp(t, doA(http.MethodGet, "/api/audit"+q, nil, "41000"), http.StatusOK))
	}
	rep1, rep2 := fetch("?sort=active&dir=desc"), fetch("?sort=active&dir=desc")
	raw1, _ := json.Marshal(rep1)
	testkit.WriteFile0600(t, leasePath, []byte("1799999999 aa:bb:cc:dd:ee:01 192.168.1.50 iphone-renamed *\n"))
	testkit.AssertStatus(t, doA(http.MethodPost, "/api/audit/whitelist", map[string]string{"action": "add", "target": "github.com"}, "41001"), http.StatusOK)
	raw3, _ := json.Marshal(fetch("?sort=active&dir=desc"))
	testkit.CheckResp(t, doA(http.MethodPost, "/api/audit/close-connections", `{"connIds":["conn-gh-1"],"deviceIp":"192.168.1.50","target":"github.com","network":"tcp"}`, "42001"), http.StatusOK, `"ok":true`, `"closed":1`)
	testkit.AssertStatus(t, doA(http.MethodPost, "/api/audit/close-connections", `{"all":true}`, "42001"), http.StatusOK)
	chk(t, slices.Contains(loadCfg(t, cfgPath).Audit.Whitelist, "whitelist.example.com") && clashHits.Load() >= 2 && len(rep1.Flows) == 1 && len(rep2.Flows) == 1 &&
		slices.Equal(rep1.Flows[0].Chains, []string{"Proxy", "#VPS", "sec_san_hy2"}) && slices.Equal(rep1.Flows[0].ActiveConnIDs, []string{"conn-gh-1"}) &&
		bytes.Contains(raw1, []byte("iphone-old")) && bytes.Contains(raw3, []byte("iphone-renamed")) && bytes.Contains(raw3, []byte("whitelisted")) &&
		slices.Equal(deletedIDs, []string{"conn-gh-1"}) && deletedAll, rep1, deletedIDs)
	d2 := t.TempDir()
	sbPath := filepath.Join(d2, "config.json")
	testkit.WriteFile0600(t, sbPath, []byte(`{"outbounds":[{"tag":"#DC","type":"direct"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[]},"route":{"rules":[{"action":"sniff"}]}}`))
	s2 := newUI(t, func(o *webui.Options) {
		o.SingBoxConfigPath, o.AdGuardConfigPath = sbPath, filepath.Join(d2, "missing-agh.yaml")
	})
	runReqs(t, s2, "", []rc{
		{http.MethodPost, "/api/audit/block-batch", map[string]any{"items": []any{}}, 400, nil}, {http.MethodPost, "/api/audit/block-batch", map[string]any{"items": []map[string]any{{"target": "ads1.example.com", "sourceIp": "192.168.1.40", "reason": "batch"}, {"target": "ads2.example.com", "reason": "global"}}}, 200, []string{`"ok":true`, `"added":2`}},
		{http.MethodPost, "/api/audit/device-access", map[string]any{"deviceIp": "192.168.1.50"}, 400, nil}, {http.MethodPost, "/api/audit/device-access", map[string]any{"deviceIp": "127.0.0.1", "allowOverseas": false}, 400, nil}, {http.MethodPost, "/api/audit/device-access", map[string]any{"deviceIp": "8.8.8.8", "allowOverseas": false}, 400, nil},
	})
	dis := doJSON[audit.DeviceAccessResult](t, s2, http.MethodPost, "/api/audit/device-access", `{"deviceIp":"192.168.1.50","allowOverseas":false}`)
	chk(t, dis.OK && !dis.AllowOverseas && slices.Equal(dis.DirectDevices, []string{"192.168.1.50"}) && dis.SingBoxSynced && !s2.ConfigStore().Get().Audit.IsDeviceOverseasAllowed("192.168.1.50"), dis)
	en := doJSON[audit.DeviceAccessResult](t, s2, http.MethodPost, "/api/audit/device-access", `{"deviceIp":"192.168.1.50","allowOverseas":true}`)
	chk(t, en.OK && en.AllowOverseas && len(en.DirectDevices) == 0 && !strings.Contains(readStr(t, sbPath), "192.168.1.50"), en)
}

func TestAuditRouteRulePCDNThrottleAndProfileAPIs(t *testing.T) {
	setupRoute := func(invalidSB bool) (*webui.Server, string, string, *[]string, *sync.Mutex) {
		dir := t.TempDir()
		cfgPath, sbPath, workPath, sbJSON := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\n"), filepath.Join(dir, "config.json"), filepath.Join(dir, "work", "config.json"), "{invalid-json"
		if !invalidSB {
			sbJSON = buildValidTestSingBoxJSON(t, dir)
		}
		writeFiles0600(t, map[string][]byte{sbPath: []byte(sbJSON), workPath: []byte(sbJSON)})
		var mu sync.Mutex
		var deletedIDs []string
		clashSrv := newMockAuditClash(t, "", `{"connections":[{"id":"conn-sub","metadata":{"network":"tcp","sourceIP":"192.168.1.50","destinationIP":"203.0.113.50","host":"sub.api.example.com"}},{"id":"conn-other-dev","metadata":{"network":"tcp","sourceIP":"192.168.1.99","destinationIP":"203.0.113.50","host":"sub.api.example.com"}}]}`, nil, &deletedIDs, nil, &mu)
		s := newUI(t, func(o *webui.Options) {
			o.ConfigPath, o.SingBoxConfigPath, o.SingBoxWorkConfigPath, o.Password = cfgPath, sbPath, workPath, "test-pass-123"
		})
		s.AuditCollector().SetEndpointsForTest([]string{clashSrv.URL}, "", filepath.Join(dir, "audit-state.json"))
		s.AuditCollector().SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
		return s, cfgPath, sbPath, &deletedIDs, &mu
	}
	srv, cfgPath, sbPath, deletedIDs, mu := setupRoute(false)
	doR := func(m, p string, body any) *httptest.ResponseRecorder {
		return doReqUA(t, srv, m, p, body, "192.0.2.40:42000", srv.SessionToken())
	}
	hasRoute := func(sb, out string) bool {
		d, _ := sboption.ParseDocument([]byte(readStr(t, sb)))
		return slices.ContainsFunc(d.Route.Rules, func(r sboption.RouteRule) bool {
			return slices.Contains(r.DomainSuffix.Slice(), "api.example.com") && (out == "" || r.Outbound == out)
		})
	}
	r1 := testkit.DecodeJSONMap(t, testkit.CheckResp(t, doR(http.MethodPost, "/api/audit/route-rule", map[string]any{"target": "api.example.com", "matchType": config.TrafficMatchDomainSuffix, "outbound": "#VPS", "sourceIp": "192.168.1.50", "connTarget": "sub.api.example.com"}), http.StatusOK, `"ok":true`, `"closedConnections":1`, `"outbound":"#VPS"`))
	mu.Lock()
	gotDel := slices.Clone(*deletedIDs)
	mu.Unlock()
	testkit.AssertPerm0600(t, cfgPath)
	chk(t, len(r1["rules"].([]any)) == 1 && slices.Equal(gotDel, []string{"conn-sub"}) && loadCfg(t, cfgPath).TrafficRouting.Rules[0].Outbound == "#VPS" && hasRoute(sbPath, "#VPS"), r1, gotDel)
	testkit.AssertStatus(t, doR(http.MethodPost, "/api/audit/route-rule", map[string]any{"target": "api.example.com", "matchType": config.TrafficMatchDomainSuffix, "outbound": config.TrafficOutboundDirect, "sourceIp": "192.168.1.50"}), http.StatusOK)
	doc2, _ := sboption.ParseDocument([]byte(readStr(t, sbPath)))
	nCustom := len(testkit.DecodeJSON[singbox.ClientRoutingReport](t, doR(http.MethodGet, "/api/traffic-routing", nil)).CustomRules)
	chk(t, loadCfg(t, cfgPath).TrafficRouting.Rules[0].Outbound == config.TrafficOutboundDirect && nCustom == 1 && hasRoute(sbPath, "#DC") &&
		slices.ContainsFunc(doc2.DNS.Rules, func(d sboption.DNSRule) bool {
			return slices.Contains(d.DomainSuffix.Slice(), "api.example.com") && d.Server == "dns_local"
		}), "update")
	testkit.AssertStatus(t, doR(http.MethodDelete, "/api/audit/route-rule", map[string]any{"target": "api.example.com", "matchType": config.TrafficMatchDomainSuffix, "sourceIp": "192.168.1.50"}), http.StatusOK)
	chk(t, len(loadCfg(t, cfgPath).TrafficRouting.Rules) == 0 && !hasRoute(sbPath, ""), "delete")
	for _, bad := range []map[string]any{{"target": "cloudflare-ech.com", "outbound": "direct"}, {"target": "dns.google", "outbound": "direct"}, {"target": "1.1.1.1", "outbound": "#VPS"}, {"target": "127.0.0.1", "outbound": "#VPS"}, {"target": "192.168.1.1", "outbound": "#VPS"}, {"target": "100.64.0.10", "outbound": "#VPS"}, {"target": "safe.example.com", "outbound": "NoSuchGroup"}, {"target": "example.com;id", "outbound": "#VPS"}} {
		testkit.AssertStatus(t, doR(http.MethodPost, "/api/audit/route-rule", bad), http.StatusBadRequest)
	}
	srvBad, cfgBad, _, _, _ := setupRoute(true)
	chk(t, doReqUA(t, srvBad, http.MethodPost, "/api/audit/route-rule", `{"target":"safe.example.com","outbound":"#VPS"}`, "192.0.2.40:42000", srvBad.SessionToken()).Code != http.StatusOK && len(loadCfg(t, cfgBad).TrafficRouting.Rules) == 0, "rollback")
	d2 := t.TempDir()
	cP, sP := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML)), filepath.Join(d2, "config.json")
	testkit.WriteFile0600(t, sP, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1"}],"rules":[{"clash_mode":"Direct","server":"dns_local"}]},"route":{"rules":[{"action":"sniff"},{"ip_is_private":true,"outbound":"#DC"}]}}`))
	now := time.Date(2026, 11, 28, 21, 5, 10, 0, time.FixedZone("CST", 8*3600))
	sTS := now.Format(time.RFC3339)
	cSrv := newMockAuditClash(t, "", `{"connections":[{"id":"yt-1","upload":8192,"download":524288,"start":"`+sTS+`","chains":["node-a","Proxy"],"rule":"rule_set=geosite-youtube","metadata":{"network":"tcp","sourceIP":"192.168.1.50","destinationIP":"203.0.113.88","destinationPort":"443","host":"www.youtube.com"}},{"id":"ap-1","upload":2048,"download":65536,"start":"`+sTS+`","chains":["DIRECT"],"rule":"final","metadata":{"network":"tcp","sourceIP":"192.168.1.50","destinationIP":"17.57.145.10","destinationPort":"443","host":"push.apple.com"}}]}`, nil, nil, nil, nil)
	col := audit.NewCollector(&config.Config{})
	col.SetEndpointsForTest([]string{cSrv.URL}, "", filepath.Join(d2, "audit-state.json"))
	col.SetProfileHistoryPathForTest(filepath.Join(d2, "profile-history.json"), 64<<10)
	col.SetLeaseFilesForTest(nil, filepath.Join(d2, "no-arp"), filepath.Join(d2, "no-hosts"))
	col.SetNowFuncForTest(func() time.Time { return now })
	chk(t, col.SampleActiveConnections(t.Context()), "seed")
	sp := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.Password, o.AuditCollector = cP, sP, "secret-pcdn-test", col
	})
	tk := sp.SessionToken()
	runReqs(t, sp, tk, []rc{
		{http.MethodPost, "/api/audit/pcdn-block", `{"enabled":false}`, 200, []string{`"pcdnBlockEnabled":false`}}, {http.MethodPost, "/api/audit/pcdn-block", `{"enabled":true}`, 200, []string{`"pcdnBlockEnabled":true`, `"singboxSynced":true`}},
		{http.MethodPost, "/api/audit/throttle", `{"target":"iot-cloud.example.com","port":443,"rateKbps":5,"comment":"IoT"}`, 200, []string{`"action":"throttled"`}}, {http.MethodPost, "/api/audit/throttle", `{"target":"8.8.8.8","port":443,"rateKbps":5}`, 400, nil},
		{http.MethodPost, "/api/audit/throttle", `{"target":"iot-cloud.example.com","port":443,"rateKbps":0}`, 200, []string{`"action":"removed"`}}, {http.MethodGet, "/api/audit/device-profile", nil, 400, nil}, {http.MethodGet, "/api/audit/device-profile?ip=not-an-ip", nil, 400, nil},
	})
	testkit.AssertPerm0600(t, cP)
	for _, q := range []string{"24h", "7d", "14d", "30d", "90d"} {
		prof := doJSON[audit.DeviceProfileReport](t, sp, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range="+q, nil, tk)
		chk(t, prof.DeviceIP == "192.168.1.50" && string(prof.Range) == q && prof.TotalForegroundMinutes == 1 && prof.TopApps[0].AppName == "YouTube" && len(prof.HourlyTimeline) == 24 && prof.Storage.AutoCleanup && prof.Storage.RetentionDays >= 14 && (q == "24h" || len(prof.DailyTrend) > 0), q)
	}
	profY := doJSON[audit.DeviceProfileReport](t, sp, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range=yesterday", nil, tk)
	chk(t, profY.DeviceIP == "192.168.1.50" && profY.Range == audit.ProfileRangeYesterday && profY.Storage.RetentionDays >= 14, "yesterday range", profY)
	chk(t, strings.Contains(readStr(t, sP), singbox.BuiltinPCDNRuleSetTag) && len(loadCfg(t, cP).Audit.Throttles) == 0 && doJSON[audit.DeviceProfileAISummary](t, sp, http.MethodPost, "/api/audit/device-profile/ai", `{"deviceIp":"192.168.1.50","range":"24h"}`, tk).OK, "pcdn/ai")
}

func TestTrafficRouting_FirewallHomeDomainAndGroupsAPIs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := testkit.NewTempConfigYAML(t, "# keep my top comment\nsubs:\n  - name: main\n    url: https://example.com/sub\n")
	sbPath, workPath, rawSB := filepath.Join(dir, "config.json"), filepath.Join(dir, "work", "config.json"), buildValidTestSingBoxJSON(t, dir)
	writeFiles0600(t, map[string][]byte{sbPath: []byte(rawSB), workPath: []byte(rawSB)})
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.SingBoxWorkConfigPath = cfgPath, sbPath, workPath
	})
	rep := doJSON[singbox.ClientRoutingReport](t, srv, http.MethodGet, "/api/traffic-routing", nil)
	itemAt := func(id string) singbox.ClientRoutingPresetState {
		return rep.Items[slices.IndexFunc(rep.Items, func(it singbox.ClientRoutingPresetState) bool { return it.ID == id })]
	}
	mustResp(t, srv, http.MethodPut, "/api/traffic-routing", `{"presets":{"netflix":{"enabled":true,"outbound":"#Nodes"},"apple":{"enabled":true,"outbound":"#VPS"},"steam":{"enabled":false}}}`, http.StatusOK, `"ok":true`, `"applied":true`)
	testkit.AssertPerm0600(t, cfgPath, sbPath, workPath)
	doc, _ := sboption.ParseDocument([]byte(readStr(t, sbPath)))
	rOut, dSrv := map[string]string{}, map[string]string{}
	for _, r := range doc.Route.Rules {
		for _, tag := range r.RuleSet.Slice() {
			rOut[tag] = r.Outbound
		}
	}
	for _, dr := range doc.DNS.Rules {
		for _, item := range dr.RuleSet.Slice() {
			chk(t, item != "geoip-apple", "geoip-apple in dns.rules")
			dSrv[item] = dr.Server
		}
	}
	chk(t, rep.TotalCount == 25 && len(rep.Categories) == 5 && itemAt("openai").SelectedGroup == "#VPS" && itemAt("apple").EffectiveDest == "#DC" && itemAt("hok").SelectedGroup == "#Auto" &&
		strings.Contains(readStr(t, cfgPath), "# keep my top comment") && loadCfg(t, cfgPath).TrafficRouting.Presets["netflix"].Outbound == "#Nodes" &&
		rOut["geosite-netflix"] == "#Nodes" && rOut["geosite-apple"] == "#VPS" && rOut["geosite-steam"] == "#DC" && dSrv["geosite-apple"] == "dns_proxy" && dSrv["geosite-steam"] == "dns_local", rOut, dSrv)
	runReqs(t, srv, "", []rc{{http.MethodPut, "/api/traffic-routing", `{"presets":{"netflix":{"outbound":"NonExistentGroup"}}}`, 400, nil}, {http.MethodPut, "/api/traffic-routing", `{"presets":{"not_a_preset":{"enabled":true}}}`, 400, nil}, {http.MethodPut, "/api/traffic-routing", `{"reset":true}`, 200, nil}})
	chk(t, loadCfg(t, cfgPath).TrafficRouting.IsEmpty() && strings.Contains(readStr(t, sbPath), "geosite-cn"), "reset")
	var sbDoc map[string]any
	_ = json.Unmarshal([]byte(rawSB), &sbDoc)
	sbDoc["outbounds"] = append(sbDoc["outbounds"].([]any), map[string]any{"type": "socks", "tag": "香港-IEPL-01", "server": "198.51.100.21", "server_port": 1080}, map[string]any{"type": "socks", "tag": "日本-Tokyo-01", "server": "198.51.100.22", "server_port": 1080}, map[string]any{"type": "socks", "tag": "sec_us_hy2", "server": "198.51.100.23", "server_port": 1080})
	b, _ := json.Marshal(sbDoc)
	testkit.WriteFile0600(t, sbPath, b)
	g := doJSON[webui.GroupsGetResponse](t, srv, http.MethodGet, "/api/groups", nil)
	runReqs(t, srv, "", []rc{
		{http.MethodPost, "/api/groups/preview", webui.GroupsPreviewRequest{Content: "version: 1\ngroups:\n  - name: \"#Mars\"\n    match: [\"@mars\"]\n"}, 200, []string{`"ok":false`}},
		{http.MethodPut, "/api/groups", webui.GroupsPutRequest{Content: "version: 1\nmode: merge\ngroups:\n  - name: \"Streaming\"\n    type: selector\n    use: [\"#JP\", \"#HK\", \"#VPS\"]\n    default: \"#JP\"\n    attach_to: []\n  - name: \"#HK\"\n    type: urltest\n    match: [\"@hk\"]\n  - name: \"#JP\"\n    type: urltest\n    match: [\"@jp\"]\n"}, 200, nil},
	})
	gPath := config.GroupsPathForConfig(cfgPath)
	testkit.AssertPerm0600(t, gPath)
	runReqs(t, srv, "", []rc{{http.MethodPut, "/api/traffic-routing", `{"presets":{"netflix":{"enabled":true,"outbound":"Streaming"}}}`, 200, nil}, {http.MethodPut, "/api/groups", webui.GroupsPutRequest{Reset: true}, 200, nil}})
	_, stErr := os.Stat(gPath)
	groups, _ := singbox.InspectClientRoutingOutbounds(readStr(t, sbPath))
	chk(t, !g.Exists && g.HasLiveConfig && len(g.Macros) > 0 && len(g.Templates) > 0 && g.Preview != nil && g.Preview.TotalLeafNodes == 4 && os.IsNotExist(stErr) && !slices.ContainsFunc(groups, func(g singbox.ClientRoutingGroupInfo) bool { return g.Tag == "Streaming" || g.Tag == "#HK" }), "groups")
	fwCfg := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))
	fwSrv := newUI(t, func(o *webui.Options) { o.ConfigPath, o.Password, o.Version = fwCfg, "secret-fw-test", "v1.14.149" })
	fwTok := fwSrv.SessionToken()
	mustCode(t, fwSrv, http.MethodGet, "/api/firewall/overview", nil, http.StatusUnauthorized)
	ov := doJSON[firewall.OverviewResponse](t, fwSrv, http.MethodGet, "/api/firewall/overview?page=1&pageSize=10&scope=all", nil, fwTok)
	runReqs(t, fwSrv, fwTok, []rc{{http.MethodGet, "/api/firewall/logs?limit=10", nil, 200, []string{`"ok":true`}}, {http.MethodPost, "/api/firewall/whitelist", `{"action":"add","target":"203.0.113.10"}`, 200, nil}, {http.MethodPost, "/api/firewall/whitelist", map[string]string{"action": "remove", "target": "10.0.0.0/8"}, 400, nil}, {http.MethodPost, "/api/firewall/whitelist", map[string]string{"action": "remove", "target": "100.64.0.0/10"}, 400, nil}})
	testkit.AssertPerm0600(t, fwCfg)
	chk(t, len(ov.PortCatalog) > 0 && len(ov.Whitelist.Builtin) > 0 && slices.Contains(loadCfg(t, fwCfg).Firewall.Whitelist, "203.0.113.10"), "fw")
	runReqs(t, fwSrv, fwTok, []rc{
		{http.MethodPost, "/api/firewall/whitelist", `{"action":"remove","target":"203.0.113.10"}`, 200, nil},
		{http.MethodPost, "/api/firewall/ban", map[string]string{"target": "192.168.1.50", "scope": "dynamic"}, 400, nil}, {http.MethodPost, "/api/firewall/ban", map[string]string{"target": "8.8.8.8", "scope": "dynamic"}, 400, nil},
		{http.MethodPost, "/api/firewall/ban", map[string]string{"target": "203.0.0.0/8", "scope": "forever"}, 400, nil}, {http.MethodPost, "/api/firewall/ban", map[string]string{"target": "127.0.0.1", "scope": "dynamic"}, 400, nil},
		{http.MethodPost, "/api/firewall/ban", `{"target":"203.0.113.0/24","scope":"forever"}`, 200, nil},
	})
	banOK := slices.Contains(loadCfg(t, fwCfg).Firewall.ExtraForeverBan, "203.0.113.0/24")
	mustCode(t, fwSrv, http.MethodPost, "/api/firewall/unban", `{"target":"203.0.113.0/24","scope":"forever"}`, http.StatusOK, fwTok)
	chk(t, banOK && !slices.Contains(loadCfg(t, fwCfg).Firewall.Whitelist, "203.0.113.10") && !slices.Contains(loadCfg(t, fwCfg).Firewall.ExtraForeverBan, "203.0.113.0/24"), "ban/unban")
	raceN(5, func(int) {
		m := doMap(t, fwSrv, http.MethodGet, "/api/status", nil, fwTok)
		for _, k := range []string{"host", "singbox", "daemon", "adguard", "tailscale", "firewall", "gateway", "config"} {
			chk(t, m[k] != nil, k)
		}
	})
	hdCfg, hdSB := testkit.NewTempConfig(t, &config.Config{DNS: config.ClientDNSConfig{Rewrites: []config.DNSRewriteRule{{Domain: "custom.example.com", Answer: "198.51.100.5"}}}}), filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, hdSB, []byte(`{"dns":{"servers":[{"tag":"dns_proxy","type":"https","server":"1.1.1.1"},{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[{"domain_suffix":["openai.com"],"server":"dns_proxy"}],"final":"dns_proxy"},"route":{"rules":[{"protocol":"dns","action":"hijack-dns"}],"final":"#VPS"}}`))
	hdSrv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath = hdCfg, hdSB
		o.HomeDomainForTest = &webui.HomeDomainTestHooks{
			DnsmasqDeps: homedomain.DnsmasqDeps{IsOpenWrt: func() bool { return false }},
			ResponderStatus: func() homedomain.ResponderStatus {
				return homedomain.ResponderStatus{Running: true, ListenAddr: "100.64.0.1:53", Suffix: "home", RecordCount: 2}
			},
			ProbeFunc: func(_ context.Context, _, d string, _ time.Duration) ([]string, time.Duration, error) {
				return []string{map[bool]string{true: "192.0.2.10", false: "100.64.0.22"}[strings.HasPrefix(d, "nas.")]}, 2 * time.Millisecond, nil
			},
			Discovery: func(context.Context) homedomain.DiscoverySnapshot {
				return homedomain.DiscoverySnapshot{Self: homedomain.SelfRouterInfo{Hostname: "n4120", SuggestedAlias: "n4120", LANIP: "192.0.2.1", TailscaleIP: "100.64.0.1", TailscaleOnline: true, AdvertisedSubnets: []string{"192.0.2.0/24"}}, LANDevices: []homedomain.DiscoveredLANDevice{{IP: "192.0.2.10", MAC: "aa:bb:cc:dd:ee:01", Hostname: "MyNAS", SuggestedAlias: "mynas", Online: true}}, TailscalePeers: []homedomain.DiscoveredTailscalePeer{{Hostname: "ax3000t", SuggestedAlias: "ax3000t", TailscaleIP: "100.64.0.22", Online: true, OS: "linux"}}}
			},
		}
	})
	runReqs(t, hdSrv, "", []rc{
		{http.MethodGet, "/api/home-domain", nil, 200, []string{`"suffix":"home"`}}, {http.MethodPost, "/api/home-domain/devices", map[string]any{"alias": "nas", "displayName": "家庭NAS", "ip": "192.0.2.10", "mac": "aa:bb:cc:dd:ee:01", "source": "lan", "wildcard": true, "services": []map[string]any{{"label": "DSM", "scheme": "http", "port": 5000}}}, 200, nil},
		{http.MethodPost, "/api/home-domain/devices", `{"alias":"bad.dot","ip":"192.0.2.11"}`, 400, nil}, {http.MethodPut, "/api/home-domain/settings", `{"enabled":true,"suffix":"local","tailscaleDns":true,"followDhcp":true}`, 400, nil},
		{http.MethodPut, "/api/home-domain/settings", `{"enabled":true,"suffix":"home.arpa","tailscaleDns":true,"followDhcp":true}`, 200, nil}, {http.MethodPost, "/api/dns/rewrites", `{"action":"delete","domain":"nas.home.arpa","answer":"192.0.2.10"}`, 400, nil},
		{http.MethodPost, "/api/home-domain/verify", nil, 200, []string{`"overallOk":true`}},
	})
	hc, sbPre := loadCfg(t, hdCfg), readStr(t, hdSB)
	mustCode(t, hdSrv, http.MethodDelete, "/api/home-domain/devices/nas", nil, http.StatusOK)
	chk(t, strings.Contains(sbPre, `"home.arpa"`) && hc.HomeDomain.EffectiveSuffix() == "home.arpa" &&
		slices.ContainsFunc(hc.DNS.Rewrites, func(r config.DNSRewriteRule) bool { return r.Domain == "custom.example.com" }) &&
		slices.ContainsFunc(hc.DNS.Rewrites, func(r config.DNSRewriteRule) bool { return r.Domain == "nas.home.arpa" }) &&
		!slices.ContainsFunc(hc.DNS.Rewrites, func(r config.DNSRewriteRule) bool { return r.Domain == "nas.home" }) && len(loadCfg(t, hdCfg).HomeDomain.Devices) == 0, "home-domain")
}

func TestTailscaleMesh_P2P_CloudACL_And_UpgradeAPIs(t *testing.T) {
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  auth_key: \"tskey-auth-test-0001-abcdef\"\n  subnets: 192.168.31.0/24\n  use_build: false\n")
	now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	var failFW4, pokeUp bool
	var mu sync.Mutex
	var meshCalls, modeCalls []string
	ctrl := newTestP2PCtrl(t, &stubTSLocalAPI{
		statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			cur, relay := map[bool]string{true: "198.51.100.10:41641"}[pokeUp], map[bool]string{false: "sfo"}[pokeUp]
			return &tailscale.StatusSnapshot{BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf", HostName: "ImmortalWrt", ShortName: "n4120", TailscaleIPs: []string{"100.108.214.2"}}, Peers: []tailscale.PeerStatus{{ID: "nHome1", HostName: "OpenWrt", DNSName: "ax3000t.example.ts.net.", ShortName: "ax3000t", TailscaleIPs: []string{"100.96.182.83"}, PrimaryRoutes: []string{"192.168.55.0/24"}, Online: true, Active: true, CurAddr: cur, Relay: relay}, {ID: "nPhone1", HostName: "iphone", DNSName: "iphone.example.ts.net.", ShortName: "iphone", TailscaleIPs: []string{"100.96.182.100"}, Online: true}}}, nil
		},
		netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{"nHome1": {"192.168.55.1:41641", "198.51.100.20:41641"}}},
	}, newTestMeshFW4(t, &failFW4, func() { pokeUp = true }), now)
	recMesh := func(dst *[]string, v string) error { mu.Lock(); *dst = append(*dst, v); mu.Unlock(); return nil }
	ctrl.DefaultLANCIDR = func() string { return "192.168.31.0/24" }
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.Version = cfgPath, "v1.14.204-test"
		o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{
			Controller: ctrl, FW4Available: true, UjailAvailable: true, Now: func() time.Time { return now }, DefaultLANCIDR: "192.168.31.0/24",
			RouteOutput: "192.168.27.0/24 via 192.168.31.151 dev br-lan\n192.168.28.0/24 via 192.168.31.151 dev br-lan\n192.168.31.0/24 dev br-lan scope link src 192.168.31.1",
			NeighText:   "192.168.31.88 dev br-lan lladdr 02:00:00:00:01:88 REACHABLE\n192.168.31.151 dev br-lan lladdr 02:00:00:00:01:51 REACHABLE\n",
			MeshSync: func(_ context.Context, sub string, acc bool) error {
				return recMesh(&meshCalls, sub+"|accept="+strconv.FormatBool(acc))
			},
			MeshSyncWithMode: func(_ context.Context, mode, sub string, _, exit bool) error {
				return recMesh(&modeCalls, mode+"|"+sub+"|exit="+strconv.FormatBool(exit))
			},
		}
	})
	meshGet := testkit.DecodeJSONMap(t, mustResp(t, srv, http.MethodGet, "/api/tailscale/mesh", nil, http.StatusOK, `"gatewayRole":"main"`, `"nHome1"`, `"nPhone1"`))
	runReqs(t, srv, "", []rc{{http.MethodPut, "/api/tailscale/mesh", `{"subnets":["192.168.31.0/24;rm -rf /"]}`, 400, nil}, {http.MethodPut, "/api/tailscale/mesh", `{"subnets":["192.168.31.0/24","192.168.27.0/24","192.168.28.0/24"],"peers":[{"id":"nHome1","name":"ax3000t","tailscale_ip":"100.96.182.83","access_mode":"bidirectional","jit_enabled":true}]}`, 200, nil}})
	cfg := loadCfg(t, cfgPath)
	failFW4 = true
	mustCode(t, srv, http.MethodPut, "/api/tailscale/mesh", `{"subnets":["192.168.31.0/24"],"peers":[]}`, http.StatusInternalServerError)
	failFW4 = false
	p2pGet := doMap(t, srv, http.MethodGet, "/api/tailscale/p2p", nil)
	validUntil := now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	runReqs(t, srv, "", []rc{{http.MethodPut, "/api/tailscale/p2p", `{"enabled":true,"peers":[{"id":"nHome1","name":"ax3000t","jit_enabled":true,"access_mode":"bidirectional","allowed_lan_targets":["192.168.31.10; drop"]}]}`, 400, nil}, {http.MethodPut, "/api/tailscale/p2p", `{"enabled":true,"jit_window_sec":5,"cooldown_sec":300,"payload_filter":true,"peers":[{"id":"nHome1","name":"ax3000t","tailscale_ip":"100.96.182.83","jit_enabled":true,"access_mode":"bidirectional_timed","bidirectional_until":"` + validUntil + `","allowed_lan_targets":["192.168.31.10:8445"]}]}`, 200, nil}})
	failFW4 = true
	mustCode(t, srv, http.MethodPut, "/api/tailscale/p2p", `{"enabled":true,"jit_window_sec":8,"peers":[]}`, http.StatusInternalServerError)
	failFW4 = false
	runReqs(t, srv, "", []rc{{http.MethodPost, "/api/tailscale/p2p/poke", `{"id":"nHome1"}`, 200, []string{`"direct":true`}}, {http.MethodPut, "/api/config", `{"subs":[{"name":"main","url":"https://example.com/sub2"}],"github":{"mirror_url":"https://gh-proxy.com"},"hy2":{"up":20,"down":200},"tailscale":{"auth_key":"","use_build":false,"subnets":"192.168.31.0/24"},"server":{"sb_domain":"","cf_dns_key":"","sni":"swdist.apple.com"}}`, 200, nil}, {http.MethodPut, "/api/auth/password", `{"password":"123"}`, 400, nil}})
	pwRec := mustResp(t, srv, http.MethodPut, "/api/auth/password", `{"password":"HomeGuard!2026"}`, http.StatusOK, `"ok":true`, `"authRequired":true`)
	pwTok, _ := testkit.DecodeJSONMap(t, pwRec)["token"].(string)
	testkit.AssertPerm0600(t, filepath.Join(filepath.Dir(cfgPath), webui.WebPasswordFileName))
	mustCode(t, srv, http.MethodGet, "/api/tailscale/mesh", nil, http.StatusUnauthorized)
	runReqs(t, srv, pwTok, []rc{{http.MethodGet, "/api/tailscale/mesh", nil, 200, []string{`"webPasswordConfigured":true`, `"192.168.31.88"`, `"isDownstream":true`}}, {http.MethodPut, "/api/auth/password", `{"currentPassword":"wrong","password":"AnotherPassword!1"}`, 403, nil}, {http.MethodPut, "/api/tailscale/mesh", `{"mode":"bogus_role","subnets":["192.168.31.0/24"]}`, 400, nil}, {http.MethodPut, "/api/tailscale/mesh", `{"mode":"gateway","subnets":["192.168.31.0/24"],"local_rules":[{"cidr":"192.168.31.0/24","scope":"allowlist","devices":["192.168.31.88"]}],"peers":[{"id":"nHome1","name":"ax3000t","access_mode":"bidirectional","jit_enabled":true}]}`, 200, nil}})
	alOK := loadCfg(t, cfgPath).Tailscale.P2PAssist.LocalRules[0].Scope == config.TailscaleScopeAllowlist
	runReqs(t, srv, pwTok, []rc{{http.MethodPut, "/api/tailscale/mesh", `{"mode":"exit","subnets":[],"peers":[]}`, 200, nil}, {http.MethodPut, "/api/tailscale/p2p", `{"enabled":false,"payload_filter":false,"sandbox_ujail":false,"jit_window_sec":5,"cooldown_sec":300,"peers":[]}`, 200, nil}})
	cEnd := loadCfg(t, cfgPath)
	chk(t, meshGet["webPasswordConfigured"] == false && len(meshGet["localNetworks"].([]any)) >= 3 && len(meshGet["gatewayPeers"].([]any)) == 1 && len(meshGet["personalDevices"].([]any)) == 1 &&
		cfg.Tailscale.Subnets == "192.168.31.0/24,192.168.27.0/24,192.168.28.0/24" && cfg.Tailscale.P2PAssist.Peers[0].AccessMode == config.TailscaleAccessBidirectional &&
		slices.Equal(meshCalls, []string{"192.168.31.0/24,192.168.27.0/24,192.168.28.0/24|accept=true", "192.168.31.0/24|accept=true", "|accept=false"}) &&
		p2pGet["supported"] == true && p2pGet["fw4Available"] == true && p2pGet["peers"].([]any)[0].(map[string]any)["candidatePublicCount"].(float64) == 1 &&
		pwTok != "" && pwRec.Result().Cookies()[0].Name == webui.SessionCookieName && alOK && len(modeCalls) >= 2 && modeCalls[len(modeCalls)-2] == "gateway|192.168.31.0/24|exit=true" &&
		modeCalls[len(modeCalls)-1] == "exit||exit=true" && cEnd.Tailscale.Subnets == "192.168.31.0/24" && cEnd.Tailscale.P2PAssist.JITWindowSec == 5 &&
		cEnd.Tailscale.P2PAssist.EffectivePayloadFilter() && !cEnd.Tailscale.P2PAssist.EffectiveSandboxUjail(), "mesh/p2p")
	buildACL := func(pf *tailscale.PacketFilterSnapshot) *webui.Server {
		c := newTestP2PCtrl(t, &stubTSLocalAPI{statusFn: func(int) (*tailscale.StatusSnapshot, error) {
			return &tailscale.StatusSnapshot{BackendState: "Running", Self: tailscale.PeerStatus{ID: "nSelf", HostName: "n60pro", ShortName: "n60pro", TailscaleIPs: []string{"100.64.0.10"}}}, nil
		}, netMap: &tailscale.NetMapSnapshot{SelfEndpoints: []string{"203.0.113.1:41641"}, PeerEndpoints: map[string][]string{}, PacketFilter: pf}}, &tailscale.FW4Manager{BaseDir: t.TempDir()}, now)
		return newUI(t, func(o *webui.Options) {
			o.ConfigPath, o.Version = testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\ngateway:\n  mode: main\ntailscale:\n  auth_key: tskey-auth-test-0001-abcdef\n  subnets: 192.168.27.0/24,192.168.28.0/24,192.168.31.0/24\n  p2p_assist:\n    role_mode: router\n"), "v1.14.212-test"
			o.TailscaleP2PForTest = &webui.TailscaleP2PTestHooks{Controller: c, Now: func() time.Time { return now }, DefaultLANCIDR: "192.168.31.0/24", LiveSubnets: "192.168.27.0/24, 192.168.28.0/24, 192.168.31.0/24", RouteOutput: "192.168.27.0/24 via 192.168.31.151 dev br-lan\n192.168.28.0/24 via 192.168.31.151 dev br-lan\n192.168.31.0/24 dev br-lan scope link src 192.168.31.1"}
		})
	}
	pfSnap := tailscale.ParseNetmapPacketFilter([]byte(`{"PacketFilter":[{"Caps":[],"Srcs":["100.64.0.99/32"],"Dsts":[{"Net":"192.168.31.0/24","Ports":{"First":0,"Last":65535}},{"Net":"192.168.28.10/32","Ports":{"First":22,"Last":22}}]}]}`))
	aclRec := mustResp(t, buildACL(pfSnap), http.MethodGet, "/api/tailscale/mesh", nil, http.StatusOK)
	res, nilRes := testkit.DecodeJSONMap(t, aclRec), doMap(t, buildACL(nil), http.MethodGet, "/api/tailscale/mesh", nil)
	netAt := func(cidr string) map[string]any {
		i := slices.IndexFunc(res["localNetworks"].([]any), func(v any) bool { return v.(map[string]any)["cidr"] == cidr })
		return res["localNetworks"].([]any)[i].(map[string]any)
	}
	n27, n28, n31, cACL := netAt("192.168.27.0/24"), netAt("192.168.28.0/24"), netAt("192.168.31.0/24"), res["cloudAcl"].(map[string]any)
	noSub(t, aclRec.Body.String(), "PacketFilter", `"Srcs"`, "100.64.0.99")
	chk(t, n27["approved"] == true && n27["aclStatus"] == tailscale.ACLStatusBlocked && n28["aclStatus"] == tailscale.ACLStatusPartial && reflect.DeepEqual(n28["aclMatchedRanges"], []any{"192.168.28.10/32:22"}) &&
		n31["aclStatus"] == tailscale.ACLStatusAllowed && cACL["checked"] == true && reflect.DeepEqual(cACL["blockedSubnets"], []any{"192.168.27.0/24"}) && reflect.DeepEqual(cACL["partialSubnets"], []any{"192.168.28.0/24"}) &&
		nilRes["cloudAcl"].(map[string]any)["checked"] != true && !slices.ContainsFunc(nilRes["localNetworks"].([]any), func(v any) bool {
		return v.(map[string]any)["aclStatus"] != nil && v.(map[string]any)["aclStatus"] != ""
	}), res, nilRes)
	uDir := t.TempDir()
	paths := tailscale.UpgradePaths{StateFile: filepath.Join(uDir, "upgrade.state"), LogFile: filepath.Join(uDir, "upgrade.log")}
	uSrv := newUI(t, func(o *webui.Options) {
		o.Version = "v1.14.146-test"
		o.TailscaleUpgradeForTest = &webui.TailscaleUpgradeTestHooks{
			Paths: paths, StatusFn: func(string) map[string]any {
				return map[string]any{"installed": true, "running": true, "state": "Running", "version": "1.94.2"}
			},
			Preflight: func(context.Context) (*tailscale.UpgradePreflight, error) {
				return &tailscale.UpgradePreflight{Supported: true, Arch: "arm64", IsOpenWrt: true, InitSystem: "procd", CurrentVersion: "1.94.2", LatestVersion: "1.104.7", CombinedMinimal: true, HasOfficialDigest: true, FlashFreeBytes: 64 << 20, MemAvailableBytes: 72 << 20, EstimatedInstallBytes: 16 << 20, RequiredFreeBytes: 20 << 20, TailscaleRunning: true, BackendState: "Running", CanProceed: true, CanForceProceed: true}, nil
			},
			ReadState: func() (*tailscale.UpgradeState, error) { return tailscale.ReadUpgradeState(paths) },
		}
	})
	for remote, wantTS := range map[string]bool{"100.64.200.15:54321": true, "[fd7a:115c:a1e0::1]:54321": true, "192.168.1.5:54321": false} {
		got := testkit.DecodeJSON[tailscale.UpgradePreflight](t, testkit.CheckResp(t, testkit.DoJSONReq(t, uSrv.Mux, http.MethodGet, "/api/tailscale/upgrade/preflight", nil, "RemoteAddr", remote), http.StatusOK))
		chk(t, got.ViaTailscale == wantTS && got.CanProceed && got.LatestVersion == "1.104.7", remote)
	}
	mustResp(t, uSrv, http.MethodGet, "/api/tailscale/upgrade/status", nil, http.StatusOK, `"phase":"`+tailscale.UpgradePhaseIdle+`"`)
	testkit.WriteFile0600(t, paths.LogFile, []byte("[ROLLBACK] restored 1.94.2\n"))
	_ = tailscale.WriteUpgradeState(paths, &tailscale.UpgradeState{Phase: tailscale.UpgradePhaseRolledBack, FromVersion: "1.94.2", ToVersion: "1.104.8", RolledBack: true, Error: "health timeout"})
	mustResp(t, uSrv, http.MethodGet, "/api/tailscale/upgrade/status", nil, http.StatusOK, `"phase":"`+tailscale.UpgradePhaseRolledBack+`"`, `"rolledBack":true`, "restored 1.94.2")
	rec := httptest.NewRecorder()
	nw := webui.NewNDJSONWriter(rec)
	_, _ = nw.Write([]byte("2026/11/20 [INFO] " + tailscale.TailscaleSwapHandoffMarker + " pid=42\n2026/11/20 [SUCCESS] ok\n"))
	chk(t, slices.Equal(webui.TsUpdateArgs(nil), []string{"ts", "update", "--no-wait"}) && slices.Equal(webui.TsUpdateArgs(map[string]any{"force": true}), []string{"ts", "update", "--no-wait", "--force"}) &&
		nw.SawTailscaleSwapHandoff() && !strings.Contains(rec.Body.String(), tailscale.TailscaleSwapHandoffMarker), "upgrade/marker")
}

var inlineScriptTagRE = regexp.MustCompile(`(?s)<script\b[^>]*>(.*?)</script>`)

func TestStaticHandler_SecurityHeadersCSP_And_WebExec(t *testing.T) {
	indexHTML, appJS, styleCSS, logoSVG := []byte("<!doctype html><html><body>"+strings.Repeat("hello ", 120)+"</body></html>"), []byte("export const app = () => console.log('"+strings.Repeat("singctl", 100)+"');"), []byte("body { /* "+strings.Repeat("css", 200)+" */ }"), []byte(`<svg xmlns="http://www.w3.org/2000/svg">`+strings.Repeat(`<circle cx="12" cy="12" r="10"/>`, 30)+`</svg>`)
	tinyJS, pngBytes := []byte("export const x=1;"), []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01}
	indexGZ, appJSGZ, styleCSSGZ, logoSVGGZ := mkGZ(t, indexHTML), mkGZ(t, appJS), mkGZ(t, styleCSS), mkGZ(t, logoSVG)
	h := webui.NewStaticHandler(fstest.MapFS{"index.html.gz": &fstest.MapFile{Data: indexGZ}, "assets/app.js.gz": &fstest.MapFile{Data: appJSGZ}, "assets/style.css.gz": &fstest.MapFile{Data: styleCSSGZ}, "assets/logo.svg.gz": &fstest.MapFile{Data: logoSVGGZ}, "assets/tiny.js": &fstest.MapFile{Data: tinyJS}, "icon.png": &fstest.MapFile{Data: pngBytes}, "assets/broken.js.gz": &fstest.MapFile{Data: []byte("bad")}})
	for _, tc := range []struct {
		p, ae, ct string
		gz, plain []byte
		imm       bool
	}{{"/", "gzip, br", "text/html", indexGZ, indexHTML, false}, {"/index.html", "br, gzip", "text/html", indexGZ, indexHTML, false}, {"/assets/app.js", "gzip", "javascript", appJSGZ, appJS, true}, {"/assets/style.css", "gzip;q=1.0", "text/css", styleCSSGZ, styleCSS, true}, {"/assets/logo.svg", "gzip", "image/svg+xml", logoSVGGZ, logoSVG, true}} {
		rec := testkit.DoJSONReq(t, h, http.MethodGet, tc.p, nil, "Accept-Encoding", tc.ae)
		chk(t, rec.Code == 200 && rec.Header().Get("Content-Encoding") == "gzip" && strings.Contains(rec.Header().Get("Content-Type"), tc.ct) && rec.Header().Get("Content-Length") == strconv.Itoa(len(tc.gz)) && (!tc.imm || strings.Contains(rec.Header().Get("Cache-Control"), "immutable")) && bytes.Equal(rec.Body.Bytes(), tc.gz) && bytes.Equal(gunzipBytes(t, rec.Body.Bytes()), tc.plain), tc.p)
	}
	for _, ae := range []string{"", "identity", "br", "gzip;q=0"} {
		rec := testkit.DoJSONReq(t, h, http.MethodGet, "/assets/app.js", nil, "Accept-Encoding", ae)
		chk(t, rec.Code == 200 && rec.Header().Get("Content-Encoding") == "" && rec.Header().Get("Content-Length") == strconv.Itoa(len(appJS)) && bytes.Equal(rec.Body.Bytes(), appJS), ae)
	}
	for ae, exp := range map[string]struct {
		ce string
		l  int
	}{"gzip": {"gzip", len(styleCSSGZ)}, "": {"", len(styleCSS)}} {
		rec := testkit.DoJSONReq(t, h, http.MethodHead, "/assets/style.css", nil, "Accept-Encoding", ae)
		chk(t, rec.Code == 200 && rec.Body.Len() == 0 && rec.Header().Get("Content-Encoding") == exp.ce && rec.Header().Get("Content-Length") == strconv.Itoa(exp.l), ae)
	}
	for _, bad := range []string{"/../etc/passwd", "/assets/../../etc/shadow", "/%2e%2e/index.html", "/assets/missing.js", "/assets/", `/assets\..\index.html`} {
		testkit.AssertStatus(t, testkit.DoJSONReq(t, h, http.MethodGet, "http://example.test"+bad, nil), http.StatusNotFound)
	}
	chk(t, testkit.DoJSONReq(t, h, http.MethodGet, "/assets/broken.js", nil).Code == http.StatusInternalServerError && testkit.DoJSONReq(t, h, http.MethodPost, "/assets/app.js", nil).Code == http.StatusMethodNotAllowed &&
		bytes.Equal(testkit.DoJSONReq(t, h, http.MethodGet, "/assets/tiny.js", nil, "Accept-Encoding", "gzip").Body.Bytes(), tinyJS) && strings.Contains(testkit.DoJSONReq(t, h, http.MethodGet, "/icon.png", nil).Header().Get("Content-Type"), "image/png") && testkit.DoJSONReq(t, webui.NewStaticHandler(fstest.MapFS{"index.html": &fstest.MapFile{Data: indexHTML}}), http.MethodGet, "/", nil, "Accept-Encoding", "gzip").Header().Get("Content-Encoding") == "", "static misc")
	raceN(12, func(i int) {
		testkit.AssertStatus(t, testkit.DoJSONReq(t, h, http.MethodGet, "/assets/app.js", nil, "Accept-Encoding", map[bool]string{true: "gzip"}[i%2 == 0]), http.StatusOK)
	})
	srv := newUI(t, func(o *webui.Options) { o.Password = "test-pass-123" })
	tok := srv.SessionToken()
	rPlain, rGZ := mustCode(t, srv, http.MethodGet, "/", nil, http.StatusOK, tok), testkit.DoWebUIReq(t, srv, http.MethodGet, "/", nil, tok)
	csp := rPlain.Header().Get("Content-Security-Policy")
	hasAll(t, csp, "default-src 'self'", "script-src 'self'", "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'", "https://ipv4.geojs.io", "https://ipv6.geojs.io", "https://myip.ipip.net", "https://*.edns.ip-api.com")
	unauth := mustCode(t, srv, http.MethodGet, "/", nil, http.StatusUnauthorized)
	sum := sha256.Sum256([]byte(inlineScriptTagRE.FindStringSubmatch(unauth.Body.String())[1]))
	ucsp := unauth.Header().Get("Content-Security-Policy")
	chk(t, strings.Contains(strings.ToLower(rPlain.Body.String()), "<html") && rGZ.Code == 200 && !strings.Contains(csp, "'unsafe-eval'") && rPlain.Header().Get("X-Content-Type-Options") == "nosniff" && rPlain.Header().Get("X-Frame-Options") == "DENY" && rPlain.Header().Get("Referrer-Policy") == "no-referrer" &&
		strings.Contains(ucsp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") && strings.Contains(ucsp, "connect-src 'self'") && !strings.Contains(ucsp, "geojs.io") &&
		!slices.ContainsFunc(strings.Split(ucsp, ";"), func(s string) bool {
			return strings.HasPrefix(strings.TrimSpace(s), "script-src") && strings.Contains(s, "'unsafe-inline'")
		}) && mustCode(t, srv, http.MethodGet, "/api/auth/check", nil, 200).Header().Get("X-Frame-Options") == "DENY" &&
		mustCode(t, srv, http.MethodGet, "/api/health", nil, 200, tok).Header().Get("Referrer-Policy") == "no-referrer", "CSP")
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	out, e1 := webui.OutputWebCmdTimeout(2*time.Second, "/bin/sh", "-c", "printf 'webui-ok'")
	marker := filepath.Join(t.TempDir(), "env.txt")
	ok(t, webui.RunWebCmdTimeout(2*time.Second, []string{"SINGCTL_TEST_VAL=propagated"}, nil, nil, "/bin/sh", "-c", `printf '%s' "$SINGCTL_TEST_VAL" > "$1"`, "--", marker))
	outZ, eZ := webui.OutputWebCmdTimeout(0, "/bin/sh", "-c", "printf 'zero-ok'")
	outE, eE := webui.OutputWebCmdTimeout(2*time.Second, "/bin/echo", "safe; echo PWNED")
	_, eNeg := webui.OutputWebCmdTimeout(-time.Second, "")
	s := time.Now()
	_, tErr := webui.OutputWebCmdTimeout(80*time.Millisecond, "/bin/sh", "-c", "sleep 2")
	chk(t, e1 == nil && string(out) == "webui-ok" && readStr(t, marker) == "propagated" && eZ == nil && string(outZ) == "zero-ok" && eE == nil && strings.TrimSpace(string(outE)) == "safe; echo PWNED" &&
		eNeg != nil && webui.RunWebCmdTimeout(0, nil, nil, nil, "   ") != nil && webui.RunWebCmdTimeout(time.Second, nil, nil, nil, "/nonexistent-singctl-bin-xyz") != nil &&
		webui.RunWebCmdTimeout(80*time.Millisecond, nil, nil, nil, "/bin/sh", "-c", "sleep 2") != nil && tErr != nil && time.Since(s) <= 800*time.Millisecond, "exec")
	raceN(6, func(int) {
		o, e := webui.OutputWebCmdTimeout(time.Second, "/bin/sh", "-c", "printf 'race-web'")
		chk(t, e == nil && string(o) == "race-web", o, e)
	})
}
