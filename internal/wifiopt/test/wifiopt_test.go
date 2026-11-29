// 文件职责：覆盖 MT798x mtwifi 概览诊断/扫描/调优/自动回滚/DSA 校验/接口计数器基准重测及并发安全测试。
package wifiopt_test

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
	"time"

	"singctl/internal/testkit"
	"singctl/internal/wifiopt"
)

const (
	sampleMTWifiUCI  = "wireless.MT7981_1_1=wifi-device\nwireless.MT7981_1_1.type='mtwifi'\nwireless.MT7981_1_1.phy='ra0'\nwireless.MT7981_1_1.band='2g'\nwireless.MT7981_1_1.dbdc_main='1'\nwireless.MT7981_1_1.channel='auto'\nwireless.MT7981_1_1.txpower='100'\nwireless.MT7981_1_1.htmode='HE40'\nwireless.MT7981_1_1.mu_beamformer='1'\nwireless.MT7981_1_1.country='AU'\nwireless.MT7981_1_1.whnat='1'\nwireless.default_MT7981_1_1=wifi-iface\nwireless.default_MT7981_1_1.device='MT7981_1_1'\nwireless.default_MT7981_1_1.mode='ap'\nwireless.default_MT7981_1_1.ssid='homewifi'\nwireless.default_MT7981_1_1.encryption='sae-mixed'\nwireless.default_MT7981_1_1.key='SuperSecretTestPass99'\nwireless.default_MT7981_1_1.network='guest_lan'\nwireless.MT7981_1_2=wifi-device\nwireless.MT7981_1_2.type='mtwifi'\nwireless.MT7981_1_2.phy='rax0'\nwireless.MT7981_1_2.band='5g'\nwireless.MT7981_1_2.dbdc_main='0'\nwireless.MT7981_1_2.channel='auto'\nwireless.MT7981_1_2.txpower='100'\nwireless.MT7981_1_2.htmode='HE160'\nwireless.MT7981_1_2.mu_beamformer='1'\nwireless.MT7981_1_2.country='AU'\nwireless.MT7981_1_2.disabled='1'\nwireless.MT7981_1_2.whnat='1'\nwireless.default_MT7981_1_2=wifi-iface\nwireless.default_MT7981_1_2.device='MT7981_1_2'\nwireless.default_MT7981_1_2.network='lan'\nwireless.default_MT7981_1_2.mode='ap'\nwireless.default_MT7981_1_2.ssid='Old5G'\nwireless.default_MT7981_1_2.encryption='sae-mixed'\nwireless.default_MT7981_1_2.disabled='1'\nwireless.wifinet2=wifi-iface\nwireless.wifinet2.device='MT7981_1_1'\nwireless.wifinet2.mode='ap'\nwireless.wifinet2.ssid='iot'\nwireless.wifinet2.isolate='1'\nwireless.wifinet2.network='iot'\nwireless.wifinet2.encryption='psk2'\nwireless.wifinet2.disabled='0'\n"
	sampleNetworkUCI = "network.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.guest_lan=interface\nnetwork.guest_lan.device='br-v8'\nnetwork.iot=interface\nnetwork.iot.device='iot-br'\n"
	sampleIwinfoAll  = "ra0       ESSID: \"homewifi\"\n          Access Point: 02:00:00:00:00:01\n          Mode: Master  Channel: 4 (2.427 GHz)\n          Tx-Power: 23 dBm  Link Quality: 100/100\n          Bit Rate: 286.0 MBit/s\n          Encryption: mixed WPA2/WPA3 PSK/SAE (CCMP)\n          Type: mtk  HW Mode(s): 802.11nax\n          Hardware: 14C3:7981 14C3:7981 [MediaTek MT7981]\n\nra1       ESSID: \"iot\"\n          Access Point: 02:00:00:00:00:02\n          Mode: Master  Channel: 4 (2.427 GHz)\n          Bit Rate: 286.0 MBit/s\n          Encryption: WPA2 PSK (CCMP)\n          Type: mtk  HW Mode(s): 802.11nax\n\nrax0      ESSID: \"Old5G\"\n          Access Point: 00:00:00:00:00:00\n          Mode: Master  Channel: unknown (unknown)\n          Bit Rate: unknown\n"
	sampleRa0Assoc   = "02:11:22:33:44:55  -72 dBm / unknown (SNR -72)  0 ms ago\n\tRX: 145.0 MBit/s, HE-MCS 6, 20MHz, HE-NSS 2, HE-GI 1, HE-DCM 0         0 Pkts.\n\tTX: 172.0 MBit/s, HE-MCS 7, 20MHz, HE-NSS 2, HE-GI 0, HE-DCM 0         0 Pkts.\n\n02:11:22:33:44:66  -93 dBm / unknown (SNR -93)  0 ms ago\n\tRX: 78.0 MBit/s, MCS 12, 20MHz                     0 Pkts.\n\tTX: 14.0 MBit/s, MCS 1, 20MHz                      0 Pkts.\n"
	sampleProcNetDev = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: 1813903 175776 0 0 0 0 0 0 940188 125158 0 0 0 0 0 0\n   ra0: 7241373 100000 13700 0 0 0 0 0 745227 551656 0 0 0 0 0 0\n   ra1: 2220080 49228 0 0 0 0 0 0 210220 13556 0 0 0 0 0 0\n  rax0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	sampleScan2G     = "Cell 01 - Address: AA:BB:CC:DD:EE:01\n          ESSID: \"NeighborPrivateWifiA\"\n          Mode: Master  Channel: 1\n          Signal: -97 dBm  Quality: 10/70\nCell 02 - Address: AA:BB:CC:DD:EE:02\n          ESSID: \"NeighborPrivateWifiB\"\n          Mode: Master  Channel: 6\n          Signal: -60 dBm  Quality: 50/70\nCell 03 - Address: AA:BB:CC:DD:EE:03\n          ESSID: \"NeighborPrivateWifiC\"\n          Mode: Master  Channel: 11\n          Signal: -51 dBm  Quality: 60/70\nCell 04 - Address: AA:BB:CC:DD:EE:04\n          ESSID: \"NeighborPrivateWifiD\"\n          Mode: Master  Channel: 11\n          Signal: -58 dBm  Quality: 55/70\n"
	sampleScan5G     = "Cell 01 - Address: AA:BB:CC:DD:EE:11\n          ESSID: \"Neighbor5GA\"\n          Mode: Master  Channel: 36\n          Signal: -55 dBm  Quality: 58/70\nCell 02 - Address: AA:BB:CC:DD:EE:12\n          ESSID: \"Neighbor5GB\"\n          Mode: Master  Channel: 52\n          Signal: -62 dBm  Quality: 48/70\nCell 03 - Address: AA:BB:CC:DD:EE:13\n          ESSID: \"Neighbor5GC\"\n          Mode: Master  Channel: 149\n          Signal: -89 dBm  Quality: 18/70\n"
)

func newFakeMTWifiEnv(t *testing.T, brctlAfterReload string) (*wifiopt.Env, *[]string, *int) {
	t.Helper()
	tmp := t.TempDir()
	wf, sf, rc := filepath.Join(tmp, "wireless"), filepath.Join(tmp, "sysctl.conf"), filepath.Join(tmp, "rc.local")
	testkit.WriteFile0600(t, wf, []byte("config wifi-device 'MT7981_1_1'\n\toption channel 'auto'\n"))
	testkit.WriteFile0600(t, sf, []byte("# sysctl\n"))
	_ = os.WriteFile(rc, []byte("#!/bin/sh\nexit 0\n"), 0700)

	var mu sync.Mutex
	var uciCalls []string
	reloads := 0
	rpsPath := "/sys/class/net/eth0/queues/rx-0/rps_cpus"
	files := map[string][]byte{
		"/proc/net/dev": []byte(sampleProcNetDev), "/tmp/dhcp.leases": []byte("1795550000 02:11:22:33:44:55 192.168.89.137 test-laptop *\n1795550000 02:11:22:33:44:66 192.168.89.146 test-phone *\n"),
		"/proc/meminfo": []byte("MemTotal: 235520 kB\nMemAvailable: 108000 kB\n"), "/proc/sys/net/netfilter/nf_conntrack_max": []byte("16384\n"), "/proc/sys/net/netfilter/nf_conntrack_count": []byte("420\n"), rpsPath: []byte("1\n"),
	}
	return &wifiopt.Env{
		WirelessFile: wf, SysctlFile: sf, RCLocalFile: rc, PollInterval: time.Millisecond, VerifyTimeout: 25 * time.Millisecond, CPUCount: 2,
		Now:      func() time.Time { return time.Unix(1795551000, 0) }, Sleep: func(context.Context, time.Duration) error { return nil },
		LookPath: func(f string) (string, error) { if f == "uci" || f == "iwinfo" || f == "wifi" || f == "brctl" || f == "sysctl" { return "/usr/sbin/" + f, nil }; return "", errors.New("miss") },
		ReadFile: func(p string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if p == wf || p == sf || p == rc {
				return os.ReadFile(p)
			}
			if b, ok := files[p]; ok {
				return slices.Clone(b), nil
			}
			return nil, os.ErrNotExist
		},
		WriteFile0600: func(p string, d []byte) error {
			mu.Lock()
			defer mu.Unlock()
			if p == wf || p == sf || p == rc {
				return os.WriteFile(p, d, 0600)
			}
			files[p] = slices.Clone(d)
			return nil
		},
		Glob:       func(pat string) ([]string, error) { if strings.Contains(pat, "rps_cpus") { return []string{rpsPath}, nil }; return nil, nil },
		ReloadWifi: func(context.Context) error { mu.Lock(); reloads++; mu.Unlock(); return nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch name {
			case "uci":
				if len(args) >= 2 && args[0] == "show" && args[1] == "wireless" {
					return []byte(sampleMTWifiUCI), nil
				}
				if len(args) >= 2 && args[0] == "show" && args[1] == "network" {
					return []byte(sampleNetworkUCI), nil
				}
				uciCalls = append(uciCalls, strings.Join(args, " "))
			case "iwinfo":
				if len(args) == 0 {
					return []byte(sampleIwinfoAll), nil
				}
				if len(args) == 2 && args[1] == "assoclist" && args[0] == "ra0" {
					return []byte(sampleRa0Assoc), nil
				}
				if len(args) == 2 && args[1] == "scan" {
					if args[0] == "ra0" {
						return []byte(sampleScan2G), nil
					}
					if args[0] == "rax0" {
						return []byte(sampleScan5G), nil
					}
				}
			case "brctl":
				if reloads > 0 && brctlAfterReload != "" {
					return []byte(brctlAfterReload), nil
				}
				return []byte("bridge name\tbridge id\t\tSTP enabled\tinterfaces\nbr-v8\t\t7fff.1\tno\t\teth0.8\n\t\t\t\t\t\t\tra0\niot-br\t\t7fff.2\tno\t\teth0.3\n\t\t\t\t\t\t\tra1\n"), nil
			case "sysctl":
				if len(args) >= 2 && args[0] == "-w" && strings.HasPrefix(args[1], "net.netfilter.nf_conntrack_max=") {
					files["/proc/sys/net/netfilter/nf_conntrack_max"] = []byte(strings.TrimPrefix(args[1], "net.netfilter.nf_conntrack_max=") + "\n")
				}
			}
			return nil, nil
		},
	}, &uciCalls, &reloads
}

func TestWifiOpt_OverviewScanQuickSupportedAndRace(t *testing.T) {
	t.Parallel()
	env, _, _ := newFakeMTWifiEnv(t, "")
	svc := wifiopt.NewService(*env)
	ov, err := svc.Overview(t.Context())
	if err != nil || !ov.Supported || ov.Driver != "mtwifi" || len(ov.Radios) != 2 || ov.HealthScore >= 75 || len(ov.AutoOptimizePlan) == 0 || len(ov.Clients) != 2 {
		t.Fatalf("Overview: %+v err=%v", ov, err)
	}
	if raw, _ := json.Marshal(ov); strings.Contains(string(raw), "SuperSecretTestPass99") {
		t.Fatal("Overview leaked password")
	}
	ids := map[string]bool{}
	for _, d := range ov.Diagnostics {
		ids[d.ID] = true
	}
	if !ids["radio_5g_disabled"] || !ids["ch_2g_overlap"] || !ids["htmode_2g_wide"] ||
		!slices.ContainsFunc(ov.Clients, func(c wifiopt.ClientInfo) bool { return c.Hostname == "test-phone" && c.WeakSignal }) ||
		ov.Chassis.RPSOptimal || ov.Chassis.ConntrackOptimal || ov.Chassis.RecommendedConntrack != 32768 {
		t.Fatal("diag/client/chassis mismatch")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if o, err := svc.Overview(t.Context()); err != nil || o == nil || !o.Supported {
				t.Errorf("concurrent Overview: %v", err)
			}
		})
	}
	wg.Wait()

	if nonW, err := wifiopt.NewService(wifiopt.Env{LookPath: func(string) (string, error) { return "", errors.New("miss") }, ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }, Glob: func(string) ([]string, error) { return nil, nil }, CPUCount: 4}).Overview(t.Context()); err != nil || nonW.Supported || nonW.UnsupportedHint == "" {
		t.Fatalf("non-wireless: %+v %v", nonW, err)
	}

	optEnv, _, _ := newFakeMTWifiEnv(t, "")
	origRun := optEnv.RunCmd
	optEnv.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "uci" && len(args) >= 2 && args[0] == "show" && args[1] == "wireless" {
			return []byte("wireless.MT7986_1_1=wifi-device\nwireless.MT7986_1_1.type='mtwifi'\nwireless.MT7986_1_1.phy='ra0'\nwireless.MT7986_1_1.band='2g'\nwireless.MT7986_1_1.channel='1'\nwireless.MT7986_1_1.htmode='HE20'\nwireless.MT7986_1_1.txpower='100'\nwireless.default_MT7986_1_1=wifi-iface\nwireless.default_MT7986_1_1.device='MT7986_1_1'\nwireless.default_MT7986_1_1.mode='ap'\nwireless.default_MT7986_1_1.ssid='iot'\nwireless.default_MT7986_1_1.isolate='1'\nwireless.default_MT7986_1_1.network='iot'\nwireless.MT7986_1_2=wifi-device\nwireless.MT7986_1_2.type='mtwifi'\nwireless.MT7986_1_2.phy='rax0'\nwireless.MT7986_1_2.band='5g'\nwireless.MT7986_1_2.channel='149'\nwireless.MT7986_1_2.htmode='HE80'\nwireless.MT7986_1_2.txpower='100'\nwireless.default_MT7986_1_2=wifi-iface\nwireless.default_MT7986_1_2.device='MT7986_1_2'\nwireless.default_MT7986_1_2.mode='ap'\nwireless.default_MT7986_1_2.ssid='home-5G'\nwireless.default_MT7986_1_2.ieee80211k='1'\nwireless.default_MT7986_1_2.network='guest_lan'\n"), nil
		}
		if name == "iwinfo" && len(args) == 0 {
			return []byte("ra0       ESSID: \"iot\"\n          Mode: Master  Channel: 1 (2.412 GHz)\n          Bit Rate: 573.0 MBit/s\nrax0      ESSID: \"home-5G\"\n          Mode: Master  Channel: 149 (5.745 GHz)\n          Bit Rate: 2401.0 MBit/s\n"), nil
		}
		if name == "iwinfo" && len(args) == 2 && args[1] == "assoclist" {
			if args[0] == "ra0" {
				return []byte("02:11:22:33:44:77  -42 dBm / unknown (SNR -42)  0 ms ago\n\tRX: 24.0 MBit/s, MCS 2, 20MHz\n\tTX: 1.0 MBit/s, MCS 0, 20MHz\n"), nil
			}
			return nil, nil
		}
		return origRun(ctx, name, args...)
	}
	optSvc := wifiopt.NewService(*optEnv)
	ovOpt, _ := optSvc.Overview(t.Context())
	rawOpt, _ := json.Marshal(ovOpt)
	dryRes, _ := optSvc.Apply(t.Context(), wifiopt.ApplyRequest{Action: "auto_optimize", DryRun: true})
	rawDry, _ := json.Marshal(dryRes)
	if ovOpt.HealthLevel == "warn" || ovOpt.HealthLevel == "critical" || len(ovOpt.Clients) != 1 || ovOpt.Clients[0].WeakSignal ||
		strings.Contains(string(rawOpt), `:null`) || strings.Contains(string(rawDry), `"changes":null`) {
		t.Fatalf("already-optimal/non-null slices failed: %+v", ovOpt)
	}

	scanRes, err := svc.Scan(t.Context())
	scanRaw, _ := json.Marshal(scanRes)
	if err != nil || scanRes.Recommended2GCh != 1 || scanRes.Recommended5GCh != 149 {
		t.Fatalf("Scan=(%+v,%v)", scanRes, err)
	}
	for _, sec := range []string{"NeighborPrivateWifiA", "NeighborPrivateWifiB", "Neighbor5GA", "AA:BB:CC:DD:EE:01"} {
		if strings.Contains(string(scanRaw), sec) {
			t.Fatalf("Scan leaked %q", sec)
		}
	}

	for _, tc := range []struct {
		name, wireless string
		ow, miss, want bool
	}{
		{"non_ow", "config wifi-device 'radio0'\n", false, false, false}, {"missing", "", true, true, false},
		{"comments", "# no wifi\n# config wifi-device 'fake'\n", true, false, false}, {"mtwifi", "config wifi-device 'MT7986_1_1'\n\toption type 'mtwifi'\n", true, false, true},
	} {
		calls := 0
		qs := wifiopt.NewService(wifiopt.Env{IsOpenWrt: func() bool { return tc.ow }, ReadFile: func(string) ([]byte, error) { if tc.miss { return nil, os.ErrNotExist }; return []byte(tc.wireless), nil }, RunCmd: func(context.Context, string, ...string) ([]byte, error) { calls++; return nil, errors.New("no exec") }})
		if qs.QuickSupported() != tc.want || calls != 0 {
			t.Fatalf("%s: QuickSupported mismatch calls=%d", tc.name, calls)
		}
	}
}

func TestWifiOpt_ApplyRollbackDSAAndStatsRetest(t *testing.T) {
	t.Parallel()
	bridgeOK := "bridge name\tbridge id\t\tSTP enabled\tinterfaces\nbr-v8\t\t7fff.1\tno\t\teth0.8\n\t\t\t\t\t\t\tra0\n\t\t\t\t\t\t\trax0\niot-br\t\t7fff.2\tno\t\teth0.3\n\t\t\t\t\t\t\tra1\n"

	env1, uciCalls, reloads1 := newFakeMTWifiEnv(t, bridgeOK)
	svc1 := wifiopt.NewService(*env1)
	res1, err := svc1.Apply(t.Context(), wifiopt.ApplyRequest{Action: "dual_band_merge", SourceSection: "default_MT7981_1_1", Recommended5GCh: 149})
	joined := strings.Join(*uciCalls, "\n")
	if b, _ := json.Marshal(res1); err != nil || !res1.OK || !res1.Reloaded || !res1.BridgeVerified || *reloads1 != 1 ||
		!strings.Contains(joined, "set wireless.default_MT7981_1_2.ssid=homewifi") || !strings.Contains(joined, "set wireless.default_MT7981_1_2.key=SuperSecretTestPass99") || !strings.Contains(joined, "commit wireless") || strings.Contains(string(b), "SuperSecretTestPass99") {
		t.Fatalf("dual_band_merge failed: %+v %v", res1, err)
	}
	for _, bad := range []wifiopt.ApplyRequest{
		{Action: "unknown_action"}, {Action: "dual_band_merge", SourceSection: "default_MT7981_1_1; rm -rf /"},
		{Action: "tune_radio", Radios: []wifiopt.RadioPatch{{Device: "MT7981_1_1", Channel: "$(id)"}}},
		{Action: "tune_radio", Radios: []wifiopt.RadioPatch{{Device: "MT7981_1_1", HTMode: "HE999"}}},
		{Action: "tune_radio", Radios: []wifiopt.RadioPatch{{Device: "nonexistent_dev", Channel: "1"}}},
	} {
		if _, err := svc1.Apply(t.Context(), bad); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}

	env2, _, reloads2 := newFakeMTWifiEnv(t, "bridge name\tbridge id\t\tSTP enabled\tinterfaces\nbr-v8\t\t7fff.1\tno\t\teth0.8\n\t\t\t\t\t\t\tra0\n")
	origWireless, _ := os.ReadFile(env2.WirelessFile)
	origRun2 := env2.RunCmd
	env2.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "uci" && len(args) >= 1 && args[0] == "commit" {
			_ = os.WriteFile(env2.WirelessFile, []byte("mutated-broken-wireless\n"), 0600)
		}
		return origRun2(ctx, name, args...)
	}
	if _, err := wifiopt.NewService(*env2).Apply(t.Context(), wifiopt.ApplyRequest{Action: "auto_optimize", Recommended2GCh: 1, Recommended5GCh: 149}); !errors.Is(err, wifiopt.ErrBridgeVerifyFailed) || *reloads2 != 2 {
		t.Fatalf("rollback failed: err=%v reloads=%d", err, *reloads2)
	}
	if got, _ := os.ReadFile(env2.WirelessFile); string(got) != string(origWireless) {
		t.Fatal("wireless file not rolled back")
	}

	envDSA, _, relDSA := newFakeMTWifiEnv(t, "bridge name\tbridge id\t\tSTP enabled\tinterfaces\nbr-lan\t\t7fff.1\tno\t\teth0\n\t\t\t\t\t\t\tra0\n\t\t\t\t\t\t\trax0\n\t\t\t\t\t\t\tra1\n")
	origRunDSA := envDSA.RunCmd
	envDSA.RunCmd = func(ctx context.Context, n string, a ...string) ([]byte, error) {
		if n == "uci" && len(a) >= 2 && a[0] == "show" && a[1] == "network" {
			return []byte("network.lan=interface\nnetwork.lan.device='br-lan.1'\nnetwork.guest_lan=interface\nnetwork.guest_lan.device='br-lan.27'\nnetwork.iot=interface\nnetwork.iot.device='br-lan.28'\n"), nil
		}
		return origRunDSA(ctx, n, a...)
	}
	if r, err := wifiopt.NewService(*envDSA).Apply(t.Context(), wifiopt.ApplyRequest{Action: "auto_optimize", Recommended2GCh: 1, Recommended5GCh: 149}); err != nil || !r.OK || !r.BridgeVerified || *relDSA != 1 {
		t.Fatalf("DSA apply: %+v err=%v", r, err)
	}

	envS, _, _ := newFakeMTWifiEnv(t, bridgeOK)
	var mu sync.Mutex
	curTime := time.Unix(1795551000, 0)
	netDev := "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n   ra0: 1000 300000 250000 20 0 0 0 0 1000 50000 0 0 0 0 0 0\n   ra1: 1000 10000 0 0 0 0 0 0 1000 5000 0 0 0 0 0 0\n  rax0: 1000 1000000 80000 5 0 0 0 0 1000 900000 0 0 0 0 0 0\n"
	sleepCalls := 0
	origR := envS.ReadFile
	envS.ReadFile = func(p string) ([]byte, error) { if p == "/proc/net/dev" { mu.Lock(); defer mu.Unlock(); return []byte(netDev), nil }; return origR(p) }
	envS.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return curTime }
	envS.RetestWindow = 3 * time.Second
	envS.Sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		sleepCalls++
		curTime = curTime.Add(d)
		if d == 3*time.Second {
			netDev = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n   ra0: 1000 302000 250025 20 0 0 0 0 1000 51000 0 0 0 0 0 0\n   ra1: 1000 10000 0 0 0 0 0 0 1000 5000 0 0 0 0 0 0\n  rax0: 1000 1003000 80004 5 0 0 0 0 1000 903000 0 0 0 0 0 0\n"
		}
		return nil
	}
	svcS := wifiopt.NewService(*envS)
	if ov0, _ := svcS.Overview(t.Context()); ov0.StatsScope != "boot" || ov0.Radios[0].RxErrorRatePct <= 40 || ov0.Radios[0].RxErrorRatePct > 100 {
		t.Fatalf("boot stats: %+v", ov0.Radios[0])
	}
	_, _ = svcS.Apply(t.Context(), wifiopt.ApplyRequest{Action: "auto_optimize", Recommended2GCh: 1, Recommended5GCh: 149})
	mu.Lock()
	curTime = curTime.Add(10 * time.Second)
	netDev = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n   ra0: 1000 301000 250005 20 0 0 0 0 1000 50500 0 0 0 0 0 0\n   ra1: 1000 10000 0 0 0 0 0 0 1000 5000 0 0 0 0 0 0\n  rax0: 1000 1001000 80002 5 0 0 0 0 1000 901000 0 0 0 0 0 0\n"
	mu.Unlock()
	if ov1, _ := svcS.Overview(t.Context()); ov1.StatsScope != "post_optimize" || ov1.StatsWindowSec < 10 || ov1.Radios[0].RxPackets != 1000 || ov1.Radios[0].RxErrors != 5 || ov1.Radios[1].RxPackets != 1000 {
		t.Fatalf("post_optimize: %+v", ov1)
	}
	if ov2, err := svcS.RetestStats(t.Context()); err != nil || ov2.StatsScope != "retest" || ov2.StatsWindowSec != 3 || ov2.Radios[1].RxPackets != 2000 || ov2.Radios[1].TxPackets != 2000 {
		t.Fatalf("retest: %+v err=%v", ov2, err)
	}
	mu.Lock()
	netDev = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n   ra0: 100 800 10 10 0 0 0 0 100 200 0 5 0 0 0 0\n   ra1: 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0\n  rax0: 100 800 0 10 0 0 0 0 100 200 0 5 0 0 0 0\n"
	mu.Unlock()
	if ov3, _ := svcS.Overview(t.Context()); ov3.Radios[0].RxPackets != 800 || ov3.Radios[0].PacketLossRatePct < 1.0 || !slices.ContainsFunc(ov3.Diagnostics, func(d wifiopt.DiagnosisItem) bool { return d.ID == "pkt_loss_high_2g" && d.Severity == "warn" }) {
		t.Fatalf("counter wrap: %+v", ov3)
	}
	var wgS sync.WaitGroup
	for i := range 6 {
		wgS.Go(func() {
			if i%2 == 0 {
				_, _ = svcS.RetestStats(t.Context())
			} else {
				_, _ = svcS.Overview(t.Context())
			}
		})
	}
	wgS.Wait()
	if sleepCalls == 0 {
		t.Fatal("RetestStats did not Sleep")
	}
}
