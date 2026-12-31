// 文件职责：黑盒测试零开销二层在场感知引擎（纯 Go RTNETLINK NUD_REACHABLE 严格过滤、NUD_STALE 拒信、OpenWrt iwinfo assoclist 解析与注入防护、60s 限频、NTP 回拨与并发竞态）。
package audit_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/platform/rtnl"
	"singctl/internal/testkit"
)

type countingRTNLClient struct {
	*rtnl.MockClient
	calls atomic.Int64
}

func (c *countingRTNLClient) ListNeighbors(family int) ([]rtnl.NeighborEntry, error) {
	c.calls.Add(1)
	return c.MockClient.ListNeighbors(family)
}

func TestParseWiFiAssocList_TableDriven(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{
			name: "empty_and_no_station",
			raw:  "No station connected\n",
			want: nil,
		},
		{
			name: "standard_openwrt_multi_station_output",
			raw: strings.Join([]string{
				"AA:BB:CC:DD:EE:01  -48 dBm / -95 dBm (SNR 47)  120 ms ago",
				"\tRX: 866.7 MBit/s, VHT-MCS 9, 80MHz, VHT-NSS 2, Short GI   12345 Pkts.",
				"\tTX: 866.7 MBit/s, VHT-MCS 9, 80MHz, VHT-NSS 2, Short GI   23456 Pkts.",
				"\texpected throughput: unknown",
				"",
				"10:22:33:44:55:66  -62 dBm / -95 dBm (SNR 33)  4500 ms ago",
				"\tRX: 144.4 MBit/s, MCS 15, 20MHz                           99 Pkts.",
			}, "\n"),
			want: []string{"aa:bb:cc:dd:ee:01", "10:22:33:44:55:66"},
		},
		{
			name: "filters_zero_broadcast_malformed_and_deduplicates",
			raw: strings.Join([]string{
				"00:00:00:00:00:00  -50 dBm",
				"FF:FF:FF:FF:FF:FF  -50 dBm",
				"01:00:5e:00:00:fb  -50 dBm", // multicast MAC (LSB of first octet == 1)
				"not-a-mac -50 dBm",
				"00:03:93:AA:BB:01  -51 dBm",
				"00:03:93:aa:bb:01  -52 dBm",
			}, "\n"),
			want: []string{"00:03:93:aa:bb:01"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := audit.ParseWiFiAssocList(tc.raw)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ParseWiFiAssocList(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestProfileL2Presence_RTNLAndWiFiAssocList(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayT1 := time.Date(2026, 12, 31, 0, 0, 0, 0, tz)

	newL2Col := func(t *testing.T, leases string, initNow time.Time, opts audit.CollectorOptions) (*audit.Collector, func(time.Time), func([]mockConn), string) {
		t.Helper()
		nowFn, setNow, _ := newTestClock(initNow)
		srv, setConns, _ := newMockClashServer(t, "")
		c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "", opts)
		histPath := filepath.Join(dir, "hist.json")
		c.SetProfileHistoryPathForTest(histPath, 256<<10)
		c.SetNowFuncForTest(nowFn)
		leasePath := filepath.Join(dir, "dhcp.leases")
		testkit.WriteFile0600(t, leasePath, []byte(leases))
		c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
		return c, setNow, setConns, histPath
	}

	t.Run("rtnl_nud_reachable_v4_and_v6_keeps_known_devices_at_home_without_fg_pollution", func(t *testing.T) {
		t.Parallel()
		mockNL := rtnl.NewMockClient()
		c, setNow, setConns, _ := newL2Col(t,
			"1890000000 00:03:93:f1:00:01 192.168.1.201 iPhone-V4Reach *\n"+
				"1890000000 00:03:93:f1:00:02 192.168.1.202 iPhone-V6Reach *\n",
			dayT1.Add(7*time.Hour),
			audit.CollectorOptions{RTNLClient: mockNL, L2PresenceInterval: time.Minute},
		)

		// 07:30 两台手机各产生少量早间流量以建立已知档案
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 7*60+30, "192.168.1.201", "12-courier.push.apple.com", 512, 1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 7*60+31, "192.168.1.202", "12-courier.push.apple.com", 512, 1024)

		// 08:00..13:00 零 Clash 连接，仅靠纯 Go RTNETLINK NUD_REACHABLE (0x02) 感知在场：
		// .201 通过 IPv4 NUD_REACHABLE 命中，.202 通过 IPv6 链路本地 fe80::... 的 MAC 命中！
		// 同时注入一个未知陌生邻居 .250，绝不可创建幽灵档案！
		mockNL.Neighbors[4] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("192.168.1.201"), MAC: "00:03:93:f1:00:01", State: 0x02},
			{IP: netip.MustParseAddr("192.168.1.250"), MAC: "aa:bb:cc:dd:ee:99", State: 0x02},
		}
		mockNL.Neighbors[6] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("fe80::203:93ff:fef1:2"), MAC: "00:03:93:f1:00:02", State: 0x02},
		}
		setConns(nil)
		for h := 8; h <= 13; h++ {
			setNow(dayT1.Add(time.Duration(h)*time.Hour + 10*time.Minute))
			chk(t, c.SampleActiveConnections(t.Context()), "l2 tick hour", h)
		}

		p1 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.201", audit.ProfileRangeToday)
		chk(t, p1.Circadian.AwayStatus == "at_home", "v4 NUD_REACHABLE keeps device at_home", p1.Circadian)
		chk(t, p1.TotalForegroundMinutes == 0, "L2 presence must NOT pollute foreground minutes", p1.TotalForegroundMinutes)
		chk(t, p1.UploadBytes == 512 && p1.DownloadBytes == 1024, "L2 presence must NOT pollute byte counters", p1.UploadBytes, p1.DownloadBytes)

		p2 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.202", audit.ProfileRangeToday)
		chk(t, p2.Circadian.AwayStatus == "at_home", "v6 link-local MAC NUD_REACHABLE keeps device at_home", p2.Circadian)
		chk(t, p2.TotalForegroundMinutes == 0, "v6 L2 presence must NOT pollute foreground minutes", p2.TotalForegroundMinutes)

		ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
		chk(t, !slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool { return d.DeviceIP == "192.168.1.250" }),
			"unknown NUD_REACHABLE neighbor must NOT create phantom profile", ov.Devices)
	})

	t.Run("rtnl_nud_stale_and_non_reachable_states_never_trusted", func(t *testing.T) {
		t.Parallel()
		mockNL := rtnl.NewMockClient()
		c, setNow, setConns, _ := newL2Col(t,
			"1890000000 00:03:93:f1:00:03 192.168.1.203 user-ios *\n",
			dayT1.Add(7*time.Hour),
			audit.CollectorOptions{RTNLClient: mockNL, L2PresenceInterval: time.Minute},
		)

		// 08:18 最后在场，随后离开局域网
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+18, "192.168.1.203", "12-courier.push.apple.com", 512, 1024)
		setConns(nil)

		// 09:00..13:53 内核邻接表持续残留 NUD_STALE (0x04)、DELAY (0x08)、PROBE (0x10)、PERMANENT (0x80)、FAILED (0x20)、INCOMPLETE (0x01)、NOARP (0x40)
		nonReachableStates := []uint16{0x04, 0x08, 0x10, 0x80, 0x20, 0x01, 0x40}
		for idx, st := range nonReachableStates {
			mockNL.Neighbors[4] = []rtnl.NeighborEntry{
				{IP: netip.MustParseAddr("192.168.1.203"), MAC: "00:03:93:f1:00:03", State: st},
			}
			mockNL.Neighbors[6] = []rtnl.NeighborEntry{
				{IP: netip.MustParseAddr("fe80::203:93ff:fef1:3"), MAC: "00:03:93:f1:00:03", State: st},
			}
			setNow(dayT1.Add(time.Duration(8*60+45+idx*40) * time.Minute))
			chk(t, c.SampleActiveConnections(t.Context()), "sample non-reachable state", st)
		}

		setNow(dayT1.Add(13*time.Hour + 53*time.Minute))
		chk(t, c.SampleActiveConnections(t.Context()), "final sample at 13:53")

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.203", audit.ProfileRangeToday)
		chk(t, p.Circadian.AwayStatus == "away" && p.Circadian.LeaveHomeTime == "08:18",
			"NUD_STALE/DELAY/PROBE/PERMANENT must NEVER fake at_home", p.Circadian)
	})

	t.Run("rate_limit_60s_read_path_isolation_and_ntp_rollback", func(t *testing.T) {
		t.Parallel()
		mockNL := &countingRTNLClient{MockClient: rtnl.NewMockClient()}
		mockNL.Neighbors[4] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("192.168.1.204"), MAC: "00:03:93:f1:00:04", State: 0x02},
		}
		t0 := dayT1.Add(9 * time.Hour)
		c, setNow, setConns, _ := newL2Col(t,
			"1890000000 00:03:93:f1:00:04 192.168.1.204 iPhone-RateLimit *\n",
			t0,
			audit.CollectorOptions{RTNLClient: mockNL, IPv6NeighRefreshInterval: 10 * time.Hour},
		)

		// 首次背景采样触发 L2 探测（ListNeighbors(4) + ListNeighbors(6) = 2 次，外加 resolveLANDevicesLocked 1 次 v6）
		setConns([]mockConn{sMC("rl-1", "192.168.1.204", "203.0.113.1", "wx.qq.com", 512, 1024, t0)})
		chk(t, c.SampleActiveConnections(t.Context()), "sample t0")
		callsAfterT0 := mockNL.calls.Load()
		chk(t, callsAfterT0 >= 2, "expected initial L2 probe calls", callsAfterT0)

		// +15s, +30s, +45s 位于默认 60s 限频窗口内 -> 零新增 RTNL 调用
		for _, off := range []time.Duration{15 * time.Second, 30 * time.Second, 45 * time.Second} {
			setNow(t0.Add(off))
			chk(t, c.SampleActiveConnections(t.Context()), "sample within 60s", off)
		}
		chk(t, mockNL.calls.Load() == callsAfterT0, "L2 probe must be rate-limited to 60s", mockNL.calls.Load(), callsAfterT0)

		// 读路径 Collect 绝不触发 L2 探测（即使已超过 60s！）
		setNow(t0.Add(90 * time.Second))
		_ = c.Collect(t.Context(), audit.CollectOptions{Limit: 10})
		chk(t, mockNL.calls.Load() == callsAfterT0, "Collect read path must NEVER run L2 probe", mockNL.calls.Load(), callsAfterT0)

		// 背景采样在 +90s 正常触发新一轮 L2 探测
		chk(t, c.SampleActiveConnections(t.Context()), "sample at +90s")
		callsAfter90 := mockNL.calls.Load()
		chk(t, callsAfter90 > callsAfterT0, "expected second L2 probe after 60s interval", callsAfter90, callsAfterT0)

		// NTP 时钟回拨（回退到 t0-10s）后应安全恢复探测而不死锁在未来时间戳
		setNow(t0.Add(-10 * time.Second))
		chk(t, c.SampleActiveConnections(t.Context()), "sample after NTP rollback")
		chk(t, mockNL.calls.Load() > callsAfter90, "NTP clock rollback must not stall L2 probe", mockNL.calls.Load(), callsAfter90)
	})

	t.Run("openwrt_wifi_assoclist_side_router_zero_exec_and_injection_guard", func(t *testing.T) {
		t.Parallel()
		// 1) 旁路由无无线网卡（sysNetDir 仅含 eth0，无 wireless 子目录）：0 次命令执行
		n1SysNet := t.TempDir()
		testkit.AssertNoErr(t, os.MkdirAll(filepath.Join(n1SysNet, "eth0"), 0o755))
		var n1ExecCount atomic.Int64
		cN1, setNowN1, setConnsN1, _ := newL2Col(t,
			"1890000000 00:03:93:f1:00:05 192.168.1.205 iPhone-N1 *\n",
			dayT1.Add(8*time.Hour),
			audit.CollectorOptions{
				L2PresenceInterval: time.Minute,
				WiFiCmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
					n1ExecCount.Add(1)
					return nil, errors.New("should not execute without wireless iface")
				},
			},
		)
		cN1.SetWiFiSysNetDirForTest(n1SysNet)
		emitRawTrafficMin(t, setNowN1, setConnsN1, cN1, dayT1, 8*60, "192.168.1.205", "12-courier.push.apple.com", 512, 1024)
		chk(t, n1ExecCount.Load() == 0, "side router without wireless interfaces must invoke 0 WiFi commands", n1ExecCount.Load())

		// 2) OpenWrt 无线 AP（含 phy0-ap0、wlan1、eth0 及恶意注入名 wlan0;id）：仅合法无线口执行 iwinfo <iface> assoclist
		apSysNet := t.TempDir()
		testkit.AssertNoErr(t, os.MkdirAll(filepath.Join(apSysNet, "phy0-ap0", "wireless"), 0o755))
		testkit.AssertNoErr(t, os.MkdirAll(filepath.Join(apSysNet, "wlan1", "wireless"), 0o755))
		testkit.AssertNoErr(t, os.MkdirAll(filepath.Join(apSysNet, "eth0"), 0o755))
		testkit.AssertNoErr(t, os.MkdirAll(filepath.Join(apSysNet, "wlan0;id", "wireless"), 0o755))

		var mu sync.Mutex
		associated := true
		var invokedIfaces []string
		cAP, setNowAP, setConnsAP, _ := newL2Col(t,
			"1890000000 00:03:93:f1:00:06 192.168.1.206 iPhone-AP *\n",
			dayT1.Add(7*time.Hour),
			audit.CollectorOptions{
				L2PresenceInterval: time.Minute,
				WiFiCmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
					if len(args) != 2 || args[1] != "assoclist" {
						return nil, errors.New("unexpected args")
					}
					mu.Lock()
					invokedIfaces = append(invokedIfaces, args[0])
					assoc := associated
					mu.Unlock()
					if args[0] == "wlan1" {
						return nil, errors.New("transient driver error")
					}
					if assoc {
						return []byte("00:03:93:F1:00:06  -52 dBm / -95 dBm (SNR 43)  200 ms ago\n\tRX: 433.3 MBit/s\n"), nil
					}
					return []byte("No station connected\n"), nil
				},
			},
		)
		cAP.SetWiFiSysNetDirForTest(apSysNet)
		emitRawTrafficMin(t, setNowAP, setConnsAP, cAP, dayT1, 7*60+30, "192.168.1.206", "12-courier.push.apple.com", 512, 1024)
		setConnsAP(nil)

		// 08:00..10:00 零流量但在 Wi-Fi assoclist 中 -> 保持 at_home
		for h := 8; h <= 10; h++ {
			setNowAP(dayT1.Add(time.Duration(h) * time.Hour))
			chk(t, cAP.SampleActiveConnections(t.Context()), "ap tick associated", h)
		}
		mu.Lock()
		invoked := slices.Clone(invokedIfaces)
		mu.Unlock()
		chk(t, slices.Contains(invoked, "phy0-ap0") && slices.Contains(invoked, "wlan1"), "expected valid wireless ifaces probed", invoked)
		chk(t, !slices.Contains(invoked, "eth0") && !slices.Contains(invoked, "wlan0;id"), "non-wireless and malicious iface names must be rejected", invoked)

		pHome := cAP.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.206", audit.ProfileRangeToday)
		chk(t, pHome.Circadian.AwayStatus == "at_home", "Wi-Fi associated device must remain at_home", pHome.Circadian)

		// 10:15 断开 Wi-Fi 离家 -> 13:30 识别为 away (LeaveHomeTime="10:00")
		mu.Lock()
		associated = false
		mu.Unlock()
		for _, m := range []int{10*60 + 30, 12 * 60, 13*60 + 30} {
			setNowAP(dayT1.Add(time.Duration(m) * time.Minute))
			chk(t, cAP.SampleActiveConnections(t.Context()), "ap tick departed", m)
		}
		pAway := cAP.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.206", audit.ProfileRangeToday)
		chk(t, pAway.Circadian.AwayStatus == "away" && pAway.Circadian.LeaveHomeTime == "10:00",
			"disassociated Wi-Fi device must transition to away with exact last L2 minute", pAway.Circadian)

		// 3) 显式指定 WiFiInterfaces（含非法以 '-' 开头的注入参数名）：仅合法 wlan0 被调用，'-v' 被过滤
		var explicitInvoked []string
		cExp, setNowExp, setConnsExp, _ := newL2Col(t,
			"1890000000 00:03:93:f1:00:08 192.168.1.208 iPhone-ExplicitWiFi *\n",
			dayT1.Add(8*time.Hour),
			audit.CollectorOptions{
				L2PresenceInterval: time.Minute,
				WiFiInterfaces:     []string{"wlan0", "-v", "bad;cmd"},
				WiFiCmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
					if len(args) > 0 {
						explicitInvoked = append(explicitInvoked, args[0])
					}
					return []byte("00:03:93:f1:00:08  -45 dBm\n"), nil
				},
			},
		)
		emitRawTrafficMin(t, setNowExp, setConnsExp, cExp, dayT1, 8*60, "192.168.1.208", "12-courier.push.apple.com", 512, 1024)
		chk(t, slices.Equal(explicitInvoked, []string{"wlan0"}), "explicit WiFiInterfaces must only invoke sanitized valid iface", explicitInvoked)
	})

	t.Run("known_device_from_yesterday_history_after_tmp_restart_and_race_safety", func(t *testing.T) {
		t.Parallel()
		mockNL := rtnl.NewMockClient()
		c, setNow, setConns, histPath := newL2Col(t,
			"1890000000 00:03:93:f1:00:07 192.168.1.207 user-ios-reboot *\n",
			dayT1.Add(7*time.Hour),
			audit.CollectorOptions{RTNLClient: mockNL, L2PresenceInterval: time.Minute},
		)

		// 模拟重启后 /tmp/singctl-audit-state.json 为空，仅历史文件有昨日 user-ios-reboot 记录
		rawHist := []byte(`{"schemaVersion":1,"updatedUnix":1798670000,"days":{"2026-12-30":{"date":"2026-12-30","devices":{"mac:00:03:93:f1:00:07":{"ip":"192.168.1.207","mac":"00:03:93:f1:00:07","name":"user-ios-reboot","role":"mobile","fg":45,"hm":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,25,20],"lf":1410,"la":"抖音"}}}}}`)
		testkit.WriteFile0600(t, histPath, rawHist)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 今晨 07:30..08:18 仅靠 NUD_REACHABLE 感知在场（无任何 Clash 流量）
		mockNL.Neighbors[4] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("192.168.1.207"), MAC: "00:03:93:f1:00:07", State: 0x02},
		}
		setConns(nil)
		for _, m := range []int{7*60 + 30, 8 * 60, 8*60 + 18} {
			setNow(dayT1.Add(time.Duration(m) * time.Minute))
			chk(t, c.SampleActiveConnections(t.Context()), "morning L2 sample", m)
		}

		// 08:19 离家（邻居变为 NUD_STALE 0x04），13:53 查今日画像应精准显示 08:18 离家！
		mockNL.Neighbors[4] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("192.168.1.207"), MAC: "00:03:93:f1:00:07", State: 0x04},
		}
		setNow(dayT1.Add(13*time.Hour + 53*time.Minute))
		chk(t, c.SampleActiveConnections(t.Context()), "afternoon sample")

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.207", audit.ProfileRangeToday)
		chk(t, p.Circadian.AwayStatus == "away" && p.Circadian.LeaveHomeTime == "08:18",
			"yesterday-known device detected via morning L2 NUD_REACHABLE then departed at 08:18", p.Circadian)
		chk(t, p.Circadian.SleepStatus == "away_before_wake" && p.Circadian.SleepTime == "23:30" && p.Circadian.BedtimeApp == "抖音",
			"sleep must transition to away_before_wake after departure while preserving last night bedtime", p.Circadian)

		// 并发竞态安全校验
		raceN(6, func(g int) {
			for range 5 {
				if g%2 == 0 {
					_ = c.SampleActiveConnections(t.Context())
				} else {
					_ = c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.207", audit.ProfileRangeToday)
				}
			}
		})
	})

	t.Run("routed_side_router_gateway_only_neighbors_graceful_noop", func(t *testing.T) {
		t.Parallel()
		// 模拟跨网段旁路由：neigh 仅含上游主路由 192.168.1.1 (NUD_REACHABLE) 与 1 条 fe80:: STALE，无下游子网客户端 MAC
		mockNL := rtnl.NewMockClient()
		mockNL.Neighbors[4] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("192.168.1.1"), MAC: "aa:bb:cc:dd:ee:01", State: 0x02},
		}
		mockNL.Neighbors[6] = []rtnl.NeighborEntry{
			{IP: netip.MustParseAddr("fe80::1"), MAC: "aa:bb:cc:dd:ee:01", State: 0x04},
		}
		c, setNow, setConns, _ := newL2Col(t, "", dayT1.Add(8*time.Hour),
			audit.CollectorOptions{RTNLClient: mockNL, L2PresenceInterval: time.Minute},
		)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+18, "192.168.2.112", "12-courier.push.apple.com", 512, 1024)
		setConns(nil)
		setNow(dayT1.Add(13*time.Hour + 53*time.Minute))
		chk(t, c.SampleActiveConnections(t.Context()), "routed side router L2 tick")

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.2.112", audit.ProfileRangeToday)
		chk(t, p.Circadian.AwayStatus == "away" && p.Circadian.LeaveHomeTime == "08:18",
			"routed side router L2 probe must no-op cleanly without affecting downstream client away detection", p.Circadian)
		ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
		chk(t, !slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool { return d.DeviceIP == "192.168.1.1" }),
			"upstream gateway NUD_REACHABLE must not create phantom profile", ov.Devices)
	})
}
