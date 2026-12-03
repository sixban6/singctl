// 文件职责：回归测试设备角色推断、下级 NAT 路由误判防护、24h 滑动小时时间轴与无 MAC 样本日汇总保真。
package audit_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestInferDeviceRole_IOSTokensAndBoundaries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		want string
	}{
		{name: "user-ios.home", want: "mobile"},
		{name: "kid-ios", want: "mobile"},
		{name: "iOS", want: "mobile"},
		{name: "my_ios_phone", want: "mobile"},
		{name: "ios.local", want: "mobile"},
		{name: "iPadOS-Pro.home", want: "mobile"},
		{name: "user-ipod.home", want: "mobile"},
		{name: "iPhone-15", want: "mobile"},
		{name: "iPad-Air", want: "mobile"},
		{name: "helios.home", want: "unknown"},
		{name: "bios-node", want: "unknown"},
		{name: "kiosk-terminal", want: "unknown"},
		{name: "router-ios.home", want: "router"},
		{name: "openwrt.home", want: "router"},
		{name: "macbook-pro", want: "desktop"},
		{name: "", want: "unknown"},
	}
	for _, tc := range cases {
		if got := audit.InferDeviceRole(tc.name); got != tc.want {
			t.Errorf("InferDeviceRole(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestNatSubRouter_PersonalIOSWithMijiaAndFirebaseNotSuppressed(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day1 := time.Date(2026, 12, 2, 0, 0, 0, 0, tz)
	day2 := time.Date(2026, 12, 3, 0, 0, 0, 0, tz)

	// 场景 1：旁路由下的 iOS 设备（user-ios.home，无 MAC，且与 .147 合并），
	// 流量占比 >85%、流数 >=120，同时存在 Apple/iCloud + 米家 App + Google Firebase SDK，
	// 绝不能被误判为 NAT 下级路由，且作息侧写必须正常输出。
	t.Run("named_ios_side_router_with_mijia_and_firebase", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			HomeDomain: config.HomeDomainConfig{
				Suffix:  "home",
				Devices: []config.HomeDomainDevice{{Alias: "user-ios", IP: "192.168.1.146"}},
			},
		}
		c, _, setConns, setNow := newStitcherTestCollector(t, cfg, day1.Add(20*time.Hour))

		// Day 1 晚间活跃 21:00–22:20（抖音 + 微信），用于建立入睡基线
		emitProfileMinutes(t, setNow, setConns, c, day1, 21*60, 40, "192.168.1.146", "v1-dy.douyinvod.com", false, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, day1, 21*60+45, 35, "192.168.1.146", "szextshort.weixin.qq.com", false, 12*1024, 96*1024)

		// Day 2 早上 07:30–08:10 亮屏活跃，并附带 Apple/iCloud + 米家 App + Google Firebase SDK 大量连接（>120 条且占比 >85%）
		emitProfileMinutes(t, setNow, setConns, c, day2, 7*60+30, 40, "192.168.1.146", "v2-dy.douyinvod.com", false, 16*1024, 240*1024)
		ts := day2.Add(8*time.Hour + 15*time.Minute)
		conns := make([]mockConn, 0, 150)
		for i := range 90 {
			conns = append(conns, sMC(fmt.Sprintf("ios-apple-%d", i), "192.168.1.146", "203.0.113.10", fmt.Sprintf("p%d-push.apple.com", i), 2*1024, 12*1024, ts))
		}
		for i := range 25 {
			host := "api.mijia.tech"
			if i%3 == 1 {
				host = "home.mi.com"
			} else if i%3 == 2 {
				host = "xiaomishop.retail.mi.com"
			}
			conns = append(conns, sMC(fmt.Sprintf("ios-mijia-%d", i), "192.168.1.146", "203.0.113.11", fmt.Sprintf("s%d.%s", i, host), 2*1024, 8*1024, ts))
		}
		for i := range 20 {
			host := "firebaseappcheck.googleapis.com"
			if i%3 == 1 {
				host = "play.googleapis.com"
			} else if i%3 == 2 {
				host = "www.googleapis.com"
			}
			conns = append(conns, sMC(fmt.Sprintf("ios-g-%d", i), "192.168.1.146", "203.0.113.12", fmt.Sprintf("sdk%d.%s", i, host), 2*1024, 8*1024, ts))
		}
		// 仅 2 台其它设备，使 .146 满足 >=3 台设备与 >=85% 占比条件
		conns = append(conns, sMC("peer-a", "192.168.1.135", "203.0.113.20", "api.bilibili.com", 4*1024, 40*1024, ts))
		conns = append(conns, sMC("peer-b", "192.168.1.137", "203.0.113.21", "api.github.com", 4*1024, 40*1024, ts))
		setNow(ts)
		setConns(conns)
		chk(t, c.SampleActiveConnections(t.Context()), "sample ios side router burst")

		// 手动/自动关联历史漂移 IP .147，验证 2 IP 合并场景仍不被误判
		chk(t, c.MergeDeviceIdentities("192.168.1.146", "192.168.1.147") == nil, "merge drifted ip")

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h, audit.ProfileRange7d} {
			rep := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.146", rng)
			chk(t, rep.DeviceRole == "mobile", "user-ios.home role must be mobile", rng, rep.DeviceRole)
			chk(t, !rep.IsNatSubRouter, "user-ios.home must NOT be flagged as NAT sub-router", rng, rep.IsNatSubRouter)
			chk(t, rep.Circadian.SleepStatus != "not_applicable", "circadian sleep must not be suppressed", rng, rep.Circadian)
			chk(t, rep.Circadian.AwayStatus != "not_applicable", "circadian away must not be suppressed", rng, rep.Circadian)
			chk(t, rep.Circadian.WakeTime != "" && rep.Circadian.SleepTime != "", "wake/sleep time should be populated", rng, rep.Circadian)
		}
	})

	// 场景 2：无主机名、无 MAC（role=="unknown"）的纯 IP iPhone，
	// 同样跑 Apple/iCloud + 米家 App + Google Firebase SDK + 偶发 1 条 windows.com 网页链接，
	// 绝不能被误判为 NAT 下级路由。
	t.Run("unnamed_unknown_role_iphone_with_mijia_and_firebase", func(t *testing.T) {
		t.Parallel()
		c, _, setConns, setNow := newStitcherTestCollector(t, &config.Config{}, day2.Add(9*time.Hour))
		emitProfileMinutes(t, setNow, setConns, c, day2, 9*60, 20, "192.168.1.148", "v1-dy.douyinvod.com", false, 16*1024, 200*1024)

		ts := day2.Add(9*time.Hour + 25*time.Minute)
		conns := make([]mockConn, 0, 150)
		for i := range 85 {
			conns = append(conns, sMC(fmt.Sprintf("u-apple-%d", i), "192.168.1.148", "203.0.113.30", fmt.Sprintf("gw%d.icloud.com", i), 2*1024, 10*1024, ts))
		}
		for i := range 25 {
			host := "api.mijia.tech"
			if i%2 == 1 {
				host = "home.mi.com"
			}
			conns = append(conns, sMC(fmt.Sprintf("u-mijia-%d", i), "192.168.1.148", "203.0.113.31", fmt.Sprintf("m%d.%s", i, host), 2*1024, 8*1024, ts))
		}
		for i := range 20 {
			host := "firebaseappcheck.googleapis.com"
			if i%2 == 1 {
				host = "www.googleapis.com"
			}
			conns = append(conns, sMC(fmt.Sprintf("u-g-%d", i), "192.168.1.148", "203.0.113.32", fmt.Sprintf("f%d.%s", i, host), 2*1024, 8*1024, ts))
		}
		// 偶发 1 条外部网页链接不应触发多系统判定
		conns = append(conns, sMC("u-stray-win", "192.168.1.148", "203.0.113.33", "www.windows.com", 1024, 4*1024, ts))
		conns = append(conns, sMC("other-1", "192.168.1.149", "203.0.113.34", "api.bilibili.com", 4*1024, 40*1024, ts))
		conns = append(conns, sMC("other-2", "192.168.1.150", "203.0.113.35", "api.github.com", 4*1024, 40*1024, ts))
		setNow(ts)
		setConns(conns)
		chk(t, c.SampleActiveConnections(t.Context()), "sample unnamed iphone")

		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.148", audit.ProfileRange24h)
		chk(t, !rep.IsNatSubRouter, "unnamed iPhone with Mijia + Firebase must NOT be flagged as NAT sub-router", rep.IsNatSubRouter, rep.DeepPersona.DataQuality)
		chk(t, rep.Circadian.SleepStatus != "not_applicable", "unnamed iPhone circadian must not be suppressed", rep.Circadian)
	})

	// 场景 3：真正的多系统 NAT 下级路由（Apple + Windows + Android 系统级通道并发）必须继续精准检出。
	t.Run("genuine_multi_os_nat_subrouter_still_detected", func(t *testing.T) {
		t.Parallel()
		c, _, setConns, setNow := newStitcherTestCollector(t, &config.Config{}, day2.Add(10*time.Hour))
		ts := day2.Add(10*time.Hour + 5*time.Minute)
		conns := make([]mockConn, 0, 140)
		for i := range 126 {
			var host string
			switch i % 3 {
			case 0:
				host = fmt.Sprintf("init-%d.push.apple.com", i)
			case 1:
				host = fmt.Sprintf("v%d.events.data.microsoft.com", i)
			case 2:
				host = fmt.Sprintf("c%d.connectivitycheck.gstatic.com", i)
			}
			conns = append(conns, sMC(fmt.Sprintf("nat-%d", i), "192.168.1.210", "203.0.113.60", host, 4*1024, 40*1024, ts))
		}
		conns = append(conns, sMC("peer-1", "192.168.1.211", "203.0.113.61", "api.bilibili.com", 4*1024, 40*1024, ts))
		conns = append(conns, sMC("peer-2", "192.168.1.212", "203.0.113.62", "api.github.com", 4*1024, 40*1024, ts))
		setNow(ts)
		setConns(conns)
		chk(t, c.SampleActiveConnections(t.Context()), "sample genuine nat router")

		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.210", audit.ProfileRange24h)
		chk(t, rep.IsNatSubRouter && rep.DeepPersona.DataQuality == "multi_user", "genuine multi-OS NAT router must be detected", rep.IsNatSubRouter, rep.DeepPersona.DataQuality)
		chk(t, rep.Circadian.SleepStatus == "not_applicable", "genuine NAT router circadian should remain not_applicable", rep.Circadian)
	})
}

func TestProfileTimeline_24hRollingVsTodayAfterMidnight(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day1 := time.Date(2026, 12, 3, 0, 0, 0, 0, tz)
	day2 := time.Date(2026, 12, 4, 0, 0, 0, 0, tz)

	nowFn, setNow, _ := newTestClock(day1.Add(10 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 256<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte("1890000000 00:03:93:aa:bb:10 192.168.1.88 iPhone-Midnight *\n"))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// Day 1: 10:00–10:14 (15m), 15:00–15:14 (15m), 23:55–23:59 (5m)
	emitProfileMinutes(t, setNow, setConns, c, day1, 10*60, 15, "192.168.1.88", "www.youtube.com", true, 24*1024, 300*1024)
	emitProfileMinutes(t, setNow, setConns, c, day1, 15*60, 15, "192.168.1.88", "www.bilibili.com", false, 16*1024, 280*1024)
	emitProfileMinutes(t, setNow, setConns, c, day1, 23*60+55, 5, "192.168.1.88", "api.github.com", true, 16*1024, 80*1024)

	// 场景 A：刚过零点（Day 2 00:01 CST）尚无今日活动
	setNow(day2.Add(1 * time.Minute))

	// range=today 必须严格归零（仅限今日）
	pTodayIdle := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.88", audit.ProfileRangeToday)
	chk(t, pTodayIdle.TotalForegroundMinutes == 0, "today idle total fg must be 0", pTodayIdle.TotalForegroundMinutes)
	for h := range 24 {
		chk(t, pTodayIdle.HourlyTimeline[h].ForegroundMinutes == 0 && pTodayIdle.HourlyTimeline[h].Bytes == 0, "today idle hour must be 0", h, pTodayIdle.HourlyTimeline[h])
	}

	// range=24h 必须展示完整近 24 小时滚动窗口（与 totalForegroundMinutes 一致）
	p24Idle := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.88", audit.ProfileRange24h)
	chk(t, p24Idle.TotalForegroundMinutes == 35, "24h idle total fg must be 35", p24Idle.TotalForegroundMinutes)
	chk(t, p24Idle.HourlyTimeline[10].ForegroundMinutes == 15 && p24Idle.HourlyTimeline[10].Bytes > 0, "24h rolling hour 10 preserved after midnight", p24Idle.HourlyTimeline[10])
	chk(t, p24Idle.HourlyTimeline[15].ForegroundMinutes == 15 && p24Idle.HourlyTimeline[15].Bytes > 0, "24h rolling hour 15 preserved after midnight", p24Idle.HourlyTimeline[15])
	chk(t, p24Idle.HourlyTimeline[23].ForegroundMinutes == 5 && p24Idle.HourlyTimeline[23].Bytes > 0, "24h rolling hour 23 preserved after midnight", p24Idle.HourlyTimeline[23])
	chk(t, p24Idle.HourlyTimeline[0].ForegroundMinutes == 0, "24h rolling hour 0 is 0 before activity", p24Idle.HourlyTimeline[0])
	sum24Idle := 0
	for _, h := range p24Idle.HourlyTimeline {
		sum24Idle += h.ForegroundMinutes
	}
	chk(t, sum24Idle == p24Idle.TotalForegroundMinutes, "24h hourly timeline sum must equal totalForegroundMinutes", sum24Idle, p24Idle.TotalForegroundMinutes)

	// overview?range=24h 的 HourlyMatrix 也必须包含近 24 小时完整分布
	ov24Idle := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, len(ov24Idle.HourlyMatrix) == 1 && ov24Idle.HourlyMatrix[0].TotalMins == 35, "overview 24h matrix totalMins", ov24Idle.HourlyMatrix)
	chk(t, ov24Idle.HourlyMatrix[0].Hours[10] == 15 && ov24Idle.HourlyMatrix[0].Hours[15] == 15 && ov24Idle.HourlyMatrix[0].Hours[23] == 5, "overview 24h matrix preserves yesterday rolling hours", ov24Idle.HourlyMatrix[0].Hours)

	// 场景 B：Day 2 00:00–00:03 产生 4 分钟新活动，00:05 查看
	emitProfileMinutes(t, setNow, setConns, c, day2, 0, 4, "192.168.1.88", "api.github.com", true, 16*1024, 96*1024)
	setNow(day2.Add(5 * time.Minute))

	pTodayNew := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.88", audit.ProfileRangeToday)
	chk(t, pTodayNew.HourlyTimeline[0].ForegroundMinutes == 4 && pTodayNew.HourlyTimeline[0].Bytes > 0, "today hour 0 active", pTodayNew.HourlyTimeline[0])
	for h := 1; h < 24; h++ {
		chk(t, pTodayNew.HourlyTimeline[h].ForegroundMinutes == 0 && pTodayNew.HourlyTimeline[h].Bytes == 0, "today future hours remain zero", h, pTodayNew.HourlyTimeline[h])
	}

	p24New := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.88", audit.ProfileRange24h)
	chk(t, p24New.TotalForegroundMinutes == 39, "24h total fg == 39", p24New.TotalForegroundMinutes)
	chk(t, p24New.HourlyTimeline[0].ForegroundMinutes == 4 && p24New.HourlyTimeline[0].Bytes > 0, "24h hour 0 active", p24New.HourlyTimeline[0])
	chk(t, p24New.HourlyTimeline[10].ForegroundMinutes == 15 && p24New.HourlyTimeline[15].ForegroundMinutes == 15 && p24New.HourlyTimeline[23].ForegroundMinutes == 5, "24h rolling yesterday hours intact", p24New.HourlyTimeline)

	ov24New := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, len(ov24New.HourlyMatrix) == 1 && ov24New.HourlyMatrix[0].TotalMins == 39, "overview 24h new totalMins", ov24New.HourlyMatrix)
	chk(t, ov24New.HourlyMatrix[0].Hours[0] == 4 && ov24New.HourlyMatrix[0].Hours[10] == 15 && ov24New.HourlyMatrix[0].Hours[15] == 15 && ov24New.HourlyMatrix[0].Hours[23] == 5, "overview 24h matrix has both today and rolling yesterday hours", ov24New.HourlyMatrix[0].Hours)

	ovTodayNew := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	chk(t, len(ovTodayNew.HourlyMatrix) == 1 && ovTodayNew.HourlyMatrix[0].Hours[0] == 4 && ovTodayNew.HourlyMatrix[0].Hours[10] == 0, "overview today remains today-only", ovTodayNew.HourlyMatrix)
}

func TestDeviceProfileTracker_MacLessSamplePreservesCanonicalKeyAndDailyRollup(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, tz)

	nowFn, setNow, _ := newTestClock(day.Add(10 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 256<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	noARP := filepath.Join(dir, "no-arp")
	noHosts := filepath.Join(dir, "no-hosts")
	testkit.WriteFile0600(t, leasePath, []byte("1890000000 00:03:93:aa:bb:77 192.168.1.77 user-ios *\n"))
	c.SetLeaseFilesForTest([]string{leasePath}, noARP, noHosts)

	// 阶段 1：带 MAC 采样 10:00–10:04（5 分钟）
	emitProfileMinutes(t, setNow, setConns, c, day, 10*60, 5, "192.168.1.77", "www.bilibili.com", false, 16*1024, 280*1024)

	// 阶段 2：模拟旁路由 ARP 过期 / 无 DHCP 租约（样本缺失 MAC），采样 14:00–14:14（15 分钟）
	testkit.WriteFile0600(t, leasePath, []byte(""))
	emitProfileMinutes(t, setNow, setConns, c, day, 14*60, 15, "192.168.1.77", "www.youtube.com", true, 24*1024, 300*1024)

	setNow(day.Add(15 * time.Hour))

	// 验证 7d 日汇总完整保留阶段 1 + 阶段 2 共 20 分钟前景时长、小时分布与首末次亮屏，未因 key 降级静默丢弃
	p7d := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.77", audit.ProfileRange7d)
	chk(t, strings.EqualFold(p7d.DeviceMAC, "00:03:93:aa:bb:77"), "MAC identity must be preserved after MAC-less samples", p7d.DeviceMAC)
	chk(t, p7d.TotalForegroundMinutes == 20, "7d daily rollup must retain all 20 foreground minutes (5 + 15)", p7d.TotalForegroundMinutes)
	chk(t, p7d.HourlyTimeline[10].ForegroundMinutes == 5 && p7d.HourlyTimeline[14].ForegroundMinutes == 15, "7d hourly active mins must retain MAC-less phase", p7d.HourlyTimeline[10], p7d.HourlyTimeline[14])
	chk(t, p7d.Circadian.WakeTime == "10:00" && p7d.Circadian.SleepTime >= "14:14", "daily rollup first/last fg bounds must include MAC-less samples", p7d.Circadian)

	// 再次重复读取与 24h / today 一致性检查
	p24 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.77", audit.ProfileRange24h)
	chk(t, p24.TotalForegroundMinutes == 20 && strings.EqualFold(p24.DeviceMAC, "00:03:93:aa:bb:77"), "24h profile matches 7d rollup", p24.TotalForegroundMinutes, p24.DeviceMAC)

	// 推进到次日（无实时今日数据兜底），验证历史日汇总里 FgMins / HourlyActiveMins 真正落盘保留 20 分钟
	setNow(day.Add(34 * time.Hour))
	pNextDay7d := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.77", audit.ProfileRange7d)
	chk(t, pNextDay7d.TotalForegroundMinutes == 20, "next-day 7d rollup must persist all 20 minutes without live fallback", pNextDay7d.TotalForegroundMinutes)
	chk(t, pNextDay7d.HourlyTimeline[10].ForegroundMinutes == 5 && pNextDay7d.HourlyTimeline[14].ForegroundMinutes == 15, "next-day 7d hourly rollup must preserve both MAC and MAC-less phases", pNextDay7d.HourlyTimeline[10], pNextDay7d.HourlyTimeline[14])

	// 阶段 3：验证“先无 MAC 建档，后补齐 MAC”升级迁移同样不丢分钟
	setNow(day.Add(35 * time.Hour))
	emitProfileMinutes(t, setNow, setConns, c, day.Add(24*time.Hour), 11*60, 6, "192.168.1.78", "www.bilibili.com", false, 16*1024, 280*1024)
	testkit.WriteFile0600(t, leasePath, []byte("1890000000 00:03:93:aa:bb:78 192.168.1.78 pad-ios *\n"))
	emitProfileMinutes(t, setNow, setConns, c, day.Add(24*time.Hour), 12*60, 8, "192.168.1.78", "www.youtube.com", true, 24*1024, 300*1024)
	setNow(day.Add(37 * time.Hour))
	pUpgrade := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.78", audit.ProfileRange7d)
	chk(t, pUpgrade.TotalForegroundMinutes == 14 && strings.EqualFold(pUpgrade.DeviceMAC, "00:03:93:aa:bb:78"), "MAC-less to MAC upgrade must retain all 14 minutes", pUpgrade.TotalForegroundMinutes, pUpgrade.DeviceMAC)
}
