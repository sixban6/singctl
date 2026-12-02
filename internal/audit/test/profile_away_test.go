// 文件职责：覆盖离家时间（leaveHomeTime）与回家时间（returnHomeTime）推算引擎：实时 1 分钟对齐、后台心跳在线感知、外出中/全天在家/样本不足/常驻不适用状态、睡眠防误判、旧历史 oq=="" 兼容、集群漂移按位或及 7d 中位数。
package audit_test

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func emitRawTrafficMin(t *testing.T, setNow func(time.Time), setConns func([]mockConn), c *audit.Collector, base time.Time, minOfDay int, ip, host string, up, dn int64) {
	t.Helper()
	ts := base.Add(time.Duration(minOfDay)*time.Minute + 12*time.Second)
	mc := sMC(fmt.Sprintf("raw-%s-%d-%s", ip, minOfDay, host), ip, "203.0.113.60", host, up, dn, ts)
	setNow(ts)
	setConns([]mockConn{mc})
	chk(t, c.SampleActiveConnections(t.Context()), "sample raw traffic", ip, host, minOfDay)
}

func makeOQMask(activeSlots ...int) string {
	var nibbles [24]uint8
	for _, s := range activeSlots {
		if s >= 0 && s < 96 {
			nibbles[s/4] |= 1 << uint(s%4)
		}
	}
	const hexChars = "0123456789abcdef"
	var out [24]byte
	for i, n := range nibbles {
		out[i] = hexChars[n&0xf]
	}
	return string(out[:])
}

func TestProfileAway_LeaveAndReturnHomeDetection(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayT := time.Date(2026, 11, 29, 0, 0, 0, 0, tz)
	dayT1 := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)

	newCol := func(t *testing.T, leases string, initNow time.Time) (*audit.Collector, func(time.Time), func([]mockConn), string) {
		t.Helper()
		nowFn, setNow, _ := newTestClock(initNow)
		srv, setConns, _ := newMockClashServer(t, "")
		c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
		histPath := filepath.Join(dir, "hist.json")
		c.SetProfileHistoryPathForTest(histPath, 256<<10)
		c.SetNowFuncForTest(nowFn)
		leasePath := filepath.Join(dir, "dhcp.leases")
		testkit.WriteFile0600(t, leasePath, []byte(leases))
		c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
		return c, setNow, setConns, histPath
	}

	t.Run("returned_trip_1min_snap_including_infra_keepalive_and_oq_persist", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t, "1890000000 00:03:93:cc:01:01 192.168.1.121 iPhone-Commuter *\n", dayT1.Add(7*time.Hour))
		// 07:10..07:20 前台刷微信
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+10, 10, "192.168.1.121", "wx.qq.com", false, 12*1024, 60*1024)
		// 08:25 息屏后台 Apple Push 心跳（仅 1KB，不通过前台门控，但必须记录在在线掩码与 1m 在线位图中！）
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+25, "192.168.1.121", "12-courier.push.apple.com", 512, 1024)

		// 08:26..18:41 离家零流量；18:42 回家自动连 Wi-Fi 发出后台心跳（1KB）
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 18*60+42, "192.168.1.121", "12-courier.push.apple.com", 512, 1024)
		// 19:00..19:10 在家刷 B 站
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 19*60, 10, "192.168.1.121", "www.bilibili.com", false, 16*1024, 240*1024)
		setNow(dayT1.Add(20 * time.Hour))

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h} {
			p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.121", rng)
			chk(t, p.Circadian.AwayStatus == "returned", rng, "expected returned", p.Circadian)
			chk(t, p.Circadian.LeaveHomeTime == "08:25" && p.Circadian.ReturnHomeTime == "18:42", rng, "exact 1m snap leave/return", p.Circadian)
			chk(t, math.Abs(p.Circadian.AwayHours-10.3) <= 0.1, rng, "08:25->18:42 = 10.3h", p.Circadian)
		}

		// 验证 oq (24-char hex) 落盘且权限 0600
		c.FlushProfileHistory()
		raw, err := os.ReadFile(histPath)
		chk(t, err == nil && strings.Contains(string(raw), `"oq":"`), "oq persisted in hist.json", err)
		testkit.AssertPerm0600(t, histPath)
	})

	t.Run("currently_away_and_brief_errand_ignored_and_at_home_and_early_insufficient", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 00:03:93:cc:01:02 192.168.1.122 iPhone-AwayNow *\n"+
				"1890000000 00:03:93:cc:01:03 192.168.1.123 iPhone-BriefErrand *\n"+
				"1890000000 00:03:93:cc:01:04 192.168.1.124 iPhone-AtHome *\n",
			dayT1.Add(7*time.Hour),
		)

		// 1) iPhone-AwayNow: 07:30..08:30 在家，之后无流量；07:45 查应为 insufficient，13:00 查应为 away (08:30, 4.5h)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+30, 10, "192.168.1.122", "wx.qq.com", false, 12*1024, 60*1024)
		setNow(dayT1.Add(7*time.Hour + 45*time.Minute))
		pEarly := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.122", audit.ProfileRangeToday)
		chk(t, pEarly.Circadian.AwayStatus == "insufficient", "07:45 before departure must be insufficient", pEarly.Circadian)

		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+30, "192.168.1.122", "12-courier.push.apple.com", 512, 1024)

		// 2) iPhone-BriefErrand: 08:30 外出买菜 30m (<2h)，09:00 回到家继续在线 -> 不应计为外出，应为 at_home
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+30, "192.168.1.123", "12-courier.push.apple.com", 512, 1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 9*60, "192.168.1.123", "12-courier.push.apple.com", 512, 1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 10*60+30, "192.168.1.123", "12-courier.push.apple.com", 512, 1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 12*60, "192.168.1.123", "12-courier.push.apple.com", 512, 1024)

		// 3) iPhone-AtHome: 每小时有息屏后台心跳（07..12 每小时 1 次 1KB），即使无前台活跃也必须识别为 at_home
		for h := 7; h <= 12; h++ {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, h*60+15, "192.168.1.124", "12-courier.push.apple.com", 512, 1024)
		}

		// 13:00 同步一次空连接使 LiveNow 清空，验证当前外出中
		setNow(dayT1.Add(13 * time.Hour))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live conns")

		pAway := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.122", audit.ProfileRangeToday)
		chk(t, pAway.Circadian.AwayStatus == "away" && pAway.Circadian.LeaveHomeTime == "08:30" && pAway.Circadian.ReturnHomeTime == "", "currently away at 13:00", pAway.Circadian)
		chk(t, math.Abs(pAway.Circadian.AwayHours-4.5) <= 0.1, "08:30->13:00 = 4.5h", pAway.Circadian)

		pBrief := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.123", audit.ProfileRangeToday)
		chk(t, pBrief.Circadian.AwayStatus == "at_home" && pBrief.Circadian.LeaveHomeTime == "" && pBrief.Circadian.AwayHours == 0, "30m errand must be ignored -> at_home", pBrief.Circadian)

		pHome := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.124", audit.ProfileRangeToday)
		chk(t, pHome.Circadian.AwayStatus == "at_home" && pHome.Circadian.LeaveHomeTime == "", "hourly background keepalive keeps phone at_home", pHome.Circadian)
	})

	t.Run("overnight_sleep_and_late_bedtime_never_mistaken_for_leaving_home", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 00:03:93:cc:01:05 192.168.1.125 iPhone-SleepSafe *\n"+
				"1890000000 00:03:93:cc:01:06 192.168.1.126 iPhone-SleepIn *\n",
			dayT.Add(22*time.Hour),
		)

		// 1) SleepSafe: 昨夜 23:20..23:30 活跃，23:30..07:30 睡觉（8.0h），白天每小时都在家，21:30 睡前停机后到 23:50 无流量 -> 绝不能误判离家！
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60+20, 10, "192.168.1.125", "www.youtube.com", true, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+30, 10, "192.168.1.125", "wx.qq.com", false, 12*1024, 60*1024)
		for h := 9; h <= 21; h++ {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, h*60+20, "192.168.1.125", "12-courier.push.apple.com", 512, 1024)
		}

		// 2) SleepIn: 昨夜 23:30 入睡，睡到次日 10:30 才醒（期间 06:15 有一次息屏推送），醒后全天在家至 21:10 -> startSlot=max(24, wakeSlot=42) 保护 06:15..10:30 不被误判外出！
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60+15, 15, "192.168.1.126", "www.bilibili.com", false, 16*1024, 240*1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 6*60+15, "192.168.1.126", "12-courier.push.apple.com", 512, 1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 10*60+30, 15, "192.168.1.126", "wx.qq.com", false, 12*1024, 60*1024)
		for h := 12; h <= 21; h++ {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, h*60+10, "192.168.1.126", "12-courier.push.apple.com", 512, 1024)
		}

		setNow(dayT1.Add(23*time.Hour + 50*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live")

		p1 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.125", audit.ProfileRangeToday)
		chk(t, p1.Circadian.SleepStatus == "completed" && p1.Circadian.WakeTime == "07:30", "sleep detected", p1.Circadian)
		chk(t, p1.Circadian.AwayStatus == "at_home" && p1.Circadian.LeaveHomeTime == "", "sleep & post-21:00 bedtime must NOT trigger away", p1.Circadian)

		p2 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.126", audit.ProfileRangeToday)
		chk(t, p2.Circadian.SleepStatus == "completed" && p2.Circadian.WakeTime == "10:30", "late wake detected", p2.Circadian)
		chk(t, p2.Circadian.AwayStatus == "at_home" && p2.Circadian.LeaveHomeTime == "", "06:15 keepalive during sleep must NOT trigger fake outing before 10:30 wake", p2.Circadian)
	})

	t.Run("non_portable_stationary_devices_not_applicable", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 aa:bb:cc:cc:01:07 192.168.1.127 Downstairs-Router *\n"+
				"1890000000 28:6c:07:cc:01:08 192.168.1.128 Mi-AirPurifier *\n"+
				"1890000000 00:03:93:cc:01:09 192.168.1.129 Home-Desktop-PC *\n"+
				"1890000000 00:11:32:cc:01:0a 192.168.1.130 Synology-NAS *\n",
			dayT1.Add(8*time.Hour),
		)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 8*60, 10, "192.168.1.127", "www.bilibili.com", false, 16*1024, 200*1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+5, "192.168.1.128", "api.io.mi.com", 512, 1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 8*60+10, 10, "192.168.1.129", "api.github.com", true, 16*1024, 120*1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+15, "192.168.1.130", "checkip.synology.com", 512, 1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 18*60, 10, "192.168.1.129", "api.github.com", true, 16*1024, 120*1024)
		setNow(dayT1.Add(20 * time.Hour))

		for _, ip := range []string{"192.168.1.127", "192.168.1.128", "192.168.1.129", "192.168.1.130"} {
			p := c.BuildDeviceProfile(t.Context(), &config.Config{}, ip, audit.ProfileRangeToday)
			chk(t, p.Circadian.AwayStatus == "not_applicable" && p.Circadian.LeaveHomeTime == "" && p.Circadian.AwayHours == 0, "stationary device must be not_applicable", ip, p.Circadian)
		}
	})

	t.Run("legacy_history_without_oq_fallback_and_7d_median_and_cluster_or", func(t *testing.T) {
		t.Parallel()
		base := time.Date(2026, 11, 25, 0, 0, 0, 0, tz)
		now := time.Date(2026, 11, 30, 20, 0, 0, 0, tz)
		c, setNow, _, histPath := newCol(t,
			"1890000000 00:03:93:cc:01:0b 192.168.1.131 Legacy-Phone *\n"+
				"1890000000 00:03:93:cc:01:0c 192.168.1.132 iPhone-7dMedian *\n"+
				"1890000000 02:aa:bb:cc:01:0d 192.168.1.133 iPhone-DriftA *\n"+
				"1890000000 02:aa:bb:cc:01:0e 192.168.1.134 iPhone-DriftB *\n",
			now,
		)

		// 1) Legacy-Phone (无 oq，仅 HourlyKB): 今天 08:xx 有流量，09..17 为 0，18:xx 有流量 -> returned 09:00 -> 18:00 = 9.0h
		// 2) iPhone-7dMedian (3 天外出 + 1 天在家):
		//    D1: 08:00 (slot 31 last present) -> 18:00 (slot 72 first present) = 10.0h
		//    D2: 08:30 (slot 33 last present) -> 19:00 (slot 76 first present) = 10.5h
		//    D3: 09:00 (slot 35 last present) -> 18:30 (slot 74 first present) = 9.5h
		//    D4: 全天在家 (slots 28..84 连续在线)
		//    7d 期望: AwayStatus="returned", AwaySampleDays=3, LeaveHomeTime="08:30", ReturnHomeTime="18:30", AwayHours=10.0
		// 3) iPhone-DriftA + DriftB: 今天 DriftA 在线 07:00..08:29 (slots 28..33), DriftB 在线 18:30..20:00 (slots 74..80) -> 合并按位或后 08:30 -> 18:30 = 10.0h
		rangeSlots := func(lo, hi int) []int {
			out := make([]int, 0, hi-lo+1)
			for i := lo; i <= hi; i++ {
				out = append(out, i)
			}
			return out
		}
		seedDays := map[string]any{
			base.AddDate(0, 0, 1).Format("2006-01-02"): map[string]any{
				"date": "2026-11-26",
				"devices": map[string]any{
					"mac:00:03:93:cc:01:0c": map[string]any{
						"ip": "192.168.1.132", "mac": "00:03:93:cc:01:0c", "name": "iPhone-7dMedian", "role": "mobile",
						"fg": 60, "oq": makeOQMask(append(rangeSlots(28, 31), rangeSlots(72, 84)...)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 20},
					},
				},
			},
			base.AddDate(0, 0, 2).Format("2006-01-02"): map[string]any{
				"date": "2026-11-27",
				"devices": map[string]any{
					"mac:00:03:93:cc:01:0c": map[string]any{
						"ip": "192.168.1.132", "mac": "00:03:93:cc:01:0c", "name": "iPhone-7dMedian", "role": "mobile",
						"fg": 60, "oq": makeOQMask(append(rangeSlots(28, 33), rangeSlots(76, 84)...)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 15, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 30},
					},
				},
			},
			base.AddDate(0, 0, 3).Format("2006-01-02"): map[string]any{
				"date": "2026-11-28",
				"devices": map[string]any{
					"mac:00:03:93:cc:01:0c": map[string]any{
						"ip": "192.168.1.132", "mac": "00:03:93:cc:01:0c", "name": "iPhone-7dMedian", "role": "mobile",
						"fg": 60, "oq": makeOQMask(append(rangeSlots(28, 35), rangeSlots(74, 84)...)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 15, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 15},
					},
				},
			},
			base.AddDate(0, 0, 4).Format("2006-01-02"): map[string]any{
				"date": "2026-11-29",
				"devices": map[string]any{
					"mac:00:03:93:cc:01:0c": map[string]any{
						"ip": "192.168.1.132", "mac": "00:03:93:cc:01:0c", "name": "iPhone-7dMedian", "role": "mobile",
						"fg": 90, "oq": makeOQMask(rangeSlots(28, 84)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 10, 10, 10, 10, 10, 10, 10, 10, 10},
					},
				},
			},
			"2026-11-30": map[string]any{
				"date": "2026-11-30",
				"devices": map[string]any{
					"mac:00:03:93:cc:01:0b": map[string]any{
						"ip": "192.168.1.131", "mac": "00:03:93:cc:01:0b", "name": "Legacy-Phone", "role": "mobile",
						"fg": 30,
						"hk": [24]int{0, 0, 0, 0, 0, 0, 0, 200, 500, 0, 0, 0, 0, 0, 0, 0, 0, 0, 400, 300},
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 10, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 5},
					},
					"mac:02:aa:bb:cc:01:0d": map[string]any{
						"ip": "192.168.1.133", "mac": "02:aa:bb:cc:01:0d", "name": "iPhone-DriftA", "role": "mobile",
						"fg": 20, "oq": makeOQMask(rangeSlots(28, 33)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 10, 10},
					},
					"mac:02:aa:bb:cc:01:0e": map[string]any{
						"ip": "192.168.1.134", "mac": "02:aa:bb:cc:01:0e", "name": "iPhone-DriftB", "role": "mobile",
						"fg": 20, "oq": makeOQMask(rangeSlots(74, 80)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 10},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)
		setNow(now)

		pLeg := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.131", audit.ProfileRangeToday)
		chk(t, pLeg.Circadian.AwayStatus == "returned" && pLeg.Circadian.LeaveHomeTime == "09:00" && pLeg.Circadian.ReturnHomeTime == "18:00", "legacy oq=='' fallback", pLeg.Circadian)
		chk(t, math.Abs(pLeg.Circadian.AwayHours-9.0) <= 0.1, "legacy 09:00->18:00 = 9.0h", pLeg.Circadian)

		p7d := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.132", audit.ProfileRange7d)
		chk(t, p7d.Circadian.AwayStatus == "returned" && p7d.Circadian.AwaySampleDays == 3, "7d 3 outing days", p7d.Circadian)
		chk(t, p7d.Circadian.LeaveHomeTime == "08:30" && p7d.Circadian.ReturnHomeTime == "18:30", "7d median leave/return", p7d.Circadian)
		chk(t, math.Abs(p7d.Circadian.AwayHours-10.0) <= 0.1, "7d mean awayHours = 10.0h", p7d.Circadian)

		// 集群合并按位或 oq
		chk(t, c.MergeDeviceIdentities("192.168.1.134", "192.168.1.133") == nil, "merge drifted IPs")
		pMerge := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.134", audit.ProfileRangeToday)
		chk(t, pMerge.Circadian.AwayStatus == "returned" && pMerge.Circadian.LeaveHomeTime == "08:30" && pMerge.Circadian.ReturnHomeTime == "18:30", "cluster bitwise-OR oq", pMerge.Circadian)
		chk(t, math.Abs(pMerge.Circadian.AwayHours-10.0) <= 0.1, "cluster 08:30->18:30 = 10.0h", pMerge.Circadian)

		// 并发竞态验证
		raceN(6, func(g int) {
			for i := range 5 {
				rng := audit.ProfileRangeToday
				if (g+i)%2 == 1 {
					rng = audit.ProfileRange7d
				}
				rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.132", rng)
				if rep == nil {
					t.Errorf("nil profile in race")
				}
			}
		})
	})
}
