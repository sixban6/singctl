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

	t.Run("zombie_zero_bps_livenow_and_pure_downlink_push_never_veto_away", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 00:03:93:cc:02:01 192.168.1.141 user-ios-zombie *\n"+
				"1890000000 00:03:93:cc:02:02 192.168.1.142 iPhone-ActiveLive *\n",
			dayT1.Add(7*time.Hour),
		)

		// 08:18 user-ios-zombie 建立两条长连接（APNs + 微信），随后离家
		tLeave := dayT1.Add(8*time.Hour + 18*time.Minute)
		apnsConn := sMC("apns-zombie", "192.168.1.141", "203.0.113.61", "12-courier.push.apple.com", 512, 1024, tLeave)
		wxConn := sMC("wx-zombie", "192.168.1.141", "203.0.113.62", "short.weixin.qq.com", 1024, 2048, tLeave)
		setNow(tLeave)
		setConns([]mockConn{apnsConn, wxConn})
		chk(t, c.SampleActiveConnections(t.Context()), "sample at 08:18")

		// 离家后 10:15、11:30 远端服务器向半开 wx-zombie 推送纯下行字节（!IsNewConn && DeltaUp == 0 && DeltaDown > 0），
		// 绝不可将离家手机误标为在线！
		for _, m := range []int{10*60 + 15, 11*60 + 30} {
			wxConn.Download += 2048
			setNow(dayT1.Add(time.Duration(m) * time.Minute))
			setConns([]mockConn{apnsConn, wxConn})
			chk(t, c.SampleActiveConnections(t.Context()), "pure downlink push on half-open conn", m)
		}

		// 13:52 与 13:53 连续采样：两条半开连接仍在 Clash /connections 中但速率为 0 B/s；
		// 对照组 iPhone-ActiveLive 在 08:18 建连，13:52->13:53 有真实活跃上行/下行流量 (>0 B/s)
		tLiveStart := dayT1.Add(8*time.Hour + 18*time.Minute)
		activeConn := sMC("active-live", "192.168.1.142", "203.0.113.63", "wx.qq.com", 1024, 2048, tLiveStart)
		setNow(dayT1.Add(13*time.Hour + 52*time.Minute))
		setConns([]mockConn{apnsConn, wxConn, activeConn})
		chk(t, c.SampleActiveConnections(t.Context()), "sample at 13:52")

		activeConn.Upload += 4096
		activeConn.Download += 8192
		setNow(dayT1.Add(13*time.Hour + 53*time.Minute))
		setConns([]mockConn{apnsConn, wxConn, activeConn})
		chk(t, c.SampleActiveConnections(t.Context()), "sample at 13:53")

		pZombie := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.141", audit.ProfileRangeToday)
		chk(t, len(pZombie.LiveNow) > 0, "zombie connections still listed in LiveNow at 0 B/s", pZombie.LiveNow)
		chk(t, pZombie.Circadian.AwayStatus == "away" && pZombie.Circadian.LeaveHomeTime == "08:18",
			"0 B/s zombie LiveNow and pure-downlink push must NOT veto away or shift leaveHomeTime", pZombie.Circadian)
		chk(t, math.Abs(pZombie.Circadian.AwayHours-5.6) <= 0.1, "08:18->13:53 = 5.6h", pZombie.Circadian)

		// 全屋在场面板在 today 与 7d 下同样必须将 0 B/s 僵尸连接设备识别为 away
		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange7d} {
			ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, rng)
			chk(t, ov.Presence != nil && ov.Presence.AwayCount == 1, rng, "house presence must mark zombie-only device away", ov.Presence)
		}

		// 对照组有真实 >0 B/s 速率，必须保持 at_home
		pActive := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.142", audit.ProfileRangeToday)
		chk(t, pActive.Circadian.AwayStatus == "at_home", "real >0 B/s active LiveNow keeps device at_home", pActive.Circadian)
	})

	t.Run("early_departure_overnight_fallback_wake_slot_and_sleep_away_coupling", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 00:03:93:cc:02:03 192.168.1.143 user-ios-overnight *\n"+
				"1890000000 00:03:93:cc:02:04 192.168.1.144 user-ios-bedonly *\n"+
				"1890000000 00:03:93:cc:02:05 192.168.1.145 user-ios-lunchret *\n"+
				"1890000000 00:03:93:cc:02:06 192.168.1.146 user-ios-bgret *\n",
			dayT.Add(22*time.Hour),
		)

		// 昨夜 23:15..23:29 四台设备均刷抖音 -> 入睡 23:30 (BedtimeApp = 抖音)
		for _, ip := range []string{"192.168.1.143", "192.168.1.144", "192.168.1.145", "192.168.1.146"} {
			emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60+15, 15, ip, "www.douyin.com", false, 16*1024, 240*1024)
		}

		// 1) user-ios-overnight: 凌晨 05:30 有过后台心跳，06:00 后零流量离家
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 5*60+30, "192.168.1.143", "12-courier.push.apple.com", 512, 1024)

		// 2) user-ios-bedonly: 昨夜 23:30 入睡，今日 00:00..13:53 零流量

		// 3) user-ios-lunchret: 今晨 07:30、08:00、08:18 在家后台保活（无前台亮屏），08:18 离家，12:30 回家刷微信
		for _, m := range []int{7*60 + 30, 8 * 60, 8*60 + 18} {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, m, "192.168.1.145", "12-courier.push.apple.com", 512, 1024)
		}

		// 4) user-ios-bgret: 今晨 07:30、08:18 在家后台保活，08:18 离家，11:30 回家仅触发后台保活（无前台亮屏）
		for _, m := range []int{7*60 + 30, 8*60 + 18} {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, m, "192.168.1.146", "12-courier.push.apple.com", 512, 1024)
		}

		// 先检查 08:30（<10:00 正常睡眠窗口）：user-ios-overnight 与 user-ios-bedonly 绝不可误报 away，仍为 sleep pending！
		setNow(dayT1.Add(8*time.Hour + 30*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live at 08:30")
		for _, ip := range []string{"192.168.1.143", "192.168.1.144"} {
			pSleep := c.BuildDeviceProfile(t.Context(), &config.Config{}, ip, audit.ProfileRangeToday)
			chk(t, pSleep.Circadian.AwayStatus == "insufficient" && pSleep.Circadian.SleepStatus == "pending",
				"before 10:00 sleeping device must NOT be flagged away", ip, pSleep.Circadian)
		}

		// 11:30 user-ios-bgret 回家（仅后台心跳）；12:30..12:44 user-ios-lunchret 回家刷微信（产生 wakeSlot = 50!）
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 11*60+30, "192.168.1.146", "12-courier.push.apple.com", 512, 1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 12*60+30, 15, "192.168.1.145", "wx.qq.com", false, 12*1024, 60*1024)

		// 13:53 核验全部四台设备
		setNow(dayT1.Add(13*time.Hour + 53*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live at 13:53")

		// A) user-ios-overnight: 识别为 away (05:30)，SleepStatus 转为 away_before_wake，同时保留昨夜 SleepTime=23:30 / BedtimeApp=抖音
		pOver := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.143", audit.ProfileRangeToday)
		chk(t, pOver.Circadian.AwayStatus == "away" && pOver.Circadian.LeaveHomeTime == "05:30" && pOver.Circadian.AwayHours > 0,
			"overnight presence + silent past 10:00 -> away at last observed minute 05:30", pOver.Circadian)
		chk(t, pOver.Circadian.SleepStatus == "away_before_wake" && pOver.Circadian.SleepTime == "23:30" && pOver.Circadian.BedtimeApp == "抖音",
			"departed user must transition to away_before_wake while preserving last night bedtime", pOver.Circadian)

		// B) user-ios-bedonly: 昨夜有入睡记录 + 今日零流量（含 00:00..05:59 为空）-> away 且不伪造虚假离家时刻，SleepStatus=away_before_wake
		pBed := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.144", audit.ProfileRangeToday)
		chk(t, pBed.Circadian.AwayStatus == "away" && pBed.Circadian.LeaveHomeTime == "" && pBed.Circadian.AwayHours == 0,
			"last-night bedtime + zero today bits past 10:00 -> away without fake leaveHomeTime", pBed.Circadian)
		chk(t, pBed.Circadian.SleepStatus == "away_before_wake" && pBed.Circadian.SleepTime == "23:30" && pBed.Circadian.BedtimeApp == "抖音",
			"bedonly departed user must transition to away_before_wake while preserving bedtime", pBed.Circadian)

		// C) user-ios-lunchret: 08:18 离家、12:30 回家刷微信，wakeSlot 绝不能抹掉 08:18->12:30 的真实外出！
		pLunch := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.145", audit.ProfileRangeToday)
		chk(t, pLunch.Circadian.AwayStatus == "returned" && pLunch.Circadian.LeaveHomeTime == "08:18" && pLunch.Circadian.ReturnHomeTime == "12:30",
			"midday foreground wakeSlot must NOT erase real morning departure 08:18->12:30", pLunch.Circadian)
		chk(t, math.Abs(pLunch.Circadian.AwayHours-4.2) <= 0.1, "08:18->12:30 = 4.2h", pLunch.Circadian)

		// D) user-ios-bgret: 08:18 离家、11:30 回家仅后台保活 -> returned，且 SleepStatus=away_before_wake，全屋在场面板不可误标为 sleeping！
		pBgRet := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.146", audit.ProfileRangeToday)
		chk(t, pBgRet.Circadian.AwayStatus == "returned" && pBgRet.Circadian.LeaveHomeTime == "08:18" && pBgRet.Circadian.ReturnHomeTime == "11:30",
			"morning departure + bg return -> returned", pBgRet.Circadian)
		chk(t, pBgRet.Circadian.SleepStatus == "away_before_wake" && pBgRet.Circadian.SleepTime == "23:30",
			"returned user without fg wake must transition to away_before_wake while preserving bedtime", pBgRet.Circadian)

		ov1353 := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
		chk(t, ov1353.Presence != nil && ov1353.Presence.SleepingCount == 0 && ov1353.Presence.AwayCount == 2 && ov1353.Presence.AtHomeCount == 2,
			"house presence at 13:53 must show 2 away, 2 returned(at_home), 0 sleeping", ov1353.Presence)

		// 跨过 14:00 到 14:30：user-ios-bedonly 必须继续保持 away + away_before_wake 且保留昨夜 SleepTime=23:30（杜绝 14:00 断崖！）
		setNow(dayT1.Add(14*time.Hour + 30*time.Minute))
		pBed1430 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.144", audit.ProfileRangeToday)
		chk(t, pBed1430.Circadian.AwayStatus == "away" && pBed1430.Circadian.LeaveHomeTime == "" && pBed1430.Circadian.SleepStatus == "away_before_wake" && pBed1430.Circadian.SleepTime == "23:30" && pBed1430.Circadian.BedtimeApp == "抖音",
			"after 14:00 departed user must remain away + away_before_wake with preserved bedtime", pBed1430.Circadian)

		// 15:10 user-ios-overnight 与 user-ios-bedonly 回家连上 Wi-Fi（仅后台心跳）-> 均必须转为 returned，绝不退化为 at_home！
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 15*60+10, "192.168.1.143", "12-courier.push.apple.com", 512, 1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 15*60+12, "192.168.1.144", "12-courier.push.apple.com", 512, 1024)
		setNow(dayT1.Add(15*time.Hour + 30*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live at 15:30")
		pOverRet := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.143", audit.ProfileRangeToday)
		chk(t, pOverRet.Circadian.AwayStatus == "returned" && pOverRet.Circadian.LeaveHomeTime == "05:30" && pOverRet.Circadian.ReturnHomeTime == "15:10",
			"overnight departed device returning at 15:10 must report returned instead of at_home", pOverRet.Circadian)
		pBedRet := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.144", audit.ProfileRangeToday)
		chk(t, pBedRet.Circadian.AwayStatus == "returned" && pBedRet.Circadian.LeaveHomeTime == "" && pBedRet.Circadian.ReturnHomeTime == "15:12" && pBedRet.Circadian.AwayHours == 0,
			"zero-morning-bits departed device returning at 15:12 must report returned with returnHomeTime and empty leaveHomeTime", pBedRet.Circadian)
	})

	t.Run("multiday_7d_14d_surfaces_today_away_when_no_prior_trips", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:cc:02:07 192.168.1.147 iPhone-7dTodayAway *\n"+
				"1890000000 00:03:93:cc:02:08 192.168.1.148 iPhone-OnlyTodayAway *\n",
			dayT1.Add(8*time.Hour),
		)

		// 1) iPhone-7dTodayAway: 过去 3 天均全天在家（无已完成外出记录），今天 08:18 离家
		rangeSlots := func(lo, hi int) []int {
			out := make([]int, 0, hi-lo+1)
			for i := lo; i <= hi; i++ {
				out = append(out, i)
			}
			return out
		}
		seedDays := map[string]any{}
		for off := 3; off >= 1; off-- {
			d := dayT1.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[d] = map[string]any{
				"date": d,
				"devices": map[string]any{
					"mac:00:03:93:cc:02:07": map[string]any{
						"ip": "192.168.1.147", "mac": "00:03:93:cc:02:07", "name": "iPhone-7dTodayAway", "role": "mobile",
						"fg": 60, "oq": makeOQMask(rangeSlots(28, 84)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 10, 10, 10, 10, 10, 10},
					},
				},
			}
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(22 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 两台设备今天均 08:18 离家，13:53 仍在外出
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+18, "192.168.1.147", "12-courier.push.apple.com", 512, 1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+18, "192.168.1.148", "12-courier.push.apple.com", 512, 1024)
		setNow(dayT1.Add(13*time.Hour + 53*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live at 13:53")

		for _, ip := range []string{"192.168.1.147", "192.168.1.148"} {
			for _, rng := range []audit.DeviceProfileRange{audit.ProfileRange7d, audit.ProfileRange14d} {
				p := c.BuildDeviceProfile(t.Context(), &config.Config{}, ip, rng)
				chk(t, p.Circadian.AwayStatus == "away" && p.Circadian.LeaveHomeTime == "08:18" && math.Abs(p.Circadian.AwayHours-5.6) <= 0.1,
					"multi-day must surface today's away when no prior completed trips exist", ip, rng, p.Circadian)
			}
		}
	})

	t.Run("routed_side_router_zero_today_bits_person_presence_and_stale_guard", func(t *testing.T) {
		t.Parallel()
		// 复现跨网段旁路由场景（无 MAC/无 L2）：
		// - user-ios (192.168.2.112, mac="", role=mobile): 昨日 15:30..21:00 活跃 (lf=20:58, la=小红书), 今日 00:00..14:45 零流量；
		// - peer laptop (192.168.2.137, mac="", role=desktop): 与 user-ios 绑定为同一 Person，今晨 08:00..08:11 有后台流量；
		// - stale-guest (192.168.2.150, role=mobile): 3 天前最后活跃（昨夜未在家），绝不可误报为 away 或 at_home！
		// - yest-morning-only (192.168.2.151, role=mobile): 仅昨日上午 08:00 活跃（昨日晚间 19:00..23:59 已不在家），绝不可误报今日 away！
		srDayYest := time.Date(2026, 12, 30, 0, 0, 0, 0, tz)
		srDayToday := time.Date(2026, 12, 31, 0, 0, 0, 0, tz)
		cfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "p_member1", Name: "成员 1", DeviceIPs: []string{"192.168.2.112", "192.168.2.137"}},
				},
			},
			HomeDomain: config.HomeDomainConfig{
				Suffix: "home",
				Devices: []config.HomeDomainDevice{
					{Alias: "user-ios", IP: "192.168.2.112"},
					{Alias: "user-macbook", IP: "192.168.2.137"},
					{Alias: "guest-ios", IP: "192.168.2.150"},
					{Alias: "yest-ios", IP: "192.168.2.151"},
				},
			},
		}
		c, setNow, setConns, histPath := newCol(t, "", srDayToday.Add(8*time.Hour))

		qmUserYest := strings.Repeat("0", 80) + "a" + "a" + "a" + "a" + strings.Repeat("0", 12) // 20:00..20:59 active
		rangeSlots := func(lo, hi int) []int {
			out := make([]int, 0, hi-lo+1)
			for i := lo; i <= hi; i++ {
				out = append(out, i)
			}
			return out
		}
		seedDays := map[string]any{
			"2026-12-28": map[string]any{
				"date": "2026-12-28",
				"devices": map[string]any{
					"192.168.2.150": map[string]any{
						"ip": "192.168.2.150", "name": "guest-ios.home", "role": "mobile",
						"fg": 30, "oq": makeOQMask(rangeSlots(80, 92)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 15},
						"lf": 21*60 + 30, "la": "微信",
					},
				},
			},
			srDayYest.Format("2006-01-02"): map[string]any{
				"date": "2026-12-30",
				"devices": map[string]any{
					"192.168.2.112": map[string]any{
						"ip": "192.168.2.112", "name": "user-ios.home", "role": "mobile",
						"fg": 269, "qm": qmUserYest,
						"oq": makeOQMask(append(rangeSlots(0, 27), rangeSlots(62, 83)...)...), // 00:00..07:00, 15:30..21:00
						"hm": [24]int{10, 10, 10, 10, 10, 10, 10, 0, 0, 0, 0, 0, 0, 0, 0, 30, 30, 30, 30, 30, 40},
						"ff": 14, "lf": 1259, "fa": "抖音", "la": "小红书",
						"apps": map[string]any{"小红书": map[string]any{"n": "小红书", "c": "social", "fg": 120}},
					},
					"192.168.2.151": map[string]any{
						"ip": "192.168.2.151", "name": "yest-ios.home", "role": "mobile",
						"fg": 30, "oq": makeOQMask(rangeSlots(32, 35)...), // 仅昨日 08:00..08:59 在家，晚间已不在
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 30},
						"ff": 8*60 + 1, "lf": 8*60 + 45, "fa": "微信", "la": "微信",
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": srDayYest.Add(21 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 仅同组桌面端 .137 在今晨 08:10 有后台流量；user-ios 全天零流量
		emitRawTrafficMin(t, setNow, setConns, c, srDayToday, 8*60+10, "192.168.2.137", "12-courier.push.apple.com", 512, 1024)
		setConns(nil)

		for _, ts := range []time.Time{
			srDayToday.Add(13*time.Hour + 53*time.Minute),
			srDayToday.Add(14*time.Hour + 45*time.Minute),
		} {
			setNow(ts)
			chk(t, c.SampleActiveConnections(t.Context()), "tick", ts.Format("15:04"))

			pUser := c.BuildDeviceProfile(t.Context(), cfg, "192.168.2.112", audit.ProfileRangeToday)
			chk(t, pUser.Circadian.AwayStatus == "away" && pUser.Circadian.LeaveHomeTime == "" && pUser.Circadian.AwayHours == 0,
				ts.Format("15:04"), "user-ios must be away without fake leaveHomeTime", pUser.Circadian)
			chk(t, pUser.Circadian.SleepStatus == "away_before_wake" && pUser.Circadian.SleepTime == "20:59" && pUser.Circadian.BedtimeApp == "小红书" && pUser.Circadian.WakeTime == "",
				ts.Format("15:04"), "user-ios sleep must be away_before_wake preserving 20:59 / 小红书", pUser.Circadian)

			// 多日过期离线设备（3 天前）与仅昨日上午在线设备：均保持 insufficient，绝不误报 away！
			for _, staleIP := range []string{"192.168.2.150", "192.168.2.151"} {
				pStale := c.BuildDeviceProfile(t.Context(), cfg, staleIP, audit.ProfileRangeToday)
				chk(t, pStale.Circadian.AwayStatus == "insufficient", ts.Format("15:04"), "stale/non-evening device must stay insufficient", staleIP, pStale.Circadian)
			}

			// 全屋概览 today 与 7d：Presence 必须含 user-ios (away) 且绝不含 stale 误判 at_home；Person 必须为 away（绝非 at_home！）
			for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange7d} {
				ov := c.BuildHouseProfileOverview(t.Context(), cfg, rng)
				chk(t, ov.Presence != nil && ov.Presence.AwayCount == 1 && ov.Presence.AtHomeCount == 0 && ov.Presence.SleepingCount == 0,
					ts.Format("15:04"), rng, "overview presence must show exactly 1 away (user-ios) and 0 at_home/sleeping", ov.Presence)
				chk(t, len(ov.Persons) == 1 && ov.Persons[0].PresenceStatus == "away",
					ts.Format("15:04"), rng, "person presenceStatus must be away, never at_home", ov.Persons)
			}
		}
	})

	t.Run("past_day_without_completed_sleep_overnight_heartbeat_and_1015_wake_stays_at_home", func(t *testing.T) {
		t.Parallel()
		now := dayT1.Add(15 * time.Hour)
		c, setNow, _, histPath := newCol(t,
			"1890000000 00:03:93:cc:02:09 192.168.1.149 iPhone-PastSleepIn *\n",
			now,
		)
		rangeSlots := func(lo, hi int) []int {
			out := make([]int, 0, hi-lo+1)
			for i := lo; i <= hi; i++ {
				out = append(out, i)
			}
			return out
		}
		// 历史日（昨日与 3 天前，均无前夜睡眠配对即 wakeSlot == 0）：凌晨 02:00 (slot 8) 有一次后台心跳，
		// 周末睡到 10:15 (slot 41) 起床并全天在家至 21:00 (slot 84)；今日亦在家（slots 28..60）。
		// 历史日绝不可因 wakeSlot==0 把 02:15->10:15 误判为外出返家，yesterday 与 7d 均必须稳定识别为 at_home！
		pastSleepInOQ := makeOQMask(append([]int{8}, rangeSlots(41, 84)...)...)
		seedDays := map[string]any{
			dayT.AddDate(0, 0, -2).Format("2006-01-02"): map[string]any{
				"date": dayT.AddDate(0, 0, -2).Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:cc:02:09": map[string]any{
						"ip": "192.168.1.149", "mac": "00:03:93:cc:02:09", "name": "iPhone-PastSleepIn", "role": "mobile",
						"fg": 60, "oq": pastSleepInOQ,
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 15, 15, 15},
					},
				},
			},
			dayT.Format("2006-01-02"): map[string]any{
				"date": dayT.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:cc:02:09": map[string]any{
						"ip": "192.168.1.149", "mac": "00:03:93:cc:02:09", "name": "iPhone-PastSleepIn", "role": "mobile",
						"fg": 60, "oq": pastSleepInOQ,
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 15, 15, 15},
					},
				},
			},
			dayT1.Format("2006-01-02"): map[string]any{
				"date": dayT1.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:cc:02:09": map[string]any{
						"ip": "192.168.1.149", "mac": "00:03:93:cc:02:09", "name": "iPhone-PastSleepIn", "role": "mobile",
						"fg": 45, "oq": makeOQMask(rangeSlots(28, 60)...),
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 15, 15, 15},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(22 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)
		setNow(now)

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeYesterday, audit.ProfileRange7d} {
			p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.149", rng)
			chk(t, p.Circadian.AwayStatus == "at_home" && p.Circadian.LeaveHomeTime == "" && p.Circadian.ReturnHomeTime == "" && p.Circadian.AwaySampleDays == 0,
				rng, "past day overnight 02:00 heartbeat + 10:15 wake without wakeSlot must stay at_home", p.Circadian)
		}
	})
}
