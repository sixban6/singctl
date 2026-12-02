// 文件职责：覆盖跨零点睡眠推算引擎（T日睡前到T+1晨醒、跨零点入睡 bedtimeNextDay、微醒桥接、单分钟噪点过滤、日间冻结、办公空档拒识、未来时间硬截断、兼容旧历史 qm==""、集群合并及 7d 中位数绕零点）。
package audit_test

import (
	"encoding/json"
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

func TestProfileSleep_CrossMidnightScenariosAndInvariants(t *testing.T) {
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

	t.Run("pre_midnight_bedtime_daytime_immutability_and_office_gap_rejection", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t, "1890000000 00:03:93:aa:01:01 192.168.1.101 iPhone-PreMid *\n", dayT.Add(22*time.Hour))
		// Day T: 22:00..23:19 (80m) 活跃，23:20 入睡
		emitProfileMinutes(t, setNow, setConns, c, dayT, 22*60, 20, "192.168.1.101", "www.youtube.com", true, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60+10, 10, "192.168.1.101", "www.xiaohongshu.com", false, 16*1024, 180*1024)

		// Day T+1 06:00：尚未醒来（未来硬截断）-> pending，EstSleepHours=0
		setNow(dayT1.Add(6 * time.Hour))
		pPending := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.101", audit.ProfileRangeToday)
		chk(t, pPending.Circadian.SleepStatus == "pending" && pPending.Circadian.EstSleepHours == 0, "06:00 must be pending with 0 sleep", pPending.Circadian)

		// Day T+1 07:35..07:36（仅 2 分钟且未满 30m）-> 仍 pending，防止短暂误触锁死
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+35, 2, "192.168.1.101", "wx.qq.com", false, 12*1024, 60*1024)
		setNow(dayT1.Add(7*time.Hour + 37*time.Minute))
		pEarlyWake := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.101", audit.ProfileRangeToday)
		chk(t, pEarlyWake.Circadian.SleepStatus == "pending" && pEarlyWake.Circadian.EstSleepHours == 0, "2m wake without 30m elapsed stays pending", pEarlyWake.Circadian)

		// Day T+1 07:37 再活跃 1 分钟（满 3 分钟确认醒来）-> completed: 23:20 -> 07:35 = 8h15m = 8.3h
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+37, 3, "192.168.1.101", "wx.qq.com", false, 12*1024, 60*1024)
		setNow(dayT1.Add(8 * time.Hour))
		pMorning := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.101", audit.ProfileRangeToday)
		chk(t, pMorning.Circadian.SleepStatus == "completed", "morning confirmed completed", pMorning.Circadian)
		chk(t, pMorning.Circadian.SleepDate == "2026-11-30", "sleepDate should be T+1", pMorning.Circadian)
		chk(t, pMorning.Circadian.SleepTime == "23:20" && pMorning.Circadian.WakeTime == "07:35", "exact 1m refined sleep/wake", pMorning.Circadian)
		chk(t, !pMorning.Circadian.BedtimeNextDay, "pre-midnight bedtimeNextDay must be false", pMorning.Circadian)
		chk(t, math.Abs(pMorning.Circadian.EstSleepHours-8.3) <= 0.1, "23:20->07:35 = 8.25h -> 8.3h", pMorning.Circadian)
		chk(t, pMorning.Circadian.SleepSampleNights == 1 && math.Abs(pMorning.Circadian.AvgSleepHours-pMorning.Circadian.EstSleepHours) <= 0.1, "sample nights & avg", pMorning.Circadian)

		// 白天外出上班（09:00..18:00 零流量）+ 晚间回到家刷视频（19:00..21:30）-> 睡眠结果全天严格冻结不变！
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 19*60, 20, "192.168.1.101", "www.bilibili.com", false, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 21*60+20, 10, "192.168.1.101", "www.douyin.com", false, 16*1024, 240*1024)
		setNow(dayT1.Add(22 * time.Hour))
		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h} {
			pNight := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.101", rng)
			chk(t, pNight.Circadian.SleepStatus == "completed", rng, pNight.Circadian)
			chk(t, pNight.Circadian.SleepTime == "23:20" && pNight.Circadian.WakeTime == "07:35" && !pNight.Circadian.BedtimeNextDay, "daytime immutability must freeze morning sleep result", rng, pNight.Circadian)
			chk(t, math.Abs(pNight.Circadian.EstSleepHours-8.3) <= 0.1, "office gap must not overwrite sleep", rng, pNight.Circadian)
		}

		// 验证 qm (96-nibble hex string) 已写入持久化历史且权限 0600
		c.FlushProfileHistory()
		rawHist, err := os.ReadFile(histPath)
		chk(t, err == nil && strings.Contains(string(rawHist), `"qm":"`), "qm persisted in hist.json", err)
		testkit.AssertPerm0600(t, histPath)
	})

	t.Run("post_midnight_bedtime_sets_bedtimeNextDay_true", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t, "1890000000 00:03:93:aa:01:02 192.168.1.102 iPhone-PostMid *\n", dayT.Add(23*time.Hour))
		// Day T 23:30..23:59 + Day T+1 00:00..01:44 连续刷屏，次日 01:45 入睡，09:15 起床 -> 7.5h，BedtimeNextDay=true
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60+30, 30, "192.168.1.102", "api.github.com", true, 16*1024, 120*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 0, 105, "192.168.1.102", "www.youtube.com", true, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 9*60+15, 10, "192.168.1.102", "wx.qq.com", false, 12*1024, 60*1024)
		setNow(dayT1.Add(15 * time.Hour))

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.102", audit.ProfileRangeToday)
		chk(t, p.Circadian.SleepStatus == "completed", "post-midnight completed", p.Circadian)
		chk(t, p.Circadian.BedtimeNextDay, "bedtimeNextDay must be true when bedtime >= 00:00", p.Circadian)
		chk(t, p.Circadian.SleepTime == "01:45" && p.Circadian.WakeTime == "09:15", "post-midnight bedtime & wake", p.Circadian)
		chk(t, math.Abs(p.Circadian.EstSleepHours-7.5) <= 0.1, "01:45 -> 09:15 = 7.5h", p.Circadian)
	})

	t.Run("micro_wake_bridge_and_isolated_1min_blip_filtering", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t, "1890000000 00:03:93:aa:01:03 192.168.1.103 iPhone-Bridge *\n", dayT.Add(22*time.Hour))
		// 23:00 睡前活跃 15m -> 23:15 入睡
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60, 15, "192.168.1.103", "www.bilibili.com", false, 16*1024, 200*1024)
		// 01:05 单分钟孤立噪点（1m）
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 1*60+5, 1, "192.168.1.103", "wx.qq.com", false, 12*1024, 60*1024)
		// 03:02..03:04 短暂看一眼手机（3m <= 3m，单 15m 槽内，前后静默均 >= 90m）-> 应被桥接
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 3*60+2, 3, "192.168.1.103", "wx.qq.com", false, 12*1024, 60*1024)
		// 07:15 起床持续 10m
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+15, 10, "192.168.1.103", "www.toutiao.com", false, 12*1024, 150*1024)
		setNow(dayT1.Add(11 * time.Hour))

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.103", audit.ProfileRangeToday)
		chk(t, p.Circadian.SleepStatus == "completed", "bridged sleep completed", p.Circadian)
		chk(t, !p.Circadian.BedtimeNextDay && p.Circadian.SleepTime == "23:15" && p.Circadian.WakeTime == "07:15", "micro-wake must be bridged without splitting sleep", p.Circadian)
		chk(t, math.Abs(p.Circadian.EstSleepHours-8.0) <= 0.1, "23:15 -> 07:15 = 8.0h", p.Circadian)
	})

	t.Run("legacy_history_without_qm_and_post_midnight_firstFgMin_guard", func(t *testing.T) {
		t.Parallel()
		c, setNow, _, histPath := newCol(t,
			"1890000000 00:03:93:aa:01:04 192.168.1.104 Legacy-PreMid *\n"+
				"1890000000 00:03:93:aa:01:05 192.168.1.105 Legacy-PostMid *\n",
			dayT1.Add(14*time.Hour),
		)

		// 构造完全不含 "qm" 字段的旧版 n4120 历史快照（54.9KB 同款结构）
		seedDays := map[string]any{
			"2026-11-29": map[string]any{
				"date": "2026-11-29",
				"devices": map[string]any{
					"mac:00:03:93:aa:01:04": map[string]any{
						"ip": "192.168.1.104", "mac": "00:03:93:aa:01:04", "name": "Legacy-PreMid", "role": "mobile",
						"fg": 80, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 20, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 20, 10},
						"ff": 8*60 + 1, "lf": 23*60 + 20, "fa": "微信", "la": "小红书",
						"apps": map[string]any{"小红书": map[string]any{"n": "小红书", "c": "social", "fg": 45}},
					},
					"mac:00:03:93:aa:01:05": map[string]any{
						"ip": "192.168.1.105", "mac": "00:03:93:aa:01:05", "name": "Legacy-PostMid", "role": "mobile",
						"fg": 90, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 20, 30},
						"ff": 9*60 + 1, "lf": 23*60 + 59, "fa": "GitHub", "la": "YouTube",
						"apps": map[string]any{"YouTube": map[string]any{"n": "YouTube", "c": "video", "fg": 70}},
					},
				},
			},
			"2026-11-30": map[string]any{
				"date": "2026-11-30",
				"devices": map[string]any{
					// PreMid: ff=07:35 (456 >= 241), hm[7]=15 -> 精确细化到 07:35 醒！23:20 -> 07:35 = 8.3h
					"mac:00:03:93:aa:01:04": map[string]any{
						"ip": "192.168.1.104", "mac": "00:03:93:aa:01:04", "name": "Legacy-PreMid", "role": "mobile",
						"fg": 45, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 15, 20, 10},
						"ff": 7*60 + 35 + 1, "lf": 9*60 + 30, "fa": "微信", "la": "淘宝 / 天猫",
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 45}},
					},
					// PostMid: 凌晨 00:05..00:59 还在刷手机（ff=6 < 240 绝不能把 00:05 误当起床！），然后 01:00..08:00 睡 7.0h，08:00 醒！
					"mac:00:03:93:aa:01:05": map[string]any{
						"ip": "192.168.1.105", "mac": "00:03:93:aa:01:05", "name": "Legacy-PostMid", "role": "mobile",
						"fg": 60, "hm": [24]int{30, 0, 0, 0, 0, 0, 0, 0, 15, 15},
						"ff": 5 + 1, "lf": 9*60 + 40, "fa": "YouTube", "la": "GitHub",
						"apps": map[string]any{"GitHub": map[string]any{"n": "GitHub", "c": "ai_dev", "fg": 60}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT1.Add(14 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)
		setNow(dayT1.Add(14 * time.Hour))

		p1 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.104", audit.ProfileRangeToday)
		chk(t, p1.Circadian.SleepStatus == "completed" && !p1.Circadian.BedtimeNextDay, "legacy pre-mid completed", p1.Circadian)
		chk(t, p1.Circadian.SleepTime == "23:20" && p1.Circadian.WakeTime == "07:35", "legacy lf/ff exact refinement", p1.Circadian)
		chk(t, math.Abs(p1.Circadian.EstSleepHours-8.3) <= 0.1, "legacy 23:20->07:35 = 8.3h", p1.Circadian)

		p2 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.105", audit.ProfileRangeToday)
		chk(t, p2.Circadian.SleepStatus == "completed" && p2.Circadian.BedtimeNextDay, "legacy post-mid must set bedtimeNextDay=true", p2.Circadian)
		chk(t, p2.Circadian.WakeTime == "08:00" && p2.Circadian.SleepTime == "01:00", "00:05 ff<240 must NOT be mistaken for wake", p2.Circadian)
		chk(t, math.Abs(p2.Circadian.EstSleepHours-7.0) <= 0.1, "legacy 01:00->08:00 = 7.0h", p2.Circadian)
	})

	t.Run("7d_signed_offset_median_wrap_around_and_not_applicable_states", func(t *testing.T) {
		t.Parallel()
		base := time.Date(2026, 11, 25, 0, 0, 0, 0, tz)
		now := time.Date(2026, 11, 30, 14, 0, 0, 0, tz)
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:aa:01:06 192.168.1.106 iPhone-7dWrap *\n"+
				"1890000000 28:6c:07:aa:01:07 192.168.1.107 Mi-Purifier *\n"+
				"1890000000 aa:bb:cc:aa:01:08 192.168.1.108 Downstairs-Router *\n",
			now,
		)

		// 构造 3 晚跨零点样本：
		// Night 1 (25->26): 23:45 (-15) -> 07:45 (8.0h)
		// Night 2 (26->27): 00:15 (+15) -> 08:15 (8.0h)
		// Night 3 (27->28): 00:30 (+30) -> 07:30 (7.0h)
		// 期望 7d: medianBedOff = +15 ("00:15", BedtimeNextDay=true), medianWakeOff = 07:45, AvgSleepHours = (8+8+7)/3 = 7.7h, SleepSampleNights = 3
		makeQM := func(activeSlots ...int) string {
			buf := make([]byte, 96)
			for i := range buf {
				buf[i] = '0'
			}
			for _, s := range activeSlots {
				if s >= 0 && s < 96 {
					buf[s] = '8'
				}
			}
			return string(buf)
		}
		makeDay := func(qm string) map[string]any {
			return map[string]any{
				"ip": "192.168.1.106", "mac": "00:03:93:aa:01:06", "name": "iPhone-7dWrap", "role": "mobile",
				"fg": 60, "qm": qm,
				"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 10, 10, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 10, 10},
				"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 60}},
			}
		}
		seedDays := map[string]any{
			base.AddDate(0, 0, 0).Format("2006-01-02"): map[string]any{"date": "2026-11-25", "devices": map[string]any{
				"mac:00:03:93:aa:01:06": makeDay(makeQM(88, 89, 90, 91, 92, 93, 94)), // 22:00..23:44 -> sleep 23:45
			}},
			base.AddDate(0, 0, 1).Format("2006-01-02"): map[string]any{"date": "2026-11-26", "devices": map[string]any{
				"mac:00:03:93:aa:01:06": makeDay(makeQM(31, 32, 33, 92, 93, 94, 95)), // wake 07:45 (slot 31), night 23:00..23:59
			}},
			base.AddDate(0, 0, 2).Format("2006-01-02"): map[string]any{"date": "2026-11-27", "devices": map[string]any{
				"mac:00:03:93:aa:01:06": makeDay(makeQM(0, 33, 34, 35, 92, 93, 94, 95)), // 00:00..00:14 -> sleep 00:15, wake 08:15 (slot 33), night 23:00..23:59
			}},
			base.AddDate(0, 0, 3).Format("2006-01-02"): map[string]any{"date": "2026-11-28", "devices": map[string]any{
				"mac:00:03:93:aa:01:06": makeDay(makeQM(0, 1, 30, 31, 32)), // 00:00..00:29 -> sleep 00:30, wake 07:30 (slot 30)
			}},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 注入 IoT 心跳 + NAT 路由流量
		setNow(now)
		setConns([]mockConn{
			sMC("iot-s", "192.168.1.107", "203.0.113.80", "api.io.mi.com", 512, 1024, now),
			sMC("rtr-s", "192.168.1.108", "203.0.113.81", "www.bilibili.com", 16*1024, 240*1024, now),
		})
		chk(t, c.SampleActiveConnections(t.Context()), "sample iot & router")

		p7d := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.106", audit.ProfileRange7d)
		chk(t, p7d.Circadian.SleepStatus == "completed" && p7d.Circadian.SleepSampleNights == 3, "7d 3 sample nights", p7d.Circadian)
		chk(t, p7d.Circadian.BedtimeNextDay && p7d.Circadian.SleepTime == "00:15" && p7d.Circadian.WakeTime == "07:45", "7d wrap-around median bedtime & wake", p7d.Circadian)
		chk(t, math.Abs(p7d.Circadian.AvgSleepHours-7.7) <= 0.1 && p7d.Circadian.EstSleepHours == p7d.Circadian.AvgSleepHours, "7d estSleepHours == avgSleepHours == 7.7", p7d.Circadian)

		// IoT 与下级路由均应为 not_applicable
		pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.107", audit.ProfileRangeToday)
		chk(t, pIoT.Circadian.SleepStatus == "not_applicable" && pIoT.Circadian.EstSleepHours == 0, "iot sleep not_applicable", pIoT.Circadian)

		pRtr := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.108", audit.ProfileRangeToday)
		chk(t, pRtr.Circadian.SleepStatus == "not_applicable" && pRtr.Circadian.EstSleepHours == 0, "router sleep not_applicable", pRtr.Circadian)
	})

	t.Run("cluster_merge_preserves_qm_for_sleep_across_ip_drift", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 02:11:22:33:44:01 192.168.1.110 iPhone-OldIP *\n"+
				"1890000000 02:11:22:33:44:02 192.168.1.111 iPhone-NewIP *\n",
			dayT.Add(22*time.Hour),
		)
		// Day T 在旧 IP 23:00..23:14 活跃，Day T+1 漂移到新 IP 07:15..07:29 活跃，手动合并后应无缝还原 23:15 -> 07:15 = 8.0h
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60, 15, "192.168.1.110", "www.youtube.com", true, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+15, 15, "192.168.1.111", "wx.qq.com", false, 12*1024, 60*1024)
		setNow(dayT1.Add(11 * time.Hour))
		c.FlushProfileHistory()
		_ = histPath

		chk(t, c.MergeDeviceIdentities("192.168.1.111", "192.168.1.110") == nil, "merge drifted IPs")
		pMerged := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.111", audit.ProfileRangeToday)
		chk(t, pMerged.Circadian.SleepStatus == "completed" && pMerged.Circadian.SleepTime == "23:15" && pMerged.Circadian.WakeTime == "07:15", "merged cluster sleep across drift", pMerged.Circadian)
		chk(t, math.Abs(pMerged.Circadian.EstSleepHours-8.0) <= 0.1, "merged cluster 8.0h", pMerged.Circadian)
	})

	t.Run("insufficient_single_day_and_exact_midnight_and_post_midnight_age_safety", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 00:03:93:aa:01:09 192.168.1.112 iPhone-SingleDay *\n"+
				"1890000000 00:03:93:aa:01:0a 192.168.1.113 MacBook-ExactMid *\n",
			dayT.Add(23*time.Hour),
		)
		// Exact midnight bedtime: Day T 23:40..23:59 -> 00:00 入睡 (BedtimeNextDay=true) -> 08:00 起床 = 8.0h
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60+40, 20, "192.168.1.113", "api.github.com", true, 24*1024, 128*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 8*60, 15, "192.168.1.113", "claude.ai", true, 20*1024, 96*1024)

		// Single-day device: 仅今天白天活跃，无昨日跨夜数据 -> insufficient, EstSleepHours=0
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 10*60, 20, "192.168.1.112", "www.bilibili.com", false, 16*1024, 240*1024)
		setNow(dayT1.Add(14 * time.Hour))

		pSingle := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.112", audit.ProfileRangeToday)
		chk(t, pSingle.Circadian.SleepStatus == "insufficient" && pSingle.Circadian.EstSleepHours == 0, "single day sleep must be insufficient", pSingle.Circadian)

		pMid := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.113", audit.ProfileRangeToday)
		chk(t, pMid.Circadian.SleepStatus == "completed" && pMid.Circadian.BedtimeNextDay && pMid.Circadian.SleepTime == "00:00" && pMid.Circadian.WakeTime == "08:00", "exact midnight bedtime", pMid.Circadian)
		chk(t, math.Abs(pMid.Circadian.EstSleepHours-8.0) <= 0.1, "00:00->08:00 = 8.0h", pMid.Circadian)
		// 凌晨活跃但真正起床 08:00，绝不误判为早起银发年龄
		chk(t, pMid.DeepPersona.AgeBracket.EstimatedAge >= 18 && pMid.DeepPersona.AgeBracket.EstimatedAge <= 38, "accurate wakeTime prevents false senior age", pMid.DeepPersona.AgeBracket)

		// 并发竞态验证
		raceN(6, func(g int) {
			for i := range 5 {
				rng := audit.ProfileRangeToday
				if (g+i)%3 == 1 {
					rng = audit.ProfileRange24h
				} else if (g+i)%3 == 2 {
					rng = audit.ProfileRange7d
				}
				rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.113", rng)
				if rep == nil || rep.Circadian.SleepStatus != "completed" {
					t.Errorf("concurrent sleep status mismatch: %+v", rep)
				}
			}
		})
	})

	t.Run("prolonged_midnight_wake_not_bridged_and_30m_elapsed_confirms_wake_and_midday_upgrade_preserves_legacy", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:aa:01:0b 192.168.1.114 iPhone-LongWake *\n"+
				"1890000000 00:03:93:aa:01:0c 192.168.1.115 iPhone-30mWake *\n"+
				"1890000000 00:03:93:aa:01:0d 192.168.1.116 iPhone-MiddayUpgrade *\n",
			dayT.Add(22*time.Hour),
		)

		// 1) Prolonged wake (03:00..03:19 = 20m) MUST NOT be bridged -> 仅后段 03:20..08:00 = 4.7h (BedtimeNextDay=true)
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60, 15, "192.168.1.114", "www.youtube.com", true, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 3*60, 20, "192.168.1.114", "www.douyin.com", false, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 8*60, 10, "192.168.1.114", "wx.qq.com", false, 12*1024, 60*1024)

		// 2) 仅 2 分钟早醒（07:10..07:11），但在醒后满 30 分钟（07:45）应自动确认为 completed
		emitProfileMinutes(t, setNow, setConns, c, dayT, 23*60, 15, "192.168.1.115", "www.bilibili.com", false, 16*1024, 200*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 7*60+10, 2, "192.168.1.115", "wx.qq.com", false, 12*1024, 60*1024)

		setNow(dayT1.Add(9 * time.Hour))
		pLong := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.114", audit.ProfileRangeToday)
		chk(t, pLong.Circadian.SleepStatus == "completed" && pLong.Circadian.BedtimeNextDay && pLong.Circadian.SleepTime == "03:20" && pLong.Circadian.WakeTime == "08:00", "20m midnight wake must not be bridged", pLong.Circadian)
		chk(t, math.Abs(pLong.Circadian.EstSleepHours-4.7) <= 0.1, "03:20->08:00 = 4.7h", pLong.Circadian)

		p30m := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.115", audit.ProfileRangeToday)
		chk(t, p30m.Circadian.SleepStatus == "completed" && !p30m.Circadian.BedtimeNextDay && p30m.Circadian.SleepTime == "23:15" && p30m.Circadian.WakeTime == "07:10", "30m elapsed confirms 2m wake", p30m.Circadian)
		chk(t, math.Abs(p30m.Circadian.EstSleepHours-7.9) <= 0.1, "23:15->07:10 = 7.9h", p30m.Circadian)

		// 3) 模拟升级当日中午已有旧版历史（当日 qm==""，已有早间 07:30 活跃），下午 14:00 新采样写入 qm 时绝不丢弃早间 07:30 醒来记录
		seedDays := map[string]any{
			"2026-11-29": map[string]any{
				"date": "2026-11-29",
				"devices": map[string]any{
					"mac:00:03:93:aa:01:0d": map[string]any{
						"ip": "192.168.1.116", "mac": "00:03:93:aa:01:0d", "name": "iPhone-MiddayUpgrade", "role": "mobile",
						"fg": 30, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 15},
						"ff": 22*60 + 1, "lf": 23*60 + 30, "fa": "微信", "la": "小红书",
					},
				},
			},
			"2026-11-30": map[string]any{
				"date": "2026-11-30",
				"devices": map[string]any{
					"mac:00:03:93:aa:01:0d": map[string]any{
						"ip": "192.168.1.116", "mac": "00:03:93:aa:01:0d", "name": "iPhone-MiddayUpgrade", "role": "mobile",
						"fg": 20, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 20},
						"ff": 7*60 + 30 + 1, "lf": 7*60 + 50, "fa": "微信", "la": "微信",
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT1.Add(13 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 14*60, 5, "192.168.1.116", "www.bilibili.com", false, 16*1024, 240*1024)
		setNow(dayT1.Add(14*time.Hour + 10*time.Minute))

		pUpg := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.116", audit.ProfileRangeToday)
		chk(t, pUpg.Circadian.SleepStatus == "completed" && pUpg.Circadian.SleepTime == "23:30" && pUpg.Circadian.WakeTime == "07:30", "midday upgrade must backfill morning qm from legacy hm", pUpg.Circadian)
		chk(t, math.Abs(pUpg.Circadian.EstSleepHours-8.0) <= 0.1, "23:30->07:30 = 8.0h", pUpg.Circadian)
	})
}
