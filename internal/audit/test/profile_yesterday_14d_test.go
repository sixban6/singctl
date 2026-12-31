// 文件职责：TDD 回归测试昨日（yesterday）与 14 天历史（14d，向后兼容 7d）画像、作息睡眠/离家/最长连屏/午休/熬夜连胜、全屋昨日在场、同人并集、14 天滚动淘汰、512KB/128KB/96KB 分级配额与 IPC 透传。
package audit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func makeQMString(slotMins map[int]int) string {
	const hexChars = "0123456789abcdef"
	var out [96]byte
	for i := range 96 {
		v := min(15, max(0, slotMins[i]))
		out[i] = hexChars[v]
	}
	return string(out[:])
}

func makeRangeSlots(lo, hi int) []int {
	out := make([]int, 0, max(0, hi-lo+1))
	for i := lo; i <= hi; i++ {
		out = append(out, i)
	}
	return out
}

func TestProfileRanges_AllRangesAndYesterdayAnd14dSemantics(t *testing.T) {
	t.Parallel()
	all := audit.AllProfileRanges()
	wantAll := []audit.DeviceProfileRange{
		audit.ProfileRangeToday,
		audit.ProfileRangeYesterday,
		audit.ProfileRange24h,
		audit.ProfileRange7d,
		audit.ProfileRange14d,
		audit.ProfileRange30d,
		audit.ProfileRange90d,
	}
	chk(t, slices.Equal(all, wantAll), "AllProfileRanges mismatch", all)

	tz := time.FixedZone("CST", 8*3600)
	dayMinus2 := time.Date(2026, 11, 28, 0, 0, 0, 0, tz)
	dayYest := time.Date(2026, 11, 29, 0, 0, 0, 0, tz)
	dayToday := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)

	newCol := func(t *testing.T, leases string, initNow time.Time) (*audit.Collector, func(time.Time), func([]mockConn), string) {
		t.Helper()
		nowFn, setNow, _ := newTestClock(initNow)
		srv, setConns, _ := newMockClashServer(t, "")
		c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
		histPath := filepath.Join(dir, "hist.json")
		c.SetProfileHistoryPathForTest(histPath, 512<<10)
		c.SetNowFuncForTest(nowFn)
		leasePath := filepath.Join(dir, "dhcp.leases")
		testkit.WriteFile0600(t, leasePath, []byte(leases))
		c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
		return c, setNow, setConns, histPath
	}

	t.Run("yesterday_isolated_from_today_with_circadian_sleep_away_stretch_midday_postmidnight", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:ee:01:01 192.168.1.201 iPhone-Yest *\n"+
				"1890000000 00:03:93:ee:01:02 192.168.1.202 iPhone-OnlyToday *\n",
			dayToday.Add(14*time.Hour),
		)

		// Day-2 (2026-11-28): 01:00..01:30 熬夜(30m), 22:00..23:14 活跃 -> 23:15 入睡
		qmD2 := makeQMString(map[int]int{
			4: 15, 5: 15, // 01:00..01:30 (30m post-midnight)
			88: 15, 89: 15, 90: 15, 91: 15, 92: 15, // 22:00..23:15
		})
		// Day-1 (Yesterday 2026-11-29):
		// - 07:15 起床 (slot 29..32 = 07:15..08:15) -> 23:15 -> 07:15 = 8.0h 睡眠
		// - 08:15 离家，18:00 回家 -> returned (08:15 -> 18:00, ~9.8h)
		// - 19:00..20:30 连续刷视频 90m (slots 76..81) -> longestStretch >= 60m
		// - 00:30..01:00 熬夜 20m (slot 2=10, slot 3=10) -> 与 Day-2 构成 streak == 2!
		qmYest := makeQMString(map[int]int{
			2: 10, 3: 10, // 00:30..01:00 (20m post-midnight, Wait: won't break sleep if <= 01:00? Wait: sleep is 23:15->07:15; put post-midnight on 00:30 makes bedtime 01:00 -> 07:15 = 6.3h, bedtimeNextDay=true!)
			29: 10, 30: 10, 31: 10, // 07:15..08:00
			76: 15, 77: 15, 78: 15, 79: 15, 80: 15, 81: 15, // 19:00..20:30 (90m)
		})
		oqYest := makeOQMask(append(makeRangeSlots(0, 32), makeRangeSlots(72, 92)...)...)

		// 另一台用于午休验证的设备（昨日 09:00..12:00 活跃，12:00..13:30 息屏但在线，13:30..15:15 活跃）
		qmNap := makeQMString(map[int]int{
			36: 10, 40: 10, 46: 10, 47: 10, // 09:00..12:00
			// slots 48..53 (12:00..13:30) 静默 90m
			54: 10, 56: 10, 60: 10, // 13:30..15:15
		})
		oqNap := makeOQMask(makeRangeSlots(32, 88)...)

		seedDays := map[string]any{
			dayMinus2.Format("2006-01-02"): map[string]any{
				"date": dayMinus2.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:ee:01:01": map[string]any{
						"ip": "192.168.1.201", "mac": "00:03:93:ee:01:01", "name": "iPhone-Yest", "role": "mobile",
						"fg": 105, "up": 50000, "dn": 1500000, "qm": qmD2,
						"hm":   [24]int{0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60, 15},
						"apps": map[string]any{"YouTube": map[string]any{"n": "YouTube", "c": "video", "fg": 105, "sc": 2, "lm": 60, "up": 50000, "dn": 1500000, "pb": 1550000}},
					},
				},
			},
			dayYest.Format("2006-01-02"): map[string]any{
				"date": dayYest.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:ee:01:01": map[string]any{
						"ip": "192.168.1.201", "mac": "00:03:93:ee:01:01", "name": "iPhone-Yest", "role": "mobile",
						"fg": 140, "up": 80000, "dn": 4000000, "pb": 3000000, "db": 1080000, "sup": 4096, "sdn": 8192,
						"qm": qmYest, "oq": oqYest,
						"hm":   [24]int{20, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60, 30},
						"ff":   436, "lf": 1230, "fa": "微信", "la": "哔哩哔哩 Bilibili",
						"apps": map[string]any{
							"哔哩哔哩 Bilibili": map[string]any{"n": "哔哩哔哩 Bilibili", "c": "video", "fg": 110, "sc": 2, "lm": 90, "up": 60000, "dn": 3500000, "pb": 3000000, "db": 560000, "pp": "晚间 18-24"},
							"微信":            map[string]any{"n": "微信", "c": "social", "fg": 30, "sc": 1, "lm": 30, "up": 20000, "dn": 500000, "db": 520000, "pp": "上午 06-12"},
						},
					},
					"mac:00:03:93:ee:01:03": map[string]any{
						"ip": "192.168.1.203", "mac": "00:03:93:ee:01:03", "name": "iPhone-NapYest", "role": "mobile",
						"fg": 60, "up": 20000, "dn": 800000, "qm": qmNap, "oq": oqNap,
						"ff": 541, "lf": 916, "fa": "微信", "la": "微信",
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 10, 10, 0, 10, 10, 10},
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 60}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayYest.Add(23 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 512<<10)

		// 今天 (2026-11-30):
		// - iPhone-Yest 08:30 离家，14:00 仍外出 (今天 away!)，且今天 08:00 刷了 GitHub (绝对不能混入 yesterday!)
		// - iPhone-OnlyToday 仅今天活跃 20m（昨天零记录，不应出现在 yesterday 全屋概览！）
		emitProfileMinutes(t, setNow, setConns, c, dayToday, 8*60, 10, "192.168.1.201", "api.github.com", true, 24*1024, 120*1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayToday, 8*60+30, "192.168.1.201", "12-courier.push.apple.com", 512, 1024)
		emitProfileMinutes(t, setNow, setConns, c, dayToday, 13*60, 20, "192.168.1.202", "www.youtube.com", true, 16*1024, 240*1024)
		setNow(dayToday.Add(14 * time.Hour))
		setConns([]mockConn{sMC("live-today-only", "192.168.1.202", "203.0.113.20", "www.youtube.com", 16*1024, 240*1024, dayToday.Add(14*time.Hour))})
		chk(t, c.SampleActiveConnections(t.Context()), "sample today")

		// 1. 昨日单设备画像：严格只包含昨日数据，不含今日 GitHub，睡眠/离家/连屏/熬夜均对应昨日
		pYest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.201", audit.ProfileRangeYesterday)
		chk(t, pYest.Range == audit.ProfileRangeYesterday, "range must be yesterday", pYest.Range)
		chk(t, pYest.Storage.RetentionDays >= 14 && pYest.Storage.HotDays <= 14, "retentionDays must be >= 14", pYest.Storage)
		chk(t, pYest.TotalForegroundMinutes == 140, "yesterday fg must be 140 (no today leak)", pYest.TotalForegroundMinutes)
		chk(t, pYest.UploadBytes == 80000 && pYest.DownloadBytes == 4000000, "yesterday bytes", pYest.UploadBytes, pYest.DownloadBytes)
		chk(t, pYest.Shadow.OffScreenUploadBytes == 4096 && pYest.Shadow.OffScreenDownloadBytes == 8192, "yesterday shadow", pYest.Shadow)
		chk(t, !slices.ContainsFunc(pYest.TopApps, func(a audit.DeviceAppStat) bool { return a.AppName == "GitHub" }), "today app must not leak into yesterday", pYest.TopApps)
		chk(t, slices.ContainsFunc(pYest.TopApps, func(a audit.DeviceAppStat) bool { return a.AppName == "哔哩哔哩 Bilibili" && a.ForegroundMinutes == 110 }), "yesterday top app", pYest.TopApps)
		// 昨日时间轴不应包含今日 08:00 的 10m
		chk(t, pYest.HourlyTimeline[8].ForegroundMinutes == 0 && pYest.HourlyTimeline[19].ForegroundMinutes == 60, "yesterday hourly timeline", pYest.HourlyTimeline[8], pYest.HourlyTimeline[19])
		// 昨日睡眠：Day-2 -> Day-1 (completed, sleepDate == yesterdayStr, never pending)
		chk(t, pYest.Circadian.SleepStatus == "completed" && pYest.Circadian.SleepDate == dayYest.Format("2006-01-02"), "yesterday sleep pair", pYest.Circadian)
		chk(t, pYest.Circadian.BedtimeNextDay && pYest.Circadian.WakeTime == "07:15", "yesterday sleep wake", pYest.Circadian)
		// 昨日离家：returned (而非今天的 away!)
		chk(t, pYest.Circadian.AwayStatus == "returned" && pYest.Circadian.LeaveHomeTime != "" && pYest.Circadian.ReturnHomeTime != "", "yesterday away must be returned, not today's away", pYest.Circadian)
		// 昨日凌晨熬夜 & 连续熬夜天数 (yesterday 20m + dayMinus2 30m -> streak 2)
		chk(t, pYest.Circadian.PostMidnightMinutes == 20 && pYest.Circadian.LateNightStreakDays == 2, "yesterday postMidnight & streak", pYest.Circadian)
		// 昨日最长连屏
		chk(t, pYest.Circadian.LongestStretch != nil && pYest.Circadian.LongestStretch.Date == dayYest.Format("2006-01-02") && pYest.Circadian.LongestStretch.Minutes == 90, "yesterday longest stretch", pYest.Circadian.LongestStretch)
		// 昨日跳过 FirstSeenApps
		chk(t, pYest.FactualMetrics != nil && len(pYest.FactualMetrics.FirstSeenApps) == 0, "yesterday skips FirstSeenApps", pYest.FactualMetrics)
		// 昨日离线 AI 摘要包含 "昨日"
		aiYest := audit.NewAdvisor(config.AuditAIConfig{}).SummarizeDeviceProfile(t.Context(), pYest, "")
		chk(t, aiYest.OK && strings.Contains(aiYest.Summary, "昨日"), "offline AI window label yesterday", aiYest.Summary)

		// 昨日午休检测 + fallback wake/sleep 必须来自昨日 rollup（09:00..15:15），不可串入今日数据
		pNap := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.203", audit.ProfileRangeYesterday)
		chk(t, pNap.Circadian.MiddayRest != nil && pNap.Circadian.MiddayRest.Detected && pNap.Circadian.MiddayRest.StartTime == "12:00" && pNap.Circadian.MiddayRest.EndTime == "13:30", "yesterday midday rest", pNap.Circadian.MiddayRest)
		chk(t, pNap.Circadian.SleepStatus == "insufficient" && pNap.Circadian.WakeTime == "09:00" && pNap.Circadian.SleepTime == "15:15", "yesterday fallback wake/sleep from yesterdayRollup", pNap.Circadian)

		// 2. 昨日全屋概览：仅含昨日活跃设备，Presence 反映昨日历史在/离家（returned，而非今天的 away!）
		ovYest := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeYesterday)
		chk(t, ovYest.Range == audit.ProfileRangeYesterday, "ov yesterday range", ovYest.Range)
		chk(t, !slices.ContainsFunc(ovYest.Devices, func(d audit.HouseDeviceProfileCard) bool { return d.DeviceIP == "192.168.1.202" }), "today-only device must not appear in yesterday overview", ovYest.Devices)
		chk(t, ovYest.Presence != nil && ovYest.Presence.AwayCount == 0 && ovYest.Presence.AtHomeCount == 2, "yesterday presence must reflect historical returned/at_home, not live today away", ovYest.Presence)
		chk(t, slices.ContainsFunc(ovYest.Presence.PortableDevices, func(pd audit.HouseDevicePresence) bool {
			return pd.DeviceIP == "192.168.1.201" && pd.Status == "returned"
		}), "yesterday portable device returned", ovYest.Presence.PortableDevices)

		// 对比：today / 24h / 7d / 14d 的 Presence 必须保持今日实时在场（iPhone-Yest 仍 away!）
		for _, liveRng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h, audit.ProfileRange7d, audit.ProfileRange14d} {
			ovLive := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, liveRng)
			chk(t, ovLive.Presence != nil && slices.ContainsFunc(ovLive.Presence.PortableDevices, func(pd audit.HouseDevicePresence) bool {
				return pd.DeviceIP == "192.168.1.201" && pd.Status == "away" && pd.LeaveHomeTime == "08:30"
			}), "live today presence on non-yesterday range", liveRng, ovLive.Presence)
		}
	})

	t.Run("yesterday_live_ring_overlap_sessions_and_fallback_without_today_leak", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t, "1890000000 00:03:93:ee:02:01 192.168.1.211 iPhone-RingOverlap *\n", dayYest.Add(22*time.Hour))
		// 昨日 22:00..22:19 活跃 20m（在今日 10:00 时仍处于近 24h 环形缓冲区内）
		emitProfileMinutes(t, setNow, setConns, c, dayYest, 22*60, 20, "192.168.1.211", "www.youtube.com", true, 16*1024, 240*1024)
		// 今日 09:00..09:14 活跃 15m（绝不能混入 yesterday 的 SessionsTimeline 或 TotalForegroundMinutes！）
		emitProfileMinutes(t, setNow, setConns, c, dayToday, 9*60, 15, "192.168.1.211", "api.github.com", true, 16*1024, 120*1024)
		setNow(dayToday.Add(10 * time.Hour))

		// 删除历史文件以触发「无昨日 rollup 时回退到 24h live 环昨日重叠段」路径
		_ = os.Remove(histPath)
		c.SetProfileHistoryPathForTest(histPath, 512<<10)

		pYest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.211", audit.ProfileRangeYesterday)
		chk(t, pYest.TotalForegroundMinutes == 20, "fallback yesterday fg must be 20m (strictly yesterday slice)", pYest.TotalForegroundMinutes)
		chk(t, len(pYest.TopApps) == 1 && pYest.TopApps[0].AppName == "YouTube", "fallback yesterday app only YouTube", pYest.TopApps)
		chk(t, len(pYest.SessionsTimeline) == 1 && pYest.SessionsTimeline[0].AppName == "YouTube" && pYest.SessionsTimeline[0].Hour == 22, "yesterday sessions timeline must only contain yesterday overlap", pYest.SessionsTimeline)
		chk(t, pYest.HourlyTimeline[22].ForegroundMinutes == 20 && pYest.HourlyTimeline[9].ForegroundMinutes == 0, "yesterday hourly timeline no today bleed", pYest.HourlyTimeline[22], pYest.HourlyTimeline[9])
	})

	t.Run("retention_14d_pruning_7d_compat_person_union_and_cap_eviction_over_512_items", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 15, 20, 0, 0, 0, tz)
		cfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "p_14d", Name: "测试成员", DeviceIPs: []string{"192.168.1.221", "192.168.1.222"}},
				},
			},
		}
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:ee:03:01 192.168.1.221 MacBook-14d *\n"+
				"1890000000 00:03:93:ee:03:02 192.168.1.222 iPhone-14d *\n",
			now,
		)

		// 预置 17 天历史（offset 17..1，每天 .221 在 10:00 活跃 40m、.222 在 10:00 活跃 35m -> 单人小时并集 min(60, 75)=60m/天）
		seedDays := make(map[string]any, 17)
		for off := 17; off >= 1; off-- {
			dStr := now.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:ee:03:01": map[string]any{
						"ip": "192.168.1.221", "mac": "00:03:93:ee:03:01", "name": "MacBook-14d", "role": "desktop",
						"fg": 40, "up": 20000, "dn": 400000,
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 40},
						"apps": map[string]any{"GitHub": map[string]any{"n": "GitHub", "c": "ai_dev", "fg": 40}},
					},
					"mac:00:03:93:ee:03:02": map[string]any{
						"ip": "192.168.1.222", "mac": "00:03:93:ee:03:02", "name": "iPhone-14d", "role": "mobile",
						"fg": 35, "up": 15000, "dn": 300000,
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 35},
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 35}},
					},
				},
			}
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.AddDate(0, 0, -1).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 512<<10)

		// 今天给 .221 采样 5m (10:00..10:04)
		emitProfileMinutes(t, setNow, setConns, c, time.Date(2026, 12, 15, 0, 0, 0, 0, tz), 10*60, 5, "192.168.1.221", "api.github.com", true, 16*1024, 120*1024)
		setNow(now)
		c.FlushProfileHistory()

		p7d := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.221", audit.ProfileRange7d)
		p14d := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.221", audit.ProfileRange14d)

		// 淘汰门禁：热文件裁剪为 14 天（包含今天共 14 天），超龄 4 天在充裕磁盘上自动归档至月度压缩库
		chk(t, p14d.Storage.RetentionDays >= 14 && p14d.Storage.HotDays == 14 && p14d.Storage.HistoryDays >= 14, "14d hot window & adaptive retention", p14d.Storage)
		// 7d 向后兼容：仅汇总最近 7 天 (6*40 + 5 = 245m), DailyTrend == 7
		chk(t, len(p7d.DailyTrend) == 7 && p7d.TotalForegroundMinutes == 245, "7d backward compat (6*40+5=245)", len(p7d.DailyTrend), p7d.TotalForegroundMinutes)
		// 14d：汇总全部 14 天 (13*40 + 5 = 525m), DailyTrend == 14
		chk(t, len(p14d.DailyTrend) == 14 && p14d.TotalForegroundMinutes == 525, "14d full span (13*40+5=525)", len(p14d.DailyTrend), p14d.TotalForegroundMinutes)

		// 离线 AI 摘要 14d 标签
		ai14 := audit.NewAdvisor(config.AuditAIConfig{}).SummarizeDeviceProfile(t.Context(), p14d, "")
		chk(t, ai14.OK && strings.Contains(ai14.Summary, "过去 14 天"), "offline AI 14d window label", ai14.Summary)

		// 同人并集：yesterday == 60m (min(60, 40+35)), 7d == 6*60 + 5 = 365m, 14d == 13*60 + 5 = 785m
		ovYest := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRangeYesterday)
		ov7d := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange7d)
		ov14d := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange14d)
		chk(t, len(ovYest.Persons) == 1 && ovYest.Persons[0].TotalForegroundMinutes == 60 && ovYest.Persons[0].HourlySparkline[10] == 60, "person yesterday union", ovYest.Persons)
		chk(t, len(ov7d.Persons) == 1 && ov7d.Persons[0].TotalForegroundMinutes == 365, "person 7d union", ov7d.Persons)
		chk(t, len(ov14d.Persons) == 1 && ov14d.Persons[0].TotalForegroundMinutes == 785, "person 14d union", ov14d.Persons)

		// 内存分级配额 & 超 512 条历史淘汰防穿透（14 天 × 60 设备 = 840 条 -> 在 96KB 严格裁剪）
		chk(t, audit.DefaultProfileHistoryMaxBytes == 512<<10, "default maxBytes 512KB", audit.DefaultProfileHistoryMaxBytes)
		chk(t, audit.LowMemProfileHistoryMaxBytes == 128<<10, "lowmem maxBytes 128KB", audit.LowMemProfileHistoryMaxBytes)
		chk(t, audit.UltraLowMemProfileHistoryMaxBytes == 96<<10, "ultralow maxBytes 96KB", audit.UltraLowMemProfileHistoryMaxBytes)

		cUltra := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{LowMemory: new(true), MemTotalBytes: 224 << 20})
		ultraDir := t.TempDir()
		ultraHist := filepath.Join(ultraDir, "ultra-14d-840.json")
		srvU, setConnsU, _ := newMockClashServer(t, "")
		cUltra.SetEndpointsForTest([]string{srvU.URL}, "", filepath.Join(ultraDir, "state.json"))
		cUltra.SetLeaseFilesForTest(nil, filepath.Join(ultraDir, "no-arp"), filepath.Join(ultraDir, "no-hosts"))
		cUltra.SetProfileHistoryPathForTest(ultraHist, 0)
		cUltra.SetNowFuncForTest(func() time.Time { return now })

		bigDays := make(map[string]any, 14)
		for off := 13; off >= 0; off-- {
			dStr := now.AddDate(0, 0, -off).Format("2006-01-02")
			devs := make(map[string]any, 60)
			for i := range 60 {
				ip := fmt.Sprintf("192.168.50.%d", i+10)
				devs[ip] = map[string]any{
					"ip": ip, "name": fmt.Sprintf("Dev-%02d", i), "fg": 30 + (i % 10), "up": 20000, "dn": 300000,
					"apps": map[string]any{
						"AppA": map[string]any{"n": "AppA", "c": "ai_dev", "fg": 20, "st": []string{fmt.Sprintf("a%d.example.com", i), fmt.Sprintf("cdn-a%d.example.com", i)}},
						"AppB": map[string]any{"n": "AppB", "c": "video", "fg": 10, "st": []string{fmt.Sprintf("b%d.example.com", i), fmt.Sprintf("cdn-b%d.example.com", i)}},
						"AppC": map[string]any{"n": "AppC", "c": "social", "fg": 5, "st": []string{fmt.Sprintf("c%d.example.com", i), fmt.Sprintf("cdn-c%d.example.com", i)}},
					},
				}
			}
			bigDays[dStr] = map[string]any{"date": dStr, "devices": devs}
		}
		rawBig, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": bigDays})
		chk(t, len(rawBig) > 200<<10, "840-item seed must exceed 200KB", len(rawBig))
		testkit.WriteFile0600(t, ultraHist, rawBig)
		cUltra.SetProfileHistoryPathForTest(ultraHist, 0)
		setConnsU([]mockConn{sMC("u-1", "192.168.50.10", "203.0.113.10", "api.github.com", 16*1024, 96*1024, now)})
		chk(t, cUltra.SampleActiveConnections(t.Context()), "sample ultra")
		cUltra.FlushProfileHistory()
		fiU, err := os.Stat(ultraHist)
		chk(t, err == nil && fiU.Size() <= audit.UltraLowMemProfileHistoryMaxBytes, "840 items must be evicted down to <= 96KB without stalling at 512 iterations", fiU, err)
		testkit.AssertPerm0600(t, ultraHist)
	})

	t.Run("ipc_roundtrip_yesterday_and_14d", func(t *testing.T) {
		t.Parallel()
		col, _, cfg, _ := seedIPCCollector(t)
		sockPath := newTempSockPath(t)
		ipcSrv := audit.NewIPCServer(sockPath, col, func() *config.Config { return cfg }, nil)
		testkit.AssertNoErr(t, ipcSrv.Start(t.Context()))
		t.Cleanup(func() { _ = ipcSrv.Close(context.Background()) })

		cli := audit.NewIPCClient(sockPath)
		t.Cleanup(cli.Close)

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeYesterday, audit.ProfileRange14d} {
			prof, err := cli.BuildDeviceProfile(t.Context(), "192.168.1.50", rng)
			testkit.AssertNoErr(t, err)
			chk(t, prof != nil && prof.Range == rng && prof.Storage.RetentionDays >= 14, "IPC BuildDeviceProfile range", rng, prof)

			ov, err := cli.BuildHouseProfileOverview(t.Context(), rng)
			testkit.AssertNoErr(t, err)
			chk(t, ov != nil && ov.Range == rng, "IPC BuildHouseProfileOverview range", rng, ov)
		}
	})

	_ = math.Abs(0)
}
