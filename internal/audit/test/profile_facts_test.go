// 文件职责：覆盖 12 项高置信事实级遥测指标（全屋在/离家状态、最长连续刷屏、连续熬夜/零点后活跃、午休检测、上下行不对称比、后台/夜间高频唤醒、7日首现应用与异常直连IP、出口占比与疑似误走代理、连接重试风暴、耗流Top5与MB/min密度、OS生态识别、IPv4/IPv6双栈占比）及边界与并发竞态。
package audit_test

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestProfileFacts_All12MetricsAndBoundaries(t *testing.T) {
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

	t.Run("metrics_1_2_3_4_house_presence_longest_stretch_late_night_streak_midday_rest", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:dd:01:01 192.168.1.141 iPhone-Alice *\n"+
				"1890000000 00:03:93:dd:01:02 192.168.1.142 iPhone-Bob *\n"+
				"1890000000 28:6c:07:dd:01:03 192.168.1.143 Mi-Purifier *\n",
			dayT1.Add(1*time.Hour),
		)

		// 预置前 2 天（11-28, 11-29）Alice 均有 >= 10m 凌晨 00:30-05:00 活跃 -> 叠加今日凌晨应形成 LateNightStreakDays == 3
		makeQM := func(slotVals map[int]int) string {
			buf := make([]byte, 96)
			for i := range buf {
				buf[i] = '0'
			}
			const hex = "0123456789abcdef"
			for s, v := range slotVals {
				if s >= 0 && s < 96 && v > 0 {
					buf[s] = hex[min(15, v)]
				}
			}
			return string(buf)
		}
		seedDays := map[string]any{
			"2026-11-28": map[string]any{
				"date": "2026-11-28",
				"devices": map[string]any{
					"mac:00:03:93:dd:01:01": map[string]any{
						"ip": "192.168.1.141", "mac": "00:03:93:dd:01:01", "name": "iPhone-Alice", "role": "mobile",
						"fg": 30, "qm": makeQM(map[int]int{4: 12, 40: 10}), "hm": [24]int{0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 10},
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 30}},
					},
				},
			},
			"2026-11-29": map[string]any{
				"date": "2026-11-29",
				"devices": map[string]any{
					"mac:00:03:93:dd:01:01": map[string]any{
						"ip": "192.168.1.141", "mac": "00:03:93:dd:01:01", "name": "iPhone-Alice", "role": "mobile",
						"fg": 35, "qm": makeQM(map[int]int{5: 15, 88: 10}), "hm": [24]int{0, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10},
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 35}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(23 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// Day T+1 (11-30):
		// - Alice 01:00..01:14 (15m) 刷抖音 -> PostMidnightMinutes=15, LateNightStreakDays=3
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 1*60, 15, "192.168.1.141", "www.douyin.com", false, 16*1024, 300*1024)
		// - Alice & Bob 08:00..08:25 在家
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 8*60, 15, "192.168.1.141", "wx.qq.com", false, 12*1024, 60*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 8*60+10, 10, "192.168.1.142", "wx.qq.com", false, 12*1024, 60*1024)
		// - 09:00..11:30 两人同时离家（全屋空屋时段 >= 2h！）
		// - Alice 11:30 回家，11:30..12:14 (45m) 刷 B 站
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 11*60+30, 45, "192.168.1.141", "www.bilibili.com", false, 16*1024, 240*1024)
		// - Alice 12:15..13:30 (75m) 午休：前台完全静默，但 12:45 有息屏 Apple Push 确认人在家！
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 12*60+45, "192.168.1.141", "12-courier.push.apple.com", 512, 1024)
		// - Alice 13:30..14:30 (60m 含中间 2m 短暂停顿 -> 合并为 60m 最长连续刷屏！) 看 YouTube
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 13*60+30, 28, "192.168.1.141", "www.youtube.com", true, 24*1024, 512*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayT1, 14*60, 30, "192.168.1.141", "www.youtube.com", true, 24*1024, 512*1024)
		// - Bob 18:30 回家，18:30..20:30 两人全员在家
		for h := 15; h <= 20; h++ {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, h*60+15, "192.168.1.141", "12-courier.push.apple.com", 512, 1024)
		}
		for m := 18*60 + 30; m <= 20*60+15; m += 15 {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, m, "192.168.1.142", "12-courier.push.apple.com", 512, 1024)
		}
		// 同期保活 Alice 每 15 分钟在 18:30..20:15 都在家以形成 >= 1h 全员在家窗口
		for m := 18*60 + 30; m <= 20*60+15; m += 15 {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, m+1, "192.168.1.141", "12-courier.push.apple.com", 512, 1024)
		}
		// IoT 设备心跳（不应计入便携人体设备人数）
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 10*60, "192.168.1.143", "api.io.mi.com", 512, 1024)

		setNow(dayT1.Add(20*time.Hour + 30*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live")

		pAlice := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.141", audit.ProfileRangeToday)
		// #2 LongestStretch: 13:30..14:30 (bridging 2m pause 13:58-13:59 -> 60m, TopApp=YouTube)
		chk(t, pAlice.Circadian.LongestStretch != nil && pAlice.Circadian.LongestStretch.Minutes >= 58 && pAlice.Circadian.LongestStretch.TopApp == "YouTube", "longest stretch", pAlice.Circadian.LongestStretch)
		chk(t, pAlice.Circadian.LongestStretch.StartTime == "13:30" && pAlice.Circadian.LongestStretch.EndTime == "14:30", "longest stretch bounds", pAlice.Circadian.LongestStretch)
		// #3 PostMidnightMinutes & LateNightStreakDays
		chk(t, pAlice.Circadian.PostMidnightMinutes == 15 && pAlice.Circadian.LateNightStreakDays == 3, "post-midnight & 3-day streak", pAlice.Circadian)
		// #4 MiddayRest (12:15..13:30 = 75m while LAN confirmed at home!)
		chk(t, pAlice.Circadian.MiddayRest != nil && pAlice.Circadian.MiddayRest.Detected && pAlice.Circadian.MiddayRest.Minutes >= 70 && pAlice.Circadian.MiddayRest.Minutes <= 80, "midday rest detected at home", pAlice.Circadian.MiddayRest)

		// Bob 白天完全不在家（08:20..18:30 离线）-> 绝不能误报午休！
		pBob := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.142", audit.ProfileRangeToday)
		chk(t, pBob.Circadian.MiddayRest == nil || !pBob.Circadian.MiddayRest.Detected, "away user must NOT trigger middayRest", pBob.Circadian.MiddayRest)

		// #1 Whole-House Presence
		ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
		chk(t, ov.Presence != nil && len(ov.Presence.PortableDevices) == 2, "presence tracks 2 portable devices (excludes IoT)", ov.Presence)
		chk(t, ov.Presence.AtHomeCount == 2 && ov.Presence.AwayCount == 0, "both returned home", ov.Presence)
		chk(t, ov.Presence.EmptyHouseWindow != "" && strings.Contains(ov.Presence.EmptyHouseWindow, "08:30") && strings.Contains(ov.Presence.EmptyHouseWindow, "11:30"), "empty house window 08:30-11:30", ov.Presence)
		chk(t, ov.Presence.AllHomeWindow != "", "all home window detected", ov.Presence)
	})

	t.Run("metrics_5_to_12_factual_telemetry_and_boundaries", func(t *testing.T) {
		t.Parallel()
		now := dayT1.Add(16 * time.Hour)
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:dd:02:01 192.168.1.151 iPhone-Pro *\n"+
				"1890000000 28:6c:07:dd:02:02 192.168.1.152 Empty-Device *\n",
			dayT1.Add(2*time.Hour),
		)

		// 预置前 1 天历史仅含 微信（不含 YouTube -> 触发 #7 FirstSeenApps）
		seedDays := map[string]any{
			"2026-11-29": map[string]any{
				"date": "2026-11-29",
				"devices": map[string]any{
					"mac:00:03:93:dd:02:01": map[string]any{
						"ip": "192.168.1.151", "mac": "00:03:93:dd:02:01", "name": "iPhone-Pro", "role": "mobile",
						"fg": 20, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 20},
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 20}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(22 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 1) 凌晨 02:00..02:10 高频后台唤醒（Apple Push 8 次连接 -> #6 BackgroundWakeups + #11 Apple 生态）
		for i := range 8 {
			ts := dayT1.Add(2*time.Hour + time.Duration(i)*time.Minute)
			mc := sMC(fmt.Sprintf("push-%d", i), "192.168.1.151", "203.0.113.10", "12-courier.push.apple.com", 512, 1024, ts)
			setNow(ts)
			setConns([]mockConn{mc})
			chk(t, c.SampleActiveConnections(t.Context()), "push sample")
		}

		// 2) 10:00..10:15 构造 #8 疑似误走代理（国内 B站 CDN bilivideo.cn 走 Proxy-JP 出口 6MB）+ #12 IPv6 流量 + #10 耗流 Top5 & MB/min
		for i := range 10 {
			ts := dayT1.Add(10*time.Hour + time.Duration(i)*time.Minute)
			cBili := sMC(fmt.Sprintf("bili-leak-%d", i), "192.168.1.151", "203.0.113.20", "upos-sz-mirror.bilivideo.cn", 20*1024, 650*1024, ts)
			cBili.Chains = []string{"Proxy-JP", "#Proxy"}
			// YouTube 首次现身（IPv6 目标 2001:db8::88，大上行触发 #5 abnormal ratio >= 0.8 & Upload >= 20MB）
			cYT := sMC(fmt.Sprintf("yt-v6-%d", i), "192.168.1.151", "2001:db8::88", "www.youtube.com", 2600*1024, 500*1024, ts)
			cYT.Chains = []string{"Proxy-US", "#Proxy"}
			setNow(ts)
			setConns([]mockConn{cBili, cYT})
			chk(t, c.SampleActiveConnections(t.Context()), "bili+yt sample")
		}

		// 3) 11:00..11:15 构造 #9 连接重试风暴（15 次连接，每次仅 200B 下行 < 1500B）+ #7 异常直连 IP（200KB）
		for i := range 15 {
			ts := dayT1.Add(11*time.Hour + time.Duration(i)*time.Minute)
			cStorm := sMC(fmt.Sprintf("storm-%d", i), "192.168.1.151", "203.0.113.90", "blocked.retry.example.com", 1024, 200, ts)
			cStorm.Chains = []string{"Proxy-US"}
			conns := []mockConn{cStorm}
			if i == 0 {
				cRaw := sMC("raw-ip-1", "192.168.1.151", "198.51.100.77", "", 200*1024, 20*1024, ts)
				conns = append(conns, cRaw)
			}
			setNow(ts)
			setConns(conns)
			chk(t, c.SampleActiveConnections(t.Context()), "storm+rawip sample")
		}

		setNow(now)
		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.151", audit.ProfileRangeToday)
		fm := p.FactualMetrics
		chk(t, fm != nil, "factualMetrics must be populated")

		// #5 Upload/Download ratio (Upload ~26MB vs Download ~11.5MB -> ratio > 0.8 & Upload >= 20MB -> abnormal)
		chk(t, fm.UploadDownloadRatio >= 0.8 && fm.UploadRatioStatus == "abnormal", "#5 upload ratio abnormal", fm.UploadDownloadRatio, fm.UploadRatioStatus)

		// #6 Background / Night Wakeups (Apple Push 8 conns >= 5, isNight=true)
		chk(t, slices.ContainsFunc(fm.BackgroundWakeups, func(w audit.DeviceWakeupItem) bool {
			return strings.Contains(w.Target, "push.apple.com") && w.ConnCount >= 5 && w.IsNight
		}), "#6 background wakeups", fm.BackgroundWakeups)

		// #7 First-Seen Apps (YouTube absent from yesterday) & First-Seen Direct IPs (198.51.100.77)
		chk(t, slices.Contains(fm.FirstSeenApps, "YouTube"), "#7 firstSeenApps", fm.FirstSeenApps)
		chk(t, slices.ContainsFunc(fm.FirstSeenDirectIPs, func(d audit.DeviceDirectIPNovelty) bool {
			return d.Target == "198.51.100.77" && d.Bytes >= 64*1024
		}), "#7 firstSeenDirectIPs", fm.FirstSeenDirectIPs)

		// #8 Outbound Breakdown & Proxy Leak Suspects (bilivideo.cn >= 2MB on non-direct outbound)
		chk(t, len(fm.OutboundBreakdown) >= 2, "#8 outbound breakdown", fm.OutboundBreakdown)
		sumShare := 0.0
		for _, ob := range fm.OutboundBreakdown {
			sumShare += ob.SharePct
		}
		chk(t, sumShare >= 98 && sumShare <= 102, "#8 outbound shares sum ~100%", fm.OutboundBreakdown)
		chk(t, slices.ContainsFunc(fm.ProxyLeakSuspects, func(lk audit.DeviceProxyLeakItem) bool {
			return strings.Contains(lk.Target, "bilivideo.cn") && lk.Bytes >= 2*1024*1024
		}), "#8 proxy leak suspects", fm.ProxyLeakSuspects)

		// #9 Connection Retry Storms
		chk(t, slices.ContainsFunc(fm.RetryStorms, func(rs audit.DeviceRetryStormItem) bool {
			return rs.Target == "blocked.retry.example.com" && rs.ConnCount >= 12
		}), "#9 retry storms", fm.RetryStorms)

		// #10 Bandwidth Top 5 & DeviceAppStat.BytesPerMinMB (Category 必须为枚举键而非中文显示名，供前端 CATEGORY_COLORS 映射)
		chk(t, len(fm.TopBandwidthApps) >= 2 && fm.TopBandwidthApps[0].Bytes >= fm.TopBandwidthApps[1].Bytes && fm.TopBandwidthApps[0].BytesPerMinMB > 0, "#10 top bandwidth apps", fm.TopBandwidthApps)
		chk(t, fm.TopBandwidthApps[0].Category == string(audit.AppCategoryVideo), "#10 TopBandwidthApps.Category must be enum key (video)", fm.TopBandwidthApps[0])
		validCats := []string{"video", "social", "ai_dev", "shopping", "gaming", "music", "gaming_music", "system", "other"}
		for _, ba := range fm.TopBandwidthApps {
			chk(t, slices.Contains(validCats, ba.Category), "#10 category must be valid enum key", ba)
		}
		chk(t, slices.ContainsFunc(p.TopApps, func(a audit.DeviceAppStat) bool { return a.BytesPerMinMB > 0 }), "#10 DeviceAppStat.BytesPerMinMB", p.TopApps)

		// #11 OS / Ecosystem Identification
		chk(t, strings.Contains(fm.Ecosystem, "Apple") && fm.EcosystemConfidence >= 70 && len(fm.EcosystemEvidence) >= 1, "#11 ecosystem", fm.Ecosystem, fm.EcosystemConfidence, fm.EcosystemEvidence)

		// #12 IPv4 / IPv6 Dual-Stack Share
		chk(t, fm.IPv4Bytes > 0 && fm.IPv6Bytes > 0 && fm.IPv4Conns > 0 && fm.IPv6Conns > 0, "#12 ipv4/ipv6 dual-stack", fm)
		chk(t, fm.IPv6SharePct > 10 && fm.IPv6SharePct < 99, "#12 ipv6 share pct", fm.IPv6SharePct)

		// Empty device boundary: zero traffic must not panic or divide by zero
		pEmpty := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.152", audit.ProfileRangeToday)
		chk(t, pEmpty.FactualMetrics != nil && pEmpty.FactualMetrics.UploadRatioStatus == "normal" && pEmpty.FactualMetrics.IPv6SharePct == 0, "empty device factualMetrics safe", pEmpty.FactualMetrics)

		// JSON 契约关键字段校验
		rawJSON, err := json.Marshal(p)
		chk(t, err == nil, err)
		s := string(rawJSON)
		for _, key := range []string{`"factualMetrics"`, `"uploadDownloadRatio"`, `"uploadRatioStatus"`, `"backgroundWakeups"`, `"firstSeenApps"`, `"firstSeenDirectIps"`, `"outboundBreakdown"`, `"proxyLeakSuspects"`, `"retryStorms"`, `"topBandwidthApps"`, `"bytesPerMinMb"`, `"ecosystem"`, `"ipv6SharePct"`} {
			chk(t, strings.Contains(s, key), "expected JSON key missing", key)
		}

		// 并发竞态验证
		raceN(6, func(g int) {
			for i := range 5 {
				rng := audit.ProfileRangeToday
				if (g+i)%3 == 1 {
					rng = audit.ProfileRange24h
				} else if (g+i)%3 == 2 {
					rng = audit.ProfileRange7d
				}
				rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.151", rng)
				if rep == nil || rep.FactualMetrics == nil {
					t.Errorf("concurrent factualMetrics nil")
				}
			}
		})
	})

	t.Run("7d_post_midnight_daily_avg_and_upload_ratio_elevated_and_no_cnn_false_positive", func(t *testing.T) {
		t.Parallel()
		now := dayT1.Add(15 * time.Hour)
		c, setNow, setConns, _ := newCol(t, "1890000000 00:03:93:dd:03:01 192.168.1.161 iPhone-Check *\n", now)
		// cnn.com 走 Proxy 5MB 绝不能因 ".cn" 误判为国内 CDN 误走代理！
		// 上行 5MB / 下行 10MB = 0.50 -> elevated (非 abnormal)
		for i := range 5 {
			ts := dayT1.Add(14*time.Hour + time.Duration(i)*time.Minute)
			mc := sMC(fmt.Sprintf("cnn-%d", i), "192.168.1.161", "203.0.113.55", "edition.cnn.com", 1024*1024, 2*1024*1024, ts)
			mc.Chains = []string{"Proxy-US", "#Proxy"}
			setNow(ts)
			setConns([]mockConn{mc})
			chk(t, c.SampleActiveConnections(t.Context()), "cnn sample")
		}
		setNow(now)
		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.161", audit.ProfileRangeToday)
		chk(t, p.FactualMetrics != nil, "fm non-nil")
		chk(t, len(p.FactualMetrics.ProxyLeakSuspects) == 0, "cnn.com must NOT false-positive as .cn leak", p.FactualMetrics.ProxyLeakSuspects)
		chk(t, math.Abs(p.FactualMetrics.UploadDownloadRatio-0.5) <= 0.05 && p.FactualMetrics.UploadRatioStatus == "elevated", "0.5 ratio -> elevated", p.FactualMetrics)
	})

	t.Run("house_presence_stays_live_today_on_7d_range_when_currently_away", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t, "1890000000 00:03:93:dd:04:01 192.168.1.171 iPhone-7dAway *\n", dayT1.Add(8*time.Hour))
		// 昨日完整返家外出（08:00->18:00），使得 7d 单设备 Circadian.AwayStatus == "returned"
		rangeSlots := func(lo, hi int) []int {
			out := make([]int, 0, hi-lo+1)
			for i := lo; i <= hi; i++ {
				out = append(out, i)
			}
			return out
		}
		seedDays := map[string]any{
			"2026-11-29": map[string]any{
				"date": "2026-11-29",
				"devices": map[string]any{
					"mac:00:03:93:dd:04:01": map[string]any{
						"ip": "192.168.1.171", "mac": "00:03:93:dd:04:01", "name": "iPhone-7dAway", "role": "mobile",
						"fg": 60, "oq": makeOQMask(append(rangeSlots(28, 31), rangeSlots(72, 84)...)...),
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 20},
						"apps": map[string]any{"微信": map[string]any{"n": "微信", "c": "social", "fg": 60}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(22 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 今天 08:30 离家，当前 13:00 仍外出（无活跃连接）
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 8*60+30, "192.168.1.171", "12-courier.push.apple.com", 512, 1024)
		setNow(dayT1.Add(13 * time.Hour))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live")

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h, audit.ProfileRange7d, audit.ProfileRange14d} {
			ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, rng)
			chk(t, ov.Presence != nil && ov.Presence.AwayCount == 1 && ov.Presence.AtHomeCount == 0, rng, "presence must reflect live away status on non-yesterday ranges", ov.Presence)
			chk(t, len(ov.Presence.PortableDevices) == 1 && ov.Presence.PortableDevices[0].Status == "away" && ov.Presence.PortableDevices[0].LeaveHomeTime == "08:30" && ov.Presence.PortableDevices[0].ReturnHomeTime == "", rng, "portable device live away fields", ov.Presence.PortableDevices)
		}
		ovYest := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeYesterday)
		chk(t, ovYest.Presence != nil && ovYest.Presence.AwayCount == 0 && ovYest.Presence.AtHomeCount == 1 && len(ovYest.Presence.PortableDevices) == 1 && ovYest.Presence.PortableDevices[0].Status == "returned", "yesterday presence reflects historical returned", ovYest.Presence)
	})
}

func TestProfileFacts_LastInteraction(t *testing.T) {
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

	makeQM := func(slotVals map[int]int) string {
		buf := make([]byte, 96)
		for i := range buf {
			buf[i] = '0'
		}
		const hex = "0123456789abcdef"
		for s, v := range slotVals {
			if s >= 0 && s < 96 && v > 0 {
				buf[s] = hex[min(15, v)]
			}
		}
		return string(buf)
	}

	t.Run("today_separates_bedtime_from_latest_and_ignores_infra", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:ee:01:01 192.168.1.181 iPhone-Latest *\n",
			dayT1.Add(20*time.Hour+45*time.Minute),
		)

		// 昨夜 23:30-23:44 刷 B站，入睡约 23:45
		qmT := makeQM(map[int]int{94: 15})
		seedDays := map[string]any{
			dayT.Format("2006-01-02"): map[string]any{
				"date": dayT.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:ee:01:01": map[string]any{
						"ip": "192.168.1.181", "mac": "00:03:93:ee:01:01", "name": "iPhone-Latest", "role": "mobile",
						"fg": 15, "qm": qmT, "oq": makeOQMask(94, 95),
						"lf": 23*60 + 45, "la": "哔哩哔哩",
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15},
						"apps": map[string]any{"哔哩哔哩": map[string]any{"n": "哔哩哔哩", "c": "video", "fg": 15}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(23*time.Hour + 50*time.Minute).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 今晨 07:30-07:33 唤醒，满足完整跨夜睡眠；随后 20:32 活跃微信；20:40 仅产生 infra 背景流
		for _, m := range []int{7*60 + 30, 7*60 + 31, 7*60 + 32, 7*60 + 33} {
			emitRawTrafficMin(t, setNow, setConns, c, dayT1, m, "192.168.1.181", "www.bilibili.com", 40*1024, 300*1024)
		}
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 20*60+32, "192.168.1.181", "weixin.qq.com", 32*1024, 64*1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 20*60+40, "192.168.1.181", "gateway.icloud.com", 32*1024, 64*1024)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 20*60+42, "192.168.1.181", "wx.qq.com", 100, 200) // 未达前台门控

		setNow(dayT1.Add(20*time.Hour + 45*time.Minute))
		setConns(nil)
		chk(t, c.SampleActiveConnections(t.Context()), "clear live")

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.181", audit.ProfileRangeToday)
		chk(t, p.Circadian.SleepStatus == "completed", "expected completed sleep", p.Circadian)
		chk(t, p.Circadian.SleepTime != "" && p.Circadian.SleepTime != "20:32", "bedtime stays last night", p.Circadian.SleepTime)
		chk(t, p.Circadian.LastInteractionTime == "20:32", "lastInteractionTime must be 20:32, got", p.Circadian.LastInteractionTime)
		chk(t, p.Circadian.LastInteractionDate == dayT1.Format("2006-01-02"), "lastInteractionDate today", p.Circadian.LastInteractionDate)
		chk(t, p.Circadian.LastInteractionApp != "" && !strings.Contains(strings.ToLower(p.Circadian.LastInteractionApp), "icloud"), "lastInteractionApp non-infra", p.Circadian.LastInteractionApp)
		loUnix := dayT1.Add(20*time.Hour + 32*time.Minute).Unix()
		chk(t, p.Circadian.LastInteractionUnix >= loUnix && p.Circadian.LastInteractionUnix < loUnix+60, "lastInteractionUnix within 20:32 minute", p.Circadian.LastInteractionUnix)
	})

	t.Run("yesterday_strictly_isolated_from_today", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath := newCol(t,
			"1890000000 00:03:93:ee:02:01 192.168.1.182 iPhone-Yest *\n",
			dayT1.Add(21*time.Hour),
		)
		seedDays := map[string]any{
			dayT.Format("2006-01-02"): map[string]any{
				"date": dayT.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:ee:02:01": map[string]any{
						"ip": "192.168.1.182", "mac": "00:03:93:ee:02:01", "name": "iPhone-Yest", "role": "mobile",
						"fg": 25, "qm": makeQM(map[int]int{92: 10}), "lf": 23*60 + 15, "la": "抖音",
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25},
						"apps": map[string]any{"抖音": map[string]any{"n": "抖音", "c": "video", "fg": 25}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(23*time.Hour + 20*time.Minute).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		// 今天 20:32 也有活跃，不能泄漏进昨日视图
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 20*60+32, "192.168.1.182", "www.bilibili.com", 40*1024, 300*1024)
		setNow(dayT1.Add(21 * time.Hour))

		pY := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.182", audit.ProfileRangeYesterday)
		chk(t, pY.Circadian.LastInteractionTime == "23:14" || pY.Circadian.LastInteractionTime == "23:15", "yesterday lastInteractionTime", pY.Circadian.LastInteractionTime)
		chk(t, pY.Circadian.LastInteractionDate == dayT.Format("2006-01-02"), "yesterday lastInteractionDate", pY.Circadian.LastInteractionDate)
		chk(t, pY.Circadian.LastInteractionApp == "抖音", "yesterday lastInteractionApp", pY.Circadian.LastInteractionApp)
	})

	t.Run("today_falls_back_to_latest_history_when_no_fg_today", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath := newCol(t,
			"1890000000 00:03:93:ee:03:01 192.168.1.183 iPhone-Fallback *\n",
			dayT1.Add(6*time.Hour),
		)
		seedDays := map[string]any{
			dayT.Format("2006-01-02"): map[string]any{
				"date": dayT.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:ee:03:01": map[string]any{
						"ip": "192.168.1.183", "mac": "00:03:93:ee:03:01", "name": "iPhone-Fallback", "role": "mobile",
						"fg": 18, "qm": makeQM(map[int]int{92: 10}), "lf": 23*60 + 11, "la": "小红书",
						"hm":   [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 18},
						"apps": map[string]any{"小红书": map[string]any{"n": "小红书", "c": "social", "fg": 18}},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayT.Add(23*time.Hour + 20*time.Minute).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.183", audit.ProfileRangeToday)
		chk(t, p.Circadian.LastInteractionDate == dayT.Format("2006-01-02"), "fallback to yesterday date", p.Circadian.LastInteractionDate)
		chk(t, p.Circadian.LastInteractionTime == "23:10", "fallback minute", p.Circadian.LastInteractionTime)
		chk(t, p.Circadian.LastInteractionApp == "小红书", "fallback app", p.Circadian.LastInteractionApp)
	})

	t.Run("multiday_and_legacy_qm_rollup_fallback", func(t *testing.T) {
		t.Parallel()
		dayOld := dayT.AddDate(0, 0, -2)
		c, _, _, histPath := newCol(t,
			"1890000000 00:03:93:ee:04:01 192.168.1.184 iPhone-Multi *\n",
			dayT1.Add(12*time.Hour),
		)
		seedDays := map[string]any{
			dayOld.Format("2006-01-02"): map[string]any{
				"date": dayOld.Format("2006-01-02"),
				"devices": map[string]any{
					"mac:00:03:93:ee:04:01": map[string]any{
						"ip": "192.168.1.184", "mac": "00:03:93:ee:04:01", "name": "iPhone-Multi", "role": "mobile",
						"fg": 10, "qm": makeQM(map[int]int{80: 5}), // 槽 80 (20:00), 无 lf 字段
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10},
						"apps": map[string]any{
							"系统推送": map[string]any{"n": "系统推送", "c": "system", "i": true, "fg": 20},
							"知乎":   map[string]any{"n": "知乎", "c": "social", "fg": 10},
						},
					},
				},
			},
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayOld.Add(21 * time.Hour).Unix(), "days": seedDays})
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 256<<10)

		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRange7d, audit.ProfileRange14d} {
			p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.184", rng)
			chk(t, p.Circadian.LastInteractionDate == dayOld.Format("2006-01-02"), rng, p.Circadian.LastInteractionDate)
			chk(t, p.Circadian.LastInteractionTime == "20:04", rng, p.Circadian.LastInteractionTime)
			chk(t, p.Circadian.LastInteractionApp == "知乎", rng, p.Circadian.LastInteractionApp)
		}
	})

	t.Run("non_human_iot_and_empty_device", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, _ := newCol(t,
			"1890000000 28:6c:07:ee:05:01 192.168.1.185 Mi-Purifier *\n"+
				"1890000000 00:03:93:ee:05:02 192.168.1.186 iPhone-Empty *\n",
			dayT1.Add(15*time.Hour),
		)
		emitRawTrafficMin(t, setNow, setConns, c, dayT1, 14*60+10, "192.168.1.185", "api.io.mi.com", 40*1024, 100*1024)
		setNow(dayT1.Add(15 * time.Hour))

		pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.185", audit.ProfileRangeToday)
		chk(t, pIoT.Circadian.LastInteractionTime == "" && pIoT.Circadian.LastInteractionUnix == 0, "IoT must omit last interaction", pIoT.Circadian)

		pEmpty := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.186", audit.ProfileRangeToday)
		chk(t, pEmpty.Circadian.LastInteractionTime == "" && pEmpty.Circadian.LastInteractionUnix == 0, "empty device safe", pEmpty.Circadian)
	})
}
