// 文件职责：覆盖画像 7 天存储翻倍、跨零点当天 24h 时间轴重置、人口学历史基线融合与可操作建议、并发安全及 40 设备 1200 流性能基准。
package audit_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestProfileStorage_DoubledLimitsAcrossTiers(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024

	cDefault := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{
		LowMemory:     new(false),
		MemTotalBytes: 2048 * mib,
	})
	cLow := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{
		LowMemory:     new(true),
		MemTotalBytes: 400 * mib,
	})
	cUltra := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{
		LowMemory:     new(true),
		MemTotalBytes: 224 * mib,
	})

	chk(t, audit.DefaultProfileHistoryMaxBytes == 512<<10, "default const must be 512KB", audit.DefaultProfileHistoryMaxBytes)
	chk(t, audit.LowMemProfileHistoryMaxBytes == 128<<10, "lowmem const must be 128KB", audit.LowMemProfileHistoryMaxBytes)
	chk(t, audit.UltraLowMemProfileHistoryMaxBytes == 96<<10, "ultralow const must be 96KB", audit.UltraLowMemProfileHistoryMaxBytes)
	chk(t, cDefault.ProfileHistoryMaxBytes() == 512<<10, "default tier 512KB", cDefault.ProfileHistoryMaxBytes())
	chk(t, cLow.ProfileHistoryMaxBytes() == 128<<10, "lowmem tier 128KB", cLow.ProfileHistoryMaxBytes())
	chk(t, cUltra.ProfileHistoryMaxBytes() == 96<<10, "ultralow tier 96KB", cUltra.ProfileHistoryMaxBytes())

	dir := t.TempDir()
	histPath := filepath.Join(dir, "hist-512k.json")
	tz := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 11, 30, 14, 0, 0, 0, tz)
	srv, setConns, _ := newMockClashServer(t, "")
	cDefault.SetEndpointsForTest([]string{srv.URL}, "", filepath.Join(dir, "state.json"))
	cDefault.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	cDefault.SetProfileHistoryPathForTest(histPath, 0)
	cDefault.SetNowFuncForTest(func() time.Time { return now })

	// 写入约 ~350KB 的 12 天历史数据（介于旧上限 256KB 与新上限 512KB 之间），不应被过早淘汰。
	buildSeed := func(daysCount, devCount int) []byte {
		days := make(map[string]any, daysCount)
		for off := daysCount; off >= 1; off-- {
			dStr := now.AddDate(0, 0, -off).Format("2006-01-02")
			devs := make(map[string]any, devCount)
			for i := range devCount {
				ip := fmt.Sprintf("192.168.10.%d", i+10)
				apps := make(map[string]any, 6)
				for a := range 6 {
					appName := fmt.Sprintf("App-%d", a)
					apps[appName] = map[string]any{
						"n": appName, "c": "ai_dev", "fg": 15 + a, "sc": 2, "lm": 10,
						"up": 1024 * (a + 1), "dn": 64 * 1024 * (a + 1),
						"st": []string{fmt.Sprintf("sub%d-dev%d.example.com", a, i), fmt.Sprintf("cdn%d-dev%d.example.com", a, i)},
					}
				}
				devs[ip] = map[string]any{
					"ip": ip, "name": fmt.Sprintf("Device-%02d", i), "fg": 90,
					"up": 65536, "dn": 2048000, "hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 10, 15, 20, 15, 10, 10, 10},
					"apps": apps,
				}
			}
			days[dStr] = map[string]any{"date": dStr, "devices": devs}
		}
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": days})
		return raw
	}

	mediumSeed := buildSeed(12, 30)
	chk(t, len(mediumSeed) > 280<<10 && len(mediumSeed) < 490<<10, "medium seed size sanity", len(mediumSeed))
	testkit.WriteFile0600(t, histPath, mediumSeed)
	setConns([]mockConn{sMC("cap-ok", "192.168.10.10", "203.0.113.10", "api.github.com", 16*1024, 96*1024, now)})
	chk(t, cDefault.SampleActiveConnections(t.Context()), "sample medium")
	cDefault.FlushProfileHistory()
	fiMed, err := os.Stat(histPath)
	chk(t, err == nil && fiMed.Size() > 280<<10 && fiMed.Size() <= 512<<10, "512KB cap must retain >280KB history without premature eviction", fiMed, err)
	testkit.AssertPerm0600(t, histPath)

	rep := cDefault.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.10.10", audit.ProfileRange14d)
	chk(t, rep.Storage.MaxHistoryBytes == 512<<10 && rep.Storage.HistoryBytes == int(fiMed.Size()), "storage report 512KB", rep.Storage)

	// 写入超过 600KB 的历史并落盘，应被精确裁剪到 <= 512KB。
	oversizeSeed := buildSeed(13, 55)
	chk(t, len(oversizeSeed) > 580<<10, "oversize seed sanity", len(oversizeSeed))
	testkit.WriteFile0600(t, histPath, oversizeSeed)
	cDefault.SetProfileHistoryPathForTest(histPath, 0)
	setConns([]mockConn{sMC("cap-over", "192.168.10.10", "203.0.113.10", "api.github.com", 16*1024, 96*1024, now.Add(time.Minute))})
	chk(t, cDefault.SampleActiveConnections(t.Context()), "sample oversize")
	cDefault.FlushProfileHistory()
	fiOver, err := os.Stat(histPath)
	chk(t, err == nil && fiOver.Size() <= 512<<10 && fiOver.Size() > 350<<10, "oversize history trimmed to <= 512KB", fiOver, err)
	testkit.AssertPerm0600(t, histPath)
}

func TestProfileTimeline_ResetsToBrandNewDayAfterMidnight(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day1 := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	day2 := time.Date(2026, 12, 1, 0, 0, 0, 0, tz)

	nowFn, setNow, _ := newTestClock(day1.Add(10 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 256<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte("1890000000 00:03:93:aa:bb:01 192.168.1.90 iPhone-DayRoll *\n"))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// Day 1: 10:00–10:15 YouTube, 15:00–15:15 Bilibili, 23:55–23:59 GitHub
	emitProfileMinutes(t, setNow, setConns, c, day1, 10*60, 15, "192.168.1.90", "www.youtube.com", true, 24*1024, 300*1024)
	emitProfileMinutes(t, setNow, setConns, c, day1, 15*60, 15, "192.168.1.90", "www.bilibili.com", false, 16*1024, 280*1024)
	emitProfileMinutes(t, setNow, setConns, c, day1, 23*60+55, 5, "192.168.1.90", "api.github.com", true, 16*1024, 80*1024)

	// Day 1 15:20 时先验证本地 CST 小时桶准确落在 10 时与 15 时（绝非 UTC 偏移槽位 02 / 07）
	pDay1 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.90", audit.ProfileRange24h)
	chk(t, pDay1.HourlyTimeline[10].ForegroundMinutes == 15 && pDay1.HourlyTimeline[10].Bytes > 0, "day1 hour 10 local alignment", pDay1.HourlyTimeline[10])
	chk(t, pDay1.HourlyTimeline[15].ForegroundMinutes == 15 && pDay1.HourlyTimeline[15].Bytes > 0, "day1 hour 15 local alignment", pDay1.HourlyTimeline[15])

	// 场景 A：刚跨过 0 点（Day 2 00:01 CST），新一天尚无任何活动：
	// - today 模式时间轴必须严格清空为全新一天
	// - 24h 模式时间轴与 KPI 一致，保留近 24 小时滚动窗口内的昨日活动小时
	setNow(day2.Add(1 * time.Minute))
	pTodayIdle := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.90", audit.ProfileRangeToday)
	chk(t, len(pTodayIdle.HourlyTimeline) == 24 && len(pTodayIdle.SessionsTimeline) == 0, "midnight idle must clear today timeline", pTodayIdle.SessionsTimeline)
	for h := range 24 {
		chk(t, pTodayIdle.HourlyTimeline[h].ForegroundMinutes == 0 && pTodayIdle.HourlyTimeline[h].Bytes == 0, "midnight idle today hour must be zero", h, pTodayIdle.HourlyTimeline[h])
	}
	p24Idle := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.90", audit.ProfileRange24h)
	chk(t, len(p24Idle.HourlyTimeline) == 24 && len(p24Idle.SessionsTimeline) == 0, "midnight idle 24h timeline shape", p24Idle.SessionsTimeline)
	chk(t, p24Idle.TotalForegroundMinutes == 35 && len(p24Idle.TopApps) == 3, "24h rolling KPIs preserved after midnight", p24Idle.TotalForegroundMinutes, p24Idle.TopApps)
	chk(t, p24Idle.HourlyTimeline[10].ForegroundMinutes == 15 && p24Idle.HourlyTimeline[10].Bytes > 0, "24h rolling hour 10 preserved after midnight", p24Idle.HourlyTimeline[10])
	chk(t, p24Idle.HourlyTimeline[15].ForegroundMinutes == 15 && p24Idle.HourlyTimeline[15].Bytes > 0, "24h rolling hour 15 preserved after midnight", p24Idle.HourlyTimeline[15])
	chk(t, p24Idle.HourlyTimeline[23].ForegroundMinutes == 5 && p24Idle.HourlyTimeline[23].Bytes > 0, "24h rolling hour 23 preserved after midnight", p24Idle.HourlyTimeline[23])
	chk(t, p24Idle.HourlyTimeline[0].ForegroundMinutes == 0, "24h rolling hour 0 zero before new activity", p24Idle.HourlyTimeline[0])

	// 场景 B：跨零点连续会话（Day 2 00:00–00:03 继续使用 GitHub，随后 00:05 查看）
	emitProfileMinutes(t, setNow, setConns, c, day2, 0, 4, "192.168.1.90", "api.github.com", true, 16*1024, 96*1024)
	setNow(day2.Add(5 * time.Minute))

	pTodayNew := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.90", audit.ProfileRangeToday)
	chk(t, pTodayNew.HourlyTimeline[0].ForegroundMinutes == 4 && pTodayNew.HourlyTimeline[0].Bytes > 0, "day2 today hour 0 active", pTodayNew.HourlyTimeline[0])
	for h := 1; h < 24; h++ {
		chk(t, pTodayNew.HourlyTimeline[h].ForegroundMinutes == 0 && pTodayNew.HourlyTimeline[h].Bytes == 0, "day2 today future hours must be strictly zero", h, pTodayNew.HourlyTimeline[h])
	}
	chk(t, len(pTodayNew.SessionsTimeline) == 1 && pTodayNew.SessionsTimeline[0].StartMin == 0 && pTodayNew.SessionsTimeline[0].StartLabel == "00:00" && pTodayNew.SessionsTimeline[0].EndMin <= 10, "sessions clipped cleanly at 00:00", pTodayNew.SessionsTimeline)

	p24New := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.90", audit.ProfileRange24h)
	chk(t, p24New.HourlyTimeline[0].ForegroundMinutes == 4 && p24New.HourlyTimeline[0].Bytes > 0, "day2 24h hour 0 active", p24New.HourlyTimeline[0])
	chk(t, p24New.HourlyTimeline[10].ForegroundMinutes == 15 && p24New.HourlyTimeline[15].ForegroundMinutes == 15 && p24New.HourlyTimeline[23].ForegroundMinutes == 5, "day2 24h rolling yesterday hours preserved", p24New.HourlyTimeline)
	chk(t, len(p24New.SessionsTimeline) == 1 && p24New.SessionsTimeline[0].StartMin == 0 && p24New.SessionsTimeline[0].StartLabel == "00:00" && p24New.SessionsTimeline[0].EndMin <= 10, "24h today sessions clipped cleanly at 00:00", p24New.SessionsTimeline)
	chk(t, p24New.TotalForegroundMinutes >= 39 && len(p24New.TopApps) == 3, "24h app stats still include rolling window", p24New.TotalForegroundMinutes, p24New.TopApps)

	// 全屋概览：today 模式仅展示当天 00:00–24:00；24h 模式展示完整近 24 小时滚动分布（与 TotalMins 一致）
	ovToday := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	chk(t, len(ovToday.Devices) == 1 && ovToday.Devices[0].HourlySparkline[0] == 4, "house today sparkline hour 0", ovToday.Devices)
	for h := 1; h < 24; h++ {
		chk(t, ovToday.Devices[0].HourlySparkline[h] == 0 && ovToday.HourlyMatrix[0].Hours[h] == 0, "house today future hours must be zero", h)
	}
	ov24 := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, len(ov24.Devices) == 1 && ov24.Devices[0].HourlySparkline[0] == 4 && ov24.Devices[0].HourlySparkline[10] == 15 && ov24.Devices[0].HourlySparkline[15] == 15 && ov24.Devices[0].HourlySparkline[23] == 5, "house 24h sparkline includes rolling 24h hours", ov24.Devices[0].HourlySparkline)
	chk(t, ov24.HourlyMatrix[0].Hours == ov24.Devices[0].HourlySparkline && ov24.HourlyMatrix[0].TotalMins >= 39, "house 24h matrix matches rolling 24h total", ov24.HourlyMatrix[0])
}

func TestHouseProfileOverview_CoOccurrenceZeroSharedAppsNeverSerializesNullSlices(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	nowFn, setNow, _ := newTestClock(day.Add(10 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 256<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte(
		"1890000000 00:03:93:11:22:01 192.168.1.91 Dev-Alpha *\n"+
			"1890000000 00:03:93:11:22:02 192.168.1.92 Dev-Beta *\n",
	))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// 两台设备在完全相同时段活跃 25 分钟，但均仅访问未归类域名（共享已识别应用数为 0，timeSim=1.0 -> combined=0.70 >= 0.55）
	emitProfileMinutes(t, setNow, setConns, c, day, 10*60, 25, "192.168.1.91", "alpha.unknown1.example.com", false, 16*1024, 128*1024)
	emitProfileMinutes(t, setNow, setConns, c, day, 10*60, 25, "192.168.1.92", "beta.unknown2.example.com", false, 16*1024, 128*1024)
	setNow(day.Add(10*time.Hour + 30*time.Minute))

	for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h} {
		ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, rng)
		chk(t, len(ov.CoOccurrences) >= 1, "co-occurrence pair must be detected", rng, ov.CoOccurrences)
		chk(t, ov.CoOccurrences[0].SharedApps != nil && len(ov.CoOccurrences[0].SharedApps) == 0, "sharedApps must be non-nil empty slice", rng, ov.CoOccurrences[0])
		raw, err := json.Marshal(ov)
		chk(t, err == nil, err)
		chk(t, !strings.Contains(string(raw), ":null"), "overview JSON must never contain :null slice fields", rng, string(raw))
	}
}

func TestDeepPersona_HistoricalBaselineFusionAndActionableInsights(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day5 := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	nowFn, setNow, _ := newTestClock(day5.Add(10 * time.Minute))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	histPath := filepath.Join(dir, "hist.json")
	c.SetProfileHistoryPathForTest(histPath, 256<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte(
		"1890000000 00:03:93:88:11:01 192.168.1.81 MacBook-Dev *\n"+
			"1890000000 28:6c:07:88:11:02 192.168.1.82 Mi-Sensor *\n"+
			"1890000000 aa:bb:cc:88:11:03 192.168.1.83 Guest-Fresh *\n"+
			"1890000000 00:03:93:88:11:04 192.168.1.84 iPhone-Shopper *\n",
	))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// 为 192.168.1.81 预置前 4 天高密度工程/AI 历史（每天 60m GitHub + Claude + Cursor）
	seedDays := make(map[string]any, 4)
	for off := 4; off >= 1; off-- {
		dStr := day5.AddDate(0, 0, -off).Format("2006-01-02")
		seedDays[dStr] = map[string]any{
			"date": dStr,
			"devices": map[string]any{
				"mac:00:03:93:88:11:01": map[string]any{
					"ip": "192.168.1.81", "mac": "00:03:93:88:11:01", "name": "MacBook-Dev", "role": "desktop",
					"fg": 60, "up": 512 * 1024, "dn": 4 * 1024 * 1024, "pb": 4 * 1024 * 1024, "db": 512 * 1024,
					"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 20, 20},
					"apps": map[string]any{
						"GitHub":             map[string]any{"n": "GitHub", "c": "ai_dev", "fg": 25, "sc": 2, "lm": 15, "up": 200 * 1024, "dn": 1500 * 1024, "pb": 1700 * 1024},
						"Claude / Anthropic": map[string]any{"n": "Claude / Anthropic", "c": "ai_dev", "fg": 20, "sc": 2, "lm": 12, "up": 180 * 1024, "dn": 1500 * 1024, "pb": 1680 * 1024},
						"Cursor":             map[string]any{"n": "Cursor", "c": "ai_dev", "fg": 15, "sc": 2, "lm": 10, "up": 132 * 1024, "dn": 1000 * 1024, "pb": 1132 * 1024},
					},
				},
			},
		}
	}
	rawSeed, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": day5.Unix(), "days": seedDays})
	testkit.WriteFile0600(t, histPath, rawSeed)

	// Day 5 00:08 CST：MacBook-Dev 仅产生 1 分钟微信；Mi-Sensor 仅心跳；Guest-Fresh 1KB；iPhone-Shopper 使用京东+支付宝+自定义AI应用
	overPath := filepath.Join(dir, "custom-catalog.yaml")
	store := audit.NewAppCatalogStore(overPath, audit.WithBaseYAML(configs.DefaultAppCatalogYAML))
	_, err := store.UpsertOverrideItem(audit.AppCatalogUpsertRequest{
		Name: "内部研发平台", Category: string(audit.AppCategoryAIDev), Suffixes: []string{"gitlab.corp.example.com"},
	})
	chk(t, err == nil, err)
	c.SetAppCatalogStoreForTest(store)

	emitProfileMinutes(t, setNow, setConns, c, day5, 8, 1, "192.168.1.81", "wx.qq.com", false, 8*1024, 32*1024)
	setNow(day5.Add(9 * time.Minute))
	setConns([]mockConn{
		sMC("iot-hb", "192.168.1.82", "203.0.113.80", "api.io.mi.com", 512, 1024, day5.Add(9*time.Minute)),
		sMC("guest-1", "192.168.1.83", "203.0.113.81", "www.baidu.com", 512, 1024, day5.Add(9*time.Minute)),
	})
	chk(t, c.SampleActiveConnections(t.Context()), "sample iot & guest")

	emitProfileMinutes(t, setNow, setConns, c, day5, 10, 10, "192.168.1.84", "m.jd.com", false, 12*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, day5, 21, 8, "192.168.1.84", "render.alipay.com", false, 10*1024, 80*1024)
	emitProfileMinutes(t, setNow, setConns, c, day5, 30, 8, "192.168.1.84", "gitlab.corp.example.com", true, 16*1024, 96*1024)

	// 1. 跨零点后今日仅 1m，但融合 4 天历史后仍保持高置信研发画像 + KeyTakeaways + CareSuggestions
	pDev := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.81", audit.ProfileRangeToday)
	dpDev := pDev.DeepPersona
	chk(t, dpDev.HistoricalDaysUsed == 4 && dpDev.EffectiveMinutes >= 60, "fused 4 historical days", dpDev)
	chk(t, dpDev.DataQuality == "medium" || dpDev.DataQuality == "high", "not degraded to insufficient after midnight", dpDev)
	chk(t, dpDev.ConfidenceOverall >= 55, "overall confidence boosted by history", dpDev.ConfidenceOverall)
	chk(t, strings.Contains(dpDev.Occupation.Label, "工程") || strings.Contains(dpDev.Occupation.Label, "AI"), "retains dev occupation", dpDev.Occupation)
	chk(t, len(dpDev.KeyTakeaways) >= 2 && len(dpDev.CareSuggestions) >= 1, "actionable takeaways & care suggestions", dpDev.KeyTakeaways, dpDev.CareSuggestions)

	// 2. 纯 IoT 无历史前台仍保持 non_human
	pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.82", audit.ProfileRangeToday)
	chk(t, pIoT.DeepPersona.DataQuality == "non_human" && pIoT.DeepPersona.ConfidenceOverall >= 90, "iot non_human", pIoT.DeepPersona)

	// 3. 无历史新访客保持 insufficient & 低置信
	pGuest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.83", audit.ProfileRangeToday)
	chk(t, pGuest.DeepPersona.DataQuality == "insufficient" && pGuest.DeepPersona.ConfidenceOverall <= 35, "guest insufficient", pGuest.DeepPersona)

	// 4. 京东/支付宝与自定义词典类目回退贡献真实兴趣与权重
	pShop := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.84", audit.ProfileRangeToday)
	chk(t, len(pShop.DeepPersona.Interests) >= 2 && pShop.DeepPersona.ConfidenceOverall >= 40, "jd/alipay/custom category fallback", pShop.DeepPersona)
	chk(t, slices.ContainsFunc(pShop.TopApps, func(a audit.DeviceAppStat) bool { return a.AppName == "内部研发平台" }), "custom catalog app present", pShop.TopApps)

	// 5. 高并发 -race 验证
	raceN(8, func(g int) {
		for i := range 6 {
			switch (g + i) % 4 {
			case 0:
				_ = c.SampleActiveConnections(t.Context())
			case 1:
				_ = c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.81", audit.ProfileRangeToday)
			case 2:
				_ = c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
			default:
				_ = c.ReclassifyProfiles()
			}
		}
	})
}

func setupProfileBenchCollector(b *testing.B, devCount, flowsPerDev int) (*audit.Collector, func(time.Time), time.Time, string) {
	b.Helper()
	tz := time.FixedZone("CST", 8*3600)
	base := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	now := base.Add(18*time.Hour + 30*time.Minute)

	dir := b.TempDir()
	statePath := filepath.Join(dir, "audit-state.json")
	histPath := filepath.Join(dir, "profile-history.json")
	leasePath := filepath.Join(dir, "dhcp.leases")

	domains := []string{
		"api.github.com", "claude.ai", "www.youtube.com", "www.bilibili.com",
		"www.douyin.com", "www.xiaohongshu.com", "wx.qq.com", "h5.m.taobao.com",
		"m.jd.com", "store.steampowered.com", "www.feishu.cn", "www.notion.so",
		"www.zhihu.com", "weibo.com", "www.iqiyi.com", "music.163.com",
		"portal.unknown1.example.com", "edge.unknown2.example.com", "api.unknown3.example.com",
		"tracker.metrics.example.com",
	}
	appNames := []string{
		"GitHub", "Claude / Anthropic", "YouTube", "哔哩哔哩 Bilibili",
		"抖音", "小红书", "微信", "淘宝 / 天猫",
		"京东 JD", "Steam", "飞书", "Notion",
		"知乎", "微博", "爱奇艺", "网易云音乐",
	}
	appCats := []string{
		"ai_dev", "ai_dev", "video", "video",
		"video", "social", "social", "shopping",
		"shopping", "gaming", "ai_dev", "ai_dev",
		"social", "social", "video", "music",
	}

	var leases strings.Builder
	flows := make(map[string]any, devCount*flowsPerDev)
	profiles := make(map[string]any, devCount)
	curMin := now.Unix() / 60
	_, tzOff := now.Zone()
	curLocalHour := (now.Unix() + int64(tzOff)) / 3600

	for d := range devCount {
		ip := fmt.Sprintf("192.168.1.%d", 10+d)
		mac := fmt.Sprintf("00:03:93:aa:%02x:%02x", d/16, d%16)
		name := fmt.Sprintf("Device-%02d-MacBook", d)
		fmt.Fprintf(&leases, "1890000000 %s %s %s *\n", mac, ip, name)

		for f := range flowsPerDev {
			dom := domains[(d+f)%len(domains)]
			if f >= len(domains) {
				dom = fmt.Sprintf("sub%d-%d.service.example.com", d, f)
			}
			key := fmt.Sprintf("%s|%s|tcp", ip, dom)
			flows[key] = map[string]any{
				"key": key, "deviceIp": ip, "deviceName": name, "deviceMac": mac,
				"target": dom, "destIp": fmt.Sprintf("203.0.113.%d", (f%200)+1), "destPort": 443,
				"network": "tcp", "outbound": "Proxy", "chains": []string{"Proxy", "HK-1"},
				"uploadBytes": 64*1024 + f*1024, "downloadBytes": 512*1024 + f*4096,
				"connCount": 4 + (f % 8), "firstSeenUnix": now.Unix() - 3600, "lastSeenUnix": now.Unix() - int64(f%60),
				"arrivalsUnix": []int64{now.Unix() - 600, now.Unix() - 480, now.Unix() - 360, now.Unix() - 240, now.Unix() - 120},
			}
		}

		apps := make(map[string]any, len(appNames))
		for a, aname := range appNames {
			var bits [23]uint64
			for step := range 12 {
				m := curMin - int64((a*17+step*41)%900)
				slot := ((m % 1440) + 1440) % 1440
				bits[slot/64] |= uint64(1) << (uint(slot) % 64)
			}
			var hub, hdb, hpb [24]int64
			for h := 8; h <= 18; h++ {
				hub[h] = int64(16*1024 + a*1024)
				hdb[h] = int64(128*1024 + a*8192)
				hpb[h] = hub[h] + hdb[h]
			}
			apps[aname] = map[string]any{
				"n": aname, "c": appCats[a], "em": curMin, "he": curLocalHour, "b": bits,
				"hub": hub, "hdb": hdb, "hpb": hpb,
				"up": 256 * 1024, "dn": 2 * 1024 * 1024, "ls": now.Unix(), "ob": "Proxy",
				"st": []string{domains[a%len(domains)]},
				"tb": map[string]int64{domains[a%len(domains)]: 2 * 1024 * 1024},
			}
		}
		var hkb [24]uint32
		var hpb [24]int64
		for h := 8; h <= 18; h++ {
			hkb[h] = 2048
			hpb[h] = 2 * 1024 * 1024
		}
		profiles["mac:"+mac] = map[string]any{
			"ip": ip, "ips": []string{ip}, "name": name, "mac": mac, "role": "desktop",
			"em": curMin, "he": curLocalHour, "hk": hkb, "hpb": hpb, "pb": 22 * 1024 * 1024,
			"apps": apps, "ut": now.Unix(),
		}
	}

	histDays := make(map[string]any, 6)
	for off := 6; off >= 1; off-- {
		dStr := now.AddDate(0, 0, -off).Format("2006-01-02")
		devs := make(map[string]any, devCount)
		for d := range devCount {
			ip := fmt.Sprintf("192.168.1.%d", 10+d)
			mac := fmt.Sprintf("00:03:93:aa:%02x:%02x", d/16, d%16)
			devs["mac:"+mac] = map[string]any{
				"ip": ip, "mac": mac, "name": fmt.Sprintf("Device-%02d-MacBook", d), "role": "desktop",
				"fg": 120, "up": 1024 * 1024, "dn": 10 * 1024 * 1024, "pb": 8 * 1024 * 1024, "db": 3 * 1024 * 1024,
				"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 10, 15, 20, 15, 10, 10, 10, 10, 10, 10},
				"apps": map[string]any{
					"GitHub":  map[string]any{"n": "GitHub", "c": "ai_dev", "fg": 60, "sc": 3, "lm": 25, "up": 512 * 1024, "dn": 4 * 1024 * 1024},
					"YouTube": map[string]any{"n": "YouTube", "c": "video", "fg": 60, "sc": 3, "lm": 25, "up": 512 * 1024, "dn": 6 * 1024 * 1024},
				},
			}
		}
		histDays[dStr] = map[string]any{"date": dStr, "devices": devs}
	}

	stateBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "updatedUnix": now.Unix(), "flows": flows, "connCursors": map[string]any{}, "profiles": profiles,
	})
	histBytes, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": histDays})
	if err := os.WriteFile(leasePath, []byte(leases.String()), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(statePath, stateBytes, 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(histPath, histBytes, 0600); err != nil {
		b.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"connections":[]}`))
	}))
	b.Cleanup(srv.Close)

	nowFn, setNow, _ := newTestClock(now)
	c := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{LowMemory: new(false), MemTotalBytes: 2 << 30})
	c.SetEndpointsForTest([]string{srv.URL}, "", statePath)
	c.SetProfileHistoryPathForTest(histPath, 256<<10)
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	c.SetNowFuncForTest(nowFn)
	// Warm disk load once before timing loop
	_ = c.BuildDeviceProfile(b.Context(), &config.Config{}, "192.168.1.10", audit.ProfileRange24h)
	return c, setNow, now, "192.168.1.10"
}

func BenchmarkProfile_BuildDeviceProfile_40Devs1200Flows(b *testing.B) {
	c, _, _, targetIP := setupProfileBenchCollector(b, 40, 30)
	cfg := &config.Config{}
	b.ReportAllocs()
	for b.Loop() {
		rep := c.BuildDeviceProfile(b.Context(), cfg, targetIP, audit.ProfileRange24h)
		if rep == nil || len(rep.TopApps) == 0 {
			b.Fatal("empty profile")
		}
	}
}

func BenchmarkProfile_BuildDeviceProfile_40Devs1200Flows_Cold(b *testing.B) {
	c, setNow, now, targetIP := setupProfileBenchCollector(b, 40, 30)
	cfg := &config.Config{}
	step := 0
	b.ReportAllocs()
	for b.Loop() {
		// 每次切换不同分钟使任意按分钟快照缓存失效，真实衡量纯计算路径速度
		step = (step + 1) % 30
		setNow(now.Add(time.Duration(step) * time.Minute))
		rep := c.BuildDeviceProfile(b.Context(), cfg, targetIP, audit.ProfileRange24h)
		if rep == nil || len(rep.TopApps) == 0 {
			b.Fatal("empty profile")
		}
	}
}

func BenchmarkProfile_BuildHouseOverview_40Devs1200Flows(b *testing.B) {
	c, _, _, _ := setupProfileBenchCollector(b, 40, 30)
	cfg := &config.Config{}
	b.ReportAllocs()
	for b.Loop() {
		ov := c.BuildHouseProfileOverview(b.Context(), cfg, audit.ProfileRange24h)
		if ov == nil || ov.ActiveDeviceCount == 0 {
			b.Fatal("empty overview")
		}
	}
}

func BenchmarkProfile_BuildHouseOverview_40Devs1200Flows_Cold(b *testing.B) {
	c, setNow, now, _ := setupProfileBenchCollector(b, 40, 30)
	cfg := &config.Config{}
	step := 0
	b.ReportAllocs()
	for b.Loop() {
		step = (step + 1) % 30
		setNow(now.Add(time.Duration(step) * time.Minute))
		ov := c.BuildHouseProfileOverview(b.Context(), cfg, audit.ProfileRange24h)
		if ov == nil || ov.ActiveDeviceCount == 0 {
			b.Fatal("empty overview")
		}
	}
}

func TestProfileCircadian_LastInteractionNotTruncatedAndUsesLatestEnd(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)

	// Subcase 1: 碎片会话总数 > 130 条（跨早间 07:05 与晚间 19:40），验证 today / 24h / 7d 末次交互绝不在第 120 条被截断
	nowFn1, setNow1, _ := newTestClock(dayBase.Add(7 * time.Hour))
	srv1, setConns1, _ := newMockClashServer(t, "")
	c1, dir1 := newTestCollector(t, &config.Config{}, []string{srv1.URL}, "")
	c1.SetProfileHistoryPathForTest(filepath.Join(dir1, "hist1.json"), 256<<10)
	c1.SetLeaseFilesForTest(nil, filepath.Join(dir1, "no-arp"), filepath.Join(dir1, "no-hosts"))
	c1.SetNowFuncForTest(nowFn1)

	hosts1 := []string{"v26-dy.douyinvod.com", "www.xiaohongshu.com"}
	for step := range 68 {
		minOfDay := 7*60 + 5 + step*4 // 07:05 .. 11:33，每步 2 个 App 碎片块 = 136 块
		ts := dayBase.Add(time.Duration(minOfDay)*time.Minute + 5*time.Second)
		conns := make([]mockConn, 0, len(hosts1))
		for hi, h := range hosts1 {
			conns = append(conns, sMC(fmt.Sprintf("s1-%d-%d", step, hi), "192.168.1.147", "203.0.113.50", h, 16*1024, 180*1024, ts))
		}
		setNow1(ts)
		setConns1(conns)
		chk(t, c1.SampleActiveConnections(t.Context()), "sub1 sample step", step)
	}
	// 晚间 19:40 末次交互
	emitProfileMinutes(t, setNow1, setConns1, c1, dayBase, 19*60+40, 1, "192.168.1.147", "www.toutiao.com", false, 12*1024, 150*1024)
	setNow1(dayBase.Add(19*time.Hour + 42*time.Minute))

	for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h, audit.ProfileRange7d} {
		rep := c1.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.147", rng)
		chk(t, rep.Circadian.WakeTime == "07:05", rng, "wakeTime mismatch", rep.Circadian.WakeTime)
		chk(t, rep.Circadian.SleepTime == "19:41", rng, "sleepTime must not be truncated at 120 blocks", rep.Circadian.SleepTime)
		chk(t, len(rep.SessionsTimeline) > 120 && rep.SessionsTimeline[len(rep.SessionsTimeline)-1].EndLabel == "19:41", rng, "timeline truncated", len(rep.SessionsTimeline))
	}

	// Subcase 2: 长会话重叠时应按“结束时间最晚”判定末次交互（抖音 18:00-19:30 > QQ 18:15-18:16）
	nowFn2, setNow2, _ := newTestClock(dayBase.Add(18 * time.Hour))
	srv2, setConns2, _ := newMockClashServer(t, "")
	c2, dir2 := newTestCollector(t, &config.Config{}, []string{srv2.URL}, "")
	c2.SetProfileHistoryPathForTest(filepath.Join(dir2, "hist2.json"), 256<<10)
	c2.SetLeaseFilesForTest(nil, filepath.Join(dir2, "no-arp"), filepath.Join(dir2, "no-hosts"))
	c2.SetNowFuncForTest(nowFn2)

	for m := 18 * 60; m <= 19*60+30; m++ {
		ts := dayBase.Add(time.Duration(m)*time.Minute + 5*time.Second)
		conns := []mockConn{sMC(fmt.Sprintf("dy-%d", m), "192.168.1.148", "203.0.113.50", "v26-dy.douyinvod.com", 12*1024, 200*1024, ts)}
		if m >= 18*60+15 && m <= 18*60+16 {
			conns = append(conns, sMC(fmt.Sprintf("qq-%d", m), "192.168.1.148", "203.0.113.51", "api.qq.com", 8*1024, 60*1024, ts))
		}
		setNow2(ts)
		setConns2(conns)
		chk(t, c2.SampleActiveConnections(t.Context()), "sub2 overlap sample", m)
	}
	rep2 := c2.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.148", audit.ProfileRangeToday)
	chk(t, rep2.Circadian.SleepTime == "19:31" && rep2.Circadian.BedtimeApp == "抖音", "must pick latest END time session", rep2.Circadian.SleepTime, rep2.Circadian.BedtimeApp)

	// Subcase 3: 极端 > 400 条会话块时，SessionsTimeline 保留尾部最新 360 条，WakeTime 仍由全量 todayBounds 给出早间首条
	nowFn3, setNow3, _ := newTestClock(dayBase.Add(6 * time.Hour))
	srv3, setConns3, _ := newMockClashServer(t, "")
	c3, dir3 := newTestCollector(t, &config.Config{}, []string{srv3.URL}, "")
	c3.SetProfileHistoryPathForTest(filepath.Join(dir3, "hist3.json"), 256<<10)
	c3.SetLeaseFilesForTest(nil, filepath.Join(dir3, "no-arp"), filepath.Join(dir3, "no-hosts"))
	c3.SetNowFuncForTest(nowFn3)

	fiveApps := []string{"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com", "api.qq.com", "api.bilibili.com"}
	for step := range 85 {
		minOfDay := 6*60 + step*4 // 06:00 .. 11:36，每步 5 App = 425 块
		ts := dayBase.Add(time.Duration(minOfDay)*time.Minute + 5*time.Second)
		conns := make([]mockConn, 0, len(fiveApps))
		for hi, h := range fiveApps {
			conns = append(conns, sMC(fmt.Sprintf("s3-%d-%d", step, hi), "192.168.1.149", "203.0.113.50", h, 16*1024, 180*1024, ts))
		}
		setNow3(ts)
		setConns3(conns)
		chk(t, c3.SampleActiveConnections(t.Context()), "sub3 sample step", step)
	}
	emitProfileMinutes(t, setNow3, setConns3, c3, dayBase, 21*60+10, 2, "192.168.1.149", "www.iqiyi.com", false, 16*1024, 240*1024)
	setNow3(dayBase.Add(21*time.Hour + 15*time.Minute))

	rep3 := c3.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.149", audit.ProfileRange24h)
	chk(t, len(rep3.SessionsTimeline) == 360, "extreme session count must retain latest 360 blocks", len(rep3.SessionsTimeline))
	chk(t, rep3.SessionsTimeline[len(rep3.SessionsTimeline)-1].EndLabel == "21:12", "tail block must be evening session", rep3.SessionsTimeline[len(rep3.SessionsTimeline)-1])
	chk(t, rep3.Circadian.WakeTime == "06:00" && rep3.Circadian.SleepTime == "21:12", "untruncated todayBounds must preserve true first & last interaction", rep3.Circadian.WakeTime, rep3.Circadian.SleepTime)
}
