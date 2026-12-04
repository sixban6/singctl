// 文件职责：TDD 回归测试年龄推定稳定性（06:53/07:01 平滑连续、跨周期 14 天锚定不双算、insufficient 睡眠回退忽略、经验贝叶斯小样本收缩与多 MAC 确定性解析）。
package audit_test

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func buildAgeTestCollector(t *testing.T, leases string, initNow time.Time) (*audit.Collector, func(time.Time), func([]mockConn), string, string) {
	t.Helper()
	nowFn, setNow, _ := newTestClock(initNow)
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	histPath := filepath.Join(dir, "hist.json")
	statePath := filepath.Join(dir, "audit-state.json")
	c.SetEndpointsForTest([]string{srv.URL}, "", statePath)
	c.SetProfileHistoryPathForTest(histPath, 512<<10)
	c.SetNowFuncForTest(nowFn)
	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte(leases))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	return c, setNow, setConns, histPath, statePath
}

// buildSleepQMWithWake 生成一个白天活跃且指定起床分钟（04:00..12:00）与睡前分钟（20:00..23:59）的刻钟串。
func buildSleepQMWithWake(wakeMin, bedMin int) (string, [24]int, int16, int16) {
	slots := make(map[int]int)
	var hm [24]int
	wakeSlot := wakeMin / 15
	bedSlot := bedMin / 15
	for s := wakeSlot; s < min(96, wakeSlot+4); s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	for s := max(wakeSlot+4, 48); s < min(bedSlot, 56); s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	for s := max(0, bedSlot-3); s <= min(95, bedSlot); s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	return makeQMString(slots), hm, int16(wakeMin + 1), int16(bedMin + 1)
}

func youngAdultDailyApps() map[string]any {
	return map[string]any{
		"抖音":   map[string]any{"n": "抖音", "c": "video", "fg": 240, "sc": 6, "lm": 60, "up": 2 * 1024 * 1024, "dn": 80 * 1024 * 1024, "db": 82 * 1024 * 1024},
		"小红书":  map[string]any{"n": "小红书", "c": "social", "fg": 30, "sc": 2, "lm": 18, "up": 512 * 1024, "dn": 12 * 1024 * 1024, "db": 12 * 1024 * 1024},
		"今日头条": map[string]any{"n": "今日头条", "c": "other", "fg": 18, "sc": 2, "lm": 10, "up": 256 * 1024, "dn": 4 * 1024 * 1024, "db": 4 * 1024 * 1024},
		"京东":   map[string]any{"n": "京东", "c": "shopping", "fg": 15, "sc": 1, "lm": 15, "up": 256 * 1024, "dn": 5 * 1024 * 1024, "db": 5 * 1024 * 1024},
		"微信":   map[string]any{"n": "微信", "c": "social", "fg": 12, "sc": 3, "lm": 6, "up": 128 * 1024, "dn": 2 * 1024 * 1024, "db": 2 * 1024 * 1024},
		"QQ":   map[string]any{"n": "QQ", "c": "social", "fg": 10, "sc": 2, "lm": 6, "up": 128 * 1024, "dn": 2 * 1024 * 1024, "db": 2 * 1024 * 1024},
	}
}

func TestAgeStability_SmoothWakeTransitionAcross0700(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayToday := time.Date(2026, 12, 4, 0, 0, 0, 0, tz)
	now := dayToday.Add(10 * time.Hour)

	evalAtWakeMin := func(t *testing.T, wakeMin, bedMin int) *audit.DeviceProfileReport {
		t.Helper()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:cc:01:01 192.168.1.146 Phone-Smooth *\n",
			now,
		)
		qm, hm, ff, lf := buildSleepQMWithWake(wakeMin, bedMin)
		seedDays := make(map[string]any, 6)
		for off := 5; off >= 0; off-- {
			dStr := dayToday.AddDate(0, 0, -off).Format("2006-01-02")
			seedDays[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:cc:01:01": map[string]any{
						"ip": "192.168.1.146", "mac": "00:03:93:cc:01:01", "name": "Phone-Smooth", "role": "mobile",
						"fg": 325, "up": 4 * 1024 * 1024, "dn": 105 * 1024 * 1024, "db": 109 * 1024 * 1024,
						"hm": hm, "qm": qm, "ff": ff, "lf": lf, "fa": "抖音", "la": "抖音",
						"apps": youngAdultDailyApps(),
					},
				},
			}
		}
		raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": seedDays})
		chk(t, err == nil, err)
		testkit.WriteFile0600(t, histPath, raw)
		c.SetProfileHistoryPathForTest(histPath, 512<<10)
		return c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.146", audit.ProfileRange14d)
	}

	// 精确复现线上 06:53 (413m) -> 07:01 (421m) 跨越 07:00 场景：年龄波动必须 <= 2 岁（绝不允许 42->27 断崖）
	rep0653 := evalAtWakeMin(t, 6*60+53, 23*60+8)
	rep0701 := evalAtWakeMin(t, 7*60+1, 23*60+13)
	chk(t, rep0653.Circadian.SleepStatus == "completed" && rep0701.Circadian.SleepStatus == "completed", "both completed", rep0653.Circadian, rep0701.Circadian)
	diff0653To0701 := math.Abs(float64(rep0653.DeepPersona.AgeBracket.EstimatedAge - rep0701.DeepPersona.AgeBracket.EstimatedAge))
	chk(t, diff0653To0701 <= 2, "06:53 vs 07:01 must differ by <= 2 years", rep0653.DeepPersona.AgeBracket, rep0701.DeepPersona.AgeBracket)

	// 06:59 vs 07:00 1 分钟边界必须平滑（差值 <= 1 岁）
	rep0659 := evalAtWakeMin(t, 6*60+59, 23*60+10)
	rep0700 := evalAtWakeMin(t, 7*60+0, 23*60+10)
	diff1Min := math.Abs(float64(rep0659.DeepPersona.AgeBracket.EstimatedAge - rep0700.DeepPersona.AgeBracket.EstimatedAge))
	chk(t, diff1Min <= 1, "06:59 vs 07:00 1-min step must differ by <= 1 year", rep0659.DeepPersona.AgeBracket, rep0700.DeepPersona.AgeBracket)

	// 从 04:30 到 10:30 单调非增且总幅值受控（<= 7 岁），无任意小时断点
	sweepMins := []int{4*60 + 30, 5*60 + 30, 6*60 + 30, 6*60 + 53, 7*60 + 1, 7*60 + 30, 8*60 + 30, 10*60 + 30}
	ages := make([]int, len(sweepMins))
	for i, wm := range sweepMins {
		r := evalAtWakeMin(t, wm, 23*60+10)
		ages[i] = r.DeepPersona.AgeBracket.EstimatedAge
		if i > 0 {
			chk(t, ages[i] <= ages[i-1], "age must be monotonically non-increasing as wake gets later", sweepMins[i-1], ages[i-1], sweepMins[i], ages[i])
			chk(t, ages[i-1]-ages[i] <= 3, "adjacent wake sweep step must be smooth", sweepMins[i-1], ages[i-1], sweepMins[i], ages[i])
		}
	}
	chk(t, ages[0]-ages[len(ages)-1] <= 7, "total wake circadian swing must be bounded <= 7 yrs", ages)
}

func TestAgeStability_CrossRangeInvarianceAndNoDoubleCounting(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayToday := time.Date(2026, 12, 4, 0, 0, 0, 0, tz)
	now := dayToday.Add(9 * time.Hour)

	c, setNow, setConns, histPath, _ := buildAgeTestCollector(
		t,
		"1890000000 00:03:93:cc:02:01 192.168.1.147 Phone-Range *\n",
		dayToday.Add(7*time.Hour),
	)

	// 预置过去 6 天历史：其中昨日(off=1) 06:45 早起且重度小红书/京东/抖音，前几天 07:30 起床且有少量夜间活跃
	seedDays := make(map[string]any, 6)
	for off := 6; off >= 1; off-- {
		dStr := dayToday.AddDate(0, 0, -off).Format("2006-01-02")
		wakeM, bedM := 7*60+30, 23*60+20
		if off == 1 {
			wakeM, bedM = 6*60+45, 23*60+3
		}
		qm, hm, ff, lf := buildSleepQMWithWake(wakeM, bedM)
		if off >= 3 {
			hm[2] = 3 // 每晚 3 分钟凌晨，合计 12m（日均 2m/天，绝不应在 14d 被当作单日夜猫子）
		}
		seedDays[dStr] = map[string]any{
			"date": dStr,
			"devices": map[string]any{
				"mac:00:03:93:cc:02:01": map[string]any{
					"ip": "192.168.1.147", "mac": "00:03:93:cc:02:01", "name": "Phone-Range", "role": "mobile",
					"fg": 325, "up": 4 * 1024 * 1024, "dn": 105 * 1024 * 1024, "db": 109 * 1024 * 1024,
					"hm": hm, "qm": qm, "ff": ff, "lf": lf, "fa": "抖音", "la": "小红书",
					"apps": youngAdultDailyApps(),
				},
			},
		}
	}
	raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayToday.Add(-time.Hour).Unix(), "days": seedDays})
	chk(t, err == nil, err)
	testkit.WriteFile0600(t, histPath, raw)
	c.SetProfileHistoryPathForTest(histPath, 512<<10)

	// 今天仅 07:45-08:13 刷 29m 抖音（低于旧 fg==30 断崖）
	emitProfileMinutes(t, setNow, setConns, c, dayToday, 7*60+45, 29, "192.168.1.147", "www.douyin.com", false, 16*1024, 300*1024)
	setNow(now)

	ranges := audit.AllProfileRanges()
	reps := make(map[audit.DeviceProfileRange]*audit.DeviceProfileReport, len(ranges))
	for _, rng := range ranges {
		reps[rng] = c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.147", rng)
	}
	base := reps[audit.ProfileRange14d].DeepPersona
	chk(t, base.AgeBracket.EstimatedAge >= 24 && base.AgeBracket.EstimatedAge <= 36, "realistic young adult age", base.AgeBracket)
	for _, rng := range ranges {
		dp := reps[rng].DeepPersona
		chk(t, dp.AgeBracket.EstimatedAge == base.AgeBracket.EstimatedAge, "age must be range-invariant", rng, dp.AgeBracket, base.AgeBracket)
		chk(t, dp.Gender.Label == base.Gender.Label, "gender must be range-invariant", rng, dp.Gender, base.Gender)
		chk(t, dp.Occupation.Label == base.Occupation.Label, "occupation must be range-invariant", rng, dp.Occupation, base.Occupation)
		chk(t, dp.LifeStage == base.LifeStage, "lifeStage must be range-invariant", rng, dp.LifeStage, base.LifeStage)
		chk(t, dp.EffectiveMinutes == base.EffectiveMinutes, "effectiveMinutes must not double-count yesterday/today", rng, dp.EffectiveMinutes, base.EffectiveMinutes)
	}

	// 全屋总览在所有周期上与单机抽屉年龄完全一致
	for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRangeYesterday, audit.ProfileRange24h, audit.ProfileRange14d} {
		ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, rng)
		found := false
		for _, d := range ov.Devices {
			if d.DeviceIP == "192.168.1.147" {
				found = true
				chk(t, d.AgeBracket == base.AgeBracket.Label, "overview card age matches drawer", rng, d.AgeBracket, base.AgeBracket.Label)
			}
		}
		chk(t, found, "device present in overview", rng)
	}

	// 今日 fg 从 29m 跨到 31m 不触发旧 blend 0.80->0.35 断崖
	emitProfileMinutes(t, setNow, setConns, c, dayToday, 8*60+15, 2, "192.168.1.147", "www.douyin.com", false, 16*1024, 300*1024)
	setNow(now.Add(5 * time.Minute))
	repAfter30 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.147", audit.ProfileRangeToday)
	chk(t, math.Abs(float64(repAfter30.DeepPersona.AgeBracket.EstimatedAge-base.AgeBracket.EstimatedAge)) <= 1, "crossing fg=30 must not jump age", base.AgeBracket, repAfter30.DeepPersona.AgeBracket)

	// 14 天累计 28m 凌晨活跃（日均 2m/天）绝不可被当成单日 >=15m 夜猫子大幅拉低年龄
	build14dNight := func(nightPerDay int) int {
		cN, _, _, hPath, _ := buildAgeTestCollector(t, "1890000000 00:03:93:cc:02:09 192.168.1.161 Phone-14dNight *\n", now)
		days := make(map[string]any, 14)
		for off := 13; off >= 0; off-- {
			dStr := dayToday.AddDate(0, 0, -off).Format("2006-01-02")
			qm, hm, ff, lf := buildSleepQMWithWake(7*60+30, 23*60+10)
			hm[2] = nightPerDay
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:cc:02:09": map[string]any{
						"ip": "192.168.1.161", "mac": "00:03:93:cc:02:09", "name": "Phone-14dNight", "role": "mobile",
						"fg": 325, "up": 4 * 1024 * 1024, "dn": 105 * 1024 * 1024, "db": 109 * 1024 * 1024,
						"hm": hm, "qm": qm, "ff": ff, "lf": lf, "apps": youngAdultDailyApps(),
					},
				},
			}
		}
		b, mErr := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": days})
		chk(t, mErr == nil, mErr)
		testkit.WriteFile0600(t, hPath, b)
		cN.SetProfileHistoryPathForTest(hPath, 512<<10)
		return cN.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.161", audit.ProfileRange14d).DeepPersona.AgeBracket.EstimatedAge
	}
	ageZeroNight := build14dNight(0)
	ageLowAvgNight := build14dNight(2) // 14*2=28m 总和 > 旧阈值 20m，但日均 2m < 5m 起步阈值
	chk(t, ageZeroNight == ageLowAvgNight, "14d 2m/night (28m total) must not trigger single-day night-owl cliff", ageZeroNight, ageLowAvgNight)
}

func TestAgeStability_InsufficientSleepEarlyMorningPushIgnored(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 12, 4, 0, 0, 0, 0, tz)

	c, setNow, setConns, _, _ := buildAgeTestCollector(
		t,
		"1890000000 00:03:93:cc:03:01 192.168.1.148 Phone-NoPush *\n"+
			"1890000000 00:03:93:cc:03:02 192.168.1.149 Phone-EarlyPush *\n",
		dayBase.Add(5*time.Hour),
	)

	// Device B 在凌晨 05:10 仅有 2 分钟短暂亮屏/推送（无昨夜数据 -> SleepStatus == "insufficient"）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 5*60+10, 2, "192.168.1.149", "wx.qq.com", false, 12*1024, 60*1024)
	// 两台设备在上午 09:00..10:30 使用完全相同的年轻化应用（抖音 60m + 小红书 30m）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60, 60, "192.168.1.148", "www.douyin.com", false, 16*1024, 280*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60, 30, "192.168.1.148", "www.xiaohongshu.com", false, 14*1024, 200*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60, 60, "192.168.1.149", "www.douyin.com", false, 16*1024, 280*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60, 30, "192.168.1.149", "www.xiaohongshu.com", false, 14*1024, 200*1024)
	setNow(dayBase.Add(11 * time.Hour))

	repNoPush := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.148", audit.ProfileRangeToday)
	repPush := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.149", audit.ProfileRangeToday)

	chk(t, repNoPush.Circadian.SleepStatus == "insufficient" && repPush.Circadian.SleepStatus == "insufficient", "both single-day insufficient sleep", repNoPush.Circadian, repPush.Circadian)
	chk(t, repPush.Circadian.WakeTime == "05:10", "raw fallback wakeTime is 05:10", repPush.Circadian.WakeTime)
	diff := math.Abs(float64(repPush.DeepPersona.AgeBracket.EstimatedAge - repNoPush.DeepPersona.AgeBracket.EstimatedAge))
	chk(t, diff <= 1, "insufficient sleep 05:10 push must NOT trigger early-wake senior jump", repNoPush.DeepPersona.AgeBracket, repPush.DeepPersona.AgeBracket)
}

func TestAgeStability_SmallSampleShrinkageAndInsufficientAlignment(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 12, 4, 0, 0, 0, 0, tz)

	c, setNow, setConns, _, _ := buildAgeTestCollector(
		t,
		"1890000000 00:03:93:cc:04:01 192.168.1.151 Phone-Tiny2m *\n"+
			"1890000000 00:03:93:cc:04:02 192.168.1.152 Phone-SmallPDD *\n"+
			"1890000000 00:03:93:cc:04:03 192.168.1.153 Phone-SmallSteam *\n"+
			"1890000000 00:03:93:cc:04:04 192.168.1.154 Phone-LargeSenior *\n"+
			"1890000000 00:03:93:cc:04:05 192.168.1.155 Phone-LargeGamer *\n",
		dayBase.Add(9*time.Hour),
	)

	// 1. 仅 2m 今日头条 -> insufficient，Drawer 与 Overview 统一为待判定（不给虚假年龄）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60, 2, "192.168.1.151", "www.toutiao.com", false, 12*1024, 150*1024)
	// 2. 小样本 10m 拼多多 vs 10m Steam -> 经验贝叶斯向 ~31 岁先验收敛，不剧烈摆动
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+10, 10, "192.168.1.152", "mobile.yangkeduo.com", false, 12*1024, 150*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+25, 10, "192.168.1.153", "store.steampowered.com", true, 16*1024, 240*1024)
	// 3. 大样本 240m 银发组合 vs 240m 学生游戏组合 -> 充分收敛至真实年龄段
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60, 100, "192.168.1.154", "www.toutiao.com", false, 12*1024, 150*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+45, 80, "192.168.1.154", "mobile.yangkeduo.com", false, 12*1024, 150*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 13*60+10, 60, "192.168.1.154", "www.alihealth.cn", false, 10*1024, 90*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60, 140, "192.168.1.155", "store.steampowered.com", true, 20*1024, 300*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 12*60+30, 100, "192.168.1.155", "www.bilibili.com", false, 16*1024, 280*1024)
	setNow(dayBase.Add(16 * time.Hour))

	pTiny := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.151", audit.ProfileRangeToday)
	chk(t, pTiny.DeepPersona.DataQuality == "insufficient", "2m must be insufficient", pTiny.DeepPersona)
	chk(t, pTiny.DeepPersona.AgeBracket.EstimatedAge == 0 && pTiny.DeepPersona.AgeBracket.Label == "待判定", "insufficient age aligned to 待判定", pTiny.DeepPersona.AgeBracket)
	chk(t, pTiny.DeepPersona.Gender.Label == "待判定" && pTiny.DeepPersona.Occupation.Label == "待判定", "insufficient gender/occ aligned", pTiny.DeepPersona)
	ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	for _, d := range ov.Devices {
		if d.DeviceIP == "192.168.1.151" {
			chk(t, d.AgeBracket == "" && d.GenderLabel == "" && d.Occupation == "", "overview hides insufficient traits", d)
		}
	}

	pSmallPDD := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.152", audit.ProfileRangeToday)
	pSmallSteam := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.153", audit.ProfileRangeToday)
	chk(t, pSmallPDD.DeepPersona.AgeBracket.EstimatedAge <= 38, "10m PDD shrunk toward neutral prior", pSmallPDD.DeepPersona.AgeBracket)
	chk(t, pSmallSteam.DeepPersona.AgeBracket.EstimatedAge >= 26, "10m Steam shrunk toward neutral prior", pSmallSteam.DeepPersona.AgeBracket)
	chk(t, pSmallPDD.DeepPersona.AgeBracket.EstimatedAge-pSmallSteam.DeepPersona.AgeBracket.EstimatedAge <= 10, "small-sample spread bounded by shrinkage", pSmallPDD.DeepPersona.AgeBracket, pSmallSteam.DeepPersona.AgeBracket)

	pLargeSenior := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.154", audit.ProfileRangeToday)
	pLargeGamer := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.155", audit.ProfileRangeToday)
	chk(t, pLargeSenior.DeepPersona.AgeBracket.EstimatedAge >= 50, "large senior sample converges >= 50", pLargeSenior.DeepPersona.AgeBracket)
	chk(t, pLargeGamer.DeepPersona.AgeBracket.EstimatedAge <= 25, "large gamer sample converges <= 25", pLargeGamer.DeepPersona.AgeBracket)
}

func TestAgeStability_DeterministicMultiMACLookupAndConcurrentRace(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayToday := time.Date(2026, 12, 4, 0, 0, 0, 0, tz)
	now := dayToday.Add(14 * time.Hour)

	// 同一 IP 192.168.1.160 在历史中存在 8 个轮换随机 MAC：
	// 其中仅 mac:02:aa:bb:cc:dd:05 拥有最高 histFg (500m 抖音+小红书)，其余 7 个为极短旧 MAC (20m 今日头条/拼多多)。
	// 无确定性排序时 Go map 随机遍历会在不同重建周期在年轻/银发之间随机跳变。
	const targetIP = "192.168.1.160"
	seedHist := func(histPath string) {
		days := make(map[string]any, 4)
		for off := 4; off >= 1; off-- {
			dStr := dayToday.AddDate(0, 0, -off).Format("2006-01-02")
			devs := make(map[string]any, 8)
			for i := 1; i <= 8; i++ {
				mac := fmt.Sprintf("02:aa:bb:cc:dd:%02x", i)
				if i == 5 {
					devs["mac:"+mac] = map[string]any{
						"ip": targetIP, "mac": mac, "name": "Phone-Rotated", "role": "mobile",
						"fg": 125, "lt": dayToday.AddDate(0, 0, -off).Add(22 * time.Hour).Unix() / 60,
						"up": 2 * 1024 * 1024, "dn": 40 * 1024 * 1024, "db": 42 * 1024 * 1024,
						"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 15, 20, 20, 20, 0, 0, 0, 0, 0, 0, 0, 25, 25},
						"apps": map[string]any{
							"抖音":  map[string]any{"n": "抖音", "c": "video", "fg": 95, "up": 1024 * 1024, "dn": 30 * 1024 * 1024},
							"小红书": map[string]any{"n": "小红书", "c": "social", "fg": 30, "up": 512 * 1024, "dn": 10 * 1024 * 1024},
						},
					}
				} else {
					devs["mac:"+mac] = map[string]any{
						"ip": targetIP, "mac": mac, "name": "Phone-Rotated", "role": "mobile",
						"fg": 5, "lt": dayToday.AddDate(0, 0, -off).Add(6 * time.Hour).Unix() / 60,
						"up": 64 * 1024, "dn": 512 * 1024, "db": 576 * 1024,
						"hm": [24]int{0, 0, 0, 0, 0, 0, 5},
						"apps": map[string]any{
							"今日头条": map[string]any{"n": "今日头条", "c": "other", "fg": 5, "up": 64 * 1024, "dn": 512 * 1024},
						},
					}
				}
			}
			days[dStr] = map[string]any{"date": dStr, "devices": devs}
		}
		raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": now.Unix(), "days": days})
		chk(t, err == nil, err)
		testkit.WriteFile0600(t, histPath, raw)
	}

	seedState := func(statePath string) {
		curMin := now.Unix() / 60
		profs := make(map[string]any, 8)
		for i := 1; i <= 8; i++ {
			mac := fmt.Sprintf("02:aa:bb:cc:dd:%02x", i)
			ut := now.Unix() - int64((10-i)*3600)
			if i == 5 {
				ut = now.Unix() // 最新活跃 MAC
			}
			profs["mac:"+mac] = map[string]any{
				"ip": targetIP, "ips": []string{targetIP}, "name": fmt.Sprintf("Phone-MAC-%02d", i),
				"mac": mac, "role": "mobile", "em": curMin, "ut": ut,
			}
		}
		rawSt, err := json.Marshal(map[string]any{"schemaVersion": 2, "updatedUnix": now.Unix(), "flows": map[string]any{}, "connCursors": map[string]any{}, "profiles": profs})
		chk(t, err == nil, err)
		testkit.WriteFile0600(t, statePath, rawSt)
	}

	var expectedAge int
	var expectedGender, expectedOcc, expectedMAC string
	for run := range 25 {
		c, _, _, histPath, statePath := buildAgeTestCollector(t, "", now)
		seedState(statePath)
		seedHist(histPath)
		c.SetProfileHistoryPathForTest(histPath, 512<<10)
		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, targetIP, audit.ProfileRangeToday)
		dp := rep.DeepPersona
		if run == 0 {
			expectedAge = dp.AgeBracket.EstimatedAge
			expectedGender = dp.Gender.Label
			expectedOcc = dp.Occupation.Label
			expectedMAC = rep.DeviceMAC
			// 应确定性命中最新 state MAC 与最高 histFg (500m 抖音+小红书) 的 digest
			chk(t, expectedMAC == "02:aa:bb:cc:dd:05", "deterministic state multi-MAC lookup must pick latest UpdatedUnix", expectedMAC)
			chk(t, expectedAge >= 23 && expectedAge <= 34, "deterministic multi-MAC must select dominant 500m digest", dp.AgeBracket, dp.EffectiveMinutes)
		} else {
			chk(t, rep.DeviceMAC == expectedMAC && dp.AgeBracket.EstimatedAge == expectedAge && dp.Gender.Label == expectedGender && dp.Occupation.Label == expectedOcc,
				"repeated rebuilds must be 100% deterministic across map randomization", run, rep.DeviceMAC, dp.AgeBracket, expectedAge)
		}
	}

	// 并发竞态验证
	cRace, _, _, histPath, _ := buildAgeTestCollector(t, "", now)
	seedHist(histPath)
	cRace.SetProfileHistoryPathForTest(histPath, 512<<10)
	ranges := audit.AllProfileRanges()
	raceN(8, func(g int) {
		for i := range 6 {
			rng := ranges[(g+i)%len(ranges)]
			rep := cRace.BuildDeviceProfile(t.Context(), &config.Config{}, targetIP, rng)
			if rep == nil || rep.DeepPersona.AgeBracket.EstimatedAge != expectedAge {
				t.Errorf("concurrent age mismatch on %s: got %+v want %d", rng, rep.DeepPersona.AgeBracket, expectedAge)
			}
			if i%3 == 0 {
				_ = cRace.BuildHouseProfileOverview(t.Context(), &config.Config{}, rng)
			}
		}
	})
}
