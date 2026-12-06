// 文件职责：TDD 验证年龄推断引擎 v2（抗国民 App 稀释、子域名与人生阶段强锚点、工作日/周末与在场/午休/切屏行为特征、Person 多端联合推理、置信区间校准与并发确定性）。
package audit_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func seedHistoryMapToCollector(t *testing.T, c *audit.Collector, histPath string, now time.Time, days map[string]any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"updatedUnix":   now.Unix(),
		"days":          days,
	})
	chk(t, err == nil, err)
	testkit.WriteFile0600(t, histPath, raw)
	c.SetProfileHistoryPathForTest(histPath, 512<<10)
}

func fullDayOQMask() string {
	all := make([]int, 96)
	for i := range 96 {
		all[i] = i
	}
	return makeOQMask(all...)
}

func workdayCommuteOQMask() string {
	// 06:00-08:30 (24..33) + 18:30-23:45 (74..95) 在家，08:30-18:30 离家通勤
	var on []int
	for s := 24; s <= 33; s++ {
		on = append(on, s)
	}
	for s := 74; s <= 95; s++ {
		on = append(on, s)
	}
	return makeOQMask(on...)
}

func middayNapQMandOQ(wakeMin, bedMin int) (string, string, [24]int) {
	// 上午 09:00..11:45 (36..46) + 下午 14:15..16:45 (57..66) 活跃，中间 12:00..14:15 (48..56, 135m) 前台静默且全天在线
	slots := make(map[int]int)
	var hm [24]int
	ws, bs := wakeMin/15, bedMin/15
	for s := ws; s < min(47, ws+4); s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	for s := 36; s <= 46; s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	for s := 57; s <= 66; s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	for s := max(67, bs-3); s <= min(95, bs); s++ {
		slots[s] = 10
		hm[s/4] += 10
	}
	return makeQMString(slots), fullDayOQMask(), hm
}

func TestAgeV2_ComprehensiveAccuracyAndFusion(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	// 2026-12-06 为周日；过去数日涵盖完整工作日（11-30..12-04）与周六（12-05）
	dayToday := time.Date(2026, 12, 6, 0, 0, 0, 0, tz)
	now := dayToday.Add(15 * time.Hour)

	t.Run("national_app_drowning_resistance_college", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:01:01 192.168.1.201 iPhone-College *\n",
			now,
		)
		days := make(map[string]any, 4)
		for off := 4; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			qm, hm, ff, lf := buildSleepQMWithWake(9*60+30, 23*60+55)
			// 01:00 深夜活跃，且含学信网/学习通 3m
			hm[1] = 20
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:01:01": map[string]any{
						"ip": "192.168.1.201", "mac": "00:03:93:f1:01:01", "name": "iPhone-College", "role": "mobile",
						"fg": 120, "qm": qm, "oq": workdayCommuteOQMask(), "ff": ff, "lf": lf, "hm": hm,
						"apps": map[string]any{
							"微信":      map[string]any{"n": "微信", "c": "social", "fg": 50, "sc": 6, "lm": 12},
							"抖音":      map[string]any{"n": "抖音", "c": "video", "fg": 40, "sc": 4, "lm": 15},
							"哔哩哔哩":    map[string]any{"n": "哔哩哔哩", "c": "video", "fg": 15, "sc": 2, "lm": 10},
							"Steam":   map[string]any{"n": "Steam", "c": "gaming", "fg": 12, "sc": 1, "lm": 12},
							"其他网站 / 服务": map[string]any{"n": "其他网站 / 服务", "c": "other", "fg": 3, "st": []string{"my.xuexin.com.cn", "mooc1.chaoxing.com"}},
						},
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.201", audit.ProfileRangeToday)
		ab := rep.DeepPersona.AgeBracket
		chk(t, ab.EstimatedAge >= 19 && ab.EstimatedAge <= 25, "college must resist WeChat+Douyin drowning", ab)
		chk(t, ab.AgeMin >= 14 && ab.AgeMax <= 30 && ab.AgeMax > ab.AgeMin && (ab.AgeMax-ab.AgeMin) <= 8, "college narrow credible interval", ab)
	})

	t.Run("wechat_subdomain_and_rhythm_split", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:02:01 192.168.1.202 Phone-Grandpa *\n"+
				"1890000000 00:03:93:f1:02:02 192.168.1.203 Phone-Worker *\n",
			now,
		)
		days := make(map[string]any, 6)
		for off := 6; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			qmNap, oqFull, hmA := middayNapQMandOQ(5*60+45, 21*60+20)
			qmB, hmB, ffB, lfB := buildSleepQMWithWake(7*60+45, 23*60+30)
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:02:01": map[string]any{
						"ip": "192.168.1.202", "mac": "00:03:93:f1:02:01", "name": "Phone-Grandpa", "role": "mobile",
						"fg": 100, "qm": qmNap, "oq": oqFull, "ff": 5*60 + 46, "lf": 21*60 + 21, "hm": hmA,
						"apps": map[string]any{
							"微信": map[string]any{"n": "微信", "c": "social", "fg": 60, "sc": 2, "lm": 45, "st": []string{"finder.video.qq.com", "mp.weixin.qq.com"}},
							"抖音": map[string]any{"n": "抖音", "c": "video", "fg": 40, "sc": 1, "lm": 40},
						},
					},
					"mac:00:03:93:f1:02:02": map[string]any{
						"ip": "192.168.1.203", "mac": "00:03:93:f1:02:02", "name": "Phone-Worker", "role": "mobile",
						"fg": 100, "qm": qmB, "oq": workdayCommuteOQMask(), "ff": ffB, "lf": lfB, "hm": hmB,
						"apps": map[string]any{
							"微信": map[string]any{"n": "微信", "c": "social", "fg": 60, "sc": 12, "lm": 8, "st": []string{"work.weixin.qq.com"}},
							"抖音": map[string]any{"n": "抖音", "c": "video", "fg": 40, "sc": 8, "lm": 6},
						},
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		repA := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.202", audit.ProfileRangeToday)
		repB := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.203", audit.ProfileRangeToday)
		chk(t, repA.DeepPersona.AgeBracket.EstimatedAge >= 48, "grandpa with Finder+nap+flat+early rise >= 48", repA.DeepPersona.AgeBracket)
		chk(t, repB.DeepPersona.AgeBracket.EstimatedAge >= 25 && repB.DeepPersona.AgeBracket.EstimatedAge <= 36, "worker with WorkWX+commute in 25..36", repB.DeepPersona.AgeBracket)
		chk(t, repA.DeepPersona.AgeBracket.EstimatedAge-repB.DeepPersona.AgeBracket.EstimatedAge >= 15, "same WeChat+Douyin volume must cleanly separate", repA.DeepPersona.AgeBracket, repB.DeepPersona.AgeBracket)
	})

	t.Run("k12_student_weekend_surge_and_edu_anchor", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:03:01 192.168.1.204 iPad-Teen *\n",
			now,
		)
		days := make(map[string]any, 6)
		for off := 6; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			isWeekend := d.Weekday() == time.Saturday || d.Weekday() == time.Sunday
			fgTotal, wxFg, dyFg, blFg := 55, 25, 20, 8
			oq := workdayCommuteOQMask()
			if isWeekend {
				fgTotal, wxFg, dyFg, blFg = 160, 60, 60, 35
				oq = fullDayOQMask()
			}
			qm, hm, ff, lf := buildSleepQMWithWake(7*60+15, 22*60+45)
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:03:01": map[string]any{
						"ip": "192.168.1.204", "mac": "00:03:93:f1:03:01", "name": "iPad-Teen", "role": "mobile",
						"fg": fgTotal, "qm": qm, "oq": oq, "ff": ff, "lf": lf, "hm": hm,
						"apps": map[string]any{
							"微信":        map[string]any{"n": "微信", "c": "social", "fg": wxFg},
							"抖音":        map[string]any{"n": "抖音", "c": "video", "fg": dyFg},
							"哔哩哔哩":      map[string]any{"n": "哔哩哔哩", "c": "video", "fg": blFg},
							"其他网站 / 服务": map[string]any{"n": "其他网站 / 服务", "c": "other", "fg": 2, "st": []string{"www.zuoyebang.com"}},
						},
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.204", audit.ProfileRangeToday)
		ab := rep.DeepPersona.AgeBracket
		chk(t, ab.EstimatedAge >= 14 && ab.EstimatedAge <= 21, "K12 weekend surge + zuoyebang must yield 14..21", ab)
	})

	t.Run("married_parent_mid_career_anchors", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:04:01 192.168.1.205 iPhone-Parent *\n",
			now,
		)
		days := make(map[string]any, 4)
		for off := 4; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			qm, hm, ff, lf := buildSleepQMWithWake(7*60+10, 23*60+10)
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:04:01": map[string]any{
						"ip": "192.168.1.205", "mac": "00:03:93:f1:04:01", "name": "iPhone-Parent", "role": "mobile",
						"fg": 135, "qm": qm, "oq": workdayCommuteOQMask(), "ff": ff, "lf": lf, "hm": hm,
						"apps": map[string]any{
							"微信":        map[string]any{"n": "微信", "c": "social", "fg": 60},
							"抖音":        map[string]any{"n": "抖音", "c": "video", "fg": 40},
							"拼多多":       map[string]any{"n": "拼多多", "c": "shopping", "fg": 25},
							"其他网站 / 服务": map[string]any{"n": "其他网站 / 服务", "c": "other", "fg": 10, "st": []string{"www.babytree.com", "www.ke.com", "gab.122.gov.cn"}},
						},
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.205", audit.ProfileRangeToday)
		ab := rep.DeepPersona.AgeBracket
		chk(t, ab.EstimatedAge >= 33 && ab.EstimatedAge <= 44, "married parent anchors must land in 33..44", ab)
	})

	t.Run("person_multi_device_unified_age_across_ranges", func(t *testing.T) {
		t.Parallel()
		personCfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "member1", Name: "成员1", DeviceIPs: []string{"192.168.1.211", "192.168.1.212"}},
				},
			},
		}
		nowFn, setNow, _ := newTestClock(now)
		srv, setConns, _ := newMockClashServer(t, "")
		c, dir := newTestCollector(t, personCfg, []string{srv.URL}, "")
		histPath := filepath.Join(dir, "hist.json")
		c.SetEndpointsForTest([]string{srv.URL}, "", filepath.Join(dir, "state.json"))
		c.SetProfileHistoryPathForTest(histPath, 512<<10)
		c.SetNowFuncForTest(nowFn)
		leasePath := filepath.Join(dir, "dhcp.leases")
		testkit.WriteFile0600(t, leasePath, []byte(
			"1890000000 00:03:93:f1:05:01 192.168.1.211 member-ios.home *\n"+
				"1890000000 a4:83:e7:f1:05:02 192.168.1.212 member-mbp.home *\n",
		))
		c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

		days := make(map[string]any, 3)
		for off := 3; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			qm, hm, ff, lf := buildSleepQMWithWake(8*60+10, 23*60+50)
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:05:01": map[string]any{
						"ip": "192.168.1.211", "mac": "00:03:93:f1:05:01", "name": "member-ios.home", "role": "mobile",
						"fg": 50, "qm": qm, "oq": workdayCommuteOQMask(), "ff": ff, "lf": lf, "hm": hm,
						"apps": map[string]any{
							"微信": map[string]any{"n": "微信", "c": "social", "fg": 30},
							"抖音": map[string]any{"n": "抖音", "c": "video", "fg": 20},
						},
					},
					"mac:a4:83:e7:f1:05:02": map[string]any{
						"ip": "192.168.1.212", "mac": "a4:83:e7:f1:05:02", "name": "member-mbp.home", "role": "pc",
						"fg": 180, "qm": qm, "oq": workdayCommuteOQMask(), "pb": 200 << 20, "db": 20 << 20, "ff": ff, "lf": lf, "hm": hm,
						"apps": map[string]any{
							"GitHub": map[string]any{"n": "GitHub", "c": "ai_dev", "fg": 80},
							"Cursor": map[string]any{"n": "Cursor", "c": "ai_dev", "fg": 60},
							"飞书":     map[string]any{"n": "飞书", "c": "work", "fg": 40},
						},
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		// 今天也注入少量活动确保各区间都有状态
		emitProfileMinutes(t, setNow, setConns, c, dayToday, 11*60, 6, "192.168.1.211", "weixin.qq.com", false, 16*1024, 64*1024)
		setNow(now)

		ranges := []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRangeYesterday, audit.ProfileRange24h, audit.ProfileRange7d, audit.ProfileRange14d}
		var wantAge, wantMin, wantMax int
		for i, rng := range ranges {
			rIOS := c.BuildDeviceProfile(t.Context(), personCfg, "192.168.1.211", rng)
			rMBP := c.BuildDeviceProfile(t.Context(), personCfg, "192.168.1.212", rng)
			aIOS := rIOS.DeepPersona.AgeBracket
			aMBP := rMBP.DeepPersona.AgeBracket
			if i == 0 {
				wantAge, wantMin, wantMax = aIOS.EstimatedAge, aIOS.AgeMin, aIOS.AgeMax
				chk(t, wantAge >= 24 && wantAge <= 34 && wantMin > 0 && wantMax > wantMin, "joint person dev age 24..34", aIOS)
				chk(t, strings.Contains(rIOS.DeepPersona.SampleNote, "联合同人"), "sampleNote mentions multi-device fusion", rIOS.DeepPersona.SampleNote)
			}
			chk(t, aIOS.EstimatedAge == wantAge && aIOS.AgeMin == wantMin && aIOS.AgeMax == wantMax, "iOS age invariant across range", rng, aIOS)
			chk(t, aMBP.EstimatedAge == wantAge && aMBP.AgeMin == wantMin && aMBP.AgeMax == wantMax, "MBP age must strictly match iOS", rng, aMBP, aIOS)

			ov := c.BuildHouseProfileOverview(t.Context(), personCfg, rng)
			for _, card := range ov.Devices {
				if card.DeviceIP == "192.168.1.211" || card.DeviceIP == "192.168.1.212" {
					chk(t, card.AgeBracket == rIOS.DeepPersona.AgeBracket.Label, "overview card matches joint age", rng, card.DeviceIP, card.AgeBracket)
				}
			}
		}
	})

	t.Run("credible_interval_calibration_and_boundaries", func(t *testing.T) {
		t.Parallel()
		c, setNow, setConns, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:06:01 192.168.1.206 iPhone-Neutral *\n"+
				"1890000000 00:03:93:f1:06:02 192.168.1.207 iPhone-DevStrong *\n"+
				"1890000000 00:03:93:f1:06:03 192.168.1.208 iPhone-Tiny *\n"+
				"1890000000 28:6c:07:f1:06:04 192.168.1.209 Mi-Sensor *\n",
			now,
		)
		dStr := dayToday.AddDate(0, 0, -1).Format("2006-01-02")
		seedHistoryMapToCollector(t, c, histPath, now, map[string]any{
			dStr: map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:06:01": map[string]any{
						"ip": "192.168.1.206", "mac": "00:03:93:f1:06:01", "name": "iPhone-Neutral", "role": "mobile", "fg": 200,
						"apps": map[string]any{
							"微信": map[string]any{"n": "微信", "c": "social", "fg": 120},
							"抖音": map[string]any{"n": "抖音", "c": "video", "fg": 80},
						},
					},
					"mac:00:03:93:f1:06:02": map[string]any{
						"ip": "192.168.1.207", "mac": "00:03:93:f1:06:02", "name": "iPhone-DevStrong", "role": "pc", "fg": 190,
						"pb": 200 << 20, "db": 20 << 20,
						"apps": map[string]any{
							"GitHub": map[string]any{"n": "GitHub", "c": "ai_dev", "fg": 90},
							"Cursor": map[string]any{"n": "Cursor", "c": "ai_dev", "fg": 60},
							"飞书":     map[string]any{"n": "飞书", "c": "work", "fg": 40},
						},
					},
				},
			},
		})
		emitProfileMinutes(t, setNow, setConns, c, dayToday, 10*60, 2, "192.168.1.208", "www.toutiao.com", false, 12*1024, 150*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayToday, 11*60, 10, "192.168.1.209", "api.io.mi.com", false, 4*1024, 12*1024)
		setNow(now)

		pNeutral := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.206", audit.ProfileRangeToday)
		pDev := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.207", audit.ProfileRangeToday)
		pTiny := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.208", audit.ProfileRangeToday)
		pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.209", audit.ProfileRangeToday)

		wNeutral := pNeutral.DeepPersona.AgeBracket.AgeMax - pNeutral.DeepPersona.AgeBracket.AgeMin
		wDev := pDev.DeepPersona.AgeBracket.AgeMax - pDev.DeepPersona.AgeBracket.AgeMin
		chk(t, pNeutral.DeepPersona.AgeBracket.AgeMin > 0 && wNeutral >= 10, "neutral WeChat+Douyin must have wide interval >= 10", pNeutral.DeepPersona.AgeBracket)
		chk(t, wDev <= 8 && wNeutral > wDev, "strong dev interval must be narrower than neutral", pDev.DeepPersona.AgeBracket, pNeutral.DeepPersona.AgeBracket)
		chk(t, pTiny.DeepPersona.AgeBracket.Label == "待判定" && pTiny.DeepPersona.AgeBracket.AgeMin == 0 && pTiny.DeepPersona.AgeBracket.AgeMax == 0, "tiny sample clears AgeMin/Max", pTiny.DeepPersona.AgeBracket)
		chk(t, pIoT.DeepPersona.AgeBracket.Label == "不适用" && pIoT.DeepPersona.AgeBracket.AgeMin == 0 && pIoT.DeepPersona.AgeBracket.AgeMax == 0, "IoT clears AgeMin/Max", pIoT.DeepPersona.AgeBracket)
	})

	t.Run("determinism_and_concurrent_race", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:07:01 192.168.1.210 iPhone-Race *\n",
			now,
		)
		dStr := dayToday.AddDate(0, 0, -1).Format("2006-01-02")
		seedHistoryMapToCollector(t, c, histPath, now, map[string]any{
			dStr: map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:07:01": map[string]any{
						"ip": "192.168.1.210", "mac": "00:03:93:f1:07:01", "name": "iPhone-Race", "role": "mobile", "fg": 90,
						"apps": map[string]any{
							"微信":   map[string]any{"n": "微信", "c": "social", "fg": 50, "st": []string{"finder.video.qq.com"}},
							"哔哩哔哩": map[string]any{"n": "哔哩哔哩", "c": "video", "fg": 40},
						},
					},
				},
			},
		})
		base := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.210", audit.ProfileRangeToday).DeepPersona.AgeBracket
		for i := range 10 {
			got := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.210", audit.ProfileRangeToday).DeepPersona.AgeBracket
			chk(t, got.EstimatedAge == base.EstimatedAge && got.AgeMin == base.AgeMin && got.AgeMax == base.AgeMax, "deterministic rebuild", i, got, base)
		}
		raceN(6, func(g int) {
			rng := audit.ProfileRangeToday
			if g%2 == 1 {
				rng = audit.ProfileRange14d
			}
			rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.210", rng)
			if rep == nil || rep.DeepPersona.AgeBracket.EstimatedAge != base.EstimatedAge {
				t.Errorf("concurrent age mismatch: got %+v want %+v", rep.DeepPersona.AgeBracket, base)
			}
		})
	})

	t.Run("midlife_40s_business_early_riser_resists_stray_youth_clicks", func(t *testing.T) {
		t.Parallel()
		personCfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "alice", Name: "成员A", DeviceIPs: []string{"192.168.1.213", "192.168.1.214"}},
				},
			},
		}
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:08:01 192.168.1.213 alice-ios.home *\n"+
				"1890000000 a4:83:e7:f1:08:02 192.168.1.214 alice-mbp.home *\n",
			now,
		)
		days := make(map[string]any, 6)
		for off := 6; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			isWeekend := d.Weekday() == time.Saturday || d.Weekday() == time.Sunday
			qmNap, oqFull, hmIOS := middayNapQMandOQ(6*60+45, 23*60+13)
			qmMBP, hmMBP, ffMBP, lfMBP := buildSleepQMWithWake(9*60+20, 22*60+15)

			iosFactor := 1.0
			mbpFactor := 1.0
			if isWeekend {
				iosFactor = 0.72
				mbpFactor = 0.45
			}
			scale := func(v int, f float64) int { return max(1, int(float64(v)*f)) }

			dyFg := scale(460, iosFactor)
			bdFg := scale(165, iosFactor)
			xhsFg := scale(44, iosFactor)
			ttFg := scale(23, iosFactor)
			jdFg := scale(21, iosFactor)
			wxFg := scale(15, iosFactor)
			fsFg := scale(10, iosFactor)
			bossFg := scale(6, iosFactor)
			iosFg := dyFg + bdFg + xhsFg + ttFg + jdFg + wxFg + fsFg + bossFg

			aliFg := scale(240, mbpFactor)
			ahFg := 2
			biliFg := 3
			wbFg := 1
			if off != 1 {
				ahFg = 1
				wbFg = 0
			}
			mbpFg := aliFg + ahFg + biliFg + wbFg

			mbpApps := map[string]any{
				"阿里 Alibaba": map[string]any{"n": "阿里 Alibaba", "c": "shopping", "fg": aliFg, "sc": max(1, aliFg/5), "st": []string{"www.1688.com"}},
				"哔哩哔哩":       map[string]any{"n": "哔哩哔哩", "c": "video", "fg": biliFg, "sc": 1},
				"其他网站 / 服务":  map[string]any{"n": "其他网站 / 服务", "c": "other", "fg": 5, "st": []string{"dcarapi.com"}},
			}
			if ahFg > 0 {
				mbpApps["阿里健康"] = map[string]any{"n": "阿里健康", "c": "shopping", "fg": ahFg, "sc": 1, "st": []string{"www.mashangfangxin.com"}}
			}
			if wbFg > 0 {
				mbpApps["微博"] = map[string]any{"n": "微博", "c": "social", "fg": wbFg, "sc": 1}
			}

			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:08:01": map[string]any{
						"ip": "192.168.1.213", "mac": "00:03:93:f1:08:01", "name": "alice-ios.home", "role": "mobile",
						"fg": iosFg, "qm": qmNap, "oq": oqFull, "ff": 6*60 + 46, "lf": 23*60 + 14, "hm": hmIOS,
						"apps": map[string]any{
							"抖音":           map[string]any{"n": "抖音", "c": "video", "fg": dyFg, "sc": max(1, dyFg/4)},
							"字节跳动 ByteDance": map[string]any{"n": "字节跳动 ByteDance", "c": "video", "fg": bdFg, "sc": max(1, bdFg/5)},
							"小红书":          map[string]any{"n": "小红书", "c": "social", "fg": xhsFg, "sc": max(1, xhsFg/4)},
							"今日头条":         map[string]any{"n": "今日头条", "c": "social", "fg": ttFg, "sc": max(1, ttFg/4)},
							"京东 JD":        map[string]any{"n": "京东 JD", "c": "shopping", "fg": jdFg, "sc": max(1, jdFg/4)},
							"微信":           map[string]any{"n": "微信", "c": "social", "fg": wxFg, "sc": max(1, wxFg/4), "st": []string{"findermp.qq.com", "mmec.wxqcloud.qq.com"}},
							"飞书":           map[string]any{"n": "飞书", "c": "ai_dev", "fg": fsFg, "sc": 2},
							"BOSS 直聘":      map[string]any{"n": "BOSS 直聘", "c": "shopping", "fg": bossFg, "sc": 1},
							"Supercell":    map[string]any{"n": "Supercell", "c": "gaming_music", "fg": 5, "sc": 1},
							"其他网站 / 服务":    map[string]any{"n": "其他网站 / 服务", "c": "other", "fg": 10, "st": []string{"www.ke.com"}},
						},
					},
					"mac:a4:83:e7:f1:08:02": map[string]any{
						"ip": "192.168.1.214", "mac": "a4:83:e7:f1:08:02", "name": "alice-mbp.home", "role": audit.InferDeviceRole("alice-mbp.home"),
						"fg": mbpFg, "qm": qmMBP, "oq": fullDayOQMask(), "ff": ffMBP, "lf": lfMBP, "hm": hmMBP,
						"apps": mbpApps,
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		rIOS := c.BuildDeviceProfile(t.Context(), personCfg, "192.168.1.213", audit.ProfileRange14d)
		rMBP := c.BuildDeviceProfile(t.Context(), personCfg, "192.168.1.214", audit.ProfileRange14d)
		ab := rIOS.DeepPersona.AgeBracket
		chk(t, ab.EstimatedAge >= 39 && ab.EstimatedAge <= 47, "midlife 40s business early riser in 39..47", ab)
		chk(t, ab.AgeMin <= 44 && ab.AgeMax >= 44, "midlife 40s credible interval covers 44", ab)
		chk(t, rMBP.DeepPersona.AgeBracket.EstimatedAge == ab.EstimatedAge && rMBP.DeepPersona.AgeBracket.AgeMin == ab.AgeMin && rMBP.DeepPersona.AgeBracket.AgeMax == ab.AgeMax, "joint MBP matches iOS age", rMBP.DeepPersona.AgeBracket, ab)
	})

	t.Run("mid30s_tech_finance_trader_not_pulled_to_20s", func(t *testing.T) {
		t.Parallel()
		c, _, _, histPath, _ := buildAgeTestCollector(
			t,
			"1890000000 00:03:93:f1:09:01 192.168.1.215 trader-pc.home *\n",
			now,
		)
		days := make(map[string]any, 6)
		for off := 6; off >= 1; off-- {
			d := dayToday.AddDate(0, 0, -off)
			dStr := d.Format("2006-01-02")
			isWeekend := d.Weekday() == time.Saturday || d.Weekday() == time.Sunday
			factor := 1.0
			if isWeekend {
				factor = 0.85
			}
			sc := func(v int) int { return max(1, int(float64(v)*factor)) }
			tvFg := sc(450)
			ytFg := sc(210)
			xFg := sc(190)
			brFg := sc(165)
			wxFg := sc(90)
			qqFg := sc(80)
			ghFg := sc(65)
			tgFg := sc(55)
			grokFg := sc(35)
			futuFg := sc(20)
			totFg := tvFg + ytFg + xFg + brFg + wxFg + qqFg + ghFg + tgFg + grokFg + futuFg

			qm, hm, ff, lf := buildSleepQMWithWake(9*60, 23*60+50)
			hm[1], hm[2], hm[3], hm[4] = 35, 35, 25, 25 // ~120m/day 深夜美股与技术探索
			days[dStr] = map[string]any{
				"date": dStr,
				"devices": map[string]any{
					"mac:00:03:93:f1:09:01": map[string]any{
						"ip": "192.168.1.215", "mac": "00:03:93:f1:09:01", "name": "trader-pc.home", "role": "desktop",
						"fg": totFg, "qm": qm, "oq": fullDayOQMask(), "pb": int64(300) << 20, "db": int64(100) << 20, "ff": ff, "lf": lf, "hm": hm,
						"apps": map[string]any{
							"TradingView": map[string]any{"n": "TradingView", "c": "ai_dev", "fg": tvFg, "sc": max(1, tvFg/4)},
							"YouTube":     map[string]any{"n": "YouTube", "c": "video", "fg": ytFg, "sc": max(1, ytFg/4)},
							"X (Twitter)": map[string]any{"n": "X (Twitter)", "c": "social", "fg": xFg, "sc": max(1, xFg/4)},
							"Brave":       map[string]any{"n": "Brave", "c": "ai_dev", "fg": brFg, "sc": max(1, brFg/4)},
							"微信":          map[string]any{"n": "微信", "c": "social", "fg": wxFg, "sc": max(1, wxFg/4), "st": []string{"mp.weixin.qq.com", "mmbiz.qpic.cn"}},
							"QQ":          map[string]any{"n": "QQ", "c": "social", "fg": qqFg, "sc": max(1, qqFg/4)},
							"GitHub":      map[string]any{"n": "GitHub", "c": "ai_dev", "fg": ghFg, "sc": max(1, ghFg/4)},
							"Telegram":    map[string]any{"n": "Telegram", "c": "social", "fg": tgFg, "sc": max(1, tgFg/4)},
							"xAI / Grok":  map[string]any{"n": "xAI / Grok", "c": "ai_dev", "fg": grokFg, "sc": max(1, grokFg/4)},
							"富途牛牛":        map[string]any{"n": "富途牛牛", "c": "shopping", "fg": futuFg, "sc": max(1, futuFg/4), "st": []string{"assets.lbkrs.com", "web.ifzq.gtimg.cn"}},
						},
					},
				},
			}
		}
		seedHistoryMapToCollector(t, c, histPath, now, days)

		rep := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.215", audit.ProfileRange14d)
		ab := rep.DeepPersona.AgeBracket
		chk(t, ab.EstimatedAge >= 32 && ab.EstimatedAge <= 37, "mid30s tech finance trader in 32..37", ab)
		chk(t, ab.AgeMin <= 34 && ab.AgeMax >= 34, "mid30s trader credible interval covers 34", ab)
	})

	t.Run("infer_device_role_mbp_desktop", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"aliceMBP", "work-mbp.home", "office-macmini", "dev-macstudio"} {
			got := audit.InferDeviceRole(name)
			chk(t, got == "desktop", "InferDeviceRole desktop for "+name, got)
		}
	})
}
