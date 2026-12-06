// 文件职责：构建跨周期稳定的 14 天人格侧写语料（去重融合历史与今日实时数据），并实现平滑有界连续作息信号与经验贝叶斯小样本收缩年龄推定。
package audit

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

var (
	// 经验贝叶斯弱中性先验（中心约 31.3 岁），抑制 5~25 分钟小样本剧烈波动，大样本下自然收敛至真实行为。
	ageNeutralPrior = [6]float64{0.06, 0.25, 0.35, 0.21, 0.09, 0.04}

	categoryFallbackOrder = []AppCategory{
		AppCategoryAIDev,
		AppCategoryGaming,
		AppCategoryGamingMusic,
		AppCategoryVideo,
		AppCategorySocial,
		AppCategoryShopping,
		AppCategoryMusic,
	}
)

type weightedSignalRule struct {
	id     int
	rule   *appSignalRule
	weight float64
}

type personaCorpus struct {
	effectiveMinutes      int
	historicalDaysUsed    int
	observedDays          int
	personDeviceCount     int
	avgDailyNightMins     float64
	avgDailyLateNightMins float64 // 01:00..04:59 熬夜均值（不含 05:00 早起时段）
	proxySharePct         float64
	techAI                int
	socialScore           int
	hasCompletedSleep     bool
	sleepCompletedNights  int
	sleepMedWakeMin       int
	sleepMedBedOff        int
	hasWeekendShift       bool
	weekendShiftPct       float64
	hasWDAway             bool
	wdAwayRatio           float64
	hasMiddayNap          bool
	middayNapRatio        float64
	hasAttentionDyn       bool
	avgSessionMin         float64
	switchPerHour         float64
	hasMobileRole         bool
	hasPCRole             bool
	totalAppFg            int
	totalWeight           float64
	ruleWeights           []weightedSignalRule
	domainAnchors         []matchedAgeAnchor
	matched               []matchedAppSignal
}

type personaCorpusAccum struct {
	pastFg, pastDays, pastNight, pastLateNight int
	pastProxyB, pastDirectB                    int64
	todayFg, todayNight, todayLateNight        int
	todayProxyB, todayDirectB                  int64
	wdDays, weDays                             int
	wdMins, weMins                             int
	wdAwayObsDays, wdAwayHits                  int
	middayObsDays, middayNapDays               int
	sessions, sessionFg                        int
	hasMobileRole, hasPCRole                   bool
	appAgg                                     map[string]*histAppAgg
	targetSet                                  map[string]struct{}
	rawDailyTrend                              []DeviceDayStat
	rawFallbackProxyPct                        float64
	rawFallbackTechAI                          int
	rawFallbackSocial                          int
}

func matchAppSignalRuleWithID(appName string, cat AppCategory) (int, *appSignalRule) {
	if appName == "" || appName == defaultUnclassifiedWebsiteApp {
		return -1, nil
	}
	nameLow := strings.ToLower(appName)
	for i := range appSignalMatrix {
		rule := &appSignalMatrix[i]
		for _, kw := range rule.keywords {
			if strings.Contains(nameLow, kw) {
				return i, rule
			}
		}
	}
	for ci, c := range categoryFallbackOrder {
		if c == cat {
			if fb, ok := categoryFallbackRules[cat]; ok {
				return len(appSignalMatrix) + ci, fb
			}
			break
		}
	}
	return -1, nil
}

func devProfProxyDirectInRange(devProf *persistedDeviceProfile, env *profileBuildEnv, startMin, startLocalHour int64) (proxyB, directB int64) {
	if devProf == nil || env == nil {
		return 0, 0
	}
	if devProf.HourEpoch > 0 {
		sumValidHoursInRange(devProf.HourEpoch, env.curLocalHour, startLocalHour, env.curLocalHour, func(s int) {
			proxyB += devProf.HourlyProxyBytes[s]
			directB += devProf.HourlyDirectBytes[s]
		})
		return proxyB, directB
	}
	if devProf.EpochMinute >= startMin && devProf.EpochMinute <= env.curMin {
		return devProf.ProxyBytes, devProf.DirectBytes
	}
	return 0, 0
}

// buildPersonaCorpus 构建与查询周期（today/yesterday/24h/7d/14d）无关的 14 天稳定侧写语料，
// 将过去已完结历史天（< todayStr）与今日最新数据做无重叠加汇总；当配置同人多端时对称合并全端信号，避免单端盲区与跨周期漂移。
func buildPersonaCorpus(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	digest *deviceHistDigest,
	sleepRes deviceSleepSummary,
) personaCorpus {
	if memberIPs := collectPersonMemberCanonIPs(rep, env); len(memberIPs) >= 2 {
		if joint, ok := buildJointPersonPersonaCorpus(rep, env, memberIPs); ok {
			return joint
		}
	}
	var acc personaCorpusAccum
	acc.appAgg = make(map[string]*histAppAgg, 16)
	acc.targetSet = make(map[string]struct{}, 16)
	if rep != nil {
		roleLow := strings.ToLower(strings.TrimSpace(rep.DeviceRole))
		if roleLow == "mobile" {
			acc.hasMobileRole = true
		} else if roleLow == "desktop" || roleLow == "pc" {
			acc.hasPCRole = true
		}
		acc.rawDailyTrend = rep.DailyTrend
		acc.rawFallbackProxyPct = rep.ProxySharePct
		acc.rawFallbackTechAI = rep.Radar.TechAI
		acc.rawFallbackSocial = rep.Radar.Social
	}
	accumulatePersonaDeviceData(&acc, rep, env, devProf, digest)
	return finalizePersonaCorpus(&acc, rep, sleepRes, 1)
}

func accumulatePersonaDeviceData(
	acc *personaCorpusAccum,
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	digest *deviceHistDigest,
) {
	if acc == nil {
		return
	}
	hasHistory := digest != nil && (digest.histFg > 0 || len(digest.histApps) > 0 || len(digest.histTargets) > 0)
	hasTodayRollup := digest != nil && digest.todayRollup != nil

	addApp := func(name string, cat AppCategory, fgMins int, bytes int64) {
		if name == "" || name == defaultUnclassifiedWebsiteApp || fgMins <= 0 {
			return
		}
		ha := acc.appAgg[name]
		if ha == nil {
			ha = &histAppAgg{appName: name, category: cat}
			acc.appAgg[name] = ha
		}
		ha.fgMins += fgMins
		ha.bytes += bytes
		if ha.category == "" {
			ha.category = cat
		}
	}
	addTargets := func(targets []string) {
		for _, st := range targets {
			if sLow := strings.ToLower(strings.TrimSpace(st)); sLow != "" {
				acc.targetSet[sLow] = struct{}{}
			}
		}
	}
	countLiveSessions := func(app *persistedAppBitset, startMin, endMin int64) (sess int, fg int) {
		var prev int64 = -1
		forEachActiveBitInRange(&app.Bits, startMin, min(endMin, app.EpochMinute), func(m int64) {
			fg++
			if prev < 0 || m-prev > sessionMergeGapMinutes {
				sess++
			}
			prev = m
		})
		return sess, fg
	}

	if digest != nil {
		acc.pastFg += digest.histFg
		if digest.histDaysWithFg > acc.pastDays {
			acc.pastDays = digest.histDaysWithFg
		}
		acc.pastNight += digest.pastNightTotal
		acc.pastLateNight += digest.pastLateNightTotal
		acc.pastProxyB += digest.histProxyBytes
		acc.pastDirectB += digest.histDirectBytes
		acc.wdDays += digest.wdDays
		acc.weDays += digest.weDays
		acc.wdMins += digest.wdMins
		acc.weMins += digest.weMins
		acc.wdAwayObsDays += digest.wdAwayObsDays
		acc.wdAwayHits += digest.wdAwayHits
		acc.middayObsDays += digest.middayObsDays
		acc.middayNapDays += digest.middayNapDays
		acc.sessions += digest.histSessions
		acc.sessionFg += digest.histSessionFg
		addTargets(digest.histTargets)
		for _, ha := range digest.histApps {
			addApp(ha.appName, ha.category, ha.fgMins, ha.bytes)
		}
	}

	var devTodayFg, devTodayNight, devTodayLateNight int
	var devTodayProxyB, devTodayDirectB int64
	if env != nil && (hasTodayRollup || devProf != nil) {
		if hasTodayRollup {
			tr := digest.todayRollup
			devTodayFg = tr.FgMins
			devTodayProxyB, devTodayDirectB = tr.ProxyBytes, tr.DirectBytes
			for h := 1; h <= 5; h++ {
				devTodayNight += int(tr.HourlyActiveMins[h])
				if h <= 4 {
					devTodayLateNight += int(tr.HourlyActiveMins[h])
				}
			}
			todayApps := make(map[string]*histAppAgg, len(tr.Apps))
			for _, a := range tr.Apps {
				if a == nil || a.IsInfra {
					continue
				}
				addTargets(a.SampleTargets)
				if a.AppName == "" || a.AppName == defaultUnclassifiedWebsiteApp || a.FgMins <= 0 {
					continue
				}
				todayApps[a.AppName] = &histAppAgg{
					appName:  a.AppName,
					category: a.Category,
					fgMins:   a.FgMins,
					bytes:    a.UploadBytes + a.DownloadBytes,
				}
			}
			if devProf != nil {
				var liveUnion [profileBitsetWords]uint64
				liveAny := false
				for _, app := range devProf.Apps {
					if app == nil || app.IsInfra {
						continue
					}
					cnt := countActiveBitsInRange(app, env.todayStartMin, env.curMin)
					if cnt <= 0 {
						continue
					}
					addTargets(app.SampleTargets)
					liveAny = true
					endMin := min(env.curMin, app.EpochMinute)
					forEachActiveBitInRange(&app.Bits, env.todayStartMin, endMin, func(m int64) {
						setBitSlot(&liveUnion, m)
					})
					sc, _ := countLiveSessions(app, env.todayStartMin, env.curMin)
					acc.sessions += sc
					acc.sessionFg += cnt
					if app.AppName == "" || app.AppName == defaultUnclassifiedWebsiteApp {
						continue
					}
					if ta := todayApps[app.AppName]; ta != nil {
						if cnt > ta.fgMins {
							ta.fgMins = cnt
						}
					} else {
						upB, dnB, _, _, _ := appWindowStatsInRange(app, env.todayStartMin, env.curMin, env.curLocalHour, env.todayStartLocalHour, env.curLocalHour)
						todayApps[app.AppName] = &histAppAgg{
							appName:  app.AppName,
							category: app.Category,
							fgMins:   cnt,
							bytes:    upB + dnB,
						}
					}
				}
				if liveAny {
					if liveFg := popcountBitset(&liveUnion); liveFg > devTodayFg {
						devTodayFg = liveFg
					}
					liveNight, liveLate := 0, 0
					forEachActiveBitInRange(&liveUnion, env.todayStartMin, env.curMin, func(m int64) {
						h := localMinOfDayFast(m, env.tzOffMin, env.useFastTZ, env.loc) / 60
						if h >= 1 && h <= 5 {
							liveNight++
							if h <= 4 {
								liveLate++
							}
						}
					})
					if liveNight > devTodayNight {
						devTodayNight = liveNight
					}
					if liveLate > devTodayLateNight {
						devTodayLateNight = liveLate
					}
				}
				if devTodayProxyB+devTodayDirectB == 0 {
					devTodayProxyB, devTodayDirectB = devProfProxyDirectInRange(devProf, env, env.todayStartMin, env.todayStartLocalHour)
				}
			}
			for _, ta := range todayApps {
				addApp(ta.appName, ta.category, ta.fgMins, ta.bytes)
			}
		} else if devProf != nil {
			// 无 todayRollup：若已有历史天，则仅扫描今日片段防止与昨日历史双算；否则扫描完整 24h 实时环保持跨周期一致
			scanStartMin := env.todayStartMin
			scanStartHour := env.todayStartLocalHour
			if !hasHistory {
				scanStartMin = max(int64(0), env.curMin-(profileDayMinutes-1))
				scanStartHour = env.curLocalHour - 23
			}
			var liveUnion [profileBitsetWords]uint64
			for _, app := range devProf.Apps {
				if app == nil || app.IsInfra {
					continue
				}
				cnt := countActiveBitsInRange(app, scanStartMin, env.curMin)
				if cnt <= 0 {
					continue
				}
				addTargets(app.SampleTargets)
				endMin := min(env.curMin, app.EpochMinute)
				forEachActiveBitInRange(&app.Bits, scanStartMin, endMin, func(m int64) {
					setBitSlot(&liveUnion, m)
				})
				sc, _ := countLiveSessions(app, scanStartMin, env.curMin)
				acc.sessions += sc
				acc.sessionFg += cnt
				if app.AppName == "" || app.AppName == defaultUnclassifiedWebsiteApp {
					continue
				}
				upB, dnB, _, _, _ := appWindowStatsInRange(app, scanStartMin, env.curMin, env.curLocalHour, scanStartHour, env.curLocalHour)
				addApp(app.AppName, app.Category, cnt, upB+dnB)
			}
			devTodayFg = popcountBitset(&liveUnion)
			forEachActiveBitInRange(&liveUnion, scanStartMin, env.curMin, func(m int64) {
				h := localMinOfDayFast(m, env.tzOffMin, env.useFastTZ, env.loc) / 60
				if h >= 1 && h <= 5 {
					devTodayNight++
					if h <= 4 {
						devTodayLateNight++
					}
				}
			})
			devTodayProxyB, devTodayDirectB = devProfProxyDirectInRange(devProf, env, scanStartMin, scanStartHour)
		}
	} else if !hasHistory && rep != nil {
		devTodayFg = rep.TotalForegroundMinutes
		devTodayNight = rep.Circadian.NightMinutes
		for _, h := range rep.HourlyTimeline {
			if h.Hour >= 1 && h.Hour <= 4 {
				devTodayLateNight += h.ForegroundMinutes
			}
		}
		for _, a := range rep.TopApps {
			if !a.IsInfra {
				addTargets(a.SampleTargets)
				addApp(a.AppName, a.Category, a.ForegroundMinutes, a.UploadBytes+a.DownloadBytes)
			}
		}
	}

	acc.todayFg += devTodayFg
	acc.todayNight += devTodayNight
	acc.todayLateNight += devTodayLateNight
	acc.todayProxyB += devTodayProxyB
	acc.todayDirectB += devTodayDirectB
}

func finalizePersonaCorpus(
	acc *personaCorpusAccum,
	rep *DeviceProfileReport,
	sleepRes deviceSleepSummary,
	personDeviceCount int,
) personaCorpus {
	effectiveMins := acc.pastFg + acc.todayFg
	observedDays := acc.pastDays
	if acc.todayFg > 0 || acc.todayNight > 0 {
		observedDays++
	}
	if observedDays <= 0 {
		if rep != nil && rep.Range.isMultiDay() && len(acc.rawDailyTrend) > 0 {
			for _, d := range acc.rawDailyTrend {
				if d.ForegroundMinutes > 0 {
					observedDays++
				}
			}
		}
		observedDays = max(1, observedDays)
	}
	avgDailyNight := float64(acc.pastNight+acc.todayNight) / float64(observedDays)
	avgDailyLateNight := float64(acc.pastLateNight+acc.todayLateNight) / float64(observedDays)

	proxyPct := acc.rawFallbackProxyPct
	if totB := acc.pastProxyB + acc.pastDirectB + acc.todayProxyB + acc.todayDirectB; totB > 0 {
		proxyPct = math.Round((float64(acc.pastProxyB+acc.todayProxyB)/float64(totB))*1000) / 10
	}

	appList := make([]histAppAgg, 0, len(acc.appAgg))
	appNames := make([]string, 0, len(acc.appAgg))
	var totalAppFg, aiDevFg, socialFg int
	for _, ha := range acc.appAgg {
		appList = append(appList, *ha)
		appNames = append(appNames, ha.appName)
		totalAppFg += ha.fgMins
		if ha.category == AppCategoryAIDev {
			aiDevFg += ha.fgMins
		} else if ha.category == AppCategorySocial {
			socialFg += ha.fgMins
		}
	}
	slices.SortFunc(appList, func(a, b histAppAgg) int {
		return cmp.Compare(a.appName, b.appName)
	})

	techAI := acc.rawFallbackTechAI
	socialScore := acc.rawFallbackSocial
	if totalAppFg > 0 {
		techAI = int(math.Round(min(100, (float64(aiDevFg)/float64(totalAppFg)*100)*1.35)))
		socialScore = int(math.Round(min(100, (float64(socialFg)/float64(totalAppFg)*100)*1.35)))
	}

	summaryOnly := rep != nil && rep.summaryOnly
	totalWeight, ruleWeights, matched := collectPersonaRuleSignals(appList, summaryOnly)
	domainAnchors := matchAgeDomainAnchors(sortedCappedTargets(acc.targetSet, 128), appNames)

	hasCompletedSleep := sleepRes.personaCompletedNights > 0
	sleepNights := sleepRes.personaCompletedNights
	medWakeMin := sleepRes.personaMedWakeMin
	medBedOff := sleepRes.personaMedBedOff
	if !hasCompletedSleep && rep != nil && rep.Circadian.SleepStatus == "completed" {
		if wm := parseClockMinutes(rep.Circadian.WakeTime); wm >= 0 {
			hasCompletedSleep = true
			sleepNights = max(1, rep.Circadian.SleepSampleNights)
			medWakeMin = wm
			if sm := parseClockMinutes(rep.Circadian.SleepTime); sm >= 0 {
				if rep.Circadian.BedtimeNextDay {
					medBedOff = sm
				} else {
					medBedOff = sm - profileDayMinutes
				}
			}
		}
	}

	var hasWeekendShift bool
	var weekendShiftPct float64
	if acc.wdDays >= 2 && acc.weDays >= 1 && acc.wdMins > 0 {
		wdAvg := float64(acc.wdMins) / float64(acc.wdDays)
		weAvg := float64(acc.weMins) / float64(acc.weDays)
		if wdAvg > 0 {
			hasWeekendShift = true
			weekendShiftPct = ((weAvg - wdAvg) / wdAvg) * 100.0
		}
	}
	var hasWDAway bool
	var wdAwayRatio float64
	if acc.wdAwayObsDays >= 2 {
		hasWDAway = true
		wdAwayRatio = float64(acc.wdAwayHits) / float64(acc.wdAwayObsDays)
	}
	var hasMiddayNap bool
	var middayNapRatio float64
	if acc.middayObsDays >= 2 {
		hasMiddayNap = true
		middayNapRatio = float64(acc.middayNapDays) / float64(acc.middayObsDays)
	}
	var hasAttentionDyn bool
	var avgSessionMin, switchPerHour float64
	if acc.sessions >= 3 && acc.sessionFg >= 20 {
		hasAttentionDyn = true
		avgSessionMin = float64(acc.sessionFg) / float64(acc.sessions)
		switchPerHour = float64(acc.sessions) / max(0.5, float64(acc.sessionFg)/60.0)
	}

	return personaCorpus{
		effectiveMinutes:      effectiveMins,
		historicalDaysUsed:    acc.pastDays,
		observedDays:          observedDays,
		personDeviceCount:     max(1, personDeviceCount),
		avgDailyNightMins:     avgDailyNight,
		avgDailyLateNightMins: avgDailyLateNight,
		proxySharePct:         proxyPct,
		techAI:                techAI,
		socialScore:           socialScore,
		hasCompletedSleep:     hasCompletedSleep,
		sleepCompletedNights:  sleepNights,
		sleepMedWakeMin:       medWakeMin,
		sleepMedBedOff:        medBedOff,
		hasWeekendShift:       hasWeekendShift,
		weekendShiftPct:       weekendShiftPct,
		hasWDAway:             hasWDAway,
		wdAwayRatio:           wdAwayRatio,
		hasMiddayNap:          hasMiddayNap,
		middayNapRatio:        middayNapRatio,
		hasAttentionDyn:       hasAttentionDyn,
		avgSessionMin:         avgSessionMin,
		switchPerHour:         switchPerHour,
		hasMobileRole:         acc.hasMobileRole,
		hasPCRole:             acc.hasPCRole,
		totalAppFg:            totalAppFg,
		totalWeight:           totalWeight,
		ruleWeights:           ruleWeights,
		domainAnchors:         domainAnchors,
		matched:               matched,
	}
}

func collectPersonaRuleSignals(apps []histAppAgg, summaryOnly bool) (float64, []weightedSignalRule, []matchedAppSignal) {
	if len(apps) == 0 {
		return 0, nil, nil
	}
	ruleIdxMap := make(map[int]int, min(16, len(apps)))
	ruleWeights := make([]weightedSignalRule, 0, min(16, len(apps)))
	matched := make([]matchedAppSignal, 0, len(apps))
	total := 0.0

	for _, ha := range apps {
		w := float64(ha.fgMins)
		if w <= 0 {
			continue
		}
		iw := max(1.0, float64(ha.fgMins)+float64(ha.bytes)/(1024*1024)*2)
		rid, rule := matchAppSignalRuleWithID(ha.appName, ha.category)
		if rule != nil {
			if pos, exists := ruleIdxMap[rid]; exists {
				ruleWeights[pos].weight += w
			} else {
				ruleIdxMap[rid] = len(ruleWeights)
				ruleWeights = append(ruleWeights, weightedSignalRule{id: rid, rule: rule, weight: w})
			}
			total += w
		}
		matched = append(matched, matchedAppSignal{
			appName:   ha.appName,
			category:  ha.category,
			weight:    w,
			interestW: iw,
			rule:      rule,
		})
	}
	// 按确定性规则索引排序，确保下游浮点累加与年龄/职业/人格结果 100% 确定
	slices.SortFunc(ruleWeights, func(a, b weightedSignalRule) int {
		return cmp.Compare(a.id, b.id)
	})
	if !summaryOnly {
		slices.SortFunc(matched, func(a, b matchedAppSignal) int {
			return cmp.Or(cmp.Compare(b.weight, a.weight), cmp.Compare(a.appName, b.appName))
		})
	}
	return total, ruleWeights, matched
}

// linearRamp 将 x 从区间 [lo, hi] 平滑线性映射到 [0, 1]（支持递增或递减端点并钳位）。
func linearRamp(x, lo, hi float64) float64 {
	if lo == hi {
		return 0
	}
	return min(1.0, max(0.0, (x-lo)/(hi-lo)))
}

func inferAgeTrait(corpus *personaCorpus, maxConf int) ProfileTraitInference {
	return inferAgeTraitV2(corpus, maxConf)
}
