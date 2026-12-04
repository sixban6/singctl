// 文件职责：构建跨周期稳定的 14 天人格侧写语料（去重融合历史与今日实时数据），并实现平滑有界连续作息信号与经验贝叶斯小样本收缩年龄推定。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

var (
	// 经验贝叶斯弱中性先验（中心约 31.2 岁），抑制 5~25 分钟小样本剧烈波动，大样本下自然收敛至真实行为。
	ageNeutralPrior = [6]float64{0.06, 0.26, 0.36, 0.20, 0.08, 0.04}
	agePriorWeight  = 26.0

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
	avgDailyNightMins     float64
	avgDailyLateNightMins float64 // 01:00..04:59 熬夜均值（不含 05:00 早起时段）
	proxySharePct         float64
	techAI                int
	socialScore           int
	hasCompletedSleep     bool
	sleepCompletedNights  int
	sleepMedWakeMin       int
	sleepMedBedOff        int
	totalWeight           float64
	ruleWeights           []weightedSignalRule
	matched               []matchedAppSignal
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
// 将过去已完结历史天（< todayStr）与今日最新数据做无重叠加汇总，避免跨周期切换或昨日/今日双算导致年龄与职业漂移。
func buildPersonaCorpus(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	digest *deviceHistDigest,
	sleepRes deviceSleepSummary,
) personaCorpus {
	hasHistory := digest != nil && (digest.histFg > 0 || len(digest.histApps) > 0)
	hasTodayRollup := digest != nil && digest.todayRollup != nil

	var pastFg, pastDays, pastNight, pastLateNight int
	var pastProxyB, pastDirectB int64
	appAgg := make(map[string]*histAppAgg, 16)
	addApp := func(name string, cat AppCategory, fgMins int, bytes int64) {
		if name == "" || name == defaultUnclassifiedWebsiteApp || fgMins <= 0 {
			return
		}
		ha := appAgg[name]
		if ha == nil {
			ha = &histAppAgg{appName: name, category: cat}
			appAgg[name] = ha
		}
		ha.fgMins += fgMins
		ha.bytes += bytes
		if ha.category == "" {
			ha.category = cat
		}
	}

	if digest != nil {
		pastFg = digest.histFg
		pastDays = digest.histDaysWithFg
		pastNight = digest.pastNightTotal
		pastLateNight = digest.pastLateNightTotal
		pastProxyB = digest.histProxyBytes
		pastDirectB = digest.histDirectBytes
		for _, ha := range digest.histApps {
			addApp(ha.appName, ha.category, ha.fgMins, ha.bytes)
		}
	}

	var todayFg, todayNight, todayLateNight int
	var todayProxyB, todayDirectB int64
	if env != nil && (hasTodayRollup || devProf != nil) {
		if hasTodayRollup {
			tr := digest.todayRollup
			todayFg = tr.FgMins
			todayProxyB, todayDirectB = tr.ProxyBytes, tr.DirectBytes
			for h := 1; h <= 5; h++ {
				todayNight += int(tr.HourlyActiveMins[h])
				if h <= 4 {
					todayLateNight += int(tr.HourlyActiveMins[h])
				}
			}
			todayApps := make(map[string]*histAppAgg, len(tr.Apps))
			for _, a := range tr.Apps {
				if a == nil || a.IsInfra || a.AppName == "" || a.AppName == defaultUnclassifiedWebsiteApp || a.FgMins <= 0 {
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
					liveAny = true
					endMin := min(env.curMin, app.EpochMinute)
					forEachActiveBitInRange(&app.Bits, env.todayStartMin, endMin, func(m int64) {
						setBitSlot(&liveUnion, m)
					})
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
					if liveFg := popcountBitset(&liveUnion); liveFg > todayFg {
						todayFg = liveFg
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
					if liveNight > todayNight {
						todayNight = liveNight
					}
					if liveLate > todayLateNight {
						todayLateNight = liveLate
					}
				}
				if todayProxyB+todayDirectB == 0 {
					todayProxyB, todayDirectB = devProfProxyDirectInRange(devProf, env, env.todayStartMin, env.todayStartLocalHour)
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
				endMin := min(env.curMin, app.EpochMinute)
				forEachActiveBitInRange(&app.Bits, scanStartMin, endMin, func(m int64) {
					setBitSlot(&liveUnion, m)
				})
				if app.AppName == "" || app.AppName == defaultUnclassifiedWebsiteApp {
					continue
				}
				upB, dnB, _, _, _ := appWindowStatsInRange(app, scanStartMin, env.curMin, env.curLocalHour, scanStartHour, env.curLocalHour)
				addApp(app.AppName, app.Category, cnt, upB+dnB)
			}
			todayFg = popcountBitset(&liveUnion)
			forEachActiveBitInRange(&liveUnion, scanStartMin, env.curMin, func(m int64) {
				h := localMinOfDayFast(m, env.tzOffMin, env.useFastTZ, env.loc) / 60
				if h >= 1 && h <= 5 {
					todayNight++
					if h <= 4 {
						todayLateNight++
					}
				}
			})
			todayProxyB, todayDirectB = devProfProxyDirectInRange(devProf, env, scanStartMin, scanStartHour)
		}
	} else if !hasHistory {
		todayFg = rep.TotalForegroundMinutes
		todayNight = rep.Circadian.NightMinutes
		for _, h := range rep.HourlyTimeline {
			if h.Hour >= 1 && h.Hour <= 4 {
				todayLateNight += h.ForegroundMinutes
			}
		}
		for _, a := range rep.TopApps {
			if !a.IsInfra {
				addApp(a.AppName, a.Category, a.ForegroundMinutes, a.UploadBytes+a.DownloadBytes)
			}
		}
	}

	effectiveMins := pastFg + todayFg
	observedDays := pastDays
	if todayFg > 0 || todayNight > 0 {
		observedDays++
	}
	if observedDays <= 0 {
		if rep.Range.isMultiDay() && len(rep.DailyTrend) > 0 {
			for _, d := range rep.DailyTrend {
				if d.ForegroundMinutes > 0 {
					observedDays++
				}
			}
		}
		observedDays = max(1, observedDays)
	}
	avgDailyNight := float64(pastNight+todayNight) / float64(observedDays)
	avgDailyLateNight := float64(pastLateNight+todayLateNight) / float64(observedDays)

	proxyPct := rep.ProxySharePct
	if totB := pastProxyB + pastDirectB + todayProxyB + todayDirectB; totB > 0 {
		proxyPct = math.Round((float64(pastProxyB+todayProxyB)/float64(totB))*1000) / 10
	}

	appList := make([]histAppAgg, 0, len(appAgg))
	var totalAppFg, aiDevFg, socialFg int
	for _, ha := range appAgg {
		appList = append(appList, *ha)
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

	techAI := rep.Radar.TechAI
	socialScore := rep.Radar.Social
	if totalAppFg > 0 {
		techAI = int(math.Round(min(100, (float64(aiDevFg)/float64(totalAppFg)*100)*1.35)))
		socialScore = int(math.Round(min(100, (float64(socialFg)/float64(totalAppFg)*100)*1.35)))
	}

	totalWeight, ruleWeights, matched := collectPersonaRuleSignals(appList, rep.summaryOnly)

	hasCompletedSleep := sleepRes.personaCompletedNights > 0
	sleepNights := sleepRes.personaCompletedNights
	medWakeMin := sleepRes.personaMedWakeMin
	medBedOff := sleepRes.personaMedBedOff
	if !hasCompletedSleep && env == nil && rep.Circadian.SleepStatus == "completed" {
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

	return personaCorpus{
		effectiveMinutes:      effectiveMins,
		historicalDaysUsed:    pastDays,
		observedDays:          observedDays,
		avgDailyNightMins:     avgDailyNight,
		avgDailyLateNightMins: avgDailyLateNight,
		proxySharePct:         proxyPct,
		techAI:                techAI,
		socialScore:           socialScore,
		hasCompletedSleep:     hasCompletedSleep,
		sleepCompletedNights:  sleepNights,
		sleepMedWakeMin:       medWakeMin,
		sleepMedBedOff:        medBedOff,
		totalWeight:           totalWeight,
		ruleWeights:           ruleWeights,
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
	if corpus == nil || corpus.totalWeight <= 0 || corpus.effectiveMinutes < 5 {
		return ProfileTraitInference{Label: "待判定", Confidence: min(25, maxConf)}
	}
	var appScores [6]float64
	for _, rw := range corpus.ruleWeights {
		for idx := range 6 {
			appScores[idx] += rw.rule.ageWeights[idx] * rw.weight
		}
	}

	// 经验贝叶斯弱先验收缩：小样本向 ~31.2 岁中性分布平滑收敛，大样本自然逼近真实行为分布
	var post [6]float64
	postSum := 0.0
	maxPost := 0.0
	for i := range 6 {
		post[i] = appScores[i] + agePriorWeight*ageNeutralPrior[i]
		postSum += post[i]
		maxPost = max(maxPost, post[i])
	}
	if postSum <= 0 {
		post[2] = 1
		postSum, maxPost = 1, 1
	}

	weightedAge := 0.0
	for i := range 6 {
		weightedAge += (post[i] / postSum) * ageCohortAnchors[i]
	}

	// 纯应用后验尾部校准（不混入作息注入，避免早起信号被双重/三重放大）
	seniorShare := (post[4] + post[5]) / postSum
	youthShare := (post[0] + post[1]) / postSum
	weightedAge += 11.0 * linearRamp(seniorShare, 0.27, 0.54)
	weightedAge -= 4.5 * linearRamp(youthShare, 0.45, 0.70)

	// 平滑连续、单次施加、有界的作息与行为修正（绝不采信 SleepStatus=="insufficient" 原始回退）
	sampleScale := linearRamp(corpus.totalWeight, 0.0, 30.0)
	if corpus.hasCompletedSleep {
		nightScale := 0.60
		if corpus.sleepCompletedNights >= 3 {
			nightScale = 1.0
		} else if corpus.sleepCompletedNights == 2 {
			nightScale = 0.85
		}
		// 14 日完整跨夜起床中位数：07:30->04:30 平滑增至 +3.5 岁；09:00->11:30 平滑减至 -1.5 岁
		wakeDelta := 3.5*linearRamp(float64(corpus.sleepMedWakeMin), 450, 270) -
			1.5*linearRamp(float64(corpus.sleepMedWakeMin), 540, 690)
		// 14 日完整跨夜入睡中位数：22:30->20:30 平滑增至 +2.5 岁；00:00->02:30 平滑减至 -2.0 岁
		bedDelta := 2.5*linearRamp(float64(corpus.sleepMedBedOff), -90, -210) -
			2.0*linearRamp(float64(corpus.sleepMedBedOff), 0, 150)
		weightedAge += (wakeDelta + bedDelta) * nightScale * sampleScale
	}

	// 14 日日均深夜活跃（仅计 01:00..04:59，绝不把 05:00 早起银发误当夜猫子；已按观测天数归一化，最多 -2.0 岁）
	weightedAge -= 2.0 * linearRamp(corpus.avgDailyLateNightMins, 5.0, 35.0) * sampleScale

	// 14 日出海占比（向中青年微调，最多 -1.8 岁且不继续下拉低龄群体）
	if weightedAge > 26.0 {
		proxyPull := 1.8 * linearRamp(corpus.proxySharePct, 20.0, 65.0) * sampleScale
		weightedAge -= min(weightedAge-26.0, proxyPull)
	}

	// 14 日 TechAI 平滑微调（向 ~29 岁柔性收敛，最多 ±1.5 岁）
	if techStrength := linearRamp(float64(corpus.techAI), 30.0, 70.0) * sampleScale; techStrength > 0 {
		weightedAge += max(-1.5, min(1.5, (29.0-weightedAge)*0.25)) * techStrength
	}

	age := min(72, max(14, int(math.Round(weightedAge))))
	topPct := (maxPost / postSum) * 100
	conf := min(maxConf, max(25, 32+int(topPct*0.95)))
	return ProfileTraitInference{
		Label:        fmt.Sprintf("%d 岁", age),
		EstimatedAge: age,
		Confidence:   conf,
	}
}
