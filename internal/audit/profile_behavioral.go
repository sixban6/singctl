// 文件职责：实现 FBI 级行为侧写引擎，涵盖生物钟睡眠推算、注意力切换熵、Markov 习惯转移链、六维行为雷达、7日基线偏移、息屏暗流与注册表式标签。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

// DeviceTargetStat 描述应用内或未知黑洞内具体域名的聚合流量统计。
type DeviceTargetStat struct {
	Target        string `json:"target"`
	Bytes         int64  `json:"bytes"`
	UploadBytes   int64  `json:"uploadBytes,omitempty"`
	DownloadBytes int64  `json:"downloadBytes,omitempty"`
	IsUnknown     bool   `json:"isUnknown,omitempty"`
	Outbound      string `json:"outbound,omitempty"`
	RiskScore     int    `json:"riskScore,omitempty"`
}

// DeviceLiveApp 描述设备此刻正在活跃通信的应用与实时速率。
type DeviceLiveApp struct {
	AppName       string   `json:"appName"`
	Category      string   `json:"category"`
	CategoryLabel string   `json:"categoryLabel"`
	Outbound      string   `json:"outbound"`
	Chains        []string `json:"chains,omitempty"`
	UploadBps     float64  `json:"uploadBps"`
	DownloadBps   float64  `json:"downloadBps"`
	ActiveConns   int      `json:"activeConns"`
	SampleTarget  string   `json:"sampleTarget,omitempty"`
}

// DeviceSessionBlock 描述基于 1 分钟位图提取的连续前台使用会话块（供 24h 甘特时间轴展示）。
type DeviceSessionBlock struct {
	AppName       string      `json:"appName"`
	Category      AppCategory `json:"category"`
	CategoryLabel string      `json:"categoryLabel"`
	StartMin      int         `json:"startMin"` // 0..1439 当天分钟偏移（或窗口内分钟序）
	EndMin        int         `json:"endMin"`
	StartLabel    string      `json:"startLabel"`
	EndLabel      string      `json:"endLabel"`
	DurationMin   int         `json:"durationMin"`
	Hour          int         `json:"hour"`
}

// DeviceCircadianProfile 描述设备的生物钟、跨零点睡眠窗口与工作日/周末作息对比。
type DeviceCircadianProfile struct {
	WakeTime          string  `json:"wakeTime,omitempty"`
	SleepTime         string  `json:"sleepTime,omitempty"`
	EstSleepHours     float64 `json:"estSleepHours,omitempty"`
	WakeApp           string  `json:"wakeApp,omitempty"`
	BedtimeApp        string  `json:"bedtimeApp,omitempty"`
	RegularityScore   int     `json:"regularityScore"`
	RoutineLabel      string  `json:"routineLabel"`
	NightMinutes      int     `json:"nightMinutes"`
	WeekdayAvgMin     int     `json:"weekdayAvgMin"`
	WeekendAvgMin     int     `json:"weekendAvgMin"`
	WeekendShiftPct   float64 `json:"weekendShiftPct"`
	SleepStatus       string  `json:"sleepStatus"`
	SleepDate         string  `json:"sleepDate,omitempty"`
	BedtimeNextDay    bool    `json:"bedtimeNextDay,omitempty"`
	AvgSleepHours     float64 `json:"avgSleepHours,omitempty"`
	SleepSampleNights int     `json:"sleepSampleNights"`
	LeaveHomeTime       string                   `json:"leaveHomeTime,omitempty"`
	ReturnHomeTime      string                   `json:"returnHomeTime,omitempty"`
	AwayStatus          string                   `json:"awayStatus,omitempty"`
	AwayHours           float64                  `json:"awayHours,omitempty"`
	AwaySampleDays      int                      `json:"awaySampleDays,omitempty"`
	LongestStretch      *DeviceContinuousStretch `json:"longestStretch,omitempty"`
	PostMidnightMinutes int                      `json:"postMidnightMinutes"`
	LateNightStreakDays int                      `json:"lateNightStreakDays"`
	MiddayRest          *DeviceMiddayRest        `json:"middayRest,omitempty"`
	LastInteractionTime string                   `json:"lastInteractionTime,omitempty"`
	LastInteractionApp  string                   `json:"lastInteractionApp,omitempty"`
	LastInteractionDate string                   `json:"lastInteractionDate,omitempty"`
	LastInteractionUnix int64                    `json:"lastInteractionUnix,omitempty"`
}

// DeviceHabitTransition 描述基于 1 分钟时间序列抽取的 Markov App 习惯转移链。
type DeviceHabitTransition struct {
	FromApp        string  `json:"fromApp"`
	ToApp          string  `json:"toApp"`
	Count          int     `json:"count"`
	ProbabilityPct float64 `json:"probabilityPct"`
}

// DeviceAttentionProfile 描述认知专注度、每小时切屏频次与碎片化倾向。
type DeviceAttentionProfile struct {
	FocusScore       int     `json:"focusScore"`
	SwitchingPerHour float64 `json:"switchingPerHour"`
	ShortSessionPct  float64 `json:"shortSessionPct"`
	MultiTaskPct     float64 `json:"multiTaskPct"`
	StyleLabel       string  `json:"styleLabel"`
	StyleDetail      string  `json:"styleDetail"`
}

// DeviceRadarScores 描述六维行为人格评分（0~100）。
type DeviceRadarScores struct {
	Focus      int `json:"focus"`
	TechAI     int `json:"techAi"`
	Media      int `json:"media"`
	Social     int `json:"social"`
	Global     int `json:"global"`
	Discipline int `json:"discipline"`
}

// DeviceBehaviorAnomaly 描述相对个体 7 日基线的行为偏移告警。
type DeviceBehaviorAnomaly struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // high | warn | info
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Metric   string `json:"metric,omitempty"`
}

// DeviceBaselineDrift 描述相对多日历史基线的用量偏移与首次现身新实体。
type DeviceBaselineDrift struct {
	BaselineAvgMinutes int                     `json:"baselineAvgMinutes"`
	DeltaPct           float64                 `json:"deltaPct"`
	Trend              string                  `json:"trend"` // surge | drop | steady | insufficient
	Anomalies          []DeviceBehaviorAnomaly `json:"anomalies"`
	NewApps            []string                `json:"newApps,omitempty"`
	NewDomains         []string                `json:"newDomains,omitempty"`
}

// DeviceShadowProfile 描述息屏后台静默流量、异常暗流与安全/隐私关联风险。
type DeviceShadowProfile struct {
	OffScreenUploadBytes   int64              `json:"offScreenUploadBytes"`
	OffScreenDownloadBytes int64              `json:"offScreenDownloadBytes"`
	BackgroundMinutes      int                `json:"backgroundMinutes"`
	SuspiciousFlows        int                `json:"suspiciousFlows"`
	HighRiskFlows          int                `json:"highRiskFlows"`
	MaxSecurityScore       int                `json:"maxSecurityScore"`
	MaxPrivacyScore        int                `json:"maxPrivacyScore"`
	PCDNFlows              int                `json:"pcdnFlows"`
	TopShadowTargets       []DeviceTargetStat `json:"topShadowTargets"`
}

// PersonaTagRule 定义声明式设备行为标签检测器（OCP 扩展点）。
type PersonaTagRule func(ctx *personaEvalContext) *DevicePersonaTag

type personaEvalContext struct {
	rep      *DeviceProfileReport
	catShare map[AppCategory]DeviceCategoryStat
}

var defaultPersonaTagRules = []PersonaTagRule{
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if !ctx.rep.IsNatSubRouter {
			return nil
		}
		return &DevicePersonaTag{ID: "nat_router", Label: "下级路由 NAT 汇总", Tone: "warn", Detail: "当前流量由多台下级终端共用此路由 IP 汇聚而成，建议参考整体倾向或至下级路由查看单机画像"}
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		nightMin := ctx.rep.Circadian.NightMinutes
		if nightMin >= 15 || (ctx.rep.TotalForegroundMinutes > 0 && float64(nightMin)/float64(ctx.rep.TotalForegroundMinutes) >= 0.25) {
			return &DevicePersonaTag{ID: "night_owl", Label: "凌晨夜猫子", Tone: "warn", Detail: fmt.Sprintf("凌晨 01:00–05:59 累计存在 %d 分钟主动交互", nightMin)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if c := ctx.catShare[AppCategoryVideo]; c.Minutes >= 10 && c.SharePct >= 45 {
			return &DevicePersonaTag{ID: "video_heavy", Label: "重度影音", Tone: "accent", Detail: fmt.Sprintf("视频娱乐占前景活跃时长的 %.0f%%（%d 分钟）", c.SharePct, c.Minutes)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if c := ctx.catShare[AppCategoryAIDev]; c.Minutes >= 10 && c.SharePct >= 30 {
			return &DevicePersonaTag{ID: "ai_dev_heavy", Label: "AI / 开发高频", Tone: "ok", Detail: fmt.Sprintf("AI 工具与研发类应用占 %.0f%%（%d 分钟）", c.SharePct, c.Minutes)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if c := ctx.catShare[AppCategorySocial]; c.Minutes >= 10 && c.SharePct >= 35 {
			return &DevicePersonaTag{ID: "social_active", Label: "高频社交", Tone: "accent", Detail: fmt.Sprintf("社交互动占前景活跃时长的 %.0f%%（%d 分钟）", c.SharePct, c.Minutes)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		gMins := ctx.catShare[AppCategoryGaming].Minutes + ctx.catShare[AppCategoryGamingMusic].Minutes
		gPct := ctx.catShare[AppCategoryGaming].SharePct + ctx.catShare[AppCategoryGamingMusic].SharePct
		if gMins >= 15 && gPct >= 25 {
			return &DevicePersonaTag{ID: "gaming_heavy", Label: "游戏高频", Tone: "accent", Detail: fmt.Sprintf("游戏类应用活跃 %d 分钟（占 %.0f%%）", gMins, gPct)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if ctx.rep.ProxySharePct >= 50 && ctx.rep.UploadBytes+ctx.rep.DownloadBytes >= 1024*1024 {
			return &DevicePersonaTag{ID: "proxy_heavy", Label: "出海分流高频", Tone: "accent", Detail: fmt.Sprintf("%.0f%% 的通信流量经由代理策略组出站", ctx.rep.ProxySharePct)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if ctx.rep.BaselineDrift.Trend == "surge" && ctx.rep.BaselineDrift.DeltaPct >= 50 {
			return &DevicePersonaTag{ID: "usage_surge", Label: fmt.Sprintf("较基线暴增 +%.0f%%", ctx.rep.BaselineDrift.DeltaPct), Tone: "warn", Detail: fmt.Sprintf("活跃时长较 7 日均值（%d 分钟）明显飙升", ctx.rep.BaselineDrift.BaselineAvgMinutes)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if ctx.rep.TotalForegroundMinutes >= 20 {
			if ctx.rep.Attention.FocusScore >= 72 {
				return &DevicePersonaTag{ID: "deep_focus", Label: "深度专注型", Tone: "ok", Detail: ctx.rep.Attention.StyleDetail}
			}
			if ctx.rep.Attention.ShortSessionPct >= 65 && ctx.rep.Attention.SwitchingPerHour >= 8 {
				return &DevicePersonaTag{ID: "fragment_browsing", Label: "高频碎片切换", Tone: "neutral", Detail: ctx.rep.Attention.StyleDetail}
			}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if ctx.rep.Shadow.HighRiskFlows > 0 || ctx.rep.Shadow.PCDNFlows > 0 || ctx.rep.Shadow.OffScreenUploadBytes >= 10*1024*1024 {
			return &DevicePersonaTag{ID: "shadow_alert", Label: "暗流 / 风险警示", Tone: "warn", Detail: fmt.Sprintf("存在 %d 条高危/可疑流或较多息屏外发流量，建议进入「暗流与新现」页签核查", ctx.rep.Shadow.HighRiskFlows+ctx.rep.Shadow.SuspiciousFlows)}
		}
		return nil
	},
	func(ctx *personaEvalContext) *DevicePersonaTag {
		if ctx.rep.TotalBackgroundMinutes >= 20 && ctx.rep.TotalBackgroundMinutes > ctx.rep.TotalForegroundMinutes*2 {
			return &DevicePersonaTag{ID: "high_bg", Label: "后台保活较多", Tone: "neutral", Detail: fmt.Sprintf("息屏推送/底座同步累计 %d 分钟，已自动剥离出前台时长", ctx.rep.TotalBackgroundMinutes)}
		}
		return nil
	},
}

func evaluatePersonaTags(rep *DeviceProfileReport) {
	catShare := make(map[AppCategory]DeviceCategoryStat, len(rep.Categories))
	for _, c := range rep.Categories {
		catShare[c.Category] = c
	}
	ctx := &personaEvalContext{rep: rep, catShare: catShare}
	seen := make(map[string]struct{})
	for _, rule := range defaultPersonaTagRules {
		if tag := rule(ctx); tag != nil {
			if _, dup := seen[tag.ID]; !dup {
				seen[tag.ID] = struct{}{}
				rep.PersonaTags = append(rep.PersonaTags, *tag)
			}
		}
	}
}

func fillScratchFromDeviceProfile(devProf *persistedDeviceProfile, windowStartMin, curMin int64, scratch *behavioralWindowScratch) {
	if devProf == nil || len(devProf.Apps) == 0 {
		return
	}
	apps := make([]*persistedAppBitset, 0, len(devProf.Apps))
	for _, app := range devProf.Apps {
		if app != nil && !app.IsInfra && app.EpochMinute >= windowStartMin {
			apps = append(apps, app)
		}
	}
	if len(apps) == 0 {
		return
	}
	slices.SortFunc(apps, func(a, b *persistedAppBitset) int {
		return cmp.Compare(a.AppName, b.AppName)
	})
	scratch.windowStartMin = windowStartMin
	scratch.windowLen = int(min(int64(profileDayMinutes), curMin-windowStartMin+1))
	scratch.appNames = make([]string, len(apps))
	for i, app := range apps {
		scratch.appNames[i] = app.AppName
		idx := uint8(min(255, i))
		endMin := min(curMin, app.EpochMinute)
		forEachActiveBitInRange(&app.Bits, windowStartMin, endMin, func(m int64) {
			if off := int(m - windowStartMin); off >= 0 && off < profileDayMinutes {
				if scratch.minCount[off] == 0 {
					scratch.firstApp[off] = idx
				}
				if scratch.minCount[off] < 255 {
					scratch.minCount[off]++
				}
				scratch.hasData = true
			}
		})
	}
}

func computeBehavioralInsights(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	scratch *behavioralWindowScratch,
	ip, mac string,
	windowStartMin int64,
) {
	// 1. 复用单次位图扫描产出的零分配栈数组统计多任务占比与 Markov 习惯转移链
	if scratch == nil || (!scratch.hasData && rep.Range.isMultiDay() && devProf != nil) {
		var localScratch behavioralWindowScratch
		fillScratchFromDeviceProfile(devProf, windowStartMin, env.curMin, &localScratch)
		scratch = &localScratch
	}

	activeMinsCount := 0
	multiTaskMins := 0
	switchCount := 0
	var transCount map[uint16]int
	var fromTotals map[uint8]int
	prevAppIdx := -1
	prevOff := -1

	if scratch.hasData && len(scratch.appNames) > 0 {
		limit := min(profileDayMinutes, max(0, scratch.windowLen))
		wantTransitions := !rep.summaryOnly
		for off := range limit {
			cnt := scratch.minCount[off]
			if cnt == 0 {
				continue
			}
			activeMinsCount++
			if cnt > 1 {
				multiTaskMins++
			}
			curIdx := int(scratch.firstApp[off])
			if prevAppIdx >= 0 && curIdx != prevAppIdx {
				if wantTransitions && off-prevOff <= 5 {
					if transCount == nil {
						transCount = make(map[uint16]int, 16)
						fromTotals = make(map[uint8]int, 8)
					}
					pairKey := (uint16(prevAppIdx) << 8) | uint16(curIdx)
					transCount[pairKey]++
					fromTotals[uint8(prevAppIdx)]++
				}
				switchCount++
			}
			prevAppIdx, prevOff = curIdx, off
		}
	}

	if len(transCount) > 0 {
		transitions := make([]DeviceHabitTransition, 0, min(8, len(transCount)))
		for pairKey, cnt := range transCount {
			if cnt <= 0 {
				continue
			}
			fromIdx := uint8(pairKey >> 8)
			toIdx := uint8(pairKey & 0xff)
			if int(fromIdx) >= len(scratch.appNames) || int(toIdx) >= len(scratch.appNames) {
				continue
			}
			tot := max(1, fromTotals[fromIdx])
			transitions = append(transitions, DeviceHabitTransition{
				FromApp:        scratch.appNames[fromIdx],
				ToApp:          scratch.appNames[toIdx],
				Count:          cnt,
				ProbabilityPct: math.Round((float64(cnt)/float64(tot))*1000) / 10,
			})
		}
		slices.SortFunc(transitions, func(a, b DeviceHabitTransition) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(b.ProbabilityPct, a.ProbabilityPct), cmp.Compare(a.FromApp, b.FromApp))
		})
		if len(transitions) > 6 {
			transitions = transitions[:6]
		}
		rep.HabitTransitions = transitions
	}

	// 2. 注意力与专注度评估
	totalSess, shortSess := 0, 0
	for _, a := range rep.TopApps {
		totalSess += a.Sessions
		if a.Sessions > 0 && a.AvgSessionMin <= 3 {
			shortSess += a.Sessions
		}
	}
	shortPct := 0.0
	if totalSess > 0 {
		shortPct = math.Round((float64(shortSess)/float64(totalSess))*1000) / 10
	}
	multiPct := 0.0
	if activeMinsCount > 0 {
		multiPct = math.Round((float64(multiTaskMins)/float64(activeMinsCount))*1000) / 10
	}
	hoursActive := max(1.0, float64(max(1, rep.TotalForegroundMinutes))/60.0)
	switchPerHr := math.Round((float64(switchCount)/hoursActive)*10) / 10

	focusScore := 50
	if rep.TotalForegroundMinutes > 0 {
		avgDur := float64(rep.TotalForegroundMinutes) / float64(max(1, totalSess))
		durBonus := min(35.0, avgDur*2.2)
		fragPenalty := min(30.0, shortPct*0.3)
		switchPenalty := min(20.0, switchPerHr*1.2)
		focusScore = int(math.Round(max(10.0, min(98.0, 55.0+durBonus-fragPenalty-switchPenalty))))
	}
	styleLabel, styleDetail := "均衡切换型", "应用间切换节奏适中，兼顾长时沉浸与多任务处理"
	if rep.TotalForegroundMinutes == 0 {
		styleLabel, styleDetail = "待观察", "当前周期暂未积累足够的主动交互样本"
	} else if focusScore >= 72 {
		styleLabel = "深度心流型"
		styleDetail = fmt.Sprintf("单次平均停留较长，低切屏频率（%.1f 次/h）", switchPerHr)
	} else if shortPct >= 60 || switchPerHr >= 10 {
		styleLabel = "碎片高频切换"
		styleDetail = fmt.Sprintf("短时会话占比 %.0f%%，切屏频次约 %.1f 次/小时", shortPct, switchPerHr)
	}
	rep.Attention = DeviceAttentionProfile{
		FocusScore:       focusScore,
		SwitchingPerHour: switchPerHr,
		ShortSessionPct:  shortPct,
		MultiTaskPct:     multiPct,
		StyleLabel:       styleLabel,
		StyleDetail:      styleDetail,
	}

	// 3. 生物钟、睡眠推算与工作日 vs 周末分析
	digest := env.lookupDeviceHistDigest(ip, mac)
	sleepRes := computeCircadianAndDrift(rep, env, devProf, digest, ip, mac)

	// 4. 六维雷达、综合侧写代号、人格深度侧写与 12 项事实级网络遥测指标
	computeRadarAndCodename(rep)
	computeDeepPersonaProfile(rep, env, devProf, digest, sleepRes)
	computeDeviceFactualMetrics(rep, env, digest, ip, mac)
}

func cosineSim24(a, b [24]int) float64 {
	var dot, na, nb float64
	for i := range 24 {
		fa, fb := float64(a[i]), float64(b[i])
		dot += fa * fb
		na += fa * fa
		nb += fb * fb
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

func computeCircadianAndDrift(rep *DeviceProfileReport, env *profileBuildEnv, devProf *persistedDeviceProfile, digest *deviceHistDigest, ip, mac string) deviceSleepSummary {
	nightMin := 0
	for _, h := range rep.HourlyTimeline {
		if h.Hour >= 1 && h.Hour <= 5 {
			nightMin += h.ForegroundMinutes
		}
	}

	var fallbackWakeTime, fallbackSleepTime, fallbackWakeApp, fallbackBedtimeApp string
	if rep.Range == ProfileRangeYesterday {
		var cl *identityCluster
		if env != nil {
			cl = env.identityPlan.clusterForIP(ip)
		}
		if yestRollup := resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac); yestRollup != nil {
			fallbackWakeApp = yestRollup.FirstApp
			fallbackBedtimeApp = yestRollup.LastApp
			if yestRollup.FirstFgMin > 0 {
				m := int(yestRollup.FirstFgMin - 1)
				fallbackWakeTime = clockHHMM[min(profileDayMinutes-1, max(0, m))]
			}
			if yestRollup.LastFgMinOfDay > 0 {
				m := int(yestRollup.LastFgMinOfDay - 1)
				fallbackSleepTime = clockHHMM[min(profileDayMinutes-1, max(0, m))]
			}
		}
	}
	if rep.todayBounds.has {
		fallbackWakeTime = cmp.Or(fallbackWakeTime, clockHHMM[rep.todayBounds.firstMin])
		fallbackWakeApp = cmp.Or(fallbackWakeApp, rep.todayBounds.firstApp)
		fallbackSleepTime = cmp.Or(fallbackSleepTime, clockHHMM[rep.todayBounds.lastEndMod])
		fallbackBedtimeApp = cmp.Or(fallbackBedtimeApp, rep.todayBounds.lastApp)
	} else if len(rep.SessionsTimeline) > 0 {
		firstSess := rep.SessionsTimeline[0]
		lastSess := rep.SessionsTimeline[0]
		for _, sess := range rep.SessionsTimeline[1:] {
			if sess.EndMin > lastSess.EndMin || (sess.EndMin == lastSess.EndMin && sess.AppName > lastSess.AppName) {
				lastSess = sess
			}
		}
		fallbackWakeTime = cmp.Or(fallbackWakeTime, firstSess.StartLabel)
		fallbackWakeApp = cmp.Or(fallbackWakeApp, firstSess.AppName)
		fallbackSleepTime = cmp.Or(fallbackSleepTime, lastSess.EndLabel)
		fallbackBedtimeApp = cmp.Or(fallbackBedtimeApp, lastSess.AppName)
	}

	var todayRollup *dailyDeviceRollup
	var historicalApps map[string]bool
	pastDaysCount, baselineAvg, pastVectorsCnt, pastNightTotal := 0, 0, 0, 0
	regularity := 65
	wdAvg, weAvg := 0, 0
	weShift := 0.0

	if digest != nil {
		todayRollup = digest.todayRollup
		historicalApps = digest.historicalApps
		pastDaysCount = digest.pastDaysCount
		baselineAvg = digest.baselineAvgMins
		pastVectorsCnt = digest.pastVectorsCnt
		pastNightTotal = digest.pastNightTotal
		wdAvg, weAvg, weShift = digest.weekdayAvg, digest.weekendAvg, digest.weekendShiftPct
		if digest.regularityScore > 0 {
			regularity = digest.regularityScore
		} else if nightMin >= 20 {
			regularity = 42
		}
		if todayRollup != nil && rep.Range != ProfileRangeYesterday {
			if fallbackWakeApp == "" && todayRollup.FirstApp != "" {
				fallbackWakeApp = todayRollup.FirstApp
			}
			if fallbackBedtimeApp == "" && todayRollup.LastApp != "" {
				fallbackBedtimeApp = todayRollup.LastApp
			}
			if fallbackWakeTime == "" && todayRollup.FirstFgMin > 0 {
				m := int(todayRollup.FirstFgMin - 1)
				fallbackWakeTime = clockHHMM[min(profileDayMinutes-1, max(0, m))]
			}
			if fallbackSleepTime == "" && todayRollup.LastFgMinOfDay > 0 {
				m := int(todayRollup.LastFgMinOfDay - 1)
				fallbackSleepTime = clockHHMM[min(profileDayMinutes-1, max(0, m))]
			}
		}
	} else if nightMin >= 20 {
		regularity = 42
	}

	sleepRes := computeDeviceSleepProfile(rep, env, devProf, digest, ip, mac)
	var wakeTime, sleepTime, wakeApp, bedtimeApp string
	switch sleepRes.status {
	case "completed":
		wakeTime = sleepRes.wakeTime
		sleepTime = sleepRes.sleepTime
		wakeApp = cmp.Or(sleepRes.wakeApp, fallbackWakeApp)
		bedtimeApp = cmp.Or(sleepRes.bedtimeApp, fallbackBedtimeApp)
	case "pending":
		sleepTime = sleepRes.sleepTime
		bedtimeApp = sleepRes.bedtimeApp
	case "not_applicable":
		// 非自然人终端/下级路由不输出睡眠时刻
	default:
		wakeTime = fallbackWakeTime
		sleepTime = cmp.Or(sleepRes.sleepTime, fallbackSleepTime)
		wakeApp = fallbackWakeApp
		bedtimeApp = cmp.Or(sleepRes.bedtimeApp, fallbackBedtimeApp)
	}

	routineLabel := "作息平稳"
	if nightMin >= 15 {
		routineLabel = "夜间活跃型"
	} else if regularity >= 78 {
		routineLabel = "作息高度规律"
	} else if regularity < 50 {
		routineLabel = "作息波动较大"
	}

	awayRes := computeDeviceAwayProfile(rep, env, devProf, digest, sleepRes, ip, mac)
	if sleepRes.hasOvernightBedtime && (sleepRes.status == "pending" || sleepRes.status == "insufficient") &&
		(awayRes.awayStatus == "away" || awayRes.awayStatus == "returned") {
		sleepRes.status = "away_before_wake"
	}
	cFacts := computeCircadianFacts(rep, env, devProf, digest, awayRes, ip, mac)

	rep.Circadian = DeviceCircadianProfile{
		WakeTime:            wakeTime,
		SleepTime:           sleepTime,
		EstSleepHours:       sleepRes.estSleepHours,
		WakeApp:             wakeApp,
		BedtimeApp:          bedtimeApp,
		RegularityScore:     regularity,
		RoutineLabel:        routineLabel,
		NightMinutes:        nightMin,
		WeekdayAvgMin:       wdAvg,
		WeekendAvgMin:       weAvg,
		WeekendShiftPct:     weShift,
		SleepStatus:         sleepRes.status,
		SleepDate:           sleepRes.sleepDate,
		BedtimeNextDay:      sleepRes.bedtimeNextDay,
		AvgSleepHours:       sleepRes.avgSleepHours,
		SleepSampleNights:   sleepRes.sampleNights,
		LeaveHomeTime:       awayRes.leaveHomeTime,
		ReturnHomeTime:      awayRes.returnHomeTime,
		AwayStatus:          awayRes.awayStatus,
		AwayHours:           awayRes.awayHours,
		AwaySampleDays:      awayRes.awaySampleDays,
		LongestStretch:      cFacts.longestStretch,
		PostMidnightMinutes: cFacts.postMidnightMinutes,
		LateNightStreakDays: cFacts.lateNightStreakDays,
		MiddayRest:          cFacts.middayRest,
		LastInteractionTime: cFacts.lastInteraction.timeStr,
		LastInteractionApp:  cFacts.lastInteraction.appName,
		LastInteractionDate: cFacts.lastInteraction.dateStr,
		LastInteractionUnix: cFacts.lastInteraction.unixSec,
	}

	// 计算基线偏移与首次现身新应用
	drift := DeviceBaselineDrift{Trend: "insufficient", Anomalies: []DeviceBehaviorAnomaly{}}
	if pastDaysCount > 0 && baselineAvg > 0 {
		drift.BaselineAvgMinutes = baselineAvg
		cmpMins := rep.TotalForegroundMinutes
		if rep.Range.isMultiDay() {
			cmpMins = max(1, rep.TotalForegroundMinutes/max(1, pastDaysCount+1))
			if todayRollup != nil && todayRollup.FgMins > 0 {
				cmpMins = todayRollup.FgMins
			}
		}
		deltaPct := math.Round(((float64(cmpMins-baselineAvg))/float64(baselineAvg))*1000) / 10
		drift.DeltaPct = deltaPct
		switch {
		case deltaPct >= 40 && cmpMins-baselineAvg >= 15:
			drift.Trend = "surge"
			if !rep.summaryOnly {
				topDriver := ""
				if len(rep.TopApps) > 0 {
					topDriver = "（主要由 " + rep.TopApps[0].AppName + " 驱动）"
				}
				drift.Anomalies = append(drift.Anomalies, DeviceBehaviorAnomaly{
					ID:       "usage_surge",
					Severity: "warn",
					Title:    fmt.Sprintf("活跃时长较 %d 日均值暴增 +%.0f%%", profileRetentionDays, deltaPct),
					Detail:   fmt.Sprintf("当前 %d 分钟，显著高于历史日均 %d 分钟%s", cmpMins, baselineAvg, topDriver),
					Metric:   fmt.Sprintf("+%.0f%%", deltaPct),
				})
			}
		case deltaPct <= -40 && baselineAvg-cmpMins >= 15:
			drift.Trend = "drop"
		default:
			drift.Trend = "steady"
		}
	}

	if !rep.summaryOnly && nightMin >= 5 && pastVectorsCnt >= 2 && pastNightTotal == 0 {
		drift.Anomalies = append(drift.Anomalies, DeviceBehaviorAnomaly{
			ID:       "atypical_night_activity",
			Severity: "high",
			Title:    "非典型凌晨亮屏行为",
			Detail:   fmt.Sprintf("过去数日凌晨 01:00–05:59 均保持静默，本周期出现 %d 分钟主动交互", nightMin),
			Metric:   fmt.Sprintf("%dm", nightMin),
		})
	}

	if len(historicalApps) > 0 {
		for i := range rep.TopApps {
			a := &rep.TopApps[i]
			if !historicalApps[a.AppName] && a.AppName != defaultUnclassifiedWebsiteApp {
				a.IsFirstSeen = true
				if len(drift.NewApps) < 8 {
					drift.NewApps = append(drift.NewApps, a.AppName)
				}
			}
			if !rep.summaryOnly && a.AppName == defaultUnclassifiedWebsiteApp {
				for _, t := range a.Targets {
					if len(drift.NewDomains) < 8 {
						drift.NewDomains = append(drift.NewDomains, t.Target)
					}
				}
			}
		}
		if !rep.summaryOnly && len(drift.NewApps) > 0 {
			drift.Anomalies = append(drift.Anomalies, DeviceBehaviorAnomaly{
				ID:       "first_seen_apps",
				Severity: "info",
				Title:    fmt.Sprintf("近 %d 日首次现身 %d 个新应用", profileRetentionDays, len(drift.NewApps)),
				Detail:   "新出现应用：" + strings.Join(drift.NewApps, "、"),
				Metric:   fmt.Sprintf("%d 个", len(drift.NewApps)),
			})
		}
	}
	rep.BaselineDrift = drift
	return sleepRes
}

func computeRadarAndCodename(rep *DeviceProfileReport) {
	catShare := make(map[AppCategory]float64, len(rep.Categories))
	for _, c := range rep.Categories {
		catShare[c.Category] += c.SharePct
	}
	techAI := int(math.Round(min(100, catShare[AppCategoryAIDev]*1.35)))
	media := int(math.Round(min(100, (catShare[AppCategoryVideo]+catShare[AppCategoryGaming]+catShare[AppCategoryMusic]+catShare[AppCategoryGamingMusic])*1.15)))
	social := int(math.Round(min(100, catShare[AppCategorySocial]*1.35)))
	global := int(math.Round(min(100, rep.ProxySharePct)))
	discipline := max(15, rep.Circadian.RegularityScore-min(35, rep.Circadian.NightMinutes))
	focus := rep.Attention.FocusScore
	if rep.TotalForegroundMinutes == 0 {
		focus = 0
	}
	rep.Radar = DeviceRadarScores{
		Focus:      focus,
		TechAI:     techAI,
		Media:      media,
		Social:     social,
		Global:     global,
		Discipline: discipline,
	}

	// 生成 FBI 风格行为侧写代号
	if rep.IsNatSubRouter {
		rep.Codename = "子网汇聚枢纽 · NAT 出口"
		return
	}
	if rep.TotalForegroundMinutes == 0 {
		if rep.Shadow.OffScreenUploadBytes > 512*1024 || rep.TotalBackgroundMinutes > 0 {
			rep.Codename = "静默潜伏 · 后台保活终端"
		} else {
			rep.Codename = "低噪待机 · 休眠观察对象"
		}
		return
	}
	prefix := "昼行规律"
	if rep.Circadian.NightMinutes >= 15 {
		prefix = "深夜活跃"
	} else if rep.BaselineDrift.Trend == "surge" {
		prefix = "突发放量"
	}
	archetype := "均衡探索者"
	switch {
	case techAI >= 45 && focus >= 65:
		archetype = "极客深度专注"
	case techAI >= 40:
		archetype = "AI / 研发高频"
	case catShare[AppCategoryGaming] >= 30:
		archetype = "竞技游戏玩家"
	case media >= 55:
		archetype = "沉浸影音娱乐"
	case social >= 45:
		archetype = "高频社交互动"
	case global >= 65:
		archetype = "跨境出海主力"
	}
	rep.Codename = prefix + " · " + archetype
}
