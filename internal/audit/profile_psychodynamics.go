// 文件职责：基于终端数字行为节律与偏好向量，采用国际主流的荣格分析心理学（MBTI 与八维认知功能、核心原型及面具/阴影补偿）构建深度人物性格剖析。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

// JungFunctionScore 描述荣格八维认知功能单项得分。
type JungFunctionScore struct {
	Code  string `json:"code"`
	Label string `json:"label"`
	Score int    `json:"score"`
}

// JungianProfile 描述荣格分析心理学（态度倾向、八维认知功能栈、核心原型与面具/阴影补偿）侧写。
type JungianProfile struct {
	Attitude           string              `json:"attitude"`
	DominantFunction   string              `json:"dominantFunction"`
	AuxiliaryFunction  string              `json:"auxiliaryFunction"`
	InferiorFunction   string              `json:"inferiorFunction"`
	FunctionStack      []string            `json:"functionStack"`
	FunctionScores     []JungFunctionScore `json:"functionScores"`
	PrimaryArchetype   string              `json:"primaryArchetype"`
	SecondaryArchetype string              `json:"secondaryArchetype"`
	PersonaMask        string              `json:"personaMask"`
	ShadowAspect       string              `json:"shadowAspect"`
	IndividuationScore int                 `json:"individuationScore"`
	Insight            string              `json:"insight"`
	Confidence         int                 `json:"confidence"`
	Evidence           []string            `json:"evidence,omitempty"`
}

// PsychodynamicTriadProfile 承载荣格分析心理学（MBTI 与八维认知功能）性格剖析结果。
type PsychodynamicTriadProfile struct {
	CoreTemperament  string         `json:"coreTemperament"`
	SynthesisSummary string         `json:"synthesisSummary"`
	Jungian          JungianProfile `json:"jungian"`
}

type psycheSignals struct {
	total         float64
	devAI         float64
	workFin       float64
	shortVideo    float64
	longMedia     float64
	gaming        float64
	socialIM      float64
	aestheticLife float64
	homeCare      float64
	deepRead      float64
	dayWorkMin    int
	nightFunMin   int
	nightTotalMin int
	dayDominant   AppCategory
	nightDominant AppCategory
	topHabitPct   float64
}

func clampPsycheScore(v float64) int {
	return min(96, max(12, int(math.Round(v))))
}

func collectPsycheSignals(rep *DeviceProfileReport, matched []matchedAppSignal) psycheSignals {
	var sig psycheSignals
	if rep == nil {
		return sig
	}
	for _, m := range matched {
		w := m.weight
		if w <= 0 {
			continue
		}
		sig.total += w
		bucket := psycheBucketNone
		if m.rule != nil {
			bucket = m.rule.psycheBucket
		}
		switch bucket {
		case psycheBucketDevAI:
			sig.devAI += w
		case psycheBucketWorkFin:
			sig.workFin += w
		case psycheBucketShortVideo:
			sig.shortVideo += w
		case psycheBucketLongMedia:
			sig.longMedia += w
		case psycheBucketGaming:
			sig.gaming += w
		case psycheBucketSocialIM:
			sig.socialIM += w
		case psycheBucketAestheticLife:
			sig.aestheticLife += w
		case psycheBucketHomeCare:
			sig.homeCare += w
		case psycheBucketDeepRead:
			sig.deepRead += w
		default:
			switch m.category {
			case AppCategoryAIDev:
				sig.devAI += w
			case AppCategoryGaming:
				sig.gaming += w
			case AppCategorySocial:
				sig.socialIM += w
			case AppCategoryShopping:
				sig.homeCare += w
			case AppCategoryMusic:
				sig.aestheticLife += w
			case AppCategoryVideo:
				sig.longMedia += w
			default:
				sig.deepRead += w * 0.5
			}
		}
	}

	if len(rep.SessionsTimeline) > 0 {
		dayCats := make(map[AppCategory]int, 6)
		nightCats := make(map[AppCategory]int, 6)
		for _, s := range rep.SessionsTimeline {
			dur := max(1, s.DurationMin)
			isNight := s.Hour >= 21 || s.Hour <= 5
			if isNight {
				sig.nightTotalMin += dur
				nightCats[s.Category] += dur
				if s.Category == AppCategoryVideo || s.Category == AppCategoryGaming || s.Category == AppCategoryMusic {
					sig.nightFunMin += dur
				}
			} else {
				dayCats[s.Category] += dur
				if s.Category == AppCategoryAIDev || strings.Contains(s.AppName, "飞书") ||
					strings.Contains(s.AppName, "钉钉") || strings.Contains(strings.ToLower(s.AppName), "notion") {
					sig.dayWorkMin += dur
				}
			}
		}
		topCat := func(m map[AppCategory]int) AppCategory {
			var best AppCategory
			bestMin := 0
			for cat, mins := range m {
				if mins > bestMin || (mins == bestMin && string(cat) < string(best)) {
					best, bestMin = cat, mins
				}
			}
			return best
		}
		sig.dayDominant = topCat(dayCats)
		sig.nightDominant = topCat(nightCats)
	}
	if len(rep.HabitTransitions) > 0 {
		sig.topHabitPct = rep.HabitTransitions[0].ProbabilityPct
	}
	return sig
}

func shareOf(part, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return min(1.0, max(0.0, part/total))
}

func buildNonHumanPsychodynamics(rep *DeviceProfileReport) PsychodynamicTriadProfile {
	form := cmp.Or(rep.Fingerprint.FormFactor, "嵌入式 / IoT 硬件节点")
	zeros := []JungFunctionScore{
		{Code: "Ti", Label: "内倾思维 (Ti)", Score: 0},
		{Code: "Te", Label: "外倾思维 (Te)", Score: 0},
		{Code: "Ni", Label: "内倾直觉 (Ni)", Score: 0},
		{Code: "Ne", Label: "外倾直觉 (Ne)", Score: 0},
		{Code: "Si", Label: "内倾感觉 (Si)", Score: 0},
		{Code: "Se", Label: "外倾感觉 (Se)", Score: 0},
		{Code: "Fi", Label: "内倾情感 (Fi)", Score: 0},
		{Code: "Fe", Label: "外倾情感 (Fe)", Score: 0},
	}
	return PsychodynamicTriadProfile{
		CoreTemperament:  "非自然人 · 自动化静默节点",
		SynthesisSummary: fmt.Sprintf("该设备识别为「%s」，仅产生底层保活与协议心跳，不适用荣格认知功能与 MBTI 性格侧写。", form),
		Jungian: JungianProfile{
			Attitude:           "非自然人硬件态",
			DominantFunction:   "N/A · 自动化指令执行",
			AuxiliaryFunction:  "N/A · 状态周期同步",
			InferiorFunction:   "N/A",
			FunctionStack:      []string{"SYS", "IOT", "AUTO", "IDLE"},
			FunctionScores:     zeros,
			PrimaryArchetype:   "静默守望器 (Automation Node)",
			SecondaryArchetype: "基础设施单元",
			PersonaMask:        "7×24 常驻硬件接口",
			ShadowAspect:       "无潜意识阴影冲突",
			IndividuationScore: 0,
			Insight:            "无人类认知偏好或原型象征投射。",
			Confidence:         95,
		},
	}
}

func inferPsychodynamicTriad(rep *DeviceProfileReport, dp *DeepPersonaProfile, matched []matchedAppSignal, maxConf int) PsychodynamicTriadProfile {
	if rep == nil || dp == nil {
		return PsychodynamicTriadProfile{}
	}
	if dp.DataQuality == "non_human" {
		return buildNonHumanPsychodynamics(rep)
	}
	sig := collectPsycheSignals(rep, matched)
	psyConf := min(maxConf, max(20, maxConf-6))
	if dp.DataQuality == "insufficient" {
		psyConf = min(30, maxConf)
	} else if dp.DataQuality == "multi_user" {
		psyConf = min(45, maxConf)
	}

	jung := inferJungianProfile(rep, dp, sig, psyConf)
	coreTemp := synthesizeCoreTemperament(rep, dp, &jung, sig)

	var summary string
	if !rep.summaryOnly {
		shortArch := strings.Split(jung.PrimaryArchetype, " (")[0]
		domShort := strings.Split(jung.DominantFunction, "（")[0]
		auxShort := strings.Split(jung.AuxiliaryFunction, "（")[0]
		mbti := cmp.Or(dp.Personality.MBTITendency, "均衡型")
		switch dp.DataQuality {
		case "insufficient":
			summary = fmt.Sprintf("当前主动交互样本较少，荣格认知侧写初显「%s」与「%s」倾向（主导功能轴 %s→%s），待积累满 30 分钟后结论将更稳健。",
				shortArch, mbti, domShort, auxShort)
		case "multi_user":
			summary = fmt.Sprintf("下级路由汇聚多终端流量，群体行为偏向「%s」原型与「%s」风格（主导功能轴 %s→%s），反映多设备综合用网气质。",
				shortArch, mbti, domShort, auxShort)
		default:
			summary = fmt.Sprintf("荣格认知模型与 MBTI 行为映射指向「%s」（%s），以 %s 为主导、%s 为辅助，日常呈现「%s」特征。",
				shortArch, mbti, domShort, auxShort, coreTemp)
		}
	}

	return PsychodynamicTriadProfile{
		CoreTemperament:  coreTemp,
		SynthesisSummary: summary,
		Jungian:          jung,
	}
}

type jungFuncMeta struct {
	code      string
	label     string
	detail    string
	introvert bool
	judging   bool
	opposite  string
}

var jungFunctions = [8]jungFuncMeta{
	{"Ti", "内倾思维 (Ti)", "Ti · 内倾思维（深度逻辑解构）", true, true, "Fe"},
	{"Te", "外倾思维 (Te)", "Te · 外倾思维（现实效能建构）", false, true, "Fi"},
	{"Ni", "内倾直觉 (Ni)", "Ni · 内倾直觉（深层洞察收敛）", true, false, "Se"},
	{"Ne", "外倾直觉 (Ne)", "Ne · 外倾直觉（跨界前沿探索）", false, false, "Si"},
	{"Si", "内倾感觉 (Si)", "Si · 内倾感觉（稳健经验秩序）", true, false, "Ne"},
	{"Se", "外倾感觉 (Se)", "Se · 外倾感觉（即时感官临场）", false, false, "Ni"},
	{"Fi", "内倾情感 (Fi)", "Fi · 内倾情感（审美与价值本真）", true, true, "Te"},
	{"Fe", "外倾情感 (Fe)", "Fe · 外倾情感（共情与群体联结）", false, true, "Ti"},
}

func jungMetaByCode(code string) jungFuncMeta {
	for _, m := range jungFunctions {
		if m.code == code {
			return m
		}
	}
	return jungFunctions[0]
}

func inferJungianProfile(rep *DeviceProfileReport, dp *DeepPersonaProfile, sig psycheSignals, conf int) JungianProfile {
	rDev := shareOf(sig.devAI, sig.total)
	rWork := shareOf(sig.workFin, sig.total)
	rShort := shareOf(sig.shortVideo, sig.total)
	rGame := shareOf(sig.gaming, sig.total)
	rMedia := shareOf(sig.longMedia, sig.total)
	rSocial := shareOf(sig.socialIM, sig.total)
	rAesth := shareOf(sig.aestheticLife, sig.total)
	rHome := shareOf(sig.homeCare, sig.total)
	rRead := shareOf(sig.deepRead, sig.total)

	focus := float64(rep.Attention.FocusScore)
	reg := float64(rep.Circadian.RegularityScore)
	proxy := rep.ProxySharePct

	const (
		jfTi = 0
		jfTe = 1
		jfNi = 2
		jfNe = 3
		jfSi = 4
		jfSe = 5
		jfFi = 6
		jfFe = 7
	)
	raw := [8]float64{
		jfTi: 38 + rDev*48 + rRead*20 + (focus-50)*0.42 - rSocial*12,
		jfTe: 38 + rWork*48 + rDev*20 + (reg-50)*0.30 + (focus-50)*0.22 + rHome*8,
		jfNi: 36 + rDev*38 + rRead*24 + (focus-50)*0.38 + min(14, proxy*0.18) - min(12, rep.Attention.SwitchingPerHour*0.5),
		jfNe: 36 + min(26, proxy*0.32) + rDev*16 + rMedia*12 + min(14, float64(rep.ActiveAppCount)*1.4) + min(12, float64(len(rep.BaselineDrift.NewApps))*5),
		jfSi: 38 + (reg-45)*0.52 + rHome*36 + min(16, sig.topHabitPct*0.22) - min(16, float64(rep.Circadian.NightMinutes)*0.4),
		jfSe: 36 + (rGame+rShort)*46 + rMedia*18 + rSocial*10 + min(14, rep.Attention.SwitchingPerHour*0.50),
		jfFi: 38 + rAesth*48 + rMedia*20 + rHome*10 + max(0, 12-rSocial*20),
		jfFe: 36 + rSocial*48 + rHome*30 + rAesth*12 - rDev*10,
	}

	var scores []JungFunctionScore
	if !rep.summaryOnly {
		scores = make([]JungFunctionScore, 8)
	}
	var scoreArr [8]int
	var iSum, eSum int
	for idx, m := range jungFunctions {
		sc := clampPsycheScore(raw[idx])
		if scores != nil {
			scores[idx] = JungFunctionScore{Code: m.code, Label: m.label, Score: sc}
		}
		scoreArr[idx] = sc
		if m.introvert {
			iSum += sc
		} else {
			eSum += sc
		}
	}

	// 1. 选出主导功能 (Dominant)
	domIdx := 0
	for idx := 1; idx < 8; idx++ {
		if scoreArr[idx] > scoreArr[domIdx] {
			domIdx = idx
		}
	}
	domMeta := jungFunctions[domIdx]
	// 2. 按经典荣格动力学选出异态互补轴辅助功能 (Auxiliary: opposite attitude & opposite J/P axis)
	auxIdx := 0
	auxBest := -1
	for idx, m := range jungFunctions {
		if m.introvert != domMeta.introvert && m.judging != domMeta.judging {
			if scoreArr[idx] > auxBest {
				auxBest = scoreArr[idx]
				auxIdx = idx
			}
		}
	}
	auxMeta := jungFunctions[auxIdx]
	tertMeta := jungMetaByCode(auxMeta.opposite)
	infMeta := jungMetaByCode(domMeta.opposite)
	infIdx := 0
	for idx, m := range jungFunctions {
		if m.code == infMeta.code {
			infIdx = idx
			break
		}
	}
	stack := []string{domMeta.code, auxMeta.code, tertMeta.code, infMeta.code}

	attitude := "双倾平衡型 (Ambiversion)"
	if iDiff := (iSum - eSum) / 4; iDiff >= 4 {
		attitude = "内倾型 (Introversion)"
	} else if iDiff <= -4 {
		attitude = "外倾型 (Extraversion)"
	}

	type archCand struct {
		name  string
		score float64
	}
	archs := [10]archCand{
		{"创造者 / 建筑师 (The Creator)", rDev*68 + float64(scoreArr[jfTi])*0.45 + float64(scoreArr[jfNi])*0.25},
		{"智者 (The Sage)", rDev*42 + rRead*50 + float64(scoreArr[jfNi]+scoreArr[jfTi])*0.32},
		{"魔术师 / 极客炼金师 (The Magician)", rDev*45 + min(30, proxy*0.35) + float64(dp.Socioeconomic.TechSavviness)*0.40},
		{"探索者 (The Explorer)", min(38, proxy*0.42) + float64(scoreArr[jfNe])*0.52 + rMedia*22},
		{"掌舵者 (The Ruler)", rWork*64 + float64(scoreArr[jfTe])*0.50 + reg*0.18},
		{"守护者 (The Caregiver)", rHome*60 + rSocial*30 + float64(scoreArr[jfSi]+scoreArr[jfFe])*0.36},
		{"竞技英雄 (The Hero)", rGame*74 + float64(scoreArr[jfSe])*0.42 + float64(scoreArr[jfTi])*0.18},
		{"生活审美家 (The Lover)", rAesth*70 + rMedia*24 + float64(scoreArr[jfFi])*0.46},
		{"乐天派 (The Jester)", rShort*70 + rSocial*22 + float64(scoreArr[jfSe])*0.42},
		{"归属常人 (The Everyman)", 44 + rSocial*28 + rHome*24 + float64(scoreArr[jfFe]+scoreArr[jfSi])*0.18},
	}
	slices.SortFunc(archs[:], func(a, b archCand) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.name, b.name))
	})
	primaryArch := archs[0].name
	secondaryArch := archs[1].name
	if rep.summaryOnly {
		return JungianProfile{PrimaryArchetype: primaryArch, SecondaryArchetype: secondaryArch, Attitude: attitude, Confidence: conf}
	}

	personaMask := describeJungPersona(sig.dayDominant, dp.Occupation.Label, domMeta.code)
	shadowAspect := describeJungShadow(rep, sig, infMeta)

	individuation := clampPsycheScore(36 + reg*0.32 + focus*0.26 + float64(scoreArr[infIdx])*0.22 - min(20, float64(rep.Circadian.NightMinutes)*0.55))

	insight := fmt.Sprintf("认知态度偏「%s」，功能栈按 %s 运转，主导原型契合「%s」。日间外显「%s」，而劣势功能 %s 与夜间节律折射出「%s」。",
		attitude, strings.Join(stack, " → "), primaryArch, personaMask, infMeta.code, shadowAspect)

	ev := []string{
		fmt.Sprintf("功能栈：%s", strings.Join(stack, " → ")),
		fmt.Sprintf("主导原型：%s", primaryArch),
	}
	if dp.Personality.MBTITendency != "" {
		ev = append(ev, "行为映射："+dp.Personality.MBTITendency)
	}

	return JungianProfile{
		Attitude:           attitude,
		DominantFunction:   domMeta.detail,
		AuxiliaryFunction:  auxMeta.detail,
		InferiorFunction:   infMeta.detail,
		FunctionStack:      stack,
		FunctionScores:     scores,
		PrimaryArchetype:   primaryArch,
		SecondaryArchetype: secondaryArch,
		PersonaMask:        personaMask,
		ShadowAspect:       shadowAspect,
		IndividuationScore: individuation,
		Insight:            insight,
		Confidence:         conf,
		Evidence:           ev,
	}
}

func describeJungPersona(dayCat AppCategory, occLabel, domCode string) string {
	switch {
	case dayCat == AppCategoryAIDev || strings.Contains(occLabel, "工程") || strings.Contains(occLabel, "AI"):
		return "理性精密的架构师 / 研发者面具（高专注、工具导向、低情绪冗余）"
	case strings.Contains(occLabel, "金融") || strings.Contains(occLabel, "商务") || strings.Contains(occLabel, "白领") || strings.Contains(occLabel, "产品"):
		return "高效克制的职场执行者面具（日程紧凑、协同有序、目标明确）"
	case dayCat == AppCategoryShopping || strings.Contains(occLabel, "电商") || strings.Contains(occLabel, "退休"):
		return "温和稳健的秩序守护者面具（务实照料、规律可靠、关注日常品质）"
	case dayCat == AppCategorySocial || strings.Contains(occLabel, "运营"):
		return "敏锐热情的社群联结者面具（保持互动共振与外部趋势敏锐度）"
	case domCode == "Fi" || dayCat == AppCategoryMusic || strings.Contains(occLabel, "设计"):
		return "细腻低调的审美观察者面具（追求精神质感与情绪留白）"
	default:
		return "松弛务实的日常适应者面具（顺应环境节奏、灵活切换生活场景）"
	}
}

func describeJungShadow(rep *DeviceProfileReport, sig psycheSignals, infMeta jungFuncMeta) string {
	if rep.Circadian.NightMinutes >= 15 || sig.nightFunMin >= 25 {
		switch sig.nightDominant {
		case AppCategoryGaming:
			return "夜间竞技释放补偿：在无现实评审压力的凌晨时段，通过高反馈对局释放潜意识掌控欲与竞争冲动"
		case AppCategoryVideo:
			return "深夜感官代偿阴影：日间高负荷理性运作后，借凌晨短视频/影音流进行无意识情绪宣泄与时间夺回"
		default:
			return "深夜独处潜行补偿：在外界静默的凌晨窗口收回社会面具，借由私密浏览重建内在心理自主权"
		}
	}
	switch infMeta.code {
	case "Fe":
		return "劣势外倾情感 (Fe) 潜影：高度专注内在逻辑体系，容易忽略外在人际寒暄，偶尔通过低阻力社群旁观实现补偿"
	case "Fi":
		return "劣势内倾情感 (Fi) 潜影：长期以效率与现实规则为主轴，内心深处渴望被高质量影音或美学体验温柔接住"
	case "Se":
		return "劣势外倾感觉 (Se) 潜影：长期沉浸抽象推演与概念探索，高压后易向即时感官刺激或短时娱乐寻求接地补偿"
	case "Si":
		return "劣势内倾感觉 (Si) 潜影：热衷追逐前沿新变量与跨界灵感，对固定枯燥作息略显抗拒，需注意节奏收敛"
	case "Ti":
		return "劣势内倾思维 (Ti) 潜影：擅长共情协同与现实照料，深度独处时偶有对纯理性秩序与系统规律的隐性向往"
	case "Te":
		return "劣势外倾思维 (Te) 潜影：重感受与体验质感，面对强硬外部日程约束时会产生隐性回避，偏好柔性推进"
	default:
		return "面具与本真低冲突一致态：日间与晚间行为节律平稳过渡，未呈现强烈潜意识能量反扑"
	}
}

func synthesizeCoreTemperament(rep *DeviceProfileReport, dp *DeepPersonaProfile, jung *JungianProfile, sig psycheSignals) string {
	if dp.DataQuality == "insufficient" {
		return "样本积累中 · 温和观察态"
	}
	if dp.DataQuality == "multi_user" {
		return "多端聚合 · 群体复合性格场"
	}
	dayNightConflict := (sig.dayWorkMin >= 20 || shareOf(sig.devAI+sig.workFin, sig.total) >= 0.25) &&
		(rep.Circadian.NightMinutes >= 15 || sig.nightFunMin >= 25)
	switch {
	case dayNightConflict:
		return "日间理性自律 · 夜间感官代偿型"
	case strings.Contains(jung.PrimaryArchetype, "创造者") || strings.Contains(jung.PrimaryArchetype, "魔术师"):
		return "理性深潜 · 内驱创造掌控型"
	case strings.Contains(jung.PrimaryArchetype, "智者"):
		return "思辨洞察 · 深度知识探索型"
	case strings.Contains(jung.PrimaryArchetype, "掌舵者"):
		return "笃定高效 · 目标统御执行型"
	case strings.Contains(jung.PrimaryArchetype, "守护者"):
		return "温情笃定 · 秩序守护建设型"
	case strings.Contains(jung.PrimaryArchetype, "竞技英雄"):
		return "热忱果敢 · 即时竞技掌控型"
	case strings.Contains(jung.PrimaryArchetype, "生活审美家"):
		return "细腻感性 · 审美体验沉浸型"
	case strings.Contains(jung.PrimaryArchetype, "乐天派"):
		return "灵动跳脱 · 即时享乐探索型"
	case shareOf(sig.socialIM+sig.homeCare, sig.total) >= 0.35 && rep.Circadian.RegularityScore >= 60:
		return "平衡稳健 · 社群协同建设型"
	default:
		return "温和务实 · 稳态均衡适应型"
	}
}
