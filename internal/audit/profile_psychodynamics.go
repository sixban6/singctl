// 文件职责：基于终端数字行为节律与偏好向量，融合经典与客体关系精神分析、荣格分析心理学及阿德勒个体心理学三大顶级流派构建深度人格与性格侧写。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

// PsychoanalyticProfile 描述精神分析学派（弗洛伊德人格三元结构、防御机制与客体关系依恋）侧写。
type PsychoanalyticProfile struct {
	StructuralType   string   `json:"structuralType"`
	IdDrive          int      `json:"idDrive"`
	EgoStrength      int      `json:"egoStrength"`
	SuperegoOrder    int      `json:"superegoOrder"`
	DefenseMechanism string   `json:"defenseMechanism"`
	DefenseLevel     string   `json:"defenseLevel"`
	AttachmentStyle  string   `json:"attachmentStyle"`
	LibidoFocus      string   `json:"libidoFocus"`
	Insight          string   `json:"insight"`
	Confidence       int      `json:"confidence"`
	Evidence         []string `json:"evidence,omitempty"`
}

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

// AdlerLifeTaskSplit 描述阿德勒三大人生课题（工作生产力 / 交友共同体 / 生活与亲密安顿）投入占比。
type AdlerLifeTaskSplit struct {
	WorkTaskPct   int `json:"workTaskPct"`
	SocialTaskPct int `json:"socialTaskPct"`
	LifeTaskPct   int `json:"lifeTaskPct"`
}

// AdlerianProfile 描述阿德勒个体心理学（目的论、生活风格、共同体感觉与优越追求）侧写。
type AdlerianProfile struct {
	TeleologyGoal    string             `json:"teleologyGoal"`
	LifestyleType    string             `json:"lifestyleType"`
	SuperiorityDrive string             `json:"superiorityDrive"`
	SocialInterest   int                `json:"socialInterest"`
	MasteryStriving  int                `json:"masteryStriving"`
	AutonomyCourage  int                `json:"autonomyCourage"`
	LifeTasks        AdlerLifeTaskSplit `json:"lifeTasks"`
	Insight          string             `json:"insight"`
	Confidence       int                `json:"confidence"`
	Evidence         []string           `json:"evidence,omitempty"`
}

// PsychodynamicTriadProfile 聚合精神分析、荣格分析心理学与阿德勒个体心理学三大顶级流派性格剖析。
type PsychodynamicTriadProfile struct {
	CoreTemperament  string                `json:"coreTemperament"`
	SynthesisSummary string                `json:"synthesisSummary"`
	Psychoanalysis   PsychoanalyticProfile `json:"psychoanalysis"`
	Jungian          JungianProfile        `json:"jungian"`
	Adlerian         AdlerianProfile       `json:"adlerian"`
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

func collectPsycheSignals(rep *DeviceProfileReport) psycheSignals {
	var sig psycheSignals
	if rep == nil {
		return sig
	}
	for _, a := range rep.TopApps {
		if a.AppName == "" || a.AppName == defaultUnclassifiedWebsiteApp {
			continue
		}
		w := float64(a.ForegroundMinutes)
		if w <= 0 {
			w = min(4.0, float64(a.UploadBytes+a.DownloadBytes)/(256*1024))
		}
		if w <= 0 {
			continue
		}
		sig.total += w
		low := strings.ToLower(a.AppName)
		matched := false
		matchAny := func(kws ...string) bool {
			for _, kw := range kws {
				if strings.Contains(low, kw) {
					return true
				}
			}
			return false
		}
		switch {
		case matchAny("github", "cursor", "docker", "stackoverflow", "openai", "chatgpt", "claude", "anthropic", "gemini", "grok", "magpie", "exa", "sourcehut", "models.dev"):
			sig.devAI += w
			matched = true
		case matchAny("飞书", "钉钉", "notion", "obsidian", "onedrive", "microsoft", "tradingview", "富途", "crypto", "加密", "paypal", "银行", "boss", "携程", "蔚来", "滴滴"):
			sig.workFin += w
			matched = true
		case matchAny("抖音", "tiktok", "快手"):
			sig.shortVideo += w
			matched = true
		case matchAny("steam", "playstation", "nintendo", "王者", "腾讯游戏", "米哈游", "supercell"):
			sig.gaming += w
			matched = true
		case matchAny("小红书", "spotify", "apple music", "网易云", "qq音乐", "instagram"):
			sig.aestheticLife += w
			matched = true
		case matchAny("淘宝", "天猫", "拼多多", "美团", "阿里健康", "home assistant", "小米", "涂鸦"):
			sig.homeCare += w
			matched = true
		case matchAny("微信", "qq", "微博", "telegram", "discord", "twitter", "x (", "reddit"):
			sig.socialIM += w
			matched = true
		case matchAny("知乎", "今日头条"):
			sig.deepRead += w
			matched = true
		case matchAny("哔哩哔哩", "bilibili", "youtube", "twitch", "netflix", "disney", "hbo", "prime video", "爱奇艺", "腾讯视频", "优酷"):
			sig.longMedia += w
			matched = true
		}
		if !matched {
			switch a.Category {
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

	dayCats := make(map[AppCategory]int)
	nightCats := make(map[AppCategory]int)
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
			if s.Category == AppCategoryAIDev || strings.Contains(strings.ToLower(s.AppName), "飞书") ||
				strings.Contains(strings.ToLower(s.AppName), "notion") || strings.Contains(strings.ToLower(s.AppName), "钉钉") {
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
		SynthesisSummary: fmt.Sprintf("该设备识别为「%s」，仅产生底层保活与协议心跳，无自然人主动心理投射与人格动力特征（已自动跳过精神分析、荣格与阿德勒人文侧写）。", form),
		Psychoanalysis: PsychoanalyticProfile{
			StructuralType:   "非自然人硬件节点（无三元人格动力）",
			IdDrive:          0,
			EgoStrength:      0,
			SuperegoOrder:    100,
			DefenseMechanism: "无心理防御机制（确定性固件逻辑）",
			DefenseLevel:     "硬件静默态",
			AttachmentStyle:  "协议定时保活连接",
			LibidoFocus:      "无自然人心理能量投注",
			Insight:          "该终端执行预设固件任务，不存在人类冲动驱力或情绪代偿模式。",
			Confidence:       95,
			Evidence:         []string{"设备指纹：" + form, "前景主动交互：0 分钟"},
		},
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
		Adlerian: AdlerianProfile{
			TeleologyGoal:    "按预设固件规则稳定履行基础设施服务",
			LifestyleType:    "自动化常驻运行态",
			SuperiorityDrive: "无个体超越动机",
			SocialInterest:   0,
			MasteryStriving:  0,
			AutonomyCourage:  0,
			LifeTasks:        AdlerLifeTaskSplit{WorkTaskPct: 100, SocialTaskPct: 0, LifeTaskPct: 0},
			Insight:          "纯物联网/网关设备不适用阿德勒个体心理学生活风格划分。",
			Confidence:       95,
		},
	}
}

func inferPsychodynamicTriad(rep *DeviceProfileReport, dp *DeepPersonaProfile, maxConf int) PsychodynamicTriadProfile {
	if rep == nil || dp == nil {
		return PsychodynamicTriadProfile{}
	}
	if dp.DataQuality == "non_human" {
		return buildNonHumanPsychodynamics(rep)
	}
	sig := collectPsycheSignals(rep)
	psyConf := min(maxConf, max(20, maxConf-6))
	if dp.DataQuality == "insufficient" {
		psyConf = min(30, maxConf)
	} else if dp.DataQuality == "multi_user" {
		psyConf = min(45, maxConf)
	}

	freud := inferPsychoanalyticProfile(rep, dp, sig, psyConf)
	jung := inferJungianProfile(rep, dp, sig, psyConf)
	adler := inferAdlerianProfile(rep, dp, sig, psyConf)

	coreTemp := synthesizeCoreTemperament(dp, &freud, &jung, &adler)
	var summary string
	switch dp.DataQuality {
	case "insufficient":
		summary = fmt.Sprintf("当前有效前台交互样本较少，三大流派暂以弱先验观察为主：精神分析初显「%s」，荣格原型偏向「%s」，阿德勒生活风格倾向「%s」。待连续积累 30 分钟以上交互后画像将更精准（基于网络交互节律与偏好向量的心理学模型映射，非临床心理诊断）。",
			freud.StructuralType, jung.PrimaryArchetype, adler.LifestyleType)
	case "multi_user":
		summary = fmt.Sprintf("下级路由 NAT 汇总流量呈现家庭/子网群体氛围：整体动力属「%s」，群体原型靠近「%s」，阿德勒集体倾向为「%s」（基于多端聚合行为的心理学模型映射，非临床心理诊断）。",
			freud.StructuralType, jung.PrimaryArchetype, adler.LifestyleType)
	default:
		summary = fmt.Sprintf("综合三大深层心理学框架交叉印证：精神分析层面呈「%s」（主导防御：%s）；荣格分析心理学指向「%s」（主导认知 %s）；阿德勒个体心理学显示核心目的论聚焦「%s」，属「%s」（基于网络交互节律与偏好向量的心理学模型映射，非临床心理诊断）。",
			freud.StructuralType,
			strings.Split(freud.DefenseMechanism, " · ")[0],
			jung.PrimaryArchetype,
			strings.Split(jung.DominantFunction, "（")[0],
			adler.TeleologyGoal,
			adler.LifestyleType,
		)
	}

	return PsychodynamicTriadProfile{
		CoreTemperament:  coreTemp,
		SynthesisSummary: summary,
		Psychoanalysis:   freud,
		Jungian:          jung,
		Adlerian:         adler,
	}
}

func inferPsychoanalyticProfile(rep *DeviceProfileReport, dp *DeepPersonaProfile, sig psycheSignals, conf int) PsychoanalyticProfile {
	rDev := shareOf(sig.devAI, sig.total)
	rWork := shareOf(sig.workFin, sig.total)
	rShort := shareOf(sig.shortVideo, sig.total)
	rGame := shareOf(sig.gaming, sig.total)
	rMedia := shareOf(sig.longMedia, sig.total)
	rSocial := shareOf(sig.socialIM, sig.total)
	rAesth := shareOf(sig.aestheticLife, sig.total)
	rHome := shareOf(sig.homeCare, sig.total)
	rRead := shareOf(sig.deepRead, sig.total)

	nightMin := float64(rep.Circadian.NightMinutes)
	focus := float64(rep.Attention.FocusScore)
	reg := float64(rep.Circadian.RegularityScore)
	shortSess := float64(rep.Attention.ShortSessionPct)
	switchRate := rep.Attention.SwitchingPerHour

	idRaw := 30.0 + rShort*46 + rGame*36 + rMedia*14 + min(26.0, nightMin*0.65) + shortSess*0.22 + min(14.0, switchRate*0.6) - rDev*14 - rWork*10
	egoRaw := 42.0 + (focus-45)*0.45 + (rDev+rWork)*36 + rRead*16 + min(12.0, rep.ProxySharePct*0.14) - rShort*14 - min(12.0, max(0.0, switchRate-18)*0.6)
	supRaw := 40.0 + (reg-45)*0.48 + (rWork+rHome)*24 + rDev*16 + rRead*10 - min(24.0, nightMin*0.6) - rShort*16 - float64(min(4, rep.Shadow.HighRiskFlows))*5

	idScore := clampPsycheScore(idRaw)
	egoScore := clampPsycheScore(egoRaw)
	supScore := clampPsycheScore(supRaw)

	dayNightConflict := (sig.dayWorkMin >= 20 || rDev+rWork >= 0.25) && (rep.Circadian.NightMinutes >= 15 || sig.nightFunMin >= 25) && idScore >= 52

	structural := "低张力平稳型（温和日常节律）"
	switch {
	case dayNightConflict:
		structural = "本我—自我拉锯型（日间理性自律 · 夜间感官代偿）"
	case egoScore >= 64 && supScore >= 60 && idScore < 54:
		structural = "超我—自我协同型（高成就延时满足）"
	case supScore >= egoScore && supScore >= idScore && supScore >= 58:
		structural = "超我自律主导型（秩序与规则内化）"
	case idScore >= egoScore+5 && idScore >= 56:
		structural = "本我释放主导型（即时快乐原则驱动）"
	case egoScore >= 56:
		structural = "自我统合主导型（现实理性协调）"
	}

	defense, defLevel := "温和合理化调适 (Adaptive Rationalization) · 日常需求与休闲节奏自然平衡", "温和调适级"
	switch {
	case dayNightConflict || (idScore >= 62 && (rShort+rGame >= 0.30 || rep.Circadian.NightMinutes >= 20)):
		defense = "即时退行与感官代偿 (Sensory Compensation) · 借高频视听、游戏或深夜独处缓冲日间高压"
		defLevel = "代偿缓冲级"
	case rDev >= 0.35 || (rDev+rWork >= 0.45 && focus >= 62):
		defense = "升华机制 (Sublimation) · 将内在心理能量转化为工程创造、AI 探索与结构化产出"
		defLevel = "成熟整合级"
	case rWork+rRead >= 0.35 && rSocial < 0.25:
		defense = "理智化与认知隔离 (Intellectualization) · 通过高密度资讯与逻辑推演建立确定感"
		defLevel = "认知调控级"
	case reg >= 70 && rHome >= 0.25:
		defense = "仪式化秩序建构 (Ritualized Order) · 以高度规律的作息与熟悉应用链路维系安全边界"
		defLevel = "温和调适级"
	case rAesth+rMedia >= 0.35:
		defense = "审美移置与情绪涵容 (Aesthetic Displacement) · 借音乐影像与生活美学柔和转化日常张力"
		defLevel = "温和调适级"
	}

	attachment := "安全自主型连接 · 社交联结与独处专注保持健康弹性"
	switch {
	case rep.Circadian.NightMinutes >= 20 && sig.nightFunMin >= 20:
		attachment = "夜间陪伴依恋型 · 深夜借由熟悉音视频或游戏场域获取情绪安抚与掌控感"
	case rSocial >= 0.34 || dp.Personality.BigFive.Extraversion >= 64:
		attachment = "高唤醒联结渴求型 · 偏好高频社群回应与持续在线的共同体在场感"
	case rSocial < 0.12 && focus >= 62:
		attachment = "独立内聚型边界 · 低社交噪音干扰，习惯在自主可控的数字任务中独立运作"
	}

	libido := "生活资讯与日常均衡场域"
	switch {
	case rDev >= 0.35:
		libido = "技术创造、AI 知识建构与心流掌控"
	case rWork >= 0.30:
		libido = "职业推进、协同效率与现实资源积累"
	case rGame >= 0.30:
		libido = "即时竞技对抗与高反馈规则世界"
	case rShort >= 0.30:
		libido = "高刺激多巴胺信息流与情绪瞬时切换"
	case rHome+rAesth >= 0.40:
		libido = "居家品质经营、情感联结与审美体验"
	case rSocial >= 0.30:
		libido = "人际关系网络与社群互动认同"
	}

	insight := fmt.Sprintf("三元动力配比呈 本我 %d / 自我 %d / 超我 %d。心理能量主要投注于「%s」，面临压力或疲劳时倾向启动「%s」，在数字客体关系中体现为「%s」。",
		idScore, egoScore, supScore, libido, strings.Split(defense, " · ")[0], strings.Split(attachment, " · ")[0])

	var ev []string
	if rep.Circadian.NightMinutes > 0 {
		ev = append(ev, fmt.Sprintf("凌晨活跃 %d 分钟", rep.Circadian.NightMinutes))
	}
	ev = append(ev, fmt.Sprintf("专注度 %d/100 · 作息规律 %d/100", rep.Attention.FocusScore, rep.Circadian.RegularityScore))
	if dayNightConflict {
		ev = append(ev, fmt.Sprintf("日间办公 %dm vs 夜间娱乐 %dm", sig.dayWorkMin, sig.nightFunMin))
	}

	return PsychoanalyticProfile{
		StructuralType:   structural,
		IdDrive:          idScore,
		EgoStrength:      egoScore,
		SuperegoOrder:    supScore,
		DefenseMechanism: defense,
		DefenseLevel:     defLevel,
		AttachmentStyle:  attachment,
		LibidoFocus:      libido,
		Insight:          insight,
		Confidence:       conf,
		Evidence:         ev,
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

	bf := dp.Personality.BigFive
	focus := float64(rep.Attention.FocusScore)
	reg := float64(rep.Circadian.RegularityScore)
	proxy := rep.ProxySharePct

	raw := map[string]float64{
		"Ti": 38 + rDev*48 + rRead*18 + (focus-50)*0.40 - rSocial*12,
		"Te": 38 + rWork*46 + rDev*18 + float64(bf.Conscientiousness-50)*0.42 + rHome*8,
		"Ni": 36 + rDev*36 + rRead*20 + (focus-50)*0.35 + float64(bf.Openness-50)*0.40 - min(12, rep.Attention.SwitchingPerHour*0.5),
		"Ne": 36 + min(26, proxy*0.32) + float64(bf.Openness-50)*0.42 + min(14, float64(rep.ActiveAppCount)*1.4) + min(12, float64(len(rep.BaselineDrift.NewApps))*5),
		"Si": 38 + (reg-45)*0.50 + rHome*34 + min(16, sig.topHabitPct*0.22) - min(16, float64(rep.Circadian.NightMinutes)*0.4),
		"Se": 36 + (rGame+rShort)*44 + rMedia*18 + float64(bf.Extraversion-45)*0.30 + min(14, rep.Attention.SwitchingPerHour*0.45),
		"Fi": 38 + rAesth*46 + rMedia*16 + float64(bf.Agreeableness-48)*0.35 + float64(55-bf.Extraversion)*0.22,
		"Fe": 36 + rSocial*44 + rHome*28 + float64(bf.Extraversion-45)*0.35 + float64(bf.Agreeableness-48)*0.38,
	}

	scores := make([]JungFunctionScore, 0, 8)
	scoreMap := make(map[string]int, 8)
	var iSum, eSum int
	for _, m := range jungFunctions {
		sc := clampPsycheScore(raw[m.code])
		scores = append(scores, JungFunctionScore{Code: m.code, Label: m.label, Score: sc})
		scoreMap[m.code] = sc
		if m.introvert {
			iSum += sc
		} else {
			eSum += sc
		}
	}

	// 1. 选出主导功能 (Dominant)
	domMeta := jungFunctions[0]
	for _, m := range jungFunctions[1:] {
		if scoreMap[m.code] > scoreMap[domMeta.code] {
			domMeta = m
		}
	}
	// 2. 按经典荣格动力学选出异态互补轴辅助功能 (Auxiliary: opposite attitude & opposite J/P axis)
	var auxMeta jungFuncMeta
	auxBest := -1
	for _, m := range jungFunctions {
		if m.introvert != domMeta.introvert && m.judging != domMeta.judging {
			if scoreMap[m.code] > auxBest {
				auxBest = scoreMap[m.code]
				auxMeta = m
			}
		}
	}
	tertMeta := jungMetaByCode(auxMeta.opposite)
	infMeta := jungMetaByCode(domMeta.opposite)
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
	archs := []archCand{
		{"创造者 / 建筑师 (The Creator)", rDev*65 + float64(scoreMap["Ti"])*0.45 + float64(bf.Openness)*0.30},
		{"智者 (The Sage)", rDev*42 + rRead*48 + float64(scoreMap["Ni"]+scoreMap["Ti"])*0.32},
		{"魔术师 / 极客炼金师 (The Magician)", rDev*45 + min(30, proxy*0.35) + float64(dp.Socioeconomic.TechSavviness)*0.40},
		{"探索者 (The Explorer)", min(38, proxy*0.42) + float64(scoreMap["Ne"])*0.50 + rMedia*22},
		{"掌舵者 (The Ruler)", rWork*62 + float64(scoreMap["Te"])*0.48 + float64(bf.Conscientiousness)*0.25},
		{"守护者 (The Caregiver)", rHome*58 + rSocial*28 + float64(scoreMap["Si"]+scoreMap["Fe"])*0.35},
		{"竞技英雄 (The Hero)", rGame*72 + float64(scoreMap["Se"])*0.40 + float64(scoreMap["Ti"])*0.18},
		{"生活审美家 (The Lover)", rAesth*68 + rMedia*24 + float64(scoreMap["Fi"])*0.45},
		{"乐天派 (The Jester)", rShort*68 + rSocial*22 + float64(scoreMap["Se"])*0.42},
		{"归属常人 (The Everyman)", 44 + rSocial*28 + rHome*24 + float64(scoreMap["Fe"]+scoreMap["Si"])*0.18},
	}
	slices.SortFunc(archs, func(a, b archCand) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.name, b.name))
	})
	primaryArch := archs[0].name
	secondaryArch := archs[1].name

	personaMask := describeJungPersona(sig.dayDominant, dp.Occupation.Label, domMeta.code)
	shadowAspect := describeJungShadow(rep, sig, infMeta)

	individuation := clampPsycheScore(34 + float64(bf.Stability)*0.25 + float64(rep.Circadian.RegularityScore)*0.22 +
		float64(rep.Attention.FocusScore)*0.20 + float64(scoreMap[infMeta.code])*0.18 - min(18, float64(rep.Circadian.NightMinutes)*0.45))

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
	case strings.Contains(occLabel, "金融") || strings.Contains(occLabel, "商务") || strings.Contains(occLabel, "白领"):
		return "高效克制的职场执行者面具（日程紧凑、协同有序、目标明确）"
	case dayCat == AppCategoryShopping || strings.Contains(occLabel, "居家"):
		return "温和稳健的家庭守护者面具（务实照料、规律可靠、关注亲友）"
	case dayCat == AppCategorySocial:
		return "敏锐热情的社群联结者面具（保持互动共振与外部趋势敏锐度）"
	case domCode == "Fi" || dayCat == AppCategoryMusic:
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

func inferAdlerianProfile(rep *DeviceProfileReport, dp *DeepPersonaProfile, sig psycheSignals, conf int) AdlerianProfile {
	rDev := shareOf(sig.devAI, sig.total)
	rWork := shareOf(sig.workFin, sig.total)
	rShort := shareOf(sig.shortVideo, sig.total)
	rGame := shareOf(sig.gaming, sig.total)
	rMedia := shareOf(sig.longMedia, sig.total)
	rSocial := shareOf(sig.socialIM, sig.total)
	rAesth := shareOf(sig.aestheticLife, sig.total)
	rHome := shareOf(sig.homeCare, sig.total)
	rRead := shareOf(sig.deepRead, sig.total)

	bf := dp.Personality.BigFive
	socialInterest := clampPsycheScore(36 + (rSocial+rHome)*44 + float64(bf.Agreeableness-48)*0.45 + float64(bf.Extraversion-45)*0.25 - rGame*10)
	masteryStriving := clampPsycheScore(36 + (rDev+rWork)*48 + rRead*18 + float64(rep.Attention.FocusScore-45)*0.42 + float64(dp.Socioeconomic.TechSavviness)*0.18)
	autonomyCourage := clampPsycheScore(38 + float64(rep.Circadian.RegularityScore-45)*0.42 + float64(bf.Stability-48)*0.35 + (rDev+rWork+rHome)*20 - min(22, float64(rep.Circadian.NightMinutes)*0.55) - rShort*15)

	// 阿德勒三大人生课题（工作与求知 / 社交与共同体 / 生活与自我安顿），严格归一化至 100%
	var tasks AdlerLifeTaskSplit
	if sig.total <= 0 {
		tasks = AdlerLifeTaskSplit{WorkTaskPct: 34, SocialTaskPct: 33, LifeTaskPct: 33}
	} else {
		workW := sig.devAI + sig.workFin + sig.deepRead*0.75 + 0.05*sig.total
		socW := sig.socialIM + sig.homeCare*0.35 + sig.aestheticLife*0.20 + 0.05*sig.total
		lifeW := sig.homeCare*0.65 + sig.aestheticLife*0.80 + sig.longMedia + sig.shortVideo + sig.gaming + 0.05*sig.total
		sum := workW + socW + lifeW
		workPct := min(90, max(5, int(math.Round(workW/sum*100))))
		socPct := min(90-workPct, max(5, int(math.Round(socW/sum*100))))
		lifePct := max(0, 100-workPct-socPct)
		tasks = AdlerLifeTaskSplit{WorkTaskPct: workPct, SocialTaskPct: socPct, LifeTaskPct: lifePct}
	}

	teleology := "维持平稳可控的日常节奏与身心松弛"
	superiority := "在稳定的日常生活体验中持续微调舒适度与掌控感"
	switch {
	case rDev >= 0.35:
		teleology = "技术精进与认知掌控（通过驾驭前沿工程与 AI 工具建立确定性优势）"
		superiority = "以持续学习前沿技术栈与自动化工具扩展个体能力边界，实现自我超越"
	case rWork >= 0.30:
		teleology = "职业效能与现实跃迁（通过高效协作与信息决策积累长期资源）"
		superiority = "借助知识管理、跨界资讯与金融/办公工具提升现实问题解决掌控力"
	case rGame >= 0.30:
		teleology = "竞技胜任与即时反馈确证（在清晰规则的对抗中获得掌控与成就感）"
		superiority = "在高反馈虚拟竞技场中快速获得胜任体验与目标突破感"
	case rHome >= 0.30 && socialInterest >= 54:
		teleology = "家庭秩序经营与亲密安顿（借精细照料日常与健康维系共同体归属）"
		superiority = "通过优化家庭消费决策、健康与生活品质成为共同体中的可靠支柱"
	case rSocial >= 0.30:
		teleology = "社会联结与归属确认（在持续的人际共振与社区分享中确认存在价值）"
		superiority = "在高频社群互动与趋势共振中扩大关系影响力与群体归属感"
	case rShort >= 0.28 || rep.Circadian.NightMinutes >= 20:
		teleology = "高压缓冲与情绪安全撤退（借低门槛感官场域暂时隔离现实评判压力）"
		superiority = "以自主支配的碎片与深夜娱乐时段夺回生活节奏的微观控制权"
	case rAesth+rMedia >= 0.35:
		teleology = "审美滋养与精神愉悦体验（通过高质量内容与音乐构建内在情绪花园）"
		superiority = "在持续的审美筛选与兴趣沉浸中塑造独特个人品味"
	}

	lifestyle := "温和汲取 · 体验型风格 (Receptive-Experiential)"
	switch {
	case masteryStriving >= 62 && socialInterest >= 54 && autonomyCourage >= 56:
		lifestyle = "社会协同 · 建设型风格 (Socially Constructive)"
	case masteryStriving >= 62:
		lifestyle = "自主精进 · 掌控型风格 (Mastery-Driven)"
	case socialInterest >= 60 && autonomyCourage >= 54:
		lifestyle = "社会协同 · 建设型风格 (Socially Constructive)"
	case autonomyCourage < 48 && (rShort >= 0.25 || rep.Circadian.NightMinutes >= 20):
		lifestyle = "低耗退守 · 缓冲型风格 (Safe-Harbor Buffering)"
	}

	insight := fmt.Sprintf("依阿德勒目的论视角，近期用网轨迹服务于「%s」。生活风格属「%s」，三大人生课题能量分配为 工作求知 %d%% / 社交共同体 %d%% / 生活安顿 %d%%。",
		strings.Split(teleology, "（")[0], strings.Split(lifestyle, " (")[0], tasks.WorkTaskPct, tasks.SocialTaskPct, tasks.LifeTaskPct)

	ev := []string{
		fmt.Sprintf("人生课题：工作 %d%% · 社交 %d%% · 生活 %d%%", tasks.WorkTaskPct, tasks.SocialTaskPct, tasks.LifeTaskPct),
		fmt.Sprintf("共同体感觉 %d · 精进追求 %d · 自主勇气 %d", socialInterest, masteryStriving, autonomyCourage),
	}

	return AdlerianProfile{
		TeleologyGoal:    teleology,
		LifestyleType:    lifestyle,
		SuperiorityDrive: superiority,
		SocialInterest:   socialInterest,
		MasteryStriving:  masteryStriving,
		AutonomyCourage:  autonomyCourage,
		LifeTasks:        tasks,
		Insight:          insight,
		Confidence:       conf,
		Evidence:         ev,
	}
}

func synthesizeCoreTemperament(dp *DeepPersonaProfile, freud *PsychoanalyticProfile, jung *JungianProfile, adler *AdlerianProfile) string {
	if dp.DataQuality == "insufficient" {
		return "样本积累中 · 温和观察态"
	}
	if dp.DataQuality == "multi_user" {
		return "多端聚合 · 家庭复合性格场"
	}
	switch {
	case strings.Contains(freud.StructuralType, "拉锯"):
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
	case strings.Contains(adler.LifestyleType, "建设型"):
		return "平衡稳健 · 社会协同建设型"
	default:
		return "温和务实 · 稳态均衡适应型"
	}
}
