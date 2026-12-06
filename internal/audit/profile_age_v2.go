// 文件职责：实现年龄推断引擎 v2（逆熵对数贝叶斯意见池、细分子域名与人生阶段强锚点矩阵、14 天作息/周末/在场/注意力似然、同人多端对称语料融合与后验置信区间）。
package audit

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

type ageDomainAnchorRule struct {
	id       string
	keywords []string
	strength float64
	dist     [6]float64 // [16, 22, 29, 38, 49, 64]
}

type matchedAgeAnchor struct {
	id       string
	strength float64
	dist     [6]float64
}

var ageDomainAnchorMatrix = []ageDomainAnchorRule{
	// K12 / 中小学强锚点
	{id: "k12_zuoyebang", keywords: []string{"zuoyebang", "作业帮"}, strength: 1.15, dist: [6]float64{0.68, 0.23, 0.05, 0.03, 0.01, 0}},
	{id: "k12_yuanfudao", keywords: []string{"yuanfudao", "猿辅导", "xiaoyuansouti", "小猿"}, strength: 1.15, dist: [6]float64{0.68, 0.23, 0.05, 0.03, 0.01, 0}},
	{id: "k12_xueersi", keywords: []string{"xueersi", "学而思"}, strength: 1.10, dist: [6]float64{0.64, 0.22, 0.06, 0.06, 0.02, 0}},
	{id: "k12_teen_game", keywords: []string{"roblox", "4399", "eggy", "蛋仔"}, strength: 1.05, dist: [6]float64{0.66, 0.26, 0.06, 0.02, 0, 0}},

	// 高校 / 大学生强锚点
	{id: "col_xuexin", keywords: []string{"xuexin.com.cn", "学信网"}, strength: 1.10, dist: [6]float64{0.10, 0.72, 0.15, 0.03, 0, 0}},
	{id: "col_chaoxing", keywords: []string{"chaoxing", "学习通", "yuketang", "雨课堂", "zhihuishu", "智慧树"}, strength: 1.10, dist: [6]float64{0.15, 0.68, 0.14, 0.03, 0, 0}},
	{id: "col_mooc_cnki", keywords: []string{"icourse163", "中国大学", "cnki.net", "知网", ".edu.cn"}, strength: 0.95, dist: [6]float64{0.10, 0.64, 0.20, 0.05, 0.01, 0}},
	{id: "col_acg_game", keywords: []string{"taptap", "mihoyo", "米哈游", "yuanshen", "原神", "starrail", "星穹"}, strength: 0.85, dist: [6]float64{0.20, 0.56, 0.20, 0.04, 0, 0}},

	// 职场 / 企业协作（排除微信+抖音稀释）
	{id: "work_wework", keywords: []string{"work.weixin.qq.com", "wework", "qyapi.weixin", "企业微信"}, strength: 0.95, dist: [6]float64{0, 0.10, 0.36, 0.36, 0.16, 0.02}},
	{id: "work_collab", keywords: []string{"feishu", "飞书", "dingtalk", "钉钉", "linear.app"}, strength: 0.85, dist: [6]float64{0, 0.10, 0.36, 0.36, 0.16, 0.02}},
	{id: "work_recruit", keywords: []string{"zhipin", "boss直聘", "maimai", "脉脉", "linkedin", "领英", "lagou", "拉勾"}, strength: 0.90, dist: [6]float64{0, 0.10, 0.36, 0.36, 0.16, 0.02}},

	// 婚育 / 购房 / 养车 / 金融理财 / 商贸采销（30-49 中坚家庭与实业决策层）
	{id: "parent_baby", keywords: []string{"babytree", "宝宝树", "qinbaobao", "亲宝宝", "dxy.cn", "丁香妈妈"}, strength: 1.00, dist: [6]float64{0, 0.03, 0.24, 0.54, 0.16, 0.03}},
	{id: "adult_house", keywords: []string{"ke.com", "lianjia", "ljcdn.com", "贝壳", "链家", "anjuke", "安居客"}, strength: 0.95, dist: [6]float64{0, 0.04, 0.24, 0.50, 0.19, 0.03}},
	{id: "adult_auto", keywords: []string{"122.gov.cn", "交管12123", "autohome", "汽车之家", "dongchedi", "懂车帝", "dcarapi", "dcarimg", "dcarstatic"}, strength: 0.90, dist: [6]float64{0, 0.04, 0.18, 0.46, 0.28, 0.04}},
	{id: "adult_finance", keywords: []string{"eastmoney", "东方财富", "10jqka", "同花顺", "xueqiu", "雪球", "lbkrs.com", "ifzq.gtimg.cn", "tradingview", "futunn", "富途"}, strength: 0.85, dist: [6]float64{0, 0.04, 0.22, 0.48, 0.22, 0.04}},
	{id: "adult_b2b", keywords: []string{"1688.com", "qichacha", "企查查", "tianyancha", "天眼查", "chinatax"}, strength: 1.00, dist: [6]float64{0, 0.02, 0.12, 0.42, 0.37, 0.07}},

	// 微信生态内部分化（视频号/公众号 vs 职场/年轻）
	{id: "wx_finder", keywords: []string{"finder.video.qq.com", "findermp", "wxsnsdy"}, strength: 1.00, dist: [6]float64{0.01, 0.04, 0.10, 0.22, 0.33, 0.30}},
	{id: "wx_mp", keywords: []string{"mp.weixin.qq.com", "mmbiz.qpic.cn", "mmec.wxqcloud"}, strength: 0.65, dist: [6]float64{0.01, 0.06, 0.18, 0.32, 0.28, 0.15}},

	// 银发 / 医疗健康 / 下沉棋牌 / 广场舞强锚点
	{id: "senior_dance", keywords: []string{"tangdou", "糖豆", "广场舞", "戏曲"}, strength: 1.15, dist: [6]float64{0, 0, 0.02, 0.08, 0.34, 0.56}},
	{id: "senior_med", keywords: []string{"alihealth", "阿里健康", "mashangfangxin", "haodf", "好大夫", "nhsa.gov.cn", "医保"}, strength: 0.80, dist: [6]float64{0, 0.02, 0.08, 0.20, 0.34, 0.36}},
	{id: "senior_news", keywords: []string{"ixigua", "西瓜视频"}, strength: 0.70, dist: [6]float64{0, 0.02, 0.08, 0.18, 0.34, 0.38}},
	{id: "senior_chess", keywords: []string{"天天象棋", "欢乐斗地主", "jj.cn", "kg.qq.com", "全民k歌", "fanqienovel", "番茄小说", "qimao", "七猫"}, strength: 0.85, dist: [6]float64{0, 0.02, 0.08, 0.18, 0.35, 0.37}},
}

func sortedCappedTargets(targetSet map[string]struct{}, capN int) []string {
	if len(targetSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(targetSet))
	for t := range targetSet {
		out = append(out, t)
	}
	slices.Sort(out)
	if capN > 0 && len(out) > capN {
		out = out[:capN]
	}
	return out
}

func matchAgeDomainAnchors(targets, appNames []string) []matchedAgeAnchor {
	if len(targets) == 0 && len(appNames) == 0 {
		return nil
	}
	candSet := make(map[string]struct{}, len(targets)+len(appNames))
	for _, t := range targets {
		if s := strings.ToLower(strings.TrimSpace(t)); s != "" {
			candSet[s] = struct{}{}
		}
	}
	for _, a := range appNames {
		if s := strings.ToLower(strings.TrimSpace(a)); s != "" && s != defaultUnclassifiedWebsiteApp {
			candSet[s] = struct{}{}
		}
	}
	if len(candSet) == 0 {
		return nil
	}
	cands := make([]string, 0, len(candSet))
	for s := range candSet {
		cands = append(cands, s)
	}
	slices.Sort(cands)

	out := make([]matchedAgeAnchor, 0, 6)
	for _, rule := range ageDomainAnchorMatrix {
		hit := false
		for _, c := range cands {
			for _, kw := range rule.keywords {
				if strings.Contains(c, kw) {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if hit {
			out = append(out, matchedAgeAnchor{
				id:       rule.id,
				strength: rule.strength,
				dist:     rule.dist,
			})
		}
	}
	return out
}

// rollupDayBehavioralFlags 从单日 96 槽位图提取工作日白天离家（>=2h）与确认在家午休（30..150m）事实。
func rollupDayBehavioralFlags(dr *dailyDeviceRollup, isWeekday bool) (wdAwayObs, wdAwayHit, napObs, napHit bool) {
	if dr == nil {
		return
	}
	oqMask, hasOQ := rollupToOnlineMask(dr)
	if isWeekday && hasOQ {
		firstPresent := -1
		for q := 24; q < qtrSlotsPerDay; q++ { // 06:00 起首次上线
			if oqMask[q] {
				firstPresent = q
				break
			}
		}
		if firstPresent >= 0 && firstPresent <= 44 { // 11:00 前已在家露面
			wdAwayObs = true
			startQ := max(32, firstPresent+1) // 08:00..17:30 窗口内连续离线 >= 8 槽（2h）
			run := 0
			for q := startQ; q <= 70; q++ {
				if !oqMask[q] {
					run++
					if run >= 8 {
						wdAwayHit = true
						break
					}
				} else {
					run = 0
				}
			}
		}
	}

	qmSlots, hasQM := decodeQtrSlots(dr.ActiveQtrMins)
	if hasOQ && hasQM {
		hasMorningAct := false
		for q := 36; q <= 49; q++ { // 09:00..12:29
			if qmSlots[q] > 0 {
				hasMorningAct = true
				break
			}
		}
		hasAfternoonAct := false
		for q := 50; q <= 68; q++ { // 12:30..17:14
			if qmSlots[q] > 0 {
				hasAfternoonAct = true
				break
			}
		}
		if hasMorningAct && hasAfternoonAct {
			napObs = true
			q := 36
			seenBefore := false
			for q <= 67 {
				if qmSlots[q] > 0 {
					seenBefore = true
					q++
					continue
				}
				s := q
				for q <= 67 && qmSlots[q] == 0 {
					q++
				}
				e := q
				if !seenBefore || e > 67 {
					continue
				}
				durSlots := e - s
				if s >= 46 && e <= 60 && durSlots >= 2 && durSlots <= 10 { // 11:30..15:00 内 30..150m 静默
					onlineDuring := false
					for p := s; p < e; p++ {
						if oqMask[p] {
							onlineDuring = true
							break
						}
					}
					if onlineDuring {
						napHit = true
						break
					}
				}
			}
		}
	}
	return
}

func smoothNorm6(raw [6]float64, floor float64) [6]float64 {
	var out [6]float64
	sum := 0.0
	for k := range 6 {
		out[k] = max(floor, raw[k])
		sum += out[k]
	}
	if sum <= 0 {
		for k := range 6 {
			out[k] = 1.0 / 6.0
		}
		return out
	}
	for k := range 6 {
		out[k] /= sum
	}
	return out
}

func invEntropySharpness(p [6]float64) float64 {
	pn := smoothNorm6(p, 0.006)
	h := 0.0
	for k := range 6 {
		h -= pn[k] * math.Log(pn[k])
	}
	h /= math.Log(6.0)
	return max(0.025, math.Pow(max(0.0, 1.0-h), 1.6))
}

func inferAgeTraitV2(corpus *personaCorpus, maxConf int) ProfileTraitInference {
	if corpus == nil || corpus.effectiveMinutes < 5 || (corpus.totalWeight <= 0 && len(corpus.domainAnchors) == 0) {
		return ProfileTraitInference{Label: "待判定", Confidence: min(25, maxConf)}
	}
	effMins := float64(corpus.effectiveMinutes)

	// 1. 衰减经验贝叶斯中性先验 + 逆熵加权对数意见池（含大样本占比门控防偶发点击否决）
	w0 := 0.34 / (1.0 + math.Pow(effMins/24.0, 1.25))
	wTot := w0
	var logPool [6]float64
	for k := range 6 {
		logPool[k] = w0 * math.Log(ageNeutralPrior[k])
	}

	strongEvidence := 0.0
	appTemp := 0.35 + 0.65*linearRamp(effMins, 5.0, 50.0)
	for _, rw := range corpus.ruleWeights {
		pn := smoothNorm6(rw.rule.ageWeights, 0.012)
		d := invEntropySharpness(pn)
		shareGate := 1.0
		if effMins >= 60 && corpus.totalAppFg > 0 {
			shareGate = 0.12 + 0.88*linearRamp(rw.weight/float64(corpus.totalAppFg), 0.005, 0.08)
		}
		w := d * math.Log1p(rw.weight/7.0) * appTemp * shareGate
		wTot += w
		strongEvidence += w
		for k := range 6 {
			logPool[k] += w * math.Log(pn[k])
		}
	}

	domTemp := 0.45 + 0.55*linearRamp(effMins, 5.0, 35.0)
	for _, anc := range corpus.domainAnchors {
		pn := smoothNorm6(anc.dist, 0.012)
		d := invEntropySharpness(pn)
		w := anc.strength * max(0.30, d*1.65) * domTemp
		wTot += w
		strongEvidence += w
		for k := range 6 {
			logPool[k] += w * math.Log(pn[k])
		}
	}

	// 多信号交叉印证温度锐化：弱证据维持宽分布，多强信号交叉聚焦真实代际
	beta := 1.0 + 1.65*linearRamp(strongEvidence, 0.14, 1.15)
	var logP [6]float64
	for k := range 6 {
		logP[k] = (logPool[k] / wTot) * beta
	}

	// 2. 平滑有界行为特征对数似然修正
	behScale := linearRamp(effMins, 5.0, 35.0)
	if corpus.hasCompletedSleep {
		nScale := 0.60
		if corpus.sleepCompletedNights >= 3 {
			nScale = 1.0
		} else if corpus.sleepCompletedNights == 2 {
			nScale = 0.85
		}
		earlyW := linearRamp(float64(corpus.sleepMedWakeMin), 465, 285)
		lateW := linearRamp(float64(corpus.sleepMedWakeMin), 540, 690)
		earlyB := linearRamp(float64(corpus.sleepMedBedOff), -60, -200)
		lateB := linearRamp(float64(corpus.sleepMedBedOff), 10, 150)
		tilt := (0.044*earlyW + 0.034*earlyB - 0.022*lateW - 0.032*lateB) * nScale * behScale
		for k := range 6 {
			logP[k] += tilt * (ageCohortAnchors[k] - 31.0)
		}
	}

	if corpus.avgDailyLateNightMins > 5.0 {
		lnS := linearRamp(corpus.avgDailyLateNightMins, 5.0, 45.0) * behScale
		for k := range 6 {
			logP[k] -= 0.022 * lnS * max(0.0, ageCohortAnchors[k]-28.0)
		}
	}

	if corpus.hasWeekendShift {
		surge := linearRamp(corpus.weekendShiftPct, 55.0, 150.0) * behScale
		surgeBias := [6]float64{1.45, 0.60, -0.20, -0.50, -0.80, -1.00}
		for k := range 6 {
			logP[k] += surge * surgeBias[k]
		}
		wdHeavy := linearRamp(-corpus.weekendShiftPct, 10.0, 35.0) * behScale
		wdHeavyBias := [6]float64{-0.80, -0.35, 0.05, 0.55, 0.70, -0.20}
		for k := range 6 {
			logP[k] += wdHeavy * wdHeavyBias[k]
		}
		if corpus.hasWDAway {
			flat := (1.0 - linearRamp(math.Abs(corpus.weekendShiftPct), 12.0, 35.0)) * behScale
			homeDay := linearRamp(1.0-corpus.wdAwayRatio, 0.55, 0.90)
			homeFlatBias := [6]float64{-0.55, -0.20, -0.10, 0.05, 0.55, 0.85}
			for k := range 6 {
				logP[k] += flat * homeDay * homeFlatBias[k]
			}
		}
	}

	if corpus.hasWDAway {
		commute := linearRamp(corpus.wdAwayRatio, 0.35, 0.80) * behScale
		commuteBias := [6]float64{-0.25, 0.05, 0.25, 0.45, 0.35, -0.95}
		for k := range 6 {
			logP[k] += commute * commuteBias[k]
		}
	}

	if corpus.hasMiddayNap && corpus.middayNapRatio > 0.15 {
		napS := linearRamp(corpus.middayNapRatio, 0.15, 0.60) * behScale
		napBias := [6]float64{-0.30, -0.25, -0.10, 0.25, 0.60, 0.85}
		for k := range 6 {
			logP[k] += napS * napBias[k]
		}
	}

	if corpus.proxySharePct > 20.0 {
		ps := linearRamp(corpus.proxySharePct, 20.0, 65.0) * behScale
		pxBias := [6]float64{-0.05, 0.15, 0.25, 0.25, -0.25, -0.75}
		for k := range 6 {
			logP[k] += ps * pxBias[k]
		}
	}

	if corpus.techAI > 30 {
		ts := linearRamp(float64(corpus.techAI), 30.0, 70.0) * behScale
		taBias := [6]float64{-0.25, 0.15, 0.35, 0.35, -0.20, -0.75}
		for k := range 6 {
			logP[k] += ts * taBias[k]
		}
	}

	if corpus.hasAttentionDyn {
		slowLinear := linearRamp(corpus.avgSessionMin, 22.0, 50.0) * (1.0 - linearRamp(corpus.switchPerHour, 2.0, 6.0)) * behScale
		fastSwitch := linearRamp(corpus.switchPerHour, 18.0, 32.0) * behScale
		for k := range 6 {
			logP[k] += slowLinear * (0.022 * (ageCohortAnchors[k] - 32.0))
			logP[k] -= fastSwitch * (0.014 * max(0.0, ageCohortAnchors[k]-25.0))
		}
	}

	if corpus.hasMobileRole && corpus.hasPCRole {
		roleBias := [6]float64{-0.45, 0.05, 0.28, 0.36, 0.22, -0.70}
		for k := range 6 {
			logP[k] += 0.55 * behScale * roleBias[k]
		}
	}

	// 3. Softmax 后验分布、期望年龄与 ±1σ 置信区间（含离散网格 Sheppard 修正）
	maxLP := logP[0]
	for k := 1; k < 6; k++ {
		if logP[k] > maxLP {
			maxLP = logP[k]
		}
	}
	var post [6]float64
	z := 0.0
	for k := range 6 {
		post[k] = math.Exp(logP[k] - maxLP)
		z += post[k]
	}
	if z <= 0 {
		z = 1
		post[2] = 1
	}
	maxPost := 0.0
	meanAge := 0.0
	for k := range 6 {
		post[k] /= z
		meanAge += post[k] * ageCohortAnchors[k]
		if post[k] > maxPost {
			maxPost = post[k]
		}
	}
	varAge := 0.0
	for k := range 6 {
		diff := ageCohortAnchors[k] - meanAge
		varAge += post[k] * diff * diff
	}
	stdAge := math.Sqrt(varAge)

	age := min(72, max(14, int(math.Round(meanAge))))
	hw := max(2, min(10, int(math.Round(stdAge*0.80))))
	ageMin := max(14, age-hw)
	ageMax := min(72, age+hw)

	topPct := maxPost * 100
	spreadCap := max(42, int(math.Round(96-max(0.0, stdAge-2.0)*4.2)))
	conf := min(maxConf, min(spreadCap, max(25, 30+int(topPct*0.95))))

	return ProfileTraitInference{
		Label:        fmt.Sprintf("%d 岁", age),
		EstimatedAge: age,
		AgeMin:       ageMin,
		AgeMax:       ageMax,
		Confidence:   conf,
	}
}

func collectPersonMemberCanonIPs(rep *DeviceProfileReport, env *profileBuildEnv) []string {
	if rep == nil || rep.Person == nil || len(rep.Person.Peers) == 0 || env == nil || rep.IsNatSubRouter {
		return nil
	}
	ipSet := make(map[string]struct{}, len(rep.Person.Peers)+1)
	addIP := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if c := env.identityPlan.canonicalIP(s); c != "" {
			s = c
		}
		ipSet[s] = struct{}{}
	}
	addIP(rep.DeviceIP)
	for _, peer := range rep.Person.Peers {
		addIP(peer.DeviceIP)
	}
	if len(ipSet) < 2 {
		return nil
	}
	out := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		out = append(out, ip)
	}
	slices.Sort(out)
	return out
}

func buildJointPersonPersonaCorpus(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	memberIPs []string,
) (personaCorpus, bool) {
	if env == nil || len(memberIPs) < 2 {
		return personaCorpus{}, false
	}
	var acc personaCorpusAccum
	acc.appAgg = make(map[string]*histAppAgg, 24)
	acc.targetSet = make(map[string]struct{}, 32)

	humanCount := 0
	var sleepBestNights int
	var sleepBestRole string
	var sleepBestIP string
	var bestWakeMin, bestBedOff int

	for _, mIP := range memberIPs {
		cl := env.identityPlan.clusterForIP(mIP)
		mName, mMAC, mRole, mDevProf, _, _ := resolveDeviceProfileState(env, cl, mIP)
		if isLikelyNatSubRouter(mRole, mIP, env, mDevProf) {
			continue
		}
		mDigest := env.lookupDeviceHistDigest(mIP, mMAC)
		dummyRep := &DeviceProfileReport{
			DeviceIP:    mIP,
			DeviceName:  mName,
			DeviceMAC:   mMAC,
			DeviceRole:  mRole,
			Range:       ProfileRange14d,
			summaryOnly: true,
		}
		if isSleepNotApplicable(dummyRep, mDigest) {
			continue
		}
		humanCount++
		roleLow := strings.ToLower(strings.TrimSpace(mRole))
		if roleLow == "mobile" {
			acc.hasMobileRole = true
		} else if roleLow == "desktop" || roleLow == "pc" {
			acc.hasPCRole = true
		}

		// hasFallbackReport=false：避免引用单设备 rep 周期字段破坏对称性
		accumulatePersonaDeviceData(&acc, nil, env, mDevProf, mDigest)

		mSleep := computeDeviceSleepProfile(dummyRep, env, mDevProf, mDigest, mIP, mMAC)
		if mSleep.personaCompletedNights > 0 {
			better := sleepBestNights == 0 ||
				mSleep.personaCompletedNights > sleepBestNights ||
				(mSleep.personaCompletedNights == sleepBestNights && roleLow == "mobile" && sleepBestRole != "mobile") ||
				(mSleep.personaCompletedNights == sleepBestNights && (roleLow == "mobile") == (sleepBestRole == "mobile") && mIP < sleepBestIP)
			if better {
				sleepBestNights = mSleep.personaCompletedNights
				sleepBestRole = roleLow
				sleepBestIP = mIP
				bestWakeMin = mSleep.personaMedWakeMin
				bestBedOff = mSleep.personaMedBedOff
			}
		}
	}
	if humanCount < 2 {
		return personaCorpus{}, false
	}
	bestSleep := deviceSleepSummary{
		personaCompletedNights: sleepBestNights,
		personaMedWakeMin:      bestWakeMin,
		personaMedBedOff:       bestBedOff,
	}
	corpus := finalizePersonaCorpus(&acc, rep, bestSleep, humanCount)
	return corpus, true
}
