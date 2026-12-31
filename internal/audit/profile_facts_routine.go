// 文件职责：实现事实级作息与全屋在场遥测指标（Metric #1 全屋在/离家与空屋时段、#2 最长连续刷屏、#3 零点后活跃与连续熬夜天数、#4 确认在家的午休检测）。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"time"
)

// DeviceContinuousStretch 描述单次最长连续主动刷屏/亮屏时段（Metric #2）。
type DeviceContinuousStretch struct {
	Minutes   int    `json:"minutes"`
	StartTime string `json:"startTime"`
	EndTime   string `json:"endTime"`
	TopApp    string `json:"topApp,omitempty"`
	Date      string `json:"date,omitempty"`
}

// DeviceMiddayRest 描述确认在家（有局域网心跳但无前台操作）的午休窗口（Metric #4）。
type DeviceMiddayRest struct {
	Detected  bool   `json:"detected"`
	StartTime string `json:"startTime,omitempty"`
	EndTime   string `json:"endTime,omitempty"`
	Minutes   int    `json:"minutes,omitempty"`
}

// HouseDevicePresence 描述全屋在/离家面板中单台便携人体终端的当前状态（Metric #1）。
type HouseDevicePresence struct {
	DeviceIP       string  `json:"deviceIp"`
	DeviceName     string  `json:"deviceName"`
	PersonName     string  `json:"personName,omitempty"`
	Status         string  `json:"status"` // at_home | away | returned | sleeping
	LeaveHomeTime  string  `json:"leaveHomeTime,omitempty"`
	ReturnHomeTime string  `json:"returnHomeTime,omitempty"`
	AwayHours      float64 `json:"awayHours,omitempty"`
}

// HousePresenceSummary 描述全屋实时在/离家汇总、空屋时段与全员在家时段（Metric #1）。
type HousePresenceSummary struct {
	AtHomeCount      int                   `json:"atHomeCount"`
	AwayCount        int                   `json:"awayCount"`
	SleepingCount    int                   `json:"sleepingCount"`
	EmptyHouseWindow string                `json:"emptyHouseWindow,omitempty"`
	AllHomeWindow    string                `json:"allHomeWindow,omitempty"`
	PortableDevices  []HouseDevicePresence `json:"portableDevices,omitempty"`
}

type lastInteractionFact struct {
	timeStr string
	appName string
	dateStr string
	unixSec int64
}

type circadianFacts struct {
	longestStretch      *DeviceContinuousStretch
	postMidnightMinutes int
	lateNightStreakDays int
	middayRest          *DeviceMiddayRest
	lastInteraction     lastInteractionFact
}

func computeCircadianFacts(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	digest *deviceHistDigest,
	awayRes deviceAwaySummary,
	ip, mac string,
) circadianFacts {
	var out circadianFacts
	if rep == nil || env == nil || isSleepNotApplicable(rep, digest) {
		return out
	}
	cl := env.identityPlan.clusterForIP(ip)

	// #3 零点后活跃（00:30–05:00）与连续熬夜天数
	out.postMidnightMinutes, out.lateNightStreakDays = computePostMidnightAndStreak(rep, env, cl, devProf, ip, mac)

	if rep.summaryOnly {
		return out
	}

	// #2 最长连续刷屏（>=15m，桥接 <=3m 停顿）
	out.longestStretch = computeLongestContinuousStretch(rep, env, cl, devProf, ip, mac)

	// #4 午休检测（11:30..15:00 内 30..150m 前台静默 + 局域网在场确认未离家）
	out.middayRest = computeMiddayRest(rep, env, cl, devProf, awayRes, ip, mac)

	// #5 最后一次有效前台交互（仅非 infra 前台亮屏，自动排除后台心跳/推送）
	out.lastInteraction = computeLastInteraction(rep, env, cl, devProf, ip, mac)
	return out
}

func rollupPostMidnightMins(dr *dailyDeviceRollup) int {
	if dr == nil {
		return 0
	}
	if slots, ok := decodeQtrSlots(dr.ActiveQtrMins); ok {
		sum := 0
		for q := 2; q <= 19; q++ { // 00:30..04:59
			sum += int(slots[q])
		}
		return sum
	}
	sum := 0
	for h := 1; h <= 4; h++ { // 旧历史回退 HourlyActiveMins[1..4]
		sum += int(dr.HourlyActiveMins[h])
	}
	return sum
}

func livePostMidnightMinsRange(devProf *persistedDeviceProfile, startMin, endMin int64, env *profileBuildEnv) int {
	if devProf == nil || env == nil || endMin < startMin {
		return 0
	}
	var union [profileBitsetWords]uint64
	has := false
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute < startMin {
			continue
		}
		eMin := min(endMin, app.EpochMinute)
		forEachActiveBitInRange(&app.Bits, startMin, eMin, func(m int64) {
			mod := localMinOfDayFast(m, env.tzOffMin, env.useFastTZ, env.loc)
			if mod >= 30 && mod < 300 {
				setBitSlot(&union, m)
				has = true
			}
		})
	}
	if !has {
		return 0
	}
	return popcountBitset(&union)
}

func computePostMidnightAndStreak(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	cl *identityCluster,
	devProf *persistedDeviceProfile,
	ip, mac string,
) (postMin int, streak int) {
	todayLive := livePostMidnightMinsRange(devProf, env.todayStartMin+30, min(env.curMin, env.todayStartMin+299), env)
	winDays := max(profileRetentionDays, rep.Range.multiDaySpan())
	dayMins := make([]int, winDays)
	dayActive := make([]bool, winDays)

	for offset := 0; offset < winDays; offset++ {
		dStr := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		dr := resolveRollupForDate(env, cl, dStr, ip, mac)
		mins := rollupPostMidnightMins(dr)
		active := dr != nil && (dr.FgMins > 0 || dr.UploadBytes+dr.DownloadBytes > 0)
		if offset == 0 {
			if todayLive > mins {
				mins = todayLive
			}
			if todayLive > 0 || (rep.Range != ProfileRangeYesterday && rep.TotalForegroundMinutes > 0) {
				active = true
			}
		} else if offset == 1 && dr == nil && devProf != nil {
			ovS := max(env.yesterdayStartMin+30, max(int64(0), env.curMin-(profileDayMinutes-1)))
			ovE := min(env.yesterdayStartMin+299, env.curMin)
			if yLive := livePostMidnightMinsRange(devProf, ovS, ovE, env); yLive > mins {
				mins = yLive
			}
			if mins > 0 || (rep.Range == ProfileRangeYesterday && rep.TotalForegroundMinutes > 0) {
				active = true
			}
		}
		dayMins[offset] = mins
		dayActive[offset] = active
	}

	switch rep.Range {
	case ProfileRange7d, ProfileRange14d, ProfileRange30d, ProfileRange90d:
		sum, cnt := 0, 0
		span := rep.Range.multiDaySpan()
		for i := range span {
			if dayActive[i] {
				sum += dayMins[i]
				cnt++
			}
		}
		if cnt > 0 {
			postMin = int(math.Round(float64(sum) / float64(cnt)))
		}
	case ProfileRangeYesterday:
		postMin = dayMins[1]
	case ProfileRange24h:
		winStart := max(int64(0), env.curMin-(profileDayMinutes-1))
		postMin = livePostMidnightMinsRange(devProf, winStart, env.curMin, env)
		if postMin < dayMins[0] {
			postMin = dayMins[0]
		}
	default:
		postMin = dayMins[0]
	}

	// 从最近一天倒推连续熬夜（00:30–05:00 >= 10m）；若今天尚在 05:00 前且未达 10m，不提前打断昨日延续的连胜
	startOff := 0
	if rep.Range == ProfileRangeYesterday {
		startOff = 1
	} else {
		nowMod := env.now.Hour()*60 + env.now.Minute()
		if nowMod < 300 && dayMins[0] < 10 {
			startOff = 1
		}
	}
	for off := startOff; off < len(dayMins); off++ {
		if dayMins[off] >= 10 {
			streak++
		} else {
			break
		}
	}
	return postMin, streak
}

func stretchFromLiveRange(devProf *persistedDeviceProfile, startMin, endMin int64, env *profileBuildEnv) *DeviceContinuousStretch {
	if devProf == nil || env == nil || endMin < startMin {
		return nil
	}
	var union [profileBitsetWords]uint64
	has := false
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute < startMin {
			continue
		}
		eMin := min(endMin, app.EpochMinute)
		forEachActiveBitInRange(&app.Bits, startMin, eMin, func(m int64) {
			setBitSlot(&union, m)
			has = true
		})
	}
	if !has {
		return nil
	}
	var bestDur int
	var bestStart, bestEnd int64
	var curStart, curPrev int64
	active := false
	forEachActiveBitInRange(&union, startMin, endMin, func(m int64) {
		if !active {
			curStart, curPrev, active = m, m, true
			return
		}
		if m-curPrev-1 <= sessionMergeGapMinutes {
			curPrev = m
		} else {
			if dur := int(curPrev - curStart + 1); dur > bestDur {
				bestDur, bestStart, bestEnd = dur, curStart, curPrev
			}
			curStart, curPrev = m, m
		}
	})
	if active {
		if dur := int(curPrev - curStart + 1); dur > bestDur {
			bestDur, bestStart, bestEnd = dur, curStart, curPrev
		}
	}
	if bestDur < 15 {
		return nil
	}
	topApp, topCnt := "", 0
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute < bestStart {
			continue
		}
		cnt := countActiveBitsInRange(app, bestStart, min(bestEnd, app.EpochMinute))
		if cnt > topCnt || (cnt == topCnt && cnt > 0 && (topApp == "" || app.AppName < topApp)) {
			topCnt, topApp = cnt, app.AppName
		}
	}
	sMod := localMinOfDayFast(bestStart, env.tzOffMin, env.useFastTZ, env.loc)
	eMod := localMinOfDayFast(bestEnd+1, env.tzOffMin, env.useFastTZ, env.loc)
	return &DeviceContinuousStretch{
		Minutes:   bestDur,
		StartTime: clockHHMM[sMod],
		EndTime:   clockHHMM[eMod],
		TopApp:    topApp,
		Date:      time.Unix(bestStart*60, 0).In(env.loc).Format("2006-01-02"),
	}
}

func stretchFromRollupQM(dateStr string, dr *dailyDeviceRollup) *DeviceContinuousStretch {
	if dr == nil {
		return nil
	}
	slots, ok := decodeQtrSlots(dr.ActiveQtrMins)
	if !ok {
		return nil
	}
	bestMins, bestS, bestE := 0, -1, -1
	q := 0
	for q < qtrSlotsPerDay {
		if slots[q] < 3 {
			q++
			continue
		}
		s := q
		sum := 0
		for q < qtrSlotsPerDay && slots[q] >= 3 {
			sum += int(slots[q])
			q++
		}
		if sum > bestMins {
			bestMins, bestS, bestE = sum, s, q
		}
	}
	if bestMins < 15 || bestS < 0 {
		return nil
	}
	topApp, topFg := "", 0
	for _, a := range dr.Apps {
		if a == nil || a.IsInfra {
			continue
		}
		if a.FgMins > topFg || (a.FgMins == topFg && a.FgMins > 0 && (topApp == "" || a.AppName < topApp)) {
			topFg, topApp = a.FgMins, a.AppName
		}
	}
	return &DeviceContinuousStretch{
		Minutes:   bestMins,
		StartTime: clockHHMM[bestS*15],
		EndTime:   clockHHMM[min(profileDayMinutes-1, bestE*15)],
		TopApp:    topApp,
		Date:      dateStr,
	}
}

func computeLongestContinuousStretch(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	cl *identityCluster,
	devProf *persistedDeviceProfile,
	ip, mac string,
) *DeviceContinuousStretch {
	if rep.Range == ProfileRangeYesterday {
		best := stretchFromRollupQM(env.yesterdayStr, resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac))
		ovStart := max(env.yesterdayStartMin, max(int64(0), env.curMin-(profileDayMinutes-1)))
		ovEnd := min(env.todayStartMin-1, env.curMin)
		if devProf != nil && ovEnd >= ovStart {
			if st := stretchFromLiveRange(devProf, ovStart, ovEnd, env); st != nil && (best == nil || st.Minutes > best.Minutes) {
				best = st
			}
		}
		return best
	}
	if !rep.Range.isMultiDay() {
		winStart := env.todayStartMin
		if rep.Range == ProfileRange24h {
			winStart = max(int64(0), env.curMin-(profileDayMinutes-1))
		}
		if st := stretchFromLiveRange(devProf, winStart, env.curMin, env); st != nil {
			return st
		}
		return stretchFromRollupQM(env.todayStr, resolveRollupForDate(env, cl, env.todayStr, ip, mac))
	}
	var best *DeviceContinuousStretch
	if st := stretchFromLiveRange(devProf, env.todayStartMin, env.curMin, env); st != nil {
		best = st
	}
	span := rep.Range.multiDaySpan()
	for offset := span - 1; offset >= 0; offset-- {
		dStr := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		dr := resolveRollupForDate(env, cl, dStr, ip, mac)
		if st := stretchFromRollupQM(dStr, dr); st != nil {
			if best == nil || st.Minutes > best.Minutes {
				best = st
			}
		}
	}
	return best
}

func detectMiddayRestDay(
	dr *dailyDeviceRollup,
	isToday bool,
	now time.Time,
	devProf *persistedDeviceProfile,
	env *profileBuildEnv,
	awayRes deviceAwaySummary,
) *DeviceMiddayRest {
	const (
		winLo = 11*60 + 30 // 11:30 (690)
		winHi = 15 * 60    // 15:00 (900)
		minD  = 30
		maxD  = 150
	)
	nowMin := profileDayMinutes - 1
	if isToday {
		nowMin = now.Hour()*60 + now.Minute()
		if nowMin < winLo+minD {
			return nil
		}
	}

	var onlineMask [qtrSlotsPerDay]bool
	if dr != nil {
		onlineMask, _ = rollupToOnlineMask(dr)
	}
	var livePres liveTodayPresence
	if isToday {
		livePres = buildLiveTodayPresence(devProf, env)
		if livePres.hasAny {
			for q := range qtrSlotsPerDay {
				if livePres.slotPresent[q] {
					onlineMask[q] = true
				}
			}
		}
	}

	awayOverlap := func(sMin, eMin int) bool {
		if !isToday || (awayRes.awayStatus != "returned" && awayRes.awayStatus != "away") {
			return false
		}
		lMin := parseClockMinutes(awayRes.leaveHomeTime)
		if lMin < 0 {
			return false
		}
		rMin := nowMin
		if awayRes.awayStatus == "returned" {
			if parsed := parseClockMinutes(awayRes.returnHomeTime); parsed >= 0 {
				rMin = parsed
			}
		}
		return min(eMin, rMin)-max(sMin, lMin) >= 15
	}

	hasHomePresenceDuring := func(sMin, eMin int) bool {
		if awayOverlap(sMin, eMin) {
			return false
		}
		if isToday && livePres.hasLiveBits {
			for m := max(0, sMin); m < min(profileDayMinutes, eMin); m++ {
				if livePres.minPresent[m] {
					return true
				}
			}
		}
		loSlot := (sMin + 14) / 15
		hiSlot := (eMin - 1) / 15
		for q := max(0, loSlot); q <= min(qtrSlotsPerDay-1, hiSlot); q++ {
			if onlineMask[q] {
				return true
			}
		}
		return false
	}

	if isToday && devProf != nil {
		var fgMin [profileDayMinutes]bool
		hasFg := false
		for _, app := range devProf.Apps {
			if app == nil || app.IsInfra || app.EpochMinute < env.todayStartMin {
				continue
			}
			eMin := min(env.curMin, app.EpochMinute)
			forEachActiveBitInRange(&app.Bits, env.todayStartMin, eMin, func(m int64) {
				if off := int(m - env.todayStartMin); off >= 0 && off < profileDayMinutes {
					fgMin[off] = true
					hasFg = true
				}
			})
		}
		if hasFg {
			limit := min(nowMin, 17*60)
			bestDur, bestS, bestE := 0, -1, -1
			m := 9 * 60
			seenBefore := false
			for m <= limit {
				if fgMin[m] {
					seenBefore = true
					m++
					continue
				}
				s := m
				for m <= limit && !fgMin[m] {
					m++
				}
				e := m
				if !seenBefore || e > limit {
					continue
				}
				if s >= winLo && e <= winHi {
					if dur := e - s; dur >= minD && dur <= maxD && dur > bestDur && hasHomePresenceDuring(s, e) {
						bestDur, bestS, bestE = dur, s, e
					}
				}
			}
			if bestDur >= minD {
				return &DeviceMiddayRest{Detected: true, StartTime: clockHHMM[bestS], EndTime: clockHHMM[bestE], Minutes: bestDur}
			}
			return nil
		}
	}

	if dr == nil {
		return nil
	}
	qmSlots, ok := decodeQtrSlots(dr.ActiveQtrMins)
	if !ok {
		return nil
	}
	bestDur, bestS, bestE := 0, -1, -1
	seenBefore := false
	q := 36 // 09:00
	qLimit := 68
	if isToday {
		qLimit = min(qLimit, nowMin/15)
	}
	for q <= qLimit {
		if qmSlots[q] > 0 {
			seenBefore = true
			q++
			continue
		}
		s := q
		for q <= qLimit && qmSlots[q] == 0 {
			q++
		}
		e := q
		if !seenBefore || e > qLimit {
			continue
		}
		sMin, eMin := s*15, e*15
		if sMin >= winLo && eMin <= winHi {
			if dur := eMin - sMin; dur >= minD && dur <= maxD && dur > bestDur && hasHomePresenceDuring(sMin, eMin) {
				bestDur, bestS, bestE = dur, sMin, eMin
			}
		}
	}
	if bestDur >= minD {
		return &DeviceMiddayRest{Detected: true, StartTime: clockHHMM[bestS], EndTime: clockHHMM[bestE], Minutes: bestDur}
	}
	return nil
}

func computeMiddayRest(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	cl *identityCluster,
	devProf *persistedDeviceProfile,
	awayRes deviceAwaySummary,
	ip, mac string,
) *DeviceMiddayRest {
	if rep.Range == ProfileRangeYesterday {
		drYest := resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac)
		return detectMiddayRestDay(drYest, false, env.now, nil, env, awayRes)
	}
	if !rep.Range.isMultiDay() {
		drToday := resolveRollupForDate(env, cl, env.todayStr, ip, mac)
		return detectMiddayRestDay(drToday, true, env.now, devProf, env, awayRes)
	}
	var found []*DeviceMiddayRest
	span := rep.Range.multiDaySpan()
	for offset := span - 1; offset >= 0; offset-- {
		dStr := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		dr := resolveRollupForDate(env, cl, dStr, ip, mac)
		if rest := detectMiddayRestDay(dr, offset == 0, env.now, devProf, env, awayRes); rest != nil && rest.Detected {
			found = append(found, rest)
		}
	}
	if len(found) == 0 {
		return nil
	}
	if len(found) == 1 {
		return found[0]
	}
	starts := make([]int, len(found))
	ends := make([]int, len(found))
	for i, r := range found {
		starts[i] = max(0, parseClockMinutes(r.StartTime))
		ends[i] = max(0, parseClockMinutes(r.EndTime))
	}
	medS, medE := medianSignedInt(starts), medianSignedInt(ends)
	if medE-medS < 30 {
		return found[len(found)-1]
	}
	return &DeviceMiddayRest{
		Detected:  true,
		StartTime: clockHHMM[min(profileDayMinutes-1, max(0, medS))],
		EndTime:   clockHHMM[min(profileDayMinutes-1, max(0, medE))],
		Minutes:   medE - medS,
	}
}

func parseClockMinutes(hhmm string) int {
	if len(hhmm) != 5 || hhmm[2] != ':' {
		return -1
	}
	h := parseHourFromClock(hhmm)
	if h < 0 {
		return -1
	}
	m1, m2 := int(hhmm[3]-'0'), int(hhmm[4]-'0')
	if m1 < 0 || m1 > 9 || m2 < 0 || m2 > 9 {
		return -1
	}
	m := m1*10 + m2
	if m >= 60 {
		return -1
	}
	return h*60 + m
}

type housePresenceDeviceInput struct {
	rep *DeviceProfileReport
}

func computeHousePresenceSummary(env *profileBuildEnv, rng DeviceProfileRange, items []housePresenceDeviceInput) *HousePresenceSummary {
	if env == nil || len(items) == 0 {
		return nil
	}
	var portable []HouseDevicePresence
	var dayMasks [][qtrSlotsPerDay]bool
	atHome, away, sleeping := 0, 0, 0
	isYesterday := rng == ProfileRangeYesterday
	endSlot := min(qtrSlotsPerDay-1, (env.now.Hour()*60+env.now.Minute())/15)
	targetDate := env.todayStr
	if isYesterday {
		endSlot = qtrSlotsPerDay - 1
		targetDate = env.yesterdayStr
	}

	for _, it := range items {
		rep := it.rep
		if rep == nil || rep.IsNatSubRouter || rep.DeepPersona.DataQuality == "non_human" {
			continue
		}
		as := rep.Circadian.AwayStatus
		if as == "" || as == "not_applicable" {
			continue
		}

		cl := env.identityPlan.clusterForIP(rep.DeviceIP)
		drTarget := resolveRollupForDate(env, cl, targetDate, rep.DeviceIP, rep.DeviceMAC)
		var mask [qtrSlotsPerDay]bool
		if drTarget != nil {
			mask, _ = rollupToOnlineMask(drTarget)
		}
		var lp liveTodayPresence
		if !isYesterday && env.state != nil {
			var devProf *persistedDeviceProfile
			if cl != nil {
				devProf = synthesizeMergedPersistedProfile(env.state.Profiles, cl, env.curMin, env.curLocalHour)
			} else {
				devProf = findPersistedDeviceProfile(env.state.Profiles, rep.DeviceIP, rep.DeviceMAC)
			}
			if devProf != nil {
				lp = buildLiveTodayPresence(devProf, env)
				for q := 0; q <= endSlot; q++ {
					if lp.slotPresent[q] {
						mask[q] = true
					}
				}
			}
		}

		leaveTime := rep.Circadian.LeaveHomeTime
		returnTime := rep.Circadian.ReturnHomeTime
		awayHours := rep.Circadian.AwayHours
		if !isYesterday && rep.Range.isMultiDay() {
			todayWakeSlot := 0
			if rep.Circadian.SleepStatus == "completed" && rep.Circadian.SleepDate == env.todayStr {
				if wm := parseClockMinutes(rep.Circadian.WakeTime); wm >= 0 {
					todayWakeSlot = wm / 15
				}
			}
			todayAway := evaluateAwayDay(drTarget, true, env.now, todayWakeSlot, &lp, hasActiveLiveTraffic(rep.LiveNow), overnightHintFromRollup(resolveRollupForDate(env, cl, env.yesterdayStr, rep.DeviceIP, rep.DeviceMAC)))
			as = todayAway.status
			leaveTime, returnTime, awayHours = "", "", 0
			switch todayAway.status {
			case "returned":
				leaveTime = formatAwayClock(todayAway.leaveMin)
				returnTime = formatAwayClock(todayAway.returnMin)
				awayHours = todayAway.awayHours
			case "away":
				leaveTime = formatAwayClock(todayAway.leaveMin)
				awayHours = todayAway.awayHours
			}
		}

		if !isYesterday && as == "insufficient" && rep.Circadian.SleepStatus != "pending" && !lp.hasAny && !hasActiveLiveTraffic(rep.LiveNow) && drTarget == nil {
			continue
		}

		status := "at_home"
		switch {
		case !isYesterday && as == "away":
			status = "away"
			away++
		case as == "returned":
			status = "returned"
			atHome++
		case !isYesterday && rep.Circadian.SleepStatus == "pending":
			status = "sleeping"
			sleeping++
		default:
			status = "at_home"
			atHome++
		}
		var personName string
		if rep.Person != nil {
			personName = rep.Person.PersonName
		}
		portable = append(portable, HouseDevicePresence{
			DeviceIP:       rep.DeviceIP,
			DeviceName:     rep.DeviceName,
			PersonName:     personName,
			Status:         status,
			LeaveHomeTime:  leaveTime,
			ReturnHomeTime: returnTime,
			AwayHours:      awayHours,
		})

		for q := awayMinStartSlot; q <= endSlot; q++ {
			if mask[q] {
				dayMasks = append(dayMasks, mask)
				break
			}
		}
	}

	if len(portable) == 0 {
		return nil
	}
	summary := &HousePresenceSummary{
		AtHomeCount:     atHome,
		AwayCount:       away,
		SleepingCount:   sleeping,
		PortableDevices: portable,
	}

	if len(dayMasks) > 0 && endSlot >= awayMinStartSlot {
		n := len(dayMasks)
		bestEmptyLen, bestEmptyS, bestEmptyE := 0, -1, -1
		bestAllLen, bestAllS, bestAllE := 0, -1, -1
		seenAny := false
		curEmptyS, curAllS := -1, -1
		for q := awayMinStartSlot; q <= endSlot; q++ {
			cnt := 0
			for i := range n {
				if dayMasks[i][q] {
					cnt++
				}
			}
			if cnt > 0 {
				seenAny = true
			}
			if seenAny && cnt == 0 {
				if curEmptyS < 0 {
					curEmptyS = q
				}
				if l := q - curEmptyS + 1; l > bestEmptyLen {
					bestEmptyLen, bestEmptyS, bestEmptyE = l, curEmptyS, q+1
				}
			} else {
				curEmptyS = -1
			}
			if cnt == n {
				if curAllS < 0 {
					curAllS = q
				}
				if l := q - curAllS + 1; l > bestAllLen {
					bestAllLen, bestAllS, bestAllE = l, curAllS, q+1
				}
			} else {
				curAllS = -1
			}
		}
		formatSlotEnd := func(slot int) string {
			if slot >= qtrSlotsPerDay {
				return "24:00"
			}
			return clockHHMM[slot*15]
		}
		if bestEmptyLen >= 4 {
			hrs := math.Round((float64(bestEmptyLen)/4.0)*10) / 10
			summary.EmptyHouseWindow = fmt.Sprintf("%s–%s (%.1fh)", clockHHMM[bestEmptyS*15], formatSlotEnd(bestEmptyE), hrs)
		}
		if bestAllLen >= 4 {
			summary.AllHomeWindow = fmt.Sprintf("%s–%s", clockHHMM[bestAllS*15], formatSlotEnd(bestAllE))
		}
	}
	return summary
}

func pickLatestRollupApp(dr *dailyDeviceRollup) string {
	if dr == nil {
		return ""
	}
	if dr.LastApp != "" {
		return dr.LastApp
	}
	var bestApp string
	var bestSeen int64
	var bestFg int
	for _, a := range dr.Apps {
		if a == nil || a.IsInfra || a.FgMins <= 0 || a.AppName == "" {
			continue
		}
		better := bestApp == "" ||
			a.LastSeenUnix > bestSeen ||
			(a.LastSeenUnix == bestSeen && (a.FgMins > bestFg || (a.FgMins == bestFg && a.AppName < bestApp)))
		if better {
			bestApp, bestSeen, bestFg = a.AppName, a.LastSeenUnix, a.FgMins
		}
	}
	return bestApp
}

func findLatestLiveInteraction(devProf *persistedDeviceProfile, startMin, endMin int64, env *profileBuildEnv) lastInteractionFact {
	if devProf == nil || env == nil || endMin < startMin {
		return lastInteractionFact{}
	}
	var bestMin int64 = -1
	var bestLastSeen int64
	var bestApp string
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute < startMin {
			continue
		}
		var appMaxMin int64 = -1
		forEachActiveBitInRange(&app.Bits, startMin, min(endMin, app.EpochMinute), func(m int64) {
			if m > appMaxMin {
				appMaxMin = m
			}
		})
		if appMaxMin < 0 {
			continue
		}
		minLo, minHi := appMaxMin*60, appMaxMin*60+59
		appSeen := int64(0)
		if app.LastSeenUnix >= minLo && app.LastSeenUnix <= minHi {
			appSeen = app.LastSeenUnix
		}
		better := bestMin < 0 || appMaxMin > bestMin
		if !better && appMaxMin == bestMin {
			c := cmp.Compare(appSeen, bestLastSeen)
			if c > 0 || (c == 0 && (bestApp == "" || app.AppName < bestApp)) {
				better = true
			}
		}
		if better {
			bestMin, bestLastSeen, bestApp = appMaxMin, appSeen, app.AppName
		}
	}
	if bestMin < 0 {
		return lastInteractionFact{}
	}
	mod := localMinOfDayFast(bestMin, env.tzOffMin, env.useFastTZ, env.loc)
	dateStr := time.Unix(bestMin*60, 0).In(env.loc).Format("2006-01-02")
	unixSec := bestMin * 60
	if bestLastSeen >= bestMin*60 && bestLastSeen <= bestMin*60+59 {
		unixSec = bestLastSeen
	}
	unixSec = min(env.now.Unix(), unixSec)
	return lastInteractionFact{
		timeStr: clockHHMM[mod],
		appName: bestApp,
		dateStr: dateStr,
		unixSec: unixSec,
	}
}

func findRollupLastInteraction(dateStr string, dr *dailyDeviceRollup, env *profileBuildEnv) lastInteractionFact {
	if dr == nil || env == nil || dateStr == "" {
		return lastInteractionFact{}
	}
	mod := -1
	if dr.LastFgMinOfDay > 0 {
		mod = min(profileDayMinutes-1, max(0, int(dr.LastFgMinOfDay)-1))
	} else if slots, ok := decodeQtrSlots(dr.ActiveQtrMins); ok {
		for q := qtrSlotsPerDay - 1; q >= 0; q-- {
			if slots[q] > 0 {
				mod = min(profileDayMinutes-1, q*15+int(slots[q])-1)
				break
			}
		}
	} else if dr.FgMins > 0 {
		for h := 23; h >= 0; h-- {
			if dr.HourlyActiveMins[h] > 0 {
				mod = h * 60
				break
			}
		}
	}
	if mod < 0 {
		return lastInteractionFact{}
	}
	var unixSec int64
	if dr.LastFgMinute > 0 && dr.LastFgMinOfDay > 0 {
		unixSec = dr.LastFgMinute * 60
	} else if dayStart, err := time.ParseInLocation("2006-01-02", dateStr, env.loc); err == nil {
		unixSec = dayStart.Add(time.Duration(mod) * time.Minute).Unix()
	}
	if unixSec > 0 {
		unixSec = min(env.now.Unix(), unixSec)
	}
	return lastInteractionFact{
		timeStr: clockHHMM[mod],
		appName: pickLatestRollupApp(dr),
		dateStr: dateStr,
		unixSec: unixSec,
	}
}

func newerInteraction(a, b lastInteractionFact) lastInteractionFact {
	if a.timeStr == "" {
		return b
	}
	if b.timeStr == "" {
		return a
	}
	if a.unixSec != b.unixSec {
		if a.unixSec > b.unixSec {
			return a
		}
		return b
	}
	if a.appName == "" && b.appName != "" {
		return b
	}
	return a
}

func computeLastInteraction(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	cl *identityCluster,
	devProf *persistedDeviceProfile,
	ip, mac string,
) lastInteractionFact {
	if rep == nil || env == nil {
		return lastInteractionFact{}
	}
	if rep.Range == ProfileRangeYesterday {
		best := findRollupLastInteraction(env.yesterdayStr, resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac), env)
		ovStart := max(env.yesterdayStartMin, max(int64(0), env.curMin-(profileDayMinutes-1)))
		ovEnd := min(env.todayStartMin-1, env.curMin)
		if devProf != nil && ovEnd >= ovStart {
			best = newerInteraction(findLatestLiveInteraction(devProf, ovStart, ovEnd, env), best)
		}
		return best
	}
	if rep.Range == ProfileRange24h {
		winStart := max(int64(0), env.curMin-(profileDayMinutes-1))
		best := findLatestLiveInteraction(devProf, winStart, env.curMin, env)
		todayRoll := findRollupLastInteraction(env.todayStr, resolveRollupForDate(env, cl, env.todayStr, ip, mac), env)
		best = newerInteraction(best, todayRoll)
		yestRoll := findRollupLastInteraction(env.yesterdayStr, resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac), env)
		if best.timeStr == "" || (yestRoll.timeStr != "" && yestRoll.unixSec >= winStart*60) {
			best = newerInteraction(best, yestRoll)
		}
		return best
	}

	// Today 及多日模式：优先当日（live + today rollup），无今日记录则回溯窗口内最近活跃日
	best := findLatestLiveInteraction(devProf, env.todayStartMin, env.curMin, env)
	todayRoll := findRollupLastInteraction(env.todayStr, resolveRollupForDate(env, cl, env.todayStr, ip, mac), env)
	if best = newerInteraction(best, todayRoll); best.timeStr != "" {
		return best
	}
	maxOffset := profileRetentionDays - 1
	if rep.Range.isMultiDay() {
		maxOffset = rep.Range.multiDaySpan() - 1
	}
	for offset := 1; offset <= maxOffset; offset++ {
		dStr := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		if histRes := findRollupLastInteraction(dStr, resolveRollupForDate(env, cl, dStr, ip, mac), env); histRes.timeStr != "" {
			return histRes
		}
	}
	return lastInteractionFact{}
}
