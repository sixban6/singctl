// 文件职责：实现跨零点睡眠推算引擎（T 日睡前至 T+1 早晨醒来、跨零点入睡 bedtimeNextDay、微醒桥接、单分钟噪点过滤、日间冻结、旧历史兼容与 7 日中位数聚合）。
package audit

import (
	"math"
	"slices"
	"strings"
	"time"
)

const (
	qtrSlotsPerDay           = 96
	qtrSlotsTwoDays          = 192
	sleepBedMinSlot          = 76  // T 19:00
	sleepBedMaxSlot          = 120 // T+1 06:00
	sleepWakeMinSlot         = 112 // T+1 04:00
	sleepWakeMaxSlot         = 154 // T+1 14:30
	sleepMicroMinSlot        = 88  // T 22:00
	sleepMicroMaxSlot        = 123 // T+1 06:45..06:59 (< 07:00)
	sleepBedMinOff           = -300
	sleepBedMaxOff           = 360
	sleepWakeMinOff          = 240
	sleepWakeMaxOff          = 870
	sleepCoreStartOff        = 60  // T+1 01:00
	sleepCoreEndOff          = 360 // T+1 06:00
	sleepMinCoreOverlapMin   = 120 // 2.0h
	sleepMinDurationMin      = 180 // 3.0h
	sleepMaxDurationMin      = 780 // 13.0h
	sleepMinBridgeQuietSlots = 6   // 6 * 15m = 90m
)

const hexDigits = "0123456789abcdef"

func parseHexNibble(b byte) (uint8, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func encodeQtrSlots(slots [qtrSlotsPerDay]uint8) string {
	var buf [qtrSlotsPerDay]byte
	for i, v := range slots {
		if v > 15 {
			v = 15
		}
		buf[i] = hexDigits[v]
	}
	return string(buf[:])
}

func decodeQtrSlots(qm string) ([qtrSlotsPerDay]uint8, bool) {
	var out [qtrSlotsPerDay]uint8
	if len(qm) != qtrSlotsPerDay {
		return out, false
	}
	for i := range qtrSlotsPerDay {
		v, ok := parseHexNibble(qm[i])
		if !ok {
			return [qtrSlotsPerDay]uint8{}, false
		}
		out[i] = v
	}
	return out, true
}

// synthesizeQtrSlotsFromLegacy 兼容不含 qm 字段的历史快照（利用 HourlyActiveMins + LastFgMinOfDay + FirstFgMin>=04:00 细化边界）。
func synthesizeQtrSlotsFromLegacy(dr *dailyDeviceRollup) [qtrSlotsPerDay]uint8 {
	var out [qtrSlotsPerDay]uint8
	if dr == nil {
		return out
	}
	hasLast := dr.LastFgMinOfDay > 0
	lastMin := min(profileDayMinutes-1, max(0, int(dr.LastFgMinOfDay)-1))
	lastH, lastSub := lastMin/60, (lastMin%60)/15

	// 仅当 FirstFgMin >= 04:00（>= 240 分钟偏移）时才用于收窄早间起醒边界，防止凌晨 00:05 活动误当起床
	firstMin := int(dr.FirstFgMin) - 1
	hasFirstMorning := dr.FirstFgMin > 0 && firstMin >= sleepWakeMinOff
	firstH, firstSub := firstMin/60, (firstMin%60)/15

	for h := range 24 {
		hm := int(dr.HourlyActiveMins[h])
		if hm <= 0 {
			continue
		}
		if hasLast && h > lastH {
			continue
		}
		if hasFirstMorning && h < firstH {
			continue
		}
		loSub, hiSub := 0, 3
		if hasFirstMorning && h == firstH {
			loSub = firstSub
		}
		if hasLast && h == lastH {
			hiSub = lastSub
		}
		if loSub > hiSub {
			loSub, hiSub = hiSub, loSub
		}
		nSlots := hiSub - loSub + 1
		if hm < nSlots {
			// 少量分钟避免人为涂抹多个刻钟槽；贴合边界点或留在首槽
			targetSub := loSub
			if hasLast && h == lastH && !(hasFirstMorning && h == firstH) {
				targetSub = hiSub
			}
			out[h*4+targetSub] = uint8(min(15, hm))
			continue
		}
		base, rem := hm/nSlots, hm%nSlots
		for sub := loSub; sub <= hiSub; sub++ {
			v := base
			if rem > 0 {
				v++
				rem--
			}
			out[h*4+sub] = uint8(min(15, v))
		}
	}
	return out
}

func rollupToQtrSlots(dr *dailyDeviceRollup) ([qtrSlotsPerDay]uint8, bool) {
	if dr == nil {
		return [qtrSlotsPerDay]uint8{}, false
	}
	if decoded, ok := decodeQtrSlots(dr.ActiveQtrMins); ok {
		return decoded, true
	}
	return synthesizeQtrSlotsFromLegacy(dr), false
}

// recordQtrMinOnRollup 在分钟去重护栏内记录 15 分钟刻钟活跃计数；若为升级前当日旧记录，先以旧小时桶回填避免丢失早段。
func recordQtrMinOnRollup(dr *dailyDeviceRollup, minOfDay int, priorFgMins int) {
	if dr == nil || minOfDay < 0 || minOfDay >= profileDayMinutes {
		return
	}
	slot := minOfDay / 15
	if len(dr.ActiveQtrMins) == qtrSlotsPerDay {
		if cur, ok := parseHexNibble(dr.ActiveQtrMins[slot]); ok {
			if cur >= 15 {
				return
			}
			var buf [qtrSlotsPerDay]byte
			copy(buf[:], dr.ActiveQtrMins)
			buf[slot] = hexDigits[cur+1]
			dr.ActiveQtrMins = string(buf[:])
			return
		}
	}
	var slots [qtrSlotsPerDay]uint8
	if priorFgMins > 0 {
		slots = synthesizeQtrSlotsFromLegacy(dr)
	}
	if slots[slot] < 15 {
		slots[slot]++
	}
	dr.ActiveQtrMins = encodeQtrSlots(slots)
}

func mergeQtrMinsForCluster(members []*dailyDeviceRollup) string {
	hasAnyQM := false
	for _, m := range members {
		if m != nil && len(m.ActiveQtrMins) == qtrSlotsPerDay {
			hasAnyQM = true
			break
		}
	}
	if !hasAnyQM {
		return ""
	}
	var merged [qtrSlotsPerDay]uint8
	for _, m := range members {
		if m == nil {
			continue
		}
		slots, _ := rollupToQtrSlots(m)
		for i := range qtrSlotsPerDay {
			merged[i] = uint8(min(15, int(merged[i])+int(slots[i])))
		}
	}
	return encodeQtrSlots(merged)
}

type liveOvernightOverlay struct {
	hasAny      bool
	minActive   [profileDayMinutes * 2]bool
	slotMins    [qtrSlotsTwoDays]uint8
	slotCovered [qtrSlotsTwoDays]bool
	dayTStart   int64
	dayT1Start  int64
}

func buildLiveOvernightOverlay(devProf *persistedDeviceProfile, env *profileBuildEnv) liveOvernightOverlay {
	var ov liveOvernightOverlay
	if devProf == nil || env == nil || len(devProf.Apps) == 0 {
		return ov
	}
	yday := env.now.AddDate(0, 0, -1)
	ov.dayTStart = time.Date(yday.Year(), yday.Month(), yday.Day(), 0, 0, 0, 0, env.loc).Unix() / 60
	ov.dayT1Start = env.todayStartMin
	winStart := max(ov.dayTStart, env.curMin-(profileDayMinutes-1))
	winEnd := env.curMin
	if winEnd < winStart {
		return ov
	}
	for m := winStart; m <= winEnd; m++ {
		if pos := mapMinToTwoDayPos(m, ov.dayTStart, ov.dayT1Start); pos >= 0 {
			ov.slotCovered[pos/15] = true
		}
	}
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute < winStart {
			continue
		}
		endMin := min(winEnd, app.EpochMinute)
		forEachActiveBitInRange(&app.Bits, winStart, endMin, func(m int64) {
			if pos := mapMinToTwoDayPos(m, ov.dayTStart, ov.dayT1Start); pos >= 0 && !ov.minActive[pos] {
				ov.minActive[pos] = true
				ov.hasAny = true
				if q := pos / 15; ov.slotMins[q] < 15 {
					ov.slotMins[q]++
				}
			}
		})
	}
	return ov
}

func mapMinToTwoDayPos(m, dayTStart, dayT1Start int64) int {
	if m < dayTStart {
		return -1
	}
	if m < dayT1Start {
		off := int(m - dayTStart)
		if off >= 0 && off < profileDayMinutes {
			return off
		}
		return -1
	}
	off := int(m - dayT1Start)
	if off >= 0 && off < profileDayMinutes {
		return profileDayMinutes + off
	}
	return -1
}

func findLiveAppInPosRange(devProf *persistedDeviceProfile, ov *liveOvernightOverlay, loPos, hiPos int, pickLatest bool) string {
	if devProf == nil || ov == nil || !ov.hasAny || loPos > hiPos {
		return ""
	}
	loPos = max(0, loPos)
	hiPos = min(profileDayMinutes*2-1, hiPos)
	bestPos := -1
	if !pickLatest {
		bestPos = profileDayMinutes*2 + 1
	}
	bestApp := ""
	winStart := max(ov.dayTStart, ov.dayT1Start-profileDayMinutes)
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute < winStart {
			continue
		}
		forEachActiveBitInRange(&app.Bits, winStart, app.EpochMinute, func(m int64) {
			pos := mapMinToTwoDayPos(m, ov.dayTStart, ov.dayT1Start)
			if pos < loPos || pos > hiPos {
				return
			}
			if pickLatest {
				if pos > bestPos || (pos == bestPos && (bestApp == "" || app.AppName < bestApp)) {
					bestPos, bestApp = pos, app.AppName
				}
			} else {
				if pos < bestPos || (pos == bestPos && (bestApp == "" || app.AppName < bestApp)) {
					bestPos, bestApp = pos, app.AppName
				}
			}
		})
	}
	return bestApp
}

type sleepNightResult struct {
	status              string // completed | pending | insufficient
	wakeDate            string
	bedOff              int // signed minutes relative to T+1 00:00
	wakeOff             int // minutes on T+1
	sleepMins           int
	estHours            float64
	bedtimeNextDay      bool
	sleepTime           string
	wakeTime            string
	bedtimeApp          string
	wakeApp             string
	hasOvernightBedtime bool
	overnightBedOff     int
}

func evaluateOvernightPair(
	dateT1 string,
	drT, drT1 *dailyDeviceRollup,
	isToday bool,
	now time.Time,
	live *liveOvernightOverlay,
	devProf *persistedDeviceProfile,
	needApps bool,
) sleepNightResult {
	var slots [qtrSlotsTwoDays]uint8
	sT, exactT := rollupToQtrSlots(drT)
	sT1, exactT1 := rollupToQtrSlots(drT1)
	copy(slots[:qtrSlotsPerDay], sT[:])
	copy(slots[qtrSlotsPerDay:], sT1[:])

	maxSlot := qtrSlotsTwoDays - 1
	nowOff := profileDayMinutes - 1
	if isToday {
		nowOff = now.Hour()*60 + now.Minute()
		maxSlot = qtrSlotsPerDay + nowOff/15
	}

	if live != nil && live.hasAny {
		// 对无 qm 的旧数据且活位图覆盖整小时的时段直接用精确 1 分钟位图替换粗分配
		overlayHour := func(baseSlot int, exact bool) {
			if exact {
				return
			}
			for h := range 24 {
				hBase := baseSlot + h*4
				if hBase > maxSlot {
					break
				}
				allCov := true
				liveSum := 0
				for k := range 4 {
					q := hBase + k
					if q > maxSlot {
						break
					}
					if !live.slotCovered[q] {
						allCov = false
					}
					liveSum += int(live.slotMins[q])
				}
				if allCov && liveSum > 0 {
					for k := range 4 {
						if q := hBase + k; q <= maxSlot {
							slots[q] = live.slotMins[q]
						}
					}
				}
			}
		}
		overlayHour(0, exactT)
		overlayHour(qtrSlotsPerDay, exactT1)
		for q := 0; q <= maxSlot; q++ {
			if live.slotMins[q] > slots[q] {
				slots[q] = live.slotMins[q]
			}
		}
	}
	// 硬未来截断：绝不读取或计入今天尚未发生的未来时段
	for q := maxSlot + 1; q < qtrSlotsTwoDays; q++ {
		slots[q] = 0
	}

	// 1. 过滤孤立 1 分钟噪点（单槽仅 1 分钟且左右紧邻均静默时不判定为清醒）
	var rawAwake [qtrSlotsTwoDays]bool
	for q := 0; q <= maxSlot; q++ {
		if slots[q] >= 2 {
			rawAwake[q] = true
		} else if slots[q] == 1 {
			prevAct := q > 0 && slots[q-1] > 0
			nextAct := q < maxSlot && slots[q+1] > 0
			if prevAct || nextAct {
				rawAwake[q] = true
			}
		}
	}

	// 2. 微醒桥接：[T 22:00 .. T+1 07:00) 内单槽（<=15m 且 <=3 活跃分钟）且两侧各有 >=90m（6 槽）静默
	effAwake := rawAwake
	for q := sleepMicroMinSlot; q <= min(sleepMicroMaxSlot, maxSlot); q++ {
		if !rawAwake[q] || slots[q] > 3 {
			continue
		}
		if (q > 0 && rawAwake[q-1]) || (q < maxSlot && rawAwake[q+1]) {
			continue
		}
		quietBefore := 0
		for p := q - 1; p >= 0 && !rawAwake[p]; p-- {
			quietBefore++
		}
		quietAfter := 0
		for p := q + 1; p <= maxSlot && !rawAwake[p]; p++ {
			quietAfter++
		}
		if quietBefore >= sleepMinBridgeQuietSlots && quietAfter >= sleepMinBridgeQuietSlots {
			effAwake[q] = false
		}
	}

	// 3. 扫描全部极大静默区间 [s, e)
	refineBed := func(s int) int {
		bedOff := (s - qtrSlotsPerDay) * 15
		prevSlot := s - 1
		if prevSlot < 0 {
			return bedOff
		}
		if live != nil && live.hasAny && live.slotMins[prevSlot] > 0 {
			hi := min(profileDayMinutes*2-1, s*15-1)
			if isToday {
				hi = min(hi, profileDayMinutes+nowOff)
			}
			for pos := hi; pos >= prevSlot*15; pos-- {
				if live.minActive[pos] {
					return (pos - profileDayMinutes) + 1
				}
			}
		}
		if prevSlot < qtrSlotsPerDay && drT != nil && drT.LastFgMinOfDay > 0 {
			lastPos := min(profileDayMinutes-1, max(0, int(drT.LastFgMinOfDay)-1))
			if lastPos/15 == prevSlot {
				return (lastPos - profileDayMinutes) + 1
			}
		}
		return bedOff
	}

	refineWake := func(e int) int {
		wakeOff := (e - qtrSlotsPerDay) * 15
		if e >= qtrSlotsTwoDays {
			return wakeOff
		}
		if live != nil && live.hasAny && live.slotMins[e] > 0 {
			hi := min(profileDayMinutes*2-1, (e+1)*15-1)
			if isToday {
				hi = min(hi, profileDayMinutes+nowOff)
			}
			for pos := e * 15; pos <= hi; pos++ {
				if live.minActive[pos] {
					return pos - profileDayMinutes
				}
			}
		}
		if e >= qtrSlotsPerDay && drT1 != nil && drT1.FirstFgMin > 0 {
			firstPos := int(drT1.FirstFgMin) - 1
			if firstPos >= sleepWakeMinOff && qtrSlotsPerDay+firstPos/15 == e {
				return firstPos
			}
		}
		return wakeOff
	}

	var best sleepNightResult
	bestScoreMins := -1
	bestOverlap := -1
	hasPending := false
	pendingBedOff := 0
	pendingBedSlot := -1
	hasUnclosedBed := false
	unclosedBedOff := 0
	unclosedBedSlot := -1

	hasEveningActBefore := func(s int) bool {
		for q := sleepBedMinSlot; q < s && q <= maxSlot; q++ {
			if effAwake[q] {
				return true
			}
		}
		return false
	}

	q := sleepBedMinSlot
	for q <= maxSlot {
		if effAwake[q] {
			q++
			continue
		}
		s := q
		for q <= maxSlot && !effAwake[q] {
			q++
		}
		e := q // 若 e == maxSlot+1 表示静默持续至当前时刻尚未醒来

		if s < sleepBedMinSlot || s > sleepBedMaxSlot || !hasEveningActBefore(s) {
			continue
		}

		// 若仍处于静默中（未右闭）
		if e > maxSlot {
			if isToday {
				bedOff := refineBed(s)
				hasUnclosedBed = true
				unclosedBedOff = bedOff
				unclosedBedSlot = s
				if now.Hour() < 14 {
					hasPending = true
					pendingBedOff = bedOff
					pendingBedSlot = s
				}
			}
			continue
		}

		if e < sleepWakeMinSlot || e > sleepWakeMaxSlot {
			continue
		}

		bedOff := refineBed(s)
		wakeOff := refineWake(e)
		if bedOff < sleepBedMinOff || bedOff > sleepBedMaxOff {
			continue
		}
		if wakeOff < sleepWakeMinOff || wakeOff > sleepWakeMaxOff {
			continue
		}

		// 右闭确认（当天需 >=3 活跃分钟或醒后满 30 分钟，防止清晨误触锁死）
		if isToday {
			postActive := 0
			for p := e; p <= maxSlot; p++ {
				postActive += int(slots[p])
			}
			if postActive < 3 && nowOff-wakeOff < 30 {
				if now.Hour() < 14 {
					hasPending = true
					pendingBedOff = bedOff
					pendingBedSlot = s
				}
				continue
			}
		}

		sleepMins := wakeOff - bedOff
		if sleepMins < sleepMinDurationMin || sleepMins > sleepMaxDurationMin {
			continue
		}
		overlap := min(wakeOff, sleepCoreEndOff) - max(bedOff, sleepCoreStartOff)
		if overlap < sleepMinCoreOverlapMin {
			continue
		}

		if sleepMins > bestScoreMins || (sleepMins == bestScoreMins && overlap > bestOverlap) {
			bestScoreMins = sleepMins
			bestOverlap = overlap
			bedClock := ((bedOff % profileDayMinutes) + profileDayMinutes) % profileDayMinutes
			res := sleepNightResult{
				status:              "completed",
				wakeDate:            dateT1,
				bedOff:              bedOff,
				wakeOff:             wakeOff,
				sleepMins:           sleepMins,
				estHours:            math.Round((float64(sleepMins)/60.0)*10) / 10,
				bedtimeNextDay:      bedOff >= 0,
				sleepTime:           clockHHMM[bedClock],
				wakeTime:            clockHHMM[wakeOff],
				hasOvernightBedtime: true,
				overnightBedOff:     bedOff,
			}
			if needApps {
				bedPos := profileDayMinutes + bedOff - 1
				wakePos := profileDayMinutes + wakeOff
				if live != nil && live.hasAny {
					res.bedtimeApp = findLiveAppInPosRange(devProf, live, bedPos-15, bedPos, true)
					res.wakeApp = findLiveAppInPosRange(devProf, live, wakePos, wakePos+14, false)
				}
				if res.bedtimeApp == "" && !res.bedtimeNextDay && drT != nil {
					res.bedtimeApp = drT.LastApp
				}
				if res.wakeApp == "" && drT1 != nil && drT1.FirstFgMin >= sleepWakeMinOff+1 {
					res.wakeApp = drT1.FirstApp
				}
			}
			best = res
		}
	}

	if best.status == "completed" {
		return best
	}
	if hasPending || hasUnclosedBed {
		bedOff, bedSlot, status := unclosedBedOff, unclosedBedSlot, "insufficient"
		if hasPending {
			bedOff, bedSlot, status = pendingBedOff, pendingBedSlot, "pending"
		}
		bedClock := ((bedOff % profileDayMinutes) + profileDayMinutes) % profileDayMinutes
		res := sleepNightResult{
			status:              status,
			wakeDate:            dateT1,
			bedOff:              bedOff,
			bedtimeNextDay:      bedOff >= 0,
			sleepTime:           clockHHMM[bedClock],
			hasOvernightBedtime: true,
			overnightBedOff:     bedOff,
		}
		if needApps && bedSlot > 0 {
			if live != nil && live.hasAny {
				bedPos := profileDayMinutes + bedOff - 1
				res.bedtimeApp = findLiveAppInPosRange(devProf, live, bedPos-15, bedPos, true)
			}
			if res.bedtimeApp == "" && !res.bedtimeNextDay && drT != nil {
				res.bedtimeApp = drT.LastApp
			}
		}
		return res
	}
	return sleepNightResult{status: "insufficient"}
}

type deviceSleepSummary struct {
	status                 string
	sleepDate              string
	sleepTime              string
	wakeTime               string
	estSleepHours          float64
	bedtimeNextDay         bool
	avgSleepHours          float64
	sampleNights           int
	wakeApp                string
	bedtimeApp             string
	wakeSlots              map[string]int
	personaCompletedNights int
	personaMedWakeMin      int
	personaMedBedOff       int
	hasOvernightBedtime    bool
	overnightBedOff        int
}

func isSleepNotApplicable(rep *DeviceProfileReport, digest *deviceHistDigest) bool {
	if rep == nil {
		return true
	}
	role := strings.ToLower(strings.TrimSpace(rep.DeviceRole))
	if rep.IsNatSubRouter || role == "iot" || role == "router" {
		return true
	}
	if rep.TotalForegroundMinutes == 0 && (digest == nil || digest.histFg == 0) && isNonHumanDevice(rep) {
		return true
	}
	return false
}

func resolveRollupForDate(env *profileBuildEnv, cl *identityCluster, dateStr, ip, mac string) *dailyDeviceRollup {
	if env == nil || env.hist == nil {
		return nil
	}
	snap := env.hist.Days[dateStr]
	if snap == nil || len(snap.Devices) == 0 {
		return nil
	}
	if cl != nil {
		return mergeDailyRollupsForCluster(snap.Devices, cl)
	}
	return findDailyDeviceRollup(snap.Devices, ip, mac)
}

func medianSignedInt(vals []int) int {
	if len(vals) == 0 {
		return 0
	}
	sorted := slices.Clone(vals)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return int(math.Round(float64(sorted[mid-1]+sorted[mid]) / 2.0))
}

func computeDeviceSleepProfile(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	digest *deviceHistDigest,
	ip, mac string,
) deviceSleepSummary {
	if isSleepNotApplicable(rep, digest) {
		return deviceSleepSummary{status: "not_applicable"}
	}
	if env == nil {
		return deviceSleepSummary{status: "insufficient"}
	}
	cl := env.identityPlan.clusterForIP(ip)
	live := buildLiveOvernightOverlay(devProf, env)
	needApps := !rep.summaryOnly

	var completed []sleepNightResult
	var completedInWindow []sleepNightResult
	var latestPair sleepNightResult
	var yesterdayPair sleepNightResult
	var wakeSlots map[string]int
	maxWinPairOff := rep.Range.multiDaySpan() - 1

	for offset := profileRetentionDays - 1; offset >= 1; offset-- {
		dateT := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		dateT1 := env.now.AddDate(0, 0, -(offset - 1)).Format("2006-01-02")
		isTodayPair := offset == 1

		drT := resolveRollupForDate(env, cl, dateT, ip, mac)
		drT1 := resolveRollupForDate(env, cl, dateT1, ip, mac)
		if drT == nil && drT1 == nil && (!isTodayPair || !live.hasAny) {
			if isTodayPair {
				latestPair = sleepNightResult{status: "insufficient"}
			}
			continue
		}
		var ovPtr *liveOvernightOverlay
		if isTodayPair {
			ovPtr = &live
		}
		res := evaluateOvernightPair(dateT1, drT, drT1, isTodayPair, env.now, ovPtr, devProf, needApps)
		if res.status == "completed" {
			completed = append(completed, res)
			if offset <= maxWinPairOff {
				completedInWindow = append(completedInWindow, res)
			}
			if wakeSlots == nil {
				wakeSlots = make(map[string]int, profileRetentionDays)
			}
			wakeSlots[res.wakeDate] = res.wakeOff / 15
		}
		if isTodayPair {
			latestPair = res
		} else if offset == 2 {
			yesterdayPair = res
		}
	}

	avgSleepOf := func(nights []sleepNightResult) float64 {
		if len(nights) == 0 {
			return 0
		}
		sumMins := 0
		for _, n := range nights {
			sumMins += n.sleepMins
		}
		return math.Round((float64(sumMins)/(60.0*float64(len(nights))))*10) / 10
	}
	avgHours := avgSleepOf(completed)
	var pNights, pMedWake, pMedBed int
	if len(completed) > 0 {
		pNights = len(completed)
		allBeds := make([]int, pNights)
		allWakes := make([]int, pNights)
		for i, n := range completed {
			allBeds[i] = n.bedOff
			allWakes[i] = n.wakeOff
		}
		pMedBed = medianSignedInt(allBeds)
		pMedWake = min(profileDayMinutes-1, max(0, medianSignedInt(allWakes)))
	}
	withPersona := func(s deviceSleepSummary) deviceSleepSummary {
		s.personaCompletedNights = pNights
		s.personaMedWakeMin = pMedWake
		s.personaMedBedOff = pMedBed
		return s
	}

	if rep.Range.isMultiDay() {
		if len(completedInWindow) > 0 {
			avgWin := avgSleepOf(completedInWindow)
			beds := make([]int, len(completedInWindow))
			wakes := make([]int, len(completedInWindow))
			for i, n := range completedInWindow {
				beds[i] = n.bedOff
				wakes[i] = n.wakeOff
			}
			medBed := medianSignedInt(beds)
			medWake := medianSignedInt(wakes)
			medBedClock := ((medBed % profileDayMinutes) + profileDayMinutes) % profileDayMinutes
			lastNight := completedInWindow[len(completedInWindow)-1]
			return withPersona(deviceSleepSummary{
				status:              "completed",
				sleepDate:           lastNight.wakeDate,
				sleepTime:           clockHHMM[medBedClock],
				wakeTime:            clockHHMM[min(profileDayMinutes-1, max(0, medWake))],
				estSleepHours:       avgWin,
				bedtimeNextDay:      medBed >= 0,
				avgSleepHours:       avgWin,
				sampleNights:        len(completedInWindow),
				wakeApp:             lastNight.wakeApp,
				bedtimeApp:          lastNight.bedtimeApp,
				wakeSlots:           wakeSlots,
				hasOvernightBedtime: latestPair.hasOvernightBedtime,
				overnightBedOff:     latestPair.overnightBedOff,
			})
		}
		if latestPair.status == "pending" {
			return withPersona(deviceSleepSummary{
				status:              "pending",
				sleepDate:           latestPair.wakeDate,
				sleepTime:           latestPair.sleepTime,
				bedtimeNextDay:      latestPair.bedtimeNextDay,
				bedtimeApp:          latestPair.bedtimeApp,
				wakeSlots:           wakeSlots,
				hasOvernightBedtime: latestPair.hasOvernightBedtime,
				overnightBedOff:     latestPair.overnightBedOff,
			})
		}
		return withPersona(deviceSleepSummary{
			status:              "insufficient",
			sleepDate:           latestPair.wakeDate,
			sleepTime:           latestPair.sleepTime,
			bedtimeNextDay:      latestPair.bedtimeNextDay,
			bedtimeApp:          latestPair.bedtimeApp,
			wakeSlots:           wakeSlots,
			hasOvernightBedtime: latestPair.hasOvernightBedtime,
			overnightBedOff:     latestPair.overnightBedOff,
		})
	}

	if rep.Range == ProfileRangeYesterday {
		if yesterdayPair.status == "completed" {
			return withPersona(deviceSleepSummary{
				status:         "completed",
				sleepDate:      yesterdayPair.wakeDate,
				sleepTime:      yesterdayPair.sleepTime,
				wakeTime:       yesterdayPair.wakeTime,
				estSleepHours:  yesterdayPair.estHours,
				bedtimeNextDay: yesterdayPair.bedtimeNextDay,
				avgSleepHours:  avgHours,
				sampleNights:   len(completed),
				wakeApp:        yesterdayPair.wakeApp,
				bedtimeApp:     yesterdayPair.bedtimeApp,
				wakeSlots:      wakeSlots,
			})
		}
		return withPersona(deviceSleepSummary{
			status:        "insufficient",
			avgSleepHours: avgHours,
			sampleNights:  len(completed),
			wakeSlots:     wakeSlots,
		})
	}

	// today / 24h 模式聚焦最近一个跨夜 (Yesterday -> Today)
	switch latestPair.status {
	case "completed":
		return withPersona(deviceSleepSummary{
			status:              "completed",
			sleepDate:           latestPair.wakeDate,
			sleepTime:           latestPair.sleepTime,
			wakeTime:            latestPair.wakeTime,
			estSleepHours:       latestPair.estHours,
			bedtimeNextDay:      latestPair.bedtimeNextDay,
			avgSleepHours:       avgHours,
			sampleNights:        len(completed),
			wakeApp:             latestPair.wakeApp,
			bedtimeApp:          latestPair.bedtimeApp,
			wakeSlots:           wakeSlots,
			hasOvernightBedtime: latestPair.hasOvernightBedtime,
			overnightBedOff:     latestPair.overnightBedOff,
		})
	case "pending":
		return withPersona(deviceSleepSummary{
			status:              "pending",
			sleepDate:           latestPair.wakeDate,
			sleepTime:           latestPair.sleepTime,
			bedtimeNextDay:      latestPair.bedtimeNextDay,
			avgSleepHours:       avgHours,
			sampleNights:        len(completed),
			bedtimeApp:          latestPair.bedtimeApp,
			wakeSlots:           wakeSlots,
			hasOvernightBedtime: latestPair.hasOvernightBedtime,
			overnightBedOff:     latestPair.overnightBedOff,
		})
	default:
		return withPersona(deviceSleepSummary{
			status:              "insufficient",
			sleepDate:           latestPair.wakeDate,
			sleepTime:           latestPair.sleepTime,
			bedtimeNextDay:      latestPair.bedtimeNextDay,
			avgSleepHours:       avgHours,
			sampleNights:        len(completed),
			bedtimeApp:          latestPair.bedtimeApp,
			wakeSlots:           wakeSlots,
			hasOvernightBedtime: latestPair.hasOvernightBedtime,
			overnightBedOff:     latestPair.overnightBedOff,
		})
	}
}
