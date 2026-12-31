// 文件职责：实现局域网全流量在线掩码（OnlineQtrMask 96-bit / 24-hex）与日间离家/回家时间推算引擎（严格与夜间睡眠解耦，兼容旧历史与 7 日中位数聚合）。
package audit

import (
	"math"
	"strings"
	"time"
)

const (
	onlineQtrMaskLen   = 24 // 24 hex chars * 4 bits = 96 quarter-hour slots (1 nibble per hour)
	emptyOnlineQtrMask = "000000000000000000000000"
	awayMinStartSlot   = 24 // 06:00
	awayMaxLeaveSlot   = 84 // 21:00（21:00 后离线视为睡前熄屏，非离家）
	awayMinGapMinutes  = 120
	awayAtHomeMinHour  = 10
	awayWakeSlotMaxCap = 60 // 15:00
)

var stationaryAwayKeywords = []string{
	"nas", "dsm", "qts", "unifi", "synology", "qnap",
	"proxmox", "pve", "esxi", "appletv", "homepod", "printer",
	"openwrt", "immortalwrt", "istoreos", "router",
}

func encodeOnlineQtrMask(mask [qtrSlotsPerDay]bool) string {
	var buf [onlineQtrMaskLen]byte
	for h := range onlineQtrMaskLen {
		var nib uint8
		for k := range 4 {
			if mask[h*4+k] {
				nib |= 1 << uint(k)
			}
		}
		buf[h] = hexDigits[nib]
	}
	return string(buf[:])
}

func decodeOnlineQtrMask(oq string) ([qtrSlotsPerDay]bool, bool) {
	var out [qtrSlotsPerDay]bool
	if len(oq) != onlineQtrMaskLen {
		return out, false
	}
	for h := range onlineQtrMaskLen {
		nib, ok := parseHexNibble(oq[h])
		if !ok {
			return [qtrSlotsPerDay]bool{}, false
		}
		for k := range 4 {
			if (nib & (1 << uint(k))) != 0 {
				out[h*4+k] = true
			}
		}
	}
	return out, true
}

// synthesizeOnlineMaskFromLegacy 兼容不含 oq 的历史快照：复用 qm 并在无 qm 槽的小时回退到 HourlyKB / HourlyActiveMins。
func synthesizeOnlineMaskFromLegacy(dr *dailyDeviceRollup) [qtrSlotsPerDay]bool {
	var mask [qtrSlotsPerDay]bool
	if dr == nil {
		return mask
	}
	if qmSlots, ok := decodeQtrSlots(dr.ActiveQtrMins); ok {
		for q := range qtrSlotsPerDay {
			if qmSlots[q] > 0 {
				mask[q] = true
			}
		}
	}
	for h := range 24 {
		if dr.HourlyKB[h] > 0 || dr.HourlyActiveMins[h] > 0 {
			base := h * 4
			if !mask[base] && !mask[base+1] && !mask[base+2] && !mask[base+3] {
				mask[base], mask[base+1], mask[base+2], mask[base+3] = true, true, true, true
			}
		}
	}
	return mask
}

func rollupToOnlineMask(dr *dailyDeviceRollup) ([qtrSlotsPerDay]bool, bool) {
	if dr == nil {
		return [qtrSlotsPerDay]bool{}, false
	}
	if decoded, ok := decodeOnlineQtrMask(dr.OnlineQtrMask); ok {
		return decoded, true
	}
	return synthesizeOnlineMaskFromLegacy(dr), false
}

// recordOnlineQtrOnRollup 在任意流量（含前台、后台/底座、裸 IP）到达时置位 96-bit 在线掩码；若未变化则零分配返回 false。
func recordOnlineQtrOnRollup(dr *dailyDeviceRollup, minOfDay int, priorBytes int64, priorFg int) bool {
	if dr == nil || minOfDay < 0 || minOfDay >= profileDayMinutes {
		return false
	}
	slot := minOfDay / 15
	h, bit := slot/4, uint8(1<<uint(slot%4))
	if len(dr.OnlineQtrMask) == onlineQtrMaskLen {
		if nib, ok := parseHexNibble(dr.OnlineQtrMask[h]); ok {
			if (nib & bit) != 0 {
				return false
			}
			var buf [onlineQtrMaskLen]byte
			copy(buf[:], dr.OnlineQtrMask)
			buf[h] = hexDigits[nib|bit]
			dr.OnlineQtrMask = string(buf[:])
			return true
		}
	}
	var mask [qtrSlotsPerDay]bool
	if priorBytes > 0 || priorFg > 0 {
		mask = synthesizeOnlineMaskFromLegacy(dr)
	}
	mask[slot] = true
	dr.OnlineQtrMask = encodeOnlineQtrMask(mask)
	return true
}

func recordDeviceOnlineBit(dev *persistedDeviceProfile, curMin int64) {
	if dev == nil || curMin <= 0 {
		return
	}
	advanceBitsetEpoch(&dev.OnlineEpochMin, &dev.OnlineBits, curMin)
	setBitSlot(&dev.OnlineBits, curMin)
}

func mergeOnlineQtrMasksForCluster(members []*dailyDeviceRollup) string {
	hasAnyOQ := false
	for _, m := range members {
		if m != nil && len(m.OnlineQtrMask) == onlineQtrMaskLen {
			hasAnyOQ = true
			break
		}
	}
	if !hasAnyOQ {
		return ""
	}
	var merged [qtrSlotsPerDay]bool
	for _, m := range members {
		if m == nil {
			continue
		}
		mask, _ := rollupToOnlineMask(m)
		for q := range qtrSlotsPerDay {
			if mask[q] {
				merged[q] = true
			}
		}
	}
	return encodeOnlineQtrMask(merged)
}

func mergeDeviceOnlineBits(dst *persistedDeviceProfile, src *persistedDeviceProfile, targetEpoch int64) {
	if dst == nil || src == nil || src.OnlineEpochMin <= 0 {
		return
	}
	srcBits := src.OnlineBits
	srcEpoch := src.OnlineEpochMin
	if targetEpoch > srcEpoch {
		advanceBitsetEpoch(&srcEpoch, &srcBits, targetEpoch)
	}
	if dst.OnlineEpochMin == 0 {
		dst.OnlineEpochMin = srcEpoch
	} else if srcEpoch > dst.OnlineEpochMin {
		advanceBitsetEpoch(&dst.OnlineEpochMin, &dst.OnlineBits, srcEpoch)
	}
	for i := range profileBitsetWords {
		dst.OnlineBits[i] |= srcBits[i]
	}
}

type liveTodayPresence struct {
	hasLiveBits bool
	hasAny      bool
	minPresent  [profileDayMinutes]bool
	slotPresent [qtrSlotsPerDay]bool
}

func buildLiveTodayPresence(devProf *persistedDeviceProfile, env *profileBuildEnv) liveTodayPresence {
	var lp liveTodayPresence
	if devProf == nil || env == nil {
		return lp
	}
	curQtr := min(qtrSlotsPerDay-1, max(0, (env.now.Hour()*60+env.now.Minute())/15))
	markMin := func(m int64) {
		off := int(m - env.todayStartMin)
		if off >= 0 && off < profileDayMinutes {
			lp.minPresent[off] = true
			lp.slotPresent[off/15] = true
			lp.hasLiveBits = true
			lp.hasAny = true
		}
	}
	if devProf.OnlineEpochMin >= env.todayStartMin {
		endMin := min(env.curMin, devProf.OnlineEpochMin)
		forEachActiveBitInRange(&devProf.OnlineBits, env.todayStartMin, endMin, markMin)
	}
	// 同时并入全部应用位图（包含前台与 infra 应用），兼容升级前尚未写入 OnlineBits 的内存态
	for _, app := range devProf.Apps {
		if app == nil || app.EpochMinute < env.todayStartMin {
			continue
		}
		endMin := min(env.curMin, app.EpochMinute)
		forEachActiveBitInRange(&app.Bits, env.todayStartMin, endMin, markMin)
	}
	// 兜底：仅对升级前尚未写入 OnlineBits 的旧内存态回填小时级字节，避免离家后纯下行半开僵尸字节反污在线掩码
	if devProf.OnlineEpochMin == 0 && devProf.HourEpoch > 0 {
		sumValidHours(devProf.HourEpoch, env.todayStartLocalHour, env.curLocalHour, func(h int) {
			if devProf.HourlyProxyBytes[h]+devProf.HourlyDirectBytes[h]+devProf.HourlyShadowUpBytes[h]+devProf.HourlyShadowDownBytes[h] <= 0 && devProf.HourlyKB[h] == 0 {
				return
			}
			base := h * 4
			if lp.slotPresent[base] || lp.slotPresent[base+1] || lp.slotPresent[base+2] || lp.slotPresent[base+3] {
				return
			}
			for k := range 4 {
				if q := base + k; q <= curQtr {
					lp.slotPresent[q] = true
					lp.hasAny = true
				}
			}
		})
	}
	return lp
}

func isAwayNotApplicable(rep *DeviceProfileReport, digest *deviceHistDigest) bool {
	if isSleepNotApplicable(rep, digest) {
		return true
	}
	role := strings.ToLower(strings.TrimSpace(rep.DeviceRole))
	if role == "tv" || role == "server" || role == "desktop" {
		return true
	}
	nameLow := strings.ToLower(strings.TrimSpace(rep.DeviceName))
	for _, kw := range stationaryAwayKeywords {
		if strings.Contains(nameLow, kw) {
			return true
		}
	}
	return false
}

type awayDayResult struct {
	status    string // returned | away | at_home | insufficient
	leaveMin  int
	returnMin int
	awayHours float64
}

type awayOvernightHint struct {
	hasBedtime bool
	bedOff     int // signed minutes relative to today 00:00
}

// hasActiveLiveTraffic 判断设备当前是否存在真实实时速率（排除 0 B/s 的 APNs/微信半开僵尸 TCP 连接）。
func hasActiveLiveTraffic(liveNow []DeviceLiveApp) bool {
	for _, app := range liveNow {
		if app.UploadBps > 0 || app.DownloadBps > 0 {
			return true
		}
	}
	return false
}

func overnightHintFromRollup(drYest *dailyDeviceRollup) awayOvernightHint {
	if drYest == nil {
		return awayOvernightHint{}
	}
	if drYest.LastFgMinOfDay >= 19*60+1 {
		return awayOvernightHint{hasBedtime: true, bedOff: int(drYest.LastFgMinOfDay) - profileDayMinutes}
	}
	for h := 19; h < 24; h++ {
		if drYest.HourlyActiveMins[h] > 0 {
			return awayOvernightHint{hasBedtime: true, bedOff: (h+1)*60 - profileDayMinutes}
		}
	}
	if mask, ok := decodeOnlineQtrMask(drYest.OnlineQtrMask); ok {
		for q := qtrSlotsPerDay - 1; q >= sleepBedMinSlot; q-- {
			if mask[q] {
				return awayOvernightHint{hasBedtime: true, bedOff: (q+1)*15 - profileDayMinutes}
			}
		}
	}
	return awayOvernightHint{}
}

func overnightHintForToday(sleepRes deviceSleepSummary, drYest *dailyDeviceRollup) awayOvernightHint {
	if sleepRes.hasOvernightBedtime {
		return awayOvernightHint{hasBedtime: true, bedOff: sleepRes.overnightBedOff}
	}
	return overnightHintFromRollup(drYest)
}

// hasConfirmedMorningDepartureBeforeWake 判断在 wakeSlot 之前是否存在连续早间在场（>=2 刻钟槽，排除单次睡中推送）后离线 >=120m 的真实外出。
func hasConfirmedMorningDepartureBeforeWake(
	mask [qtrSlotsPerDay]bool,
	startSlot, wakeSlot int,
	snapLeaveMin, snapReturnMin func(int) int,
) bool {
	presentSlots := 0
	lastPresent := -1
	for q := startSlot; q < wakeSlot; q++ {
		if mask[q] {
			presentSlots++
			lastPresent = q
		}
	}
	if presentSlots < 2 || lastPresent < 0 {
		return false
	}
	return snapReturnMin(wakeSlot)-snapLeaveMin(lastPresent+1) >= awayMinGapMinutes
}

func evaluateAwayDay(
	dr *dailyDeviceRollup,
	isToday bool,
	now time.Time,
	wakeSlot int,
	live *liveTodayPresence,
	hasLiveNow bool,
	overnight awayOvernightHint,
) awayDayResult {
	var mask [qtrSlotsPerDay]bool
	if dr != nil {
		mask, _ = rollupToOnlineMask(dr)
	}
	endSlot := qtrSlotsPerDay - 1
	nowMin := profileDayMinutes - 1
	if isToday {
		nowMin = now.Hour()*60 + now.Minute()
		endSlot = min(qtrSlotsPerDay-1, nowMin/15)
		if live != nil && live.hasAny {
			for q := 0; q <= endSlot; q++ {
				if live.slotPresent[q] {
					mask[q] = true
				}
			}
		}
		for q := endSlot + 1; q < qtrSlotsPerDay; q++ {
			mask[q] = false
		}
	}

	snapLeaveMin := func(s int) int {
		if isToday && live != nil && live.hasLiveBits && s > 0 && live.slotPresent[s-1] {
			hi := min(nowMin, s*15-1)
			for m := hi; m >= (s-1)*15; m-- {
				if live.minPresent[m] {
					return m
				}
			}
		}
		return min(profileDayMinutes-1, s*15)
	}

	snapReturnMin := func(e int) int {
		if isToday && live != nil && live.hasLiveBits && e < qtrSlotsPerDay && live.slotPresent[e] {
			hi := min(nowMin, (e+1)*15-1)
			for m := e * 15; m <= hi; m++ {
				if live.minPresent[m] {
					return m
				}
			}
		}
		return min(profileDayMinutes-1, e*15)
	}

	startSlot := awayMinStartSlot
	effectiveWakeSlot := 0
	if wakeSlot > startSlot {
		clampedWake := min(awayWakeSlotMaxCap, wakeSlot)
		if !hasConfirmedMorningDepartureBeforeWake(mask, startSlot, min(endSlot, clampedWake), snapLeaveMin, snapReturnMin) {
			startSlot = clampedWake
			effectiveWakeSlot = clampedWake
		}
	}
	if endSlot < startSlot {
		return awayDayResult{status: "insufficient", leaveMin: -1, returnMin: -1}
	}

	findOvernightPresence := func() (leaveMin int, hasTodayBit bool, confirmed bool) {
		for q := awayMinStartSlot - 1; q >= 0; q-- {
			if mask[q] {
				return snapLeaveMin(q + 1), true, true
			}
		}
		if overnight.hasBedtime {
			if overnight.bedOff >= 0 && overnight.bedOff < awayMinStartSlot*15 {
				return overnight.bedOff, true, true
			}
			return -1, false, true
		}
		return -1, false, false
	}

	firstPresent := -1
	for q := startSlot; q <= endSlot; q++ {
		if mask[q] {
			firstPresent = q
			break
		}
	}
	if firstPresent < 0 {
		if isToday && !hasLiveNow && now.Hour() >= awayAtHomeMinHour {
			if leaveMin, hasTodayBit, confirmed := findOvernightPresence(); confirmed {
				if hasTodayBit && leaveMin >= 0 {
					if dur := nowMin - leaveMin; dur >= awayMinGapMinutes {
						return awayDayResult{
							status:    "away",
							leaveMin:  leaveMin,
							returnMin: -1,
							awayHours: math.Round((float64(dur)/60.0)*10) / 10,
						}
					}
				} else {
					// 昨夜确认在家且今日全天无任何流量/二层在场位：确认外出但不伪造虚假离家时刻
					return awayDayResult{status: "away", leaveMin: -1, returnMin: -1, awayHours: 0}
				}
			}
		}
		return awayDayResult{status: "insufficient", leaveMin: -1, returnMin: -1}
	}

	bestStatus := ""
	bestDur := 0
	bestLeave := -1
	bestReturn := -1

	// 夜间确认在家、06:00 起持续静默并在 >=10:00 后重返局域网（仅限今日且未被睡眠醒来槽钳位，避免历史日无 wakeSlot 时把睡懒觉误判为外出）
	if isToday && effectiveWakeSlot == 0 && firstPresent >= awayAtHomeMinHour*4 {
		if leaveMin, hasTodayBit, confirmed := findOvernightPresence(); confirmed {
			returnMin := snapReturnMin(firstPresent)
			if hasTodayBit && leaveMin >= 0 {
				if dur := returnMin - leaveMin; dur >= awayMinGapMinutes {
					bestStatus = "returned"
					bestDur = dur
					bestLeave = leaveMin
					bestReturn = returnMin
				}
			} else {
				bestStatus = "returned"
				bestDur = 1 // 仅作保底，若日间另有明确 >=120m 完整离返行程则由后者胜出
				bestLeave = -1
				bestReturn = returnMin
			}
		}
	}

	q := firstPresent
	for q <= endSlot {
		if mask[q] {
			q++
			continue
		}
		s := q
		for q <= endSlot && !mask[q] {
			q++
		}
		e := q

		if s > awayMaxLeaveSlot {
			continue
		}

		// Case 1: 已回家（右闭）
		if e <= endSlot {
			leaveMin := snapLeaveMin(s)
			returnMin := snapReturnMin(e)
			dur := returnMin - leaveMin
			if dur >= awayMinGapMinutes && dur > bestDur {
				bestStatus = "returned"
				bestDur = dur
				bestLeave = leaveMin
				bestReturn = returnMin
			}
			continue
		}

		// Case 2: 当前外出中（仅限今天且当前无活跃连接）
		if isToday && !hasLiveNow {
			leaveMin := snapLeaveMin(s)
			dur := nowMin - leaveMin
			if dur >= awayMinGapMinutes && dur > bestDur {
				bestStatus = "away"
				bestDur = dur
				bestLeave = leaveMin
				bestReturn = -1
			}
		}
	}

	if bestStatus != "" {
		var hrs float64
		if bestLeave >= 0 {
			hrs = math.Round((float64(bestDur)/60.0)*10) / 10
		}
		return awayDayResult{
			status:    bestStatus,
			leaveMin:  bestLeave,
			returnMin: bestReturn,
			awayHours: hrs,
		}
	}
	if !isToday || now.Hour() >= awayAtHomeMinHour {
		return awayDayResult{status: "at_home", leaveMin: -1, returnMin: -1}
	}
	return awayDayResult{status: "insufficient", leaveMin: -1, returnMin: -1}
}

type deviceAwaySummary struct {
	leaveHomeTime  string
	returnHomeTime string
	awayStatus     string
	awayHours      float64
	awaySampleDays int
}

func formatAwayClock(minOfDay int) string {
	if minOfDay < 0 {
		return ""
	}
	return clockHHMM[min(profileDayMinutes-1, minOfDay)]
}

func computeDeviceAwayProfile(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	digest *deviceHistDigest,
	sleepRes deviceSleepSummary,
	ip, mac string,
) deviceAwaySummary {
	if isAwayNotApplicable(rep, digest) {
		return deviceAwaySummary{awayStatus: "not_applicable"}
	}
	if env == nil {
		return deviceAwaySummary{awayStatus: "insufficient"}
	}
	cl := env.identityPlan.clusterForIP(ip)
	live := buildLiveTodayPresence(devProf, env)
	hasLiveNow := hasActiveLiveTraffic(rep.LiveNow)
	wakeSlots := sleepRes.wakeSlots
	drYest := resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac)
	todayOvernight := overnightHintForToday(sleepRes, drYest)

	if rep.Range == ProfileRangeYesterday {
		if drYest == nil {
			return deviceAwaySummary{awayStatus: "insufficient"}
		}
		res := evaluateAwayDay(drYest, false, env.now, wakeSlots[env.yesterdayStr], nil, false, awayOvernightHint{})
		out := deviceAwaySummary{awayStatus: res.status}
		if res.status == "returned" {
			out.leaveHomeTime = formatAwayClock(res.leaveMin)
			out.returnHomeTime = formatAwayClock(res.returnMin)
			out.awayHours = res.awayHours
		}
		return out
	}

	if !rep.Range.isMultiDay() {
		drToday := resolveRollupForDate(env, cl, env.todayStr, ip, mac)
		res := evaluateAwayDay(drToday, true, env.now, wakeSlots[env.todayStr], &live, hasLiveNow, todayOvernight)
		out := deviceAwaySummary{awayStatus: res.status}
		switch res.status {
		case "returned":
			out.leaveHomeTime = formatAwayClock(res.leaveMin)
			out.returnHomeTime = formatAwayClock(res.returnMin)
			out.awayHours = res.awayHours
		case "away":
			out.leaveHomeTime = formatAwayClock(res.leaveMin)
			out.awayHours = res.awayHours
		}
		return out
	}

	// 多日模式（7d / 14d）：汇总已完成的过往日与今日已返家外出记录；若无已完成外出且今日正在外出，直出今日外出状态
	var trips []awayDayResult
	var todayAway *awayDayResult
	var todayReturnOnly *awayDayResult
	activeDays := 0
	span := rep.Range.multiDaySpan()
	for offset := span - 1; offset >= 0; offset-- {
		dateStr := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		isToday := offset == 0
		dr := resolveRollupForDate(env, cl, dateStr, ip, mac)
		if dr == nil && (!isToday || (!live.hasAny && !todayOvernight.hasBedtime)) {
			continue
		}
		var livePtr *liveTodayPresence
		var hint awayOvernightHint
		if isToday {
			livePtr = &live
			hint = todayOvernight
		}
		res := evaluateAwayDay(dr, isToday, env.now, wakeSlots[dateStr], livePtr, hasLiveNow, hint)
		if res.status == "returned" {
			if res.leaveMin >= 0 && res.returnMin >= 0 {
				trips = append(trips, res)
			} else if isToday {
				cp := res
				todayReturnOnly = &cp
			}
			activeDays++
		} else if isToday && res.status == "away" {
			cp := res
			todayAway = &cp
		} else if res.status == "at_home" {
			activeDays++
		}
	}
	if len(trips) > 0 {
		leaves := make([]int, len(trips))
		returns := make([]int, len(trips))
		sumHours := 0.0
		for i, tr := range trips {
			leaves[i] = tr.leaveMin
			returns[i] = tr.returnMin
			sumHours += tr.awayHours
		}
		medLeave := min(profileDayMinutes-1, max(0, medianSignedInt(leaves)))
		medReturn := min(profileDayMinutes-1, max(0, medianSignedInt(returns)))
		return deviceAwaySummary{
			awayStatus:     "returned",
			leaveHomeTime:  clockHHMM[medLeave],
			returnHomeTime: clockHHMM[medReturn],
			awayHours:      math.Round((sumHours/float64(len(trips)))*10) / 10,
			awaySampleDays: len(trips),
		}
	}
	if todayAway != nil {
		return deviceAwaySummary{
			awayStatus:    "away",
			leaveHomeTime: formatAwayClock(todayAway.leaveMin),
			awayHours:     todayAway.awayHours,
		}
	}
	if todayReturnOnly != nil {
		return deviceAwaySummary{
			awayStatus:     "returned",
			returnHomeTime: formatAwayClock(todayReturnOnly.returnMin),
		}
	}
	if activeDays > 0 {
		return deviceAwaySummary{awayStatus: "at_home"}
	}
	return deviceAwaySummary{awayStatus: "insufficient"}
}
