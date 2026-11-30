// 文件职责：提供字级硬件位图扫描、单次扫描会话/转移统计、设备流预分桶与轻量风险缓存及画像快照记忆化加速引擎。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/config"
)

var (
	clockHHMM       [profileDayMinutes]string
	twoDigitStr     [60]string
	dayPeriodLabels = [4]string{"凌晨 00-06", "上午 06-12", "下午 12-18", "晚间 18-24"}
)

func init() {
	for m := range profileDayMinutes {
		clockHHMM[m] = fmt.Sprintf("%02d:%02d", m/60, m%60)
	}
	for s := range 60 {
		twoDigitStr[s] = fmt.Sprintf("%02d", s)
	}
}

func formatClockHMSFast(unixSec int64, tzOffMin int, useFastTZ bool, loc *time.Location) string {
	if useFastTZ {
		secOfDay := ((int((unixSec + int64(tzOffMin)*60) % 86400)) + 86400) % 86400
		return clockHHMM[secOfDay/60] + ":" + twoDigitStr[secOfDay%60]
	}
	return time.Unix(unixSec, 0).In(loc).Format("15:04:05")
}

type profileCacheStamp struct {
	stateSeq     uint64
	catalogVer   uint64
	engineFp     string
	cfgProfileFp string
	leaseFp      string
	arpFp        string
	curMin       int64
	liveWindow   bool
	lastPollNano int64
}

type profileCacheKey struct {
	ip  string
	rng DeviceProfileRange
}

type indexedProfileFlow struct {
	entry       *persistedFlowEntry
	normIP      string
	mac         string
	targetLower string
	blocked     bool
	threat      ThreatLevel
	pcdnKind    string
	secScore    int
	privScore   int
	riskScore   int
}

type profileFlowIndex struct {
	statePtr     *persistedAuditState
	stateSeq     uint64
	leaseFp      string
	arpFp        string
	engineFp     string
	cfgProfileFp string
	totalFlows   int
	ipFlowCounts map[string]int
	byIP         map[string][]*indexedProfileFlow
	byMAC        map[string][]*indexedProfileFlow
}

type deviceHistDigest struct {
	pastDaysCount   int
	baselineAvgMins int
	pastVectorsCnt  int
	regularityScore int
	weekdayAvg      int
	weekendAvg      int
	weekendShiftPct float64
	pastNightTotal  int
	todayRollup     *dailyDeviceRollup
	historicalApps  map[string]bool
	histFg          int
	histDaysWithFg  int
	histApps        []histAppAgg
}

type profileHistDigest struct {
	histPtr     *persistedProfileHistory
	stateSeq    uint64
	todayStr    string
	dayWeekdays map[string]time.Weekday
	byKey       map[string]*deviceHistDigest
	byIP        map[string]*deviceHistDigest
}

type profileBuildEnv struct {
	cfg                 *config.Config
	state               *persistedAuditState
	devDir              map[string]lanDeviceInfo
	hist                *persistedProfileHistory
	histBytes           int
	histDigest          *profileHistDigest
	identityPlan        *identityResolutionPlan
	engine              *NonlinearEngine
	store               *AppCatalogStore
	catalogSnap         *compiledAppCatalog
	selfIPs             map[string]bool
	flowIdx             *profileFlowIndex
	now                 time.Time
	loc                 *time.Location
	curMin              int64
	todayStartMin       int64
	curLocalHour        int64
	todayStartLocalHour int64
	tzOffMin            int
	useFastTZ           bool
	isLiveWindow        bool
	todayStr            string
	generatedAt         string
	stamp               profileCacheStamp
}

func (env *profileBuildEnv) lookupDeviceHistDigest(ip, mac string) *deviceHistDigest {
	if env == nil || env.histDigest == nil {
		return nil
	}
	if cl := env.identityPlan.clusterForIP(ip); cl != nil {
		if d := env.lookupClusterHistDigest(cl); d != nil {
			return d
		}
	}
	if mac != "" {
		if d := env.histDigest.byKey["mac:"+strings.ToLower(strings.TrimSpace(mac))]; d != nil {
			return d
		}
	}
	if ip != "" {
		if d := env.histDigest.byIP[ip]; d != nil {
			return d
		}
		if d := env.histDigest.byKey[ip]; d != nil {
			return d
		}
	}
	return nil
}

// behavioralWindowScratch 保存单次位图扫描产出的零分配栈状态，供注意力/Markov 习惯转移计算直接消费。
type behavioralWindowScratch struct {
	windowStartMin int64
	windowLen      int
	appNames       []string
	minCount       [profileDayMinutes]uint8
	firstApp       [profileDayMinutes]uint8
	hasData        bool
}

func localMinOfDayFast(m int64, tzOffMin int, useFastTZ bool, loc *time.Location) int {
	if useFastTZ {
		return ((int((m + int64(tzOffMin)) % profileDayMinutes)) + profileDayMinutes) % profileDayMinutes
	}
	t := time.Unix(m*60, 0).In(loc)
	return t.Hour()*60 + t.Minute()
}

func setBitSlot(b *[profileBitsetWords]uint64, m int64) {
	w, mask := bitSlot(m)
	b[w] |= mask
}

func popcountBitset(b *[profileBitsetWords]uint64) int {
	n := 0
	for i := range profileBitsetWords {
		n += bits.OnesCount64(b[i])
	}
	return n
}

func forEachSetSlotSegment(b *[profileBitsetWords]uint64, loSlot, hiSlot int, baseMin int64, fn func(m int64)) {
	loWord, loBit := loSlot/64, uint(loSlot%64)
	hiWord, hiBit := hiSlot/64, uint(hiSlot%64)
	for w := loWord; w <= hiWord; w++ {
		word := b[w]
		if word == 0 {
			continue
		}
		if w == loWord && loBit > 0 {
			word &^= (uint64(1) << loBit) - 1
		}
		if w == hiWord && hiBit < 63 {
			word &= (uint64(1) << (hiBit + 1)) - 1
		}
		for word != 0 {
			tz := bits.TrailingZeros64(word)
			word &= word - 1
			slot := w*64 + tz
			fn(baseMin + int64(slot-loSlot))
		}
	}
}

func forEachActiveBitInRange(b *[profileBitsetWords]uint64, startMin, endMin int64, fn func(m int64)) {
	if endMin < startMin {
		return
	}
	if startMin < 0 {
		startMin = 0
	}
	if endMin-startMin >= profileDayMinutes {
		startMin = endMin - (profileDayMinutes - 1)
	}
	startSlot := int(((startMin % profileDayMinutes) + profileDayMinutes) % profileDayMinutes)
	endSlot := int(((endMin % profileDayMinutes) + profileDayMinutes) % profileDayMinutes)
	if startSlot <= endSlot {
		forEachSetSlotSegment(b, startSlot, endSlot, startMin, fn)
		return
	}
	forEachSetSlotSegment(b, startSlot, profileDayMinutes-1, startMin, fn)
	forEachSetSlotSegment(b, 0, endSlot, startMin+int64(profileDayMinutes-startSlot), fn)
}

func countSetSlotsSegment(b *[profileBitsetWords]uint64, loSlot, hiSlot int) int {
	loWord, loBit := loSlot/64, uint(loSlot%64)
	hiWord, hiBit := hiSlot/64, uint(hiSlot%64)
	total := 0
	for w := loWord; w <= hiWord; w++ {
		word := b[w]
		if word == 0 {
			continue
		}
		if w == loWord && loBit > 0 {
			word &^= (uint64(1) << loBit) - 1
		}
		if w == hiWord && hiBit < 63 {
			word &= (uint64(1) << (hiBit + 1)) - 1
		}
		total += bits.OnesCount64(word)
	}
	return total
}

func countActiveBitsInRange(app *persistedAppBitset, windowStartMin, curMin int64) int {
	if app == nil || app.EpochMinute == 0 {
		return 0
	}
	startMin := max(int64(0), windowStartMin)
	endMin := min(curMin, app.EpochMinute)
	if endMin < startMin {
		return 0
	}
	if endMin-startMin >= profileDayMinutes {
		startMin = endMin - (profileDayMinutes - 1)
	}
	startSlot := int(((startMin % profileDayMinutes) + profileDayMinutes) % profileDayMinutes)
	endSlot := int(((endMin % profileDayMinutes) + profileDayMinutes) % profileDayMinutes)
	if startSlot <= endSlot {
		return countSetSlotsSegment(&app.Bits, startSlot, endSlot)
	}
	return countSetSlotsSegment(&app.Bits, startSlot, profileDayMinutes-1) + countSetSlotsSegment(&app.Bits, 0, endSlot)
}

func populateHourlyFgFromBitset(hourly []DeviceHourStat, union *[profileBitsetWords]uint64, startMin, endMin int64, tzOffMin int, useFastTZ bool, loc *time.Location) {
	forEachActiveBitInRange(union, startMin, endMin, func(m int64) {
		h := localMinOfDayFast(m, tzOffMin, useFastTZ, loc) / 60
		if hourly[h].ForegroundMinutes < 60 {
			hourly[h].ForegroundMinutes++
		}
	})
}

func compute24hRollingHourVector(devProf *persistedDeviceProfile, windowStartMin, curMin int64, tzOffMin int, useFastTZ bool, loc *time.Location) [24]int {
	var vec [24]int
	if devProf == nil {
		return vec
	}
	var union [profileBitsetWords]uint64
	hasAny := false
	for _, app := range devProf.Apps {
		if app == nil || app.IsInfra || app.EpochMinute == 0 {
			continue
		}
		endMin := min(curMin, app.EpochMinute)
		if endMin < windowStartMin {
			continue
		}
		forEachActiveBitInRange(&app.Bits, windowStartMin, endMin, func(m int64) {
			setBitSlot(&union, m)
			hasAny = true
		})
	}
	if !hasAny {
		return vec
	}
	forEachActiveBitInRange(&union, windowStartMin, curMin, func(m int64) {
		h := localMinOfDayFast(m, tzOffMin, useFastTZ, loc) / 60
		if vec[h] < 60 {
			vec[h]++
		}
	})
	return vec
}

type appScanResult struct {
	fgMins      int
	sessions    int
	avgSess     int
	longest     int
	peakPeriod  string
	todayLabels []string
}

const maxSessionsTimelineBlocks = 360

type todayWindowBounds struct {
	has        bool
	firstMin   int
	firstApp   string
	lastEndMin int64
	lastEndMod int
	lastApp    string
}

func (b *todayWindowBounds) record(sMod, eMod int, eMin int64, appName string) {
	if b == nil {
		return
	}
	if !b.has || sMod < b.firstMin || (sMod == b.firstMin && appName < b.firstApp) {
		b.firstMin = sMod
		b.firstApp = appName
	}
	if !b.has || eMin > b.lastEndMin || (eMin == b.lastEndMin && appName > b.lastApp) {
		b.lastEndMin = eMin
		b.lastEndMod = eMod
		b.lastApp = appName
	}
	b.has = true
}

func trimSessionsTimeline(blocks []DeviceSessionBlock) []DeviceSessionBlock {
	if len(blocks) == 0 {
		return nil
	}
	slices.SortFunc(blocks, func(a, b DeviceSessionBlock) int {
		return cmp.Or(cmp.Compare(a.StartMin, b.StartMin), cmp.Compare(b.DurationMin, a.DurationMin), cmp.Compare(a.AppName, b.AppName))
	})
	if len(blocks) > maxSessionsTimelineBlocks {
		return blocks[len(blocks)-maxSessionsTimelineBlocks:]
	}
	return blocks
}

// scanAppWindowSinglePass 在单次字级位图遍历中同时计算窗口统计、前景并集、今日会话块与 Markov 转移栈状态。
func scanAppWindowSinglePass(
	app *persistedAppBitset,
	windowStartMin, todayStartMin, curMin int64,
	tzOffMin int,
	useFastTZ bool,
	loc *time.Location,
	winUnion *[profileBitsetWords]uint64,
	todayUnion *[profileBitsetWords]uint64,
	scratch *behavioralWindowScratch,
	appIdx uint8,
	needTodayBlocks bool,
	needSessionLabels bool,
	outBlocks *[]DeviceSessionBlock,
	bounds *todayWindowBounds,
) appScanResult {
	var res appScanResult
	if app == nil || app.EpochMinute == 0 {
		return res
	}
	startMin := max(int64(0), windowStartMin)
	endMin := min(curMin, app.EpochMinute)
	if endMin < startMin {
		return res
	}

	var periodCounts [4]int
	var winSessStart, winPrev int64
	winActiveInSess := 0

	var todaySessStart, todayPrev int64
	todayActive := 0
	hasTodaySess := false
	catLabel := ""
	if needTodayBlocks {
		catLabel = CategoryDisplayLabel(app.Category)
	}

	emitToday := func(sMin, eMin int64, activeCount int) {
		sMod := localMinOfDayFast(sMin, tzOffMin, useFastTZ, loc)
		eMod := localMinOfDayFast(eMin+1, tzOffMin, useFastTZ, loc)
		dur := max(activeCount, int(eMin-sMin+1))
		bounds.record(sMod, eMod, eMin, app.AppName)
		if needTodayBlocks && outBlocks != nil {
			*outBlocks = append(*outBlocks, DeviceSessionBlock{
				AppName:       app.AppName,
				Category:      app.Category,
				CategoryLabel: catLabel,
				StartMin:      sMod,
				EndMin:        sMod + dur,
				StartLabel:    clockHHMM[sMod],
				EndLabel:      clockHHMM[eMod],
				DurationMin:   dur,
				Hour:          sMod / 60,
			})
		}
		if needSessionLabels && len(res.todayLabels) < 16 {
			res.todayLabels = append(res.todayLabels, clockHHMM[sMod]+"–"+clockHHMM[eMod]+" ("+strconv.Itoa(dur)+"m)")
		}
	}

	forEachActiveBitInRange(&app.Bits, startMin, endMin, func(m int64) {
		mod := localMinOfDayFast(m, tzOffMin, useFastTZ, loc)
		periodCounts[(mod/60)/6]++
		if res.fgMins == 0 {
			winSessStart, winPrev, res.sessions, winActiveInSess, res.longest = m, m, 1, 1, 1
		} else {
			if m-winPrev <= sessionMergeGapMinutes {
				winActiveInSess++
				res.longest = max(res.longest, winActiveInSess, min(int(m-winSessStart+1), winActiveInSess+sessionMergeGapMinutes))
			} else {
				res.sessions++
				winSessStart, winActiveInSess = m, 1
			}
			winPrev = m
		}
		res.fgMins++

		if !app.IsInfra {
			if winUnion != nil {
				setBitSlot(winUnion, m)
			}
			if scratch != nil {
				if off := int(m - scratch.windowStartMin); off >= 0 && off < profileDayMinutes {
					if scratch.minCount[off] == 0 {
						scratch.firstApp[off] = appIdx
					}
					if scratch.minCount[off] < 255 {
						scratch.minCount[off]++
					}
					scratch.hasData = true
				}
			}
			if m >= todayStartMin {
				if todayUnion != nil {
					setBitSlot(todayUnion, m)
				}
				if needTodayBlocks || needSessionLabels || bounds != nil {
					if !hasTodaySess {
						todaySessStart, todayPrev, todayActive, hasTodaySess = m, m, 1, true
					} else if m-todayPrev <= sessionMergeGapMinutes {
						todayActive++
						todayPrev = m
					} else {
						emitToday(todaySessStart, todayPrev, todayActive)
						todaySessStart, todayPrev, todayActive = m, m, 1
					}
				}
			}
		}
	})

	if hasTodaySess {
		emitToday(todaySessStart, todayPrev, todayActive)
	}
	if res.fgMins > 0 {
		bestIdx := 0
		for i := 1; i < 4; i++ {
			if periodCounts[i] > periodCounts[bestIdx] {
				bestIdx = i
			}
		}
		res.avgSess = max(1, int(math.Round(float64(res.fgMins)/float64(res.sessions))))
		res.peakPeriod = dayPeriodLabels[bestIdx]
	}
	return res
}

func extractTodaySessionBlocksOnly(app *persistedAppBitset, todayStartMin, curMin int64, tzOffMin int, useFastTZ bool, loc *time.Location, bounds *todayWindowBounds, needBlocks bool) []DeviceSessionBlock {
	if app == nil || app.EpochMinute == 0 || app.IsInfra {
		return nil
	}
	startMin := max(int64(0), todayStartMin)
	endMin := min(curMin, app.EpochMinute)
	if endMin < startMin {
		return nil
	}
	var blocks []DeviceSessionBlock
	var sStart, prev int64
	active := 0
	has := false
	catLabel := ""
	if needBlocks {
		catLabel = CategoryDisplayLabel(app.Category)
	}
	emit := func(sMin, eMin int64, activeCount int) {
		sMod := localMinOfDayFast(sMin, tzOffMin, useFastTZ, loc)
		eMod := localMinOfDayFast(eMin+1, tzOffMin, useFastTZ, loc)
		bounds.record(sMod, eMod, eMin, app.AppName)
		if !needBlocks {
			return
		}
		dur := max(activeCount, int(eMin-sMin+1))
		blocks = append(blocks, DeviceSessionBlock{
			AppName:       app.AppName,
			Category:      app.Category,
			CategoryLabel: catLabel,
			StartMin:      sMod,
			EndMin:        sMod + dur,
			StartLabel:    clockHHMM[sMod],
			EndLabel:      clockHHMM[eMod],
			DurationMin:   dur,
			Hour:          sMod / 60,
		})
	}
	forEachActiveBitInRange(&app.Bits, startMin, endMin, func(m int64) {
		if !has {
			sStart, prev, active, has = m, m, 1, true
		} else if m-prev <= sessionMergeGapMinutes {
			active++
			prev = m
		} else {
			emit(sStart, prev, active)
			sStart, prev, active = m, m, 1
		}
	})
	if has {
		emit(sStart, prev, active)
	}
	return blocks
}

func profileCfgFingerprint(cfg *config.Config) string {
	if cfg == nil {
		return "nil"
	}
	if cfg.HomeDomain.Suffix == "" && len(cfg.HomeDomain.Devices) == 0 && len(cfg.Audit.DirectDevices) == 0 && cfg.Audit.ProfileMerge.IsEmpty() {
		return "#"
	}
	var b strings.Builder
	b.WriteString(cfg.HomeDomain.Suffix)
	for _, d := range cfg.HomeDomain.Devices {
		b.WriteByte('|')
		b.WriteString(d.Alias)
		b.WriteByte(':')
		b.WriteString(d.DisplayName)
		b.WriteByte(':')
		b.WriteString(d.IP)
		b.WriteByte(':')
		b.WriteString(d.MAC)
	}
	b.WriteByte('#')
	for _, ip := range cfg.Audit.DirectDevices {
		b.WriteByte(',')
		b.WriteString(ip)
	}
	if !cfg.Audit.ProfileMerge.IsEmpty() {
		fmt.Fprintf(&b, "|pm=%v:%d:%v:%d", cfg.Audit.ProfileMerge.IsEnabled(), cfg.Audit.ProfileMerge.EffectiveAutoThreshold(), cfg.Audit.ProfileMerge.IsPolicyFollowEnabled(), cfg.Audit.ProfileMerge.EffectivePolicyThreshold())
	}
	return b.String()
}

func (c *Collector) ensureHistDigestLocked(hist *persistedProfileHistory, todayStr string, loc *time.Location) *profileHistDigest {
	if hist == nil || len(hist.Days) == 0 {
		return nil
	}
	if d := c.cachedHistDigest; d != nil && d.histPtr == hist && d.stateSeq == c.profileSeq && d.todayStr == todayStr {
		return d
	}
	dayWeekdays := make(map[string]time.Weekday, len(hist.Days))
	for dStr := range hist.Days {
		if parsedDay, err := time.ParseInLocation("2006-01-02", dStr, loc); err == nil {
			dayWeekdays[dStr] = parsedDay.Weekday()
		}
	}

	type rawDevAccum struct {
		digest      deviceHistDigest
		pastSumMins int
		wdMins      int
		wdCnt       int
		weMins      int
		weCnt       int
		vectors     [][24]int
		appMap      map[string]*histAppAgg
		ips         []string
	}
	accums := make(map[string]*rawDevAccum, 32)
	for dStr, snap := range hist.Days {
		if snap == nil {
			continue
		}
		wd, hasWD := dayWeekdays[dStr]
		isWeekend := hasWD && (wd == time.Saturday || wd == time.Sunday)
		for k, dr := range snap.Devices {
			if dr == nil {
				continue
			}
			devKey := profileDeviceKey(dr.DeviceIP, dr.DeviceMAC)
			if devKey == "" {
				devKey = k
			}
			acc := accums[devKey]
			if acc == nil {
				acc = &rawDevAccum{}
				accums[devKey] = acc
			}
			if dr.DeviceIP != "" {
				acc.ips = append(acc.ips, dr.DeviceIP)
			}
			for _, aip := range dr.AssociatedIPs {
				if aip != "" {
					acc.ips = append(acc.ips, aip)
				}
			}
			if dStr == todayStr {
				acc.digest.todayRollup = dr
				continue
			}
			if dr.FgMins > 0 {
				acc.pastSumMins += dr.FgMins
				acc.digest.pastDaysCount++
				acc.digest.histFg += dr.FgMins
				acc.digest.histDaysWithFg++
			}
			if hasWD {
				if isWeekend {
					acc.weMins += dr.FgMins
					acc.weCnt++
				} else {
					acc.wdMins += dr.FgMins
					acc.wdCnt++
				}
			}
			var vec [24]int
			for h := range 24 {
				vec[h] = int(dr.HourlyActiveMins[h])
				if h >= 1 && h <= 5 {
					acc.digest.pastNightTotal += vec[h]
				}
			}
			acc.vectors = append(acc.vectors, vec)
			for appName, appRoll := range dr.Apps {
				if appRoll == nil {
					continue
				}
				if appRoll.FgMins > 0 || appRoll.UploadBytes+appRoll.DownloadBytes > 0 {
					if acc.digest.historicalApps == nil {
						acc.digest.historicalApps = make(map[string]bool, len(dr.Apps))
					}
					acc.digest.historicalApps[appName] = true
					if !appRoll.IsInfra && appRoll.AppName != "" && appRoll.AppName != defaultUnclassifiedWebsiteApp {
						if acc.appMap == nil {
							acc.appMap = make(map[string]*histAppAgg, len(dr.Apps))
						}
						ha := acc.appMap[appRoll.AppName]
						if ha == nil {
							ha = &histAppAgg{appName: appRoll.AppName, category: appRoll.Category}
							acc.appMap[appRoll.AppName] = ha
						}
						ha.fgMins += appRoll.FgMins
						ha.bytes += appRoll.UploadBytes + appRoll.DownloadBytes
						if ha.category == "" {
							ha.category = appRoll.Category
						}
					}
				}
			}
		}
	}

	next := &profileHistDigest{
		histPtr:     hist,
		stateSeq:    c.profileSeq,
		todayStr:    todayStr,
		dayWeekdays: dayWeekdays,
		byKey:       make(map[string]*deviceHistDigest, len(accums)),
		byIP:        make(map[string]*deviceHistDigest, len(accums)),
	}
	for devKey, acc := range accums {
		d := &acc.digest
		if d.pastDaysCount > 0 {
			d.baselineAvgMins = max(1, int(math.Round(float64(acc.pastSumMins)/float64(d.pastDaysCount))))
		}
		d.pastVectorsCnt = len(acc.vectors)
		if len(acc.vectors) >= 2 {
			var simSum float64
			var pairs int
			for i := 0; i < len(acc.vectors); i++ {
				for j := i + 1; j < len(acc.vectors); j++ {
					simSum += cosineSim24(acc.vectors[i], acc.vectors[j])
					pairs++
				}
			}
			if pairs > 0 {
				d.regularityScore = int(math.Round(max(20.0, min(98.0, (simSum/float64(pairs))*100))))
			}
		}
		if acc.wdCnt > 0 {
			d.weekdayAvg = acc.wdMins / acc.wdCnt
		}
		if acc.weCnt > 0 {
			d.weekendAvg = acc.weMins / acc.weCnt
		}
		if d.weekdayAvg > 0 && acc.weCnt > 0 {
			d.weekendShiftPct = math.Round((float64(d.weekendAvg-d.weekdayAvg)/float64(d.weekdayAvg))*1000) / 10
		}
		if len(acc.appMap) > 0 {
			d.histApps = make([]histAppAgg, 0, len(acc.appMap))
			for _, ha := range acc.appMap {
				d.histApps = append(d.histApps, *ha)
			}
		}
		next.byKey[devKey] = d
		for _, ip := range acc.ips {
			if _, exists := next.byIP[ip]; !exists {
				next.byIP[ip] = d
			}
		}
	}
	c.cachedHistDigest = next
	return next
}

func (c *Collector) ensureProfileFlowIndexLocked(
	cfg *config.Config,
	state *persistedAuditState,
	devDir map[string]lanDeviceInfo,
	selfIPs map[string]bool,
	engine *NonlinearEngine,
	engineFp, cfgProfileFp string,
) *profileFlowIndex {
	idx := c.cachedFlowIndex
	if idx != nil &&
		idx.statePtr == state &&
		idx.stateSeq == c.profileSeq &&
		idx.leaseFp == c.cachedLeaseFp &&
		idx.arpFp == c.cachedArpFp &&
		idx.engineFp == engineFp &&
		idx.cfgProfileFp == cfgProfileFp {
		return idx
	}
	nFlows := 0
	if state != nil {
		nFlows = len(state.Flows)
	}
	next := &profileFlowIndex{
		statePtr:     state,
		stateSeq:     c.profileSeq,
		leaseFp:      c.cachedLeaseFp,
		arpFp:        c.cachedArpFp,
		engineFp:     engineFp,
		cfgProfileFp: cfgProfileFp,
		totalFlows:   nFlows,
		ipFlowCounts: make(map[string]int, 32),
		byIP:         make(map[string][]*indexedProfileFlow, 32),
		byMAC:        make(map[string][]*indexedProfileFlow, 32),
	}
	if state != nil && nFlows > 0 {
		normIPMemo := make(map[string]string, 32)
		devNameRoleMemo := make(map[string]string, 32)
		for _, entry := range state.Flows {
			if entry == nil {
				continue
			}
			next.ipFlowCounts[entry.DeviceIP]++

			entryIP, ok := normIPMemo[entry.DeviceIP]
			if !ok {
				entryIP = normalizeSourceDeviceIP(entry.DeviceIP, selfIPs, devDir)
				normIPMemo[entry.DeviceIP] = entryIP
			}
			entryMAC := entry.DeviceMAC
			if info, hasInfo := devDir[entryIP]; hasInfo {
				entryMAC = cmp.Or(entryMAC, info.MAC)
			}
			macLow := strings.ToLower(strings.TrimSpace(entryMAC))
			blocked := engine != nil && engine.IsBlocked(entryIP, entry.Target)

			var threat ThreatLevel
			var pcdnKind string
			var secScore, privScore, riskScore int
			if !blocked && engine != nil {
				roleKey := entryIP + "|" + entry.DeviceName + "|" + macLow
				devRole, okRole := devNameRoleMemo[roleKey]
				if !okRole {
					devName, _ := resolveFlowDeviceIdentity(entryIP, entry, devDir)
					devName = FormatFriendlyDeviceName(cfg, entryIP, entryMAC, devName)
					devRole = InferDeviceRole(devName)
					devNameRoleMemo[roleKey] = devRole
				}
				if entry.evalEngineFp == engineFp && entry.evalGen == entry.mutGen && entry.evalDevRole == devRole {
					threat, pcdnKind = entry.cachedThreat, entry.cachedPCDNKind
					secScore, privScore, riskScore = entry.cachedSecScore, entry.cachedPrivScore, entry.cachedRiskScore
				} else {
					rec := FlowRecord{
						Key: entry.Key, DeviceIP: entryIP, DeviceRole: devRole,
						Target: entry.Target, RawHost: entry.RawHost, DestIP: entry.DestIP,
						DestPort: entry.DestPort, IsDirectIP: entry.IsDirectIP, Network: entry.Network,
						Outbound: entry.Outbound, UploadBytes: entry.UploadBytes, DownloadBytes: entry.DownloadBytes,
						ConnCount: entry.ConnCount, ActiveSpanSec: max(int64(60), entry.LastSeenUnix-entry.FirstSeenUnix),
						NightHits: entry.NightHits, IntervalCV: computeIntervalCV(entry.ArrivalsUnix),
					}
					engine.EvaluateFlowFast(&rec)
					threat, pcdnKind = rec.Threat, rec.PCDNKind
					secScore, privScore, riskScore = rec.SecurityScore, rec.PrivacyScore, rec.RiskScore
					entry.evalEngineFp, entry.evalGen, entry.evalDevRole = engineFp, entry.mutGen, devRole
					entry.cachedThreat, entry.cachedPCDNKind = threat, pcdnKind
					entry.cachedSecScore, entry.cachedPrivScore, entry.cachedRiskScore = secScore, privScore, riskScore
				}
			}

			item := &indexedProfileFlow{
				entry:       entry,
				normIP:      entryIP,
				mac:         macLow,
				targetLower: strings.ToLower(strings.TrimSpace(entry.Target)),
				blocked:     blocked,
				threat:      threat,
				pcdnKind:    pcdnKind,
				secScore:    secScore,
				privScore:   privScore,
				riskScore:   riskScore,
			}
			next.byIP[entryIP] = append(next.byIP[entryIP], item)
			if macLow != "" {
				next.byMAC[macLow] = append(next.byMAC[macLow], item)
			}
		}
	}
	c.cachedFlowIndex = next
	return next
}

func (c *Collector) prepareProfileBuildEnvLocked(cfg *config.Config, now time.Time) *profileBuildEnv {
	if cfg == nil {
		cfg = c.cfg
	}
	monoNow := time.Now()
	var state *persistedAuditState
	var devDir map[string]lanDeviceInfo
	var hist *persistedProfileHistory
	if c.cachedState != nil && c.cachedMergedLANDevs != nil &&
		(c.cachedHistory != nil || c.profileHistoryPath == "") &&
		!c.lastProfileEnvStatMono.IsZero() && monoNow.Sub(c.lastProfileEnvStatMono) < 250*time.Millisecond {
		state = c.cachedState
		if c.earliestFlowExpiryUnix > 0 && now.Unix()-c.earliestFlowExpiryUnix > flowIdleTTLSeconds {
			if purgeExpiredFlows(state.Flows, now.Unix()) {
				c.stateDirty = true
				c.profileSeq++
			}
			c.earliestFlowExpiryUnix = computeEarliestFlowExpiry(state.Flows)
		}
		devDir = c.cachedMergedLANDevs
		hist = c.cachedHistory
		if hist != nil && pruneExpiredProfileDays(hist, now) {
			c.historyDirty = true
			c.profileSeq++
		}
	} else {
		state = c.loadStateLocked(now.Unix())
		devDir = c.resolveLANDevicesLocked()
		hist = c.loadProfileHistoryLocked(now)
		c.lastProfileEnvStatMono = monoNow
	}
	store := c.effectiveCatalogStoreLocked()
	catalogVer := store.Version()
	catalogSnap := store.snap.Load()

	// 确保 engine 针对本次传入的 cfg 解析，保持与调用方配置一致
	prevCfg := c.cfg
	if cfg != nil && cfg != c.cfg {
		c.cfg = cfg
	}
	engine := c.resolveEngineLocked()
	engineFp := c.cachedEngineFp
	if prevCfg != c.cfg && prevCfg != nil {
		c.cfg = prevCfg
	}
	cfgProfileFp := profileCfgFingerprint(cfg)

	selfIPs := c.cachedSelfIPs
	if len(selfIPs) == 0 {
		selfIPs = map[string]bool{"127.0.0.1": true, "::1": true}
	}
	flowIdx := c.ensureProfileFlowIndexLocked(cfg, state, devDir, selfIPs, engine, engineFp, cfgProfileFp)

	loc := now.Location()
	_, tzOffSec := now.Zone()
	useFastTZ := tzOffSec%60 == 0
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	curMin := now.Unix() / 60
	isLiveWindow := !c.lastPollAt.IsZero() && now.Sub(c.lastPollAt) >= 0 && now.Sub(c.lastPollAt) <= 90*time.Second
	todayStr := now.Format("2006-01-02")
	histDigest := c.ensureHistDigestLocked(hist, todayStr, loc)

	stamp := profileCacheStamp{
		stateSeq:     c.profileSeq,
		catalogVer:   catalogVer,
		engineFp:     engineFp,
		cfgProfileFp: cfgProfileFp,
		leaseFp:      c.cachedLeaseFp,
		arpFp:        c.cachedArpFp,
		curMin:       curMin,
		liveWindow:   isLiveWindow,
		lastPollNano: c.lastPollAt.UnixNano(),
	}
	if c.profileCacheStamp != stamp {
		c.profileCacheStamp = stamp
		c.cachedIdentityPlan = nil
		if len(c.profileReportCache) > 0 {
			clear(c.profileReportCache)
		}
		if len(c.houseOverviewCache) > 0 {
			clear(c.houseOverviewCache)
		}
	}

	env := &profileBuildEnv{
		cfg:                 cfg,
		state:               state,
		devDir:              devDir,
		hist:                hist,
		histBytes:           c.cachedHistoryBytes,
		histDigest:          histDigest,
		engine:              engine,
		store:               store,
		catalogSnap:         catalogSnap,
		selfIPs:             selfIPs,
		flowIdx:             flowIdx,
		now:                 now,
		loc:                 loc,
		curMin:              curMin,
		todayStartMin:       todayStart.Unix() / 60,
		curLocalHour:        localHourEpoch(now),
		todayStartLocalHour: localHourEpoch(todayStart),
		tzOffMin:            tzOffSec / 60,
		useFastTZ:           useFastTZ,
		isLiveWindow:        isLiveWindow,
		todayStr:            todayStr,
		generatedAt:         now.Format("2006-01-02 15:04:05"),
		stamp:               stamp,
	}
	env.identityPlan = c.resolveIdentityClustersLocked(env)
	return env
}

func (c *Collector) lookupCachedDeviceProfileLocked(ip string, rng DeviceProfileRange) *DeviceProfileReport {
	if c.profileReportCache == nil {
		return nil
	}
	return c.profileReportCache[profileCacheKey{ip: ip, rng: rng}]
}

func (c *Collector) storeCachedDeviceProfileLocked(ip string, rng DeviceProfileRange, rep *DeviceProfileReport) {
	if rep == nil {
		return
	}
	if c.profileReportCache == nil {
		c.profileReportCache = make(map[profileCacheKey]*DeviceProfileReport, 32)
	}
	if len(c.profileReportCache) >= 128 {
		clear(c.profileReportCache)
	}
	c.profileReportCache[profileCacheKey{ip: ip, rng: rng}] = rep
}
