// 文件职责：实现 1 分钟环形位图前景活跃度追踪、24h 滑动字节桶、双栈 MAC 合并、14 天日汇总滚动清理与词典重分类。
package audit

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"singctl/internal/common/fsx"
)

const (
	profileHistorySchemaVersion   = 1
	profileHistoryFlushInterval   = 20 * time.Minute
	profileHistoryFlushMinDelta   = 5
	defaultUnclassifiedWebsiteApp = "其他网站 / 服务"
	maxTrackedTargetsPerApp       = 16
	maxAssociatedIPsPerDevice     = 6
)

type profileConnDelta struct {
	DeviceIP, DeviceName, DeviceMAC, Target, RawHost, DestIP, Rule, Outbound string
	DeltaUp, DeltaDown                                                       int64
	IsNewConn                                                                bool
	ArrivalCount                                                             int
	IntervalCV                                                               float64
}

func (c *Collector) SetProfileHistoryPathForTest(path string, maxBytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.profileHistoryPath = path
	c.profileHistoryMaxBytesOverride = max(0, maxBytes)
	if maxBytes > 0 {
		c.profileHistoryMaxBytes = maxBytes
	}
	c.cachedHistory, c.cachedHistoryFp, c.cachedHistoryBytes, c.historyDirty, c.archiveStore = nil, "", 0, false, nil
	c.historyDirtyNewMins, c.lastHistorySavedUnix, c.lastHistoryDate = 0, 0, ""
	c.lastProfileEnvStatMono, c.cachedHistDigest = time.Time{}, nil
	c.profileSeq++
}

func (c *Collector) FlushProfileHistory() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cachedHistory != nil || c.historyDirty {
		c.flushProfileHistoryLocked(c.currentTimeLocked())
	}
}

func bitSlot(min int64) (int, uint64) {
	slot := ((min % profileDayMinutes) + profileDayMinutes) % profileDayMinutes
	return int(slot / 64), uint64(1) << (uint(slot) % 64)
}

func hasBit(bits [profileBitsetWords]uint64, min int64) bool {
	w, m := bitSlot(min)
	return (bits[w] & m) != 0
}

func advanceBitsetEpoch(epoch *int64, bits *[profileBitsetWords]uint64, targetMin int64) {
	if *epoch == 0 {
		*epoch = targetMin
		return
	}
	if targetMin <= *epoch {
		return
	}
	if targetMin-*epoch >= profileDayMinutes {
		*bits, *epoch = [profileBitsetWords]uint64{}, targetMin
		return
	}
	for m := *epoch + 1; m <= targetMin; m++ {
		w, mask := bitSlot(m)
		bits[w] &^= mask
	}
	*epoch = targetMin
}

func localHourEpoch(t time.Time) int64 {
	_, off := t.Zone()
	return (t.Unix() + int64(off)) / 3600
}

func advanceHourRing(hourEpoch *int64, curLocalHour int64, clearSlot func(slot int)) {
	if *hourEpoch == 0 {
		*hourEpoch = curLocalHour
		return
	}
	if curLocalHour == *hourEpoch {
		return
	}
	if curLocalHour < *hourEpoch {
		for s := range 24 {
			clearSlot(s)
		}
		*hourEpoch = curLocalHour
		return
	}
	if curLocalHour-*hourEpoch >= 24 {
		for s := range 24 {
			clearSlot(s)
		}
	} else {
		for h := *hourEpoch + 1; h <= curLocalHour; h++ {
			clearSlot(((int(h) % 24) + 24) % 24)
		}
	}
	*hourEpoch = curLocalHour
}

func advanceAppHourBuckets(app *persistedAppBitset, curLocalHour int64) {
	advanceHourRing(&app.HourEpoch, curLocalHour, func(s int) {
		app.HourlyUpBytes[s], app.HourlyDownBytes[s] = 0, 0
		app.HourlyProxyBytes[s], app.HourlyDirectBytes[s] = 0, 0
		app.HourlyBgMins[s] = 0
	})
}

func advanceDeviceHourBuckets(dev *persistedDeviceProfile, targetMin, curLocalHour int64) {
	if dev.EpochMinute == 0 {
		dev.EpochMinute = targetMin
	}
	advanceHourRing(&dev.HourEpoch, curLocalHour, func(s int) {
		dev.HourlyActiveMins[s], dev.HourlyKB[s] = 0, 0
		dev.HourlyProxyBytes[s], dev.HourlyDirectBytes[s] = 0, 0
		dev.HourlyShadowUpBytes[s], dev.HourlyShadowDownBytes[s] = 0, 0
	})
	if targetMin > dev.EpochMinute {
		dev.EpochMinute = targetMin
	}
}

func formatDayPeriod(hour int) string {
	return [4]string{"凌晨 00-06", "上午 06-12", "下午 12-18", "晚间 18-24"}[min(max(0, hour), 23)/6]
}

func evaluateForegroundGate(cat AppCategory, isInfra bool, up, down int64, newConns int, hasNonBeacon bool) bool {
	if isInfra || (!hasNonBeacon && (up+down) < 64*1024) || (newConns == 0 && down < 8*1024) {
		return false
	}
	switch cat {
	case AppCategoryVideo:
		return down >= 120*1024
	case AppCategoryGaming:
		return (up+down) >= 8*1024 && (newConns > 0 || (up > 0 && down > 0))
	case AppCategoryMusic:
		return (up+down) >= 24*1024 && down >= 16*1024
	case AppCategorySocial, AppCategoryAIDev:
		return (up+down) >= 12*1024 && (newConns > 0 || (up > 0 && down > 0))
	default:
		return (up+down) >= 20*1024 && down >= 15*1024
	}
}

func (c *Collector) loadProfileHistoryLocked(now time.Time) *persistedProfileHistory {
	path := c.profileHistoryPath
	var fp string
	var sz int
	if path != "" {
		fp, sz = auditFileFingerprintWithSize(path)
		if c.cachedHistory != nil && c.cachedHistoryFp == fp {
			c.cachedHistoryBytes = sz
			if c.pruneAndArchiveProfileDaysLocked(c.cachedHistory, now) {
				c.historyDirty = true
				c.profileSeq++
			}
			return c.cachedHistory
		}
	}
	hist := &persistedProfileHistory{SchemaVersion: profileHistorySchemaVersion, Days: make(map[string]*dailyProfileSnapshot)}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, hist)
		}
	}
	if hist.Days == nil {
		hist.Days = make(map[string]*dailyProfileSnapshot)
	}
	for d, snap := range hist.Days {
		if snap == nil {
			delete(hist.Days, d)
			continue
		}
		snap.Date = cmp.Or(snap.Date, d)
		if snap.Devices == nil {
			snap.Devices = make(map[string]*dailyDeviceRollup)
		}
	}
	c.pruneAndArchiveProfileDaysLocked(hist, now)
	if path != "" {
		fp, sz = auditFileFingerprintWithSize(path)
	}
	c.cachedHistory, c.cachedHistoryFp, c.cachedHistoryBytes = hist, fp, sz
	c.profileSeq++
	return hist
}

func profileDeviceKey(ip, mac string) string {
	if m := strings.ToLower(strings.TrimSpace(mac)); m != "" {
		return "mac:" + m
	}
	return strings.TrimSpace(ip)
}

func addAssociatedIP(list []string, ip string) []string {
	ip = strings.TrimSpace(ip)
	if ip == "" || slices.Contains(list, ip) {
		return list
	}
	if isIPv4Literal(ip) {
		list = append([]string{ip}, list...)
	} else {
		list = append(list, ip)
	}
	if len(list) > maxAssociatedIPsPerDevice {
		list = list[:maxAssociatedIPsPerDevice]
	}
	return list
}

func pickPreferredDeviceIP(curIP, candIP string) string {
	curIP, candIP = strings.TrimSpace(curIP), strings.TrimSpace(candIP)
	if curIP == "" {
		return candIP
	}
	if candIP != "" && !isIPv4Literal(curIP) && isIPv4Literal(candIP) {
		return candIP
	}
	return curIP
}

func mergeProfileAppBitset(dst, src *persistedAppBitset) {
	if dst == nil || src == nil {
		return
	}
	if src.EpochMinute > dst.EpochMinute {
		dst.EpochMinute = src.EpochMinute
	}
	if src.HourEpoch > dst.HourEpoch {
		dst.HourEpoch = src.HourEpoch
	}
	for i := range profileBitsetWords {
		dst.Bits[i] |= src.Bits[i]
	}
	for h := range 24 {
		dst.HourlyUpBytes[h] += src.HourlyUpBytes[h]
		dst.HourlyDownBytes[h] += src.HourlyDownBytes[h]
		dst.HourlyProxyBytes[h] += src.HourlyProxyBytes[h]
		dst.HourlyDirectBytes[h] += src.HourlyDirectBytes[h]
		dst.HourlyBgMins[h] = uint8(min(255, int(dst.HourlyBgMins[h])+int(src.HourlyBgMins[h])))
	}
	dst.UploadBytes += src.UploadBytes
	dst.DownloadBytes += src.DownloadBytes
	dst.BgMinutes += src.BgMinutes
	if src.LastSeenUnix > dst.LastSeenUnix {
		dst.LastSeenUnix = src.LastSeenUnix
		dst.LastOutbound = cmp.Or(src.LastOutbound, dst.LastOutbound)
	}
	for _, t := range src.SampleTargets {
		if t != "" && !slices.Contains(dst.SampleTargets, t) && len(dst.SampleTargets) < 8 {
			dst.SampleTargets = append(dst.SampleTargets, t)
		}
	}
	if len(src.TargetBytes) > 0 {
		if dst.TargetBytes == nil {
			dst.TargetBytes = make(map[string]int64, len(src.TargetBytes))
		}
		for t, b := range src.TargetBytes {
			dst.TargetBytes[t] += b
		}
	}
}

func reconcileCanonicalDeviceKey[V comparable](m map[string]V, val V, key, devIP, macNorm, existingMAC string) (string, V) {
	effectiveMAC := cmp.Or(macNorm, strings.ToLower(strings.TrimSpace(existingMAC)))
	curKey := ""
	for k, v := range m {
		if v == val {
			curKey = k
			break
		}
	}
	if effectiveMAC != "" {
		macKey := profileDeviceKey(devIP, effectiveMAC)
		if curKey != "" && curKey != macKey {
			if existing, ok := m[macKey]; ok && existing != val {
				return macKey, existing
			}
			delete(m, curKey)
			m[macKey] = val
		}
		return macKey, val
	}
	if curKey != "" {
		return curKey, val
	}
	return key, val
}

func getOrCreateDeviceProfileLocked(state *persistedAuditState, devIP, devName, devMAC string, devDir map[string]lanDeviceInfo, nowUnix int64) (string, *persistedDeviceProfile) {
	if state.Profiles == nil {
		state.Profiles = make(map[string]*persistedDeviceProfile)
	}
	macNorm := strings.ToLower(strings.TrimSpace(devMAC))
	if info, ok := devDir[devIP]; ok {
		devName, macNorm = cmp.Or(devName, info.Name), cmp.Or(macNorm, strings.ToLower(strings.TrimSpace(info.MAC)))
	}
	key := profileDeviceKey(devIP, macNorm)
	prof := state.Profiles[key]
	// 检查是否存在以 IP 为键或相同 MAC 的历史条目，无缝迁移到 mac:<mac> 主键下；绝不因无 MAC 样本降级已有 mac:<mac> 键
	if prof == nil {
		if found := findPersistedDeviceProfile(state.Profiles, devIP, macNorm); found != nil {
			key, prof = reconcileCanonicalDeviceKey(state.Profiles, found, key, devIP, macNorm, found.DeviceMAC)
		}
	} else if macNorm != "" {
		if ipLegacy, exists := state.Profiles[devIP]; exists && ipLegacy != nil && ipLegacy != prof && (ipLegacy.DeviceMAC == "" || strings.EqualFold(ipLegacy.DeviceMAC, macNorm)) {
			for appName, srcApp := range ipLegacy.Apps {
				if dstApp := prof.Apps[appName]; dstApp == nil {
					prof.Apps[appName] = srcApp
				} else {
					mergeProfileAppBitset(dstApp, srcApp)
				}
			}
			for _, aip := range ipLegacy.AssociatedIPs {
				prof.AssociatedIPs = addAssociatedIP(prof.AssociatedIPs, aip)
			}
			mergeDeviceOnlineBits(prof, ipLegacy, max(prof.EpochMinute, ipLegacy.EpochMinute))
			delete(state.Profiles, devIP)
		}
	} else if strings.TrimSpace(prof.DeviceMAC) != "" {
		key, prof = reconcileCanonicalDeviceKey(state.Profiles, prof, key, devIP, macNorm, prof.DeviceMAC)
	}
	if prof == nil {
		prof = &persistedDeviceProfile{DeviceIP: devIP, Apps: make(map[string]*persistedAppBitset)}
		state.Profiles[key] = prof
	}
	if prof.Apps == nil {
		prof.Apps = make(map[string]*persistedAppBitset)
	}
	prof.DeviceIP = pickPreferredDeviceIP(prof.DeviceIP, devIP)
	prof.AssociatedIPs = addAssociatedIP(prof.AssociatedIPs, devIP)
	prof.DeviceName, prof.DeviceMAC = cmp.Or(devName, prof.DeviceName), cmp.Or(macNorm, prof.DeviceMAC)
	prof.DeviceRole, prof.UpdatedUnix = InferDeviceRole(cmp.Or(prof.DeviceName, prof.DeviceIP)), nowUnix
	return key, prof
}

func getOrCreateDailyDeviceLocked(snap *dailyProfileSnapshot, devIP, devName, devMAC, role string) (string, *dailyDeviceRollup) {
	if snap.Devices == nil {
		snap.Devices = make(map[string]*dailyDeviceRollup)
	}
	macNorm := strings.ToLower(strings.TrimSpace(devMAC))
	key := profileDeviceKey(devIP, macNorm)
	dr := snap.Devices[key]
	if dr == nil {
		if found := findDailyDeviceRollup(snap.Devices, devIP, macNorm); found != nil {
			key, dr = reconcileCanonicalDeviceKey(snap.Devices, found, key, devIP, macNorm, found.DeviceMAC)
		}
	} else if macNorm == "" && strings.TrimSpace(dr.DeviceMAC) != "" {
		key, dr = reconcileCanonicalDeviceKey(snap.Devices, dr, key, devIP, macNorm, dr.DeviceMAC)
	}
	if dr == nil {
		dr = &dailyDeviceRollup{DeviceIP: devIP, Apps: make(map[string]*dailyAppRollup)}
		snap.Devices[key] = dr
	}
	if dr.Apps == nil {
		dr.Apps = make(map[string]*dailyAppRollup)
	}
	dr.DeviceIP = pickPreferredDeviceIP(dr.DeviceIP, devIP)
	dr.AssociatedIPs = addAssociatedIP(dr.AssociatedIPs, devIP)
	dr.DeviceName, dr.DeviceMAC, dr.DeviceRole = cmp.Or(devName, dr.DeviceName), cmp.Or(macNorm, dr.DeviceMAC), cmp.Or(role, dr.DeviceRole)
	return key, dr
}

func isDirectOutbound(outbound string) bool {
	ob := strings.ToLower(strings.TrimSpace(outbound))
	return ob == "" || ob == "direct" || ob == "#dc" || ob == "#direct" || ob == "block"
}

func recordAppTargetBytes(m *map[string]int64, target string, delta int64) {
	t := strings.TrimSpace(strings.ToLower(target))
	if t == "" || delta <= 0 {
		return
	}
	if *m == nil {
		*m = make(map[string]int64, 4)
	}
	(*m)[t] += delta
	if len(*m) > maxTrackedTargetsPerApp {
		*m, _ = trimTopKMap(*m, maxTrackedTargetsPerApp, func(ka string, va int64, kb string, vb int64) int {
			return cmp.Or(cmp.Compare(vb, va), cmp.Compare(ka, kb))
		})
	}
}

func peakPeriodFromCounts(pm [4]uint16, fallbackHour int) string {
	bestIdx, bestVal := 0, uint16(0)
	for i, v := range pm {
		if v > bestVal {
			bestIdx, bestVal = i, v
		}
	}
	if bestVal == 0 {
		return formatDayPeriod(fallbackHour)
	}
	return [4]string{"凌晨 00-06", "上午 06-12", "下午 12-18", "晚间 18-24"}[bestIdx]
}

type touchedAppKey struct {
	devKey string
	app    string
}

type touchedAppSampleMeta struct {
	histKey      string
	devProf      *persistedDeviceProfile
	histDev      *dailyDeviceRollup
	hasNonBeacon bool
	deltaUp      int64
	deltaDown    int64
}

func (c *Collector) recordProfileSamplesLocked(state *persistedAuditState, samples []profileConnDelta, devDir map[string]lanDeviceInfo, now time.Time) bool {
	if state == nil || len(samples) == 0 {
		return false
	}
	nowUnix, curMin, curLocalHour, todayStr, hour := now.Unix(), now.Unix()/60, localHourEpoch(now), now.Format("2006-01-02"), now.Hour()
	minOfDay := int16(hour*60 + now.Minute())
	hist := c.loadProfileHistoryLocked(now)
	if c.lastHistoryDate != "" && c.lastHistoryDate != todayStr {
		c.historyDirty = true
	}
	c.lastHistoryDate = todayStr
	todaySnap := hist.Days[todayStr]
	if todaySnap == nil {
		todaySnap = &dailyProfileSnapshot{Date: todayStr, Devices: make(map[string]*dailyDeviceRollup)}
		hist.Days[todayStr] = todaySnap
	}

	store := c.effectiveCatalogStoreLocked()
	touched := make(map[touchedAppKey]*touchedAppSampleMeta)
	mutated := false
	devMinuteTraffic := make(map[string]struct{ up, down int64 })

	for _, s := range samples {
		devKey, devProf := getOrCreateDeviceProfileLocked(state, s.DeviceIP, s.DeviceName, s.DeviceMAC, devDir, nowUnix)
		advanceDeviceHourBuckets(devProf, curMin, curLocalHour)
		histKey, histDev := getOrCreateDailyDeviceLocked(todaySnap, s.DeviceIP, devProf.DeviceName, devProf.DeviceMAC, devProf.DeviceRole)

		totalDelta := s.DeltaUp + s.DeltaDown
		directOB := isDirectOutbound(s.Outbound)
		if s.DeltaUp > 0 || s.IsNewConn {
			if recordOnlineQtrOnRollup(histDev, int(minOfDay), histDev.UploadBytes+histDev.DownloadBytes, histDev.FgMins) {
				c.historyDirty = true
			}
			recordDeviceOnlineBit(devProf, curMin)
		} else if totalDelta > 0 && len(histDev.OnlineQtrMask) == 0 && histDev.UploadBytes+histDev.DownloadBytes == 0 && histDev.FgMins == 0 {
			histDev.OnlineQtrMask = emptyOnlineQtrMask
		}
		if totalDelta > 0 {
			mutated = true
			if directOB {
				devProf.DirectBytes += totalDelta
				devProf.HourlyDirectBytes[hour] += totalDelta
				histDev.DirectBytes += totalDelta
			} else {
				devProf.ProxyBytes += totalDelta
				devProf.HourlyProxyBytes[hour] += totalDelta
				histDev.ProxyBytes += totalDelta
			}
			if kb := uint64(totalDelta / 1024); kb > 0 {
				devProf.HourlyKB[hour] = uint32(min(uint64(devProf.HourlyKB[hour])+kb, math.MaxUint32))
				histDev.HourlyKB[hour] = uint32(min(uint64(histDev.HourlyKB[hour])+kb, math.MaxUint32))
			}
			histDev.UploadBytes, histDev.DownloadBytes, c.historyDirty = histDev.UploadBytes+s.DeltaUp, histDev.DownloadBytes+s.DeltaDown, true
		}

		cat := store.ClassifyApp(s.Target, s.DestIP, s.Rule, s.RawHost)
		appName := cat.Name
		if appName == "" {
			if !isValidAuditDomain(s.Target) {
				// 裸 IP 外连不污染应用列表，直接计入暗流候选统计
				if totalDelta > 0 && net.ParseIP(strings.TrimSpace(s.Target)) != nil {
					devProf.HourlyShadowUpBytes[hour] += s.DeltaUp
					devProf.HourlyShadowDownBytes[hour] += s.DeltaDown
					histDev.ShadowUpBytes += s.DeltaUp
					histDev.ShadowDownBytes += s.DeltaDown
					recordAppTargetBytes(&devProf.ShadowTargets, s.Target, totalDelta)
				}
				continue
			}
			appName, cat = defaultUnclassifiedWebsiteApp, AppCatalogEntry{Name: defaultUnclassifiedWebsiteApp, Category: AppCategoryOther, CategoryLabel: CategoryDisplayLabel(AppCategoryOther)}
		}

		appEntry := devProf.Apps[appName]
		if appEntry == nil {
			appEntry = &persistedAppBitset{AppName: appName}
			devProf.Apps[appName] = appEntry
		}
		appEntry.Category, appEntry.IsInfra = cat.Category, cat.IsInfra
		advanceBitsetEpoch(&appEntry.EpochMinute, &appEntry.Bits, curMin)
		advanceAppHourBuckets(appEntry, curLocalHour)

		if appEntry.curBucketMin != curMin {
			appEntry.curBucketMin, appEntry.curUpBytes, appEntry.curDownBytes, appEntry.curNewConns, appEntry.curMinCV = curMin, 0, 0, 0, 0
		}
		appEntry.curUpBytes, appEntry.curDownBytes = appEntry.curUpBytes+s.DeltaUp, appEntry.curDownBytes+s.DeltaDown
		if s.IsNewConn {
			appEntry.curNewConns++
		}
		appEntry.UploadBytes, appEntry.DownloadBytes, appEntry.LastSeenUnix = appEntry.UploadBytes+s.DeltaUp, appEntry.DownloadBytes+s.DeltaDown, nowUnix
		appEntry.HourlyUpBytes[hour] += s.DeltaUp
		appEntry.HourlyDownBytes[hour] += s.DeltaDown
		if directOB {
			appEntry.HourlyDirectBytes[hour] += totalDelta
		} else {
			appEntry.HourlyProxyBytes[hour] += totalDelta
		}
		if obClean := strings.TrimSpace(s.Outbound); obClean != "" && totalDelta > 0 {
			appEntry.LastOutbound = obClean
		}
		if t := strings.TrimSpace(s.Target); t != "" {
			if !slices.Contains(appEntry.SampleTargets, t) && len(appEntry.SampleTargets) < 8 {
				appEntry.SampleTargets = append(appEntry.SampleTargets, t)
			}
			recordAppTargetBytes(&appEntry.TargetBytes, t, totalDelta)
		}

		histApp := histDev.Apps[appName]
		if histApp == nil {
			histApp = &dailyAppRollup{AppName: appName, Category: cat.Category, IsInfra: cat.IsInfra}
			histDev.Apps[appName] = histApp
		}
		histApp.Category, histApp.IsInfra = cat.Category, cat.IsInfra
		histApp.UploadBytes, histApp.DownloadBytes = histApp.UploadBytes+s.DeltaUp, histApp.DownloadBytes+s.DeltaDown
		histApp.LastSeenUnix = nowUnix
		if directOB {
			histApp.DirectBytes += totalDelta
		} else {
			histApp.ProxyBytes += totalDelta
		}
		if obClean := strings.TrimSpace(s.Outbound); obClean != "" && totalDelta > 0 {
			histApp.LastOutbound = obClean
		}
		if t := strings.TrimSpace(s.Target); t != "" && !slices.Contains(histApp.SampleTargets, t) && len(histApp.SampleTargets) < 6 {
			histApp.SampleTargets = append(histApp.SampleTargets, t)
		}

		tk := touchedAppKey{devKey: devKey, app: appName}
		meta := touched[tk]
		if meta == nil {
			meta = &touchedAppSampleMeta{}
			touched[tk] = meta
		}
		meta.histKey = histKey
		meta.devProf = devProf
		meta.histDev = histDev
		meta.deltaUp += s.DeltaUp
		meta.deltaDown += s.DeltaDown
		if !(s.ArrivalCount >= 4 && s.IntervalCV < 0.15 && totalDelta < 64*1024) {
			meta.hasNonBeacon = true
		}

		dm := devMinuteTraffic[devKey]
		dm.up += s.DeltaUp
		dm.down += s.DeltaDown
		devMinuteTraffic[devKey] = dm
	}

	devFgNow := make(map[string]bool, len(touched))
	for tk, meta := range touched {
		devProf := cmp.Or(state.Profiles[tk.devKey], meta.devProf)
		histDev := cmp.Or(todaySnap.Devices[cmp.Or(meta.histKey, tk.devKey)], meta.histDev)
		if devProf == nil || devProf.Apps[tk.app] == nil {
			continue
		}
		appEntry := devProf.Apps[tk.app]
		var histApp *dailyAppRollup
		if histDev != nil {
			histApp = histDev.Apps[tk.app]
		}
		if evaluateForegroundGate(appEntry.Category, appEntry.IsInfra, appEntry.curUpBytes, appEntry.curDownBytes, appEntry.curNewConns, meta.hasNonBeacon) {
			devFgNow[tk.devKey] = true
			if appEntry.lastBgRecorded == curMin {
				appEntry.BgMinutes = max(0, appEntry.BgMinutes-1)
				if appEntry.HourlyBgMins[hour] > 0 {
					appEntry.HourlyBgMins[hour]--
				}
				appEntry.lastBgRecorded = 0
				if histApp != nil && histApp.LastBgMinute == curMin {
					histApp.BgMins, histApp.LastBgMinute = max(0, histApp.BgMins-1), 0
				}
			}
			if !hasBit(appEntry.Bits, curMin) {
				w, m := bitSlot(curMin)
				appEntry.Bits[w] |= m
				mutated = true
				if devProf.lastDevFgMin != curMin {
					devProf.lastDevFgMin = curMin
					if devProf.HourlyActiveMins[hour] < 60 {
						devProf.HourlyActiveMins[hour]++
					}
				}
				if histApp != nil && histApp.LastMinute < curMin {
					if histApp.LastMinute > 0 && curMin-histApp.LastMinute <= 3 {
						histApp.CurRunMins++
					} else {
						histApp.Sessions++
						histApp.CurRunMins = 1
					}
					histApp.LongestMin, histApp.LastMinute, histApp.FgMins = max(histApp.LongestMin, histApp.CurRunMins), curMin, histApp.FgMins+1
					histApp.PeriodMins[min(max(0, hour), 23)/6]++
					histApp.PeakPeriod = peakPeriodFromCounts(histApp.PeriodMins, hour)
					if histDev.LastFgMinute < curMin {
						priorFg := histDev.FgMins
						recordQtrMinOnRollup(histDev, int(minOfDay), priorFg)
						histDev.LastFgMinute, histDev.FgMins = curMin, histDev.FgMins+1
						if histDev.HourlyActiveMins[hour] < 60 {
							histDev.HourlyActiveMins[hour]++
						}
						if histDev.FirstFgMin == 0 || minOfDay+1 < histDev.FirstFgMin {
							histDev.FirstFgMin = minOfDay + 1
							histDev.FirstApp = tk.app
						}
						if minOfDay+1 >= histDev.LastFgMinOfDay {
							histDev.LastFgMinOfDay = minOfDay + 1
							histDev.LastApp = tk.app
						}
					}
					c.historyDirty, c.historyDirtyNewMins = true, c.historyDirtyNewMins+1
				}
			}
			continue
		}
		if !hasBit(appEntry.Bits, curMin) && appEntry.lastBgRecorded != curMin {
			appEntry.BgMinutes, appEntry.lastBgRecorded, mutated = appEntry.BgMinutes+1, curMin, true
			if appEntry.HourlyBgMins[hour] < 60 {
				appEntry.HourlyBgMins[hour]++
			}
			if histApp != nil && histApp.LastMinute != curMin && histApp.LastBgMinute < curMin {
				histApp.BgMins, histApp.LastBgMinute, c.historyDirty = histApp.BgMins+1, curMin, true
			}
		}
	}

	// 记录无任何前台交互分钟产生的息屏暗流（仅统计设备该分钟完全无人操作的情况）
	for tk, meta := range touched {
		devProf := cmp.Or(state.Profiles[tk.devKey], meta.devProf)
		histDev := cmp.Or(todaySnap.Devices[cmp.Or(meta.histKey, tk.devKey)], meta.histDev)
		if devProf == nil || devProf.Apps[tk.app] == nil {
			continue
		}
		if devProf.lastDevFgMin != curMin && !devFgNow[tk.devKey] && !hasBit(devProf.Apps[tk.app].Bits, curMin) {
			if meta.deltaUp > 0 || meta.deltaDown > 0 {
				devProf.HourlyShadowUpBytes[hour] += meta.deltaUp
				devProf.HourlyShadowDownBytes[hour] += meta.deltaDown
				if histDev != nil {
					histDev.ShadowUpBytes += meta.deltaUp
					histDev.ShadowDownBytes += meta.deltaDown
				}
			}
		}
	}

	hist.UpdatedUnix = nowUnix
	return mutated
}

func (c *Collector) maybeFlushProfileHistoryLocked(now time.Time) {
	if c.profileHistoryPath == "" || c.cachedHistory == nil || !c.historyDirty {
		return
	}
	_, statErr := os.Stat(c.profileHistoryPath)
	if (os.IsNotExist(statErr) && len(c.cachedHistory.Days) > 0) ||
		(c.lastHistoryDate != "" && c.lastHistoryDate != now.Format("2006-01-02")) ||
		(c.historyDirtyNewMins >= profileHistoryFlushMinDelta && (c.lastHistorySavedUnix == 0 || now.Unix()-c.lastHistorySavedUnix >= int64(profileHistoryFlushInterval.Seconds()))) ||
		(c.lastHistorySavedUnix > 0 && now.Unix()-c.lastHistorySavedUnix >= 3600) {
		c.flushProfileHistoryLocked(now)
	}
}

func (c *Collector) flushProfileHistoryLocked(now time.Time) {
	if c.profileHistoryPath == "" {
		return
	}
	hist := c.loadProfileHistoryLocked(now)
	hist.SchemaVersion, hist.UpdatedUnix = profileHistorySchemaVersion, now.Unix()
	c.pruneAndArchiveProfileDaysLocked(hist, now)
	c.enforceArchiveLimitsLocked(now, false)
	maxDevs, maxApps := cmp.Or(c.maxProfileDevices, 64), cmp.Or(c.maxAppsPerDevice, 24)
	for _, snap := range hist.Days {
		trimDailySnapshot(snap, maxDevs, maxApps)
	}
	hotMaxBytes := c.resolveStorageBudgetLocked(c.cfg, false).HotMaxBytes
	payload := marshalCappedProfileHistory(hist, now.Format("2006-01-02"), cmp.Or(hotMaxBytes, DefaultProfileHistoryMaxBytes))
	if len(payload) == 0 {
		return
	}
	if dir := filepath.Dir(c.profileHistoryPath); os.MkdirAll(dir, 0755) == nil {
		_ = fsx.WriteAtomic0600(c.profileHistoryPath, payload)
	}
	fp, sz := auditFileFingerprintWithSize(c.profileHistoryPath)
	c.cachedHistory, c.cachedHistoryFp, c.cachedHistoryBytes = hist, fp, cmp.Or(sz, len(payload))
	c.historyDirty, c.historyDirtyNewMins, c.lastHistorySavedUnix = false, 0, now.Unix()
	c.profileSeq++
}

func trimTopKMap[V comparable](m map[string]V, limit int, cmpDesc func(kA string, vA V, kB string, vB V) int) (map[string]V, bool) {
	if len(m) <= limit {
		return m, false
	}
	type entry struct {
		k string
		v V
	}
	var zero V
	list := make([]entry, 0, len(m))
	for k, v := range m {
		if v != zero {
			list = append(list, entry{k, v})
		}
	}
	slices.SortFunc(list, func(a, b entry) int {
		return cmpDesc(a.k, a.v, b.k, b.v)
	})
	if len(list) > limit {
		list = list[:limit]
	}
	kept := make(map[string]V, len(list))
	for _, it := range list {
		kept[it.k] = it.v
	}
	return kept, true
}

func trimDailySnapshot(snap *dailyProfileSnapshot, maxDevs, maxApps int) {
	if snap == nil || len(snap.Devices) == 0 {
		return
	}
	for _, dev := range snap.Devices {
		if dev != nil {
			dev.Apps, _ = trimTopKMap(dev.Apps, maxApps, func(ka string, a *dailyAppRollup, kb string, b *dailyAppRollup) int {
				return cmp.Or(cmp.Compare(b.FgMins, a.FgMins), cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes), cmp.Compare(ka, kb))
			})
		}
	}
	snap.Devices, _ = trimTopKMap(snap.Devices, maxDevs, func(ka string, a *dailyDeviceRollup, kb string, b *dailyDeviceRollup) int {
		return cmp.Or(cmp.Compare(b.FgMins, a.FgMins), cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes), cmp.Compare(ka, kb))
	})
}

func evictOneProfileItem(hist *persistedProfileHistory, todayStr string) bool {
	if hist == nil || len(hist.Days) == 0 {
		return false
	}
	dates := slices.Sorted(maps.Keys(hist.Days))
	for _, d := range dates {
		if d == todayStr && len(dates) > 1 {
			continue
		}
		snap := hist.Days[d]
		if snap == nil || len(snap.Devices) == 0 {
			delete(hist.Days, d)
			return true
		}
		worstKey, worstFg, worstBytes := "", math.MaxInt, int64(math.MaxInt64)
		for dk, dev := range snap.Devices {
			if dev == nil {
				delete(snap.Devices, dk)
				return true
			}
			if tot := dev.UploadBytes + dev.DownloadBytes; dev.FgMins < worstFg || (dev.FgMins == worstFg && tot < worstBytes) {
				worstKey, worstFg, worstBytes = dk, dev.FgMins, tot
			}
		}
		if worstKey != "" {
			delete(snap.Devices, worstKey)
			if len(snap.Devices) == 0 {
				delete(hist.Days, d)
			}
			return true
		}
	}
	return false
}

func marshalCappedProfileHistory(hist *persistedProfileHistory, todayStr string, maxBytes int) []byte {
	encoded, err := json.Marshal(hist)
	if err != nil || maxBytes <= 0 || len(encoded) <= maxBytes {
		return encoded
	}
	maxEvictions := 1024
	totalItems := 0
	for _, snap := range hist.Days {
		totalItems++
		if snap != nil {
			totalItems += len(snap.Devices)
		}
	}
	if totalItems > maxEvictions {
		maxEvictions = totalItems
	}
	for range maxEvictions {
		if len(encoded) <= maxBytes || !evictOneProfileItem(hist, todayStr) {
			break
		}
		next, mErr := json.Marshal(hist)
		if mErr != nil {
			break
		}
		encoded = next
	}
	return encoded
}

func trimLiveProfilesLocked(st *persistedAuditState, maxDevs, maxApps int) bool {
	if st == nil || len(st.Profiles) == 0 {
		return false
	}
	changed := false
	for _, dev := range st.Profiles {
		if dev == nil {
			continue
		}
		if kept, ok := trimTopKMap(dev.Apps, maxApps, func(_ string, a *persistedAppBitset, _ string, b *persistedAppBitset) int {
			return cmp.Or(cmp.Compare(b.LastSeenUnix, a.LastSeenUnix), cmp.Compare(b.UploadBytes+b.DownloadBytes, a.UploadBytes+a.DownloadBytes))
		}); ok {
			dev.Apps, changed = kept, true
		}
	}
	if kept, ok := trimTopKMap(st.Profiles, maxDevs, func(_ string, a *persistedDeviceProfile, _ string, b *persistedDeviceProfile) int {
		return cmp.Or(cmp.Compare(b.UpdatedUnix, a.UpdatedUnix), cmp.Compare(b.ProxyBytes+b.DirectBytes, a.ProxyBytes+a.DirectBytes))
	}); ok {
		st.Profiles, changed = kept, true
	}
	return changed
}

// ReclassifyProfiles 使用最新应用词典快照重算内存态画像中的未知域名归类，并持久化状态。
func (c *Collector) ReclassifyProfiles() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTimeLocked()
	state := c.loadStateLocked(now.Unix())
	store := c.effectiveCatalogStoreLocked()
	_, _ = store.ReloadIfChanged(true)
	if state == nil || len(state.Profiles) == 0 {
		return 0
	}
	reclassified := 0
	for _, devProf := range state.Profiles {
		if devProf == nil || len(devProf.Apps) == 0 {
			continue
		}
		unkApp := devProf.Apps[defaultUnclassifiedWebsiteApp]
		if unkApp == nil || len(unkApp.TargetBytes) == 0 {
			continue
		}
		var movedTargets []string
		for target, bytesVal := range unkApp.TargetBytes {
			entry := store.ClassifyApp(target, "", "", target)
			if entry.Name == "" || entry.Name == defaultUnclassifiedWebsiteApp {
				continue
			}
			movedTargets = append(movedTargets, target)
			reclassified++
			dstApp := devProf.Apps[entry.Name]
			if dstApp == nil {
				dstApp = &persistedAppBitset{
					AppName:      entry.Name,
					Category:     entry.Category,
					IsInfra:      entry.IsInfra,
					EpochMinute:  unkApp.EpochMinute,
					HourEpoch:    unkApp.HourEpoch,
					Bits:         unkApp.Bits,
					LastSeenUnix: unkApp.LastSeenUnix,
					LastOutbound: unkApp.LastOutbound,
				}
				devProf.Apps[entry.Name] = dstApp
			} else {
				dstApp.Category, dstApp.IsInfra = entry.Category, entry.IsInfra
				for i := range profileBitsetWords {
					dstApp.Bits[i] |= unkApp.Bits[i]
				}
			}
			dstApp.DownloadBytes += bytesVal
			curHour := now.Hour()
			curLocalHour := localHourEpoch(now)
			if dstApp.HourEpoch == 0 {
				dstApp.HourEpoch = curLocalHour
			}
			dstApp.HourlyDownBytes[curHour] += bytesVal
			recordAppTargetBytes(&dstApp.TargetBytes, target, bytesVal)
			if !slices.Contains(dstApp.SampleTargets, target) && len(dstApp.SampleTargets) < 8 {
				dstApp.SampleTargets = append(dstApp.SampleTargets, target)
			}
			unkApp.DownloadBytes = max(0, unkApp.DownloadBytes-bytesVal)
		}
		for _, t := range movedTargets {
			delete(unkApp.TargetBytes, t)
			unkApp.SampleTargets = slices.DeleteFunc(unkApp.SampleTargets, func(s string) bool { return s == t })
		}
		if len(unkApp.TargetBytes) == 0 {
			delete(devProf.Apps, defaultUnclassifiedWebsiteApp)
		}
	}
	if reclassified > 0 {
		c.stateDirty = true
		c.profileSeq++
		c.saveStateLocked(state, nil, now)
	}
	return reclassified
}

// ClearDeviceProfile 清除指定设备的实时及 14 天历史画像记录。
func (c *Collector) ClearDeviceProfile(deviceIP string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTimeLocked()
	normIP := strings.TrimSpace(deviceIP)
	if normIP == "" {
		return false
	}
	state := c.loadStateLocked(now.Unix())
	devDir := c.resolveLANDevicesLocked()
	hist := c.loadProfileHistoryLocked(now)
	_, mac, _ := resolveProfileDeviceIdentity(c.cfg, state, hist, devDir, normIP)
	removed := false
	if state != nil && len(state.Profiles) > 0 {
		for k, p := range state.Profiles {
			if p != nil && profileMatchesDevice(p.DeviceIP, p.DeviceMAC, p.AssociatedIPs, normIP, mac) {
				delete(state.Profiles, k)
				removed = true
			}
		}
		if removed {
			c.stateDirty = true
			c.profileSeq++
			c.saveStateLocked(state, nil, now)
		}
	}
	if hist != nil && len(hist.Days) > 0 {
		histRemoved := false
		for _, snap := range hist.Days {
			if snap == nil {
				continue
			}
			for k, dr := range snap.Devices {
				if dr != nil && profileMatchesDevice(dr.DeviceIP, dr.DeviceMAC, dr.AssociatedIPs, normIP, mac) {
					delete(snap.Devices, k)
					histRemoved = true
				}
			}
		}
		if histRemoved {
			removed = true
			c.historyDirty = true
			c.cachedHistDigest = nil
			c.cachedIdentityPlan = nil
			c.lastProfileEnvStatMono = time.Time{}
			c.profileSeq++
			c.flushProfileHistoryLocked(now)
		}
	}
	if hist != nil && (len(hist.IdentityLinks) > 0 || len(hist.IdentityExclusions) > 0) {
		prevL, prevE := len(hist.IdentityLinks), len(hist.IdentityExclusions)
		hist.IdentityLinks = slices.DeleteFunc(hist.IdentityLinks, func(lk profileIdentityLink) bool { return lk.PrimaryIP == normIP || lk.AliasIP == normIP })
		hist.IdentityExclusions = slices.DeleteFunc(hist.IdentityExclusions, func(ex profileIdentityExclusion) bool { return ex.IPA == normIP || ex.IPB == normIP })
		if len(hist.IdentityLinks) != prevL || len(hist.IdentityExclusions) != prevE {
			removed = true
			c.historyDirty = true
			c.cachedIdentityPlan = nil
			c.cachedHistDigest = nil
			c.profileSeq++
			c.flushProfileHistoryLocked(now)
		}
	}
	if c.clearDeviceFromArchivesLocked(normIP, mac) {
		removed = true
		c.lastProfileEnvStatMono = time.Time{}
		c.profileSeq++
	}
	return removed
}
