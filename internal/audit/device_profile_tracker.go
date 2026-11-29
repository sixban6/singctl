// 文件职责：实现 1 分钟环形位图前景活跃度追踪、四维去噪判别、7 天日汇总滚动清理与磁盘体积硬上限保护。
package audit

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"os"
	"path/filepath"
	"singctl/internal/common/fsx"
	"slices"
	"strings"
	"time"
)

const (
	profileHistorySchemaVersion   = 1
	profileHistoryFlushInterval   = 20 * time.Minute
	profileHistoryFlushMinDelta   = 5
	defaultUnclassifiedWebsiteApp = "其他网站 / 服务"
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
	if maxBytes > 0 {
		c.profileHistoryMaxBytes = maxBytes
	}
	c.cachedHistory, c.cachedHistoryFp, c.historyDirty = nil, "", false
	c.historyDirtyNewMins, c.lastHistorySavedUnix, c.lastHistoryDate = 0, 0, ""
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
func advanceDeviceHourBuckets(dev *persistedDeviceProfile, targetMin int64) {
	if dev.EpochMinute == 0 {
		dev.EpochMinute = targetMin
		return
	}
	if targetMin <= dev.EpochMinute {
		return
	}
	if oldHour, newHour := dev.EpochMinute/60, targetMin/60; newHour-oldHour >= 24 {
		dev.HourlyActiveMins, dev.HourlyKB = [24]uint8{}, [24]uint32{}
	} else {
		for h := oldHour + 1; h <= newHour; h++ {
			slot := ((int(h) % 24) + 24) % 24
			dev.HourlyActiveMins[slot], dev.HourlyKB[slot] = 0, 0
		}
	}
	dev.EpochMinute = targetMin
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
	case AppCategorySocial, AppCategoryAIDev:
		return (up+down) >= 12*1024 && (newConns > 0 || (up > 0 && down > 0))
	default:
		return (up+down) >= 20*1024 && down >= 15*1024
	}
}
func (c *Collector) loadProfileHistoryLocked(now time.Time) *persistedProfileHistory {
	path := c.profileHistoryPath
	if path != "" {
		fp := auditFileFingerprint(path)
		if c.cachedHistory != nil && c.cachedHistoryFp == fp {
			if pruneExpiredProfileDays(c.cachedHistory, now) {
				c.historyDirty = true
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
	pruneExpiredProfileDays(hist, now)
	c.cachedHistory, c.cachedHistoryFp = hist, auditFileFingerprint(path)
	return hist
}
func pruneExpiredProfileDays(hist *persistedProfileHistory, now time.Time) bool {
	if hist == nil || len(hist.Days) == 0 {
		return false
	}
	cutoff, before := now.AddDate(0, 0, -(profileRetentionDays-1)).Format("2006-01-02"), len(hist.Days)
	maps.DeleteFunc(hist.Days, func(dateKey string, snap *dailyProfileSnapshot) bool {
		return snap == nil || dateKey == "" || dateKey < cutoff
	})
	return len(hist.Days) != before
}
func rekeyMapByMAC[V comparable](m map[string]V, ip, macNorm string, getMAC func(V) string, setIP func(V, string)) (V, bool) {
	var zero V
	if v, ok := m[ip]; ok && v != zero {
		return v, true
	}
	if macNorm != "" {
		for oldKey, cand := range m {
			if cand != zero && strings.EqualFold(getMAC(cand), macNorm) {
				delete(m, oldKey)
				setIP(cand, ip)
				m[ip] = cand
				return cand, true
			}
		}
	}
	return zero, false
}
func getOrCreateDeviceProfileLocked(state *persistedAuditState, devIP, devName, devMAC string, devDir map[string]lanDeviceInfo, nowUnix int64) *persistedDeviceProfile {
	if state.Profiles == nil {
		state.Profiles = make(map[string]*persistedDeviceProfile)
	}
	macNorm := strings.ToLower(strings.TrimSpace(devMAC))
	if info, ok := devDir[devIP]; ok {
		devName, macNorm = cmp.Or(devName, info.Name), cmp.Or(macNorm, strings.ToLower(strings.TrimSpace(info.MAC)))
	}
	prof, ok := rekeyMapByMAC(state.Profiles, devIP, macNorm,
		func(p *persistedDeviceProfile) string {
			return p.DeviceMAC
		},
		func(p *persistedDeviceProfile, ip string) { p.DeviceIP = ip })
	if !ok {
		prof = &persistedDeviceProfile{DeviceIP: devIP, Apps: make(map[string]*persistedAppBitset)}
		state.Profiles[devIP] = prof
	}
	if prof.Apps == nil {
		prof.Apps = make(map[string]*persistedAppBitset)
	}
	prof.DeviceName, prof.DeviceMAC = cmp.Or(devName, prof.DeviceName), cmp.Or(macNorm, prof.DeviceMAC)
	prof.DeviceRole, prof.UpdatedUnix = InferDeviceRole(cmp.Or(prof.DeviceName, devIP)), nowUnix
	return prof
}
func getOrCreateDailyDeviceLocked(snap *dailyProfileSnapshot, devIP, devName, devMAC, role string) *dailyDeviceRollup {
	if snap.Devices == nil {
		snap.Devices = make(map[string]*dailyDeviceRollup)
	}
	macNorm := strings.ToLower(strings.TrimSpace(devMAC))
	dr, ok := rekeyMapByMAC(snap.Devices, devIP, macNorm,
		func(d *dailyDeviceRollup) string {
			return d.DeviceMAC
		},
		func(d *dailyDeviceRollup, ip string) { d.DeviceIP = ip })
	if !ok {
		dr = &dailyDeviceRollup{DeviceIP: devIP, Apps: make(map[string]*dailyAppRollup)}
		snap.Devices[devIP] = dr
	}
	if dr.Apps == nil {
		dr.Apps = make(map[string]*dailyAppRollup)
	}
	dr.DeviceName, dr.DeviceMAC, dr.DeviceRole = cmp.Or(devName, dr.DeviceName), cmp.Or(macNorm, dr.DeviceMAC), cmp.Or(role, dr.DeviceRole)
	return dr
}

type touchedAppKey struct{ devIP, app string }

func (c *Collector) recordProfileSamplesLocked(state *persistedAuditState, samples []profileConnDelta, devDir map[string]lanDeviceInfo, now time.Time) bool {
	if state == nil || len(samples) == 0 {
		return false
	}
	nowUnix, curMin, todayStr, hour := now.Unix(), now.Unix()/60, now.Format("2006-01-02"), now.Hour()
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
	touched, mutated := make(map[touchedAppKey]bool), false
	for _, s := range samples {
		devProf := getOrCreateDeviceProfileLocked(state, s.DeviceIP, s.DeviceName, s.DeviceMAC, devDir, nowUnix)
		advanceDeviceHourBuckets(devProf, curMin)
		histDev := getOrCreateDailyDeviceLocked(todaySnap, s.DeviceIP, devProf.DeviceName, devProf.DeviceMAC, devProf.DeviceRole)
		totalDelta := s.DeltaUp + s.DeltaDown
		if totalDelta > 0 {
			mutated = true
			if ob := strings.ToLower(strings.TrimSpace(s.Outbound)); ob == "" || ob == "direct" || ob == "#dc" || ob == "#direct" || ob == "block" {
				devProf.DirectBytes, histDev.DirectBytes = devProf.DirectBytes+totalDelta, histDev.DirectBytes+totalDelta
			} else {
				devProf.ProxyBytes, histDev.ProxyBytes = devProf.ProxyBytes+totalDelta, histDev.ProxyBytes+totalDelta
			}
			if kb := uint64(totalDelta / 1024); kb > 0 {
				devProf.HourlyKB[hour] = uint32(min(uint64(devProf.HourlyKB[hour])+kb, math.MaxUint32))
			}
			histDev.UploadBytes, histDev.DownloadBytes, c.historyDirty = histDev.UploadBytes+s.DeltaUp, histDev.DownloadBytes+s.DeltaDown, true
		}
		cat := ClassifyApp(s.Target, s.DestIP, s.Rule, s.RawHost)
		appName := cat.Name
		if appName == "" {
			if !isValidAuditDomain(s.Target) {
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
		if appEntry.curBucketMin != curMin {
			appEntry.curBucketMin, appEntry.curUpBytes, appEntry.curDownBytes, appEntry.curNewConns, appEntry.curMinCV = curMin, 0, 0, 0, 0
		}
		appEntry.curUpBytes, appEntry.curDownBytes = appEntry.curUpBytes+s.DeltaUp, appEntry.curDownBytes+s.DeltaDown
		if s.IsNewConn {
			appEntry.curNewConns++
		}
		appEntry.UploadBytes, appEntry.DownloadBytes, appEntry.LastSeenUnix = appEntry.UploadBytes+s.DeltaUp, appEntry.DownloadBytes+s.DeltaDown, nowUnix
		if t := strings.TrimSpace(s.Target); t != "" && !slices.Contains(appEntry.SampleTargets, t) && len(appEntry.SampleTargets) < 5 {
			appEntry.SampleTargets = append(appEntry.SampleTargets, t)
		}
		histApp := histDev.Apps[appName]
		if histApp == nil {
			histApp = &dailyAppRollup{AppName: appName, Category: cat.Category, IsInfra: cat.IsInfra}
			histDev.Apps[appName] = histApp
		}
		histApp.UploadBytes, histApp.DownloadBytes = histApp.UploadBytes+s.DeltaUp, histApp.DownloadBytes+s.DeltaDown
		tk := touchedAppKey{devIP: s.DeviceIP, app: appName}
		if !(s.ArrivalCount >= 4 && s.IntervalCV < 0.15 && totalDelta < 64*1024) {
			touched[tk] = true
		} else if _, exists := touched[tk]; !exists {
			touched[tk] = false
		}
	}
	for tk, hasNonBeacon := range touched {
		devProf := state.Profiles[tk.devIP]
		if devProf == nil || devProf.Apps[tk.app] == nil {
			continue
		}
		appEntry, histDev := devProf.Apps[tk.app], todaySnap.Devices[tk.devIP]
		var histApp *dailyAppRollup
		if histDev != nil {
			histApp = histDev.Apps[tk.app]
		}
		if evaluateForegroundGate(appEntry.Category, appEntry.IsInfra, appEntry.curUpBytes, appEntry.curDownBytes, appEntry.curNewConns, hasNonBeacon) {
			if appEntry.lastBgRecorded == curMin {
				appEntry.BgMinutes, appEntry.lastBgRecorded = max(0, appEntry.BgMinutes-1), 0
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
					histApp.PeakPeriod = cmp.Or(histApp.PeakPeriod, formatDayPeriod(hour))
					if histDev.LastFgMinute < curMin {
						histDev.LastFgMinute, histDev.FgMins = curMin, histDev.FgMins+1
						if histDev.HourlyActiveMins[hour] < 60 {
							histDev.HourlyActiveMins[hour]++
						}
					}
					c.historyDirty, c.historyDirtyNewMins = true, c.historyDirtyNewMins+1
				}
			}
			continue
		}
		if !hasBit(appEntry.Bits, curMin) && appEntry.lastBgRecorded != curMin {
			appEntry.BgMinutes, appEntry.lastBgRecorded, mutated = appEntry.BgMinutes+1, curMin, true
			if histApp != nil && histApp.LastMinute != curMin && histApp.LastBgMinute < curMin {
				histApp.BgMins, histApp.LastBgMinute, c.historyDirty = histApp.BgMins+1, curMin, true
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
	pruneExpiredProfileDays(hist, now)
	maxDevs, maxApps := cmp.Or(c.maxProfileDevices, 64), cmp.Or(c.maxAppsPerDevice, 24)
	for _, snap := range hist.Days {
		trimDailySnapshot(snap, maxDevs, maxApps)
	}
	payload := marshalCappedProfileHistory(hist, now.Format("2006-01-02"), cmp.Or(c.profileHistoryMaxBytes, 128<<10))
	if len(payload) == 0 {
		return
	}
	if dir := filepath.Dir(c.profileHistoryPath); os.MkdirAll(dir, 0755) == nil {
		_ = fsx.WriteAtomic0600(c.profileHistoryPath, payload)
	}
	c.cachedHistory, c.cachedHistoryFp = hist, auditFileFingerprint(c.profileHistoryPath)
	c.historyDirty, c.historyDirtyNewMins, c.lastHistorySavedUnix = false, 0, now.Unix()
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
	for range 256 {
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
