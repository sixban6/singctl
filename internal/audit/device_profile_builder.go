// 文件职责：定义设备画像数据模型、基于 24h 位图与 7 天日汇总的报告构建器及脱敏 AI 画像总结。
package audit

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"singctl/internal/config"
	"slices"
	"strings"
	"time"
)

type DeviceProfileRange string

const (
	ProfileRange24h        DeviceProfileRange = "24h"
	ProfileRange7d         DeviceProfileRange = "7d"
	profileRetentionDays                      = 7
	profileBitsetWords                        = 23 // ceil(1440 / 64)
	profileDayMinutes                         = 1440
	sessionMergeGapMinutes                    = 3
)

type DeviceAppStat struct {
	AppName           string      `json:"appName"`
	Category          AppCategory `json:"category"`
	CategoryLabel     string      `json:"categoryLabel"`
	IsInfra           bool        `json:"isInfra"`
	ForegroundMinutes int         `json:"foregroundMinutes"`
	BackgroundMinutes int         `json:"backgroundMinutes"`
	Sessions          int         `json:"sessions"`
	AvgSessionMin     int         `json:"avgSessionMin"`
	LongestSessionMin int         `json:"longestSessionMin"`
	UploadBytes       int64       `json:"uploadBytes"`
	DownloadBytes     int64       `json:"downloadBytes"`
	PeakPeriod        string      `json:"peakPeriod"`
	LastSeen          string      `json:"lastSeen,omitempty"`
	SampleTargets     []string    `json:"sampleTargets,omitempty"`
}
type DeviceCategoryStat struct {
	Category AppCategory `json:"category"`
	Label    string      `json:"label"`
	Minutes  int         `json:"minutes"`
	SharePct float64     `json:"sharePct"`
	Bytes    int64       `json:"bytes"`
}
type DeviceHourStat struct {
	Hour              int   `json:"hour"`
	ForegroundMinutes int   `json:"foregroundMinutes"`
	Bytes             int64 `json:"bytes"`
}
type DeviceDayStat struct {
	Date              string `json:"date"`
	ForegroundMinutes int    `json:"foregroundMinutes"`
	UploadBytes       int64  `json:"uploadBytes"`
	DownloadBytes     int64  `json:"downloadBytes"`
	TopApp            string `json:"topApp,omitempty"`
	TopAppMinutes     int    `json:"topAppMinutes,omitempty"`
}
type DevicePersonaTag struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Tone   string `json:"tone"`
	Detail string `json:"detail"`
}
type DeviceProfileStorage struct {
	RetentionDays   int  `json:"retentionDays"`
	HistoryDays     int  `json:"historyDays"`
	HistoryBytes    int  `json:"historyBytes"`
	MaxHistoryBytes int  `json:"maxHistoryBytes"`
	AutoCleanup     bool `json:"autoCleanup"`
}
type DeviceProfileReport struct {
	DeviceIP               string               `json:"deviceIp"`
	DeviceName             string               `json:"deviceName"`
	DeviceMAC              string               `json:"deviceMac,omitempty"`
	DeviceRole             string               `json:"deviceRole"`
	Range                  DeviceProfileRange   `json:"range"`
	GeneratedAt            string               `json:"generatedAt"`
	TotalForegroundMinutes int                  `json:"totalForegroundMinutes"`
	TotalBackgroundMinutes int                  `json:"totalBackgroundMinutes"`
	ActiveAppCount         int                  `json:"activeAppCount"`
	UploadBytes            int64                `json:"uploadBytes"`
	DownloadBytes          int64                `json:"downloadBytes"`
	ProxySharePct          float64              `json:"proxySharePct"`
	IsNatSubRouter         bool                 `json:"isNatSubRouter"`
	PeakHourLabel          string               `json:"peakHourLabel"`
	PersonaTags            []DevicePersonaTag   `json:"personaTags"`
	Categories             []DeviceCategoryStat `json:"categories"`
	TopApps                []DeviceAppStat      `json:"topApps"`
	SystemApps             []DeviceAppStat      `json:"systemApps"`
	HourlyTimeline         []DeviceHourStat     `json:"hourlyTimeline"`
	DailyTrend             []DeviceDayStat      `json:"dailyTrend"`
	Storage                DeviceProfileStorage `json:"storage"`
}
type DeviceProfileAISummary struct {
	OK          bool   `json:"ok"`
	Source      string `json:"source"`
	Summary     string `json:"summary"`
	GeneratedAt string `json:"generatedAt"`
}
type persistedAppBitset struct {
	AppName                                string                     `json:"n"`
	Category                               AppCategory                `json:"c"`
	IsInfra                                bool                       `json:"i,omitempty"`
	EpochMinute                            int64                      `json:"em"`
	Bits                                   [profileBitsetWords]uint64 `json:"b"`
	UploadBytes                            int64                      `json:"up,omitempty"`
	DownloadBytes                          int64                      `json:"dn,omitempty"`
	BgMinutes                              int                        `json:"bg,omitempty"`
	LastSeenUnix                           int64                      `json:"ls,omitempty"`
	SampleTargets                          []string                   `json:"st,omitempty"`
	curBucketMin, curUpBytes, curDownBytes int64
	lastBgRecorded                         int64
	curNewConns                            int
	curMinCV                               float64
}
type persistedDeviceProfile struct {
	DeviceIP         string                         `json:"ip"`
	DeviceName       string                         `json:"name,omitempty"`
	DeviceMAC        string                         `json:"mac,omitempty"`
	DeviceRole       string                         `json:"role,omitempty"`
	EpochMinute      int64                          `json:"em"`
	HourlyActiveMins [24]uint8                      `json:"hm"`
	HourlyKB         [24]uint32                     `json:"hk"`
	ProxyBytes       int64                          `json:"pb,omitempty"`
	DirectBytes      int64                          `json:"db,omitempty"`
	Apps             map[string]*persistedAppBitset `json:"apps,omitempty"`
	UpdatedUnix      int64                          `json:"ut,omitempty"`
	lastHourBucket   [24]int64
	lastDevFgMin     int64
}
type dailyAppRollup struct {
	AppName       string      `json:"n"`
	Category      AppCategory `json:"c"`
	IsInfra       bool        `json:"i,omitempty"`
	FgMins        int         `json:"fg,omitempty"`
	BgMins        int         `json:"bg,omitempty"`
	Sessions      int         `json:"sc,omitempty"`
	LongestMin    int         `json:"lm,omitempty"`
	UploadBytes   int64       `json:"up,omitempty"`
	DownloadBytes int64       `json:"dn,omitempty"`
	PeakPeriod    string      `json:"pp,omitempty"`
	LastMinute    int64       `json:"lt,omitempty"`
	LastBgMinute  int64       `json:"lb,omitempty"`
	CurRunMins    int         `json:"cr,omitempty"`
}
type dailyDeviceRollup struct {
	DeviceIP         string                     `json:"ip"`
	DeviceName       string                     `json:"name,omitempty"`
	DeviceMAC        string                     `json:"mac,omitempty"`
	DeviceRole       string                     `json:"role,omitempty"`
	FgMins           int                        `json:"fg,omitempty"`
	UploadBytes      int64                      `json:"up,omitempty"`
	DownloadBytes    int64                      `json:"dn,omitempty"`
	ProxyBytes       int64                      `json:"pb,omitempty"`
	DirectBytes      int64                      `json:"db,omitempty"`
	HourlyActiveMins [24]uint8                  `json:"hm,omitempty"`
	LastFgMinute     int64                      `json:"lt,omitempty"`
	Apps             map[string]*dailyAppRollup `json:"apps,omitempty"`
}
type dailyProfileSnapshot struct {
	Date    string                        `json:"date"`
	Devices map[string]*dailyDeviceRollup `json:"devices,omitempty"`
}
type persistedProfileHistory struct {
	SchemaVersion int                              `json:"schemaVersion,omitempty"`
	UpdatedUnix   int64                            `json:"updatedUnix,omitempty"`
	Days          map[string]*dailyProfileSnapshot `json:"days,omitempty"`
}

func (c *Collector) BuildDeviceProfile(_ context.Context, cfg *config.Config, deviceIP string, rng DeviceProfileRange) *DeviceProfileReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTimeLocked()
	if rng != ProfileRange7d {
		rng = ProfileRange24h
	}
	normIP, state, devDir, hist := strings.TrimSpace(deviceIP), c.loadStateLocked(now.Unix()), c.resolveLANDevicesLocked(), c.loadProfileHistoryLocked(now)
	hourly := make([]DeviceHourStat, 24)
	for h := range 24 {
		hourly[h] = DeviceHourStat{Hour: h}
	}
	var histBytes, histDays int
	if c.profileHistoryPath != "" {
		if fi, err := os.Stat(c.profileHistoryPath); err == nil {
			histBytes = int(fi.Size())
		}
	}
	if hist != nil {
		histDays = len(hist.Days)
	}
	rep := &DeviceProfileReport{
		DeviceIP: normIP, DeviceName: normIP, DeviceRole: "unknown", Range: rng, GeneratedAt: now.Format("2006-01-02 15:04:05"),
		PersonaTags: []DevicePersonaTag{}, Categories: []DeviceCategoryStat{}, TopApps: []DeviceAppStat{}, SystemApps: []DeviceAppStat{},
		HourlyTimeline: hourly, DailyTrend: []DeviceDayStat{},
		Storage: DeviceProfileStorage{RetentionDays: profileRetentionDays, HistoryDays: histDays, HistoryBytes: histBytes, MaxHistoryBytes: cmp.Or(c.profileHistoryMaxBytes, 128<<10), AutoCleanup: true},
	}
	name, mac, role := resolveProfileDeviceIdentity(cfg, state, hist, devDir, normIP)
	rep.DeviceName, rep.DeviceMAC, rep.DeviceRole, rep.IsNatSubRouter = name, mac, role, role == "router" || func() bool {
		if state == nil || len(state.Flows) < 20 {
			return false
		}
		cnt := 0
		for _, f := range state.Flows {
			if f != nil && f.DeviceIP == normIP {
				cnt++
			}
		}
		return float64(cnt)/float64(len(state.Flows)) >= 0.7
	}()
	if rng == ProfileRange7d {
		populateProfileFrom7d(rep, state, hist, normIP, mac, now, now.Location())
	} else {
		populateProfileFrom24h(rep, state, normIP, mac, now, now.Location())
	}
	finalizeProfileMetrics(rep)
	return rep
}
func findByIPOrMAC[V comparable](m map[string]V, ip, mac string, getIP, getMAC func(V) string) V {
	var zero V
	if len(m) == 0 {
		return zero
	}
	if v := m[ip]; v != zero {
		return v
	}
	for _, v := range m {
		if v != zero && (getIP(v) == ip || (mac != "" && strings.EqualFold(getMAC(v), mac))) {
			return v
		}
	}
	return zero
}
func findPersistedDeviceProfile(profiles map[string]*persistedDeviceProfile, ip, mac string) *persistedDeviceProfile {
	return findByIPOrMAC(profiles, ip, mac, func(p *persistedDeviceProfile) string {
		return p.DeviceIP
	}, func(p *persistedDeviceProfile) string {
		return p.DeviceMAC
	})
}
func resolveProfileDeviceIdentity(cfg *config.Config, state *persistedAuditState, hist *persistedProfileHistory, devDir map[string]lanDeviceInfo, ip string) (string, string, string) {
	var rawName, mac string
	if info, ok := devDir[ip]; ok {
		rawName, mac = info.Name, strings.ToLower(strings.TrimSpace(info.MAC))
	}
	if state != nil {
		if dp := findPersistedDeviceProfile(state.Profiles, ip, mac); dp != nil {
			rawName, mac = cmp.Or(rawName, dp.DeviceName), cmp.Or(mac, strings.ToLower(strings.TrimSpace(dp.DeviceMAC)))
		}
	}
	if (rawName == "" || mac == "") && hist != nil {
		for _, snap := range hist.Days {
			if snap == nil {
				continue
			}
			if dr := findByIPOrMAC(snap.Devices, ip, mac, func(d *dailyDeviceRollup) string {
				return d.DeviceIP
			}, func(d *dailyDeviceRollup) string {
				return d.DeviceMAC
			}); dr != nil {
				rawName, mac = cmp.Or(rawName, dr.DeviceName), cmp.Or(mac, strings.ToLower(strings.TrimSpace(dr.DeviceMAC)))
			}
		}
	}
	friendly := FormatFriendlyDeviceName(cfg, ip, mac, cmp.Or(rawName, ip))
	return cmp.Or(friendly, ip), mac, InferDeviceRole(friendly)
}
func extractActiveBitMinutes(app *persistedAppBitset, curMin int64) []int64 {
	if app == nil || app.EpochMinute == 0 {
		return nil
	}
	startMin := max(int64(0), curMin-(profileDayMinutes-1))
	if app.EpochMinute < startMin {
		return nil
	}
	var out []int64
	for m := startMin; m <= app.EpochMinute; m++ {
		if hasBit(app.Bits, m) {
			out = append(out, m)
		}
	}
	return out
}
func summarizeBitMinutes(mins []int64, loc *time.Location) (fgMins, sessions, avgSess, longest int, peakPeriod string) {
	if fgMins = len(mins); fgMins == 0 {
		return 0, 0, 0, 0, ""
	}
	var periodCounts [4]int
	sessStart, prev, sessions, activeInSess, longest := mins[0], mins[0], 1, 1, 1
	periodCounts[time.Unix(mins[0]*60, 0).In(loc).Hour()/6]++
	for _, m := range mins[1:] {
		periodCounts[time.Unix(m*60, 0).In(loc).Hour()/6]++
		if m-prev <= sessionMergeGapMinutes {
			activeInSess++
			longest = max(longest, activeInSess, min(int(m-sessStart+1), activeInSess+sessionMergeGapMinutes))
		} else {
			sessions++
			sessStart, activeInSess = m, 1
		}
		prev = m
	}
	bestIdx := 0
	for i := 1; i < 4; i++ {
		if periodCounts[i] > periodCounts[bestIdx] {
			bestIdx = i
		}
	}
	return fgMins, sessions, max(1, int(math.Round(float64(fgMins)/float64(sessions)))), longest, [4]string{"凌晨 00-06", "上午 06-12", "下午 12-18", "晚间 18-24"}[bestIdx]
}
func populateProfileFrom24h(rep *DeviceProfileReport, state *persistedAuditState, ip, mac string, now time.Time, loc *time.Location) {
	if state == nil {
		return
	}
	devProf := findPersistedDeviceProfile(state.Profiles, ip, mac)
	if devProf == nil {
		return
	}
	curMin := now.Unix() / 60
	if devProf.EpochMinute > 0 && (curMin/60)-(devProf.EpochMinute/60) < 24 {
		for h := range 24 {
			rep.HourlyTimeline[h].Bytes = int64(devProf.HourlyKB[h]) * 1024
		}
	}
	devFgMinUnion := make(map[int64]struct{})
	for _, app := range devProf.Apps {
		if app == nil {
			continue
		}
		mins := extractActiveBitMinutes(app, curMin)
		fgMins, sessions, avgSess, longest, peakPeriod := summarizeBitMinutes(mins, loc)
		if !app.IsInfra {
			for _, m := range mins {
				devFgMinUnion[m] = struct{}{}
			}
		}
		stat := DeviceAppStat{
			AppName: app.AppName, Category: app.Category, CategoryLabel: CategoryDisplayLabel(app.Category),
			IsInfra: app.IsInfra, ForegroundMinutes: fgMins, BackgroundMinutes: app.BgMinutes,
			Sessions: sessions, AvgSessionMin: avgSess, LongestSessionMin: longest,
			UploadBytes: app.UploadBytes, DownloadBytes: app.DownloadBytes, PeakPeriod: peakPeriod, SampleTargets: slices.Clone(app.SampleTargets),
		}
		if app.LastSeenUnix > 0 {
			stat.LastSeen = time.Unix(app.LastSeenUnix, 0).In(loc).Format("15:04:05")
		}
		rep.UploadBytes, rep.DownloadBytes, rep.TotalBackgroundMinutes = rep.UploadBytes+app.UploadBytes, rep.DownloadBytes+app.DownloadBytes, rep.TotalBackgroundMinutes+app.BgMinutes
		if app.IsInfra || fgMins == 0 {
			rep.SystemApps = append(rep.SystemApps, stat)
		} else {
			rep.TopApps = append(rep.TopApps, stat)
		}
	}
	for m := range devFgMinUnion {
		h := time.Unix(m*60, 0).In(loc).Hour()
		if rep.HourlyTimeline[h].ForegroundMinutes < 60 {
			rep.HourlyTimeline[h].ForegroundMinutes++
		}
	}
	rep.TotalForegroundMinutes = len(devFgMinUnion)
	tot := devProf.ProxyBytes + devProf.DirectBytes
	if rep.UploadBytes+rep.DownloadBytes == 0 && tot > 0 {
		rep.DownloadBytes = tot
	}
	if tot > 0 {
		rep.ProxySharePct = math.Round((float64(devProf.ProxyBytes)/float64(tot))*1000) / 10
	}
}
func mergeAggApp(agg map[string]*DeviceAppStat, a DeviceAppStat) {
	cur := agg[a.AppName]
	if cur == nil {
		cp := a
		agg[a.AppName] = &cp
		return
	}
	cur.ForegroundMinutes, cur.BackgroundMinutes, cur.Sessions = cur.ForegroundMinutes+a.ForegroundMinutes, cur.BackgroundMinutes+a.BackgroundMinutes, cur.Sessions+max(0, a.Sessions)
	cur.LongestSessionMin = max(cur.LongestSessionMin, a.LongestSessionMin)
	cur.UploadBytes, cur.DownloadBytes, cur.PeakPeriod = cur.UploadBytes+a.UploadBytes, cur.DownloadBytes+a.DownloadBytes, cmp.Or(cur.PeakPeriod, a.PeakPeriod)
}
func populateProfileFrom7d(rep *DeviceProfileReport, state *persistedAuditState, hist *persistedProfileHistory, ip, mac string, now time.Time, loc *time.Location) {
	todayStr, curMin := now.Format("2006-01-02"), now.Unix()/60
	todayStartMin := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Unix() / 60
	var liveTodayDev *persistedDeviceProfile
	liveTodayAppFg := make(map[string]int)
	if state != nil {
		if liveTodayDev = findPersistedDeviceProfile(state.Profiles, ip, mac); liveTodayDev != nil {
			for _, app := range liveTodayDev.Apps {
				if app == nil {
					continue
				}
				cnt := 0
				for _, m := range extractActiveBitMinutes(app, curMin) {
					if m >= todayStartMin {
						cnt++
					}
				}
				if cnt > 0 {
					liveTodayAppFg[app.AppName] = cnt
				}
			}
		}
	}
	aggApps := make(map[string]*DeviceAppStat)
	var proxySum, directSum int64
	rep.DailyTrend = make([]DeviceDayStat, 0, profileRetentionDays)
	for offset := profileRetentionDays - 1; offset >= 0; offset-- {
		dStr := now.AddDate(0, 0, -offset).Format("2006-01-02")
		dayStat := DeviceDayStat{Date: dStr}
		var dr *dailyDeviceRollup
		if hist != nil && hist.Days[dStr] != nil {
			dr = findByIPOrMAC(hist.Days[dStr].Devices, ip, mac, func(d *dailyDeviceRollup) string { return d.DeviceIP }, func(d *dailyDeviceRollup) string { return d.DeviceMAC })
		}
		var topDayApp string
		var topDayMins int
		addApp := func(a DeviceAppStat) {
			if !a.IsInfra && a.ForegroundMinutes > topDayMins {
				topDayMins, topDayApp = a.ForegroundMinutes, a.AppName
			}
			mergeAggApp(aggApps, a)
		}
		if dr != nil {
			dayStat.ForegroundMinutes, dayStat.UploadBytes, dayStat.DownloadBytes = dr.FgMins, dr.UploadBytes, dr.DownloadBytes
			proxySum, directSum = proxySum+dr.ProxyBytes, directSum+dr.DirectBytes
			for h := range 24 {
				rep.HourlyTimeline[h].ForegroundMinutes += int(dr.HourlyActiveMins[h])
			}
			for _, a := range dr.Apps {
				if a == nil {
					continue
				}
				fg := a.FgMins
				if dStr == todayStr && liveTodayAppFg[a.AppName] > fg {
					fg = liveTodayAppFg[a.AppName]
				}
				addApp(DeviceAppStat{
					AppName: a.AppName, Category: a.Category, CategoryLabel: CategoryDisplayLabel(a.Category),
					IsInfra: a.IsInfra, ForegroundMinutes: fg, BackgroundMinutes: a.BgMins, Sessions: max(0, a.Sessions),
					LongestSessionMin: a.LongestMin, UploadBytes: a.UploadBytes, DownloadBytes: a.DownloadBytes, PeakPeriod: a.PeakPeriod,
				})
			}
			if dStr == todayStr && topDayMins > dayStat.ForegroundMinutes {
				dayStat.ForegroundMinutes = topDayMins
			}
		} else if dStr == todayStr && liveTodayDev != nil {
			tmpRep := DeviceProfileReport{HourlyTimeline: make([]DeviceHourStat, 24)}
			populateProfileFrom24h(&tmpRep, state, ip, mac, now, loc)
			dayStat.ForegroundMinutes, dayStat.UploadBytes, dayStat.DownloadBytes = tmpRep.TotalForegroundMinutes, tmpRep.UploadBytes, tmpRep.DownloadBytes
			for h := range 24 {
				rep.HourlyTimeline[h].ForegroundMinutes += tmpRep.HourlyTimeline[h].ForegroundMinutes
			}
			for _, list := range [][]DeviceAppStat{tmpRep.TopApps, tmpRep.SystemApps} {
				for _, a := range list {
					addApp(a)
				}
			}
		}
		dayStat.TopApp, dayStat.TopAppMinutes = topDayApp, topDayMins
		rep.TotalForegroundMinutes, rep.UploadBytes, rep.DownloadBytes = rep.TotalForegroundMinutes+dayStat.ForegroundMinutes, rep.UploadBytes+dayStat.UploadBytes, rep.DownloadBytes+dayStat.DownloadBytes
		rep.DailyTrend = append(rep.DailyTrend, dayStat)
	}
	for _, stat := range aggApps {
		if stat.Sessions > 0 && stat.ForegroundMinutes > 0 {
			stat.AvgSessionMin = max(1, int(math.Round(float64(stat.ForegroundMinutes)/float64(stat.Sessions))))
		}
		rep.TotalBackgroundMinutes += stat.BackgroundMinutes
		if stat.IsInfra || stat.ForegroundMinutes == 0 {
			rep.SystemApps = append(rep.SystemApps, *stat)
		} else {
			rep.TopApps = append(rep.TopApps, *stat)
		}
	}
	if proxySum+directSum > 0 {
		rep.ProxySharePct = math.Round((float64(proxySum)/float64(proxySum+directSum))*1000) / 10
	}
}
func sortDeviceAppStats(list []DeviceAppStat) {
	slices.SortFunc(list, func(a, b DeviceAppStat) int {
		return cmp.Or(cmp.Compare(b.ForegroundMinutes, a.ForegroundMinutes), cmp.Compare(b.DownloadBytes+b.UploadBytes, a.DownloadBytes+a.UploadBytes), cmp.Compare(b.BackgroundMinutes, a.BackgroundMinutes), cmp.Compare(a.AppName, b.AppName))
	})
}
func finalizeProfileMetrics(rep *DeviceProfileReport) {
	sortDeviceAppStats(rep.TopApps)
	sortDeviceAppStats(rep.SystemApps)
	catMins, catBytes, totalCatMins, totalCatBytes := make(map[AppCategory]int), make(map[AppCategory]int64), 0, int64(0)
	for _, a := range rep.TopApps {
		if a.ForegroundMinutes > 0 || a.UploadBytes+a.DownloadBytes >= 64*1024 {
			rep.ActiveAppCount++
		}
		b := a.UploadBytes + a.DownloadBytes
		catMins[a.Category], totalCatMins, catBytes[a.Category], totalCatBytes = catMins[a.Category]+a.ForegroundMinutes, totalCatMins+a.ForegroundMinutes, catBytes[a.Category]+b, totalCatBytes+b
	}
	for cat, bytesSum := range catBytes {
		mins, pct := catMins[cat], 0.0
		if totalCatMins > 0 {
			pct = math.Round((float64(mins)/float64(totalCatMins))*1000) / 10
		} else if totalCatBytes > 0 {
			pct = math.Round((float64(bytesSum)/float64(totalCatBytes))*1000) / 10
		}
		rep.Categories = append(rep.Categories, DeviceCategoryStat{Category: cat, Label: CategoryDisplayLabel(cat), Minutes: mins, SharePct: pct, Bytes: bytesSum})
	}
	slices.SortFunc(rep.Categories, func(a, b DeviceCategoryStat) int {
		return cmp.Or(cmp.Compare(b.Minutes, a.Minutes), cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Label, b.Label))
	})
	bestHour, bestMin, nightMin := -1, 0, 0
	for _, h := range rep.HourlyTimeline {
		if h.ForegroundMinutes > bestMin {
			bestMin, bestHour = h.ForegroundMinutes, h.Hour
		}
		if h.Hour >= 1 && h.Hour <= 5 {
			nightMin += h.ForegroundMinutes
		}
	}
	if bestHour >= 0 {
		rep.PeakHourLabel = fmt.Sprintf("%s %02d:00–%02d:00", formatDayPeriod(bestHour), bestHour, (bestHour+1)%24)
	}
	if rep.IsNatSubRouter {
		rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "nat_router", Label: "下级路由 NAT 汇总", Tone: "warn", Detail: "当前流量由多台下级终端共用此路由 IP 汇聚而成，建议参考整体倾向或至下级路由查看单机画像"})
	}
	if nightMin >= 15 || (rep.TotalForegroundMinutes > 0 && float64(nightMin)/float64(rep.TotalForegroundMinutes) >= 0.25) {
		rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "night_owl", Label: "凌晨夜猫子", Tone: "warn", Detail: fmt.Sprintf("凌晨 01:00–05:59 累计存在 %d 分钟主动交互", nightMin)})
	}
	for _, c := range rep.Categories {
		if c.Minutes < 10 {
			continue
		}
		switch c.Category {
		case AppCategoryVideo:
			if c.SharePct >= 45 {
				rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "video_heavy", Label: "重度影音", Tone: "accent", Detail: fmt.Sprintf("视频娱乐占前景活跃时长的 %.0f%%（%d 分钟）", c.SharePct, c.Minutes)})
			}
		case AppCategoryAIDev:
			if c.SharePct >= 30 {
				rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "ai_dev_heavy", Label: "AI / 开发高频", Tone: "ok", Detail: fmt.Sprintf("AI 工具与研发类应用占 %.0f%%（%d 分钟）", c.SharePct, c.Minutes)})
			}
		case AppCategorySocial:
			if c.SharePct >= 35 {
				rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "social_active", Label: "高频社交", Tone: "accent", Detail: fmt.Sprintf("社交互动占前景活跃时长的 %.0f%%（%d 分钟）", c.SharePct, c.Minutes)})
			}
		}
	}
	if rep.ProxySharePct >= 50 && rep.UploadBytes+rep.DownloadBytes >= 1024*1024 {
		rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "proxy_heavy", Label: "出海分流高频", Tone: "accent", Detail: fmt.Sprintf("%.0f%% 的通信流量经由代理策略组出站", rep.ProxySharePct)})
	}
	if rep.TotalBackgroundMinutes >= 20 && rep.TotalBackgroundMinutes > rep.TotalForegroundMinutes*2 {
		rep.PersonaTags = append(rep.PersonaTags, DevicePersonaTag{ID: "high_bg", Label: "后台保活较多", Tone: "neutral", Detail: fmt.Sprintf("息屏推送/底座同步累计 %d 分钟，已自动剥离出前台时长", rep.TotalBackgroundMinutes)})
	}
}
func formatMinutesBrief(mins int) string {
	if mins < 60 {
		return fmt.Sprintf("%d 分钟", mins)
	}
	if h, m := mins/60, mins%60; m == 0 {
		return fmt.Sprintf("%d 小时", h)
	} else {
		return fmt.Sprintf("%d 小时 %d 分钟", h, m)
	}
}
func buildOfflineDeviceProfileSummary(prof *DeviceProfileReport) string {
	if prof == nil || (prof.TotalForegroundMinutes == 0 && len(prof.TopApps) == 0) {
		return "当前统计周期内暂无足够的前景交互样本（仅有少量底层系统心跳或暂未产生主动上网行为）。"
	}
	windowLabel := "过去 24 小时"
	if prof.Range == ProfileRange7d {
		windowLabel = "过去 7 天"
	}
	roleLabel := cmp.Or(map[string]string{"desktop": "桌面主机", "mobile": "移动设备", "iot": "智能家居终端", "router": "下级路由器"}[prof.DeviceRole], "局域网终端")
	var parts []string
	if prof.IsNatSubRouter {
		parts = append(parts, fmt.Sprintf("该节点为下级路由 NAT 汇总出口，%s累计前台活跃 %s。", windowLabel, formatMinutesBrief(prof.TotalForegroundMinutes)))
	} else {
		parts = append(parts, fmt.Sprintf("这台%s%s累计估算前台使用 %s。", roleLabel, windowLabel, formatMinutesBrief(prof.TotalForegroundMinutes)))
	}
	if len(prof.TopApps) > 0 {
		names := make([]string, 0, min(3, len(prof.TopApps)))
		for _, a := range prof.TopApps[:min(3, len(prof.TopApps))] {
			names = append(names, fmt.Sprintf("%s（%s）", a.AppName, formatMinutesBrief(a.ForegroundMinutes)))
		}
		parts = append(parts, "最常使用的应用为 "+strings.Join(names, "、")+"。")
	}
	if prof.PeakHourLabel != "" {
		parts = append(parts, "活跃高峰集中在 "+prof.PeakHourLabel+"。")
	}
	if prof.ProxySharePct >= 30 {
		parts = append(parts, fmt.Sprintf("出海代理分流占比约 %.0f%%。", prof.ProxySharePct))
	}
	return strings.Join(parts, "")
}
func (a *Advisor) SummarizeDeviceProfile(ctx context.Context, prof *DeviceProfileReport, callerIP string) *DeviceProfileAISummary {
	nowStr := time.Now().Format("15:04:05")
	if prof == nil {
		return &DeviceProfileAISummary{OK: true, Source: "builtin_profiler", Summary: buildOfflineDeviceProfileSummary(nil), GeneratedAt: nowStr}
	}
	cats := make([]map[string]any, 0, min(5, len(prof.Categories)))
	for _, c := range prof.Categories[:min(5, len(prof.Categories))] {
		cats = append(cats, map[string]any{"label": c.Label, "minutes": c.Minutes, "share_pct": c.SharePct})
	}
	apps := make([]map[string]any, 0, min(6, len(prof.TopApps)))
	for _, app := range prof.TopApps[:min(6, len(prof.TopApps))] {
		apps = append(apps, map[string]any{"name": app.AppName, "category": app.CategoryLabel, "minutes": app.ForegroundMinutes, "sessions": app.Sessions, "longest_min": app.LongestSessionMin, "peak_period": app.PeakPeriod})
	}
	tags := make([]string, 0, len(prof.PersonaTags))
	for _, t := range prof.PersonaTags {
		tags = append(tags, t.Label)
	}
	payloadJSON, _ := json.Marshal(map[string]any{
		"device_role": cmp.Or(prof.DeviceRole, "unknown"), "range": string(prof.Range),
		"total_fg_minutes": prof.TotalForegroundMinutes, "total_bg_minutes": prof.TotalBackgroundMinutes,
		"proxy_share_pct": prof.ProxySharePct, "is_nat_sub_router": prof.IsNatSubRouter, "peak_hour": prof.PeakHourLabel,
		"categories": cats, "top_apps": apps, "persona_tags": tags,
	})
	sysPrompt := `你是一名家庭智能网关的使用行为分析助手。请根据以下【已彻底脱敏、无任何 IP/MAC/真实主机名】的终端统计摘要，用 2 句自然、克制、客观的中文总结这台设备的日常使用偏好、活跃作息及主要 App 停留特征（不超过 110 字）。不要编造输入中没有的应用名称，也不要输出 Markdown 标题。`
	var summary *DeviceProfileAISummary
	a.callFirstReachableEndpoint(ctx, callerIP, 25*time.Second, func(llmCtx context.Context, ep string) bool {
		if content, usedModel, err := a.callWithModelFallback(llmCtx, ep, sysPrompt, string(payloadJSON)); err == nil && strings.TrimSpace(content) != "" {
			summary = &DeviceProfileAISummary{OK: true, Source: "Magpie · " + shortModelLabel(usedModel), Summary: strings.TrimSpace(content), GeneratedAt: nowStr}
			return true
		}
		return false
	})
	if summary != nil {
		return summary
	}
	return &DeviceProfileAISummary{OK: true, Source: "builtin_profiler", Summary: buildOfflineDeviceProfileSummary(prof), GeneratedAt: nowStr}
}
