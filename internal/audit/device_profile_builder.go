// 文件职责：定义设备画像数据模型、基于 24h 滑动环形桶与 7 天日汇总的报告构建器及实时流融合。
package audit

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"

	"singctl/internal/config"
)

type DeviceProfileRange string

const (
	ProfileRangeToday      DeviceProfileRange = "today"
	ProfileRange24h        DeviceProfileRange = "24h"
	ProfileRange7d         DeviceProfileRange = "7d"
	profileRetentionDays                      = 7
	profileBitsetWords                        = 23 // ceil(1440 / 64)
	profileDayMinutes                         = 1440
	sessionMergeGapMinutes                    = 3
)

type DeviceAppStat struct {
	AppName           string             `json:"appName"`
	Category          AppCategory        `json:"category"`
	CategoryLabel     string             `json:"categoryLabel"`
	IsInfra           bool               `json:"isInfra"`
	ForegroundMinutes int                `json:"foregroundMinutes"`
	BackgroundMinutes int                `json:"backgroundMinutes"`
	Sessions          int                `json:"sessions"`
	AvgSessionMin     int                `json:"avgSessionMin"`
	LongestSessionMin int                `json:"longestSessionMin"`
	UploadBytes       int64              `json:"uploadBytes"`
	DownloadBytes     int64              `json:"downloadBytes"`
	BytesPerMinMB     float64            `json:"bytesPerMinMb,omitempty"`
	ProxySharePct     float64            `json:"proxySharePct,omitempty"`
	PrimaryOutbound   string             `json:"primaryOutbound,omitempty"`
	PeakPeriod        string             `json:"peakPeriod"`
	LastSeen          string             `json:"lastSeen,omitempty"`
	SampleTargets     []string           `json:"sampleTargets,omitempty"`
	CatalogSuffixes   []string           `json:"catalogSuffixes,omitempty"`
	Targets           []DeviceTargetStat `json:"targets,omitempty"`
	SessionsList      []string           `json:"sessionsList,omitempty"`
	LiveUploadBps     float64            `json:"liveUploadBps,omitempty"`
	LiveDownloadBps   float64            `json:"liveDownloadBps,omitempty"`
	ActiveConns       int                `json:"activeConns,omitempty"`
	IsFirstSeen       bool               `json:"isFirstSeen,omitempty"`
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
	DeviceIP               string                     `json:"deviceIp"`
	AssociatedIPs          []string                   `json:"associatedIps,omitempty"`
	MergedPeers            []DeviceMergedPeer         `json:"mergedPeers,omitempty"`
	Person                 *DevicePersonBinding       `json:"person,omitempty"`
	DeviceName             string                     `json:"deviceName"`
	DeviceMAC              string                     `json:"deviceMac,omitempty"`
	DeviceRole             string                     `json:"deviceRole"`
	AllowOverseas          bool                       `json:"allowOverseas"`
	Range                  DeviceProfileRange         `json:"range"`
	GeneratedAt            string                     `json:"generatedAt"`
	Codename               string                     `json:"codename,omitempty"`
	Fingerprint            DeviceFingerprint          `json:"fingerprint"`
	TotalForegroundMinutes int                        `json:"totalForegroundMinutes"`
	TotalBackgroundMinutes int                        `json:"totalBackgroundMinutes"`
	ActiveAppCount         int                        `json:"activeAppCount"`
	UploadBytes            int64                      `json:"uploadBytes"`
	DownloadBytes          int64                      `json:"downloadBytes"`
	ProxySharePct          float64                    `json:"proxySharePct"`
	IsNatSubRouter         bool                       `json:"isNatSubRouter"`
	PeakHourLabel          string                     `json:"peakHourLabel"`
	PersonaTags            []DevicePersonaTag         `json:"personaTags"`
	Categories             []DeviceCategoryStat       `json:"categories"`
	TopApps                []DeviceAppStat            `json:"topApps"`
	SystemApps             []DeviceAppStat            `json:"systemApps"`
	HourlyTimeline         []DeviceHourStat           `json:"hourlyTimeline"`
	DailyTrend             []DeviceDayStat            `json:"dailyTrend"`
	DailyAppBreakdown      map[string][]DeviceAppStat `json:"dailyAppBreakdown,omitempty"`
	LiveNow                []DeviceLiveApp            `json:"liveNow"`
	SessionsTimeline       []DeviceSessionBlock       `json:"sessionsTimeline"`
	Circadian              DeviceCircadianProfile     `json:"circadian"`
	Attention              DeviceAttentionProfile     `json:"attention"`
	HabitTransitions       []DeviceHabitTransition    `json:"habitTransitions"`
	Radar                  DeviceRadarScores          `json:"radar"`
	BaselineDrift          DeviceBaselineDrift        `json:"baselineDrift"`
	Shadow                 DeviceShadowProfile        `json:"shadow"`
	DeepPersona            DeepPersonaProfile         `json:"deepPersona"`
	FactualMetrics         *DeviceFactualMetrics      `json:"factualMetrics,omitempty"`
	Storage                DeviceProfileStorage       `json:"storage"`
	summaryOnly            bool
	todayBounds            todayWindowBounds
}

type persistedAppBitset struct {
	AppName                                string                     `json:"n"`
	Category                               AppCategory                `json:"c"`
	IsInfra                                bool                       `json:"i,omitempty"`
	EpochMinute                            int64                      `json:"em"`
	HourEpoch                              int64                      `json:"he,omitempty"`
	Bits                                   [profileBitsetWords]uint64 `json:"b"`
	HourlyUpBytes                          [24]int64                  `json:"hub,omitempty"`
	HourlyDownBytes                        [24]int64                  `json:"hdb,omitempty"`
	HourlyProxyBytes                       [24]int64                  `json:"hpb,omitempty"`
	HourlyDirectBytes                      [24]int64                  `json:"hrb,omitempty"`
	HourlyBgMins                           [24]uint8                  `json:"hb,omitempty"`
	UploadBytes                            int64                      `json:"up,omitempty"`
	DownloadBytes                          int64                      `json:"dn,omitempty"`
	BgMinutes                              int                        `json:"bg,omitempty"`
	LastSeenUnix                           int64                      `json:"ls,omitempty"`
	LastOutbound                           string                     `json:"ob,omitempty"`
	SampleTargets                          []string                   `json:"st,omitempty"`
	TargetBytes                            map[string]int64           `json:"tb,omitempty"`
	curBucketMin, curUpBytes, curDownBytes int64
	lastBgRecorded                         int64
	curNewConns                            int
	curMinCV                               float64
}

type persistedDeviceProfile struct {
	DeviceIP              string                         `json:"ip"`
	AssociatedIPs         []string                       `json:"ips,omitempty"`
	DeviceName            string                         `json:"name,omitempty"`
	DeviceMAC             string                         `json:"mac,omitempty"`
	DeviceRole            string                         `json:"role,omitempty"`
	EpochMinute           int64                          `json:"em"`
	HourEpoch             int64                          `json:"he,omitempty"`
	OnlineEpochMin        int64                          `json:"oe,omitempty"`
	OnlineBits            [profileBitsetWords]uint64     `json:"ob,omitempty"`
	HourlyActiveMins      [24]uint8                      `json:"hm"`
	HourlyKB              [24]uint32                     `json:"hk"`
	HourlyProxyBytes      [24]int64                      `json:"hpb,omitempty"`
	HourlyDirectBytes     [24]int64                      `json:"hdb,omitempty"`
	HourlyShadowUpBytes   [24]int64                      `json:"hsu,omitempty"`
	HourlyShadowDownBytes [24]int64                      `json:"hsd,omitempty"`
	ProxyBytes            int64                          `json:"pb,omitempty"`
	DirectBytes           int64                          `json:"db,omitempty"`
	ShadowTargets         map[string]int64               `json:"sht,omitempty"`
	Apps                  map[string]*persistedAppBitset `json:"apps,omitempty"`
	UpdatedUnix           int64                          `json:"ut,omitempty"`
	lastDevFgMin          int64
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
	ProxyBytes    int64       `json:"pb,omitempty"`
	DirectBytes   int64       `json:"db,omitempty"`
	PeriodMins    [4]uint16   `json:"pm,omitempty"`
	PeakPeriod    string      `json:"pp,omitempty"`
	LastOutbound  string      `json:"ob,omitempty"`
	SampleTargets []string    `json:"st,omitempty"`
	LastSeenUnix  int64       `json:"ls,omitempty"`
	LastMinute    int64       `json:"lt,omitempty"`
	LastBgMinute  int64       `json:"lb,omitempty"`
	CurRunMins    int         `json:"cr,omitempty"`
}

type dailyDeviceRollup struct {
	DeviceIP         string                     `json:"ip"`
	AssociatedIPs    []string                   `json:"ips,omitempty"`
	DeviceName       string                     `json:"name,omitempty"`
	DeviceMAC        string                     `json:"mac,omitempty"`
	DeviceRole       string                     `json:"role,omitempty"`
	FgMins           int                        `json:"fg,omitempty"`
	UploadBytes      int64                      `json:"up,omitempty"`
	DownloadBytes    int64                      `json:"dn,omitempty"`
	ProxyBytes       int64                      `json:"pb,omitempty"`
	DirectBytes      int64                      `json:"db,omitempty"`
	ShadowUpBytes    int64                      `json:"sup,omitempty"`
	ShadowDownBytes  int64                      `json:"sdn,omitempty"`
	HourlyActiveMins [24]uint8                  `json:"hm,omitempty"`
	ActiveQtrMins    string                     `json:"qm,omitempty"`
	OnlineQtrMask    string                     `json:"oq,omitempty"`
	HourlyKB         [24]uint32                 `json:"hk,omitempty"`
	FirstFgMin       int16                      `json:"ff,omitempty"`
	LastFgMinOfDay   int16                      `json:"lf,omitempty"`
	FirstApp         string                     `json:"fa,omitempty"`
	LastApp          string                     `json:"la,omitempty"`
	LastFgMinute     int64                      `json:"lt,omitempty"`
	Apps             map[string]*dailyAppRollup `json:"apps,omitempty"`
}

type dailyProfileSnapshot struct {
	Date    string                        `json:"date"`
	Devices map[string]*dailyDeviceRollup `json:"devices,omitempty"`
}

type persistedProfileHistory struct {
	SchemaVersion            int                              `json:"schemaVersion,omitempty"`
	UpdatedUnix              int64                            `json:"updatedUnix,omitempty"`
	Days                     map[string]*dailyProfileSnapshot `json:"days,omitempty"`
	IdentityLinks            []profileIdentityLink            `json:"identityLinks,omitempty"`
	IdentityExclusions       []profileIdentityExclusion       `json:"identityExclusions,omitempty"`
	PendingPolicyRevocations []IdentityPolicyRevocation       `json:"pendingPolicyRevocations,omitempty"`
}

func normalizeProfileRange(rng DeviceProfileRange) DeviceProfileRange {
	switch rng {
	case ProfileRangeToday, ProfileRange7d:
		return rng
	default:
		return ProfileRange24h
	}
}

func (c *Collector) BuildDeviceProfile(_ context.Context, cfg *config.Config, deviceIP string, rng DeviceProfileRange) *DeviceProfileReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTimeLocked()
	env := c.prepareProfileBuildEnvLocked(cfg, now)
	return c.buildDeviceProfileInternalLocked(env, deviceIP, normalizeProfileRange(rng), false)
}

func (c *Collector) buildDeviceProfileInternalLocked(env *profileBuildEnv, deviceIP string, rng DeviceProfileRange, summaryOnly bool) *DeviceProfileReport {
	normIP := strings.TrimSpace(deviceIP)
	cluster := env.identityPlan.clusterForIP(normIP)
	if cluster != nil {
		normIP = cluster.primaryIP
	}
	if cached := c.lookupCachedDeviceProfileLocked(normIP, rng); cached != nil {
		return cached
	}
	cfg, hist := env.cfg, env.hist
	hourly := make([]DeviceHourStat, 24)
	for h := range 24 {
		hourly[h].Hour = h
	}
	histDays := 0
	if hist != nil {
		histDays = len(hist.Days)
	}
	allowOverseas := cfg == nil || cfg.Audit.IsDeviceOverseasAllowed(normIP)
	rep := &DeviceProfileReport{
		DeviceIP: normIP, DeviceName: normIP, DeviceRole: "unknown", AllowOverseas: allowOverseas,
		Range: rng, GeneratedAt: env.generatedAt, summaryOnly: summaryOnly,
		PersonaTags: []DevicePersonaTag{}, Categories: []DeviceCategoryStat{}, TopApps: []DeviceAppStat{}, SystemApps: []DeviceAppStat{},
		HourlyTimeline: hourly, DailyTrend: []DeviceDayStat{}, LiveNow: []DeviceLiveApp{},
		SessionsTimeline: []DeviceSessionBlock{}, HabitTransitions: []DeviceHabitTransition{},
		BaselineDrift: DeviceBaselineDrift{Anomalies: []DeviceBehaviorAnomaly{}},
		Shadow:        DeviceShadowProfile{TopShadowTargets: []DeviceTargetStat{}},
		Storage:       DeviceProfileStorage{RetentionDays: profileRetentionDays, HistoryDays: histDays, HistoryBytes: env.histBytes, MaxHistoryBytes: cmp.Or(c.profileHistoryMaxBytes, DefaultProfileHistoryMaxBytes), AutoCleanup: true},
	}
	name, mac, role, devProf, assoc, peers := resolveDeviceProfileState(env, cluster, normIP)
	rep.DeviceName, rep.DeviceMAC, rep.DeviceRole = name, mac, role
	rep.AssociatedIPs, rep.MergedPeers = assoc, peers
	rep.Person = c.resolveDevicePersonBindingLocked(env, normIP, assoc)
	rep.IsNatSubRouter = isLikelyNatSubRouter(role, normIP, env, devProf)

	windowStartMin := max(int64(0), env.curMin-(profileDayMinutes-1))
	windowStartLocalHour := env.curLocalHour - 23
	if rng == ProfileRangeToday {
		windowStartMin = env.todayStartMin
		windowStartLocalHour = env.todayStartLocalHour
	}

	var scratch behavioralWindowScratch
	var todayBlocks []DeviceSessionBlock
	if rng == ProfileRange7d {
		populateProfileFrom7dFast(rep, env, devProf, normIP, mac)
		if devProf != nil {
			for _, app := range devProf.Apps {
				todayBlocks = append(todayBlocks, extractTodaySessionBlocksOnly(app, env.todayStartMin, env.curMin, env.tzOffMin, env.useFastTZ, env.loc, &rep.todayBounds, !summaryOnly)...)
			}
		}
	} else {
		scratch.windowStartMin = windowStartMin
		scratch.windowLen = int(min(int64(profileDayMinutes), env.curMin-windowStartMin+1))
		todayBlocks = populateProfileFromWindowFast(rep, env, devProf, windowStartMin, windowStartLocalHour, &scratch)
	}

	c.enrichProfileLiveAndShadowFastLocked(env, rep, devProf, normIP, mac)
	finalizeProfileMetricsFast(rep, env, devProf, normIP, mac, windowStartMin, &scratch, todayBlocks)
	if !summaryOnly {
		c.storeCachedDeviceProfileLocked(normIP, rng, rep)
	}
	return rep
}

func profileMatchesDevice(itemIP, itemMAC string, assocIPs []string, wantIP, wantMAC string) bool {
	if itemIP != "" && itemIP == wantIP {
		return true
	}
	if wantMAC != "" && itemMAC != "" && strings.EqualFold(itemMAC, wantMAC) {
		return true
	}
	return wantIP != "" && slices.Contains(assocIPs, wantIP)
}

func findByIPOrMAC[V comparable](m map[string]V, ip, mac string, getIP, getMAC func(V) string) V {
	var zero V
	if len(m) == 0 {
		return zero
	}
	if mac != "" {
		if v := m["mac:"+strings.ToLower(strings.TrimSpace(mac))]; v != zero {
			return v
		}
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
	if p := findByIPOrMAC(profiles, ip, mac, func(p *persistedDeviceProfile) string { return p.DeviceIP }, func(p *persistedDeviceProfile) string { return p.DeviceMAC }); p != nil {
		return p
	}
	for _, p := range profiles {
		if p != nil && slices.Contains(p.AssociatedIPs, ip) {
			return p
		}
	}
	return nil
}

func findDailyDeviceRollup(devices map[string]*dailyDeviceRollup, ip, mac string) *dailyDeviceRollup {
	if d := findByIPOrMAC(devices, ip, mac, func(d *dailyDeviceRollup) string { return d.DeviceIP }, func(d *dailyDeviceRollup) string { return d.DeviceMAC }); d != nil {
		return d
	}
	for _, d := range devices {
		if d != nil && slices.Contains(d.AssociatedIPs, ip) {
			return d
		}
	}
	return nil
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
			if dr := findDailyDeviceRollup(snap.Devices, ip, mac); dr != nil {
				rawName, mac = cmp.Or(rawName, dr.DeviceName), cmp.Or(mac, strings.ToLower(strings.TrimSpace(dr.DeviceMAC)))
			}
		}
	}
	friendly := FormatFriendlyDeviceName(cfg, ip, mac, cmp.Or(rawName, ip))
	return cmp.Or(friendly, ip), mac, InferDeviceRole(friendly)
}

func sumValidHours(hourEpoch, startLocalHour, curLocalHour int64, fn func(slot int)) {
	if hourEpoch == 0 {
		return
	}
	fromH := max(startLocalHour, curLocalHour-23)
	toH := min(curLocalHour, hourEpoch)
	if toH < fromH {
		return
	}
	for h := fromH; h <= toH; h++ {
		slot := ((int(h) % 24) + 24) % 24
		fn(slot)
	}
}

func appWindowStats(app *persistedAppBitset, windowStartMin, startLocalHour, curLocalHour int64) (up, down, proxyB, directB int64, bgMins int) {
	if app == nil {
		return
	}
	if app.HourEpoch > 0 {
		sumValidHours(app.HourEpoch, startLocalHour, curLocalHour, func(s int) {
			up += app.HourlyUpBytes[s]
			down += app.HourlyDownBytes[s]
			proxyB += app.HourlyProxyBytes[s]
			directB += app.HourlyDirectBytes[s]
			bgMins += int(app.HourlyBgMins[s])
		})
		return
	}
	if app.EpochMinute >= windowStartMin {
		return app.UploadBytes, app.DownloadBytes, 0, 0, app.BgMinutes
	}
	return 0, 0, 0, 0, 0
}

func buildTargetStatsFromMap(m map[string]int64, isUnknown bool) []DeviceTargetStat {
	if len(m) == 0 {
		return nil
	}
	out := make([]DeviceTargetStat, 0, len(m))
	for t, b := range m {
		if b > 0 || t != "" {
			out = append(out, DeviceTargetStat{Target: t, Bytes: b, IsUnknown: isUnknown})
		}
	}
	slices.SortFunc(out, func(a, b DeviceTargetStat) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Target, b.Target))
	})
	if len(out) > 15 {
		out = out[:15]
	}
	return out
}

func populateProfileFromWindowFast(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	windowStartMin, windowStartLocalHour int64,
	scratch *behavioralWindowScratch,
) []DeviceSessionBlock {
	if devProf == nil {
		return nil
	}
	// 按查询窗口对齐 24 小时时间轴：today 仅展示今日 00:00..当前小时，24h 展示近 24 小时滚动窗口（与 TotalForegroundMinutes 一致）
	if devProf.HourEpoch > 0 {
		sumValidHours(devProf.HourEpoch, windowStartLocalHour, env.curLocalHour, func(s int) {
			rep.HourlyTimeline[s].Bytes = int64(devProf.HourlyKB[s]) * 1024
			rep.Shadow.OffScreenUploadBytes += devProf.HourlyShadowUpBytes[s]
			rep.Shadow.OffScreenDownloadBytes += devProf.HourlyShadowDownBytes[s]
		})
	} else if devProf.EpochMinute >= windowStartMin {
		if windowStartLocalHour == env.todayStartLocalHour {
			curH := env.now.Hour()
			for h := 0; h <= curH && h < 24; h++ {
				rep.HourlyTimeline[h].Bytes = int64(devProf.HourlyKB[h]) * 1024
			}
		} else {
			for h := range 24 {
				rep.HourlyTimeline[h].Bytes = int64(devProf.HourlyKB[h]) * 1024
			}
		}
	}

	var devProxySum, devDirectSum int64
	if devProf.HourEpoch > 0 {
		sumValidHours(devProf.HourEpoch, windowStartLocalHour, env.curLocalHour, func(s int) {
			devProxySum += devProf.HourlyProxyBytes[s]
			devDirectSum += devProf.HourlyDirectBytes[s]
		})
	} else if devProf.EpochMinute >= windowStartMin {
		devProxySum, devDirectSum = devProf.ProxyBytes, devProf.DirectBytes
	}

	// 按应用名字典序遍历，确保单次位图扫描写入 scratch.firstApp 时直接得到每分钟字典序最小应用
	appList := make([]*persistedAppBitset, 0, len(devProf.Apps))
	for _, app := range devProf.Apps {
		if app != nil {
			appList = append(appList, app)
		}
	}
	slices.SortFunc(appList, func(a, b *persistedAppBitset) int {
		return cmp.Compare(a.AppName, b.AppName)
	})
	if scratch != nil {
		scratch.appNames = make([]string, len(appList))
		for i, a := range appList {
			scratch.appNames[i] = a.AppName
		}
	}

	var winUnion [profileBitsetWords]uint64
	var allTodayBlocks []DeviceSessionBlock
	needDetail := !rep.summaryOnly
	if needDetail {
		allTodayBlocks = make([]DeviceSessionBlock, 0, min(128, len(appList)*4))
	}
	for i, app := range appList {
		appIdx := uint8(min(255, i))
		scan := scanAppWindowSinglePass(
			app, windowStartMin, env.todayStartMin, env.curMin,
			env.tzOffMin, env.useFastTZ, env.loc,
			&winUnion, scratch, appIdx,
			needDetail, needDetail, &allTodayBlocks, &rep.todayBounds,
		)
		upB, downB, appProxyB, appDirectB, bgMins := appWindowStats(app, windowStartMin, windowStartLocalHour, env.curLocalHour)
		if scan.fgMins == 0 && bgMins == 0 && upB == 0 && downB == 0 {
			continue
		}
		var appProxyPct float64
		if appProxyB+appDirectB > 0 {
			appProxyPct = math.Round((float64(appProxyB)/float64(appProxyB+appDirectB))*1000) / 10
		}
		var targets []DeviceTargetStat
		if needDetail || app.AppName == defaultUnclassifiedWebsiteApp {
			targets = buildTargetStatsFromMap(app.TargetBytes, app.AppName == defaultUnclassifiedWebsiteApp)
			if len(targets) == 0 && len(app.SampleTargets) > 0 {
				for _, st := range app.SampleTargets {
					targets = append(targets, DeviceTargetStat{Target: st, IsUnknown: app.AppName == defaultUnclassifiedWebsiteApp})
				}
			}
		}
		var sampleTargets []string
		if needDetail {
			sampleTargets = slices.Clone(app.SampleTargets)
		}
		stat := DeviceAppStat{
			AppName: app.AppName, Category: app.Category, CategoryLabel: CategoryDisplayLabel(app.Category),
			IsInfra: app.IsInfra, ForegroundMinutes: scan.fgMins, BackgroundMinutes: bgMins,
			Sessions: scan.sessions, AvgSessionMin: scan.avgSess, LongestSessionMin: scan.longest,
			UploadBytes: upB, DownloadBytes: downB, ProxySharePct: appProxyPct, PrimaryOutbound: app.LastOutbound,
			PeakPeriod: scan.peakPeriod, SampleTargets: sampleTargets, Targets: targets, SessionsList: scan.todayLabels,
		}
		if needDetail && app.LastSeenUnix > 0 {
			stat.LastSeen = formatClockHMSFast(app.LastSeenUnix, env.tzOffMin, env.useFastTZ, env.loc)
		}
		rep.UploadBytes, rep.DownloadBytes, rep.TotalBackgroundMinutes = rep.UploadBytes+upB, rep.DownloadBytes+downB, rep.TotalBackgroundMinutes+bgMins
		if app.IsInfra || scan.fgMins == 0 {
			rep.SystemApps = append(rep.SystemApps, stat)
		} else {
			rep.TopApps = append(rep.TopApps, stat)
		}
	}
	populateHourlyFgFromBitset(rep.HourlyTimeline, &winUnion, windowStartMin, env.curMin, env.tzOffMin, env.useFastTZ, env.loc)
	rep.TotalForegroundMinutes = popcountBitset(&winUnion)
	tot := devProxySum + devDirectSum
	if rep.UploadBytes+rep.DownloadBytes == 0 && tot > 0 {
		rep.DownloadBytes = tot
	}
	if tot > 0 {
		rep.ProxySharePct = math.Round((float64(devProxySum)/float64(tot))*1000) / 10
	}
	return allTodayBlocks
}

func mergeAggApp(agg map[string]*DeviceAppStat, a DeviceAppStat) {
	cur := agg[a.AppName]
	if cur == nil {
		cp := a
		cp.SampleTargets = slices.Clone(a.SampleTargets)
		cp.Targets = slices.Clone(a.Targets)
		agg[a.AppName] = &cp
		return
	}
	cur.ForegroundMinutes, cur.BackgroundMinutes, cur.Sessions = cur.ForegroundMinutes+a.ForegroundMinutes, cur.BackgroundMinutes+a.BackgroundMinutes, cur.Sessions+max(0, a.Sessions)
	cur.LongestSessionMin = max(cur.LongestSessionMin, a.LongestSessionMin)
	cur.UploadBytes, cur.DownloadBytes, cur.PeakPeriod = cur.UploadBytes+a.UploadBytes, cur.DownloadBytes+a.DownloadBytes, cmp.Or(cur.PeakPeriod, a.PeakPeriod)
	cur.PrimaryOutbound = cmp.Or(a.PrimaryOutbound, cur.PrimaryOutbound)
	for _, t := range a.SampleTargets {
		if t != "" && !slices.Contains(cur.SampleTargets, t) && len(cur.SampleTargets) < 8 {
			cur.SampleTargets = append(cur.SampleTargets, t)
		}
	}
}

func populateProfileFrom7dFast(rep *DeviceProfileReport, env *profileBuildEnv, liveTodayDev *persistedDeviceProfile, ip, mac string) {
	hist, now, todayStr := env.hist, env.now, env.todayStr
	liveTodayAppFg := make(map[string]int)
	liveAppTargets := make(map[string][]DeviceTargetStat)
	if liveTodayDev != nil {
		for _, app := range liveTodayDev.Apps {
			if app == nil {
				continue
			}
			if cnt := countActiveBitsInRange(app, env.todayStartMin, env.curMin); cnt > 0 {
				liveTodayAppFg[app.AppName] = cnt
			}
			if len(app.TargetBytes) > 0 {
				liveAppTargets[app.AppName] = buildTargetStatsFromMap(app.TargetBytes, app.AppName == defaultUnclassifiedWebsiteApp)
			}
		}
	}
	aggApps := make(map[string]*DeviceAppStat)
	appProxyBytes := make(map[string]int64)
	appDirectBytes := make(map[string]int64)
	var proxySum, directSum int64
	rep.DailyTrend = make([]DeviceDayStat, 0, profileRetentionDays)
	rep.DailyAppBreakdown = make(map[string][]DeviceAppStat, profileRetentionDays)

	for offset := profileRetentionDays - 1; offset >= 0; offset-- {
		dStr := now.AddDate(0, 0, -offset).Format("2006-01-02")
		dayStat := DeviceDayStat{Date: dStr}
		var dr *dailyDeviceRollup
		if hist != nil && hist.Days[dStr] != nil {
			if cl := env.identityPlan.clusterForIP(ip); cl != nil {
				dr = mergeDailyRollupsForCluster(hist.Days[dStr].Devices, cl)
			} else {
				dr = findDailyDeviceRollup(hist.Days[dStr].Devices, ip, mac)
			}
		}
		var topDayApp string
		var topDayMins int
		var dayApps []DeviceAppStat
		addApp := func(a DeviceAppStat, pB, dB int64) {
			if !a.IsInfra && a.ForegroundMinutes > topDayMins {
				topDayMins, topDayApp = a.ForegroundMinutes, a.AppName
			}
			appProxyBytes[a.AppName] += pB
			appDirectBytes[a.AppName] += dB
			mergeAggApp(aggApps, a)
			if !a.IsInfra && (a.ForegroundMinutes > 0 || a.UploadBytes+a.DownloadBytes > 0) {
				dayApps = append(dayApps, a)
			}
		}
		if dr != nil {
			dayStat.ForegroundMinutes, dayStat.UploadBytes, dayStat.DownloadBytes = dr.FgMins, dr.UploadBytes, dr.DownloadBytes
			proxySum, directSum = proxySum+dr.ProxyBytes, directSum+dr.DirectBytes
			rep.Shadow.OffScreenUploadBytes += dr.ShadowUpBytes
			rep.Shadow.OffScreenDownloadBytes += dr.ShadowDownBytes
			for h := range 24 {
				rep.HourlyTimeline[h].ForegroundMinutes += int(dr.HourlyActiveMins[h])
				rep.HourlyTimeline[h].Bytes += int64(dr.HourlyKB[h]) * 1024
			}
			for _, a := range dr.Apps {
				if a == nil {
					continue
				}
				fg := a.FgMins
				if dStr == todayStr && liveTodayAppFg[a.AppName] > fg {
					fg = liveTodayAppFg[a.AppName]
				}
				peakP := a.PeakPeriod
				if a.PeriodMins != [4]uint16{} {
					peakP = peakPeriodFromCounts(a.PeriodMins, 0)
				}
				stat := DeviceAppStat{
					AppName: a.AppName, Category: a.Category, CategoryLabel: CategoryDisplayLabel(a.Category),
					IsInfra: a.IsInfra, ForegroundMinutes: fg, BackgroundMinutes: a.BgMins, Sessions: max(0, a.Sessions),
					LongestSessionMin: a.LongestMin, UploadBytes: a.UploadBytes, DownloadBytes: a.DownloadBytes,
					PrimaryOutbound: a.LastOutbound, PeakPeriod: peakP, SampleTargets: slices.Clone(a.SampleTargets),
				}
				if a.ProxyBytes+a.DirectBytes > 0 {
					stat.ProxySharePct = math.Round((float64(a.ProxyBytes)/float64(a.ProxyBytes+a.DirectBytes))*1000) / 10
				}
				addApp(stat, a.ProxyBytes, a.DirectBytes)
			}
			if dStr == todayStr && topDayMins > dayStat.ForegroundMinutes {
				dayStat.ForegroundMinutes = topDayMins
			}
		} else if dStr == todayStr && liveTodayDev != nil {
			tmpRep := DeviceProfileReport{HourlyTimeline: make([]DeviceHourStat, 24)}
			populateProfileFromWindowFast(&tmpRep, env, liveTodayDev, env.todayStartMin, env.todayStartLocalHour, nil)
			dayStat.ForegroundMinutes, dayStat.UploadBytes, dayStat.DownloadBytes = tmpRep.TotalForegroundMinutes, tmpRep.UploadBytes, tmpRep.DownloadBytes
			rep.Shadow.OffScreenUploadBytes += tmpRep.Shadow.OffScreenUploadBytes
			rep.Shadow.OffScreenDownloadBytes += tmpRep.Shadow.OffScreenDownloadBytes
			for h := range 24 {
				rep.HourlyTimeline[h].ForegroundMinutes += tmpRep.HourlyTimeline[h].ForegroundMinutes
				rep.HourlyTimeline[h].Bytes += tmpRep.HourlyTimeline[h].Bytes
			}
			for _, list := range [][]DeviceAppStat{tmpRep.TopApps, tmpRep.SystemApps} {
				for _, a := range list {
					addApp(a, 0, 0)
				}
			}
		}
		dayStat.TopApp, dayStat.TopAppMinutes = topDayApp, topDayMins
		rep.TotalForegroundMinutes, rep.UploadBytes, rep.DownloadBytes = rep.TotalForegroundMinutes+dayStat.ForegroundMinutes, rep.UploadBytes+dayStat.UploadBytes, rep.DownloadBytes+dayStat.DownloadBytes
		rep.DailyTrend = append(rep.DailyTrend, dayStat)
		if len(dayApps) > 0 {
			sortDeviceAppStats(dayApps)
			if len(dayApps) > 6 {
				dayApps = dayApps[:6]
			}
			rep.DailyAppBreakdown[dStr] = dayApps
		}
	}
	for _, stat := range aggApps {
		if stat.Sessions > 0 && stat.ForegroundMinutes > 0 {
			stat.AvgSessionMin = max(1, int(math.Round(float64(stat.ForegroundMinutes)/float64(stat.Sessions))))
		}
		if pB, dB := appProxyBytes[stat.AppName], appDirectBytes[stat.AppName]; pB+dB > 0 {
			stat.ProxySharePct = math.Round((float64(pB)/float64(pB+dB))*1000) / 10
		}
		if len(liveAppTargets[stat.AppName]) > 0 {
			stat.Targets = liveAppTargets[stat.AppName]
		} else if len(stat.SampleTargets) > 0 {
			for _, st := range stat.SampleTargets {
				stat.Targets = append(stat.Targets, DeviceTargetStat{Target: st, IsUnknown: stat.AppName == defaultUnclassifiedWebsiteApp})
			}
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

func (c *Collector) enrichProfileLiveAndShadowFastLocked(
	env *profileBuildEnv,
	rep *DeviceProfileReport,
	devProf *persistedDeviceProfile,
	normIP, mac string,
) {
	store := env.store
	isLiveWindow := env.isLiveWindow
	needDetail := !rep.summaryOnly
	var liveMap map[string]*DeviceAppStat
	var flowTargets map[string]DeviceTargetStat
	var shadowMap map[string]DeviceTargetStat
	if needDetail {
		flowTargets = make(map[string]DeviceTargetStat)
		shadowMap = make(map[string]DeviceTargetStat)
		if devProf != nil {
			for tgt, b := range devProf.ShadowTargets {
				if b > 0 {
					shadowMap[tgt] = DeviceTargetStat{Target: tgt, Bytes: b, UploadBytes: b, IsUnknown: true}
				}
			}
		}
	}

	processFlow := func(it *indexedProfileFlow) {
		if it == nil || it.blocked {
			return
		}
		entry := it.entry
		if it.threat == ThreatHighRisk {
			rep.Shadow.HighRiskFlows++
		} else if it.threat == ThreatSuspicious {
			rep.Shadow.SuspiciousFlows++
		}
		if it.pcdnKind != "" {
			rep.Shadow.PCDNFlows++
		}
		rep.Shadow.MaxSecurityScore = max(rep.Shadow.MaxSecurityScore, it.secScore)
		rep.Shadow.MaxPrivacyScore = max(rep.Shadow.MaxPrivacyScore, it.privScore)

		if needDetail {
			if tKey := it.targetLower; tKey != "" {
				flowTargets[tKey] = DeviceTargetStat{
					Target:        entry.Target,
					Bytes:         entry.UploadBytes + entry.DownloadBytes,
					UploadBytes:   entry.UploadBytes,
					DownloadBytes: entry.DownloadBytes,
					Outbound:      entry.Outbound,
					RiskScore:     it.riskScore,
				}
				if it.riskScore >= 35 || it.pcdnKind != "" || entry.IsDirectIP {
					shadowMap[tKey] = DeviceTargetStat{
						Target:        entry.Target,
						Bytes:         entry.UploadBytes + entry.DownloadBytes,
						UploadBytes:   entry.UploadBytes,
						DownloadBytes: entry.DownloadBytes,
						IsUnknown:     entry.IsDirectIP,
						Outbound:      entry.Outbound,
						RiskScore:     it.riskScore,
					}
				}
			}
		}

		if isLiveWindow {
			details := c.flowActiveDetails[entry.Key]
			lr := c.flowLiveRates[entry.Key]
			if len(details) > 0 || lr.upBps > 0 || lr.downBps > 0 {
				if liveMap == nil {
					liveMap = make(map[string]*DeviceAppStat, 4)
				}
				cat := store.ClassifyApp(entry.Target, entry.DestIP, entry.Rule, entry.RawHost)
				appName := cmp.Or(cat.Name, defaultUnclassifiedWebsiteApp)
				la := liveMap[appName]
				if la == nil {
					la = &DeviceAppStat{
						AppName:         appName,
						Category:        cmp.Or(cat.Category, AppCategoryOther),
						CategoryLabel:   CategoryDisplayLabel(cmp.Or(cat.Category, AppCategoryOther)),
						PrimaryOutbound: entry.Outbound,
						SampleTargets:   []string{entry.Target},
					}
					liveMap[appName] = la
				}
				la.ActiveConns += max(1, len(details))
				la.LiveUploadBps += lr.upBps
				la.LiveDownloadBps += lr.downBps
				la.PrimaryOutbound = cmp.Or(entry.Outbound, la.PrimaryOutbound)
				if len(entry.Chains) > 0 && len(la.CatalogSuffixes) == 0 {
					la.CatalogSuffixes = slices.Clone(entry.Chains)
				}
			}
		}
	}

	if idx := env.flowIdx; idx != nil && idx.totalFlows > 0 {
		macLow := strings.ToLower(strings.TrimSpace(mac))
		ipBucket := idx.byIP[normIP]
		var macBucket []*indexedProfileFlow
		if macLow != "" {
			macBucket = idx.byMAC[macLow]
		}
		hasExtraAssoc := false
		for _, aip := range rep.AssociatedIPs {
			if aip != "" && aip != normIP && len(idx.byIP[aip]) > 0 {
				hasExtraAssoc = true
				break
			}
		}
		if !hasExtraAssoc && len(macBucket) == 0 {
			for _, it := range ipBucket {
				processFlow(it)
			}
		} else if !hasExtraAssoc && len(ipBucket) == 0 {
			for _, it := range macBucket {
				processFlow(it)
			}
		} else {
			seen := make(map[*indexedProfileFlow]struct{}, len(ipBucket)+len(macBucket))
			visit := func(list []*indexedProfileFlow) {
				for _, it := range list {
					if _, dup := seen[it]; !dup {
						seen[it] = struct{}{}
						processFlow(it)
					}
				}
			}
			visit(ipBucket)
			visit(macBucket)
			for _, aip := range rep.AssociatedIPs {
				if aip != "" && aip != normIP {
					visit(idx.byIP[aip])
				}
			}
		}
	}

	for i := range rep.TopApps {
		a := &rep.TopApps[i]
		if la := liveMap[a.AppName]; la != nil {
			a.LiveUploadBps = math.Round(la.LiveUploadBps*10) / 10
			a.LiveDownloadBps = math.Round(la.LiveDownloadBps*10) / 10
			a.ActiveConns = la.ActiveConns
			a.PrimaryOutbound = cmp.Or(la.PrimaryOutbound, a.PrimaryOutbound)
		}
		for ti := range a.Targets {
			if ft, ok := flowTargets[strings.ToLower(a.Targets[ti].Target)]; ok {
				a.Targets[ti].UploadBytes = cmp.Or(ft.UploadBytes, a.Targets[ti].UploadBytes)
				a.Targets[ti].DownloadBytes = cmp.Or(ft.DownloadBytes, a.Targets[ti].DownloadBytes)
				a.Targets[ti].Outbound = cmp.Or(ft.Outbound, a.Targets[ti].Outbound)
				a.Targets[ti].RiskScore = ft.RiskScore
			}
		}
	}

	if len(liveMap) > 0 {
		liveList := make([]DeviceLiveApp, 0, len(liveMap))
		for _, la := range liveMap {
			var sampleT string
			if len(la.SampleTargets) > 0 {
				sampleT = la.SampleTargets[0]
			}
			liveList = append(liveList, DeviceLiveApp{
				AppName:       la.AppName,
				Category:      string(la.Category),
				CategoryLabel: la.CategoryLabel,
				Outbound:      la.PrimaryOutbound,
				Chains:        la.CatalogSuffixes,
				UploadBps:     math.Round(la.LiveUploadBps*10) / 10,
				DownloadBps:   math.Round(la.LiveDownloadBps*10) / 10,
				ActiveConns:   la.ActiveConns,
				SampleTarget:  sampleT,
			})
		}
		slices.SortFunc(liveList, func(a, b DeviceLiveApp) int {
			return cmp.Or(cmp.Compare(b.DownloadBps+b.UploadBps, a.DownloadBps+a.UploadBps), cmp.Compare(b.ActiveConns, a.ActiveConns), cmp.Compare(a.AppName, b.AppName))
		})
		if len(liveList) > 6 {
			liveList = liveList[:6]
		}
		rep.LiveNow = liveList
	}

	rep.Shadow.BackgroundMinutes = rep.TotalBackgroundMinutes
	if len(shadowMap) > 0 {
		shadowList := make([]DeviceTargetStat, 0, len(shadowMap))
		for _, st := range shadowMap {
			shadowList = append(shadowList, st)
		}
		slices.SortFunc(shadowList, func(a, b DeviceTargetStat) int {
			return cmp.Or(cmp.Compare(b.RiskScore, a.RiskScore), cmp.Compare(b.UploadBytes, a.UploadBytes), cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Target, b.Target))
		})
		if len(shadowList) > 12 {
			shadowList = shadowList[:12]
		}
		rep.Shadow.TopShadowTargets = shadowList
	}
}

func sortDeviceAppStats(list []DeviceAppStat) {
	slices.SortFunc(list, func(a, b DeviceAppStat) int {
		return cmp.Or(cmp.Compare(b.ForegroundMinutes, a.ForegroundMinutes), cmp.Compare(b.DownloadBytes+b.UploadBytes, a.DownloadBytes+a.UploadBytes), cmp.Compare(b.BackgroundMinutes, a.BackgroundMinutes), cmp.Compare(a.AppName, b.AppName))
	})
}

func finalizeProfileMetricsFast(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	ip, mac string,
	windowStartMin int64,
	scratch *behavioralWindowScratch,
	todayBlocks []DeviceSessionBlock,
) {
	sortDeviceAppStats(rep.TopApps)
	sortDeviceAppStats(rep.SystemApps)
	for i := range rep.TopApps {
		if env.store != nil && rep.TopApps[i].AppName != defaultUnclassifiedWebsiteApp {
			rep.TopApps[i].CatalogSuffixes = env.store.lookupAppSuffixesSnap(env.catalogSnap, rep.TopApps[i].AppName)
		}
	}

	catMins, catBytes, totalCatMins, totalCatBytes := make(map[AppCategory]int, 8), make(map[AppCategory]int64, 8), 0, int64(0)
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

	bestHour, bestMin := -1, 0
	for _, h := range rep.HourlyTimeline {
		if h.ForegroundMinutes > bestMin {
			bestMin, bestHour = h.ForegroundMinutes, h.Hour
		}
	}
	if bestHour >= 0 {
		rep.PeakHourLabel = fmt.Sprintf("%s %02d:00–%02d:00", formatDayPeriod(bestHour), bestHour, (bestHour+1)%24)
	}

	if len(todayBlocks) > 0 {
		rep.SessionsTimeline = trimSessionsTimeline(todayBlocks)
	}

	rep.Fingerprint = InferDeviceFingerprint(rep.DeviceName, rep.DeviceMAC, rep.DeviceRole, rep.TopApps, rep.SystemApps)
	computeBehavioralInsights(rep, env, devProf, scratch, ip, mac, windowStartMin)
	evaluatePersonaTags(rep)
}
