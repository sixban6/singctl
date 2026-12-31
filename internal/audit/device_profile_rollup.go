// 文件职责：实现多日（7d/14d/30d/90d 跨热温冷分层）历史汇总与昨日（yesterday）独立日汇总的设备画像构建逻辑，支持 24h 实时环昨日重叠回退。
package audit

import (
	"cmp"
	"math"
	"slices"
	"strconv"
)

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

func populateProfileFromMultiDayFast(rep *DeviceProfileReport, env *profileBuildEnv, liveTodayDev *persistedDeviceProfile, ip, mac string, spanDays int) {
	hist, now, todayStr := env.hist, env.now, env.todayStr
	if spanDays <= 0 {
		spanDays = profileRetentionDays
	}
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
	rep.DailyTrend = make([]DeviceDayStat, 0, spanDays)
	rep.DailyAppBreakdown = make(map[string][]DeviceAppStat, spanDays)

	for offset := spanDays - 1; offset >= 0; offset-- {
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

func populateProfileFromYesterdayFast(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	devProf *persistedDeviceProfile,
	ip, mac string,
	scratch *behavioralWindowScratch,
) []DeviceSessionBlock {
	ovStart := max(env.yesterdayStartMin, max(int64(0), env.curMin-(profileDayMinutes-1)))
	ovEnd := min(env.todayStartMin-1, env.curMin)
	cl := env.identityPlan.clusterForIP(ip)
	dr := resolveRollupForDate(env, cl, env.yesterdayStr, ip, mac)

	if dr == nil {
		if devProf == nil || ovEnd < ovStart {
			return nil
		}
		if scratch != nil {
			scratch.windowStartMin = ovStart
			scratch.windowLen = int(min(int64(profileDayMinutes), ovEnd-ovStart+1))
		}
		return populateProfileFromWindowRangeFast(
			rep, env, devProf,
			ovStart, ovEnd, ovStart,
			env.yesterdayStartLocalHour, env.todayStartLocalHour-1,
			scratch,
		)
	}

	rep.TotalForegroundMinutes = dr.FgMins
	rep.UploadBytes = dr.UploadBytes
	rep.DownloadBytes = dr.DownloadBytes
	rep.Shadow.OffScreenUploadBytes = dr.ShadowUpBytes
	rep.Shadow.OffScreenDownloadBytes = dr.ShadowDownBytes
	for h := range 24 {
		rep.HourlyTimeline[h].ForegroundMinutes = int(dr.HourlyActiveMins[h])
		rep.HourlyTimeline[h].Bytes = int64(dr.HourlyKB[h]) * 1024
	}
	if dr.ProxyBytes+dr.DirectBytes > 0 {
		rep.ProxySharePct = math.Round((float64(dr.ProxyBytes)/float64(dr.ProxyBytes+dr.DirectBytes))*1000) / 10
	}

	var yestBlocks []DeviceSessionBlock
	var yestAppLabels map[string][]string
	var liveAppTargets map[string][]DeviceTargetStat
	if devProf != nil && ovEnd >= ovStart {
		if scratch != nil {
			fillScratchFromDeviceProfile(devProf, ovStart, ovEnd, scratch)
		}
		needDetail := !rep.summaryOnly
		if needDetail {
			yestAppLabels = make(map[string][]string, len(devProf.Apps))
			liveAppTargets = make(map[string][]DeviceTargetStat, len(devProf.Apps))
		}
		for _, app := range devProf.Apps {
			if app == nil {
				continue
			}
			blks := extractTodaySessionBlocksOnly(app, ovStart, ovEnd, env.tzOffMin, env.useFastTZ, env.loc, &rep.todayBounds, needDetail)
			if len(blks) > 0 {
				yestBlocks = append(yestBlocks, blks...)
				if needDetail {
					labels := make([]string, 0, min(16, len(blks)))
					for _, b := range blks[:min(16, len(blks))] {
						labels = append(labels, b.StartLabel+"–"+b.EndLabel+" ("+strconv.Itoa(b.DurationMin)+"m)")
					}
					yestAppLabels[app.AppName] = labels
				}
			}
			if needDetail && len(app.TargetBytes) > 0 {
				liveAppTargets[app.AppName] = buildTargetStatsFromMap(app.TargetBytes, app.AppName == defaultUnclassifiedWebsiteApp)
			}
		}
	}

	for _, a := range dr.Apps {
		if a == nil {
			continue
		}
		peakP := a.PeakPeriod
		if a.PeriodMins != [4]uint16{} {
			peakP = peakPeriodFromCounts(a.PeriodMins, 0)
		}
		stat := DeviceAppStat{
			AppName: a.AppName, Category: a.Category, CategoryLabel: CategoryDisplayLabel(a.Category),
			IsInfra: a.IsInfra, ForegroundMinutes: a.FgMins, BackgroundMinutes: a.BgMins, Sessions: max(0, a.Sessions),
			LongestSessionMin: a.LongestMin, UploadBytes: a.UploadBytes, DownloadBytes: a.DownloadBytes,
			PrimaryOutbound: a.LastOutbound, PeakPeriod: peakP, SampleTargets: slices.Clone(a.SampleTargets),
		}
		if stat.Sessions > 0 && stat.ForegroundMinutes > 0 {
			stat.AvgSessionMin = max(1, int(math.Round(float64(stat.ForegroundMinutes)/float64(stat.Sessions))))
		}
		if a.ProxyBytes+a.DirectBytes > 0 {
			stat.ProxySharePct = math.Round((float64(a.ProxyBytes)/float64(a.ProxyBytes+a.DirectBytes))*1000) / 10
		}
		if len(liveAppTargets[stat.AppName]) > 0 {
			stat.Targets = liveAppTargets[stat.AppName]
		} else if len(stat.SampleTargets) > 0 {
			for _, st := range stat.SampleTargets {
				stat.Targets = append(stat.Targets, DeviceTargetStat{Target: st, IsUnknown: stat.AppName == defaultUnclassifiedWebsiteApp})
			}
		}
		if labels := yestAppLabels[stat.AppName]; len(labels) > 0 {
			stat.SessionsList = labels
		}
		rep.TotalBackgroundMinutes += stat.BackgroundMinutes
		if stat.IsInfra || stat.ForegroundMinutes == 0 {
			rep.SystemApps = append(rep.SystemApps, stat)
		} else {
			rep.TopApps = append(rep.TopApps, stat)
		}
	}
	return yestBlocks
}
