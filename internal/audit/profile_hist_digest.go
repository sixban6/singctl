// 文件职责：构建与缓存 14 天多日设备历史摘要（作息规律度、历史应用聚合、出入海流量、深夜统计及多 MAC 确定性 IP 索引）。
package audit

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"
)

type deviceHistDigest struct {
	pastDaysCount      int
	baselineAvgMins    int
	pastVectorsCnt     int
	regularityScore    int
	weekdayAvg         int
	weekendAvg         int
	weekendShiftPct    float64
	wdDays             int
	weDays             int
	wdMins             int
	weMins             int
	wdAwayObsDays      int
	wdAwayHits         int
	middayObsDays      int
	middayNapDays      int
	histSessions       int
	histSessionFg      int
	pastNightTotal     int
	pastLateNightTotal int // 01:00..04:59 深夜熬夜累计分钟（不含 05:00 早起时段）
	todayRollup        *dailyDeviceRollup
	historicalApps     map[string]bool
	histFg             int
	histDaysWithFg     int
	histProxyBytes     int64
	histDirectBytes    int64
	histApps           []histAppAgg
	histTargets        []string
}

type profileHistDigest struct {
	histPtr     *persistedProfileHistory
	stateSeq    uint64
	todayStr    string
	dayWeekdays map[string]time.Weekday
	byKey       map[string]*deviceHistDigest
	byIP        map[string]*deviceHistDigest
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
		devKey      string
		digest      deviceHistDigest
		pastSumMins int
		lastFgMin   int64
		latestDay   string
		wdMins      int
		wdCnt       int
		weMins      int
		weCnt       int
		vectors     [][24]int
		appMap      map[string]*histAppAgg
		targetSet   map[string]struct{}
		ips         []string
	}
	dayKeys := make([]string, 0, len(hist.Days))
	for dStr := range hist.Days {
		dayKeys = append(dayKeys, dStr)
	}
	slices.Sort(dayKeys)

	accums := make(map[string]*rawDevAccum, 32)
	for _, dStr := range dayKeys {
		snap := hist.Days[dStr]
		if snap == nil {
			continue
		}
		wd, hasWD := dayWeekdays[dStr]
		isWeekend := hasWD && (wd == time.Saturday || wd == time.Sunday)
		devKeys := make([]string, 0, len(snap.Devices))
		for k := range snap.Devices {
			devKeys = append(devKeys, k)
		}
		slices.Sort(devKeys)
		for _, k := range devKeys {
			dr := snap.Devices[k]
			if dr == nil {
				continue
			}
			devKey := profileDeviceKey(dr.DeviceIP, dr.DeviceMAC)
			if devKey == "" {
				devKey = k
			}
			acc := accums[devKey]
			if acc == nil {
				acc = &rawDevAccum{devKey: devKey}
				accums[devKey] = acc
			}
			if dr.LastFgMinute > acc.lastFgMin {
				acc.lastFgMin = dr.LastFgMinute
			}
			if dStr > acc.latestDay {
				acc.latestDay = dStr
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
			acc.digest.histProxyBytes += dr.ProxyBytes
			acc.digest.histDirectBytes += dr.DirectBytes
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
			wdAwayObs, wdAwayHit, napObs, napHit := rollupDayBehavioralFlags(dr, hasWD && !isWeekend)
			if wdAwayObs {
				acc.digest.wdAwayObsDays++
				if wdAwayHit {
					acc.digest.wdAwayHits++
				}
			}
			if napObs {
				acc.digest.middayObsDays++
				if napHit {
					acc.digest.middayNapDays++
				}
			}
			var vec [24]int
			for h := range 24 {
				vec[h] = int(dr.HourlyActiveMins[h])
				if h >= 1 && h <= 5 {
					acc.digest.pastNightTotal += vec[h]
					if h <= 4 {
						acc.digest.pastLateNightTotal += vec[h]
					}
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
					if !appRoll.IsInfra {
						for _, st := range appRoll.SampleTargets {
							if sLow := strings.ToLower(strings.TrimSpace(st)); sLow != "" {
								if acc.targetSet == nil {
									acc.targetSet = make(map[string]struct{}, 16)
								}
								acc.targetSet[sLow] = struct{}{}
							}
						}
						if appRoll.Sessions > 0 && appRoll.FgMins > 0 {
							acc.digest.histSessions += appRoll.Sessions
							acc.digest.histSessionFg += appRoll.FgMins
						}
					}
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
	accList := make([]*rawDevAccum, 0, len(accums))
	for _, acc := range accums {
		accList = append(accList, acc)
	}
	// 确定性排序：同 IP 存在多 MAC 轮换历史时，严格优先最高 histFg > 最新活跃分钟 > 最新日期 > 今日前台 > devKey 字典序
	slices.SortFunc(accList, func(a, b *rawDevAccum) int {
		aToday, bToday := 0, 0
		if a.digest.todayRollup != nil {
			aToday = a.digest.todayRollup.FgMins
		}
		if b.digest.todayRollup != nil {
			bToday = b.digest.todayRollup.FgMins
		}
		return cmp.Or(
			cmp.Compare(b.digest.histFg, a.digest.histFg),
			cmp.Compare(b.lastFgMin, a.lastFgMin),
			cmp.Compare(b.latestDay, a.latestDay),
			cmp.Compare(bToday, aToday),
			cmp.Compare(a.devKey, b.devKey),
		)
	})
	for _, acc := range accList {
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
		d.wdDays, d.weDays = acc.wdCnt, acc.weCnt
		d.wdMins, d.weMins = acc.wdMins, acc.weMins
		if acc.wdCnt > 0 {
			d.weekdayAvg = acc.wdMins / acc.wdCnt
		}
		if acc.weCnt > 0 {
			d.weekendAvg = acc.weMins / acc.weCnt
		}
		if d.weekdayAvg > 0 && acc.weCnt > 0 {
			d.weekendShiftPct = math.Round((float64(d.weekendAvg-d.weekdayAvg)/float64(d.weekdayAvg))*1000) / 10
		}
		if len(acc.targetSet) > 0 {
			d.histTargets = sortedCappedTargets(acc.targetSet, 96)
		}
		if len(acc.appMap) > 0 {
			d.histApps = make([]histAppAgg, 0, len(acc.appMap))
			for _, ha := range acc.appMap {
				d.histApps = append(d.histApps, *ha)
			}
			slices.SortFunc(d.histApps, func(a, b histAppAgg) int {
				return cmp.Compare(a.appName, b.appName)
			})
		}
		next.byKey[acc.devKey] = d
		for _, ip := range acc.ips {
			if _, exists := next.byIP[ip]; !exists {
				next.byIP[ip] = d
			}
		}
	}
	c.cachedHistDigest = next
	return next
}
