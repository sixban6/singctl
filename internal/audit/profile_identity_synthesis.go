// 文件职责：负责已归并设备簇的无损状态合成、7 天历史基线融合与手动合并/拆分持久化管理。
package audit

import (
	"cmp"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"singctl/internal/config"
)

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return slices.Clone(in)
}

func collectRawCandidateDeviceIPs(state *persistedAuditState, hist *persistedProfileHistory) []string {
	seen := make(map[string]struct{})
	var ips []string
	add := func(ip, mac string, assoc []string) {
		cand := strings.TrimSpace(ip)
		if cand == "" && len(assoc) > 0 {
			cand = assoc[0]
		}
		if cand == "" || cand == "127.0.0.1" || cand == "::1" {
			return
		}
		dedupKey := profileDeviceKey(cand, mac)
		if _, ok := seen[dedupKey]; ok {
			return
		}
		seen[dedupKey] = struct{}{}
		ips = append(ips, cand)
	}
	if state != nil {
		for _, p := range state.Profiles {
			if p != nil {
				add(p.DeviceIP, p.DeviceMAC, p.AssociatedIPs)
			}
		}
	}
	if hist != nil {
		for _, snap := range hist.Days {
			if snap == nil {
				continue
			}
			for _, d := range snap.Devices {
				if d != nil {
					add(d.DeviceIP, d.DeviceMAC, d.AssociatedIPs)
				}
			}
		}
	}
	return ips
}

func finalizeIdentityClusterPlan(
	groups map[string][]string,
	roots map[string]string,
	features map[string]*driftDeviceFeatures,
	hist *persistedProfileHistory,
	suggestions []DeviceDriftSuggestion,
	settings ProfileMergeSettings,
	candLen int,
	loc *time.Location,
) *identityResolutionPlan {
	plan := &identityResolutionPlan{
		ipToCluster: make(map[string]*identityCluster, candLen),
		suggestions: suggestions,
		settings:    settings,
	}
	linkMeta := make(map[string]profileIdentityLink)
	if hist != nil {
		for _, lk := range hist.IdentityLinks {
			linkMeta[linkKey(lk.PrimaryIP, lk.AliasIP)] = lk
		}
	}

	seenRoot := make(map[string]bool, len(groups))
	for _, root := range roots {
		if seenRoot[root] {
			continue
		}
		seenRoot[root] = true
		members := slices.Clone(groups[root])
		if len(members) <= 1 {
			continue
		}
		// 选择主 IP：正在线 > 最近活跃分钟 > 更新时间戳 > 显式 home_domain 别名 > IP 字典序
		slices.SortFunc(members, func(a, b string) int {
			fa, fb := features[a], features[b]
			oa, ob := fa != nil && fa.onlineNow, fb != nil && fb.onlineNow
			if oa != ob {
				if oa {
					return -1
				}
				return 1
			}
			var la, lb, ua, ub int64
			var ha, hb bool
			if fa != nil {
				la, ua, ha = fa.lastFgMin, fa.updatedUnix, fa.explicitHomeAlias != ""
			}
			if fb != nil {
				lb, ub, hb = fb.lastFgMin, fb.updatedUnix, fb.explicitHomeAlias != ""
			}
			if c1 := cmp.Compare(lb, la); c1 != 0 {
				return c1
			}
			if c2 := cmp.Compare(ub, ua); c2 != 0 {
				return c2
			}
			if ha != hb {
				if ha {
					return -1
				}
				return 1
			}
			return cmp.Compare(b, a)
		})
		primary := members[0]
		peers := make([]DeviceMergedPeer, 0, len(members)-1)
		for _, peerIP := range members[1:] {
			origName := peerIP
			if fp := features[peerIP]; fp != nil && fp.displayName != "" {
				origName = fp.displayName
			}
			meta, hasMeta := linkMeta[linkKey(primary, peerIP)]
			if !hasMeta {
				for _, cand := range members {
					if m, ok := linkMeta[linkKey(cand, peerIP)]; ok {
						meta, hasMeta = m, true
						break
					}
				}
			}
			peer := DeviceMergedPeer{
				IP:           peerIP,
				OriginalName: origName,
				Source:       cmp.Or(meta.Source, "manual"),
				Confidence:   meta.Confidence,
				Reasons:      nonNilStrings(meta.Reasons),
				PolicyBadges: nonNilStrings(PolicyGrantLabels(meta.PolicyGrants)),
			}
			if meta.LinkedAtUnix > 0 {
				peer.LinkedAt = time.Unix(meta.LinkedAtUnix, 0).In(loc).Format("2006-01-02 15:04")
			}
			peers = append(peers, peer)
		}
		cl := &identityCluster{primaryIP: primary, allIPs: members, peers: peers}
		plan.clusters = append(plan.clusters, cl)
		for _, mIP := range members {
			plan.ipToCluster[mIP] = cl
		}
	}
	return plan
}

func resolveMergedClusterIdentity(cfg *config.Config, state *persistedAuditState, hist *persistedProfileHistory, devDir map[string]lanDeviceInfo, cl *identityCluster) (string, string, string) {
	var bestName, bestMAC string
	for _, memberIP := range cl.allIPs {
		name, mac, _ := resolveProfileDeviceIdentity(cfg, state, hist, devDir, memberIP)
		bestMAC = cmp.Or(bestMAC, mac)
		if cfg != nil {
			if _, fqdn, ok := cfg.HomeDomain.LookupFriendlyName(memberIP, mac); ok && fqdn != "" {
				bestName = name
				break
			}
		}
		if bestName == "" && name != "" && name != memberIP {
			bestName = name
		}
	}
	finalName := cmp.Or(bestName, cl.primaryIP)
	return finalName, bestMAC, InferDeviceRole(finalName)
}

func resolveDeviceProfileState(env *profileBuildEnv, cl *identityCluster, normIP string) (name, mac, role string, devProf *persistedDeviceProfile, assoc []string, peers []DeviceMergedPeer) {
	if cl != nil {
		name, mac, role = resolveMergedClusterIdentity(env.cfg, env.state, env.hist, env.devDir, cl)
		if env.state != nil {
			devProf = synthesizeMergedPersistedProfile(env.state.Profiles, cl, env.curMin, env.curLocalHour)
		}
		assoc = slices.Clone(cl.allIPs)
		peers = slices.Clone(cl.peers)
		return
	}
	name, mac, role = resolveProfileDeviceIdentity(env.cfg, env.state, env.hist, env.devDir, normIP)
	if env.state != nil {
		devProf = findPersistedDeviceProfile(env.state.Profiles, normIP, mac)
	}
	if devProf != nil {
		assoc = slices.Clone(devProf.AssociatedIPs)
	}
	if len(assoc) == 0 && normIP != "" {
		assoc = []string{normIP}
	}
	return
}

func synthesizeMergedPersistedProfile(profiles map[string]*persistedDeviceProfile, cl *identityCluster, curMin, curLocalHour int64) *persistedDeviceProfile {
	if len(profiles) == 0 || cl == nil {
		return nil
	}
	var members []*persistedDeviceProfile
	seen := make(map[*persistedDeviceProfile]bool, len(cl.allIPs))
	for _, mIP := range cl.allIPs {
		if p := findPersistedDeviceProfile(profiles, mIP, ""); p != nil && !seen[p] {
			seen[p] = true
			members = append(members, p)
		}
	}
	if len(members) == 0 {
		return nil
	}
	if len(members) == 1 {
		return members[0]
	}

	targetEpoch, targetHourEpoch := curMin, curLocalHour
	for _, p := range members {
		targetEpoch = max(targetEpoch, p.EpochMinute)
		targetHourEpoch = max(targetHourEpoch, p.HourEpoch)
	}
	out := &persistedDeviceProfile{
		DeviceIP:      cl.primaryIP,
		AssociatedIPs: slices.Clone(cl.allIPs),
		DeviceName:    members[0].DeviceName,
		DeviceMAC:     members[0].DeviceMAC,
		DeviceRole:    members[0].DeviceRole,
		EpochMinute:   targetEpoch,
		HourEpoch:     targetHourEpoch,
		ShadowTargets: make(map[string]int64),
		Apps:          make(map[string]*persistedAppBitset, 16),
	}
	for _, p := range members {
		out.UpdatedUnix = max(out.UpdatedUnix, p.UpdatedUnix)
		mergeDeviceOnlineBits(out, p, targetEpoch)
		out.ProxyBytes += p.ProxyBytes
		out.DirectBytes += p.DirectBytes
		if p.HourEpoch > 0 {
			sumValidHours(p.HourEpoch, targetHourEpoch-23, targetHourEpoch, func(s int) {
				out.HourlyActiveMins[s] = uint8(min(60, int(out.HourlyActiveMins[s])+int(p.HourlyActiveMins[s])))
				out.HourlyKB[s] += p.HourlyKB[s]
				out.HourlyProxyBytes[s] += p.HourlyProxyBytes[s]
				out.HourlyDirectBytes[s] += p.HourlyDirectBytes[s]
				out.HourlyShadowUpBytes[s] += p.HourlyShadowUpBytes[s]
				out.HourlyShadowDownBytes[s] += p.HourlyShadowDownBytes[s]
			})
		}
		for t, b := range p.ShadowTargets {
			out.ShadowTargets[t] += b
		}
		for appName, srcApp := range p.Apps {
			if srcApp == nil {
				continue
			}
			appCopy := *srcApp
			appCopy.SampleTargets = slices.Clone(srcApp.SampleTargets)
			if len(srcApp.TargetBytes) > 0 {
				appCopy.TargetBytes = make(map[string]int64, len(srcApp.TargetBytes))
				for t, b := range srcApp.TargetBytes {
					appCopy.TargetBytes[t] = b
				}
			}
			advanceBitsetEpoch(&appCopy.EpochMinute, &appCopy.Bits, targetEpoch)
			if appCopy.HourEpoch > 0 && appCopy.HourEpoch < targetHourEpoch {
				advanceAppHourBuckets(&appCopy, targetHourEpoch)
			}
			if dstApp := out.Apps[appName]; dstApp == nil {
				out.Apps[appName] = &appCopy
			} else {
				mergeProfileAppBitset(dstApp, &appCopy)
			}
		}
	}
	return out
}

func mergeDailyRollupsForCluster(dayDevices map[string]*dailyDeviceRollup, cl *identityCluster) *dailyDeviceRollup {
	if len(dayDevices) == 0 || cl == nil {
		return nil
	}
	var members []*dailyDeviceRollup
	seen := make(map[*dailyDeviceRollup]bool, len(cl.allIPs))
	for _, mIP := range cl.allIPs {
		if dr := findDailyDeviceRollup(dayDevices, mIP, ""); dr != nil && !seen[dr] {
			seen[dr] = true
			members = append(members, dr)
		}
	}
	if len(members) == 0 {
		return nil
	}
	if len(members) == 1 {
		return members[0]
	}
	out := &dailyDeviceRollup{
		DeviceIP:      cl.primaryIP,
		AssociatedIPs: slices.Clone(cl.allIPs),
		DeviceName:    members[0].DeviceName,
		DeviceMAC:     members[0].DeviceMAC,
		DeviceRole:    members[0].DeviceRole,
		Apps:          make(map[string]*dailyAppRollup, 16),
	}
	for _, dr := range members {
		out.FgMins = min(profileDayMinutes, out.FgMins+dr.FgMins)
		out.UploadBytes += dr.UploadBytes
		out.DownloadBytes += dr.DownloadBytes
		out.ProxyBytes += dr.ProxyBytes
		out.DirectBytes += dr.DirectBytes
		out.ShadowUpBytes += dr.ShadowUpBytes
		out.ShadowDownBytes += dr.ShadowDownBytes
		for h := range 24 {
			out.HourlyActiveMins[h] = uint8(min(60, int(out.HourlyActiveMins[h])+int(dr.HourlyActiveMins[h])))
			out.HourlyKB[h] += dr.HourlyKB[h]
		}
		if dr.FirstFgMin > 0 && (out.FirstFgMin == 0 || dr.FirstFgMin < out.FirstFgMin) {
			out.FirstFgMin = dr.FirstFgMin
			out.FirstApp = cmp.Or(dr.FirstApp, out.FirstApp)
		}
		if dr.LastFgMinOfDay > out.LastFgMinOfDay {
			out.LastFgMinOfDay = dr.LastFgMinOfDay
			out.LastApp = cmp.Or(dr.LastApp, out.LastApp)
		}
		if dr.LastFgMinute > out.LastFgMinute {
			out.LastFgMinute = dr.LastFgMinute
		}
		for appName, srcA := range dr.Apps {
			if srcA == nil {
				continue
			}
			dstA := out.Apps[appName]
			if dstA == nil {
				cp := *srcA
				cp.SampleTargets = slices.Clone(srcA.SampleTargets)
				out.Apps[appName] = &cp
				continue
			}
			dstA.FgMins += srcA.FgMins
			dstA.BgMins += srcA.BgMins
			dstA.Sessions += srcA.Sessions
			dstA.LongestMin = max(dstA.LongestMin, srcA.LongestMin)
			dstA.UploadBytes += srcA.UploadBytes
			dstA.DownloadBytes += srcA.DownloadBytes
			dstA.ProxyBytes += srcA.ProxyBytes
			dstA.DirectBytes += srcA.DirectBytes
			for p := range 4 {
				dstA.PeriodMins[p] += srcA.PeriodMins[p]
			}
			dstA.PeakPeriod = cmp.Or(dstA.PeakPeriod, srcA.PeakPeriod)
			dstA.LastOutbound = cmp.Or(srcA.LastOutbound, dstA.LastOutbound)
			for _, st := range srcA.SampleTargets {
				if st != "" && !slices.Contains(dstA.SampleTargets, st) && len(dstA.SampleTargets) < 8 {
					dstA.SampleTargets = append(dstA.SampleTargets, st)
				}
			}
		}
	}
	out.ActiveQtrMins = mergeQtrMinsForCluster(members)
	out.OnlineQtrMask = mergeOnlineQtrMasksForCluster(members)
	return out
}

func (env *profileBuildEnv) lookupClusterHistDigest(cl *identityCluster) *deviceHistDigest {
	if env == nil || env.histDigest == nil || cl == nil {
		return nil
	}
	baseHist := cmp.Or(env.histDigest.histPtr, env.hist)
	if baseHist == nil {
		return nil
	}
	var out deviceHistDigest
	var vectors [][24]int
	var pastSum, wdMins, wdCnt, weMins, weCnt int
	appMap := make(map[string]*histAppAgg, 12)
	targetSet := make(map[string]struct{}, 16)
	dayKeys := make([]string, 0, len(baseHist.Days))
	for dStr := range baseHist.Days {
		dayKeys = append(dayKeys, dStr)
	}
	slices.Sort(dayKeys)
	for _, dStr := range dayKeys {
		snap := baseHist.Days[dStr]
		if snap == nil {
			continue
		}
		dr := mergeDailyRollupsForCluster(snap.Devices, cl)
		if dr == nil {
			continue
		}
		if dStr == env.todayStr {
			out.todayRollup = dr
			continue
		}
		out.histProxyBytes += dr.ProxyBytes
		out.histDirectBytes += dr.DirectBytes
		if dr.FgMins > 0 {
			pastSum += dr.FgMins
			out.pastDaysCount++
			out.histFg += dr.FgMins
			out.histDaysWithFg++
		}
		hasWD := false
		isWeekend := false
		if wd, ok := env.histDigest.dayWeekdays[dStr]; ok {
			hasWD = true
			isWeekend = wd == time.Saturday || wd == time.Sunday
			if isWeekend {
				weMins += dr.FgMins
				weCnt++
			} else {
				wdMins += dr.FgMins
				wdCnt++
			}
		}
		wdAwayObs, wdAwayHit, napObs, napHit := rollupDayBehavioralFlags(dr, hasWD && !isWeekend)
		if wdAwayObs {
			out.wdAwayObsDays++
			if wdAwayHit {
				out.wdAwayHits++
			}
		}
		if napObs {
			out.middayObsDays++
			if napHit {
				out.middayNapDays++
			}
		}
		var vec [24]int
		for h := range 24 {
			vec[h] = int(dr.HourlyActiveMins[h])
			if h >= 1 && h <= 5 {
				out.pastNightTotal += vec[h]
				if h <= 4 {
					out.pastLateNightTotal += vec[h]
				}
			}
		}
		vectors = append(vectors, vec)
		for appName, appRoll := range dr.Apps {
			if appRoll == nil || (appRoll.FgMins == 0 && appRoll.UploadBytes+appRoll.DownloadBytes == 0) {
				continue
			}
			if out.historicalApps == nil {
				out.historicalApps = make(map[string]bool, len(dr.Apps))
			}
			out.historicalApps[appName] = true
			if !appRoll.IsInfra {
				for _, st := range appRoll.SampleTargets {
					if sLow := strings.ToLower(strings.TrimSpace(st)); sLow != "" {
						targetSet[sLow] = struct{}{}
					}
				}
				if appRoll.Sessions > 0 && appRoll.FgMins > 0 {
					out.histSessions += appRoll.Sessions
					out.histSessionFg += appRoll.FgMins
				}
			}
			if !appRoll.IsInfra && appRoll.AppName != "" && appRoll.AppName != defaultUnclassifiedWebsiteApp {
				ha := appMap[appRoll.AppName]
				if ha == nil {
					ha = &histAppAgg{appName: appRoll.AppName, category: appRoll.Category}
					appMap[appRoll.AppName] = ha
				}
				ha.fgMins += appRoll.FgMins
				ha.bytes += appRoll.UploadBytes + appRoll.DownloadBytes
			}
		}
	}
	if out.pastDaysCount == 0 && out.todayRollup == nil && len(out.historicalApps) == 0 {
		return nil
	}
	if out.pastDaysCount > 0 {
		out.baselineAvgMins = max(1, int(math.Round(float64(pastSum)/float64(out.pastDaysCount))))
	}
	out.pastVectorsCnt = len(vectors)
	if len(vectors) >= 2 {
		var simSum float64
		var pairs int
		for i := 0; i < len(vectors); i++ {
			for j := i + 1; j < len(vectors); j++ {
				simSum += cosineSim24(vectors[i], vectors[j])
				pairs++
			}
		}
		if pairs > 0 {
			out.regularityScore = int(math.Round(max(20.0, min(98.0, (simSum/float64(pairs))*100))))
		}
	}
	out.wdDays, out.weDays = wdCnt, weCnt
	out.wdMins, out.weMins = wdMins, weMins
	if wdCnt > 0 {
		out.weekdayAvg = wdMins / wdCnt
	}
	if weCnt > 0 {
		out.weekendAvg = weMins / weCnt
	}
	if out.weekdayAvg > 0 && weCnt > 0 {
		out.weekendShiftPct = math.Round((float64(out.weekendAvg-out.weekdayAvg)/float64(out.weekdayAvg))*1000) / 10
	}
	if len(targetSet) > 0 {
		out.histTargets = sortedCappedTargets(targetSet, 96)
	}
	if len(appMap) > 0 {
		out.histApps = make([]histAppAgg, 0, len(appMap))
		for _, ha := range appMap {
			out.histApps = append(out.histApps, *ha)
		}
		slices.SortFunc(out.histApps, func(a, b histAppAgg) int {
			return cmp.Compare(a.appName, b.appName)
		})
	}
	return &out
}

// MergeDeviceIdentities 手动确认并将两个局域网 IP 合并为同一个逻辑终端画像。
func (c *Collector) MergeDeviceIdentities(primaryIP, aliasIP string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pAddr, err1 := netip.ParseAddr(strings.TrimSpace(primaryIP))
	aAddr, err2 := netip.ParseAddr(strings.TrimSpace(aliasIP))
	if err1 != nil || err2 != nil || !pAddr.Unmap().Is4() || !aAddr.Unmap().Is4() {
		return errors.New("请提供有效的局域网 IPv4 地址")
	}
	pIP, aIP := pAddr.Unmap().String(), aAddr.Unmap().String()
	if pIP == aIP {
		return errors.New("不能将同一 IP 与自身合并")
	}
	now := c.currentTimeLocked()
	hist := c.loadProfileHistoryLocked(now)
	if hist == nil {
		return errors.New("无法加载画像历史存储")
	}
	ka, kb := sortedPairKey(pIP, aIP)
	hist.IdentityExclusions = slices.DeleteFunc(hist.IdentityExclusions, func(ex profileIdentityExclusion) bool {
		return ex.IPA == ka && ex.IPB == kb
	})
	replaced := false
	for i := range hist.IdentityLinks {
		if linkKey(hist.IdentityLinks[i].PrimaryIP, hist.IdentityLinks[i].AliasIP) == ka+"|"+kb {
			hist.IdentityLinks[i] = profileIdentityLink{
				PrimaryIP:    pIP,
				AliasIP:      aIP,
				Source:       "manual",
				Confidence:   100,
				Reasons:      []string{"用户手动确认关联"},
				LinkedAtUnix: now.Unix(),
				PolicyGrants: slices.Clone(hist.IdentityLinks[i].PolicyGrants),
			}
			replaced = true
			break
		}
	}
	if !replaced {
		hist.IdentityLinks = append(hist.IdentityLinks, profileIdentityLink{
			PrimaryIP:    pIP,
			AliasIP:      aIP,
			Source:       "manual",
			Confidence:   100,
			Reasons:      []string{"用户手动确认关联"},
			LinkedAtUnix: now.Unix(),
		})
		if len(hist.IdentityLinks) > maxPersistedIdentityLinks {
			hist.IdentityLinks = hist.IdentityLinks[len(hist.IdentityLinks)-maxPersistedIdentityLinks:]
		}
	}
	c.historyDirty = true
	c.profileSeq++
	c.cachedIdentityPlan = nil
	c.cachedHistDigest = nil
	c.lastProfileEnvStatMono = time.Time{}
	clear(c.profileReportCache)
	clear(c.houseOverviewCache)
	c.flushProfileHistoryLocked(now)
	return nil
}

// SplitDeviceIdentities 拆开已合并设备并记入永久互斥排除表；若 ipB 为空则拆分 ipA 全部关联；
// 若尚未合并但调用拆分（用户点「不是同一台」），同样写入永久互斥排除表以压制后续推荐与自动合并。
func (c *Collector) SplitDeviceIdentities(ipA, ipB string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	addrA, errA := netip.ParseAddr(strings.TrimSpace(ipA))
	if errA != nil || !addrA.Unmap().Is4() {
		return false
	}
	aIP := addrA.Unmap().String()
	var bIP string
	if strings.TrimSpace(ipB) != "" {
		addrB, errB := netip.ParseAddr(strings.TrimSpace(ipB))
		if errB != nil || !addrB.Unmap().Is4() {
			return false
		}
		bIP = addrB.Unmap().String()
	}
	now := c.currentTimeLocked()
	hist := c.loadProfileHistoryLocked(now)
	if hist == nil {
		return false
	}
	changed := false
	if bIP == "" {
		kept := make([]profileIdentityLink, 0, len(hist.IdentityLinks))
		for _, lk := range hist.IdentityLinks {
			if lk.PrimaryIP == aIP || lk.AliasIP == aIP {
				upsertIdentityExclusion(&hist.IdentityExclusions, lk.PrimaryIP, lk.AliasIP, "manual_split", now.Unix())
				enqueuePolicyRevocations(&hist.PendingPolicyRevocations, lk.PolicyGrants, "manual_split", now.Unix())
				changed = true
				continue
			}
			kept = append(kept, lk)
		}
		hist.IdentityLinks = kept
	} else if aIP != bIP {
		targetKey := linkKey(aIP, bIP)
		prevLen := len(hist.IdentityLinks)
		hist.IdentityLinks = slices.DeleteFunc(hist.IdentityLinks, func(lk profileIdentityLink) bool {
			if linkKey(lk.PrimaryIP, lk.AliasIP) == targetKey {
				enqueuePolicyRevocations(&hist.PendingPolicyRevocations, lk.PolicyGrants, "manual_split", now.Unix())
				return true
			}
			return false
		})
		if len(hist.IdentityLinks) != prevLen {
			changed = true
		}
		if upsertIdentityExclusion(&hist.IdentityExclusions, aIP, bIP, "manual_split", now.Unix()) {
			changed = true
		}
	}
	if changed {
		c.historyDirty = true
		c.profileSeq++
		c.cachedIdentityPlan = nil
		c.cachedHistDigest = nil
		c.lastProfileEnvStatMono = time.Time{}
		clear(c.profileReportCache)
		clear(c.houseOverviewCache)
		c.flushProfileHistoryLocked(now)
	}
	return true
}
