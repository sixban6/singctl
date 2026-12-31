// 文件职责：实现手动同人多端归属分组（AuditConfig.Persons）在审计画像层的漂移规范化解析、IP 漂移防误合并与全屋同人聚合统计。
package audit

import (
	"cmp"
	"slices"
	"strings"

	"singctl/internal/config"
)

// DevicePersonPeer 描述同一归属人名下的单台关联独立设备摘要。
type DevicePersonPeer struct {
	DeviceIP   string `json:"deviceIp"`
	DeviceName string `json:"deviceName"`
	DeviceRole string `json:"deviceRole"`
	OnlineNow  bool   `json:"onlineNow"`
}

// DevicePersonBinding 描述单台设备在单机画像中的同人归属关系与对端设备列表。
type DevicePersonBinding struct {
	PersonID   string             `json:"personId"`
	PersonName string             `json:"personName"`
	Peers      []DevicePersonPeer `json:"peers"`
}

// HousePersonProfile 描述全屋行为指挥中心中单个同人多端分组的聚合画像卡片。
type HousePersonProfile struct {
	PersonID               string             `json:"personId"`
	PersonName             string             `json:"personName"`
	DeviceIPs              []string           `json:"deviceIps"`
	Devices                []DevicePersonPeer `json:"devices"`
	OnlineNow              bool               `json:"onlineNow"`
	PresenceStatus         string             `json:"presenceStatus,omitempty"`
	TotalForegroundMinutes int                `json:"totalForegroundMinutes"`
	UploadBytes            int64              `json:"uploadBytes"`
	DownloadBytes          int64              `json:"downloadBytes"`
	HourlySparkline        [24]int            `json:"hourlySparkline"`
	WakeTime               string             `json:"wakeTime,omitempty"`
	SleepTime              string             `json:"sleepTime,omitempty"`
	TopApps                []DeviceAppStat    `json:"topApps"`
}

type housePersonDevicePair struct {
	card HouseDeviceProfileCard
	rep  *DeviceProfileReport
}

func areSamePersonConfiguredDevices(cfg *config.Config, ipA, ipB string) bool {
	if cfg == nil || len(cfg.Audit.Persons) == 0 {
		return false
	}
	a, b := strings.TrimSpace(ipA), strings.TrimSpace(ipB)
	if a == "" || b == "" || a == b {
		return false
	}
	for _, g := range cfg.Audit.Persons {
		hasA, hasB := false, false
		for _, raw := range g.DeviceIPs {
			ip := strings.TrimSpace(raw)
			if ip == a {
				hasA = true
			}
			if ip == b {
				hasB = true
			}
		}
		if hasA && hasB {
			return true
		}
	}
	return false
}

func clustersContainSamePersonPair(cfg *config.Config, c1IPs, c2IPs []string) bool {
	if cfg == nil || len(cfg.Audit.Persons) == 0 {
		return false
	}
	for _, ip1 := range c1IPs {
		for _, ip2 := range c2IPs {
			if areSamePersonConfiguredDevices(cfg, ip1, ip2) {
				return true
			}
		}
	}
	return false
}

func canonicalPersonMemberIPs(plan *identityResolutionPlan, rawIPs []string) []string {
	out := make([]string, 0, len(rawIPs))
	for _, raw := range rawIPs {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		canon := plan.canonicalIP(ip)
		if canon != "" && !slices.Contains(out, canon) {
			out = append(out, canon)
		}
	}
	return out
}

func lookupConfiguredPersonForDevice(cfg *config.Config, plan *identityResolutionPlan, normIP string, assocIPs []string) (*config.AuditPersonGroup, []string) {
	if cfg == nil || len(cfg.Audit.Persons) == 0 {
		return nil, nil
	}
	selfSet := make(map[string]struct{}, len(assocIPs)+1)
	if normIP != "" {
		selfSet[normIP] = struct{}{}
		if c := plan.canonicalIP(normIP); c != "" {
			selfSet[c] = struct{}{}
		}
	}
	for _, aip := range assocIPs {
		if s := strings.TrimSpace(aip); s != "" {
			selfSet[s] = struct{}{}
			if c := plan.canonicalIP(s); c != "" {
				selfSet[c] = struct{}{}
			}
		}
	}
	for i := range cfg.Audit.Persons {
		g := &cfg.Audit.Persons[i]
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.Name) == "" {
			continue
		}
		matched := false
		for _, raw := range g.DeviceIPs {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			if _, ok := selfSet[s]; ok {
				matched = true
				break
			}
			if c := plan.canonicalIP(s); c != "" {
				if _, ok := selfSet[c]; ok {
					matched = true
					break
				}
			}
		}
		if matched {
			return g, canonicalPersonMemberIPs(plan, g.DeviceIPs)
		}
	}
	return nil, nil
}

func (c *Collector) isDeviceIPOnlineLocked(env *profileBuildEnv, normIP string, assocIPs []string) bool {
	if env == nil || !env.isLiveWindow || env.flowIdx == nil {
		return false
	}
	checkIP := func(ip string) bool {
		for _, it := range env.flowIdx.byIP[ip] {
			if it != nil && !it.blocked && (len(c.flowActiveDetails[it.entry.Key]) > 0 || c.flowLiveRates[it.entry.Key].upBps > 0 || c.flowLiveRates[it.entry.Key].downBps > 0) {
				return true
			}
		}
		return false
	}
	if checkIP(normIP) {
		return true
	}
	for _, aip := range assocIPs {
		if aip != "" && aip != normIP && checkIP(aip) {
			return true
		}
	}
	return false
}

func (c *Collector) resolveDevicePersonBindingLocked(env *profileBuildEnv, normIP string, assocIPs []string) *DevicePersonBinding {
	if env == nil || env.cfg == nil || len(env.cfg.Audit.Persons) == 0 {
		return nil
	}
	g, canonIPs := lookupConfiguredPersonForDevice(env.cfg, env.identityPlan, normIP, assocIPs)
	if g == nil {
		return nil
	}
	peers := make([]DevicePersonPeer, 0, max(0, len(canonIPs)-1))
	for _, peerIP := range canonIPs {
		if peerIP == "" || peerIP == normIP || slices.Contains(assocIPs, peerIP) {
			continue
		}
		cl := env.identityPlan.clusterForIP(peerIP)
		peerName, _, peerRole, _, peerAssoc, _ := resolveDeviceProfileState(env, cl, peerIP)
		peers = append(peers, DevicePersonPeer{
			DeviceIP:   peerIP,
			DeviceName: cmp.Or(peerName, peerIP),
			DeviceRole: cmp.Or(peerRole, "unknown"),
			OnlineNow:  c.isDeviceIPOnlineLocked(env, peerIP, peerAssoc),
		})
	}
	return &DevicePersonBinding{
		PersonID:   g.ID,
		PersonName: g.Name,
		Peers:      peers,
	}
}

func computePersonUnionActivity(env *profileBuildEnv, rng DeviceProfileRange, memberIPs []string, memberPairs []*housePersonDevicePair) (int, [24]int) {
	var spark [24]int
	if env == nil {
		return 0, spark
	}
	if rng == ProfileRangeYesterday {
		if env.hist != nil && env.hist.Days[env.yesterdayStr] != nil {
			var dayHours [24]int
			maxMemberFg := 0
			for _, ip := range memberIPs {
				var dr *dailyDeviceRollup
				if cl := env.identityPlan.clusterForIP(ip); cl != nil {
					dr = mergeDailyRollupsForCluster(env.hist.Days[env.yesterdayStr].Devices, cl)
				} else {
					_, mac, _ := resolveProfileDeviceIdentity(env.cfg, env.state, env.hist, env.devDir, ip)
					dr = findDailyDeviceRollup(env.hist.Days[env.yesterdayStr].Devices, ip, mac)
				}
				if dr == nil {
					continue
				}
				maxMemberFg = max(maxMemberFg, dr.FgMins)
				for h := range 24 {
					dayHours[h] = min(60, dayHours[h]+int(dr.HourlyActiveMins[h]))
				}
			}
			daySum := 0
			for h := range 24 {
				daySum += dayHours[h]
				spark[h] = dayHours[h]
			}
			if daySum == 0 && maxMemberFg > 0 {
				daySum = maxMemberFg
			}
			return daySum, spark
		}
		total := 0
		for h := range 24 {
			sumH := 0
			for _, mp := range memberPairs {
				sumH += mp.card.HourlySparkline[h]
			}
			spark[h] = min(60, sumH)
			total += spark[h]
		}
		return total, spark
	}
	if !rng.isMultiDay() {
		windowStartMin := max(int64(0), env.curMin-(profileDayMinutes-1))
		if rng == ProfileRangeToday {
			windowStartMin = env.todayStartMin
		}
		var union [profileBitsetWords]uint64
		hasBits := false
		if env.state != nil {
			for _, ip := range memberIPs {
				var devProf *persistedDeviceProfile
				if cl := env.identityPlan.clusterForIP(ip); cl != nil {
					devProf = synthesizeMergedPersistedProfile(env.state.Profiles, cl, env.curMin, env.curLocalHour)
				} else {
					_, mac, _ := resolveProfileDeviceIdentity(env.cfg, env.state, env.hist, env.devDir, ip)
					devProf = findPersistedDeviceProfile(env.state.Profiles, ip, mac)
				}
				if devProf == nil {
					continue
				}
				for _, app := range devProf.Apps {
					if app == nil || app.IsInfra || app.EpochMinute == 0 {
						continue
					}
					endMin := min(env.curMin, app.EpochMinute)
					if endMin < windowStartMin {
						continue
					}
					forEachActiveBitInRange(&app.Bits, windowStartMin, endMin, func(m int64) {
						setBitSlot(&union, m)
						hasBits = true
					})
				}
			}
		}
		if hasBits {
			forEachActiveBitInRange(&union, windowStartMin, env.curMin, func(m int64) {
				h := localMinOfDayFast(m, env.tzOffMin, env.useFastTZ, env.loc) / 60
				if spark[h] < 60 {
					spark[h]++
				}
			})
			return popcountBitset(&union), spark
		}
		total := 0
		for h := range 24 {
			sumH := 0
			for _, mp := range memberPairs {
				sumH += mp.card.HourlySparkline[h]
			}
			spark[h] = min(60, sumH)
			total += spark[h]
		}
		return total, spark
	}

	// 多日模式（7d / 14d / 30d / 90d）：逐日按小时并集（单小时上限 60 分钟，今日优先采用精确分钟位图并集）
	totalMulti := 0
	span := rng.multiDaySpan()
	for offset := span - 1; offset >= 0; offset-- {
		dStr := env.now.AddDate(0, 0, -offset).Format("2006-01-02")
		if dStr == env.todayStr && env.state != nil {
			dayFg, dayVec := computePersonUnionActivity(env, ProfileRangeToday, memberIPs, nil)
			if dayFg > 0 {
				totalMulti += dayFg
				for h := range 24 {
					spark[h] += dayVec[h]
				}
				continue
			}
		}
		var dayHours [24]int
		maxMemberFg := 0
		if env.hist != nil && env.hist.Days[dStr] != nil {
			for _, ip := range memberIPs {
				var dr *dailyDeviceRollup
				if cl := env.identityPlan.clusterForIP(ip); cl != nil {
					dr = mergeDailyRollupsForCluster(env.hist.Days[dStr].Devices, cl)
				} else {
					_, mac, _ := resolveProfileDeviceIdentity(env.cfg, env.state, env.hist, env.devDir, ip)
					dr = findDailyDeviceRollup(env.hist.Days[dStr].Devices, ip, mac)
				}
				if dr == nil {
					continue
				}
				maxMemberFg = max(maxMemberFg, dr.FgMins)
				for h := range 24 {
					dayHours[h] = min(60, dayHours[h]+int(dr.HourlyActiveMins[h]))
				}
			}
		}
		daySum := 0
		for h := range 24 {
			daySum += dayHours[h]
			spark[h] += dayHours[h]
		}
		if daySum == 0 && maxMemberFg > 0 {
			daySum = maxMemberFg
		}
		totalMulti += daySum
	}
	return totalMulti, spark
}

func mergePersonPresenceStatus(statuses []string) string {
	rank := func(s string) int {
		switch s {
		case "at_home":
			return 4
		case "returned":
			return 3
		case "sleeping":
			return 2
		case "away":
			return 1
		default:
			return 0
		}
	}
	best := ""
	bestRank := 0
	for _, s := range statuses {
		if r := rank(s); r > bestRank {
			best, bestRank = s, r
		}
	}
	return best
}

func buildHousePersonProfiles(env *profileBuildEnv, rng DeviceProfileRange, pairs []housePersonDevicePair, presence *HousePresenceSummary) []HousePersonProfile {
	if env == nil || env.cfg == nil || len(env.cfg.Audit.Persons) == 0 {
		return []HousePersonProfile{}
	}
	pairByIP := make(map[string]*housePersonDevicePair, len(pairs))
	for i := range pairs {
		pairByIP[pairs[i].card.DeviceIP] = &pairs[i]
	}
	presenceByIP := make(map[string]string)
	if presence != nil {
		for _, pd := range presence.PortableDevices {
			if pd.DeviceIP != "" && pd.Status != "" {
				presenceByIP[pd.DeviceIP] = pd.Status
			}
		}
	}

	out := make([]HousePersonProfile, 0, len(env.cfg.Audit.Persons))
	for _, g := range env.cfg.Audit.Persons {
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.Name) == "" {
			continue
		}
		canonIPs := canonicalPersonMemberIPs(env.identityPlan, g.DeviceIPs)
		if len(canonIPs) == 0 {
			continue
		}
		devices := make([]DevicePersonPeer, 0, len(canonIPs))
		memberPairs := make([]*housePersonDevicePair, 0, len(canonIPs))
		aggApps := make(map[string]*DeviceAppStat)
		var presenceStatuses []string
		var uploadB, downloadB int64
		onlineNow := false

		bestWakeMin := -1
		bestWakeCompleted := false
		bestWakeStr := ""
		bestSleepScore := -1
		bestSleepStr := ""

		for _, ip := range canonIPs {
			if mp := pairByIP[ip]; mp != nil {
				memberPairs = append(memberPairs, mp)
				devices = append(devices, DevicePersonPeer{
					DeviceIP:   mp.card.DeviceIP,
					DeviceName: mp.card.DeviceName,
					DeviceRole: mp.card.DeviceRole,
					OnlineNow:  mp.card.OnlineNow,
				})
				if mp.card.OnlineNow {
					onlineNow = true
				}
				uploadB += mp.card.UploadBytes
				downloadB += mp.card.DownloadBytes
				if st := presenceByIP[mp.card.DeviceIP]; st != "" {
					presenceStatuses = append(presenceStatuses, st)
				}
				for _, a := range mp.rep.TopApps {
					if a.IsInfra || a.AppName == defaultUnclassifiedWebsiteApp {
						continue
					}
					mergeAggApp(aggApps, a)
				}
				if mp.rep.Circadian.SleepStatus != "not_applicable" {
					isCompleted := mp.rep.Circadian.SleepStatus == "completed"
					if wm := parseClockMinutes(mp.rep.Circadian.WakeTime); wm >= 0 {
						if bestWakeMin < 0 || (isCompleted && !bestWakeCompleted) || (isCompleted == bestWakeCompleted && wm < bestWakeMin) {
							bestWakeMin, bestWakeCompleted, bestWakeStr = wm, isCompleted, mp.rep.Circadian.WakeTime
						}
					}
					if sm := parseClockMinutes(mp.rep.Circadian.SleepTime); sm >= 0 {
						score := sm
						if mp.rep.Circadian.BedtimeNextDay || sm < 6*60 {
							score += profileDayMinutes
						}
						if score > bestSleepScore {
							bestSleepScore, bestSleepStr = score, mp.rep.Circadian.SleepTime
						}
					}
				}
			} else {
				cl := env.identityPlan.clusterForIP(ip)
				name, _, role, _, _, _ := resolveDeviceProfileState(env, cl, ip)
				if st := presenceByIP[ip]; st != "" {
					presenceStatuses = append(presenceStatuses, st)
				}
				devices = append(devices, DevicePersonPeer{
					DeviceIP:   ip,
					DeviceName: cmp.Or(name, ip),
					DeviceRole: cmp.Or(role, "unknown"),
					OnlineNow:  false,
				})
			}
		}

		totalFg, spark := computePersonUnionActivity(env, rng, canonIPs, memberPairs)
		topApps := make([]DeviceAppStat, 0, len(aggApps))
		for _, a := range aggApps {
			topApps = append(topApps, *a)
		}
		sortDeviceAppStats(topApps)
		if len(topApps) > 6 {
			topApps = topApps[:6]
		}

		out = append(out, HousePersonProfile{
			PersonID:               g.ID,
			PersonName:             g.Name,
			DeviceIPs:              canonIPs,
			Devices:                devices,
			OnlineNow:              onlineNow,
			PresenceStatus:         mergePersonPresenceStatus(presenceStatuses),
			TotalForegroundMinutes: totalFg,
			UploadBytes:            uploadB,
			DownloadBytes:          downloadB,
			HourlySparkline:        spark,
			WakeTime:               bestWakeStr,
			SleepTime:              bestSleepStr,
			TopApps:                topApps,
		})
	}
	return out
}
