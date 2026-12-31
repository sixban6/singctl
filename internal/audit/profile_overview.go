// 文件职责：构建全屋全景行为画像报告，包含全屋 KPI、设备侧写排行、24h 群体热力矩阵、跨设备同频关联与未知高流量域名榜。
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

// HouseDeviceProfileCard 描述全屋侧写排行中的单台设备浓缩档案。
type HouseDeviceProfileCard struct {
	DeviceIP           string             `json:"deviceIp"`
	AssociatedIPs      []string           `json:"associatedIps,omitempty"`
	MergedPeers        []DeviceMergedPeer `json:"mergedPeers,omitempty"`
	PersonID           string             `json:"personId,omitempty"`
	PersonName         string             `json:"personName,omitempty"`
	DeviceName         string             `json:"deviceName"`
	DeviceMAC          string             `json:"deviceMac,omitempty"`
	DeviceRole         string             `json:"deviceRole"`
	Vendor             string             `json:"vendor,omitempty"`
	OSFamily           string             `json:"osFamily,omitempty"`
	Codename           string             `json:"codename,omitempty"`
	AllowOverseas      bool               `json:"allowOverseas"`
	OnlineNow          bool               `json:"onlineNow"`
	LiveApps           []DeviceLiveApp    `json:"liveApps,omitempty"`
	ForegroundMinutes  int                `json:"foregroundMinutes"`
	BaselineAvgMinutes int                `json:"baselineAvgMinutes"`
	DeltaPct           float64            `json:"deltaPct"`
	UploadBytes        int64              `json:"uploadBytes"`
	DownloadBytes      int64              `json:"downloadBytes"`
	ProxySharePct      float64            `json:"proxySharePct"`
	NightMinutes       int                `json:"nightMinutes"`
	GamingMinutes      int                `json:"gamingMinutes"`
	VideoMinutes       int                `json:"videoMinutes"`
	MaxRiskScore       int                `json:"maxRiskScore"`
	HighRiskCount      int                `json:"highRiskCount"`
	SuspiciousCount    int                `json:"suspiciousCount"`
	TopApps            []DeviceAppStat    `json:"topApps"`
	HourlySparkline    [24]int            `json:"hourlySparkline"`
	PeakHourLabel      string             `json:"peakHourLabel"`
	PersonaTags        []DevicePersonaTag `json:"personaTags"`
	AgeBracket         string             `json:"ageBracket,omitempty"`
	GenderLabel        string             `json:"genderLabel,omitempty"`
	Occupation         string             `json:"occupation,omitempty"`
	PersonalityType    string             `json:"personalityType,omitempty"`
	JungArchetype      string             `json:"jungArchetype,omitempty"`
	CoreTemperament    string             `json:"coreTemperament,omitempty"`
	TechSavviness      int                `json:"techSavviness,omitempty"`
}

// HouseDeviceHourRow 描述全屋 24h 群体作息热力矩阵中的单行。
type HouseDeviceHourRow struct {
	DeviceIP   string  `json:"deviceIp"`
	DeviceName string  `json:"deviceName"`
	DeviceRole string  `json:"deviceRole"`
	TotalMins  int     `json:"totalMins"`
	Hours      [24]int `json:"hours"`
}

// HouseAppDeviceShare 描述全屋同一款 App 在单台设备上的使用份额。
type HouseAppDeviceShare struct {
	DeviceIP          string `json:"deviceIp"`
	DeviceName        string `json:"deviceName"`
	ForegroundMinutes int    `json:"foregroundMinutes"`
	Bytes             int64  `json:"bytes"`
}

// HouseAppDistribution 描述全屋聚合的应用使用分布与跨设备归属。
type HouseAppDistribution struct {
	AppName           string                `json:"appName"`
	Category          AppCategory           `json:"category"`
	CategoryLabel     string                `json:"categoryLabel"`
	TotalMinutes      int                   `json:"totalMinutes"`
	TotalBytes        int64                 `json:"totalBytes"`
	DeviceCount       int                   `json:"deviceCount"`
	CatalogSuffixes   []string              `json:"catalogSuffixes,omitempty"`
	Devices           []HouseAppDeviceShare `json:"devices"`
}

// DeviceCoOccurrence 描述通过 24h 作息向量与共享应用推导的跨设备同频关联。
type DeviceCoOccurrence struct {
	DeviceAIP     string   `json:"deviceAIp"`
	DeviceAName   string   `json:"deviceAName"`
	DeviceBIP     string   `json:"deviceBIp"`
	DeviceBName   string   `json:"deviceBName"`
	SimilarityPct float64  `json:"similarityPct"`
	SharedApps          []string `json:"sharedApps"`
	Hypothesis          string   `json:"hypothesis"`
	ConfirmedPersonID   string   `json:"confirmedPersonId,omitempty"`
	ConfirmedPersonName string   `json:"confirmedPersonName,omitempty"`
}

// HouseUnknownDomain 描述全屋高频但尚未被应用词典收录的未知域名。
type HouseUnknownDomain struct {
	Domain            string   `json:"domain"`
	TotalBytes        int64    `json:"totalBytes"`
	DeviceCount       int      `json:"deviceCount"`
	PrimaryDeviceIP   string   `json:"primaryDeviceIp"`
	PrimaryDeviceName string   `json:"primaryDeviceName"`
	Devices           []string `json:"devices"`
}

// HouseProfileOverview 描述全屋行为指挥中心全景概览报告。
type HouseProfileOverview struct {
	Range                  DeviceProfileRange       `json:"range"`
	GeneratedAt            string                   `json:"generatedAt"`
	ActiveDeviceCount      int                      `json:"activeDeviceCount"`
	OnlineDeviceCount      int                      `json:"onlineDeviceCount"`
	TotalForegroundMinutes int                      `json:"totalForegroundMinutes"`
	TotalUploadBytes       int64                    `json:"totalUploadBytes"`
	TotalDownloadBytes     int64                    `json:"totalDownloadBytes"`
	ProxySharePct          float64                  `json:"proxySharePct"`
	NightActiveDevices     []string                 `json:"nightActiveDevices"`
	UnknownDomainCount     int                      `json:"unknownDomainCount"`
	Devices                []HouseDeviceProfileCard `json:"devices"`
	HourlyMatrix           []HouseDeviceHourRow     `json:"hourlyMatrix"`
	TopApps                []HouseAppDistribution   `json:"topApps"`
	CoOccurrences          []DeviceCoOccurrence     `json:"coOccurrences"`
	UnknownDomains         []HouseUnknownDomain     `json:"unknownDomains"`
	DriftSuggestions       []DeviceDriftSuggestion  `json:"driftSuggestions"`
	MergeConfig            ProfileMergeSettings     `json:"mergeConfig"`
	Presence               *HousePresenceSummary    `json:"presence,omitempty"`
	Persons                []HousePersonProfile     `json:"persons"`
}

func collectCandidateDeviceIPs(state *persistedAuditState, hist *persistedProfileHistory, plan *identityResolutionPlan) []string {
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
		cand = plan.canonicalIP(cand)
		dedupKey := profileDeviceKey(cand, mac)
		if plan.clusterForIP(cand) != nil {
			dedupKey = "cluster:" + cand
		}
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
	slices.Sort(ips)
	return ips
}

func (c *Collector) BuildHouseProfileOverview(_ context.Context, cfg *config.Config, rng DeviceProfileRange) *HouseProfileOverview {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTimeLocked()
	rng = normalizeProfileRange(rng)
	env := c.prepareProfileBuildEnvForRangeLocked(cfg, now, rng)
	if c.houseOverviewCache != nil {
		if cached := c.houseOverviewCache[rng]; cached != nil {
			return cached
		}
	}
	state, hist := env.state, env.hist
	ov := &HouseProfileOverview{
		Range:              rng,
		GeneratedAt:        now.Format("2006-01-02 15:04:05"),
		NightActiveDevices: []string{},
		Devices:            []HouseDeviceProfileCard{},
		HourlyMatrix:       []HouseDeviceHourRow{},
		TopApps:            []HouseAppDistribution{},
		CoOccurrences:      []DeviceCoOccurrence{},
		UnknownDomains:     []HouseUnknownDomain{},
		DriftSuggestions:   []DeviceDriftSuggestion{},
		Persons:            []HousePersonProfile{},
	}
	if env.identityPlan != nil {
		ov.MergeConfig = env.identityPlan.settings
		if len(env.identityPlan.suggestions) > 0 {
			ov.DriftSuggestions = slices.Clone(env.identityPlan.suggestions)
		}
	}

	candIPs := collectCandidateDeviceIPs(state, hist, env.identityPlan)
	type builtPair struct {
		card     HouseDeviceProfileCard
		rep      *DeviceProfileReport
		simHours [24]int
	}
	pairs := make([]builtPair, 0, len(candIPs))
	var extraAwayPresInputs []housePresenceDeviceInput
	appAgg := make(map[string]*HouseAppDistribution)
	unkAgg := make(map[string]*struct {
		domain    string
		bytes     int64
		devBytes  map[string]int64
		devNames  map[string]string
		devLabels []string
	})
	var proxyWeightedSum, totalTraffic int64

	for _, ip := range candIPs {
		rep := c.buildDeviceProfileInternalLocked(env, ip, rng, true)
		if rep == nil {
			continue
		}
		totBytes := rep.UploadBytes + rep.DownloadBytes
		if rep.TotalForegroundMinutes == 0 && totBytes == 0 && (rng == ProfileRangeYesterday || len(rep.LiveNow) == 0) && rep.TotalBackgroundMinutes == 0 {
			if rng != ProfileRangeYesterday && rep.Circadian.AwayStatus == "away" {
				extraAwayPresInputs = append(extraAwayPresInputs, housePresenceDeviceInput{rep: rep})
			}
			continue
		}
		ov.TotalForegroundMinutes += rep.TotalForegroundMinutes
		ov.TotalUploadBytes += rep.UploadBytes
		ov.TotalDownloadBytes += rep.DownloadBytes
		totalTraffic += totBytes
		if totBytes > 0 {
			proxyWeightedSum += int64(math.Round(float64(totBytes) * (rep.ProxySharePct / 100.0)))
		}
		if len(rep.LiveNow) > 0 {
			ov.OnlineDeviceCount++
		}
		if rep.Circadian.NightMinutes >= 5 {
			ov.NightActiveDevices = append(ov.NightActiveDevices, rep.DeviceName)
		}

		var spark [24]int
		for _, h := range rep.HourlyTimeline {
			if h.Hour >= 0 && h.Hour < 24 {
				spark[h.Hour] = h.ForegroundMinutes
			}
		}
		simHours := spark
		var gMins, vMins int
		for _, cat := range rep.Categories {
			switch cat.Category {
			case AppCategoryGaming, AppCategoryGamingMusic:
				gMins += cat.Minutes
			case AppCategoryVideo:
				vMins += cat.Minutes
			}
		}
		top3 := rep.TopApps
		if len(top3) > 3 {
			top3 = top3[:3]
		}
		tags3 := rep.PersonaTags
		if len(tags3) > 3 {
			tags3 = tags3[:3]
		}
		card := HouseDeviceProfileCard{
			DeviceIP:           rep.DeviceIP,
			AssociatedIPs:      rep.AssociatedIPs,
			MergedPeers:        rep.MergedPeers,
			DeviceName:         rep.DeviceName,
			DeviceMAC:          rep.DeviceMAC,
			DeviceRole:         rep.DeviceRole,
			Vendor:             rep.Fingerprint.Vendor,
			OSFamily:           rep.Fingerprint.OSFamily,
			Codename:           rep.Codename,
			AllowOverseas:      rep.AllowOverseas,
			OnlineNow:          len(rep.LiveNow) > 0,
			LiveApps:           rep.LiveNow,
			ForegroundMinutes:  rep.TotalForegroundMinutes,
			BaselineAvgMinutes: rep.BaselineDrift.BaselineAvgMinutes,
			DeltaPct:           rep.BaselineDrift.DeltaPct,
			UploadBytes:        rep.UploadBytes,
			DownloadBytes:      rep.DownloadBytes,
			ProxySharePct:      rep.ProxySharePct,
			NightMinutes:       rep.Circadian.NightMinutes,
			GamingMinutes:      gMins,
			VideoMinutes:       vMins,
			MaxRiskScore:       max(rep.Shadow.MaxSecurityScore, rep.Shadow.MaxPrivacyScore),
			HighRiskCount:      rep.Shadow.HighRiskFlows,
			SuspiciousCount:    rep.Shadow.SuspiciousFlows,
			TopApps:            top3,
			HourlySparkline:    spark,
			PeakHourLabel:      rep.PeakHourLabel,
			PersonaTags:        tags3,
			PersonalityType:    rep.DeepPersona.Personality.MBTITendency,
			TechSavviness:      rep.DeepPersona.Socioeconomic.TechSavviness,
		}
		if rep.Person != nil {
			card.PersonID = rep.Person.PersonID
			card.PersonName = rep.Person.PersonName
		}
		if rep.DeepPersona.DataQuality != "insufficient" && rep.DeepPersona.DataQuality != "non_human" {
			if g := rep.DeepPersona.Gender.Label; g == "男" || g == "女" {
				card.GenderLabel = g
			}
			if rep.DeepPersona.AgeBracket.EstimatedAge > 0 {
				card.AgeBracket = rep.DeepPersona.AgeBracket.Label
			}
			if occ := rep.DeepPersona.Occupation.Label; occ != "" && occ != "不适用" && occ != "待判定" {
				card.Occupation = occ
			}
			card.JungArchetype = rep.DeepPersona.Psychodynamics.Jungian.PrimaryArchetype
			card.CoreTemperament = rep.DeepPersona.Psychodynamics.CoreTemperament
		}
		pairs = append(pairs, builtPair{card: card, rep: rep, simHours: simHours})

		for _, a := range rep.TopApps {
			if a.AppName == defaultUnclassifiedWebsiteApp {
				for _, tgt := range a.Targets {
					if tgt.Target == "" {
						continue
					}
					u := unkAgg[tgt.Target]
					if u == nil {
						u = &struct {
							domain    string
							bytes     int64
							devBytes  map[string]int64
							devNames  map[string]string
							devLabels []string
						}{domain: tgt.Target, devBytes: make(map[string]int64), devNames: make(map[string]string), devLabels: []string{}}
						unkAgg[tgt.Target] = u
					}
					u.bytes += tgt.Bytes
					u.devBytes[rep.DeviceIP] += tgt.Bytes
					u.devNames[rep.DeviceIP] = rep.DeviceName
					if !slices.Contains(u.devLabels, rep.DeviceName) {
						u.devLabels = append(u.devLabels, rep.DeviceName)
					}
				}
				continue
			}
			dist := appAgg[a.AppName]
			if dist == nil {
				dist = &HouseAppDistribution{
					AppName:         a.AppName,
					Category:        a.Category,
					CategoryLabel:   a.CategoryLabel,
					CatalogSuffixes: a.CatalogSuffixes,
				}
				appAgg[a.AppName] = dist
			}
			dist.TotalMinutes += a.ForegroundMinutes
			dist.TotalBytes += a.UploadBytes + a.DownloadBytes
			dist.Devices = append(dist.Devices, HouseAppDeviceShare{
				DeviceIP:          rep.DeviceIP,
				DeviceName:        rep.DeviceName,
				ForegroundMinutes: a.ForegroundMinutes,
				Bytes:             a.UploadBytes + a.DownloadBytes,
			})
		}
	}

	slices.SortFunc(pairs, func(a, b builtPair) int {
		return cmp.Or(
			cmp.Compare(boolToInt(b.card.OnlineNow), boolToInt(a.card.OnlineNow)),
			cmp.Compare(b.card.ForegroundMinutes, a.card.ForegroundMinutes),
			cmp.Compare(b.card.UploadBytes+b.card.DownloadBytes, a.card.UploadBytes+a.card.DownloadBytes),
			cmp.Compare(a.card.DeviceName, b.card.DeviceName),
		)
	})

	ov.ActiveDeviceCount = len(pairs)
	if totalTraffic > 0 {
		ov.ProxySharePct = math.Round((float64(proxyWeightedSum)/float64(totalTraffic))*1000) / 10
	}
	presInputs := make([]housePresenceDeviceInput, 0, len(pairs))
	personPairs := make([]housePersonDevicePair, 0, len(pairs))
	for i, p := range pairs {
		ov.Devices = append(ov.Devices, p.card)
		presInputs = append(presInputs, housePresenceDeviceInput{rep: p.rep})
		personPairs = append(personPairs, housePersonDevicePair{card: p.card, rep: p.rep})
		if i < 16 {
			ov.HourlyMatrix = append(ov.HourlyMatrix, HouseDeviceHourRow{
				DeviceIP:   p.card.DeviceIP,
				DeviceName: p.card.DeviceName,
				DeviceRole: p.card.DeviceRole,
				TotalMins:  p.card.ForegroundMinutes,
				Hours:      p.card.HourlySparkline,
			})
		}
	}
	presInputs = append(presInputs, extraAwayPresInputs...)
	ov.Presence = computeHousePresenceSummary(env, rng, presInputs)
	ov.Persons = buildHousePersonProfiles(env, rng, personPairs, ov.Presence)

	// 全屋 Top App 分布
	for _, dist := range appAgg {
		dist.DeviceCount = len(dist.Devices)
		slices.SortFunc(dist.Devices, func(a, b HouseAppDeviceShare) int {
			return cmp.Or(cmp.Compare(b.ForegroundMinutes, a.ForegroundMinutes), cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.DeviceName, b.DeviceName))
		})
		ov.TopApps = append(ov.TopApps, *dist)
	}
	slices.SortFunc(ov.TopApps, func(a, b HouseAppDistribution) int {
		return cmp.Or(cmp.Compare(b.TotalMinutes, a.TotalMinutes), cmp.Compare(b.TotalBytes, a.TotalBytes), cmp.Compare(a.AppName, b.AppName))
	})
	if len(ov.TopApps) > 15 {
		ov.TopApps = ov.TopApps[:15]
	}

	// 未知高频域名榜
	ov.UnknownDomainCount = len(unkAgg)
	for _, u := range unkAgg {
		var bestIP, bestName string
		var bestB int64 = -1
		for ip, b := range u.devBytes {
			if b > bestB || (b == bestB && ip < bestIP) {
				bestB, bestIP, bestName = b, ip, u.devNames[ip]
			}
		}
		ov.UnknownDomains = append(ov.UnknownDomains, HouseUnknownDomain{
			Domain:            u.domain,
			TotalBytes:        u.bytes,
			DeviceCount:       len(u.devBytes),
			PrimaryDeviceIP:   bestIP,
			PrimaryDeviceName: bestName,
			Devices:           u.devLabels,
		})
	}
	slices.SortFunc(ov.UnknownDomains, func(a, b HouseUnknownDomain) int {
		return cmp.Or(cmp.Compare(b.TotalBytes, a.TotalBytes), cmp.Compare(b.DeviceCount, a.DeviceCount), cmp.Compare(a.Domain, b.Domain))
	})
	if len(ov.UnknownDomains) > 20 {
		ov.UnknownDomains = ov.UnknownDomains[:20]
	}

	// 跨设备同频关联推演（排除 NAT 下级路由）
	for i := 0; i < len(pairs); i++ {
		pa := pairs[i]
		if pa.rep.IsNatSubRouter || pa.card.ForegroundMinutes < 15 {
			continue
		}
		appSetA := make(map[string]bool, len(pa.rep.TopApps))
		for _, a := range pa.rep.TopApps {
			if a.AppName != defaultUnclassifiedWebsiteApp {
				appSetA[a.AppName] = true
			}
		}
		for j := i + 1; j < len(pairs); j++ {
			pb := pairs[j]
			if pb.rep.IsNatSubRouter || pb.card.ForegroundMinutes < 15 {
				continue
			}
			timeSim := cosineSim24(pa.simHours, pb.simHours)
			shared := []string{}
			unionCount := len(appSetA)
			for _, b := range pb.rep.TopApps {
				if b.AppName == defaultUnclassifiedWebsiteApp {
					continue
				}
				if appSetA[b.AppName] {
					shared = append(shared, b.AppName)
				} else {
					unionCount++
				}
			}
			jaccard := 0.0
			if unionCount > 0 {
				jaccard = float64(len(shared)) / float64(unionCount)
			}
			combined := timeSim*0.7 + jaccard*0.3
			if combined >= 0.55 {
				simPct := math.Round(combined*1000) / 10
				hyp := "作息节律高度同步，可能属于同作息家庭成员"
				if len(shared) >= 2 || simPct >= 75 {
					hyp = fmt.Sprintf("高度同频且共享 %d 款常用应用，疑似同一用户多终端协同", len(shared))
				}
				co := DeviceCoOccurrence{
					DeviceAIP:     pa.card.DeviceIP,
					DeviceAName:   pa.card.DeviceName,
					DeviceBIP:     pb.card.DeviceIP,
					DeviceBName:   pb.card.DeviceName,
					SimilarityPct: simPct,
					SharedApps:    shared,
					Hypothesis:    hyp,
				}
				if pa.rep.Person != nil && pb.rep.Person != nil && pa.rep.Person.PersonID == pb.rep.Person.PersonID {
					co.ConfirmedPersonID = pa.rep.Person.PersonID
					co.ConfirmedPersonName = pa.rep.Person.PersonName
				}
				ov.CoOccurrences = append(ov.CoOccurrences, co)
			}
		}
	}
	slices.SortFunc(ov.CoOccurrences, func(a, b DeviceCoOccurrence) int {
		return cmp.Compare(b.SimilarityPct, a.SimilarityPct)
	})
	if len(ov.CoOccurrences) > 6 {
		ov.CoOccurrences = ov.CoOccurrences[:6]
	}
	if c.houseOverviewCache == nil {
		c.houseOverviewCache = make(map[DeviceProfileRange]*HouseProfileOverview, len(AllProfileRanges()))
	}
	c.houseOverviewCache[rng] = ov
	return ov
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
