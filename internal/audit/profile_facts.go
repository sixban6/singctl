// 文件职责：实现单设备事实级网络遥测指标（Metric #5 上下行不对称比、#6 后台/夜间高频唤醒、#7 7日首现应用与直连IP、#8 出口占比与疑似误走代理、#9 连接重试风暴、#10 耗流Top5与MB/min密度、#11 OS生态识别、#12 IPv4/IPv6双栈占比）。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

// DeviceWakeupItem 描述后台/夜间高频建连唤醒目标（Metric #6）。
type DeviceWakeupItem struct {
	AppName   string `json:"appName"`
	Target    string `json:"target"`
	ConnCount int    `json:"connCount"`
	Bytes     int64  `json:"bytes"`
	Category  string `json:"category"`
	IsNight   bool   `json:"isNight"`
}

// DeviceDirectIPNovelty 描述近 7 日首次出现的异常裸 IP 目标（Metric #7）。
type DeviceDirectIPNovelty struct {
	Target    string  `json:"target"`
	Bytes     int64   `json:"bytes"`
	ConnCount int     `json:"connCount"`
	Outbound  string  `json:"outbound"`
	RiskScore float64 `json:"riskScore"`
}

// DeviceOutboundStat 描述按真实出口策略组聚合的流量与占比（Metric #8）。
type DeviceOutboundStat struct {
	Outbound  string  `json:"outbound"`
	Bytes     int64   `json:"bytes"`
	SharePct  float64 `json:"sharePct"`
	ConnCount int     `json:"connCount"`
	IsDirect  bool    `json:"isDirect"`
}

// DeviceProxyLeakItem 描述疑似国内/CN CDN 误走代理出口的高流量目标（Metric #8）。
type DeviceProxyLeakItem struct {
	Target   string `json:"target"`
	AppName  string `json:"appName"`
	Outbound string `json:"outbound"`
	Bytes    int64  `json:"bytes"`
	Reason   string `json:"reason"`
}

// DeviceRetryStormItem 描述高频建连但极低/零下行的重试风暴或受阻循环（Metric #9）。
type DeviceRetryStormItem struct {
	Target    string `json:"target"`
	AppName   string `json:"appName"`
	Outbound  string `json:"outbound"`
	ConnCount int    `json:"connCount"`
	DownBytes int64  `json:"downBytes"`
	Reason    string `json:"reason"`
}

// DeviceBandwidthApp 描述按字节排序的耗流 Top 5 应用与单位时长带宽密度（Metric #10）。
type DeviceBandwidthApp struct {
	AppName           string  `json:"appName"`
	Category          string  `json:"category"`
	Bytes             int64   `json:"bytes"`
	ForegroundMinutes int     `json:"foregroundMinutes"`
	BytesPerMinMB     float64 `json:"bytesPerMinMb"`
	ProxySharePct     float64 `json:"proxySharePct"`
}

// DeviceFactualMetrics 汇总单设备的 8 项高置信事实级网络遥测指标（Metrics #5..#12）。
type DeviceFactualMetrics struct {
	UploadDownloadRatio float64                 `json:"uploadDownloadRatio"`
	UploadRatioStatus   string                  `json:"uploadRatioStatus"`
	BackgroundWakeups   []DeviceWakeupItem      `json:"backgroundWakeups,omitempty"`
	FirstSeenApps       []string                `json:"firstSeenApps,omitempty"`
	FirstSeenDirectIPs  []DeviceDirectIPNovelty `json:"firstSeenDirectIps,omitempty"`
	OutboundBreakdown   []DeviceOutboundStat    `json:"outboundBreakdown,omitempty"`
	ProxyLeakSuspects   []DeviceProxyLeakItem   `json:"proxyLeakSuspects,omitempty"`
	RetryStorms         []DeviceRetryStormItem  `json:"retryStorms,omitempty"`
	TopBandwidthApps    []DeviceBandwidthApp    `json:"topBandwidthApps,omitempty"`
	Ecosystem           string                  `json:"ecosystem,omitempty"`
	EcosystemConfidence int                     `json:"ecosystemConfidence,omitempty"`
	EcosystemEvidence   []string                `json:"ecosystemEvidence,omitempty"`
	IPv4Bytes           int64                   `json:"ipv4Bytes"`
	IPv6Bytes           int64                   `json:"ipv6Bytes"`
	IPv6SharePct        float64                 `json:"ipv6SharePct"`
	IPv4Conns           int                     `json:"ipv4Conns"`
	IPv6Conns           int                     `json:"ipv6Conns"`
}

var cnProxyLeakTokens = []string{
	"bilivideo", "douyinvod", "alicdn", "qcloud", "qq.com", "bdstatic",
	"jd.com", "taobao", "weibo", "163.com", "iqiyi", "youku", "mgtv",
	"bytedance", "byteimg", "toutiao", "xiaohongshu", "xhscdn",
	"pinduoduo", "meituan", "amap", "zhimg",
}

func isDomesticCNLeakTarget(targetLow string) bool {
	if targetLow == "" {
		return false
	}
	if strings.HasSuffix(targetLow, ".cn") {
		return true
	}
	for _, tok := range cnProxyLeakTokens {
		if strings.Contains(targetLow, tok) {
			return true
		}
	}
	return false
}

func populateAppBytesPerMin(apps []DeviceAppStat) {
	for i := range apps {
		tot := apps[i].UploadBytes + apps[i].DownloadBytes
		if tot >= 1024*1024 {
			apps[i].BytesPerMinMB = math.Round((float64(tot)/1048576.0/float64(max(1, apps[i].ForegroundMinutes)))*100) / 100
		}
	}
}

func visitDeviceIndexedFlows(env *profileBuildEnv, rep *DeviceProfileReport, normIP, mac string, fn func(*indexedProfileFlow)) {
	if env == nil || env.flowIdx == nil || env.flowIdx.totalFlows == 0 || rep == nil {
		return
	}
	idx := env.flowIdx
	macLow := strings.ToLower(strings.TrimSpace(mac))
	ipBucket := idx.byIP[normIP]
	var macBucket []*indexedProfileFlow
	if macLow != "" {
		macBucket = idx.byMAC[macLow]
	}
	seen := make(map[*indexedProfileFlow]struct{}, len(ipBucket)+len(macBucket))
	visit := func(list []*indexedProfileFlow) {
		for _, it := range list {
			if it == nil || it.blocked {
				continue
			}
			if _, dup := seen[it]; dup {
				continue
			}
			seen[it] = struct{}{}
			fn(it)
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

func computeDeviceFactualMetrics(
	rep *DeviceProfileReport,
	env *profileBuildEnv,
	digest *deviceHistDigest,
	normIP, mac string,
) {
	if rep == nil {
		return
	}
	populateAppBytesPerMin(rep.TopApps)
	populateAppBytesPerMin(rep.SystemApps)
	if rep.summaryOnly {
		return
	}

	fm := &DeviceFactualMetrics{UploadRatioStatus: "normal"}

	// #5 上下行不对称比
	if rep.UploadBytes+rep.DownloadBytes >= 64*1024 {
		ratio := math.Round((float64(rep.UploadBytes)/float64(max(int64(1), rep.DownloadBytes)))*100) / 100
		fm.UploadDownloadRatio = ratio
		switch {
		case ratio >= 0.8 && rep.UploadBytes >= 20*1024*1024:
			fm.UploadRatioStatus = "abnormal"
		case ratio >= 0.4:
			fm.UploadRatioStatus = "elevated"
		}
	}

	// #7a 首现新应用（仅 today/24h 且至少存在 1 天过往历史）
	if digest != nil && digest.pastDaysCount >= 1 && (rep.Range == ProfileRangeToday || rep.Range == ProfileRange24h) {
		for _, a := range rep.TopApps {
			if a.IsInfra || a.ForegroundMinutes == 0 || a.AppName == "" || a.AppName == defaultUnclassifiedWebsiteApp {
				continue
			}
			if !digest.historicalApps[a.AppName] {
				fm.FirstSeenApps = append(fm.FirstSeenApps, a.AppName)
				if len(fm.FirstSeenApps) >= 6 {
					break
				}
			}
		}
	}

	// #10 耗流 Top 5
	allApps := make([]DeviceBandwidthApp, 0, len(rep.TopApps)+len(rep.SystemApps))
	appendBW := func(list []DeviceAppStat) {
		for _, a := range list {
			tot := a.UploadBytes + a.DownloadBytes
			if tot <= 0 {
				continue
			}
			mbPerMin := math.Round((float64(tot)/1048576.0/float64(max(1, a.ForegroundMinutes)))*100) / 100
			allApps = append(allApps, DeviceBandwidthApp{
				AppName:           a.AppName,
				Category:          string(cmp.Or(a.Category, AppCategoryOther)),
				Bytes:             tot,
				ForegroundMinutes: a.ForegroundMinutes,
				BytesPerMinMB:     mbPerMin,
				ProxySharePct:     a.ProxySharePct,
			})
		}
	}
	appendBW(rep.TopApps)
	appendBW(rep.SystemApps)
	slices.SortFunc(allApps, func(a, b DeviceBandwidthApp) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(b.ForegroundMinutes, a.ForegroundMinutes), cmp.Compare(a.AppName, b.AppName))
	})
	if len(allApps) > 5 {
		allApps = allApps[:5]
	}
	if len(allApps) > 0 {
		fm.TopBandwidthApps = allApps
	}

	type obAgg struct {
		bytes    int64
		conns    int
		isDirect bool
	}
	type targetAgg struct {
		appName  string
		target   string
		outbound string
		category string
		conns    int
		upBytes  int64
		dnBytes  int64
		isNight  bool
	}
	obMap := make(map[string]*obAgg, 6)
	wakeupMap := make(map[string]*targetAgg, 8)
	leakMap := make(map[string]*targetAgg, 4)
	retryMap := make(map[string]*targetAgg, 8)
	directIPMap := make(map[string]*DeviceDirectIPNovelty, 4)
	var flowTotalBytes int64
	var ecoDomains []string

	pastTargets := collectPastKnownTargets(env, rep.DeviceIP, mac)
	todayStartUnix := int64(0)
	if env != nil {
		todayStartUnix = env.todayStartMin * 60
	}

	visitDeviceIndexedFlows(env, rep, normIP, mac, func(it *indexedProfileFlow) {
		e := it.entry
		if e == nil {
			return
		}
		bytes := e.UploadBytes + e.DownloadBytes
		conns := max(1, e.ConnCount)
		ob := cmp.Or(strings.TrimSpace(e.Outbound), "DIRECT")
		direct := isDirectOutbound(ob)
		tLow := it.targetLower

		// #12 IPv4 / IPv6 双栈统计
		isV6 := strings.Contains(e.DestIP, ":") || strings.Contains(e.DeviceIP, ":") || (e.IsDirectIP && strings.Contains(e.Target, ":"))
		if isV6 {
			fm.IPv6Bytes += bytes
			fm.IPv6Conns += conns
		} else {
			fm.IPv4Bytes += bytes
			fm.IPv4Conns += conns
		}

		// #8a 出口流量占比
		flowTotalBytes += bytes
		oa := obMap[ob]
		if oa == nil {
			oa = &obAgg{isDirect: direct}
			obMap[ob] = oa
		}
		oa.bytes += bytes
		oa.conns += conns

		var cat AppCatalogEntry
		if env.store != nil {
			cat = env.store.ClassifyApp(e.Target, e.DestIP, e.Rule, e.RawHost)
		}
		appName := cmp.Or(cat.Name, defaultUnclassifiedWebsiteApp)
		catLabel := CategoryDisplayLabel(cmp.Or(cat.Category, AppCategoryOther))

		if tLow != "" && len(ecoDomains) < 48 {
			ecoDomains = append(ecoDomains, tLow)
		}

		// #6 后台/夜间高频唤醒
		isNight := e.NightHits > 0
		if e.ConnCount >= 5 && (cat.IsInfra || isNight || cat.Category == AppCategorySystem || bytes/int64(conns) < 16*1024) {
			wkKey := appName + "|" + tLow
			wk := wakeupMap[wkKey]
			if wk == nil {
				wk = &targetAgg{appName: appName, target: cmp.Or(e.Target, e.DestIP), category: catLabel}
				wakeupMap[wkKey] = wk
			}
			wk.conns += e.ConnCount
			wk.upBytes += e.UploadBytes
			wk.dnBytes += e.DownloadBytes
			if isNight {
				wk.isNight = true
			}
		}

		// #7b 7 日首次出现异常直连 IP
		if e.IsDirectIP && e.Target != "" && !pastTargets[tLow] {
			isFresh := digest == nil || digest.pastDaysCount == 0 || e.FirstSeenUnix == 0 || e.FirstSeenUnix >= todayStartUnix
			if isFresh && (bytes >= 64*1024 || it.riskScore >= 30) {
				cur := directIPMap[e.Target]
				if cur == nil {
					cur = &DeviceDirectIPNovelty{Target: e.Target, Outbound: ob}
					directIPMap[e.Target] = cur
				}
				cur.Bytes += bytes
				cur.ConnCount += conns
				if float64(it.riskScore) > cur.RiskScore {
					cur.RiskScore = float64(it.riskScore)
				}
			}
		}

		// #8b 疑似国内 CDN 误走代理
		if !direct && !e.IsDirectIP && isDomesticCNLeakTarget(tLow) {
			lkKey := tLow + "|" + ob
			lk := leakMap[lkKey]
			if lk == nil {
				lk = &targetAgg{appName: appName, target: e.Target, outbound: ob}
				leakMap[lkKey] = lk
			}
			lk.upBytes += e.UploadBytes
			lk.dnBytes += e.DownloadBytes
		}

		// #9 连接重试风暴候选
		if e.Target != "" {
			rkKey := tLow + "|" + ob
			rk := retryMap[rkKey]
			if rk == nil {
				rk = &targetAgg{appName: appName, target: e.Target, outbound: ob}
				retryMap[rkKey] = rk
			}
			rk.conns += e.ConnCount
			rk.dnBytes += e.DownloadBytes
		}
	})

	if totStack := fm.IPv4Bytes + fm.IPv6Bytes; totStack > 0 {
		fm.IPv6SharePct = math.Round((float64(fm.IPv6Bytes)/float64(totStack))*1000) / 10
	} else if totC := fm.IPv4Conns + fm.IPv6Conns; totC > 0 {
		fm.IPv6SharePct = math.Round((float64(fm.IPv6Conns)/float64(totC))*1000) / 10
	}

	if len(obMap) > 0 {
		obs := make([]DeviceOutboundStat, 0, len(obMap))
		for ob, agg := range obMap {
			pct := 0.0
			if flowTotalBytes > 0 {
				pct = math.Round((float64(agg.bytes)/float64(flowTotalBytes))*1000) / 10
			}
			obs = append(obs, DeviceOutboundStat{Outbound: ob, Bytes: agg.bytes, SharePct: pct, ConnCount: agg.conns, IsDirect: agg.isDirect})
		}
		slices.SortFunc(obs, func(a, b DeviceOutboundStat) int {
			return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(b.ConnCount, a.ConnCount), cmp.Compare(a.Outbound, b.Outbound))
		})
		if len(obs) > 6 {
			obs = obs[:6]
		}
		fm.OutboundBreakdown = obs
	}

	if len(leakMap) > 0 {
		var leaks []DeviceProxyLeakItem
		for _, lk := range leakMap {
			if tot := lk.upBytes + lk.dnBytes; tot >= 2*1024*1024 {
				leaks = append(leaks, DeviceProxyLeakItem{
					Target: lk.target, AppName: lk.appName, Outbound: lk.outbound, Bytes: tot,
					Reason: fmt.Sprintf("国内/CN CDN 流量（%.1f MB）经由代理出口 %s", float64(tot)/1048576.0, lk.outbound),
				})
			}
		}
		slices.SortFunc(leaks, func(a, b DeviceProxyLeakItem) int {
			return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Target, b.Target))
		})
		if len(leaks) > 5 {
			leaks = leaks[:5]
		}
		fm.ProxyLeakSuspects = leaks
	}

	if len(wakeupMap) > 0 {
		wakes := make([]DeviceWakeupItem, 0, len(wakeupMap))
		for _, wk := range wakeupMap {
			if wk.conns >= 5 {
				wakes = append(wakes, DeviceWakeupItem{
					AppName: wk.appName, Target: wk.target, ConnCount: wk.conns,
					Bytes: wk.upBytes + wk.dnBytes, Category: wk.category, IsNight: wk.isNight,
				})
			}
		}
		slices.SortFunc(wakes, func(a, b DeviceWakeupItem) int {
			return cmp.Or(cmp.Compare(b.ConnCount, a.ConnCount), cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Target, b.Target))
		})
		if len(wakes) > 5 {
			wakes = wakes[:5]
		}
		fm.BackgroundWakeups = wakes
	}

	if len(directIPMap) > 0 {
		dips := make([]DeviceDirectIPNovelty, 0, len(directIPMap))
		for _, v := range directIPMap {
			dips = append(dips, *v)
		}
		slices.SortFunc(dips, func(a, b DeviceDirectIPNovelty) int {
			return cmp.Or(cmp.Compare(b.RiskScore, a.RiskScore), cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Target, b.Target))
		})
		if len(dips) > 5 {
			dips = dips[:5]
		}
		fm.FirstSeenDirectIPs = dips
	}

	if len(retryMap) > 0 {
		var storms []DeviceRetryStormItem
		for _, rk := range retryMap {
			if rk.conns < 12 || rk.dnBytes/int64(rk.conns) >= 1500 {
				continue
			}
			reason := fmt.Sprintf("建连 %d 次但单次均值仅 %d B，疑似反复重试或握手受阻", rk.conns, rk.dnBytes/int64(rk.conns))
			if rk.dnBytes == 0 {
				reason = fmt.Sprintf("建连 %d 次且零下行回包，疑似目标不可达或被拦截", rk.conns)
			}
			storms = append(storms, DeviceRetryStormItem{
				Target: rk.target, AppName: rk.appName, Outbound: rk.outbound,
				ConnCount: rk.conns, DownBytes: rk.dnBytes, Reason: reason,
			})
		}
		slices.SortFunc(storms, func(a, b DeviceRetryStormItem) int {
			return cmp.Or(cmp.Compare(b.ConnCount, a.ConnCount), cmp.Compare(a.Target, b.Target))
		})
		if len(storms) > 5 {
			storms = storms[:5]
		}
		fm.RetryStorms = storms
	}

	fm.Ecosystem, fm.EcosystemConfidence, fm.EcosystemEvidence = identifyDeviceEcosystem(rep, ecoDomains)
	rep.FactualMetrics = fm
}

func collectPastKnownTargets(env *profileBuildEnv, ip, mac string) map[string]bool {
	out := make(map[string]bool)
	if env == nil || env.hist == nil {
		return out
	}
	cl := env.identityPlan.clusterForIP(ip)
	for dStr, snap := range env.hist.Days {
		if snap == nil || dStr == env.todayStr {
			continue
		}
		var dr *dailyDeviceRollup
		if cl != nil {
			dr = mergeDailyRollupsForCluster(snap.Devices, cl)
		} else {
			dr = findDailyDeviceRollup(snap.Devices, ip, mac)
		}
		if dr == nil {
			continue
		}
		for _, a := range dr.Apps {
			if a == nil {
				continue
			}
			for _, st := range a.SampleTargets {
				if t := strings.ToLower(strings.TrimSpace(st)); t != "" {
					out[t] = true
				}
			}
		}
	}
	return out
}

func identifyDeviceEcosystem(rep *DeviceProfileReport, domains []string) (string, int, []string) {
	if rep == nil {
		return "", 0, nil
	}
	role := strings.ToLower(strings.TrimSpace(rep.DeviceRole))
	if rep.IsNatSubRouter || role == "router" {
		return "下级路由 / 多端汇总", 95, []string{"设备角色：路由器 / 子网网关"}
	}

	type ecoScore struct {
		label string
		score int
		ev    []string
	}
	cands := map[string]*ecoScore{
		"apple":   {label: "Apple 生态 (iOS / macOS)"},
		"android": {label: "Android 生态"},
		"windows": {label: "Windows 生态"},
		"linux":   {label: "Linux / 服务器"},
		"console": {label: "游戏主机"},
		"iot":     {label: "智能家居 / IoT"},
	}
	add := func(key string, pts int, ev string) {
		c := cands[key]
		c.score += pts
		if ev != "" && len(c.ev) < 3 && !slices.Contains(c.ev, ev) {
			c.ev = append(c.ev, ev)
		}
	}

	vendorLow := strings.ToLower(rep.Fingerprint.Vendor)
	osLow := strings.ToLower(rep.Fingerprint.OSFamily)
	nameLow := strings.ToLower(rep.DeviceName)

	switch {
	case vendorLow == "apple" || strings.Contains(osLow, "ios") || strings.Contains(osLow, "macos") || strings.Contains(osLow, "ipados"):
		add("apple", 55, "硬件指纹："+cmp.Or(rep.Fingerprint.Vendor, rep.Fingerprint.OSFamily))
	case strings.Contains(osLow, "windows") || strings.Contains(nameLow, "win"):
		add("windows", 50, "系统指纹："+cmp.Or(rep.Fingerprint.OSFamily, "Windows"))
	case strings.Contains(osLow, "android") || strings.Contains(nameLow, "android") || strings.Contains(nameLow, "pixel") || strings.Contains(nameLow, "galaxy") || strings.Contains(nameLow, "redmi"):
		add("android", 50, "系统指纹："+cmp.Or(rep.Fingerprint.OSFamily, "Android"))
	case strings.Contains(osLow, "linux") || strings.Contains(nameLow, "ubuntu") || strings.Contains(nameLow, "debian") || strings.Contains(nameLow, "synology") || strings.Contains(nameLow, "nas"):
		add("linux", 48, "系统指纹："+cmp.Or(rep.Fingerprint.OSFamily, "Linux / NAS"))
	case role == "iot" || strings.Contains(osLow, "rtos") || strings.Contains(osLow, "embedded"):
		add("iot", 55, "设备角色：IoT / 嵌入式节点")
	}

	for _, d := range domains {
		switch {
		case strings.Contains(d, "apple.com") || strings.Contains(d, "icloud.com") || strings.Contains(d, "mzstatic.com"):
			add("apple", 35, "系统域名："+d)
		case strings.Contains(d, "windowsupdate") || strings.Contains(d, "msftconnecttest") || strings.Contains(d, "microsoft.com"):
			add("windows", 35, "系统域名："+d)
		case strings.Contains(d, "mtalk.google.com") || strings.Contains(d, "connectivitycheck.gstatic.com") || strings.Contains(d, "hicloud.com") || strings.Contains(d, "miui.com") || strings.Contains(d, "heytap"):
			add("android", 35, "系统域名："+d)
		case strings.Contains(d, "playstation") || strings.Contains(d, "nintendo") || strings.Contains(d, "xboxlive"):
			add("console", 45, "主机通道："+d)
		case strings.Contains(d, "io.mi.com") || strings.Contains(d, "tuyacn") || strings.Contains(d, "aqara"):
			add("iot", 40, "物联网云："+d)
		case strings.Contains(d, "synology.com") || strings.Contains(d, "ubuntu.com") || strings.Contains(d, "debian.org"):
			add("linux", 35, "系统域名："+d)
		}
	}

	for _, list := range [][]DeviceAppStat{rep.SystemApps, rep.TopApps} {
		for _, a := range list {
			al := strings.ToLower(a.AppName)
			switch {
			case strings.Contains(al, "apple") || strings.Contains(al, "icloud"):
				add("apple", 25, "系统服务："+a.AppName)
			case strings.Contains(al, "microsoft") || strings.Contains(al, "windows"):
				add("windows", 20, "系统服务："+a.AppName)
			case strings.Contains(al, "米家") || strings.Contains(al, "涂鸦"):
				add("iot", 30, "物联网服务："+a.AppName)
			case strings.Contains(al, "playstation") || strings.Contains(al, "nintendo"):
				add("console", 35, "主机服务："+a.AppName)
			}
		}
	}

	var best *ecoScore
	for _, c := range cands {
		if c.score > 0 && (best == nil || c.score > best.score || (c.score == best.score && c.label < best.label)) {
			best = c
		}
	}
	if best == nil {
		return "通用网络终端", 40, nil
	}
	conf := min(98, max(45, 35+best.score/2))
	if best.score >= 85 {
		conf = min(98, max(85, conf))
	}
	return best.label, conf, best.ev
}
