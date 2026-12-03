// 文件职责：实现跨 IP 漂移 6 维高置信度可逆自动识别合并引擎、冲突自动解绑、并查集聚类与下级 NAT 路由精准判定。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"singctl/internal/config"
)

const (
	maxPersistedIdentityLinks      = 32
	maxPersistedIdentityExclusions = 64
	identityEntryStaleDays         = 14
	driftSuggestMinScore           = 70
	natSubRouterMinFlows           = 120
	natSubRouterMinDevices         = 3
	natSubRouterFlowShare          = 0.85
	natSubRouterMinEcoFlows        = 3
)

// DeviceMergedPeer 描述已与当前终端自动或手动合并的历史漂移 IP 记录。
type DeviceMergedPeer struct {
	IP           string   `json:"ip"`
	OriginalName string   `json:"originalName"`
	Source       string   `json:"source"` // auto | manual
	Confidence   int      `json:"confidence"`
	Reasons      []string `json:"reasons"`
	PolicyBadges []string `json:"policyBadges"`
	LinkedAt     string   `json:"linkedAt,omitempty"`
}

// DeviceDriftSuggestion 描述处于半自动推荐区间（70%–87%）的疑似同设备 IP 漂移候选。
type DeviceDriftSuggestion struct {
	OldIP             string   `json:"oldIp"`
	OldName           string   `json:"oldName"`
	NewIP             string   `json:"newIp"`
	NewName           string   `json:"newName"`
	Confidence        int      `json:"confidence"`
	Reasons           []string `json:"reasons"`
	SharedApps        []string `json:"sharedApps"`
	SharedRareDomains []string `json:"sharedRareDomains"`
}

// ProfileMergeSettings 描述全屋视角当前生效的跨 IP 自动合并与策略跟随策略。
type ProfileMergeSettings struct {
	Enabled         bool `json:"enabled"`
	AutoThreshold   int  `json:"autoThreshold"`
	PolicyFollow    bool `json:"policyFollow"`
	PolicyThreshold int  `json:"policyThreshold"`
}

type profileIdentityLink struct {
	PrimaryIP    string                `json:"p"`
	AliasIP      string                `json:"a"`
	Source       string                `json:"s"` // auto | manual
	Confidence   int                   `json:"c,omitempty"`
	Reasons      []string              `json:"r,omitempty"`
	LinkedAtUnix int64                 `json:"ts,omitempty"`
	PolicyGrants []IdentityPolicyGrant `json:"pg,omitempty"`
}

type profileIdentityExclusion struct {
	IPA         string `json:"a"`
	IPB         string `json:"b"`
	Reason      string `json:"r,omitempty"` // manual_split | concurrent_active
	UpdatedUnix int64  `json:"ts,omitempty"`
}

type identityCluster struct {
	primaryIP string
	allIPs    []string
	peers     []DeviceMergedPeer
}

type identityResolutionPlan struct {
	ipToCluster map[string]*identityCluster
	clusters    []*identityCluster
	suggestions []DeviceDriftSuggestion
	settings    ProfileMergeSettings
}

func (p *identityResolutionPlan) canonicalIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if p == nil {
		return ip
	}
	if cl := p.ipToCluster[ip]; cl != nil && cl.primaryIP != "" {
		return cl.primaryIP
	}
	return ip
}

func (p *identityResolutionPlan) clusterForIP(ip string) *identityCluster {
	if p == nil {
		return nil
	}
	return p.ipToCluster[strings.TrimSpace(ip)]
}

var commonMegaHostRoots = map[string]bool{
	"qq.com": true, "weixin.qq.com": true, "gtimg.cn": true, "qpic.cn": true, "tenpay.com": true,
	"baidu.com": true, "bdstatic.com": true, "bcebos.com": true,
	"apple.com": true, "icloud.com": true, "mzstatic.com": true, "cdn-apple.com": true, "aaplimg.com": true,
	"microsoft.com": true, "windows.com": true, "live.com": true, "office.com": true, "msecnd.net": true, "bing.com": true,
	"google.com": true, "googleapis.com": true, "gstatic.com": true, "googlevideo.com": true, "youtube.com": true,
	"github.com": true, "githubusercontent.com": true, "docker.com": true,
	"bilibili.com": true, "hdslb.com": true, "bilivideo.com": true, "biliapi.net": true,
	"douyin.com": true, "douyinvod.com": true, "bytegoofy.com": true, "bytedance.com": true, "toutiao.com": true,
	"xiaohongshu.com": true, "xhscdn.com": true, "kuaishou.com": true, "gifshow.com": true,
	"taobao.com": true, "tmall.com": true, "alicdn.com": true, "aliyun.com": true, "alipay.com": true,
	"jd.com": true, "360buyimg.com": true, "pinduoduo.com": true, "yangkeduo.com": true,
	"weibo.com": true, "sinaimg.cn": true, "163.com": true, "126.net": true, "netease.com": true,
	"iqiyi.com": true, "qiyipic.com": true, "youku.com": true, "mi.com": true, "xiaomi.com": true, "miui.com": true,
	"cloudflare.com": true, "cloudfront.net": true, "akamaized.net": true, "akamaihd.net": true, "fastly.net": true,
}

var commoditySharedApps = map[string]bool{
	"抖音": true, "微信": true, "小红书": true,
}

var twoPartTLDSuffixes = map[string]bool{
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true, "ac.cn": true,
	"co.uk": true, "org.uk": true, "co.jp": true, "ne.jp": true, "or.jp": true,
	"com.hk": true, "com.tw": true, "com.au": true, "com.sg": true, "co.kr": true,
}

func canonicalRegistrableRoot(rawHost string) string {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(rawHost, ".")))
	if idx := strings.LastIndexByte(h, ':'); idx > 0 && !strings.Contains(h[:idx], ":") {
		h = h[:idx]
	}
	if h == "" || strings.ContainsAny(h, " /") || isIPv4Literal(h) {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return ""
	}
	// RFC 2606 保留测试域保留 3 级，防止不同业务测试子域折叠到统一 example.* 根上造成干扰
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if (last2 == "example.com" || last2 == "example.org" || last2 == "example.net" || twoPartTLDSuffixes[last2]) && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

func isCommonMegaTarget(domainLower string) bool {
	if domainLower == "" || commonMegaHostRoots[domainLower] {
		return true
	}
	root := canonicalRegistrableRoot(domainLower)
	return root == "" || commonMegaHostRoots[root]
}

// classifyNatOSEcosystem 仅匹配强操作系统底座遥测/推送域，排除跨平台 App SDK（如 iOS 端米家 App、Google Firebase SDK）。
func classifyNatOSEcosystem(domain string) int {
	l := strings.ToLower(strings.TrimSpace(domain))
	if l == "" {
		return -1
	}
	switch {
	case strings.Contains(l, "apple.com") || strings.Contains(l, "icloud.com") || strings.Contains(l, "aaplimg.com"):
		return 0
	case strings.Contains(l, "windowsupdate.com") || strings.Contains(l, "windows.com") || strings.Contains(l, "windows.net") ||
		strings.Contains(l, "events.data.microsoft.com") || strings.Contains(l, "telemetry.microsoft.com") ||
		strings.Contains(l, "update.microsoft.com") || strings.Contains(l, "msftconnecttest.com") || strings.Contains(l, "msftncsi.com"):
		return 1
	case strings.Contains(l, "miui.com") || strings.Contains(l, "xmpush.xiaomi.com") ||
		strings.Contains(l, "account.xiaomi.com") || strings.Contains(l, "tracking.miui.com"):
		return 2
	case strings.Contains(l, "hicloud.com") || strings.Contains(l, "dbankcloud.") || strings.Contains(l, "harmonyos"):
		return 3
	case strings.Contains(l, "android.clients.google.com") || strings.Contains(l, "android.googleapis.com") ||
		strings.Contains(l, "connectivitycheck.gstatic.com") || strings.Contains(l, "connectivitycheck.android.com") ||
		strings.Contains(l, "mtalk.google.com") || strings.Contains(l, "ota.googlezip.net") || strings.Contains(l, ".android.com"):
		return 4
	default:
		return -1
	}
}

func isPersonalEndpointOUI(mac string) bool {
	macNorm := strings.ToLower(strings.TrimSpace(mac))
	if len(macNorm) < 8 {
		return false
	}
	meta, ok := builtinOUITable[macNorm[:8]]
	if !ok {
		return false
	}
	switch meta.Vendor {
	case "Apple", "Samsung", "OPPO / OnePlus", "vivo", "Nintendo", "Sony":
		return true
	default:
		return false
	}
}

// isLikelyNatSubRouter 在无误伤重度单一移动设备的前提下精准判定下级 NAT 汇聚路由。
func isLikelyNatSubRouter(role, normIP string, env *profileBuildEnv, devProf *persistedDeviceProfile) bool {
	if role == "router" {
		return true
	}
	if role != "unknown" || env == nil || env.flowIdx == nil {
		return false
	}
	if devProf != nil {
		if r := InferDeviceRole(devProf.DeviceName); r != "unknown" && r != "router" {
			return false
		}
		if isPersonalEndpointOUI(devProf.DeviceMAC) {
			return false
		}
	}
	if info, ok := env.devDir[normIP]; ok {
		if r := InferDeviceRole(info.Name); r != "unknown" && r != "router" {
			return false
		}
		if isPersonalEndpointOUI(info.MAC) {
			return false
		}
	}
	if env.flowIdx.totalFlows < natSubRouterMinFlows || len(env.flowIdx.ipFlowCounts) < natSubRouterMinDevices {
		return false
	}
	share := float64(env.flowIdx.ipFlowCounts[normIP]) / float64(env.flowIdx.totalFlows)
	if share < natSubRouterFlowShare {
		return false
	}
	// 仅当高占比未知终端同时呈现出 2 个及以上互异操作系统底座遥测生态信号（且各自达到最小流数门槛）时，才确认为下级多用户 NAT 路由。
	var ecoHits [5]int
	for _, it := range env.flowIdx.byIP[normIP] {
		if it != nil {
			if eco := classifyNatOSEcosystem(it.targetLower); eco >= 0 {
				ecoHits[eco]++
			}
		}
	}
	ecoCnt := 0
	for _, hits := range ecoHits {
		if hits >= natSubRouterMinEcoFlows {
			ecoCnt++
		}
	}
	return ecoCnt >= 2
}

type driftDeviceFeatures struct {
	ip                string
	subnet24          string
	lastOctet         int
	displayName       string
	explicitHomeAlias string
	hostname          string
	mac               string
	isRealHardwareMAC bool
	hasRandomLAAMAC   bool
	role              string
	osGroup           string
	isNatRouter       bool
	onlineNow         bool
	updatedUnix       int64
	fgUnion           [profileBitsetWords]uint64
	fgMins24h         int
	fgMinsTotal       int
	firstFgMin        int64
	lastFgMin         int64
	appWeights        map[string]float64
	distinctNamedApps int
	rareDomainSet     map[string]bool
	rareRootSet       map[string]bool
}

func normalizeStitchOSGroup(fp DeviceFingerprint) string {
	osLow := strings.ToLower(fp.OSFamily)
	vLow := strings.ToLower(fp.Vendor)
	switch {
	case strings.Contains(osLow, "ios") || strings.Contains(osLow, "ipados"):
		return "ios"
	case strings.Contains(osLow, "macos"):
		return "macos"
	case strings.Contains(osLow, "windows"):
		return "windows"
	case strings.Contains(osLow, "android") || strings.Contains(osLow, "harmony") || strings.Contains(osLow, "hyperos") || strings.Contains(osLow, "miui"):
		return "android"
	case strings.Contains(osLow, "iot") || strings.Contains(osLow, "rtos"):
		return "iot"
	case vLow == "apple":
		return "apple"
	case vLow != "":
		return "vendor:" + vLow
	default:
		return ""
	}
}

func isGenericDeviceHostname(name, ip string) bool {
	s := strings.TrimSpace(strings.ToLower(name))
	if s == "" || s == "*" || s == strings.ToLower(ip) {
		return true
	}
	for _, g := range []string{"iphone", "ipad", "macbook", "android", "galaxy", "unknown", "localhost", "device"} {
		if s == g {
			return true
		}
	}
	return false
}

func countBitsetOverlap(a, b *[profileBitsetWords]uint64) int {
	n := 0
	for i := range profileBitsetWords {
		if w := a[i] & b[i]; w != 0 {
			n += bits.OnesCount64(w)
		}
	}
	return n
}

func sortedPairKey(ipA, ipB string) (string, string) {
	a, b := strings.TrimSpace(ipA), strings.TrimSpace(ipB)
	if a > b {
		return b, a
	}
	return a, b
}

func (c *Collector) extractDriftFeaturesLocked(env *profileBuildEnv, candIPs []string) (map[string]*driftDeviceFeatures, map[string]int, map[string]int) {
	features := make(map[string]*driftDeviceFeatures, len(candIPs))
	rareDomainDF := make(map[string]int, 128)
	rareRootDF := make(map[string]int, 64)
	rollingStartMin := max(int64(0), env.curMin-(profileDayMinutes-1))

	for _, ip := range candIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || !addr.Unmap().Is4() {
			continue
		}
		v4 := addr.Unmap().As4()
		subnet := fmt.Sprintf("%d.%d.%d", v4[0], v4[1], v4[2])
		ipNorm := addr.Unmap().String()

		rawName, mac, role := resolveProfileDeviceIdentity(env.cfg, env.state, env.hist, env.devDir, ipNorm)
		var explicitAlias, rawHostname string
		if env.cfg != nil {
			disp, fqdn, ok := env.cfg.HomeDomain.LookupFriendlyName(ipNorm, mac)
			if ok && fqdn != "" {
				explicitAlias = cmp.Or(disp, fqdn)
			}
		}
		if info, ok := env.devDir[ipNorm]; ok && !isGenericDeviceHostname(info.Name, ipNorm) {
			rawHostname = strings.ToLower(strings.TrimSpace(info.Name))
		}

		var devProf *persistedDeviceProfile
		if env.state != nil {
			devProf = findPersistedDeviceProfile(env.state.Profiles, ipNorm, mac)
		}
		if devProf != nil && rawHostname == "" && !isGenericDeviceHostname(devProf.DeviceName, ipNorm) {
			rawHostname = strings.ToLower(strings.TrimSpace(devProf.DeviceName))
		}

		isRouter := isLikelyNatSubRouter(role, ipNorm, env, devProf)
		onlineNow := false
		if env.isLiveWindow && env.flowIdx != nil {
			for _, it := range env.flowIdx.byIP[ipNorm] {
				if it != nil && len(c.flowActiveDetails[it.entry.Key]) > 0 {
					onlineNow = true
					break
				}
			}
		}

		f := &driftDeviceFeatures{
			ip:                ipNorm,
			subnet24:          subnet,
			lastOctet:         int(v4[3]),
			displayName:       cmp.Or(rawName, ipNorm),
			explicitHomeAlias: explicitAlias,
			hostname:          rawHostname,
			mac:               mac,
			isRealHardwareMAC: mac != "" && !isLocallyAdministeredMAC(mac),
			hasRandomLAAMAC:   mac != "" && isLocallyAdministeredMAC(mac),
			role:              role,
			isNatRouter:       isRouter,
			onlineNow:         onlineNow,
			appWeights:        make(map[string]float64, 16),
			rareDomainSet:     make(map[string]bool, 16),
			rareRootSet:       make(map[string]bool, 8),
		}

		var topApps, sysApps []DeviceAppStat
		addTargetDomain := func(raw string) {
			d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
			if d == "" || isIPv4Literal(d) || isCommonMegaTarget(d) {
				return
			}
			f.rareDomainSet[d] = true
			if rt := canonicalRegistrableRoot(d); rt != "" && !commonMegaHostRoots[rt] {
				f.rareRootSet[rt] = true
			}
		}

		if devProf != nil {
			f.updatedUnix = devProf.UpdatedUnix
			for _, app := range devProf.Apps {
				if app == nil {
					continue
				}
				for _, tgt := range app.SampleTargets {
					addTargetDomain(tgt)
				}
				for tgt := range app.TargetBytes {
					addTargetDomain(tgt)
				}
				cnt24 := 0
				if !app.IsInfra && app.EpochMinute > 0 {
					endMin := min(env.curMin, app.EpochMinute)
					if endMin >= rollingStartMin {
						forEachActiveBitInRange(&app.Bits, rollingStartMin, endMin, func(m int64) {
							setBitSlot(&f.fgUnion, m)
							if f.firstFgMin == 0 || m < f.firstFgMin {
								f.firstFgMin = m
							}
							if m > f.lastFgMin {
								f.lastFgMin = m
							}
							cnt24++
						})
					}
				}
				stat := DeviceAppStat{
					AppName: app.AppName, Category: app.Category, IsInfra: app.IsInfra,
					ForegroundMinutes: cnt24, UploadBytes: app.UploadBytes, DownloadBytes: app.DownloadBytes,
				}
				if app.IsInfra || cnt24 == 0 {
					sysApps = append(sysApps, stat)
				} else {
					topApps = append(topApps, stat)
					if app.AppName != defaultUnclassifiedWebsiteApp {
						f.appWeights[app.AppName] += float64(cnt24)
					}
				}
			}
			f.fgMins24h = popcountBitset(&f.fgUnion)
			f.fgMinsTotal = f.fgMins24h
		}
		if env.histDigest != nil {
			if hd := env.lookupDeviceHistDigest(ipNorm, mac); hd != nil {
				f.fgMinsTotal = max(f.fgMinsTotal, f.fgMins24h+hd.histFg)
				for _, ha := range hd.histApps {
					if ha.appName != "" && ha.appName != defaultUnclassifiedWebsiteApp {
						f.appWeights[ha.appName] += float64(ha.fgMins) * 0.65
					}
				}
			}
		}
		if env.hist != nil {
			for _, snap := range env.hist.Days {
				if snap == nil {
					continue
				}
				if dr := findDailyDeviceRollup(snap.Devices, ipNorm, mac); dr != nil {
					for _, a := range dr.Apps {
						if a == nil {
							continue
						}
						for _, tgt := range a.SampleTargets {
							addTargetDomain(tgt)
						}
					}
				}
			}
		}
		if env.flowIdx != nil {
			for _, it := range env.flowIdx.byIP[ipNorm] {
				if it != nil && !it.entry.IsDirectIP {
					addTargetDomain(it.targetLower)
				}
			}
		}

		f.distinctNamedApps = len(f.appWeights)
		if f.fgMins24h == 0 && env.hist != nil {
			for _, snap := range env.hist.Days {
				if snap == nil {
					continue
				}
				if dr := findDailyDeviceRollup(snap.Devices, ipNorm, mac); dr != nil && dr.FgMins > 0 {
					for _, a := range dr.Apps {
						if a != nil && !a.IsInfra && a.FgMins > 0 {
							topApps = append(topApps, DeviceAppStat{AppName: a.AppName, Category: a.Category, ForegroundMinutes: a.FgMins})
						}
					}
				}
			}
		}

		fp := InferDeviceFingerprint(f.displayName, f.mac, f.role, topApps, sysApps)
		f.osGroup = normalizeStitchOSGroup(fp)

		for d := range f.rareDomainSet {
			rareDomainDF[d]++
		}
		for rt := range f.rareRootSet {
			rareRootDF[rt]++
		}
		features[ipNorm] = f
	}
	return features, rareDomainDF, rareRootDF
}

type driftCandidateScore struct {
	oldDev            *driftDeviceFeatures
	newDev            *driftDeviceFeatures
	score             int
	reasons           []string
	sharedApps        []string
	sharedRareDomains []string
}

func cosineAppWeights(a, b map[string]float64) (float64, []string) {
	if len(a) == 0 || len(b) == 0 {
		return 0, []string{}
	}
	var dot, normA, normB float64
	shared := make([]string, 0, min(len(a), len(b)))
	for k, va := range a {
		if va <= 0 {
			continue
		}
		normA += va * va
		if vb := b[k]; vb > 0 {
			dot += va * vb
			shared = append(shared, k)
		}
	}
	for _, vb := range b {
		if vb > 0 {
			normB += vb * vb
		}
	}
	if dot == 0 || normA == 0 || normB == 0 {
		return 0, []string{}
	}
	slices.Sort(shared)
	return dot / (math.Sqrt(normA) * math.Sqrt(normB)), shared
}

func scoreIPDriftCandidate(a, b *driftDeviceFeatures, rareDomainDF, rareRootDF map[string]int) driftCandidateScore {
	var res driftCandidateScore
	if a == nil || b == nil || a.ip == b.ip {
		return res
	}
	if a.isNatRouter || b.isNatRouter || a.subnet24 != b.subnet24 {
		return res
	}
	if a.fgMinsTotal < 5 || b.fgMinsTotal < 5 {
		return res
	}
	// 硬一票否决：真实硬件 MAC 冲突 / 显式 home_domain 别名冲突 / 明确主机名冲突 / OS 冲突
	if a.isRealHardwareMAC && b.isRealHardwareMAC && !strings.EqualFold(a.mac, b.mac) {
		return res
	}
	if a.explicitHomeAlias != "" && b.explicitHomeAlias != "" && !strings.EqualFold(a.explicitHomeAlias, b.explicitHomeAlias) {
		return res
	}
	if a.hostname != "" && b.hostname != "" && !strings.EqualFold(a.hostname, b.hostname) {
		return res
	}
	if a.osGroup != "" && b.osGroup != "" && a.osGroup != b.osGroup {
		return res
	}
	// 硬一票否决：同时在线或 24h 前台重叠 >= 2 分钟
	if (a.onlineNow && b.onlineNow) || countBitsetOverlap(&a.fgUnion, &b.fgUnion) >= 2 {
		return res
	}

	oldD, newD := a, b
	if a.onlineNow != b.onlineNow {
		if a.onlineNow {
			oldD, newD = b, a
		}
	} else if a.lastFgMin > b.lastFgMin || (a.lastFgMin == b.lastFgMin && a.updatedUnix > b.updatedUnix) {
		oldD, newD = b, a
	}
	// 严格单调交接门禁（防止错峰双机交错上线）
	if oldD.fgMins24h > 0 && newD.fgMins24h > 0 && oldD.lastFgMin > newD.firstFgMin+1 {
		return res
	}

	reasons := make([]string, 0, 5)
	score := 0

	// 1. 时序接力 + IPv4 邻近（最高 30 分）
	timeScore := 22
	if oldD.fgMins24h > 0 && newD.fgMins24h > 0 {
		gapMin := newD.firstFgMin - oldD.lastFgMin
		switch {
		case gapMin <= 240:
			timeScore = 22
			reasons = append(reasons, fmt.Sprintf("时间轴零重叠接力（间隔 %dm）", max(0, int(gapMin))))
		default:
			timeScore = 18
			reasons = append(reasons, fmt.Sprintf("时间轴零重叠接力（间隔 %.1fh）", float64(gapMin)/60.0))
		}
	} else {
		timeScore = 14
		reasons = append(reasons, "跨日无重叠接力")
	}
	octDiff := a.lastOctet - b.lastOctet
	if octDiff < 0 {
		octDiff = -octDiff
	}
	switch {
	case octDiff <= 4:
		timeScore += 8
		reasons = append(reasons, fmt.Sprintf("同子网邻近 IP（Δ%d）", octDiff))
	case octDiff <= 16:
		timeScore += 4
	}
	score += timeScore

	// 2. 应用习惯余弦相似度 + 共享应用广度（最高 34 分）
	appCos, sharedApps := cosineAppWeights(a.appWeights, b.appWeights)
	appScore := int(math.Round(appCos * 26.0))
	switch {
	case len(sharedApps) >= 5:
		appScore += 8
	case len(sharedApps) == 4:
		appScore += 6
	case len(sharedApps) == 3:
		appScore += 4
	case len(sharedApps) == 2:
		appScore += 2
	}
	allCommodity := len(sharedApps) > 0
	for _, sa := range sharedApps {
		if !commoditySharedApps[sa] {
			allCommodity = false
			break
		}
	}
	if allCommodity && len(sharedApps) <= 3 && appScore > 18 {
		appScore = 18
	}
	if len(sharedApps) >= 2 {
		reasons = append(reasons, fmt.Sprintf("共享 %d 款应用（相似度 %d%%）", len(sharedApps), int(math.Round(appCos*100))))
	}
	score += appScore

	// 3. 稀有长尾域名 & 同源 CDN 根域 TF-IDF 指纹（最高 28 分）
	rareExactList := make([]string, 0, 4)
	rareCountedRoots := make(map[string]bool, 4)
	for d := range a.rareDomainSet {
		if b.rareDomainSet[d] && rareDomainDF[d] == 2 {
			rareExactList = append(rareExactList, d)
			if rt := canonicalRegistrableRoot(d); rt != "" {
				rareCountedRoots[rt] = true
			}
		}
	}
	slices.Sort(rareExactList)
	rareRootList := make([]string, 0, 4)
	for rt := range a.rareRootSet {
		if b.rareRootSet[rt] && rareRootDF[rt] == 2 && !rareCountedRoots[rt] {
			rareRootList = append(rareRootList, rt)
		}
	}
	slices.Sort(rareRootList)

	rareScore := 0
	if len(rareExactList) > 0 {
		rareScore += 18 + min(10, (len(rareExactList)-1)*6)
	}
	if len(rareRootList) > 0 {
		rareScore += 12 + min(10, (len(rareRootList)-1)*4)
	}
	if rareScore > 28 {
		rareScore = 28
	}
	sharedRare := slices.Concat(rareExactList, rareRootList)
	if len(sharedRare) > 0 {
		reasons = append(reasons, fmt.Sprintf("命中 %d 项全屋独占长尾域名", len(sharedRare)))
	}
	score += rareScore

	// 4. 系统/身份特征吻合度（最高 22 分）
	sameHost := a.hostname != "" && b.hostname != "" && strings.EqualFold(a.hostname, b.hostname)
	if sameHost {
		score += 22
		reasons = append(reasons, "一致主机名指纹")
	} else if a.osGroup != "" && a.osGroup == b.osGroup {
		score += 8
		reasons = append(reasons, fmt.Sprintf("同系统生态 (%s)", a.osGroup))
	}
	if a.hasRandomLAAMAC || b.hasRandomLAAMAC {
		score += 4
	}

	// 防误合并护栏封顶
	hasStrongFingerprints := len(rareExactList) > 0 || len(rareRootList) > 0 || sameHost
	if newD.fgMinsTotal < 15 && !sameHost && (newD.fgMinsTotal < 10 || !hasStrongFingerprints) {
		score = min(score, 78)
	}
	if min(a.distinctNamedApps, b.distinctNamedApps) < 2 && !hasStrongFingerprints {
		score = min(score, 78)
	}
	if !hasStrongFingerprints && len(sharedApps) < 4 {
		score = min(score, 82)
	}
	score = min(99, max(0, score))

	res.oldDev, res.newDev, res.score = oldD, newD, score
	res.reasons, res.sharedApps, res.sharedRareDomains = reasons, sharedApps, sharedRare
	return res
}

func pairInExclusions(exclusions []profileIdentityExclusion, ipA, ipB string) bool {
	a, b := sortedPairKey(ipA, ipB)
	for _, ex := range exclusions {
		if ex.IPA == a && ex.IPB == b {
			return true
		}
	}
	return false
}

func upsertIdentityExclusion(list *[]profileIdentityExclusion, ipA, ipB, reason string, nowUnix int64) bool {
	a, b := sortedPairKey(ipA, ipB)
	if a == "" || b == "" || a == b {
		return false
	}
	for i := range *list {
		if (*list)[i].IPA == a && (*list)[i].IPB == b {
			if (*list)[i].Reason != reason || (*list)[i].UpdatedUnix != nowUnix {
				(*list)[i].Reason, (*list)[i].UpdatedUnix = reason, nowUnix
				return true
			}
			return false
		}
	}
	*list = append(*list, profileIdentityExclusion{IPA: a, IPB: b, Reason: reason, UpdatedUnix: nowUnix})
	if len(*list) > maxPersistedIdentityExclusions {
		slices.SortFunc(*list, func(x, y profileIdentityExclusion) int {
			return cmp.Compare(y.UpdatedUnix, x.UpdatedUnix)
		})
		*list = (*list)[:maxPersistedIdentityExclusions]
	}
	return true
}

func linkKey(ipA, ipB string) string {
	a, b := sortedPairKey(ipA, ipB)
	return a + "|" + b
}

func hasOverlapBetweenClusters(c1IPs, c2IPs []string, features map[string]*driftDeviceFeatures, exclusions []profileIdentityExclusion) bool {
	for _, ip1 := range c1IPs {
		for _, ip2 := range c2IPs {
			if ip1 == ip2 || pairInExclusions(exclusions, ip1, ip2) {
				return true
			}
			f1, f2 := features[ip1], features[ip2]
			if f1 != nil && f2 != nil {
				if (f1.onlineNow && f2.onlineNow) || countBitsetOverlap(&f1.fgUnion, &f2.fgUnion) >= 2 {
					return true
				}
			}
		}
	}
	return false
}

func (c *Collector) resolveIdentityClustersLocked(env *profileBuildEnv) *identityResolutionPlan {
	mergeEnabled := true
	threshold := config.DefaultProfileMergeThreshold
	policyFollow := true
	policyThreshold := config.DefaultProfilePolicyThreshold
	if env.cfg != nil {
		mergeEnabled = env.cfg.Audit.ProfileMerge.IsEnabled()
		threshold = env.cfg.Audit.ProfileMerge.EffectiveAutoThreshold()
		policyFollow = env.cfg.Audit.ProfileMerge.IsPolicyFollowEnabled()
		policyThreshold = env.cfg.Audit.ProfileMerge.EffectivePolicyThreshold()
	}
	settings := ProfileMergeSettings{
		Enabled:         mergeEnabled,
		AutoThreshold:   threshold,
		PolicyFollow:    policyFollow,
		PolicyThreshold: policyThreshold,
	}
	if c.cachedIdentityPlan != nil && c.cachedIdentityPlan.settings == settings {
		return c.cachedIdentityPlan
	}

	candIPs := collectRawCandidateDeviceIPs(env.state, env.hist)
	features, rareDomainDF, rareRootDF := c.extractDriftFeaturesLocked(env, candIPs)
	hist := env.hist
	mutated := false
	nowUnix := env.now.Unix()
	staleCutoff := env.now.AddDate(0, 0, -identityEntryStaleDays).Unix()
	activeIPSet := make(map[string]bool, len(candIPs))
	for _, ip := range candIPs {
		activeIPSet[ip] = true
	}

	if hist != nil {
		// 清理超过 14 天且双方已不在活跃库中的陈旧连边与排除项
		nLinks := 0
		for _, lk := range hist.IdentityLinks {
			a, b := strings.TrimSpace(lk.PrimaryIP), strings.TrimSpace(lk.AliasIP)
			if a == "" || b == "" || a == b {
				mutated = true
				continue
			}
			if !activeIPSet[a] && !activeIPSet[b] && lk.LinkedAtUnix > 0 && lk.LinkedAtUnix < staleCutoff {
				enqueuePolicyRevocations(&hist.PendingPolicyRevocations, lk.PolicyGrants, "stale_expired", nowUnix)
				mutated = true
				continue
			}
			// 并发冲突或已配置为同人多台独立终端检测：若 auto 合并连边的两端同时在线、24h 前台重叠 >= 2 分钟或同属手动同人分组，自动拆除
			if lk.Source == "auto" {
				if areSamePersonConfiguredDevices(env.cfg, a, b) {
					enqueuePolicyRevocations(&hist.PendingPolicyRevocations, lk.PolicyGrants, "same_person_devices", nowUnix)
					mutated = true
					continue
				}
				fa, fb := features[a], features[b]
				if fa != nil && fb != nil && ((fa.onlineNow && fb.onlineNow) || countBitsetOverlap(&fa.fgUnion, &fb.fgUnion) >= 2) {
					upsertIdentityExclusion(&hist.IdentityExclusions, a, b, "concurrent_active", nowUnix)
					enqueuePolicyRevocations(&hist.PendingPolicyRevocations, lk.PolicyGrants, "concurrent_active", nowUnix)
					mutated = true
					continue
				}
			}
			hist.IdentityLinks[nLinks] = lk
			nLinks++
		}
		if nLinks != len(hist.IdentityLinks) {
			hist.IdentityLinks = hist.IdentityLinks[:nLinks]
		}
	}

	buildUnionFind := func() (map[string]string, map[string][]string) {
		parent := make(map[string]string, len(candIPs))
		find := func(x string) string {
			r := x
			for parent[r] != "" && parent[r] != r {
				r = parent[r]
			}
			for parent[x] != "" && parent[x] != r {
				parent[x], x = r, parent[x]
			}
			if parent[r] == "" {
				parent[r] = r
			}
			return r
		}
		union := func(a, b string) {
			ra, rb := find(a), find(b)
			if ra != rb {
				parent[rb] = ra
			}
		}
		for _, ip := range candIPs {
			parent[ip] = ip
		}
		if hist != nil {
			for _, lk := range hist.IdentityLinks {
				union(lk.PrimaryIP, lk.AliasIP)
			}
		}
		groups := make(map[string][]string, len(candIPs))
		roots := make(map[string]string, len(candIPs))
		for ip := range parent {
			r := find(ip)
			roots[ip] = r
			groups[r] = append(groups[r], ip)
		}
		return roots, groups
	}

	roots, groups := buildUnionFind()
	var excl []profileIdentityExclusion
	if hist != nil {
		excl = hist.IdentityExclusions
	}

	// 计算所有候选对得分
	featIPs := make([]string, 0, len(features))
	for ip := range features {
		featIPs = append(featIPs, ip)
	}
	slices.Sort(featIPs)

	var candidates []driftCandidateScore
	for i := 0; i < len(featIPs); i++ {
		for j := i + 1; j < len(featIPs); j++ {
			ipA, ipB := featIPs[i], featIPs[j]
			if roots[ipA] == roots[ipB] || pairInExclusions(excl, ipA, ipB) || areSamePersonConfiguredDevices(env.cfg, ipA, ipB) {
				continue
			}
			sc := scoreIPDriftCandidate(features[ipA], features[ipB], rareDomainDF, rareRootDF)
			if sc.score >= driftSuggestMinScore {
				candidates = append(candidates, sc)
			}
		}
	}
	slices.SortFunc(candidates, func(x, y driftCandidateScore) int {
		return cmp.Or(cmp.Compare(y.score, x.score), cmp.Compare(x.newDev.ip, y.newDev.ip), cmp.Compare(x.oldDev.ip, y.oldDev.ip))
	})

	// 贪心合入自动达标候选（保持并查集簇间无并发冲突），其余 70..threshold-1 进入半自动推荐区
	suggestions := make([]DeviceDriftSuggestion, 0)
	for _, sc := range candidates {
		rOld, rNew := roots[sc.oldDev.ip], roots[sc.newDev.ip]
		if rOld == rNew {
			continue
		}
		if mergeEnabled && sc.score >= threshold && hist != nil {
			if !hasOverlapBetweenClusters(groups[rOld], groups[rNew], features, excl) && !clustersContainSamePersonPair(env.cfg, groups[rOld], groups[rNew]) {
				hist.IdentityLinks = append(hist.IdentityLinks, profileIdentityLink{
					PrimaryIP:    sc.newDev.ip,
					AliasIP:      sc.oldDev.ip,
					Source:       "auto",
					Confidence:   sc.score,
					Reasons:      slices.Clone(sc.reasons),
					LinkedAtUnix: nowUnix,
				})
				if len(hist.IdentityLinks) > maxPersistedIdentityLinks {
					hist.IdentityLinks = hist.IdentityLinks[len(hist.IdentityLinks)-maxPersistedIdentityLinks:]
				}
				mutated = true
				roots, groups = buildUnionFind()
				continue
			}
		}
		if len(suggestions) < 8 {
			suggestions = append(suggestions, DeviceDriftSuggestion{
				OldIP:             sc.oldDev.ip,
				OldName:           sc.oldDev.displayName,
				NewIP:             sc.newDev.ip,
				NewName:           sc.newDev.displayName,
				Confidence:        sc.score,
				Reasons:           nonNilStrings(sc.reasons),
				SharedApps:        nonNilStrings(sc.sharedApps),
				SharedRareDomains: nonNilStrings(sc.sharedRareDomains),
			})
		}
	}

	if mutated && hist != nil {
		c.historyDirty = true
		c.profileSeq++
		c.cachedHistDigest = nil
		env.stamp.stateSeq = c.profileSeq
		c.profileCacheStamp = env.stamp
		c.flushProfileHistoryLocked(env.now)
	}

	plan := finalizeIdentityClusterPlan(groups, roots, features, hist, suggestions, settings, len(candIPs), env.loc)
	c.cachedIdentityPlan = plan
	return plan
}
