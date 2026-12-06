// 文件职责：实现高上行不对称、直连 IP 聚集、PCDN 集群、周期心跳、域名熵与隐私指纹检测算子及数学工具函数。
package audit

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// ───────────────────────── 5 大非线性基础检测算子 ─────────────────────────

// 1. uploadAsymmetryDetector: 对数-不对称度算子
type uploadAsymmetryDetector struct{}

func (d *uploadAsymmetryDetector) Name() string { return "upload_asymmetry" }

func (d *uploadAsymmetryDetector) Evaluate(f *FlowRecord) (float64, string) {
	// 小于 128KB 的微弱握手包不计入异常上传
	if f.UploadBytes < 128*1024 {
		return 0, ""
	}
	// 当上传小于下载时，正常浏览/视频流不扣分（除非纯上传绝对量极大 > 200MB 且比值 > 0.8）
	if f.UploadRatio < 1.2 && f.UploadBytes < 200*1024*1024 {
		return 0, ""
	}

	avgBps := avgUploadBytesPerSec(f)
	if isSlowLongSpanTelemetry(f) {
		// 长周期（>=6h）且平均速率 < 2KB/s 的 IoT 状态心跳，按 1 小时等效上传量折算评分，避免误报 100 分偷跑高危
		effUpMB := (avgBps * 3600.0) / (1024.0 * 1024.0)
		ratioTerm := math.Log1p(math.Max(0, f.UploadRatio-0.8))
		volTerm := math.Log1p(effUpMB * 2.5)
		score := math.Min(16.0, 6.0*ratioTerm*volTerm)
		if score < 6.0 {
			return 0, ""
		}
		return score, "长时低速心跳累计上传 (↑" + formatBytesShort(f.UploadBytes) + ", 均速 " + formatBytesPerSec(avgBps) + ")"
	}

	// 非线性对数压缩: log(1 + Ratio) * log(1 + UploadMB)
	upMB := float64(f.UploadBytes) / (1024.0 * 1024.0)
	ratioTerm := math.Log1p(math.Max(0, f.UploadRatio-0.8))
	volTerm := math.Log1p(upMB * 2.5)
	score := math.Min(48.0, 9.5*ratioTerm*volTerm)

	if score < 6.0 {
		return 0, ""
	}
	if f.UploadRatio >= 5.0 {
		return score, "上下行流量严重倒挂 (" + strconv.FormatFloat(f.UploadRatio, 'f', 1, 64) + "x)"
	}
	return score, "持续大流量上传 (↑" + formatBytesShort(f.UploadBytes) + ")"
}

func avgUploadBytesPerSec(f *FlowRecord) float64 {
	if f == nil || f.UploadBytes <= 0 {
		return 0
	}
	span := max(int64(60), f.ActiveSpanSec)
	return float64(f.UploadBytes) / float64(span)
}

func isSlowLongSpanTelemetry(f *FlowRecord) bool {
	if f == nil || f.IsDirectIP || f.PCDNKind == "upload" || f.PCDNKind == "swarm" {
		return false
	}
	return f.ActiveSpanSec >= 6*3600 && avgUploadBytesPerSec(f) < 2048.0
}

func formatBytesPerSec(bps float64) string {
	switch {
	case bps < 1024:
		return fmt.Sprintf("%.0f B/s", bps)
	case bps < 1024*1024:
		return fmt.Sprintf("%.1f KB/s", bps/1024)
	default:
		return fmt.Sprintf("%.1f MB/s", bps/(1024*1024))
	}
}

// isKnownStandardHTTPSInfraApp 判断是否属于主流云厂商/操作系统基础设施服务（用于豁免标准 443 端口 HTTP/3 QUIC 无 SNI 迁移连接误报）。
func isKnownStandardHTTPSInfraApp(appName string) bool {
	switch strings.TrimSpace(appName) {
	case "Apple", "iCloud", "Cloudflare", "Cloudflare DNS", "Google", "Google DNS", "YouTube",
		"Microsoft", "OneDrive", "GitHub", "Telegram", "OpenAI", "Claude / Anthropic",
		"Tailscale", "Tailscale 组网":
		return true
	default:
		return false
	}
}

// effectiveConnCountPerHour 将累计连接次数按流存活时长归一化为每小时连接速率（<=1小时或未记录跨度时保持原始值）。
func effectiveConnCountPerHour(f *FlowRecord) float64 {
	if f == nil || f.ConnCount <= 0 {
		return 0
	}
	if f.ActiveSpanSec <= 3600 {
		return float64(f.ConnCount)
	}
	hours := float64(f.ActiveSpanSec) / 3600.0
	return float64(f.ConnCount) / hours
}

// 2. directIPUploadDetector: 绕过 DNS 直连公网 IP 上传算子
type directIPUploadDetector struct{}

func (d *directIPUploadDetector) Name() string { return "direct_ip_upload" }

func (d *directIPUploadDetector) Evaluate(f *FlowRecord) (float64, string) {
	if !f.IsDirectIP || f.UploadBytes < 64*1024 {
		return 0, ""
	}
	// 标准 443 端口下，Apple / Cloudflare / Google 等主流基础设施的 HTTP/3 QUIC 会话迁移常无明文 SNI，只要未出现显著上行倒挂即属正常加密传输
	if f.DestPort == 443 {
		if isKnownStandardHTTPSInfraApp(f.AppName) && f.UploadRatio < 1.8 {
			return 0, ""
		}
		if f.DownloadBytes > f.UploadBytes*2 && f.UploadRatio < 0.5 {
			return 6.0, "直连443端口加密传输 (下行主导)"
		}
	}
	score := 16.0
	isLightKnownUDP := strings.EqualFold(f.Network, "udp") && isKnownIoTOrVoIPUDPPort(f.DestPort) && f.UploadBytes < 10*1024*1024 && f.UploadRatio < 2.0
	if strings.EqualFold(f.Network, "udp") {
		if f.DestPort == 443 {
			score += 4.0
		} else if isLightKnownUDP {
			score += 2.0
		} else {
			score += 8.0
		}
	}
	if f.DestPort > 1024 && f.DestPort != 8080 && f.DestPort != 8443 && !isLightKnownUDP {
		score += 7.0
	}
	return score, "绕过DNS直连公网IP上传"
}

var protectedBootstrapAddrSet = func() map[netip.Addr]struct{} {
	m := make(map[netip.Addr]struct{}, len(ProtectedBootstrapIPs))
	for _, raw := range ProtectedBootstrapIPs {
		if a, err := netip.ParseAddr(raw); err == nil {
			m[a.Unmap()] = struct{}{}
		}
	}
	return m
}()

// directIPPublicAddr 解析并过滤出非私网/非回环/非保留段的公网单播 IP。
func directIPPublicAddr(rawIP string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return netip.Addr{}, false
	}
	for _, rp := range protectedReservedPrefixes {
		if rp.Contains(addr) {
			return netip.Addr{}, false
		}
	}
	if _, ok := protectedBootstrapAddrSet[addr]; ok {
		return netip.Addr{}, false
	}
	return addr, true
}

// directIPAuditSubnet 将公网直连 IP 归一化为用于聚集分析的 /24 (IPv4) 或 /48 (IPv6) 目的网段；
// 自动过滤回环、私网、Tailscale、FakeIP、基础 DNS 等受保护保留段。
func directIPAuditSubnet(rawIP string) (string, bool) {
	addr, ok := directIPPublicAddr(rawIP)
	if !ok {
		return "", false
	}
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	return netip.PrefixFrom(addr, bits).Masked().String(), true
}

// directIPPublicSlash16 将公网直连 IP 归一化为用于 PCDN 跨网段蜂群分析的 /16 (IPv4) 或 /32 (IPv6) 前缀。
func directIPPublicSlash16(rawIP string) (string, bool) {
	addr, ok := directIPPublicAddr(rawIP)
	if !ok {
		return "", false
	}
	bits := 16
	if addr.Is6() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits).Masked().String(), true
}

// AnnotateDirectIPSubnetClusters 在单流评估前，按 (来源设备, 目的 /24 或 /48) 聚合并标注无域名纯裸 IP 的同网段访问簇。
func (e *NonlinearEngine) AnnotateDirectIPSubnetClusters(flows []FlowRecord) {
	type bucketKey struct {
		deviceIP string
		cidr     string
	}
	type ipUploadStat struct {
		ip     string
		upload int64
	}
	type bucket struct {
		cidr               string
		flowIndices        []int
		ipUploads          map[string]int64
		activeConns        int
		uploadBytes        int64
		downloadBytes      int64
		hasNonStdPort      bool
		allKnownInfraHTTPS bool
	}

	buckets := make(map[bucketKey]*bucket)
	for i := range flows {
		f := &flows[i]
		if !f.IsDirectIP || e.IsTrusted(f.Target) || strings.EqualFold(f.Outbound, "block") {
			continue
		}
		cidr, ok := directIPAuditSubnet(f.Target)
		if !ok {
			continue
		}
		addr, _ := netip.ParseAddr(strings.TrimSpace(f.Target))
		plainIP := addr.Unmap().String()

		bk := bucketKey{deviceIP: f.DeviceIP, cidr: cidr}
		b, exists := buckets[bk]
		if !exists {
			b = &bucket{
				cidr:               cidr,
				ipUploads:          make(map[string]int64),
				allKnownInfraHTTPS: true,
			}
			buckets[bk] = b
		}
		b.flowIndices = append(b.flowIndices, i)
		b.ipUploads[plainIP] += f.UploadBytes
		b.activeConns += f.ActiveConns
		b.uploadBytes += f.UploadBytes
		b.downloadBytes += f.DownloadBytes
		if f.DestPort > 0 && f.DestPort != 80 && f.DestPort != 443 && f.DestPort != 53 && f.DestPort != 123 {
			b.hasNonStdPort = true
		}
		if f.DestPort != 443 || !isKnownStandardHTTPSInfraApp(f.AppName) {
			b.allKnownInfraHTTPS = false
		}
	}

	for _, b := range buckets {
		uniqueIPs := len(b.ipUploads)
		denom := float64(b.downloadBytes) + 65536.0
		clusterRatio := float64(b.uploadBytes) / denom
		exemptKnownInfra := b.allKnownInfraHTTPS && clusterRatio < 1.8
		suspicious := uniqueIPs >= 3 && !exemptKnownInfra &&
			(b.hasNonStdPort || (b.uploadBytes >= 256*1024 && clusterRatio >= 1.2) || uniqueIPs >= 5)

		var sampleIPs []string
		if uniqueIPs > 1 {
			stats := make([]ipUploadStat, 0, uniqueIPs)
			for ip, up := range b.ipUploads {
				stats = append(stats, ipUploadStat{ip: ip, upload: up})
			}
			slices.SortFunc(stats, func(a, b ipUploadStat) int {
				if c := cmp.Compare(b.upload, a.upload); c != 0 {
					return c
				}
				return cmp.Compare(a.ip, b.ip)
			})
			limit := min(6, len(stats))
			sampleIPs = make([]string, 0, limit)
			for _, st := range stats[:limit] {
				sampleIPs = append(sampleIPs, st.ip)
			}
		}

		cluster := DirectIPSubnetCluster{
			CIDR:          b.cidr,
			UniqueIPs:     uniqueIPs,
			FlowCount:     len(b.flowIndices),
			ActiveConns:   b.activeConns,
			UploadBytes:   b.uploadBytes,
			DownloadBytes: b.downloadBytes,
			SampleIPs:     sampleIPs,
			Suspicious:    suspicious,
		}
		for _, idx := range b.flowIndices {
			cCopy := cluster
			flows[idx].SubnetCluster = &cCopy
		}
	}
}

// 2b. directIPSubnetClusterDetector: 同网段裸 IP 聚集外连算子（捕获 PCDN/P2P 节点池、固件多 IP 轮换回连）
type directIPSubnetClusterDetector struct{}

func (d *directIPSubnetClusterDetector) Name() string { return "direct_ip_subnet_cluster" }

func (d *directIPSubnetClusterDetector) Evaluate(f *FlowRecord) (float64, string) {
	if f == nil || !f.IsDirectIP || f.SubnetCluster == nil || !f.SubnetCluster.Suspicious {
		return 0, ""
	}
	c := f.SubnetCluster
	score := 12.0 + math.Min(16.0, float64(c.UniqueIPs-2)*3.5)
	denom := float64(c.DownloadBytes) + 65536.0
	ratio := float64(c.UploadBytes) / denom
	if c.UploadBytes >= 1024*1024 && ratio >= 1.5 {
		score += 6.0
	}
	score = math.Min(32.0, score)
	return score, fmt.Sprintf("同网段裸IP聚集: 连向 %s 共 %d 个不同IP", c.CIDR, c.UniqueIPs)
}

// AnnotatePCDNSwarmBehaviors 识别单台设备向大量分散公网 /16 (或 IPv6 /32) 网段发起非标高端口 UDP 裸 IP 上行的 PCDN/P2P 蜂群偷跑特征。
func (e *NonlinearEngine) AnnotatePCDNSwarmBehaviors(flows []FlowRecord) {
	type swarmBucket struct {
		flowIndices   []int
		slash16s      map[string]struct{}
		uniqueIPs     map[string]struct{}
		uploadBytes   int64
		downloadBytes int64
	}

	buckets := make(map[string]*swarmBucket)
	for i := range flows {
		f := &flows[i]
		if !f.IsDirectIP || !strings.EqualFold(f.Network, "udp") || e.IsTrusted(f.Target) || strings.EqualFold(f.Outbound, "block") {
			continue
		}
		if f.DestPort <= 1024 || isKnownLegitUDPServicePort(f.DestPort) {
			continue
		}
		slash16, ok := directIPPublicSlash16(f.Target)
		if !ok {
			continue
		}
		addr, _ := directIPPublicAddr(f.Target)
		b, exists := buckets[f.DeviceIP]
		if !exists {
			b = &swarmBucket{
				slash16s:  make(map[string]struct{}),
				uniqueIPs: make(map[string]struct{}),
			}
			buckets[f.DeviceIP] = b
		}
		b.flowIndices = append(b.flowIndices, i)
		b.slash16s[slash16] = struct{}{}
		b.uniqueIPs[addr.String()] = struct{}{}
		b.uploadBytes += f.UploadBytes
		b.downloadBytes += f.DownloadBytes
	}

	for _, b := range buckets {
		uniqueSlash16 := len(b.slash16s)
		denom := float64(b.downloadBytes) + 65536.0
		ratio := math.Round((float64(b.uploadBytes)/denom)*100) / 100
		if uniqueSlash16 < 8 || b.uploadBytes < 5*1024*1024 || ratio < 1.2 {
			continue
		}
		summary := PCDNSwarmSummary{
			UniqueSlash16: uniqueSlash16,
			UniqueIPs:     len(b.uniqueIPs),
			FlowCount:     len(b.flowIndices),
			UploadBytes:   b.uploadBytes,
			DownloadBytes: b.downloadBytes,
			UploadRatio:   ratio,
			Suspicious:    true,
		}
		for _, idx := range b.flowIndices {
			sCopy := summary
			flows[idx].PCDNSwarm = &sCopy
			flows[idx].PCDNKind = "swarm"
		}
	}
}

// 2c. pcdnSwarmDetector: PCDN/P2P 跨网段分散裸 IP 蜂群上传算子
type pcdnSwarmDetector struct{}

func (d *pcdnSwarmDetector) Name() string { return "pcdn_swarm" }

func (d *pcdnSwarmDetector) Evaluate(f *FlowRecord) (float64, string) {
	if f == nil || !f.IsDirectIP || f.PCDNSwarm == nil || !f.PCDNSwarm.Suspicious {
		return 0, ""
	}
	s := f.PCDNSwarm
	score := math.Min(36.0, 22.0+float64(s.UniqueSlash16-7)*1.8)
	return score, fmt.Sprintf("PCDN/P2P 跨网段分散裸IP蜂群偷跑: 横跨 %d 个公网网段，累计上行 %.1fMB", s.UniqueSlash16, float64(s.UploadBytes)/1048576.0)
}

// 3. beaconHeartbeatDetector: 建连间隔变异系数 (CV) 机器心跳算子
type beaconHeartbeatDetector struct{}

func (d *beaconHeartbeatDetector) Name() string { return "beacon_heartbeat" }

func (d *beaconHeartbeatDetector) ProjectAxes(*FlowRecord) AxisWeights {
	// 机器定时心跳既是远控信标特征(安全)，更是全天候状态打点画像特征(隐私)
	return AxisWeights{Security: 0.55, Privacy: 0.85}
}

func (d *beaconHeartbeatDetector) Evaluate(f *FlowRecord) (float64, string) {
	if f.ConnCount < 6 {
		return 0, ""
	}
	var score float64
	var reason string

	// 若具备时间间隔变异系数 CV = sigma/mu，机器定时器的 CV 趋近于 0
	if f.IntervalCV > 0 && f.IntervalCV < 0.35 {
		regularity := math.Exp(-4.5 * f.IntervalCV) // CV=0.05 -> 0.80, CV=0.30 -> 0.26
		score += 24.0 * regularity
		reason = "固定周期机器心跳信标 (CV=" + strconv.FormatFloat(f.IntervalCV, 'f', 2, 64) + ")"
	}

	effConns := effectiveConnCountPerHour(f)
	isKnownQUIC443 := f.IsDirectIP && f.DestPort == 443 && isKnownStandardHTTPSInfraApp(f.AppName) && f.UploadRatio < 1.8
	matchedPCDN, _ := matchPCDNDomain(f.Target)
	_, matchedPrivacyKW := matchPrivacyTrackerKeyword(f.Target)
	hasSuspectTrait := f.UploadRatio >= 1.35 ||
		(f.IsDirectIP && !isKnownQUIC443) ||
		matchedPrivacyKW ||
		matchedPCDN ||
		(f.IntervalCV > 0 && f.IntervalCV < 0.45)

	if effConns >= 25 && f.UploadBytes >= 64*1024 && hasSuspectTrait {
		freqBonus := math.Min(16.0, 4.5*math.Log1p(effConns/10.0))
		score += freqBonus
		if reason == "" {
			reason = "高频重复建连上报 (" + strconv.Itoa(f.ConnCount) + "次)"
		}
	}
	return score, reason
}

// 4. domainEntropyDetector: 域名香农信息熵算子 (识别随机生成子域名/DGA/隧道)
type domainEntropyDetector struct{}

func (d *domainEntropyDetector) Name() string { return "domain_entropy" }

func (d *domainEntropyDetector) Evaluate(f *FlowRecord) (float64, string) {
	if f.IsDirectIP || f.DomainEntropy < 3.60 || f.UploadBytes < 32*1024 {
		return 0, ""
	}
	// 非线性阶跃: 熵值超过 3.60 后按指数爬升
	excess := f.DomainEntropy - 3.55
	score := math.Min(22.0, 18.0*(1.0-math.Exp(-2.2*excess)))
	if score < 5.0 {
		return 0, ""
	}
	return score, "高随机熵值伪装域名 (H=" + strconv.FormatFloat(f.DomainEntropy, 'f', 2, 64) + ")"
}

// 5. telemetryFingerprintDetector: 遥测/PCDN 词法与端口指纹算子
type telemetryFingerprintDetector struct{}

func (d *telemetryFingerprintDetector) Name() string { return "telemetry_fingerprint" }

func (d *telemetryFingerprintDetector) ProjectAxes(f *FlowRecord) AxisWeights {
	if f != nil && f.PCDNKind != "" {
		return AxisWeights{Security: 1.0}
	}
	return AxisWeights{Privacy: 1.0}
}

func (d *telemetryFingerprintDetector) Evaluate(f *FlowRecord) (float64, string) {
	if f == nil {
		return 0, ""
	}
	if matched, label := matchPCDNDomain(f.Target); matched {
		if f.UploadBytes < 2048 && f.DownloadBytes < 100*1024 {
			return 0, ""
		}
		if (f.UploadBytes >= 256*1024 && f.UploadRatio >= 0.8) || (f.UploadBytes >= 64*1024 && f.UploadRatio >= 1.5) {
			f.PCDNKind = "upload"
			return 34.0, "命中商业 PCDN 偷跑上传节点 (" + label + ")"
		}
		f.PCDNKind = "download"
		return 18.0, "命中 PCDN 下行拉流节点 (" + label + "，拦截可回落官方 CDN 减少卡顿)"
	}

	if f.UploadBytes < 2048 {
		return 0, ""
	}
	if kw, matched := matchPrivacyTrackerKeyword(f.Target); matched {
		return 24.0, "命中隐私遥测/画像上报指纹 (" + kw + ")"
	}
	return 0, ""
}

// evaluatePrivacyAxisExtras 评估专为「👁️ 隐私审计轴」设计的碎包高频打点、睡眠时段作息窥探与明文裸奔算子。
func evaluatePrivacyAxisExtras(f *FlowRecord) (float64, []string) {
	var score float64
	var reasons []string

	_, hasPrivacyKW := matchPrivacyTrackerKeyword(f.Target)
	// 下行显著大于上行（下载超过上传 2 倍且平滑比值 < 0.6）且未命中任何隐私遥测词根时，属于正常网页浏览/流媒体/下载
	isDownloadDominantBrowsing := !hasPrivacyKW && !f.IsDirectIP &&
		f.DownloadBytes > f.UploadBytes*2 && f.UploadRatio < 0.6

	// 1. 睡眠时段作息窥探算子 (凌晨 01:00-05:30 无人操作时段的后台活跃上传)
	if f.NightHits > 0 && f.UploadBytes >= 2048 && !isDownloadDominantBrowsing {
		isPeriodic := f.IntervalCV > 0 && f.IntervalCV < 0.30
		if f.DeviceRole == "iot" || hasPrivacyKW || f.UploadRatio >= 0.8 || isPeriodic {
			nightScore := 16.0 + 4.5*math.Log1p(float64(f.NightHits))
			if f.DeviceRole == "iot" {
				nightScore *= 1.35
			}
			score += math.Min(28.0, nightScore)
			reasons = append(reasons, "凌晨熄屏时段后台静默上传 (作息窥探风险)")
		}
	}

	// 2. 小包高频画像打点算子 (仅在未触发固定周期信标算子时补充评估，避免同一连接频次双重扣分)
	alreadyScoredBeacon := f.ConnCount >= 6 && f.IntervalCV > 0 && f.IntervalCV < 0.35
	effConns := effectiveConnCountPerHour(f)
	if !alreadyScoredBeacon && effConns >= 10 && f.UploadBytes >= 1024 && f.UploadBytes < 512*1024 && !isDownloadDominantBrowsing {
		if hasPrivacyKW || f.UploadRatio >= 0.90 || f.DeviceRole == "iot" {
			freqScore := math.Min(18.0, 4.2*math.Log1p(effConns/5.0))
			score += freqScore
			reasons = append(reasons, "高频碎包持续回传 ("+strconv.Itoa(f.ConnCount)+"次连接)")
		}
	}

	// 3. 明文 HTTP 端口裸奔算子 (端口 80 / 8080 未加密上传，极易被链路嗅探)
	if (f.DestPort == 80 || f.DestPort == 8080) && f.UploadBytes >= 4096 {
		score += 18.0
		reasons = append(reasons, "明文HTTP端口未加密上传 (隐私易被嗅探)")
	}

	return score, reasons
}

func mapRawToSigmoidScore(raw, center, scale float64) int {
	if raw <= 1.0 {
		return 0
	}
	sig := 1.0 / (1.0 + math.Exp(-(raw-center)/scale))
	sigZero := 1.0 / (1.0 + math.Exp(center/scale))
	normalized := (sig - sigZero) / (1.0 - sigZero)
	return int(math.Round(min(100.0, max(0.0, normalized*100.0))))
}

type privacyKWEntry struct {
	raw     string
	trimmed string
}

var privacyKWBuckets = func() [256][]privacyKWEntry {
	var buckets [256][]privacyKWEntry
	for _, kw := range privacyTrackerKeywords {
		b := kw[0]
		e := privacyKWEntry{raw: kw, trimmed: strings.Trim(kw, ".")}
		buckets[b] = append(buckets[b], e)
		if b >= 'a' && b <= 'z' {
			buckets[b-('a'-'A')] = append(buckets[b-('a'-'A')], e)
		}
	}
	return buckets
}()

func hasPrefixFoldASCII(s, prefixLower string) bool {
	if len(s) < len(prefixLower) {
		return false
	}
	for i := 0; i < len(prefixLower); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != prefixLower[i] {
			return false
		}
	}
	return true
}

func matchPrivacyTrackerKeyword(target string) (string, bool) {
	n := len(target)
	for i := 0; i < n; i++ {
		entries := privacyKWBuckets[target[i]]
		if len(entries) == 0 {
			continue
		}
		rem := target[i:]
		for _, e := range entries {
			if hasPrefixFoldASCII(rem, e.raw) {
				return e.trimmed, true
			}
		}
	}
	return "", false
}

func containsFoldASCII(haystack, needleLower string) bool {
	n := len(needleLower)
	if n == 0 {
		return true
	}
	if len(haystack) < n {
		return false
	}
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		if hasPrefixFoldASCII(haystack[i:], needleLower) {
			return true
		}
	}
	return false
}

func matchesAnyKeyword(target string, keywords []string) bool {
	for _, kw := range keywords {
		if containsFoldASCII(target, kw) {
			return true
		}
	}
	return false
}

// ───────────────────────── 辅助数学与特征函数 ─────────────────────────

// ShannonEntropy 计算字符串的香农信息熵 H(X) = - sum P(x) * log2(P(x))。
func ShannonEntropy(s string) float64 {
	s = strings.TrimSpace(s)
	n := len(s)
	if n <= 1 {
		return 0
	}
	var counts [256]int
	total := 0
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' || c == '-' {
			continue
		}
		counts[c]++
		total++
	}
	if total <= 1 {
		return 0
	}
	var entropy float64
	invTotal := 1.0 / float64(total)
	for _, count := range counts {
		if count > 0 {
			p := float64(count) * invTotal
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func shannonEntropyPrimaryLabel(domain string) float64 {
	s := strings.TrimSpace(domain)
	if s == "" {
		return 0
	}
	lastDot := -1
	secondLastDot := -1
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			if lastDot < 0 {
				lastDot = i
			} else {
				secondLastDot = i
				break
			}
		}
	}
	end := len(s)
	if secondLastDot >= 0 {
		end = secondLastDot
	} else if lastDot >= 0 {
		end = lastDot
	}
	return ShannonEntropy(s[:end])
}

var (
	routerRoleKeywords  = []string{"immortalwrt", "openwrt", "istoreos", "router", "ikuai", "mikrotik", "routeros", "padavan", "asuswrt", "merlin", "gl-inet", "glinet"}
	desktopRoleKeywords = []string{"macbook", "imac", "mac-mini", "macmini", "macstudio", "mbp", "pc", "desktop", "thinkpad", "ubuntu", "debian", "win"}
	mobileRoleKeywords  = []string{"iphone", "ipad", "ipados", "ipod", "android", "redmi", "pixel", "galaxy", "mate", "pura"}
)

var (
	deviceRoleCache   sync.Map
	deviceRoleCacheSz sync.Mutex
	deviceRoleCount   int
)

// InferDeviceRole 根据局域网设备名推断设备角色 ("router" / "iot" / "desktop" / "mobile" / "unknown")。
func InferDeviceRole(deviceName string) string {
	s := strings.TrimSpace(deviceName)
	if s == "" {
		return "unknown"
	}
	if cached, ok := deviceRoleCache.Load(s); ok {
		return cached.(string)
	}
	role := "unknown"
	switch {
	case matchesAnyKeyword(s, routerRoleKeywords):
		role = "router"
	case matchesAnyKeyword(s, iotDeviceKeywords):
		role = "iot"
	case matchesAnyKeyword(s, desktopRoleKeywords):
		role = "desktop"
	case matchesAnyKeyword(s, mobileRoleKeywords) || isIOSNameToken(strings.ToLower(s)):
		role = "mobile"
	}
	deviceRoleCacheSz.Lock()
	if deviceRoleCount >= 512 {
		deviceRoleCache.Clear()
		deviceRoleCount = 0
	}
	deviceRoleCache.Store(s, role)
	deviceRoleCount++
	deviceRoleCacheSz.Unlock()
	return role
}

func appendUniqueReason(reasons []string, r string) []string {
	if r == "" || slices.Contains(reasons, r) {
		return reasons
	}
	return append(reasons, r)
}

func formatBytesShort(b int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return strconv.FormatFloat(float64(b)/float64(gb), 'f', 2, 64) + "GB"
	case b >= mb:
		return strconv.FormatFloat(float64(b)/float64(mb), 'f', 1, 64) + "MB"
	case b >= kb:
		return strconv.FormatFloat(float64(b)/float64(kb), 'f', 0, 64) + "KB"
	default:
		return strconv.FormatInt(b, 10) + "B"
	}
}
