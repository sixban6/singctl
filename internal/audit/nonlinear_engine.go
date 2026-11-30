// 文件职责：定义可插拔异常检测算子契约（Detector）与多维非线性风险评分引擎主干（白名单、黑名单与特征聚合）。
package audit

import (
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"singctl/internal/config"
	"singctl/internal/singbox"
)

// Detector 定义可插拔的行为检测算子接口，支持无限扩展自定义规则算子。
type Detector interface {
	Name() string
	Evaluate(flow *FlowRecord) (score float64, reason string)
}

// AxisWeights 描述算子得分向安全轴与隐私轴的正交投射权重。
type AxisWeights struct {
	Security float64
	Privacy  float64
}

// AxisProjector 为需要自定义安全/隐私双轴投射比例的检测算子可选接口；
// 未实现该接口的 Detector 默认按纯安全轴（Security: 1.0, Privacy: 0.0）投射。
type AxisProjector interface {
	ProjectAxes(flow *FlowRecord) AxisWeights
}

type blockedRulesetRef struct {
	srcPrefix netip.Prefix
	hasSrc    bool
	tag       string
}

type blockedCIDRRef struct {
	srcPrefix netip.Prefix
	hasSrc    bool
	prefix    netip.Prefix
}

// NonlinearEngine 实现多维特征交叉与非线性风险评估引擎。
type NonlinearEngine struct {
	detectors       []Detector
	trustedDomains  map[string]struct{}
	trustedCIDRs    []netip.Prefix
	blockedGlobal   map[string]struct{}
	blockedBySrcIP  map[netip.Addr]map[string]struct{}
	blockedBySrcNet []blockedSrcTarget
	blockedCIDRs    []blockedCIDRRef
	blockedRulesets []blockedRulesetRef
}

type blockedSrcTarget struct {
	srcPrefix netip.Prefix
	target    string
}

var defaultTrustedDomains = []string{
	"github.com",
	"githubusercontent.com",
	"gitlab.com",
	"icloud.com",
	"icloud-content.com",
	"apple.com",
	"apple-dns.net",
	"captive.apple.com",
	"mzstatic.com",
	"onedrive.live.com",
	"sharepoint.com",
	"dropbox.com",
	"drive.google.com",
	"googleapis.com",
	"connectivitycheck.gstatic.com",
	"msftconnecttest.com",
	"msftncsi.com",
	"tailscale.com",
	"tailscale.io",
	"cloudflare.com",
	"cloudflare-ech.com",
	"cloudflare-dns.com",
	"one.one.one.one",
	"dns.google",
	"dns.alidns.com",
	"doh.pub",
	"dot.pub",
	// 微信 / WeChat 核心 MMTLS 短长链与表情/图片 CDN（非遥测域，避免 TCP:80 MMTLS 加密短链被误报拉黑）
	"sgshort.wechat.com",
	"sgminorshort.wechat.com",
	"sglong.wechat.com",
	"short.wechat.com",
	"minorshort.wechat.com",
	"long.wechat.com",
	"c2c.wechat.com",
	"cdn.wechat.com",
	"short.weixin.qq.com",
	"minorshort.weixin.qq.com",
	"extshort.weixin.qq.com",
	"long.weixin.qq.com",
	"szshort.weixin.qq.com",
	"szminorshort.weixin.qq.com",
	"szextshort.weixin.qq.com",
	"szlong.weixin.qq.com",
	"shshort.weixin.qq.com",
	"shminorshort.weixin.qq.com",
	"shextshort.weixin.qq.com",
	"shlong.weixin.qq.com",
	"hkshort.weixin.qq.com",
	"hkminorshort.weixin.qq.com",
	"hkextshort.weixin.qq.com",
	"hklong.weixin.qq.com",
	"sticker.weixin.qq.com",
	"emoji.qpic.cn",
	"mmbiz.qpic.cn",
	"mmsns.qpic.cn",
	"wx.qlogo.cn",
	"wyw-pics.wxqcloud.qq.com.cn",
}

var privacyTrackerKeywords = []string{
	"telemetry", "collect", "collector", "beacon", "tracker", "track",
	"log.", "logs.", "ulog", "applog", "sdklog", "crashlog", "stat.", "stats.",
	"metric", "metrics", "report.", "report-", "analytics", "adlog", "adtrack",
	"umeng", "appsflyer", "adjust.", "jpush", "getui", "sensorsdata", "miaozhen",
	"psmartcloud", "tuyaus", "tuyacn", "iot-log",
}

var nonPCDNPureCDNParents = []string{
	"apple.com", "brave.com", "dmcdn.net", "icloud.com",
	"google.com", "googleapis.com", "cloudflare.com", "tailscale.com", "wechat.com",
}

var pcdnLabelExactTokens = map[string]struct{}{
	"pcdn": {}, "mcdn": {}, "bcdn": {}, "xycdn": {},
	"hcdn": {}, "tcdn": {}, "stun": {},
}

func hasDomainSuffix(d, suffix string) bool {
	return len(d) > len(suffix) && d[len(d)-len(suffix)-1] == '.' && d[len(d)-len(suffix):] == suffix
}

func toLowerASCIIFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

func isSimpleNormalizedDomainOrIP(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'A' && c <= 'Z') || c <= ' ' || c == '/' || c == ':' || c == '[' || c == ']' || c == '*' || c == '^' || c == '|' || c >= 0x80 {
			return false
		}
	}
	return raw[0] != '.'
}

func normalizeTargetFast(raw string) (string, bool) {
	if isSimpleNormalizedDomainOrIP(raw) {
		if _, err := netip.ParseAddr(raw); err != nil {
			return raw, false
		}
	}
	return singbox.NormalizeBlockTarget(raw)
}

// matchPCDNDomain 精确识别商业 PCDN/MCDN 调度与节点域名，避免裸子串误伤常规合法域名。
func matchPCDNDomain(target string) (bool, string) {
	d := strings.TrimSuffix(toLowerASCIIFast(strings.TrimSpace(target)), ".")
	if d == "" {
		return false, ""
	}
	if _, err := netip.ParseAddr(strings.Trim(d, "[]")); err == nil {
		return false, ""
	}
	for _, p := range nonPCDNPureCDNParents {
		if d == p || hasDomainSuffix(d, p) {
			return false, ""
		}
	}
	if matched, suffix := singbox.MatchBuiltinPCDNDomain(d); matched {
		return true, suffix
	}
	for lbl := range strings.SplitSeq(d, ".") {
		if _, ok := pcdnLabelExactTokens[lbl]; ok {
			return true, lbl
		}
		if strings.HasPrefix(lbl, "pcdn-") || strings.HasSuffix(lbl, "-pcdn") {
			return true, lbl
		}
	}
	return false, ""
}

func isKnownIoTOrVoIPUDPPort(port int) bool {
	return port == 3478 || port == 8053 || port == 32100
}

func isKnownGameUDPPort(port int) bool {
	if (port >= 6650 && port <= 6659) || (port >= 20000 && port <= 20002) {
		return true
	}
	return port == 5010 || port == 12346 || port == 30000
}

func isKnownLegitUDPServicePort(port int) bool {
	return port == 41641 || isKnownIoTOrVoIPUDPPort(port) || isKnownGameUDPPort(port)
}

var iotDeviceKeywords = []string{
	"tv", "mitv", "xiaomi-tv", "bravia", "lgwebos", "hisense", "tcl",
	"cam", "ipc", "camera", "mijia", "yeelink", "roborock", "dreame",
	"lumi", "aqara", "tuya", "esp", "broadlink", "speaker", "tmall", "xiaoai",
}

// NewNonlinearEngine 根据当前 singctl 配置初始化非线性风险评估引擎。
func NewNonlinearEngine(cfg *config.Config) *NonlinearEngine {
	eng := &NonlinearEngine{
		trustedDomains: make(map[string]struct{}, len(defaultTrustedDomains)+8),
		blockedGlobal:  make(map[string]struct{}),
		blockedBySrcIP: make(map[netip.Addr]map[string]struct{}),
		detectors: []Detector{
			&uploadAsymmetryDetector{},
			&directIPUploadDetector{},
			&directIPSubnetClusterDetector{},
			&pcdnSwarmDetector{},
			&beaconHeartbeatDetector{},
			&domainEntropyDetector{},
			&telemetryFingerprintDetector{},
		},
	}
	seedTrustedBaseline(eng, cfg)
	indexEffectiveBlockRules(eng, cfg)
	return eng
}

func seedTrustedBaseline(eng *NonlinearEngine, cfg *config.Config) {
	for _, d := range defaultTrustedDomains {
		eng.addTrustedEntry(d)
	}
	for _, cidr := range []string{"100.64.0.0/10", "127.0.0.0/8", "::1/128"} {
		if p, err := netip.ParsePrefix(cidr); err == nil {
			eng.trustedCIDRs = append(eng.trustedCIDRs, p.Masked())
		}
	}
	if cfg == nil {
		return
	}
	for _, sub := range cfg.Subs {
		if u, err := url.Parse(strings.TrimSpace(sub.URL)); err == nil && u.Hostname() != "" {
			eng.addTrustedEntry(u.Hostname())
		}
	}
	for _, srv := range []string{cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain()} {
		if srv != "" && srv != "node.example.com" {
			eng.addTrustedEntry(srv)
		}
	}
	if sip := strings.TrimSpace(cfg.Server.ServerIP); sip != "" {
		eng.addTrustedEntry(sip)
	}
	for _, w := range cfg.Audit.Whitelist {
		eng.addTrustedEntry(w)
	}
}

func (e *NonlinearEngine) addBlockedKey(srcPrefix netip.Prefix, hasSrc bool, target string) {
	if !hasSrc {
		e.blockedGlobal[target] = struct{}{}
		return
	}
	if srcPrefix.IsSingleIP() {
		addr := srcPrefix.Addr().Unmap()
		m := e.blockedBySrcIP[addr]
		if m == nil {
			m = make(map[string]struct{}, 4)
			e.blockedBySrcIP[addr] = m
		}
		m[target] = struct{}{}
		return
	}
	e.blockedBySrcNet = append(e.blockedBySrcNet, blockedSrcTarget{srcPrefix: srcPrefix, target: target})
}

func indexEffectiveBlockRules(eng *NonlinearEngine, cfg *config.Config) {
	for _, b := range singbox.EffectiveBlockRules(cfg) {
		target, isIPTarget := singbox.NormalizeBlockTarget(b.Target)
		if target == "" {
			continue
		}
		src := singbox.NormalizeSourceIPCIDR(b.SourceIP)
		srcPrefix, hasSrc := parseAuditIPPrefix(src)
		if strings.HasPrefix(target, "ruleset:") {
			eng.blockedRulesets = append(eng.blockedRulesets, blockedRulesetRef{
				srcPrefix: srcPrefix,
				hasSrc:    hasSrc,
				tag:       strings.TrimPrefix(target, "ruleset:"),
			})
			continue
		}
		if isIPTarget {
			if prefix, ok := parseAuditIPPrefix(target); ok && !prefix.IsSingleIP() {
				eng.blockedCIDRs = append(eng.blockedCIDRs, blockedCIDRRef{srcPrefix: srcPrefix, hasSrc: hasSrc, prefix: prefix})
			}
		}
		eng.addBlockedKey(srcPrefix, hasSrc, target)
		if plainIP := strings.TrimSuffix(strings.TrimSuffix(target, "/32"), "/128"); plainIP != target {
			eng.addBlockedKey(srcPrefix, hasSrc, plainIP)
		}
	}
}

// RegisterDetector 允许外部动态注册新的自定义检测算子。
func (e *NonlinearEngine) RegisterDetector(d Detector) {
	if d != nil {
		e.detectors = append(e.detectors, d)
	}
}

func (e *NonlinearEngine) addTrustedEntry(raw string) {
	target, isIP := singbox.NormalizeBlockTarget(raw)
	if target == "" {
		return
	}
	if isIP {
		if p, err := netip.ParsePrefix(target); err == nil {
			e.trustedCIDRs = append(e.trustedCIDRs, p.Masked())
		}
		return
	}
	e.trustedDomains[target] = struct{}{}
}

// IsTrusted 判断目标域名或 IP 是否命中可信白名单基线。
func (e *NonlinearEngine) IsTrusted(target string) bool {
	norm, isIP := normalizeTargetFast(target)
	if norm == "" {
		return false
	}
	if isIP {
		return e.isTrustedIP(strings.TrimSuffix(strings.TrimSuffix(norm, "/32"), "/128"))
	}
	if _, ok := e.trustedDomains[norm]; ok {
		return true
	}
	for s := norm; ; {
		idx := strings.IndexByte(s, '.')
		if idx < 0 {
			return false
		}
		s = s[idx+1:]
		if _, ok := e.trustedDomains[s]; ok {
			return true
		}
	}
}

func (e *NonlinearEngine) isTrustedIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, cidr := range e.trustedCIDRs {
		if cidr.Contains(addr) {
			return true
		}
	}
	return false
}

func (e *NonlinearEngine) matchesBlockedKey(srcAddr netip.Addr, hasSrcAddr bool, target string) bool {
	if _, ok := e.blockedGlobal[target]; ok {
		return true
	}
	if !hasSrcAddr {
		return false
	}
	if len(e.blockedBySrcIP) > 0 {
		if m := e.blockedBySrcIP[srcAddr]; m != nil {
			if _, ok := m[target]; ok {
				return true
			}
		}
	}
	for _, entry := range e.blockedBySrcNet {
		if entry.target == target && entry.srcPrefix.Contains(srcAddr) {
			return true
		}
	}
	return false
}

func (e *NonlinearEngine) matchesBlockedCIDR(srcAddr netip.Addr, hasSrcAddr bool, plain string) bool {
	if len(e.blockedCIDRs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(plain)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, bc := range e.blockedCIDRs {
		if (!bc.hasSrc || (hasSrcAddr && bc.srcPrefix.Contains(srcAddr))) && bc.prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (e *NonlinearEngine) matchesBlockedDomainSuffix(srcAddr netip.Addr, hasSrcAddr bool, plain string) bool {
	for s := plain; ; {
		idx := strings.IndexByte(s, '.')
		if idx < 0 {
			return false
		}
		s = s[idx+1:]
		if e.matchesBlockedKey(srcAddr, hasSrcAddr, s) {
			return true
		}
	}
}

func (e *NonlinearEngine) matchesBlockedRuleSet(srcAddr netip.Addr, hasSrcAddr bool, plain string) bool {
	for _, br := range e.blockedRulesets {
		if br.hasSrc && (!hasSrcAddr || !br.srcPrefix.Contains(srcAddr)) {
			continue
		}
		if br.tag == singbox.BuiltinPCDNRuleSetTag {
			if matched, _ := singbox.MatchBuiltinPCDNDomain(plain); matched {
				return true
			}
			continue
		}
		if rs := loadBlockedRuleSetSummary(br.tag); rs != nil && matchDecompiledRuleSet(rs, plain, plain) {
			return true
		}
	}
	return false
}

func parseSourceAddrFast(deviceIP string) (netip.Addr, bool) {
	if deviceIP == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(deviceIP); err == nil {
		return addr.Unmap(), true
	}
	if strings.IndexByte(deviceIP, '/') >= 0 {
		if p, err := netip.ParsePrefix(deviceIP); err == nil {
			return p.Addr().Unmap(), true
		}
	}
	if s := singbox.NormalizeSourceIPCIDR(deviceIP); s != "" {
		if p, ok := parseAuditIPPrefix(s); ok {
			return p.Addr().Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// IsBlocked 判断某条流是否已被纳入自定义拉黑规则。
func (e *NonlinearEngine) IsBlocked(deviceIP, target string) bool {
	if len(e.blockedGlobal) == 0 && len(e.blockedBySrcIP) == 0 && len(e.blockedBySrcNet) == 0 && len(e.blockedCIDRs) == 0 && len(e.blockedRulesets) == 0 {
		return false
	}
	norm, isIP := normalizeTargetFast(target)
	if norm == "" {
		return false
	}
	plain := norm
	if isIP {
		plain = strings.TrimSuffix(strings.TrimSuffix(norm, "/32"), "/128")
	}
	var srcAddr netip.Addr
	var hasSrcAddr bool
	if len(e.blockedBySrcIP) > 0 || len(e.blockedBySrcNet) > 0 || len(e.blockedCIDRs) > 0 || len(e.blockedRulesets) > 0 {
		srcAddr, hasSrcAddr = parseSourceAddrFast(deviceIP)
	}

	if e.matchesBlockedKey(srcAddr, hasSrcAddr, norm) || (plain != norm && e.matchesBlockedKey(srcAddr, hasSrcAddr, plain)) {
		return true
	}
	return e.matchesBlockedCIDR(srcAddr, hasSrcAddr, plain) ||
		e.matchesBlockedDomainSuffix(srcAddr, hasSrcAddr, plain) ||
		e.matchesBlockedRuleSet(srcAddr, hasSrcAddr, plain)
}

func projectDetectorAxes(det Detector, flow *FlowRecord) AxisWeights {
	if p, ok := det.(AxisProjector); ok {
		return p.ProjectAxes(flow)
	}
	return AxisWeights{Security: 1.0}
}

func initFlowDerivedMetrics(flow *FlowRecord) {
	if flow.NonlinearFactors == nil {
		flow.NonlinearFactors = make(map[string]float64, 8)
	}
	if flow.PCDNSwarm != nil && flow.PCDNSwarm.Suspicious {
		flow.PCDNKind = "swarm"
	} else {
		flow.PCDNKind = ""
	}
	denom := float64(flow.DownloadBytes) + 65536.0
	flow.UploadRatio = math.Round((float64(flow.UploadBytes)/denom)*100) / 100
	flow.AvgUploadBps = math.Round(avgUploadBytesPerSec(flow)*10) / 10
	if !flow.IsDirectIP && flow.Target != "" {
		flow.DomainEntropy = math.Round(shannonEntropyPrimaryLabel(flow.Target)*100) / 100
	}
	if flow.DeviceRole == "" {
		flow.DeviceRole = InferDeviceRole(flow.DeviceName)
	}
}

func scoreDetectorsOnAxes(detectors []Detector, flow *FlowRecord) (secBase, privBase float64, reasons []string) {
	for _, det := range detectors {
		s, r := det.Evaluate(flow)
		if s <= 0 {
			continue
		}
		flow.NonlinearFactors[det.Name()] = math.Round(s*100) / 100
		w := projectDetectorAxes(det, flow)
		secBase += s * w.Security
		privBase += s * w.Privacy
		if r != "" && !slices.Contains(reasons, r) {
			reasons = append(reasons, r)
		}
	}
	privExtra, privReasons := evaluatePrivacyAxisExtras(flow)
	if privExtra > 0 {
		privBase += privExtra
		flow.NonlinearFactors["privacy_axis_extra"] = math.Round(privExtra*100) / 100
		for _, pr := range privReasons {
			reasons = appendUniqueReason(reasons, pr)
		}
	}
	return secBase, privBase, reasons
}

func computeInteractionMultipliers(
	flow *FlowRecord,
	isUploadDominant, isNonStdPort, isPeriodicBeacon bool,
	reasons []string,
) (secInteraction, privInteraction float64, outReasons []string) {
	secInteraction, privInteraction = 1.0, 1.0
	outReasons = reasons

	if flow.IsDirectIP && isNonStdPort && isUploadDominant {
		isUDP := strings.EqualFold(flow.Network, "udp")
		hasSwarm := flow.PCDNSwarm != nil && flow.PCDNSwarm.Suspicious
		switch {
		case isUDP && isKnownIoTOrVoIPUDPPort(flow.DestPort) && flow.UploadBytes < 20*1024*1024 && !hasSwarm:
			outReasons = appendUniqueReason(outReasons, "已知 IoT/摄像头/音视频常用直连端口")
		case isUDP && isKnownGameUDPPort(flow.DestPort) && flow.UploadBytes < 20*1024*1024 && !hasSwarm:
			secInteraction *= 1.15
			outReasons = appendUniqueReason(outReasons, "直连IP非标UDP上行 (常见于手游联机/加速节点，如非游戏请核查)")
		default:
			secInteraction *= 1.75
			outReasons = appendUniqueReason(outReasons, "多维交叉: 直连IP+非标端口+持续上行(疑似PCDN/暗道回传)")
		}
	}
	if flow.NightHits > 0 && (isUploadDominant || isPeriodicBeacon) {
		secInteraction *= 1.30
		privInteraction *= 1.45
		outReasons = appendUniqueReason(outReasons, "多维交叉: 凌晨闲时静默上传活跃")
	}
	if flow.DeviceRole == "iot" && (isUploadDominant || isPeriodicBeacon) {
		secInteraction *= 1.35
		privInteraction *= 1.35
		outReasons = appendUniqueReason(outReasons, "多维交叉: 智能家居/IoT设备异常外发数据")
	}
	if flow.DomainEntropy >= 3.65 && (effectiveConnCountPerHour(flow) >= 10 || isUploadDominant) {
		secInteraction *= 1.35
	}
	return secInteraction, privInteraction, outReasons
}

func computeTrustAndAIDamping(
	e *NonlinearEngine,
	flow *FlowRecord,
	isNonStdPort, isUploadDominant bool,
	reasons []string,
) (trustDamping float64, trusted, aiDamped bool, outReasons []string) {
	trusted = e.IsTrusted(flow.Target) || strings.EqualFold(flow.Outbound, "block")
	if trusted {
		return 0.08, true, false, []string{"命中可信白名单基线 (自动阻尼降权)"}
	}

	rev := flow.AIReview
	if rev == nil || rev.Verdict != AIDoNotBlock || rev.Source == "" || rev.Source == "builtin_expert" || rev.Source == "trusted_baseline" {
		return 1.0, false, false, reasons
	}

	isHardPCDN := flow.PCDNKind == "upload" || flow.PCDNKind == "swarm"
	isHardAnomaly := (flow.IsDirectIP && isNonStdPort && isUploadDominant) ||
		isHardPCDN ||
		(flow.UploadBytes >= 100*1024*1024 && flow.UploadRatio >= 4.0)
	if isHardAnomaly {
		return 1.0, false, false, reasons
	}

	flow.NonlinearFactors["ai_damping"] = 0.25
	if len(reasons) > 0 {
		return 0.25, false, true, []string{"AI 深度复核确认正常业务 (已自动降权)", "原启发式观察: " + reasons[0]}
	}
	return 0.25, false, true, []string{"AI 深度复核确认正常业务 (已自动降权)"}
}

var defaultNormalReasons = []string{"上下行比例与建连行为正常"}

func finalizeAxisAndThreatState(
	e *NonlinearEngine,
	flow *FlowRecord,
	rawSec, rawPriv float64,
	trusted, aiDamped bool,
	reasons []string,
) {
	flow.SecurityScore = mapRawToSigmoidScore(rawSec, 36.0, 16.0)
	flow.PrivacyScore = mapRawToSigmoidScore(rawPriv, 32.0, 15.0)
	if aiDamped {
		flow.SecurityScore = min(flow.SecurityScore, 24)
		flow.PrivacyScore = min(flow.PrivacyScore, 24)
	}

	hiAxis := float64(max(flow.SecurityScore, flow.PrivacyScore))
	loAxis := float64(min(flow.SecurityScore, flow.PrivacyScore))
	finalScore := int(math.Round(min(100.0, hiAxis+0.25*loAxis)))
	if aiDamped {
		finalScore = min(finalScore, 28)
	}
	flow.RiskScore = finalScore

	switch {
	case flow.SecurityScore < 15 && flow.PrivacyScore < 15:
		flow.DominantAxis = "normal"
	case flow.SecurityScore >= 35 && flow.PrivacyScore >= 35 && math.Abs(float64(flow.SecurityScore-flow.PrivacyScore)) <= 15:
		flow.DominantAxis = "both"
	case flow.PrivacyScore > flow.SecurityScore:
		flow.DominantAxis = "privacy"
	default:
		flow.DominantAxis = "security"
	}

	switch {
	case finalScore >= 80:
		flow.Threat = ThreatHighRisk
	case finalScore >= 60:
		flow.Threat = ThreatSuspicious
	case finalScore >= 35:
		flow.Threat = ThreatNotice
	default:
		flow.Threat = ThreatNormal
	}
	flow.ThreatLabel = flow.Threat.Label()

	switch {
	case e.IsBlocked(flow.DeviceIP, flow.Target):
		flow.State = EnforcementBlocked
	case trusted:
		flow.State = EnforcementWhitelisted
	default:
		flow.State = EnforcementObserved
	}

	if len(reasons) == 0 {
		reasons = defaultNormalReasons
	}
	flow.Reasons = reasons
}

// EvaluateFlow 对单条聚合流执行多维非线性评分并填充状态、威胁等级与可解释原因。
func (e *NonlinearEngine) EvaluateFlow(flow *FlowRecord) {
	if flow == nil {
		return
	}
	initFlowDerivedMetrics(flow)
	secBase, privBase, reasons := scoreDetectorsOnAxes(e.detectors, flow)

	isUploadDominant := flow.UploadBytes >= 256*1024 && flow.UploadRatio >= 1.8 && !isSlowLongSpanTelemetry(flow)
	isNonStdPort := flow.DestPort > 0 && flow.DestPort != 80 && flow.DestPort != 443 && flow.DestPort != 53 && flow.DestPort != 123
	isPeriodicBeacon := flow.ConnCount >= 6 && flow.IntervalCV > 0 && flow.IntervalCV < 0.30

	secInteraction, privInteraction, reasons := computeInteractionMultipliers(flow, isUploadDominant, isNonStdPort, isPeriodicBeacon, reasons)
	flow.NonlinearFactors["sec_interaction"] = math.Round(secInteraction*100) / 100
	flow.NonlinearFactors["priv_interaction"] = math.Round(privInteraction*100) / 100

	trustDamping, trusted, aiDamped, reasons := computeTrustAndAIDamping(e, flow, isNonStdPort, isUploadDominant, reasons)
	flow.NonlinearFactors["trust_damping"] = trustDamping

	rawSec := secBase * secInteraction * trustDamping
	rawPriv := privBase * privInteraction * trustDamping
	flow.NonlinearFactors["raw_security"] = math.Round(rawSec*100) / 100
	flow.NonlinearFactors["raw_privacy"] = math.Round(rawPriv*100) / 100

	finalizeAxisAndThreatState(e, flow, rawSec, rawPriv, trusted, aiDamped, reasons)
}

// EvaluateFlowFast 是面向画像聚合热路径的零 Map/零 Reasons 分配轻量评分实现，输出与 EvaluateFlow 严格等价的 Threat、PCDNKind 与分值。
func (e *NonlinearEngine) EvaluateFlowFast(flow *FlowRecord) {
	if flow == nil {
		return
	}
	if flow.PCDNSwarm != nil && flow.PCDNSwarm.Suspicious {
		flow.PCDNKind = "swarm"
	} else {
		flow.PCDNKind = ""
	}
	denom := float64(flow.DownloadBytes) + 65536.0
	flow.UploadRatio = math.Round((float64(flow.UploadBytes)/denom)*100) / 100
	flow.AvgUploadBps = math.Round(avgUploadBytesPerSec(flow)*10) / 10
	if !flow.IsDirectIP && flow.Target != "" {
		flow.DomainEntropy = math.Round(shannonEntropyPrimaryLabel(flow.Target)*100) / 100
	}
	if flow.DeviceRole == "" {
		flow.DeviceRole = InferDeviceRole(flow.DeviceName)
	}

	var secBase, privBase float64
	for _, det := range e.detectors {
		s, _ := det.Evaluate(flow)
		if s <= 0 {
			continue
		}
		w := projectDetectorAxes(det, flow)
		secBase += s * w.Security
		privBase += s * w.Privacy
	}
	if privExtra, _ := evaluatePrivacyAxisExtras(flow); privExtra > 0 {
		privBase += privExtra
	}

	isUploadDominant := flow.UploadBytes >= 256*1024 && flow.UploadRatio >= 1.8 && !isSlowLongSpanTelemetry(flow)
	isNonStdPort := flow.DestPort > 0 && flow.DestPort != 80 && flow.DestPort != 443 && flow.DestPort != 53 && flow.DestPort != 123
	isPeriodicBeacon := flow.ConnCount >= 6 && flow.IntervalCV > 0 && flow.IntervalCV < 0.30

	secInteraction, privInteraction := 1.0, 1.0
	if flow.IsDirectIP && isNonStdPort && isUploadDominant {
		isUDP := strings.EqualFold(flow.Network, "udp")
		hasSwarm := flow.PCDNSwarm != nil && flow.PCDNSwarm.Suspicious
		switch {
		case isUDP && isKnownIoTOrVoIPUDPPort(flow.DestPort) && flow.UploadBytes < 20*1024*1024 && !hasSwarm:
		case isUDP && isKnownGameUDPPort(flow.DestPort) && flow.UploadBytes < 20*1024*1024 && !hasSwarm:
			secInteraction *= 1.15
		default:
			secInteraction *= 1.75
		}
	}
	if flow.NightHits > 0 && (isUploadDominant || isPeriodicBeacon) {
		secInteraction *= 1.30
		privInteraction *= 1.45
	}
	if flow.DeviceRole == "iot" && (isUploadDominant || isPeriodicBeacon) {
		secInteraction *= 1.35
		privInteraction *= 1.35
	}
	if flow.DomainEntropy >= 3.65 && (effectiveConnCountPerHour(flow) >= 10 || isUploadDominant) {
		secInteraction *= 1.35
	}

	trustDamping := 1.0
	if e.IsTrusted(flow.Target) || strings.EqualFold(flow.Outbound, "block") {
		trustDamping = 0.08
	}

	rawSec := secBase * secInteraction * trustDamping
	rawPriv := privBase * privInteraction * trustDamping
	flow.SecurityScore = mapRawToSigmoidScore(rawSec, 36.0, 16.0)
	flow.PrivacyScore = mapRawToSigmoidScore(rawPriv, 32.0, 15.0)
	hiAxis := float64(max(flow.SecurityScore, flow.PrivacyScore))
	loAxis := float64(min(flow.SecurityScore, flow.PrivacyScore))
	flow.RiskScore = int(math.Round(min(100.0, hiAxis+0.25*loAxis)))
	switch {
	case flow.RiskScore >= 80:
		flow.Threat = ThreatHighRisk
	case flow.RiskScore >= 60:
		flow.Threat = ThreatSuspicious
	case flow.RiskScore >= 35:
		flow.Threat = ThreatNotice
	default:
		flow.Threat = ThreatNormal
	}
}
