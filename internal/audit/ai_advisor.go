// 文件职责：提供客户端审计 L2 深度语义研判顾问（Advisor）、网关端点/模型探测、持久化缓存与内置离线专家决策树回退。
package audit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultMagpieLoopbackEndpoint = "http://127.0.0.1:3425/v1/chat/completions"
	legacyAICachePath             = "/tmp/singctl-audit-ai-cache.json"
	defaultAICachePath            = "/tmp/singctl-audit-ai-cache-v2.json"
	maxCachedAITargets            = 600
)

type persistedAICacheEntry struct {
	Target    string          `json:"target"`
	Review    *AIReviewResult `json:"review"`
	UpdatedAt int64           `json:"updated_at"`
}

var (
	aiTargetCacheMu   sync.RWMutex
	aiTargetCacheOnce sync.Once
	aiTargetCachePath = defaultAICachePath
	aiTargetCache     = make(map[string]persistedAICacheEntry)
)

func ResetAICacheForTest(customPath string) {
	aiTargetCacheMu.Lock()
	defer aiTargetCacheMu.Unlock()
	aiTargetCachePath, aiTargetCache = cmp.Or(customPath, defaultAICachePath), make(map[string]persistedAICacheEntry)
}
func normalizeTargetKey(target string) string {
	return strings.ToLower(strings.TrimSpace(target))
}
func ensureAICacheLoaded() {
	aiTargetCacheOnce.Do(func() {
		_ = os.Remove(legacyAICachePath)
		aiTargetCacheMu.RLock()
		path := aiTargetCachePath
		aiTargetCacheMu.RUnlock()
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			return
		}
		var list []persistedAICacheEntry
		if json.Unmarshal(data, &list) != nil {
			return
		}
		aiTargetCacheMu.Lock()
		defer aiTargetCacheMu.Unlock()
		for _, item := range list {
			if k := normalizeTargetKey(item.Target); k != "" && item.Review != nil && item.Review.Source != "" && item.Review.Source != "builtin_expert" {
				aiTargetCache[k] = item
			}
		}
	})
}
func LookupCachedAIReview(target string) *AIReviewResult {
	ensureAICacheLoaded()
	k := normalizeTargetKey(target)
	if k == "" {
		return nil
	}
	aiTargetCacheMu.RLock()
	entry, ok := aiTargetCache[k]
	aiTargetCacheMu.RUnlock()
	if !ok || entry.Review == nil {
		return nil
	}
	cp := *entry.Review
	return &cp
}
func StoreCachedAIReviews(entries map[string]*AIReviewResult) {
	if len(entries) == 0 {
		return
	}
	ensureAICacheLoaded()
	now, changed := time.Now().Unix(), false
	aiTargetCacheMu.Lock()
	for target, rev := range entries {
		k := normalizeTargetKey(target)
		if k == "" || rev == nil || rev.Source == "" || rev.Source == "builtin_expert" {
			continue
		}
		cp := *rev
		aiTargetCache[k], changed = persistedAICacheEntry{Target: k, Review: &cp, UpdatedAt: now}, true
	}
	if !changed {
		aiTargetCacheMu.Unlock()
		return
	}
	list := make([]persistedAICacheEntry, 0, len(aiTargetCache))
	for _, v := range aiTargetCache {
		list = append(list, v)
	}
	if len(list) > maxCachedAITargets {
		slices.SortFunc(list, func(a, b persistedAICacheEntry) int {
			return cmp.Compare(b.UpdatedAt, a.UpdatedAt)
		})
		list, aiTargetCache = list[:maxCachedAITargets], make(map[string]persistedAICacheEntry, maxCachedAITargets)
		for _, item := range list {
			aiTargetCache[item.Target] = item
		}
	}
	path := aiTargetCachePath
	aiTargetCacheMu.Unlock()
	if data, err := json.Marshal(list); err == nil {
		_ = fsx.WriteAtomic0600(path, data)
	}
}

type Advisor struct {
	cfg        config.AuditAIConfig
	httpClient *http.Client
}

func NewAdvisor(cfg config.AuditAIConfig) *Advisor {
	cfg.Endpoint = cmp.Or(strings.TrimSpace(cfg.Endpoint), strings.TrimSpace(os.Getenv("SINGCTL_AUDIT_AI_ENDPOINT")))
	cfg.APIKey = cmp.Or(strings.TrimSpace(cfg.APIKey), strings.TrimSpace(os.Getenv("SINGCTL_AUDIT_AI_KEY")), strings.TrimSpace(os.Getenv("MAGPIE_GATEWAY_KEY")))
	cfg.Model = cmp.Or(strings.TrimSpace(cfg.Model), strings.TrimSpace(os.Getenv("SINGCTL_AUDIT_AI_MODEL")), "antigravity/gemini-3.8-flash")
	if cfg.Endpoint != "" {
		cfg.Enabled = true
	}
	return &Advisor{
		cfg: cfg, httpClient: &http.Client{Timeout: 35 * time.Second}}
}
func (a *Advisor) IsRemoteLLMConfigured() bool {
	return a != nil && a.cfg.Enabled && a.cfg.Endpoint != ""
}
func (a *Advisor) callFirstReachableEndpoint(ctx context.Context, callerIP string, timeout time.Duration, tryFn func(llmCtx context.Context, ep string) bool) {
	llmCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	for _, ep := range a.candidateEndpoints(strings.TrimSpace(callerIP)) {
		if probeEndpointReachable(ep, 600*time.Millisecond) && tryFn(llmCtx, ep) {
			return
		}
	}
}
func (a *Advisor) resolveRemoteReviews(ctx context.Context, flows []FlowRecord, indices []int, callerIP string, skipCache bool, onHit func(idx int, rev *AIReviewResult, cached bool)) {
	var uncached []int
	for _, idx := range indices {
		if sc := shortCircuitTrustedReview(&flows[idx]); sc != nil {
			onHit(idx, sc, false)
			continue
		}
		if !skipCache {
			if cached := LookupCachedAIReview(flows[idx].Target); cached != nil {
				onHit(idx, cached, true)
				continue
			}
		}
		uncached = append(uncached, idx)
	}
	if len(uncached) == 0 {
		return
	}
	a.callFirstReachableEndpoint(ctx, callerIP, 35*time.Second, func(llmCtx context.Context, ep string) bool {
		results, err := a.queryRemoteLLM(llmCtx, ep, flows, uncached)
		if err != nil || len(results) == 0 {
			return false
		}
		toCache := make(map[string]*AIReviewResult, len(results))
		for _, idx := range uncached {
			if rev, ok := results[flows[idx].Key]; ok && rev != nil {
				onHit(idx, rev, true)
				toCache[flows[idx].Target] = rev
			}
		}
		StoreCachedAIReviews(toCache)
		return true
	})
}
func (a *Advisor) ReviewSuspiciousFlows(ctx context.Context, flows []FlowRecord, callerIPs ...string) {
	if len(flows) == 0 {
		return
	}
	var primary, secondary []int
	for i := range flows {
		if flows[i].RiskScore >= 35 || flows[i].Threat != ThreatNormal {
			primary = append(primary, i)
			if len(primary) >= 8 {
				break
			}
		} else if flows[i].State != EnforcementWhitelisted && (flows[i].RiskScore >= 8 || flows[i].UploadBytes >= 16384) && len(secondary) < 8 {
			secondary = append(secondary, i)
		}
	}
	candidatesIdx := append(primary, secondary[:min(len(secondary), 8-len(primary))]...)
	if len(candidatesIdx) == 0 {
		return
	}
	callerIP := ""
	if len(callerIPs) > 0 {
		callerIP = callerIPs[0]
	}
	a.resolveRemoteReviews(ctx, flows, candidatesIdx, callerIP, false, func(idx int, rev *AIReviewResult, _ bool) { flows[idx].AIReview = rev })
	for _, idx := range candidatesIdx {
		if flows[idx].AIReview == nil {
			flows[idx].AIReview = evaluateBuiltinExpert(&flows[idx])
		}
	}
}
func (a *Advisor) ReviewFlowBatch(ctx context.Context, flows []FlowRecord, callerIP string, forceRefresh ...bool) (map[string]*AIReviewResult, bool) {
	out := make(map[string]*AIReviewResult, len(flows))
	if len(flows) == 0 {
		return out, false
	}
	if len(flows) > 12 {
		flows = flows[:12]
	}
	indices := make([]int, len(flows))
	for i := range flows {
		flows[i].Key = cmp.Or(flows[i].Key, fmt.Sprintf("%s|%s|%s", flows[i].DeviceIP, flows[i].Target, flows[i].Network))
		indices[i] = i
	}
	usedRemote, force := false, len(forceRefresh) > 0 && forceRefresh[0]
	a.resolveRemoteReviews(ctx, flows, indices, callerIP, force, func(idx int, rev *AIReviewResult, remote bool) {
		out[flows[idx].Key], usedRemote = rev, usedRemote || remote
	})
	for i := range flows {
		if out[flows[i].Key] == nil {
			out[flows[i].Key] = evaluateBuiltinExpert(&flows[i])
		}
	}
	return out, usedRemote
}
func expertResult(cat string, v AIVerdict, impact, rec string) *AIReviewResult {
	return &AIReviewResult{Source: "builtin_expert", Category: cat, Verdict: v, VerdictText: v.Label(), Impact: impact, Recommend: rec}
}
func shortCircuitTrustedReview(f *FlowRecord) *AIReviewResult {
	if f != nil && (f.State == EnforcementWhitelisted || IsProtectedBootstrapDomain(f.Target)) {
		return expertResult("核心网络协议 / 可信基础服务", AIDoNotBlock, "属于正常的底层加密握手或可信基础服务，拉黑会导致网页无法访问或隐私保护降级", "keep")
	}
	return nil
}

var expertUDPPorts = map[int][2]string{
	8053:  {"智能家居/米家 MiIO 设备直连心跳", "常见于小米/米家智能网关或插座加密控制保活，误封可能导致智能家居离线"},
	32100: {"TUTK / 智能摄像机 P2P 视频穿透", "常见于家用智能摄像头实时预览 P2P 通道，误封可能导致手机无法看监控画面"},
	3478:  {"STUN/TURN 语音视频通话中继", "常见于微信/会议等音视频通话 NAT 穿透，误封可能影响语音视频通话接通"},
}

func evaluateBuiltinExpert(f *FlowRecord) *AIReviewResult {
	if sc := shortCircuitTrustedReview(f); sc != nil {
		return sc
	}
	if f.PCDNKind == "swarm" {
		return expertResult("PCDN/P2P 跨网段裸 IP 蜂群偷跑上传", AISafeToBlock, "单设备向多运营商网段高频散点上行，开启「内置防 PCDN」或按设备限流可制止带宽盗用", "block_device")
	}
	if matched, _ := matchPCDNDomain(f.Target); matched {
		if f.PCDNKind == "download" || (f.UploadRatio < 0.8 && f.UploadBytes < 256*1024) {
			return expertResult("商业 PCDN 下行拉流节点", AISafeToBlock, "拉黑后播放器自动回落官方正规 CDN，通常可减少跨网卡顿并防止后续被调度上传", "block_global")
		}
		return expertResult("商业 PCDN 边缘计算 / 偷跑上传节点", AISafeToBlock, "拉黑后仅阻断后台共享上传带宽，不影响正常视频点播与网页浏览", "block_global")
	}
	lower := strings.ToLower(f.Target)
	if slices.ContainsFunc(privacyTrackerKeywords, func(kw string) bool {
		return strings.Contains(lower, kw)
	}) {
		return expertResult("设备行为遥测 / 埋点日志与广告回传服务", AISafeToBlock, "拉黑后可阻止后台隐私数据回传，对系统及 App 核心功能无负面影响", "block_global")
	}
	isUDP := strings.EqualFold(f.Network, "udp")
	if f.IsDirectIP && isUDP && f.UploadBytes < 20*1024*1024 {
		if meta, ok := expertUDPPorts[f.DestPort]; ok {
			return expertResult(meta[0], AICaution, meta[1], "keep")
		}
		if isKnownGameUDPPort(f.DestPort) {
			return expertResult("手游联机 / 游戏加速直连 UDP 节点", AICaution, "常见于王者荣耀国际服等手游实时对战加速通信，若确为游戏流量请勿拉黑", "keep")
		}
	}
	if f.IsDirectIP && f.UploadRatio >= 2.0 {
		if isUDP && f.DestPort > 1024 {
			return expertResult("无域名 UDP 裸 IP 高上行传输 (疑似 PCDN/BT 偷跑)", AISafeToBlock, "若当前未在进行语音通话或 PT 做种，可安全拉黑该 IP 或按设备隔离", "block_device")
		}
		return expertResult("绕过 DNS 解析的直连 IP 持续上传", AICaution, "建议优先按源设备 IP 拉黑，防止误伤同 IP 下的正常 CDN 节点", "block_device")
	}
	if f.DomainEntropy >= 3.65 || (f.IntervalCV > 0 && f.IntervalCV < 0.25 && f.ConnCount >= 10) {
		return expertResult("自动化周期信标 / 随机子域名回传接口", AISafeToBlock, "具有典型机器定时器与高熵子域名特征，拉黑通常不影响前台正常交互", "block_global")
	}
	if f.RiskScore >= 60 {
		return expertResult("非对称高上传业务域名", AICaution, "若确认该设备当前未在主动上传文件/视频，建议先针对该设备单独拉黑观察", "block_device")
	}
	return expertResult("常规网络通信服务", AIDoNotBlock, "未见明显恶意偷跑特征，强行拉黑可能影响正常联网服务", "keep")
}

type sanitizedFlowDigest struct {
	ID            string  `json:"id"`
	DeviceRole    string  `json:"device_role"`
	Target        string  `json:"target"`
	IsDirectIP    bool    `json:"is_direct_ip"`
	Network       string  `json:"network"`
	DestPort      int     `json:"dest_port"`
	UploadMB      float64 `json:"upload_mb"`
	DownloadMB    float64 `json:"download_mb"`
	UploadRatio   float64 `json:"upload_ratio"`
	ConnCount     int     `json:"conn_count"`
	IntervalCV    float64 `json:"interval_cv"`
	DomainEntropy float64 `json:"domain_entropy"`
	SecurityScore int     `json:"security_score"`
	PrivacyScore  int     `json:"privacy_score"`
	RiskScore     int     `json:"risk_score"`
}

func (a *Advisor) candidateEndpoints(callerIP string) []string {
	var list []string
	add := func(raw string) {
		if raw = strings.TrimRight(strings.TrimSpace(raw), "/"); raw != "" {
			ep := raw + "/v1/chat/completions"
			if strings.HasSuffix(raw, "/chat/completions") {
				ep = raw
			} else if strings.HasSuffix(raw, "/v1") {
				ep = raw + "/chat/completions"
			}
			if !slices.Contains(list, ep) {
				list = append(list, ep)
			}
		}
	}
	if a != nil && a.cfg.Endpoint != "" {
		add(a.cfg.Endpoint)
	}
	add(defaultMagpieLoopbackEndpoint)
	if ip := net.ParseIP(callerIP); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
		add("http://" + net.JoinHostPort(ip.String(), "3425") + "/v1/chat/completions")
	}
	return list
}
func candidateModelListURLs(rawBase, callerIP string) []string {
	var urls []string
	addURL := func(u string) {
		if u != "" && !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	if trimmed := strings.TrimRight(strings.TrimSpace(rawBase), "/"); trimmed != "" {
		trimmed = strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(trimmed, "/chat/completions"), "/models"), "/")
		if strings.HasSuffix(trimmed, "/v1") || strings.Contains(trimmed, "/v1beta") || strings.Contains(trimmed, "/api/v") {
			addURL(trimmed + "/models")
		} else {
			addURL(trimmed + "/v1/models")
			addURL(trimmed + "/models")
		}
		return urls
	}
	addURL("http://127.0.0.1:3425/v1/models")
	if ip := net.ParseIP(strings.TrimSpace(callerIP)); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
		addURL("http://" + net.JoinHostPort(ip.String(), "3425") + "/v1/models")
	}
	return urls
}
func doAdvisorJSON(ctx context.Context, client *http.Client, method, targetURL, apiKey string, payload any) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		raw, _ := json.Marshal(payload)
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(http.MaxBytesReader(nil, resp.Body, 2<<20))
	return resp.StatusCode, data, err
}
func (a *Advisor) FetchAvailableModels(ctx context.Context, callerIP string) ([]string, string, error) {
	var rawBase, apiKey string
	if a != nil {
		rawBase, apiKey = strings.TrimSpace(a.cfg.Endpoint), strings.TrimSpace(a.cfg.APIKey)
	}
	candidates := candidateModelListURLs(rawBase, callerIP)
	if len(candidates) == 0 {
		return nil, "", fmt.Errorf("未配置网关地址")
	}
	client, lastErr := &http.Client{Timeout: 5 * time.Second}, error(nil)
	for _, targetURL := range candidates {
		if parsed, err := url.Parse(targetURL); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			lastErr = fmt.Errorf("网关地址格式不合法: %s", targetURL)
			continue
		}
		if rawBase == "" && !probeEndpointReachable(targetURL, 600*time.Millisecond) {
			lastErr = fmt.Errorf("未检测到在线 :3425 AI 网关")
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
		code, data, doErr := doAdvisorJSON(reqCtx, client, http.MethodGet, targetURL, apiKey, nil)
		cancel()
		if doErr != nil {
			lastErr = doErr
			continue
		}
		if code < 200 || code >= 300 {
			lastErr = fmt.Errorf("网关返回 HTTP %d", code)
			continue
		}
		if models := parseModelListPayload(data); len(models) > 0 {
			return models, targetURL, nil
		}
		lastErr = fmt.Errorf("网关未返回可用模型列表")
	}
	return nil, "", cmp.Or(lastErr, fmt.Errorf("无法连接 AI 网关拉取模型"))
}
func parseModelListPayload(raw []byte) []string {
	var parsed struct {
		FirstID string            `json:"first_id"`
		Data    []json.RawMessage `json:"data"`
		Models  []json.RawMessage `json:"models"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	items := parsed.Data
	if len(items) == 0 {
		items = parsed.Models
	}
	seen, out := make(map[string]struct{}, len(items)+1), make([]string, 0, len(items)+1)
	addID := func(id string) {
		if clean := strings.TrimSpace(id); clean != "" {
			if _, ok := seen[clean]; !ok {
				seen[clean] = struct{}{}
				out = append(out, clean)
			}
		}
	}
	addID(parsed.FirstID)
	for _, rawItem := range items {
		var s string
		if json.Unmarshal(rawItem, &s) == nil && s != "" {
			addID(s)
			continue
		}
		var obj struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Model string `json:"model"`
		}
		if json.Unmarshal(rawItem, &obj) == nil {
			addID(cmp.Or(obj.ID, obj.Model, obj.Name))
		}
	}
	return out
}
func probeEndpointReachable(endpoint string, timeout time.Duration) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return false
	}
	hostPort := u.Host
	if !strings.Contains(hostPort, ":") {
		port := "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
		hostPort = net.JoinHostPort(hostPort, port)
	}
	conn, err := net.DialTimeout("tcp", hostPort, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
func (a *Advisor) callWithModelFallback(ctx context.Context, endpoint, sysPrompt, userPayload string) (string, string, error) {
	content, usedModel, err := a.callChatCompletions(ctx, endpoint, a.cfg.Model, sysPrompt, userPayload)
	if err != nil {
		if fm := a.discoverFirstModel(ctx, endpoint); fm != "" && fm != a.cfg.Model {
			content, usedModel, err = a.callChatCompletions(ctx, endpoint, fm, sysPrompt, userPayload)
		}
	}
	return content, usedModel, err
}
func (a *Advisor) queryRemoteLLM(ctx context.Context, endpoint string, flows []FlowRecord, indices []int) (map[string]*AIReviewResult, error) {
	digests := make([]sanitizedFlowDigest, 0, len(indices))
	for _, idx := range indices {
		f, maskedTarget := flows[idx], flows[idx].Target
		if f.IsDirectIP {
			if parts := strings.Split(f.Target, "."); len(parts) == 4 {
				maskedTarget = parts[0] + "." + parts[1] + "." + parts[2] + ".xxx"
			}
		}
		digests = append(digests, sanitizedFlowDigest{
			ID: f.Key, DeviceRole: cmp.Or(f.DeviceRole, "unknown"), Target: maskedTarget,
			IsDirectIP: f.IsDirectIP, Network: f.Network, DestPort: f.DestPort,
			UploadMB: float64(f.UploadBytes) / (1024.0 * 1024.0), DownloadMB: float64(f.DownloadBytes) / (1024.0 * 1024.0),
			UploadRatio: f.UploadRatio, ConnCount: f.ConnCount, IntervalCV: f.IntervalCV,
			DomainEntropy: f.DomainEntropy, SecurityScore: f.SecurityScore, PrivacyScore: f.PrivacyScore, RiskScore: f.RiskScore,
		})
	}
	payloadJSON, _ := json.Marshal(digests)
	sysPrompt := `你是一名资深的家庭网关网络安全审计专家。请分析以下已脱敏的局域网设备流量摘要，判断每个目标的真实用途并给出处置建议。
你必须严格遵守以下 verdict 判定铁律：
1. "safe_to_block"（可安全拉黑）：【仅限】明确属于「广告追踪、隐私遥测/埋点日志、商业 PCDN 偷跑、恶意远控/扫描」的不良连接，且拉黑后不影响设备与 App 核心功能。
2. "do_not_block"（建议放行）：凡属正常网络基础设施、TLS ECH 加密握手（如 cloudflare-ech.com）、公共 DNS/DoH、CDN 静态资源、系统更新、即时通讯或正常网页/业务通信，【即使拉黑后存在协议降级机制，也必须一律返回 "do_not_block"（recommend: "keep"）】！严禁将正当协议或正常网站标为 safe_to_block。
3. "caution"（谨慎拉黑）：疑似异常上传（如未知裸 IP 大流量上行），但可能与正常业务混用，建议按单设备观察。
严格只输出 JSON 数组，不要输出 Markdown 代码块以外的解释，格式为:
[{"id":"原样返回输入中的id", "category":"归属与用途简述(15字内)", "verdict":"safe_to_block|caution|do_not_block", "impact":"拉黑后的影响说明(25字内)", "recommend":"block_global|block_device|keep"}]`
	content, usedModel, err := a.callWithModelFallback(ctx, endpoint, sysPrompt, string(payloadJSON))
	if err != nil {
		return nil, err
	}
	var items []struct {
		ID        string `json:"id"`
		Category  string `json:"category"`
		Verdict   string `json:"verdict"`
		Impact    string `json:"impact"`
		Recommend string `json:"recommend"`
	}
	if start, end := strings.IndexByte(content, '['), strings.LastIndexByte(content, ']'); start >= 0 && end > start {
		content = content[start : end+1]
	}
	if err := json.Unmarshal([]byte(content), &items); err != nil {
		return nil, err
	}
	sourceLabel, out := "Magpie · "+shortModelLabel(usedModel), make(map[string]*AIReviewResult, len(items))
	for _, it := range items {
		v := AIVerdict(it.Verdict)
		if v != AISafeToBlock && v != AICaution && v != AIDoNotBlock {
			v = AICaution
		}
		out[it.ID] = &AIReviewResult{Source: sourceLabel, Category: it.Category, Verdict: v, VerdictText: v.Label(), Impact: it.Impact, Recommend: cmp.Or(it.Recommend, "block_global")}
	}
	return out, nil
}
func (a *Advisor) callChatCompletions(ctx context.Context, endpoint, model, sysPrompt, userPayload string) (string, string, error) {
	doPost := func(withLowReasoning bool) (int, []byte, error) {
		payload := map[string]any{"model": model, "temperature": 0.1, "messages": []map[string]string{{"role": "system", "content": sysPrompt}, {"role": "user", "content": userPayload}}}
		if withLowReasoning {
			payload["reasoning_effort"] = "low"
		}
		return doAdvisorJSON(ctx, a.httpClient, http.MethodPost, endpoint, a.cfg.APIKey, payload)
	}
	code, data, err := doPost(true)
	if err == nil && code == http.StatusBadRequest {
		code, data, err = doPost(false)
	}
	if err != nil {
		return "", model, err
	}
	if code != http.StatusOK {
		return "", model, fmt.Errorf("llm status %d", code)
	}
	var chatResp struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(data, &chatResp) != nil || len(chatResp.Choices) == 0 {
		return "", model, fmt.Errorf("decode llm response failed")
	}
	return chatResp.Choices[0].Message.Content, cmp.Or(chatResp.Model, model), nil
}
func (a *Advisor) discoverFirstModel(ctx context.Context, chatEndpoint string) string {
	code, data, err := doAdvisorJSON(ctx, a.httpClient, http.MethodGet, strings.TrimSuffix(chatEndpoint, "/chat/completions")+"/models", a.cfg.APIKey, nil)
	if err != nil || code != http.StatusOK {
		return ""
	}
	if models := parseModelListPayload(data); len(models) > 0 {
		return models[0]
	}
	return ""
}
func shortModelLabel(m string) string {
	if idx := strings.LastIndex(m, "/"); idx >= 0 && idx+1 < len(m) {
		return m[idx+1:]
	}
	return m
}
