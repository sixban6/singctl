// 文件职责：实现零外部重型依赖的纯 Go Bufferbloat 缓冲膨胀探测（空载/下载/上传并发国内直连 TCP SYN-ACK 延迟采样与国内镜像源饱和测速）及防误锁 CAKE 判定算法。
package sqm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultUploadURL     = "https://speed.cloudflare.com/__up"
	defaultPhaseDuration = 5 * time.Second
	streamChunkSize      = 64 * 1024
	probeUserAgent       = "singctl-sqm-probe/1.0"
	maxPlanBandwidthMbps = 10000
	tcpSampleTimeout     = 600 * time.Millisecond
)

var defaultProbeTargets = []string{
	"223.5.5.5:443",
	"119.29.29.29:443",
	"180.76.76.76:443",
}

type downloadSourceCandidate struct {
	Label string
	URL   string
}

var defaultDownloadSources = []downloadSourceCandidate{
	{Label: "阿里云镜像 (mirrors.aliyun.com)", URL: "https://mirrors.aliyun.com/ubuntu/ls-lR.gz"},
	{Label: "腾讯云镜像 (mirrors.cloud.tencent.com)", URL: "https://mirrors.cloud.tencent.com/ubuntu/ls-lR.gz"},
	{Label: "清华大学镜像 (mirrors.tuna.tsinghua.edu.cn)", URL: "https://mirrors.tuna.tsinghua.edu.cn/ubuntu/ls-lR.gz"},
	{Label: "Cloudflare Speed (兜底)", URL: "https://speed.cloudflare.com/__down?bytes=25000000"},
}

type ProbeOptions struct {
	WANInterface     string
	ProbeAddr        string
	DownloadURL      string
	UploadURL        string
	PhaseDuration    time.Duration
	Streams          int
	CPUCount         int
	PlanUploadMbps   int
	PlanDownloadMbps int
	HTTPClient       *http.Client
	DisableSysfsRead bool
	DialRTTFunc      func(ctx context.Context, addr string) (time.Duration, error)
}

type BufferbloatReport struct {
	WANInterface            string    `json:"wanInterface,omitempty"`
	ProbeValid              bool      `json:"probeValid"`
	ProbeTarget             string    `json:"probeTarget,omitempty"`
	DownloadSource          string    `json:"downloadSource,omitempty"`
	IdleRTTMs               float64   `json:"idleRttMs"`
	IdleLossPct             float64   `json:"idleLossPct"`
	DownloadRTTMs           float64   `json:"downloadRttMs"`
	DownloadDeltaMs         float64   `json:"downloadDeltaMs"`
	DownloadLossPct         float64   `json:"downloadLossPct"`
	DownloadMbps            float64   `json:"downloadMbps"`
	UploadRTTMs             float64   `json:"uploadRttMs"`
	UploadDeltaMs           float64   `json:"uploadDeltaMs"`
	UploadLossPct           float64   `json:"uploadLossPct"`
	UploadMbps              float64   `json:"uploadMbps"`
	Grade                   string    `json:"grade"`
	ShouldEnable            bool      `json:"shouldEnable"`
	RecommendedMode         string    `json:"recommendedMode"`
	RecommendedUploadKbps   int       `json:"recommendedUploadKbps"`
	RecommendedDownloadKbps int       `json:"recommendedDownloadKbps"`
	Reason                  string    `json:"reason"`
	CheckedAt               time.Time `json:"checkedAt"`
}

func calcShapedKbps(measuredMbps float64, planMbps, minKbps, roundStep int) int {
	baseMbps := measuredMbps
	if planMbps > 0 {
		baseMbps = float64(min(planMbps, maxPlanBandwidthMbps))
	}
	if baseMbps <= 0 {
		return 0
	}
	raw := max(int(baseMbps*1000*0.88), minKbps)
	rounded := ((raw + roundStep/2) / roundStep) * roundStep
	return min(rounded, 10_000_000)
}

// EvaluateBufferbloat 根据空载与上下行满载时的延迟膨胀、丢包率及宿主机 CPU 核数给出自动建议（向后兼容入口）。
func EvaluateBufferbloat(rep BufferbloatReport, cpuCores int) BufferbloatReport {
	return EvaluateBufferbloatWithPlan(rep, cpuCores, 0, 0)
}

// EvaluateBufferbloatWithPlan 在 EvaluateBufferbloat 基础上结合用户可选的签约宽带带宽与防采样失真/千兆防误锁护栏输出安全建议。
func EvaluateBufferbloatWithPlan(rep BufferbloatReport, cpuCores, planUploadMbps, planDownloadMbps int) BufferbloatReport {
	if cpuCores <= 0 {
		cpuCores = runtime.NumCPU()
	}

	// Corrupted sampling guard: extreme loss with virtually zero latency delta indicates probe rate-limiting or hijack, not real bufferbloat.
	invalidSample := rep.IdleLossPct >= 30 ||
		(rep.DownloadLossPct >= 40 && rep.DownloadDeltaMs < 15) ||
		(rep.UploadLossPct >= 40 && rep.UploadDeltaMs < 15)
	if invalidSample {
		rep.ProbeValid = false
		rep.Grade = "N/A"
		rep.ShouldEnable = false
		rep.RecommendedMode = "invalid_probe"
		rep.RecommendedUploadKbps = 0
		rep.RecommendedDownloadKbps = 0
		rep.Reason = fmt.Sprintf("本次探针采样异常（空载丢包 %.1f%%，下行 +%0.1fms/%.1f%% 丢包，上行 +%0.1fms/%.1f%% 丢包），疑似探针节点限速或中间链路干扰而非真实队列拥堵，已中止限速建议以防误锁宽带；请稍后重试或填写签约带宽后再测。",
			rep.IdleLossPct, rep.DownloadDeltaMs, rep.DownloadLossPct, rep.UploadDeltaMs, rep.UploadLossPct)
		return rep
	}

	rep.ProbeValid = true
	maxDelta := max(rep.UploadDeltaMs, rep.DownloadDeltaMs)
	maxLoss := max(rep.UploadLossPct, rep.DownloadLossPct)

	switch {
	case maxDelta < 10 && maxLoss < 1:
		rep.Grade = "A+"
	case maxDelta < 25 && maxLoss < 2:
		rep.Grade = "A"
	case maxDelta < 60 && maxLoss < 5:
		rep.Grade = "B"
	case maxDelta < 120 && maxLoss < 12:
		rep.Grade = "C"
	case maxDelta < 250 && maxLoss < 25:
		rep.Grade = "D"
	default:
		rep.Grade = "F"
	}

	// Require genuine latency bloat; never trigger solely on +0.0ms delta.
	uploadIssue := rep.UploadDeltaMs >= 25 || (rep.UploadDeltaMs >= 15 && rep.UploadLossPct >= 3)
	downloadIssue := rep.DownloadDeltaMs >= 45 || (rep.DownloadDeltaMs >= 25 && rep.DownloadLossPct >= 5)

	if !uploadIssue && !downloadIssue {
		rep.ShouldEnable = false
		rep.RecommendedMode = "not_needed"
		rep.RecommendedUploadKbps = 0
		rep.RecommendedDownloadKbps = 0
		rep.Reason = fmt.Sprintf("链路质量优秀（评级 %s，满载延迟增幅仅 +%.1fms，丢包 %.1f%%），日常无需额外开启 CAKE 流控。", rep.Grade, maxDelta, maxLoss)
		return rep
	}

	const downloadProtectHint = "为防止测速源或代理链路偏低导致误锁家庭高带宽下载，建议下行保持 0（不限速）；如确需下行整形，请填入真实宽带签约下行带宽后再测或手动填写。"
	protectDownload := planDownloadMbps <= 0 && (cpuCores <= 4 || rep.DownloadMbps < 250)

	upKbps := calcShapedKbps(rep.UploadMbps, planUploadMbps, 5000, 500)
	if upKbps == 0 && uploadIssue {
		upKbps = 5000
	}

	switch {
	case uploadIssue && downloadIssue:
		rep.ShouldEnable = true
		rep.RecommendedUploadKbps = upKbps
		if !protectDownload && (planDownloadMbps > 0 || rep.DownloadMbps > 0) {
			downKbps := calcShapedKbps(rep.DownloadMbps, planDownloadMbps, 10000, 1000)
			rep.RecommendedDownloadKbps = downKbps
			rep.RecommendedMode = "bidirectional"
			rep.Reason = fmt.Sprintf("检测到双向缓冲拥堵（上行 +%0.1fms/%.1f%% 丢包，下行 +%0.1fms/%.1f%% 丢包），建议开启双向 CAKE（上行 %d Mbps / 下行 %d Mbps）。",
				rep.UploadDeltaMs, rep.UploadLossPct, rep.DownloadDeltaMs, rep.DownloadLossPct, upKbps/1000, downKbps/1000)
			return rep
		}
		rep.RecommendedMode = "upload_only"
		rep.RecommendedDownloadKbps = 0
		rep.Reason = fmt.Sprintf("检测到双向缓冲拥堵（上行 +%0.1fms/%.1f%% 丢包，下行 +%0.1fms/%.1f%% 丢包），建议优先开启「仅上行 CAKE（%d Mbps）」。%s",
			rep.UploadDeltaMs, rep.UploadLossPct, rep.DownloadDeltaMs, rep.DownloadLossPct, upKbps/1000, downloadProtectHint)
		return rep

	case uploadIssue:
		rep.ShouldEnable = true
		rep.RecommendedMode = "upload_only"
		rep.RecommendedUploadKbps = upKbps
		rep.RecommendedDownloadKbps = 0
		rep.Reason = fmt.Sprintf("检测到上行缓冲拥堵（延迟 +%0.1fms，丢包 %.1f%%），强烈建议开启「仅上行 CAKE（%d Mbps）」，下行保持 0（不限速）以保留满速下载。",
			rep.UploadDeltaMs, rep.UploadLossPct, upKbps/1000)
		return rep

	default: // !uploadIssue && downloadIssue
		if !protectDownload && (planDownloadMbps > 0 || rep.DownloadMbps > 0) {
			downKbps := calcShapedKbps(rep.DownloadMbps, planDownloadMbps, 10000, 1000)
			rep.ShouldEnable = true
			rep.RecommendedMode = "bidirectional"
			rep.RecommendedUploadKbps = 0
			if planUploadMbps > 0 {
				rep.RecommendedUploadKbps = upKbps
			}
			rep.RecommendedDownloadKbps = downKbps
			rep.Reason = fmt.Sprintf("检测到下行缓冲拥堵（下行 +%0.1fms/%.1f%% 丢包，上行表现正常），建议开启下行 CAKE 整形（下行 %d Mbps）。",
				rep.DownloadDeltaMs, rep.DownloadLossPct, downKbps/1000)
			return rep
		}
		rep.ShouldEnable = false
		rep.RecommendedMode = "not_needed"
		rep.RecommendedUploadKbps = 0
		rep.RecommendedDownloadKbps = 0
		rep.Reason = fmt.Sprintf("检测到下行延迟波动（下行 +%0.1fms/%.1f%% 丢包，上行表现正常）。%s",
			rep.DownloadDeltaMs, rep.DownloadLossPct, downloadProtectHint)
		return rep
	}
}

// ProbeBufferbloat 执行空载 → 下行压测 → 上行压测三阶段 TCP SYN-ACK RTT 采样并输出自动判定结果。
func ProbeBufferbloat(ctx context.Context, opts ProbeOptions) (BufferbloatReport, error) {
	ctx = cmp.Or(ctx, context.Background())
	dur := opts.PhaseDuration
	if dur <= 0 {
		dur = defaultPhaseDuration
	}
	streams := clampInt(opts.Streams, 1, 8, 4)
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: dur + 10*time.Second,
			Transport: &http.Transport{
				DisableCompression:  true,
				MaxIdleConnsPerHost: streams + 2,
			},
		}
	}
	dialRTT := opts.DialRTTFunc
	if dialRTT == nil {
		dialRTT = tcpDialRTT
	}

	// Phase 1: Select reachable domestic direct TCP 443 RTT probe & sample idle baseline.
	probeAddr, err := selectProbeTarget(ctx, opts.ProbeAddr, dialRTT)
	if err != nil {
		return BufferbloatReport{}, err
	}
	idleDur := min(dur, 2*time.Second)
	idleRTT, idleLoss, err := sampleTCPRTT(ctx, probeAddr, idleDur, 150*time.Millisecond, dialRTT)
	if err != nil {
		return BufferbloatReport{}, fmt.Errorf("空载探测失败 (%s): %w", probeAddr, err)
	}

	// Select fast domestic direct download mirror (falls back cleanly to Cloudflare).
	dlSrc := selectDownloadSource(ctx, client, opts.DownloadURL)
	ulURL := cmp.Or(strings.TrimSpace(opts.UploadURL), defaultUploadURL)

	// Phase 2: Download saturation + concurrent TCP SYN-ACK RTT probe.
	dlRTT, dlLoss, dlMbps := runLoadPhase(ctx, false, dlSrc.URL, probeAddr, dur, streams, opts.WANInterface, opts.DisableSysfsRead, client, dialRTT)

	// Brief settle gap so residual queues drain before upload phase.
	select {
	case <-ctx.Done():
		return BufferbloatReport{}, ctx.Err()
	case <-time.After(min(dur/3, 600*time.Millisecond)):
	}

	// Phase 3: Upload saturation + concurrent TCP SYN-ACK RTT probe.
	ulRTT, ulLoss, ulMbps := runLoadPhase(ctx, true, ulURL, probeAddr, dur, streams, opts.WANInterface, opts.DisableSysfsRead, client, dialRTT)

	rep := BufferbloatReport{
		WANInterface:    opts.WANInterface,
		ProbeTarget:     probeAddr,
		DownloadSource:  dlSrc.Label,
		IdleRTTMs:       round1(idleRTT),
		IdleLossPct:     round1(idleLoss),
		DownloadRTTMs:   round1(dlRTT),
		DownloadDeltaMs: round1(max(dlRTT-idleRTT, 0)),
		DownloadLossPct: round1(dlLoss),
		DownloadMbps:    round1(dlMbps),
		UploadRTTMs:     round1(ulRTT),
		UploadDeltaMs:   round1(max(ulRTT-idleRTT, 0)),
		UploadLossPct:   round1(ulLoss),
		UploadMbps:      round1(ulMbps),
		CheckedAt:       time.Now().UTC(),
	}
	return EvaluateBufferbloatWithPlan(rep, opts.CPUCount, opts.PlanUploadMbps, opts.PlanDownloadMbps), nil
}

func selectProbeTarget(ctx context.Context, explicit string, dialRTT func(context.Context, string) (time.Duration, error)) (string, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed, nil
	}
	for _, target := range defaultProbeTargets {
		pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		_, err := dialRTT(pCtx, target)
		cancel()
		if err == nil {
			return target, nil
		}
	}
	return "", fmt.Errorf("无法连接国内直连 TCP 延迟探针节点 (%s)", strings.Join(defaultProbeTargets, ", "))
}

func selectDownloadSource(ctx context.Context, client *http.Client, explicitURL string) downloadSourceCandidate {
	if trimmed := strings.TrimSpace(explicitURL); trimmed != "" {
		return downloadSourceCandidate{Label: "custom", URL: trimmed}
	}
	for _, cand := range defaultDownloadSources {
		if probeDownloadCandidate(ctx, client, cand.URL) {
			return cand
		}
	}
	return defaultDownloadSources[len(defaultDownloadSources)-1]
}

func probeDownloadCandidate(ctx context.Context, client *http.Client, rawURL string) bool {
	pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Range", "bytes=0-65535")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return false
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return n >= 1024
}

func runLoadPhase(ctx context.Context, isUpload bool, targetURL, probeAddr string, dur time.Duration, streams int, wanIface string, disableSysfs bool, client *http.Client, dialRTT func(context.Context, string) (time.Duration, error)) (avgRTTMs, lossPct, mbps float64) {
	phaseCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	var httpBytes atomic.Int64
	rx0, tx0 := readIfaceBytes(wanIface, disableSysfs)
	start := time.Now()

	var wg sync.WaitGroup
	for range streams {
		wg.Go(func() {
			for phaseCtx.Err() == nil {
				var n int64
				if isUpload {
					n = doUploadStream(phaseCtx, client, targetURL)
				} else {
					n = doDownloadStream(phaseCtx, client, targetURL)
				}
				if n > 0 {
					httpBytes.Add(n)
				} else {
					select {
					case <-phaseCtx.Done():
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			}
		})
	}

	// Warm up briefly so TCP streams reach congestion/policer before RTT sampling.
	warm := min(dur/4, 700*time.Millisecond)
	select {
	case <-phaseCtx.Done():
	case <-time.After(warm):
	}
	sampleDur := max(dur-warm, 150*time.Millisecond)
	avgRTTMs, lossPct, _ = sampleTCPRTT(ctx, probeAddr, sampleDur, 150*time.Millisecond, dialRTT)

	cancel()
	wg.Wait()
	elapsed := max(time.Since(start).Seconds(), 0.05)

	totalBytes := httpBytes.Load()
	rx1, tx1 := readIfaceBytes(wanIface, disableSysfs)
	if !disableSysfs {
		if isUpload && tx1 > tx0 && int64(tx1-tx0) > totalBytes {
			totalBytes = int64(tx1 - tx0)
		} else if !isUpload && rx1 > rx0 && int64(rx1-rx0) > totalBytes {
			totalBytes = int64(rx1 - rx0)
		}
	}
	mbps = (float64(totalBytes) * 8.0) / (elapsed * 1_000_000.0)
	return avgRTTMs, lossPct, mbps
}

func doDownloadStream(ctx context.Context, client *http.Client, dlURL string) int64 {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", probeUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0
	}
	buf := make([]byte, streamChunkSize)
	n, _ := io.CopyBuffer(io.Discard, resp.Body, buf)
	return n
}

func doUploadStream(ctx context.Context, client *http.Client, ulURL string) int64 {
	chunk := make([]byte, streamChunkSize)
	const maxPerReq = 8 * 1024 * 1024
	var sent atomic.Int64
	body := &ctxPatternReader{ctx: ctx, chunk: chunk, remaining: maxPerReq, counter: &sent}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ulURL, body)
	if err != nil {
		return 0
	}
	req.ContentLength = maxPerReq
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := client.Do(req)
	if resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
	return sent.Load()
}

type ctxPatternReader struct {
	ctx       context.Context
	chunk     []byte
	remaining int64
	counter   *atomic.Int64
}

func (r *ctxPatternReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, io.EOF
	}
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(r.chunk))
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	clear(r.chunk[:n])
	copy(p, r.chunk[:n])
	r.remaining -= int64(n)
	r.counter.Add(int64(n))
	return n, nil
}

func tcpDialRTT(ctx context.Context, addr string) (time.Duration, error) {
	dialer := net.Dialer{Timeout: tcpSampleTimeout}
	t0 := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(t0)
	_ = conn.Close()
	return rtt, nil
}

func sampleTCPRTT(ctx context.Context, addr string, duration, interval time.Duration, dialRTT func(context.Context, string) (time.Duration, error)) (avgMs, lossPct float64, err error) {
	if interval <= 0 {
		interval = 150 * time.Millisecond
	}
	deadline := time.Now().Add(duration)
	var rtts []float64
	sent, lost := 0, 0

	for time.Now().Before(deadline) || sent < 4 {
		if ctx.Err() != nil {
			break
		}
		sent++
		t0 := time.Now()
		sCtx, sCancel := context.WithTimeout(ctx, tcpSampleTimeout)
		rtt, dErr := dialRTT(sCtx, addr)
		sCancel()
		if dErr != nil {
			lost++
		} else {
			rtts = append(rtts, float64(rtt.Microseconds())/1000.0)
		}
		if time.Now().After(deadline) && sent >= 4 {
			break
		}
		wait := interval - time.Since(t0)
		if wait > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
	if sent == 0 {
		return 0, 100, errors.New("no TCP RTT probe samples sent")
	}
	lossPct = (float64(lost) * 100.0) / float64(sent)
	if len(rtts) == 0 {
		return 0, lossPct, errors.New("all TCP RTT probe samples timed out")
	}
	slices.Sort(rtts)
	sum := 0.0
	for _, v := range rtts {
		sum += v
	}
	avgMs = sum / float64(len(rtts))
	return avgMs, lossPct, nil
}

func readIfaceBytes(iface string, disabled bool) (rx, tx uint64) {
	if disabled || strings.TrimSpace(iface) == "" {
		return 0, 0
	}
	base := filepath.Join("/sys/class/net", filepath.Base(strings.TrimSpace(iface)), "statistics")
	readNum := func(file string) uint64 {
		raw, err := os.ReadFile(filepath.Join(base, file))
		if err != nil {
			return 0
		}
		v, _ := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		return v
	}
	return readNum("rx_bytes"), readNum("tx_bytes")
}

func clampInt(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	return min(hi, max(lo, v))
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
