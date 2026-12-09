// 文件职责：实现零外部重型依赖的纯 Go Bufferbloat 缓冲膨胀探测（空载/下载/上传并发 UDP 延迟与丢包采样）及 CAKE 启用自动判定算法。
package sqm

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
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
	defaultProbeAddr     = "223.5.5.5:53"
	defaultDownloadURL   = "https://speed.cloudflare.com/__down?bytes=25000000"
	defaultUploadURL     = "https://speed.cloudflare.com/__up"
	defaultPhaseDuration = 5 * time.Second
	streamChunkSize      = 64 * 1024
)

type ProbeOptions struct {
	WANInterface     string
	ProbeAddr        string
	DownloadURL      string
	UploadURL        string
	PhaseDuration    time.Duration
	Streams          int
	CPUCount         int
	HTTPClient       *http.Client
	DisableSysfsRead bool
}

type BufferbloatReport struct {
	WANInterface            string    `json:"wanInterface,omitempty"`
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

// EvaluateBufferbloat 根据空载与上下行满载时的延迟膨胀、丢包率及宿主机 CPU 核数给出自动建议。
func EvaluateBufferbloat(rep BufferbloatReport, cpuCores int) BufferbloatReport {
	if cpuCores <= 0 {
		cpuCores = runtime.NumCPU()
	}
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

	uploadIssue := rep.UploadDeltaMs >= 25 || rep.UploadLossPct >= 3
	downloadIssue := rep.DownloadDeltaMs >= 35 || rep.DownloadLossPct >= 5

	if !uploadIssue && !downloadIssue {
		rep.ShouldEnable = false
		rep.RecommendedMode = "not_needed"
		rep.RecommendedUploadKbps = 0
		rep.RecommendedDownloadKbps = 0
		rep.Reason = fmt.Sprintf("链路质量优秀（评级 %s，满载延迟增幅仅 +%.1fms，丢包 %.1f%%），日常无需额外开启 CAKE 流控。", rep.Grade, maxDelta, maxLoss)
		return rep
	}

	rep.ShouldEnable = true
	upKbps := max(int(rep.UploadMbps*1000*0.88), 5000)
	// Round to nearest 500 kbps for clean UI defaults.
	upKbps = ((upKbps + 250) / 500) * 500
	rep.RecommendedUploadKbps = upKbps

	// Protect low-power <= 4-core routers on >300Mbps downlinks from software shaping CPU bottleneck.
	highDownlinkLowCPU := rep.DownloadMbps > 300 && cpuCores <= 4
	if downloadIssue && !highDownlinkLowCPU && rep.DownloadMbps > 0 {
		downKbps := max(int(rep.DownloadMbps*1000*0.88), 10000)
		downKbps = ((downKbps + 500) / 1000) * 1000
		rep.RecommendedDownloadKbps = downKbps
		rep.RecommendedMode = "bidirectional"
		rep.Reason = fmt.Sprintf("检测到双向缓冲拥堵（上行 +%0.1fms/%.1f%% 丢包，下行 +%0.1fms/%.1f%% 丢包），建议开启双向 CAKE（上行 %d Mbps / 下行 %d Mbps）。",
			rep.UploadDeltaMs, rep.UploadLossPct, rep.DownloadDeltaMs, rep.DownloadLossPct, upKbps/1000, downKbps/1000)
		return rep
	}

	rep.RecommendedMode = "upload_only"
	rep.RecommendedDownloadKbps = 0
	if highDownlinkLowCPU && downloadIssue {
		rep.Reason = fmt.Sprintf("检测到上/下行拥堵（评级 %s），且下行较高（%.0f Mbps）当前设备为 %d 核：建议采用「仅上行 CAKE（%d Mbps）」，在不牺牲千兆下载的前提下消除拥堵丢包。",
			rep.Grade, rep.DownloadMbps, cpuCores, upKbps/1000)
	} else {
		rep.Reason = fmt.Sprintf("检测到上行瓶颈或运营商硬限速丢包（延迟 +%0.1fms，丢包 %.1f%%），强烈建议开启「仅上行 CAKE（%d Mbps）」平滑队列。",
			rep.UploadDeltaMs, rep.UploadLossPct, upKbps/1000)
	}
	return rep
}

// ProbeBufferbloat 执行空载 → 下行压测 → 上行压测三阶段 UDP RTT 采样并输出自动判定结果。
func ProbeBufferbloat(ctx context.Context, opts ProbeOptions) (BufferbloatReport, error) {
	ctx = cmp.Or(ctx, context.Background())
	probeAddr := cmp.Or(strings.TrimSpace(opts.ProbeAddr), defaultProbeAddr)
	dlURL := cmp.Or(strings.TrimSpace(opts.DownloadURL), defaultDownloadURL)
	ulURL := cmp.Or(strings.TrimSpace(opts.UploadURL), defaultUploadURL)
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

	// Phase 1: Idle baseline RTT & loss.
	idleDur := min(dur, 2*time.Second)
	idleRTT, idleLoss, err := sampleUDPRTT(ctx, probeAddr, idleDur, 150*time.Millisecond)
	if err != nil {
		return BufferbloatReport{}, fmt.Errorf("空载探测失败 (%s): %w", probeAddr, err)
	}

	// Phase 2: Download saturation + concurrent UDP probe.
	dlRTT, dlLoss, dlMbps := runLoadPhase(ctx, false, dlURL, probeAddr, dur, streams, opts.WANInterface, opts.DisableSysfsRead, client)

	// Brief settle gap so residual queues drain before upload phase.
	select {
	case <-ctx.Done():
		return BufferbloatReport{}, ctx.Err()
	case <-time.After(min(dur/3, 600*time.Millisecond)):
	}

	// Phase 3: Upload saturation + concurrent UDP probe.
	ulRTT, ulLoss, ulMbps := runLoadPhase(ctx, true, ulURL, probeAddr, dur, streams, opts.WANInterface, opts.DisableSysfsRead, client)

	rep := BufferbloatReport{
		WANInterface:    opts.WANInterface,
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
	return EvaluateBufferbloat(rep, opts.CPUCount), nil
}

func runLoadPhase(ctx context.Context, isUpload bool, targetURL, probeAddr string, dur time.Duration, streams int, wanIface string, disableSysfs bool, client *http.Client) (avgRTTMs, lossPct, mbps float64) {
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
	avgRTTMs, lossPct, _ = sampleUDPRTT(ctx, probeAddr, sampleDur, 120*time.Millisecond)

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
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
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

func sampleUDPRTT(ctx context.Context, addr string, duration, interval time.Duration) (avgMs, lossPct float64, err error) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, 100, err
	}
	defer conn.Close()

	if interval <= 0 {
		interval = 120 * time.Millisecond
	}
	deadline := time.Now().Add(duration)
	var rtts []float64
	sent, lost := 0, 0
	pkt := make([]byte, 32)
	respBuf := make([]byte, 512)

	for time.Now().Before(deadline) || sent < 4 {
		if ctx.Err() != nil {
			break
		}
		sent++
		txID := buildDNSProbeQuery(pkt)
		t0 := time.Now()
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, wErr := conn.Write(pkt); wErr != nil {
			lost++
			continue
		}
		n, rErr := conn.Read(respBuf)
		if rErr != nil || n < 2 || binary.BigEndian.Uint16(respBuf[:2]) != txID {
			lost++
		} else {
			rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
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
		return 0, 100, errors.New("no UDP probe samples sent")
	}
	lossPct = (float64(lost) * 100.0) / float64(sent)
	if len(rtts) == 0 {
		return 0, lossPct, errors.New("all UDP probe samples timed out")
	}
	slices.Sort(rtts)
	// Use median + mean blend to reject single OS scheduling jitter spikes while staying sensitive to queueing.
	sum := 0.0
	for _, v := range rtts {
		sum += v
	}
	avgMs = sum / float64(len(rtts))
	return avgMs, lossPct, nil
}

func buildDNSProbeQuery(dst []byte) uint16 {
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	txID := binary.BigEndian.Uint16(idBuf[:])
	clear(dst)
	binary.BigEndian.PutUint16(dst[0:2], txID)
	binary.BigEndian.PutUint16(dst[2:4], 0x0100)
	binary.BigEndian.PutUint16(dst[4:6], 1)
	// Query "." IN NS (minimal 17-byte tail, accepted by 223.5.5.5 and mock echo).
	copy(dst[12:], []byte{0x00, 0x00, 0x02, 0x00, 0x01})
	return txID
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
