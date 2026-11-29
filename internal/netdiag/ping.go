package netdiag

import (
	"context"
	"crypto/rand"
	"math"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type PingOptions struct {
	Host                          string
	Port, Count                   int
	Timeout, Interval             time.Duration
	ForceTCP, ForceUDP, ForceICMP bool
}

func normalizePingOptions(opts *PingOptions) {
	if opts.Count <= 0 {
		opts.Count = 10
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 1200 * time.Millisecond
	}
	if opts.Interval <= 0 {
		opts.Interval = 120 * time.Millisecond
	}
	if opts.Port <= 0 {
		opts.Port = 443
	}
}
func firstNonFakeIPv4(ips []net.IP) string {
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil && !(len(ip4) == 4 && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) {
			return ip4.String()
		}
	}
	return ""
}
func ResolveTargetIP(ctx context.Context, target string) string {
	target = strings.TrimSpace(target)
	if parsed := net.ParseIP(target); parsed != nil {
		return parsed.String()
	}
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", target); err == nil {
		if hit := firstNonFakeIPv4(ips); hit != "" {
			return hit
		}
	}
	for _, dnsServer := range []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"} {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(ctx, "udp", dnsServer)
			},
		}
		if ips, err := r.LookupIP(ctx, "ip4", target); err == nil {
			if hit := firstNonFakeIPv4(ips); hit != "" {
				return hit
			}
		}
	}
	if ips, err := net.LookupIP(target); err == nil && len(ips) > 0 {
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4.String()
			}
		}
		return ips[0].String()
	}
	return target
}
func runStaggeredProbes[T any](ctx context.Context, count int, interval time.Duration, fn func(int) T) ([]T, error) {
	outcomes := make([]T, count)
	var wg sync.WaitGroup
	for i := range count {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(interval):
			}
		}
		wg.Go(func() { outcomes[i] = fn(i) })
	}
	wg.Wait()
	return outcomes, nil
}
func RunPing(ctx context.Context, opts PingOptions) (*PingResult, error) {
	normalizePingOptions(&opts)
	if opts.ForceICMP {
		return RunICMPPing(ctx, opts)
	}
	if opts.ForceUDP {
		return RunUDPPing(ctx, opts)
	}
	if opts.ForceTCP {
		return RunTCPPing(ctx, opts)
	}
	var tcpRes, udpRes, icmpRes *PingResult
	var tcpErr error
	var wg sync.WaitGroup
	wg.Go(func() { tcpRes, tcpErr = RunTCPPing(ctx, opts) })
	wg.Go(func() { udpRes, _ = RunUDPPing(ctx, opts) })
	wg.Go(func() { icmpRes, _ = RunICMPPing(ctx, opts) })
	wg.Wait()
	if tcpRes == nil && udpRes == nil && icmpRes == nil {
		return nil, tcpErr
	}
	return MergeMultiPingResults(opts, tcpRes, udpRes, icmpRes), nil
}
func MergeMultiPingResults(opts PingOptions, tcpRes, udpRes, icmpRes *PingResult) *PingResult {
	combined := &PingResult{Target: opts.Host, Port: opts.Port, IsTCP: true, Protocol: "MULTI", Sent: opts.Count, TCP: tcpRes, UDP: udpRes, ICMP: icmpRes}
	var realPhysicalRTT time.Duration
	for _, r := range []*PingResult{udpRes, icmpRes} {
		if r != nil && r.Received > 0 && r.MinRTT > realPhysicalRTT {
			realPhysicalRTT = r.MinRTT
		}
	}
	if tcpRes != nil && len(tcpRes.RTTs) > 0 && realPhysicalRTT >= 50*time.Millisecond && tcpRes.MinRTT < 25*time.Millisecond && tcpRes.MinRTT*3 < realPhysicalRTT {
		tcpRes.LocalProxied = true
	}
	var base *PingResult
	switch {
	case tcpRes != nil && tcpRes.Received > 0 && !tcpRes.LocalProxied:
		base = tcpRes
	case udpRes != nil && udpRes.Received > 0:
		base, combined.IsTCP, combined.IsUDP = udpRes, false, true
	case icmpRes != nil && icmpRes.Received > 0:
		base, combined.IsTCP = icmpRes, false
	case tcpRes != nil:
		base = tcpRes
	case icmpRes != nil:
		base = icmpRes
	default:
		base = udpRes
	}
	if base != nil {
		combined.MinRTT, combined.AvgRTT, combined.MaxRTT, combined.Jitter = base.MinRTT, base.AvgRTT, base.MaxRTT, base.Jitter
		combined.RTTs, combined.Received, combined.LossCount, combined.RetransCount, combined.LossRate = base.RTTs, base.Received, base.LossCount, base.RetransCount, base.LossRate
	}
	anyResponded, maxLossRate, maxLossCount, maxSent, maxJitter := false, 0.0, 0, opts.Count, combined.Jitter
	for _, c := range []*PingResult{tcpRes, udpRes, icmpRes} {
		if c == nil || c.Received <= 0 {
			continue
		}
		anyResponded = true
		if c.LossRate > maxLossRate {
			maxLossRate, maxLossCount, maxSent = c.LossRate, c.LossCount, c.Sent
		}
		maxJitter = max(maxJitter, c.Jitter)
	}
	if !anyResponded {
		combined.LossRate, combined.LossCount, combined.Received = 100.0, combined.Sent, 0
	} else {
		combined.LossRate, combined.LossCount, combined.Sent, combined.Received, combined.Jitter = maxLossRate, maxLossCount, maxSent, maxSent-maxLossCount, maxJitter
	}
	combined.QualityLevel = EvaluateQuality(combined.LossRate, combined.Jitter)
	return combined
}
func finalizePingResult(result *PingResult, rtts []time.Duration, detectSYN bool) *PingResult {
	ComputeRTTStats(result, rtts, detectSYN)
	result.QualityLevel = EvaluateQuality(result.LossRate, result.Jitter)
	return result
}
func RunTCPPing(ctx context.Context, opts PingOptions) (*PingResult, error) {
	normalizePingOptions(&opts)
	addr := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))
	outcomes, err := runStaggeredProbes(ctx, opts.Count, opts.Interval, func(int) time.Duration {
		start := time.Now()
		conn, err := (&net.Dialer{Timeout: opts.Timeout}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return -1
		}
		elapsed := time.Since(start)
		_ = conn.Close()
		return elapsed
	})
	if err != nil {
		return nil, err
	}
	return finalizePingResult(&PingResult{Target: opts.Host, Port: opts.Port, IsTCP: true, Protocol: "TCP", Sent: opts.Count}, collectNonNegRTTs(outcomes), true), nil
}
func collectNonNegRTTs(outcomes []time.Duration) []time.Duration {
	var rtts []time.Duration
	for _, d := range outcomes {
		if d >= 0 {
			rtts = append(rtts, d)
		}
	}
	return rtts
}
func RunUDPPing(ctx context.Context, opts PingOptions) (*PingResult, error) {
	normalizePingOptions(&opts)
	addr := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))
	type outcome struct {
		ok, refused bool
		elapsed     time.Duration
	}
	outcomes, err := runStaggeredProbes(ctx, opts.Count, opts.Interval, func(int) outcome {
		ok, refused, elapsed := sendSingleQUICProbe(ctx, addr, opts.Timeout)
		return outcome{ok: ok, refused: refused, elapsed: elapsed}
	})
	if err != nil {
		return nil, err
	}
	var rtts []time.Duration
	refusedCount := 0
	for _, o := range outcomes {
		if o.ok {
			rtts = append(rtts, o.elapsed)
		} else if o.refused {
			refusedCount++
		}
	}
	res := &PingResult{Target: opts.Host, Port: opts.Port, IsUDP: true, Protocol: "UDP", Sent: opts.Count, PortClosed: len(rtts) == 0 && refusedCount > 0}
	return finalizePingResult(res, rtts, false), nil
}
func sendSingleQUICProbe(ctx context.Context, addr string, timeout time.Duration) (ok, refused bool, elapsed time.Duration) {
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", addr)
	if err != nil {
		return false, false, 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	packet := make([]byte, 1200)
	_, _ = rand.Read(packet)
	packet[0], packet[1], packet[2], packet[3], packet[4], packet[5], packet[14] = 0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 0x08, 0x08
	start := time.Now()
	if _, err := conn.Write(packet); err != nil {
		return false, false, 0
	}
	n, err := conn.Read(make([]byte, 1500))
	elapsed = time.Since(start)
	if err != nil {
		return false, strings.Contains(strings.ToLower(err.Error()), "connection refused"), elapsed
	}
	return n > 0, false, elapsed
}
func RunICMPPing(ctx context.Context, opts PingOptions) (*PingResult, error) {
	normalizePingOptions(&opts)
	if _, err := exec.LookPath("ping"); err != nil {
		return RunTCPPing(ctx, opts)
	}
	timeoutMs := max(int(opts.Timeout.Milliseconds()), 0)
	if timeoutMs < 500 {
		timeoutMs = 1000
	}
	timeoutSec := max(1, int(math.Ceil(opts.Timeout.Seconds())))
	outcomes, err := runStaggeredProbes(ctx, opts.Count, opts.Interval, func(int) time.Duration {
		var args []string
		switch runtime.GOOS {
		case "windows":
			args = []string{"-n", "1", "-w", strconv.Itoa(timeoutMs), opts.Host}
		case "darwin":
			args = []string{"-c", "1", "-W", strconv.Itoa(timeoutMs), opts.Host}
		default:
			args = []string{"-c", "1", "-W", strconv.Itoa(timeoutSec), opts.Host}
		}
		start := time.Now()
		out, err := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
		if err != nil {
			return -1
		}
		if rtt, ok := extractSinglePingRTT(string(out)); ok {
			return rtt
		}
		return time.Since(start)
	})
	if err != nil {
		return nil, err
	}
	return finalizePingResult(&PingResult{Target: opts.Host, Protocol: "ICMP", Sent: opts.Count}, collectNonNegRTTs(outcomes), false), nil
}
func ComputeRTTStats(result *PingResult, rtts []time.Duration, detectSYNRetrans bool) {
	result.RTTs = rtts
	if len(rtts) == 0 {
		result.Received, result.LossCount = 0, result.Sent
		if result.Sent > 0 {
			result.LossRate = 100.0
		}
		return
	}
	minRTT, maxRTT := rtts[0], rtts[0]
	var totalRTT time.Duration
	for _, rtt := range rtts {
		totalRTT += rtt
		minRTT, maxRTT = min(minRTT, rtt), max(maxRTT, rtt)
	}
	result.MinRTT, result.MaxRTT = minRTT, maxRTT
	result.AvgRTT = time.Duration(int64(totalRTT) / int64(len(rtts)))
	result.Jitter = rttStdDev(rtts, result.AvgRTT)
	retransCount := 0
	if detectSYNRetrans && minRTT > 0 {
		for _, rtt := range rtts {
			if rtt > minRTT*2 && (rtt-minRTT) >= 220*time.Millisecond {
				retransCount++
			}
		}
	}
	result.RetransCount = retransCount
	result.LossCount = min(result.Sent, (result.Sent-len(rtts))+retransCount)
	result.Received = result.Sent - result.LossCount
	if result.Sent > 0 {
		result.LossRate = (float64(result.LossCount) / float64(result.Sent)) * 100.0
	}
}
func rttStdDev(rtts []time.Duration, avg time.Duration) time.Duration {
	if len(rtts) == 0 {
		return 0
	}
	var sum float64
	avgNano := float64(avg.Nanoseconds())
	for _, rtt := range rtts {
		diff := float64(rtt.Nanoseconds()) - avgNano
		sum += diff * diff
	}
	return time.Duration(int64(math.Sqrt(sum / float64(len(rtts)))))
}
func extractSinglePingRTT(output string) (time.Duration, bool) {
	lower := strings.ToLower(output)
	for _, marker := range []string{"time=", "time<"} {
		if idx := strings.Index(lower, marker); idx != -1 {
			if fields := strings.Fields(strings.TrimSpace(lower[idx+len(marker):])); len(fields) > 0 {
				if val, err := strconv.ParseFloat(strings.TrimSuffix(fields[0], "ms"), 64); err == nil && val > 0 {
					return time.Duration(val * float64(time.Millisecond)), true
				}
			}
		}
	}
	return 0, false
}
func EvaluateQuality(lossRate float64, jitter time.Duration) RouteQuality {
	switch {
	case lossRate == 0 && jitter < 15*time.Millisecond:
		return QualityExcellent
	case lossRate <= 2.0 && jitter < 40*time.Millisecond:
		return QualityGood
	case lossRate <= 15.0:
		return QualityCongested
	default:
		return QualitySevere
	}
}
func parseRTTMs(raw string) (time.Duration, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(v * float64(time.Millisecond)), true
}
func ParseSystemPingOutput(output string, res *PingResult) {
	var rtts []time.Duration
	for line := range strings.SplitSeq(output, "\n") {
		lower := strings.ToLower(line)
		if rtt, ok := extractSinglePingRTT(line); ok {
			rtts = append(rtts, rtt)
		}
		if strings.Contains(lower, "packet loss") || strings.Contains(lower, "loss") {
			for _, p := range strings.Fields(line) {
				if strings.HasSuffix(p, "%") {
					if val, err := strconv.ParseFloat(strings.TrimSuffix(p, "%"), 64); err == nil {
						res.LossRate = val
						res.LossCount = int(math.Round(float64(res.Sent) * (val / 100.0)))
						res.Received = res.Sent - res.LossCount
					}
					break
				}
			}
		}
		if strings.Contains(lower, "min/avg/max") || strings.Contains(lower, "round-trip") || strings.Contains(lower, "rtt") {
			if _, rhs, ok := strings.Cut(line, "="); ok {
				if parts := strings.Split(strings.TrimSpace(rhs), "/"); len(parts) >= 3 {
					if d, ok := parseRTTMs(parts[0]); ok {
						res.MinRTT = d
					}
					if d, ok := parseRTTMs(parts[1]); ok {
						res.AvgRTT = d
					}
					if d, ok := parseRTTMs(parts[2]); ok {
						res.MaxRTT = d
					}
					if len(parts) >= 4 {
						if d, ok := parseRTTMs(parts[3]); ok {
							res.Jitter = d
						}
					}
				}
			}
		}
	}
	if len(rtts) > 0 {
		res.RTTs = rtts
		if res.Jitter == 0 && res.AvgRTT > 0 {
			res.Jitter = rttStdDev(rtts, res.AvgRTT)
		}
	}
}
