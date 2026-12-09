// 文件职责：提供纯 Go 标准库零依赖 SNTP (NTPv4) 时钟偏移探测客户端。
package ntp

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"singctl/internal/config"
	"strings"
	"sync"
	"time"
)

const (
	ntpEpochDeltaSeconds = 2208988800
	defaultSNTPTimeout   = 2500 * time.Millisecond
)

type ClockProbeResult struct {
	Server    string    `json:"server"`
	OffsetMs  float64   `json:"offsetMs"`
	RTTMs     float64   `json:"rttMs"`
	Stratum   int       `json:"stratum"`
	CheckedAt time.Time `json:"checkedAt"`
}

func ProbeDefaultClockOffset(ctx context.Context) (ClockProbeResult, error) {
	return ProbeClockOffset(ctx, config.DefaultNTPServers, defaultSNTPTimeout)
}

func ProbeClockOffset(ctx context.Context, servers []string, timeout time.Duration) (ClockProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout = cmp.Or(max(0, timeout), defaultSNTPTimeout)
	var targets []string
	for _, raw := range servers {
		if host := strings.TrimSpace(raw); host != "" {
			targets = append(targets, host)
			if len(targets) >= 3 {
				break
			}
		}
	}
	if len(targets) == 0 {
		return ClockProbeResult{}, errors.New("no NTP servers provided")
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		mu      sync.Mutex
		best    ClockProbeResult
		hasBest bool
		lastErr error
		wg      sync.WaitGroup
	)
	for _, srv := range targets {
		wg.Go(func() {
			res, err := querySingleSNTP(probeCtx, srv, timeout)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				lastErr = err
				return
			}
			if !hasBest || res.RTTMs < best.RTTMs {
				best, hasBest = res, true
			}
		})
	}
	wg.Wait()
	if !hasBest {
		return ClockProbeResult{}, cmp.Or(lastErr, errors.New("all SNTP probes failed"))
	}
	return best, nil
}

func querySingleSNTP(ctx context.Context, server string, timeout time.Duration) (ClockProbeResult, error) {
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(strings.Trim(server, "[]"), "123")
	}
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return ClockProbeResult{}, err
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	req := make([]byte, 48)
	req[0] = (0 << 6) | (4 << 3) | 3 // LI=0, VN=4, Mode=3 (Client)
	t1 := time.Now()
	writeNTPTimestamp(req[40:48], t1)
	if _, err := conn.Write(req); err != nil {
		return ClockProbeResult{}, err
	}

	resp := make([]byte, 64)
	n, err := conn.Read(resp)
	t4 := time.Now()
	if err != nil {
		return ClockProbeResult{}, err
	}
	if n < 48 {
		return ClockProbeResult{}, fmt.Errorf("short NTP response (%d bytes)", n)
	}
	mode := resp[0] & 0x07
	if mode != 4 && mode != 5 {
		return ClockProbeResult{}, fmt.Errorf("unexpected NTP mode %d", mode)
	}
	if resp[1] == 0 {
		return ClockProbeResult{}, errors.New("NTP Kiss-o'-Death or unsynchronized stratum 0")
	}
	t2 := readNTPTimestamp(resp[32:40])
	t3 := readNTPTimestamp(resp[40:48])
	if t2.IsZero() || t3.IsZero() {
		return ClockProbeResult{}, errors.New("NTP response missing timestamps")
	}

	offset := (t2.Sub(t1) + t3.Sub(t4)) / 2
	rtt := max(0, t4.Sub(t1)-t3.Sub(t2))
	return ClockProbeResult{
		Server:    server,
		OffsetMs:  float64(offset.Microseconds()) / 1000.0,
		RTTMs:     float64(rtt.Microseconds()) / 1000.0,
		Stratum:   int(resp[1]),
		CheckedAt: t4,
	}, nil
}

func writeNTPTimestamp(dst []byte, t time.Time) {
	secs := uint32(t.Unix() + ntpEpochDeltaSeconds)
	frac := uint32((uint64(t.Nanosecond()) << 32) / 1_000_000_000)
	binary.BigEndian.PutUint32(dst[0:4], secs)
	binary.BigEndian.PutUint32(dst[4:8], frac)
}

func readNTPTimestamp(src []byte) time.Time {
	secs := binary.BigEndian.Uint32(src[0:4])
	frac := binary.BigEndian.Uint32(src[4:8])
	if secs == 0 && frac == 0 {
		return time.Time{}
	}
	unixSec := int64(secs) - ntpEpochDeltaSeconds
	nanos := (int64(frac) * 1_000_000_000) >> 32
	return time.Unix(unixSec, nanos)
}
