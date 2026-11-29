package fleet

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const DefaultPatrolInterval, patrolPersistMinInterval = 3 * time.Minute, 30 * time.Minute

type ProbeResult struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Online       bool   `json:"online"`
	Skipped      bool   `json:"skipped,omitempty"`
	LatencyMs    int    `json:"latencyMs"`
	HTTPStatus   int    `json:"httpStatus,omitempty"`
	CertDaysLeft int    `json:"certDaysLeft,omitempty"`
	ProbeStatus  string `json:"probeStatus"`
	CheckedAt    string `json:"checkedAt"`
	Message      string `json:"message"`
}
type HTTPSProberFunc func(ctx context.Context, node Node) ProbeResult

func DefaultHTTPSProber(ctx context.Context, node Node) ProbeResult {
	nowStr, sniHost, rawHost, targetPort := time.Now().Format(time.RFC3339), strings.TrimSuffix(strings.ToLower(strings.TrimSpace(node.Domain)), "."), strings.TrimSpace(node.Host), validPortOr(node.VlessPort, 443)
	var dialAddr string
	if h, p, err := net.SplitHostPort(rawHost); err == nil && h != "" && p != "" {
		dialAddr = net.JoinHostPort(h, p)
		if pNum, pErr := strconv.Atoi(p); pErr == nil {
			targetPort = validPortOr(pNum, targetPort)
		}
		if sniHost == "" && net.ParseIP(h) == nil {
			sniHost = strings.ToLower(h)
		}
	} else {
		dialHost := rawHost
		if dialHost == "" || (node.AuthType == AuthSSHAlias && net.ParseIP(dialHost) == nil) {
			dialHost = sniHost
		}
		if dialHost == "" {
			return ProbeResult{ID: node.ID, Name: node.Name, Skipped: true, ProbeStatus: "skipped", CheckedAt: nowStr, Message: "未记录节点域名或公网 IP，跳过 HTTPS 探活（执行一次同步后自动补齐）"}
		}
		if sniHost == "" && net.ParseIP(dialHost) == nil {
			sniHost = strings.ToLower(dialHost)
		}
		dialAddr = net.JoinHostPort(dialHost, strconv.Itoa(targetPort))
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 3500 * time.Millisecond}
	tr := &http.Transport{
		DisableKeepAlives: true, TLSHandshakeTimeout: 3500 * time.Millisecond, ResponseHeaderTimeout: 3500 * time.Millisecond,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: sniHost, InsecureSkipVerify: sniHost == ""}, //nolint:gosec
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, dialAddr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, "https://"+cmp.Or(sniHost, rawHost)+"/", nil)
	if err != nil {
		return ProbeResult{ID: node.ID, Name: node.Name, ProbeStatus: "unreachable", CheckedAt: nowStr, Message: "构造 HTTPS 探针失败: " + err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
	start := time.Now()
	resp, err := client.Do(req)
	rtt := max(1, int(time.Since(start).Milliseconds()))
	if err != nil {
		return ProbeResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, ProbeStatus: "unreachable", CheckedAt: nowStr, Message: fmt.Sprintf("HTTPS :%d 探活失败: %s", targetPort, truncateLine(err.Error(), 120))}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	certDays := 0
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certDays = max(0, int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours()/24))
	}
	if resp.StatusCode >= 500 {
		return ProbeResult{ID: node.ID, Name: node.Name, LatencyMs: rtt, HTTPStatus: resp.StatusCode, CertDaysLeft: certDays, ProbeStatus: "unreachable", CheckedAt: nowStr, Message: fmt.Sprintf("网关返回异常状态 HTTP %d (%d ms)", resp.StatusCode, rtt)}
	}
	statusTag, msg := "https_ok", fmt.Sprintf("HTTPS :%d 正常 (%d ms)", targetPort, rtt)
	if sniHost == "" {
		statusTag = "tls_ip_ok"
	} else if certDays > 0 && certDays <= 7 {
		statusTag, msg = "cert_expiring", fmt.Sprintf("HTTPS 在线 (%d ms)，TLS 证书仅剩 %d 天", rtt, certDays)
	} else if certDays > 0 {
		msg = fmt.Sprintf("HTTPS :%d 正常 (%d ms，证书余 %d 天)", targetPort, rtt, certDays)
	}
	return ProbeResult{ID: node.ID, Name: node.Name, Online: true, LatencyMs: rtt, HTTPStatus: resp.StatusCode, CertDaysLeft: certDays, ProbeStatus: statusTag, CheckedAt: nowStr, Message: msg}
}
func (m *Manager) httpProber() HTTPSProberFunc {
	if m.HTTPProber != nil {
		return m.HTTPProber
	}
	return DefaultHTTPSProber
}
func (m *Manager) probeSingleNodeWithPersist(ctx context.Context, node Node, minPersistInterval time.Duration) ProbeResult {
	res := m.httpProber()(ctx, node)
	if res.Skipped {
		return res
	}
	_, _ = m.Store.UpdateProbeRuntimeState(node.ID, func(n *Node) {
		n.Online, n.LastProbeAt, n.ProbeStatus, n.LastError = res.Online, res.CheckedAt, res.ProbeStatus, res.Message
		if res.Online {
			n.LastError = ""
		}
		if res.LatencyMs > 0 {
			n.LatencyMs = res.LatencyMs
		}
		if res.CertDaysLeft > 0 {
			n.CertDaysLeft = res.CertDaysLeft
		}
	}, minPersistInterval)
	return res
}
func (m *Manager) probeNodeActionObj(ctx context.Context, node Node) NodeActionResult {
	res := m.probeSingleNodeWithPersist(ctx, node, 0)
	if res.Skipped {
		return NodeActionResult{ID: node.ID, Name: node.Name, Success: true, Message: res.Message}
	}
	return NodeActionResult{ID: node.ID, Name: node.Name, Success: res.Online, LatencyMs: res.LatencyMs, Message: res.Message}
}
func (m *Manager) ProbeNodes(ctx context.Context, targetIDs []string) ([]ProbeResult, error) {
	return m.probeNodesInternal(ctx, targetIDs, 0)
}
func (m *Manager) probeNodesInternal(ctx context.Context, targetIDs []string, minPersistInterval time.Duration) ([]ProbeResult, error) {
	if m == nil || m.Store == nil {
		return nil, nil
	}
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
	nodes, err := m.Store.List()
	if err != nil {
		return nil, err
	}
	selected := selectFleetNodes(nodes, targetIDs, true)
	if len(selected) == 0 {
		return []ProbeResult{}, nil
	}
	return runBoundedFleetFanout(selected, 8, func(node Node) ProbeResult { return m.probeSingleNodeWithPersist(ctx, node, minPersistInterval) }), nil
}
func (m *Manager) StartBackgroundPatrol(ctx context.Context, interval time.Duration) {
	if m == nil || m.Store == nil || !m.patrolStarted.CompareAndSwap(false, true) {
		return
	}
	interval = cmp.Or(interval, DefaultPatrolInterval)
	go func() {
		defer m.patrolStarted.Store(false)
		runProbe := func() {
			pCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = m.probeNodesInternal(pCtx, nil, patrolPersistMinInterval)
			cancel()
		}
		warmup := time.NewTimer(min(3*time.Second, interval))
		select {
		case <-ctx.Done():
			warmup.Stop()
			return
		case <-warmup.C:
			runProbe()
		}
		for {
			maxJitter := min(10*time.Second, max(time.Millisecond, interval/5))
			timer := time.NewTimer(interval + time.Duration(rand.Int64N(int64(maxJitter))))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				runProbe()
			}
		}
	}()
}
