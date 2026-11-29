// 文件职责：负责 SubHub 远程订阅源的安全拉取（SSRF 过滤 + Redirect 复验）、SOCKS5 代理拨号、UA/出口自适应重试与本地缓存持久化。
package subhub

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"singctl/internal/common/fsx"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const DefaultWarpProxyAddr = "127.0.0.1:40000"

type remoteFetchJob struct{ name, url, uaStrategy, proxyMode string }

func normalizeProxyMode(mode string) string {
	return cmp.Or(map[string]string{"direct": "direct", "warp": "warp"}[strings.ToLower(strings.TrimSpace(mode))], "auto")
}
func (s *Store) runFetchJobs(ctx context.Context, jobs []remoteFetchJob) []error {
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var errs []error
	for _, job := range jobs {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				errMu.Lock()
				errs = append(errs, ctx.Err())
				errMu.Unlock()
				return
			}
			if _, err := s.fetchRemoteAdaptive(ctx, job.url, job.uaStrategy, job.proxyMode, true); err != nil {
				errMu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", job.name, err))
				errMu.Unlock()
			}
		})
	}
	wg.Wait()
	return errs
}
func collectRemoteJobs(doc *subStoreDoc, filter func(sub subRecord, rawURL string) bool) []remoteFetchJob {
	var jobs []remoteFetchJob
	for _, sub := range doc.Subs {
		rawURL := strings.TrimSpace(sub.URL)
		if rawURL == "" || (sub.Source != "" && sub.Source != "remote") || !filter(sub, rawURL) {
			continue
		}
		ua, pm := sub.fetchOptions()
		jobs = append(jobs, remoteFetchJob{sub.Name, rawURL, ua, pm})
	}
	return jobs
}

// WarmupUncachedSources fetches any enabled remote subscription sources that lack a valid cached payload.
func (s *Store) WarmupUncachedSources(ctx context.Context) {
	s.mu.Lock()
	doc, err := s.readDocLocked()
	var jobs []remoteFetchJob
	if err == nil {
		s.reloadRemoteCacheLocked()
		now := time.Now()
		jobs = collectRemoteJobs(doc, func(sub subRecord, rawURL string) bool {
			if !sub.isEnabled() {
				return false
			}
			if cached, ok := s.remoteCache[rawURL]; ok && countParsedNodes(ctx, cached.Body) > 0 {
				return false
			}
			lastTry, ok := s.lastAttempt[rawURL]
			return !ok || now.Sub(lastTry) >= 60*time.Second
		})
	}
	s.mu.Unlock()
	if len(jobs) > 0 {
		_ = s.runFetchJobs(ctx, jobs)
	}
}

// RefreshSources force-refreshes a specific named remote source (or all enabled remote sources).
func (s *Store) RefreshSources(ctx context.Context, targetName string) ([]SourceItem, error) {
	targetName = strings.TrimSpace(targetName)
	s.mu.Lock()
	doc, err := s.readDocLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	jobs := collectRemoteJobs(doc, func(sub subRecord, _ string) bool {
		return (targetName != "" && sub.Name == targetName) || (targetName == "" && sub.isEnabled())
	})
	if targetName != "" && len(jobs) == 0 {
		return nil, fmt.Errorf("未找到可刷新的远程订阅源 %q", targetName)
	}
	errs := s.runFetchJobs(ctx, jobs)
	items, listErr := s.ListSources()
	if listErr != nil {
		return nil, listErr
	}
	if targetName != "" && len(errs) > 0 {
		return items, errs[0]
	}
	return items, errors.Join(errs...)
}
func (s *Store) existingSubFetchOptions(name string) (string, string) {
	if name == "" {
		return "auto", "auto"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if doc, err := s.readDocLocked(); err == nil {
		for _, sub := range doc.Subs {
			if sub.Name == name {
				return sub.fetchOptions()
			}
		}
	}
	return "auto", "auto"
}

// ValidateRemoteURL validates a remote subscription URL against SSRF / private IP / loopback rules.
func (s *Store) ValidateRemoteURL(rawURL string) error { return s.validateRemoteURL(rawURL) }
func (s *Store) validateRemoteURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("远程订阅 URL 不能为空")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("无效的订阅 URL: %w", err)
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return errors.New("远程订阅仅支持 http:// 或 https:// 协议")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("远程订阅 URL 缺少主机名")
	}
	if !s.AllowLoopbackRemote {
		cleanHost := strings.TrimSuffix(strings.ToLower(host), ".")
		if cleanHost == "localhost" || strings.HasSuffix(cleanHost, ".localhost") {
			return errors.New("安全策略禁止拉取本机回环地址 (localhost)")
		}
		if addr, err := netip.ParseAddr(host); err == nil && isBlockedRemoteAddr(addr) {
			return fmt.Errorf("安全策略禁止拉取私网或回环地址 (%s)", host)
		}
	}
	return nil
}
func isBlockedRemoteAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	cgnat, err := netip.ParsePrefix("100.64.0.0/10")
	return err == nil && cgnat.Contains(addr)
}
func (s *Store) newRedirectHTTPClient(dialFn func(context.Context, string, string) (net.Conn, error), maxIdle int) *http.Client {
	timeout := cmp.Or(s.HTTPTimeout, 12*time.Second)
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{DialContext: dialFn, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: timeout, MaxIdleConns: maxIdle},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return s.validateRemoteURL(req.URL.String())
		},
	}
}
func (s *Store) newSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	if !s.AllowLoopbackRemote {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if isBlockedRemoteAddr(addr) {
				return fmt.Errorf("blocked SSRF connection to non-public IP %s", addr)
			}
			return nil
		}
	}
	return s.newRedirectHTTPClient(dialer.DialContext, 10)
}
func (s *Store) newWarpHTTPClient() *http.Client {
	warpAddr := cmp.Or(strings.TrimSpace(s.WarpProxyAddr), DefaultWarpProxyAddr)
	return s.newRedirectHTTPClient(func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialSOCKS5Context(ctx, warpAddr, addr, s.AllowLoopbackRemote)
	}, 4)
}

var uaStrategyMap = map[string]string{
	"v2rayng": UAV2rayNG, "shadowrocket": UAShadowrocket,
	"clash": UAClashMeta, "clashmeta": UAClashMeta, "clash.meta": UAClashMeta, "mihomo": UAClashMeta,
	"singbox": UASingBox, "sing-box": UASingBox, "sfa": UASingBox, "sfi": UASingBox,
}

func buildUACandidates(strategy, lastWinningUA string) []string {
	raw := strings.TrimSpace(strategy)
	lower := strings.ToLower(raw)
	if lower != "" && lower != "auto" {
		if preset, ok := uaStrategyMap[lower]; ok {
			return []string{preset}
		}
		return []string{raw}
	}
	var out []string
	if w := strings.TrimSpace(lastWinningUA); w != "" && !strings.HasPrefix(strings.ToLower(w), "singctl-subhub/") {
		out = append(out, w)
	}
	for _, preset := range []string{UAV2rayNG, UAShadowrocket, UAClashMeta, UASingBox} {
		if !slices.Contains(out, preset) {
			out = append(out, preset)
		}
	}
	return out
}

// ShortUALabel formats a User-Agent string into a concise UTF-8-safe client label.
func ShortUALabel(ua string) string { return shortUALabel(ua) }
func shortUALabel(ua string) string {
	lower := strings.ToLower(ua)
	for _, kv := range []struct{ label, kws string }{
		{"v2rayNG", "v2rayng"}, {"Shadowrocket", "shadowrocket"}, {"Clash.Meta", "clash,mihomo"}, {"Sing-box", "sing-box,sfa/,sfi/"},
	} {
		for kw := range strings.SplitSeq(kv.kws, ",") {
			if strings.Contains(lower, kw) {
				return kv.label
			}
		}
	}
	if runes := []rune(ua); len(runes) > 28 {
		return string(runes[:28]) + "..."
	}
	return ua
}
func (s *Store) buildEgressChannels(proxyMode, lastUsedProxy string) ([]string, error) {
	warpAddr := cmp.Or(strings.TrimSpace(s.WarpProxyAddr), DefaultWarpProxyAddr)
	switch normalizeProxyMode(proxyMode) {
	case "direct":
		return []string{"direct"}, nil
	case "warp":
		if !isTCPPortListening(warpAddr, 400*time.Millisecond) {
			return nil, fmt.Errorf("本机 WARP SOCKS5 通道 (%s) 未运行或不可达", warpAddr)
		}
		return []string{"warp"}, nil
	default:
		if !isTCPPortListening(warpAddr, 300*time.Millisecond) {
			return []string{"direct"}, nil
		}
		if lastUsedProxy == "warp" {
			return []string{"warp", "direct"}, nil
		}
		return []string{"direct", "warp"}, nil
	}
}
func (s *Store) fetchRemoteAdaptive(ctx context.Context, rawURL, uaStrategy, proxyMode string, forceRefresh bool) (string, error) {
	if err := s.validateRemoteURL(rawURL); err != nil {
		return "", err
	}
	ttl := cmp.Or(s.CacheTTL, 10*time.Minute)
	s.mu.Lock()
	s.reloadRemoteCacheLocked()
	cached, hasCached := s.remoteCache[rawURL]
	s.mu.Unlock()
	if !forceRefresh && hasCached && time.Since(cached.FetchedAt) < ttl && countParsedNodes(ctx, cached.Body) > 0 {
		return cached.Body, nil
	}
	channels, chanErr := s.buildEgressChannels(proxyMode, cached.UsedProxy)
	if chanErr != nil {
		s.recordRemoteFailure(rawURL, cached, hasCached, chanErr.Error())
		if !forceRefresh && hasCached && cached.Body != "" {
			return cached.Body, nil
		}
		return "", chanErr
	}
	uaCandidates, perAttemptTimeout := buildUACandidates(uaStrategy, cached.EffectiveUA), min(cmp.Or(s.HTTPTimeout, 12*time.Second), 8*time.Second)
	var lastErr error
	for _, channel := range channels {
		client := s.newSafeHTTPClient()
		if channel == "warp" {
			client = s.newWarpHTTPClient()
		}
		for _, ua := range uaCandidates {
			if ctx.Err() != nil {
				lastErr = ctx.Err()
				break
			}
			body, err, fatal := fetchSingleUA(ctx, client, rawURL, channel, ua, perAttemptTimeout)
			if err != nil {
				lastErr = err
				if fatal {
					break
				}
				continue
			}
			s.mu.Lock()
			s.lastAttempt[rawURL] = time.Now()
			s.remoteCache[rawURL] = remoteCacheEntry{URL: rawURL, Body: body, FetchedAt: time.Now(), EffectiveUA: ua, UsedProxy: channel}
			s.saveRemoteCacheLocked()
			s.mu.Unlock()
			return body, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	lastErr = cmp.Or(lastErr, errors.New("远程订阅拉取失败"))
	s.recordRemoteFailure(rawURL, cached, hasCached, lastErr.Error())
	if !forceRefresh && hasCached && countParsedNodes(ctx, cached.Body) > 0 {
		return cached.Body, nil
	}
	return "", lastErr
}
func fetchSingleUA(ctx context.Context, client *http.Client, rawURL, channel, ua string, timeout time.Duration) (string, error, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err, true
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("[%s/%s] %w", channel, shortUALabel(ua), err), true
	}
	rawBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRemoteSubBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d (%s / %s)", resp.StatusCode, channel, shortUALabel(ua)), false
	}
	if readErr != nil {
		return "", fmt.Errorf("[%s/%s] %w", channel, shortUALabel(ua), readErr), false
	}
	body := strings.TrimSpace(string(rawBytes))
	if body == "" {
		return "", fmt.Errorf("响应内容为空 (%s / %s)", channel, shortUALabel(ua)), false
	}
	if countParsedNodes(ctx, body) == 0 {
		return "", fmt.Errorf("HTTP 200 但未解析出有效节点 (%s / %s，疑似反爬拦截或空订阅)", channel, shortUALabel(ua)), false
	}
	return body, nil, false
}
func (s *Store) recordRemoteFailure(rawURL string, prev remoteCacheEntry, hasPrev bool, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAttempt[rawURL] = time.Now()
	entry := remoteCacheEntry{URL: rawURL, LastError: errMsg}
	if hasPrev {
		entry.Body, entry.FetchedAt, entry.EffectiveUA, entry.UsedProxy = prev.Body, prev.FetchedAt, prev.EffectiveUA, prev.UsedProxy
	}
	s.remoteCache[rawURL] = entry
	s.saveRemoteCacheLocked()
}
func (s *Store) loadRemoteCacheFromDisk() { s.reloadRemoteCacheLocked() }
func (s *Store) reloadRemoteCacheLocked() {
	p := s.remoteCachePath()
	st, err := os.Stat(p)
	if err != nil || (!s.remoteCacheMtime.IsZero() && st.ModTime().Equal(s.remoteCacheMtime)) {
		return
	}
	if raw, err := os.ReadFile(p); err == nil && len(raw) > 0 {
		var entries map[string]remoteCacheEntry
		if json.Unmarshal(raw, &entries) == nil && entries != nil {
			s.remoteCache, s.remoteCacheMtime = entries, st.ModTime()
		}
	}
}
func (s *Store) saveRemoteCacheLocked() {
	if s.DataDir == "" {
		return
	}
	_ = os.MkdirAll(s.DataDir, 0700)
	p := s.remoteCachePath()
	if b, err := json.Marshal(s.remoteCache); err == nil && fsx.WriteAtomic0600(p, b) == nil {
		if st, stErr := os.Stat(p); stErr == nil {
			s.remoteCacheMtime = st.ModTime()
		}
	}
}
func dialSOCKS5Context(ctx context.Context, proxyAddr, targetAddr string, allowLoopbackTarget bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	if !allowLoopbackTarget {
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil && isBlockedRemoteAddr(addr) {
			return nil, fmt.Errorf("blocked SSRF connection via SOCKS5 to non-public IP %s", addr)
		}
	}
	var d net.Dialer
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		d.Timeout = 5 * time.Second
	}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect SOCKS5 proxy %s: %w", proxyAddr, err)
	}
	dl := time.Now().Add(8 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = conn.Close()
		}
	}()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, fmt.Errorf("socks5 write greeting: %w", err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil {
		return nil, fmt.Errorf("socks5 read greeting: %w", err)
	}
	if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		return nil, fmt.Errorf("socks5 auth rejected (ver=%d method=%d)", greetResp[0], greetResp[1])
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		if ip = ip.Unmap(); ip.Is4() {
			b4 := ip.As4()
			req = append(append(req, 0x01), b4[:]...)
		} else {
			b16 := ip.As16()
			req = append(append(req, 0x04), b16[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("socks5 invalid domain length")
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	if _, err := conn.Write(binary.BigEndian.AppendUint16(req, uint16(portNum))); err != nil {
		return nil, fmt.Errorf("socks5 write connect: %w", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, fmt.Errorf("socks5 read connect reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("socks5 invalid reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("socks5 connect failed with code 0x%02x", hdr[1])
	}
	var drainLen int
	switch hdr[3] {
	case 0x01:
		drainLen = 6
	case 0x04:
		drainLen = 18
	case 0x03:
		var domLen [1]byte
		if _, err := io.ReadFull(conn, domLen[:]); err != nil {
			return nil, fmt.Errorf("socks5 read bound domain len: %w", err)
		}
		drainLen = int(domLen[0]) + 2
	default:
		return nil, fmt.Errorf("socks5 unsupported reply atyp %d", hdr[3])
	}
	if drainLen > 0 {
		if _, err := io.ReadFull(conn, make([]byte, drainLen)); err != nil {
			return nil, fmt.Errorf("socks5 read bound addr: %w", err)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	cleanupOnErr = false
	return conn, nil
}
func isTCPPortListening(addr string, timeout time.Duration) bool {
	if addr == "" {
		return false
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
