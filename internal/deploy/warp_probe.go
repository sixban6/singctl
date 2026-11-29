// 文件职责：负责 WARP SOCKS5 隧道探测、预探测（Staging Probe）、wireproxy 配置渲染规范化与遗留 fscarmen 清理卸载。
package deploy

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"singctl/internal/logger"
	"slices"
	"strings"
	"sync"
	"time"
)

func hasGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}
func newWarpSocksHTTPClientAt(socksAddr string, timeout time.Duration) (*http.Client, error) {
	proxyURL, err := url.Parse("socks5://" + cmp.Or(strings.TrimSpace(socksAddr), "127.0.0.1:40000"))
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:       cmp.Or(timeout, 3*time.Second),
		Transport:     &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
func newWarpSocksHTTPClient(timeout time.Duration) (*http.Client, error) {
	return newWarpSocksHTTPClientAt("127.0.0.1:40000", timeout)
}
func parseCloudflareTrace(body []byte) (ip, loc, warpState string) {
	for line := range strings.SplitSeq(string(body), "\n") {
		if k, v, found := strings.Cut(line, "="); found {
			switch strings.TrimSpace(k) {
			case "ip":
				ip = strings.TrimSpace(v)
			case "loc":
				loc = strings.TrimSpace(v)
			case "warp":
				warpState = strings.TrimSpace(v)
			}
		}
	}
	return ip, loc, warpState
}
func fetchCloudflareTraceRaw(ctx context.Context, client *http.Client, traceURL string) (ip, loc, warpState string, latencyMs int64, statusCode int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return "", "", "", 0, 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	latencyMs = time.Since(start).Milliseconds()
	if err != nil {
		return "", "", "", latencyMs, 0, err
	}
	defer resp.Body.Close()
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if rErr != nil {
		return "", "", "", latencyMs, resp.StatusCode, rErr
	}
	ip, loc, warpState = parseCloudflareTrace(body)
	return ip, loc, warpState, latencyMs, resp.StatusCode, nil
}
func fetchCloudflareTraceURL(ctx context.Context, client *http.Client, traceURL string) (string, string, string, bool) {
	ip, loc, warpState, _, code, err := fetchCloudflareTraceRaw(ctx, client, traceURL)
	if err != nil || code != http.StatusOK {
		return "", "", "", false
	}
	return ip, loc, warpState, (warpState == "on" || warpState == "plus") && ip != ""
}
func IsWarpTunnelHealthy(timeout time.Duration) bool {
	_, _, _, ok := FetchWarpExitInfo(timeout)
	return ok
}
func FetchWarpExitInfo(timeout time.Duration) (string, string, string, bool) {
	client, err := newWarpSocksHTTPClient(timeout)
	if err != nil {
		return "", "", "", false
	}
	defer client.CloseIdleConnections()
	return fetchCloudflareTraceURL(context.Background(), client, "https://cloudflare.com/cdn-cgi/trace")
}
func fetchWarpTraceViaProxy(ctx context.Context, socksAddr string, preferIPv6 bool, timeout time.Duration) (string, string, string, bool) {
	client, err := newWarpSocksHTTPClientAt(socksAddr, timeout)
	if err != nil {
		return "", "", "", false
	}
	defer client.CloseIdleConnections()
	urls := []string{"https://1.1.1.1/cdn-cgi/trace"}
	if preferIPv6 {
		urls = []string{"https://[2606:4700:4700::1111]/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace"}
	}
	for _, traceURL := range urls {
		if ctx.Err() != nil {
			return "", "", "", false
		}
		if ip, loc, state, ok := fetchCloudflareTraceURL(ctx, client, traceURL); ok {
			return ip, loc, state, true
		}
	}
	return "", "", "", false
}
func probeWireproxyEndpointStaging(ctx context.Context, wireproxyBin, confContent string) (string, string, bool) {
	if ctx.Err() != nil {
		return "", "", false
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", false
	}
	socksAddr := ln.Addr().String()
	_ = ln.Close()
	stagedConf := strings.ReplaceAll(confContent, "BindAddress = 127.0.0.1:40000", "BindAddress = "+socksAddr)
	tmpPath, cleanup, err := writeTempFile("", "singctl-warp-stage-*.conf", 0600, stagedConf)
	if err != nil {
		return "", "", false
	}
	defer cleanup()
	procCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(procCtx, wireproxyBin, "-s", "-c", tmpPath)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		cancel()
		return "", "", false
	}
	defer func() {
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()
	listening := false
	for range 15 {
		if ctx.Err() != nil {
			return "", "", false
		}
		if conn, err := net.DialTimeout("tcp", socksAddr, 120*time.Millisecond); err == nil {
			_ = conn.Close()
			listening = true
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !listening {
		return "", "", false
	}
	preferIPv6 := strings.Contains(stagedConf, "ResolveStrategy = ipv6")
	for attempt := range 2 {
		if ctx.Err() != nil {
			return "", "", false
		}
		if ip, loc, _, ok := fetchWarpTraceViaProxy(procCtx, socksAddr, preferIPv6, 1600*time.Millisecond); ok && ip != "" {
			return ip, loc, true
		}
		if attempt == 0 {
			time.Sleep(150 * time.Millisecond)
		}
	}
	return "", "", false
}
func stageSelectWorkingEndpoint(
	ctx context.Context, wireproxyBin, privKey string, reg *warpRegResponse, hasIPv6 bool,
	endpoints []string, customProbe func(ep, conf string) (string, string, bool),
) (winEP, winConf, ip, loc string, ok bool) {
	if len(endpoints) == 0 {
		return "", "", "", "", false
	}
	runOne := func(probeCtx context.Context, ep string) (string, string, string, string, bool) {
		conf := renderWireproxyConfigFromReg(privKey, reg, hasIPv6, ep)
		if customProbe != nil {
			pIP, pLoc, pOK := customProbe(ep, conf)
			return ep, conf, pIP, pLoc, pOK
		}
		pIP, pLoc, pOK := probeWireproxyEndpointStaging(probeCtx, wireproxyBin, conf)
		return ep, conf, pIP, pLoc, pOK
	}
	firstCtx, firstCancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	ep0, conf0, ip0, loc0, ok0 := runOne(firstCtx, endpoints[0])
	firstCancel()
	if ok0 && ip0 != "" {
		return ep0, conf0, ip0, loc0, true
	}
	if len(endpoints) <= 1 || ctx.Err() != nil {
		return "", "", "", "", false
	}
	raceCtx, raceCancel := context.WithTimeout(ctx, 2800*time.Millisecond)
	defer raceCancel()
	var (
		mu            sync.Mutex
		won           bool
		winIP, winLoc string
		wg            sync.WaitGroup
	)
	for _, ep := range endpoints[1:] {
		wg.Go(func() {
			cEP, cConf, cIP, cLoc, cOK := runOne(raceCtx, ep)
			if !cOK || cIP == "" {
				return
			}
			mu.Lock()
			if !won {
				won, winEP, winConf, winIP, winLoc = true, cEP, cConf, cIP, cLoc
				raceCancel()
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	return winEP, winConf, winIP, winLoc, won
}

// ProbeWarpRealTargets 校验 WARP 隧道真实可用性（Cloudflare trace + HTTPS HEAD x.com 验证 MTU）。
func ProbeWarpRealTargets(timeout time.Duration) (string, string, error) {
	if !CheckWarpSocksPort() {
		return "", "", fmt.Errorf("WARP SOCKS5 (127.0.0.1:40000) 未监听")
	}
	ip, loc, _, ok := FetchWarpExitInfo(timeout)
	if !ok || ip == "" {
		return "", "", fmt.Errorf("WARP Cloudflare trace 握手未就绪")
	}
	client, err := newWarpSocksHTTPClient(timeout)
	if err != nil {
		return "", "", err
	}
	defer client.CloseIdleConnections()
	var lastErr error
	for _, targetURL := range []string{"https://x.com/robots.txt", "https://api.x.com/robots.txt"} {
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodHead, targetURL, nil)
		if reqErr != nil {
			lastErr = reqErr
			continue
		}
		req.Header.Set("User-Agent", "curl/8.5.0")
		resp, doErr := client.Do(req)
		if doErr == nil && resp != nil && resp.StatusCode > 0 {
			_ = resp.Body.Close()
			return ip, loc, nil
		}
		lastErr = doErr
	}
	return ip, loc, fmt.Errorf("WARP 出口 (%s) 访问外部目标 TLS/连接超时: %v", ip, lastErr)
}

type WireproxyPathEnv struct {
	PrimaryConf, CompatConf string
	UnitFiles               []string
}

func ParseWireproxyConfFromUnit(unitContent string) string {
	for line := range strings.SplitSeq(unitContent, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart=")
		if !ok {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(rest))
		for i := range fields {
			tok := strings.Trim(fields[i], `"'`)
			if (tok == "-c" || tok == "--config") && i+1 < len(fields) {
				if cand := strings.Trim(fields[i+1], `"'`); strings.HasPrefix(cand, "/") {
					return filepath.Clean(cand)
				}
			}
			for _, prefix := range []string{"-c=", "--config="} {
				if val, has := strings.CutPrefix(tok, prefix); has {
					if cand := strings.Trim(val, `"'`); strings.HasPrefix(cand, "/") {
						return filepath.Clean(cand)
					}
				}
			}
		}
	}
	return ""
}
func ResolveWireproxyConfigPaths() (string, []string, bool) {
	return ResolveWireproxyConfigPathsWithEnv(WireproxyPathEnv{})
}
func ResolveWireproxyConfigPathsWithEnv(env WireproxyPathEnv) (string, []string, bool) {
	primary, compat := cmp.Or(strings.TrimSpace(env.PrimaryConf), DefaultWireproxyConf), filepath.Clean(cmp.Or(strings.TrimSpace(env.CompatConf), LegacyWireproxyConf))
	unitFiles := env.UnitFiles
	if unitFiles == nil {
		unitFiles = []string{DefaultWireproxyService, "/lib/systemd/system/wireproxy.service", "/usr/lib/systemd/system/wireproxy.service"}
	}
	unitTarget := ""
	for _, uf := range unitFiles {
		if raw, err := os.ReadFile(uf); err == nil {
			if parsed := ParseWireproxyConfFromUnit(string(raw)); parsed != "" && filepath.Clean(parsed) != compat {
				unitTarget = parsed
				if st, stErr := os.Stat(parsed); stErr == nil && !st.IsDir() {
					return parsed, nil, true
				}
				break
			}
		}
	}
	if st, err := os.Stat(primary); err == nil && !st.IsDir() {
		return primary, nil, true
	}
	return cmp.Or(unitTarget, primary), nil, false
}

// --- wireproxy config rendering & normalization ---
func isValidIPv4Endpoint(ep string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil || host == "" || port == "" || port == "0" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}
func BuildWireproxyConfig(addressLine, privKey, peerPubKey string, hasIPv6 bool) string {
	return BuildWireproxyConfigWithEndpoint(addressLine, privKey, peerPubKey, WarpCandidateEndpoints[0], hasIPv6)
}
func BuildWireproxyConfigWithEndpoint(addressLine, privKey, peerPubKey, endpoint string, hasIPv6 bool) string {
	dnsLine, resolveStrategy := "1.1.1.1,8.8.8.8,8.8.4.4", "ipv4"
	if hasIPv6 {
		dnsLine += ",2606:4700:4700::1111,2001:4860:4860::8888,2001:4860:4860::8844"
	}
	if strings.Contains(addressLine, ":") {
		resolveStrategy = "ipv6"
	}
	return fmt.Sprintf("[Interface]\nAddress = %s\nMTU = 1280\nPrivateKey = %s\nDNS = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\n\n[Socks5]\nBindAddress = 127.0.0.1:40000\n\n[Resolve]\nResolveStrategy = %s\n",
		addressLine, privKey, dnsLine, peerPubKey, cmp.Or(strings.TrimSpace(endpoint), WarpCandidateEndpoints[0]), resolveStrategy)
}
func renderWireproxyConfigFromReg(privKey string, reg *warpRegResponse, hasIPv6 bool, endpoint string) string {
	var addrs []string
	var peerPubKey string
	if reg != nil {
		addCIDR := func(raw, sfx string) {
			if raw != "" {
				if !strings.Contains(raw, "/") {
					raw += sfx
				}
				addrs = append(addrs, raw)
			}
		}
		addCIDR(reg.Config.Interface.Addresses.V4, "/32")
		addCIDR(reg.Config.Interface.Addresses.V6, "/128")
		if len(reg.Config.Peers) > 0 {
			peerPubKey = reg.Config.Peers[0].PublicKey
		}
	}
	return BuildWireproxyConfigWithEndpoint(cmp.Or(strings.Join(addrs, ", "), "172.16.0.2/32"), privKey, cmp.Or(peerPubKey, "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="), endpoint, hasIPv6)
}
func extractRegV4Endpoint(reg *warpRegResponse) string {
	if reg == nil || len(reg.Config.Peers) == 0 {
		return ""
	}
	if v4 := strings.TrimSpace(reg.Config.Peers[0].Endpoint.V4); isValidIPv4Endpoint(v4) {
		return v4
	}
	return ""
}
func BuildOrderedWarpCandidateEndpoints(candidates []string, currentEP string, reg *WarpRegResponse) []string {
	return buildOrderedWarpCandidateEndpoints(candidates, currentEP, reg)
}
func buildOrderedWarpCandidateEndpoints(candidates []string, currentEP string, reg *warpRegResponse) []string {
	var endpoints []string
	addUnique := func(ep string) {
		if ep = strings.TrimSpace(ep); ep != "" && !slices.Contains(endpoints, ep) {
			endpoints = append(endpoints, ep)
		}
	}
	if isValidIPv4Endpoint(currentEP) {
		addUnique(currentEP)
	} else if len(candidates) == 0 {
		addUnique(WarpCandidateEndpoints[0])
	}
	for _, ep := range candidates {
		addUnique(ep)
	}
	addUnique(extractRegV4Endpoint(reg))
	return endpoints
}
func orderCandidateEndpointsAfterCurrent(candidates []string, current string) []string {
	idx := slices.Index(candidates, strings.TrimSpace(current))
	if idx < 0 || idx+1 >= len(candidates) {
		return slices.Clone(candidates)
	}
	return append(slices.Clone(candidates[idx+1:]), candidates[:idx+1]...)
}
func parseINIKV(trimmed string) (string, string, bool) {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return "", "", false
	}
	k, v, ok := strings.Cut(trimmed, "=")
	if !ok {
		return "", "", false
	}
	return strings.TrimSpace(k), strings.TrimSpace(v), true
}
func NormalizeWireproxyConfigContent(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	targetStrategy, sec := "ipv4", ""
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			sec = strings.ToLower(t)
		} else if sec == "[interface]" {
			if k, v, ok := parseINIKV(t); ok && k == "Address" && strings.Contains(v, ":") {
				targetStrategy = "ipv6"
			}
		}
	}
	var changed, sawMTU, hasResolve bool
	sec = ""
	out := make([]string, 0, len(lines)+4)
	flushMissingMTU := func() {
		if sec == "[interface]" && !sawMTU {
			out, changed, sawMTU = append(out, "MTU = 1280"), true, true
		}
	}
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			if !strings.EqualFold(t, "[Interface]") {
				flushMissingMTU()
			}
			sec = strings.ToLower(t)
			if sec == "[resolve]" {
				hasResolve = true
			}
			out = append(out, line)
			continue
		}
		if k, v, ok := parseINIKV(t); ok {
			switch {
			case sec == "[interface]" && k == "MTU":
				sawMTU = true
				if v != "1280" {
					line, changed = "MTU = 1280", true
				}
			case k == "ResolveStrategy" && v != targetStrategy:
				line, changed = "ResolveStrategy = "+targetStrategy, true
			case sec == "[peer]" && k == "Endpoint" && strings.Contains(v, "engage.cloudflareclient.com"):
				line, changed = "Endpoint = "+WarpCandidateEndpoints[0], true
			case sec == "[peer]" && k == "PersistentKeepalive":
				changed = true
				continue
			}
		}
		out = append(out, line)
	}
	flushMissingMTU()
	if !hasResolve {
		for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			out = out[:len(out)-1]
		}
		out, changed = append(out, "", "[Resolve]", "ResolveStrategy = "+targetStrategy, ""), true
	}
	return strings.Join(out, "\n"), changed
}
func scanWireproxyPeerEndpoint(content, replacement string, replace bool) (found, updated string) {
	lines := strings.Split(content, "\n")
	inPeer, replaced := false, false
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			inPeer = strings.EqualFold(t, "[Peer]")
		} else if inPeer {
			if k, v, ok := parseINIKV(t); ok && k == "Endpoint" {
				if !replace {
					return v, content
				}
				line, replaced = "Endpoint = "+strings.TrimSpace(replacement), true
			}
		}
		if replace {
			out = append(out, line)
		}
	}
	if !replace || !replaced {
		return "", content
	}
	return "", strings.Join(out, "\n")
}
func ExtractWireproxyEndpoint(content string) string {
	found, _ := scanWireproxyPeerEndpoint(content, "", false)
	return found
}
func ReplaceWireproxyEndpoint(content, newEndpoint string) string {
	_, updated := scanWireproxyPeerEndpoint(content, newEndpoint, true)
	return updated
}

// --- legacy fscarmen/warp-go detection, cleanup & uninstall ---
func UninstallWarp() error {
	logger.Info("Uninstalling WARP (wireproxy)...")
	_ = serviceMgr().RemoveUnit(context.Background(), servicemgrUnitSpec("wireproxy", DefaultWireproxyService))
	_, _ = PurgeLegacyFscarmenWarp()
	_ = os.Remove(DefaultWireproxyBin)
	_ = os.RemoveAll("/etc/wireproxy")
	logger.Success("WARP uninstallation completed.")
	return nil
}
func IsWindtfWireproxyBinary(binPath string) bool {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	f, err := os.Open(binPath)
	if err != nil {
		return false
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 32*1024*1024))
	return err == nil && bytes.Contains(buf, []byte("ResolveStrategy"))
}

type LegacyWarpPurgeEnv struct {
	LegacyFiles, LegacyGlobs, LegacyDirs, UnitFiles, StopServices []string
	StandardUnitPath, PrimaryBin, PrimaryConf                     string
	RunSystemctl                                                  func(args ...string) error
}

func defaultLegacyWarpPurgeEnv(env *LegacyWarpPurgeEnv) LegacyWarpPurgeEnv {
	var e LegacyWarpPurgeEnv
	if env != nil {
		e = *env
	}
	if env == nil || (env.LegacyFiles == nil && env.LegacyGlobs == nil) {
		e.LegacyFiles = []string{"/usr/bin/warp", "/usr/local/bin/warp", "/usr/bin/wireproxy", "/usr/bin/warp-go", "/usr/local/bin/warp-go", "/etc/systemd/system/warp-go.service", LegacyWireproxyConf, "/etc/wireguard/wgcf.conf", "/etc/wireguard/wgcf-account.toml"}
		e.LegacyGlobs = []string{"/etc/wireguard/proxy.conf*", "/etc/wireguard/wgcf*", "/etc/wireguard/warp*"}
	}
	if env == nil {
		e.LegacyDirs = []string{"/opt/warp-go"}
		e.UnitFiles = []string{DefaultWireproxyService, "/lib/systemd/system/wireproxy.service", "/usr/lib/systemd/system/wireproxy.service"}
		e.StopServices = []string{"wg-quick@wgcf", "warp-go", "warp-svc"}
	}
	e.StandardUnitPath = cmp.Or(strings.TrimSpace(e.StandardUnitPath), DefaultWireproxyService)
	e.PrimaryBin = cmp.Or(strings.TrimSpace(e.PrimaryBin), DefaultWireproxyBin)
	e.PrimaryConf = cmp.Or(strings.TrimSpace(e.PrimaryConf), DefaultWireproxyConf)
	if e.RunSystemctl == nil {
		e.RunSystemctl = defaultLegacyWarpSystemctl
	}
	return e
}
func defaultLegacyWarpSystemctl(args ...string) error {
	if len(args) == 0 {
		return nil
	}
	ctx, mgr := context.Background(), serviceMgr()
	switch args[0] {
	case "daemon-reload":
		return mgr.DaemonReload(ctx)
	case "stop":
		if len(args) >= 2 {
			return mgr.Stop(ctx, args[1])
		}
	case "disable":
		if len(args) >= 2 {
			return mgr.Disable(ctx, args[1])
		}
	}
	return nil
}
func isLegacyWireproxyUnitContent(content string) bool {
	return strings.Contains(content, "/usr/bin/wireproxy") || strings.Contains(content, LegacyWireproxyConf)
}
func collectLegacyFilesToCheck(e LegacyWarpPurgeEnv) []string {
	files := slices.Clone(e.LegacyFiles)
	for _, pattern := range e.LegacyGlobs {
		if matches, err := filepath.Glob(pattern); err == nil {
			for _, m := range matches {
				if !slices.Contains(files, m) {
					files = append(files, m)
				}
			}
		}
	}
	return files
}
func HasLegacyFscarmenWarp() bool { return HasLegacyFscarmenWarpWithEnv(nil) }
func HasLegacyFscarmenWarpWithEnv(env *LegacyWarpPurgeEnv) bool {
	e := defaultLegacyWarpPurgeEnv(env)
	if slices.ContainsFunc(collectLegacyFilesToCheck(e), func(p string) bool { _, err := os.Stat(p); return err == nil }) {
		return true
	}
	if slices.ContainsFunc(e.LegacyDirs, func(d string) bool { st, err := os.Stat(d); return err == nil && st.IsDir() }) {
		return true
	}
	if slices.ContainsFunc(e.UnitFiles, func(uf string) bool {
		raw, err := os.ReadFile(uf)
		return err == nil && isLegacyWireproxyUnitContent(string(raw))
	}) {
		return true
	}
	_, err := os.Stat(e.PrimaryBin)
	return err == nil && !IsWindtfWireproxyBinary(e.PrimaryBin)
}
func PurgeLegacyFscarmenWarp() (bool, error) { return PurgeLegacyFscarmenWarpWithEnv(nil) }
func PurgeLegacyFscarmenWarpWithEnv(env *LegacyWarpPurgeEnv) (bool, error) {
	e := defaultLegacyWarpPurgeEnv(env)
	changed := false
	for _, svc := range e.StopServices {
		_ = e.RunSystemctl("stop", svc)
		_ = e.RunSystemctl("disable", svc)
	}
	legacyUnitDetected := false
	for _, uf := range e.UnitFiles {
		if raw, err := os.ReadFile(uf); err == nil && isLegacyWireproxyUnitContent(string(raw)) {
			legacyUnitDetected = true
			if uf != e.StandardUnitPath && os.Remove(uf) == nil {
				changed = true
			}
		}
	}
	if legacyUnitDetected {
		_ = e.RunSystemctl("stop", "wireproxy")
		if err := writeWireproxySystemdUnit(e.StandardUnitPath, e.PrimaryBin, e.PrimaryConf); err != nil {
			return changed, fmt.Errorf("重写标准 wireproxy.service 失败: %w", err)
		}
		changed = true
	}
	for _, p := range collectLegacyFilesToCheck(e) {
		if _, err := os.Stat(p); err == nil && os.Remove(p) == nil {
			changed = true
		}
	}
	for _, d := range e.LegacyDirs {
		if _, err := os.Stat(d); err == nil && os.RemoveAll(d) == nil {
			changed = true
		}
	}
	if _, err := os.Stat(e.PrimaryBin); err == nil && !IsWindtfWireproxyBinary(e.PrimaryBin) && os.Remove(e.PrimaryBin) == nil {
		changed = true
	}
	if changed {
		_ = e.RunSystemctl("daemon-reload")
	}
	return changed, nil
}
func writeWireproxySystemdUnit(unitPath, wireproxyBin, confPath string) error {
	content := fmt.Sprintf("[Unit]\nDescription=WireProxy for WARP\nAfter=network.target\n\n[Service]\nType=simple\nExecStart=%s -s -c %s\nRestart=always\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n", wireproxyBin, confPath)
	return writeFileAtomic(unitPath, []byte(content), 0644)
}
