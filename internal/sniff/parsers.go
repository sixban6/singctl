// 文件职责：负责已知全网扫描器指纹库、内网过滤、IP 归一化、本机/远端嗅探信号采集与多源日志解析。
package sniff

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"singctl/internal/netdiag/ipgeo"
	"singctl/internal/telemetry"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type knownScannerCIDR struct {
	net *net.IPNet
	tag string
}

var (
	knownScannerCIDRsOnce sync.Once
	parsedScannerCIDRs    []knownScannerCIDR
	reNFTLogLine          = regexp.MustCompile(`SRC=([0-9a-fA-F:\.]+).*?DPT=([0-9]+)`)
	reIPv4Token           = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reNFTAddrToken        = regexp.MustCompile(`(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.]*|(?:\d{1,3}\.){3}\d{1,3}`)
	reNFTTimeout          = regexp.MustCompile(`timeout\s+([0-9a-zA-Z]+)`)
	reNFTExpires          = regexp.MustCompile(`expires\s+([0-9a-zA-Z]+)`)
	reFail2banLogIP       = regexp.MustCompile(`\b(?:Found|Ban)\s+([0-9a-fA-F:\.]+)`)
	reSingBoxSourceIP     = regexp.MustCompile(`"sourceIP"\s*:\s*"([^"]+)"`)
	reSSHInvalidUser      = regexp.MustCompile(`(?i)\bInvalid user\s+(\S*)\s+from\s+([0-9a-fA-F:\.]+)`)
	reSSHFailedInvalid    = regexp.MustCompile(`(?i)\bFailed\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+invalid user\s+(\S+)\s+from\s+([0-9a-fA-F:\.]+)`)
	reSSHFailedUser       = regexp.MustCompile(`(?i)\bFailed\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+(\S+)\s+from\s+([0-9a-fA-F:\.]+)`)
	reSSHMaxAuthInvalid   = regexp.MustCompile(`(?i)maximum authentication attempts exceeded for invalid user\s+(\S+)\s+from\s+([0-9a-fA-F:\.]+)`)
	reSSHMaxAuthUser      = regexp.MustCompile(`(?i)maximum authentication attempts exceeded for\s+(\S+)\s+from\s+([0-9a-fA-F:\.]+)`)
	reSSHInvalidPreauth   = regexp.MustCompile(`(?i)(?:Connection closed by|Connection reset by|Disconnected from)\s+invalid user\s+(\S+)\s+([0-9a-fA-F:\.]+)`)
	reSSHAuthPreauth      = regexp.MustCompile(`(?i)(?:Connection closed by|Connection reset by|Disconnected from)\s+authenticating user\s+(\S+)\s+([0-9a-fA-F:\.]+)`)
	reSSHPreauthAnon      = regexp.MustCompile(`(?i)(?:Connection closed by|Connection reset by|Received disconnect from)\s+([0-9a-fA-F:\.]+)\s+port\s+\d+.*\[preauth\]`)
	reSSHKexProbe         = regexp.MustCompile(`(?i)(?:Did not receive identification string from|kex_exchange_identification:.*?(?:connection from|with)|Unable to negotiate with|Bad protocol version identification.*?from)\s+([0-9a-fA-F:\.]+)`)
	ispTagRules           = []struct{ substr, tag string }{
		{"censys", "Censys 测绘"}, {"shodan", "Shodan 扫描"}, {"shadowserver", "Shadowserver"},
		{"expanse", "PaloAlto Expanse"}, {"palo alto", "PaloAlto Expanse"},
		{"rapid7", "Rapid7 Sonar"}, {"binaryedge", "BinaryEdge"},
		{"stretchoid", "Stretchoid 扫描"}, {"alphastrike", "AlphaStrike 扫描"},
	}
	defaultSSPortProbeRules = []SSPortProbeRule{
		{Port: 80, Vector: "HTTP/80 端口嗅探", Status: "masqueraded"},
		{Port: 9445, Vector: "TLS/443 伪装回落嗅探", Status: "masqueraded"},
		{Port: 443, Vector: "TLS/443 伪装回落嗅探", StateVector: map[string]string{"SYN-RECV": "TLS/443 握手探测", "TIME-WAIT": "TLS/443 握手探测"}, Status: "masqueraded"},
		{Port: 22, OnlyStates: []string{"SYN-RECV", "TIME-WAIT"}, Vector: "SSH/:22 端口试探", Status: "observing"},
		{Port: 2222, OnlyStates: []string{"SYN-RECV", "TIME-WAIT"}, Vector: "SSH/:2222 端口试探", Status: "observing"},
	}
	sectionAliases = map[string]string{
		"===SINGCTL_TRUSTED===": "trusted", "===SINGCTL_NFT===": "nft", "===NFT_V4===": "nft",
		"===SINGCTL_F2B===": "f2b", "===F2B===": "f2b", "===SINGCTL_KERN===": "kern",
		"===SINGCTL_SSH_AUTH===": "ssh_auth", "===SINGCTL_SS===": "ss", "===SS===": "ss",
	}
)

func initScannerFingerprints() {
	knownScannerCIDRsOnce.Do(func() {
		groups := []struct {
			tag   string
			cidrs []string
		}{
			{"Censys 测绘", []string{"162.142.125.0/24", "167.94.138.0/24", "167.94.145.0/24", "167.94.146.0/24", "199.45.154.0/24", "199.45.155.0/24", "206.168.34.0/24"}},
			{"Shodan 扫描", []string{"66.240.192.0/24", "66.240.205.0/24", "66.240.236.0/24", "71.6.135.0/24", "71.6.146.0/24", "71.6.158.0/24", "71.6.165.0/24", "71.6.167.0/24", "82.221.105.0/24", "85.25.43.0/24", "85.25.103.0/24", "93.120.27.0/24", "188.138.9.0/24", "198.20.69.0/24", "198.20.70.0/24", "198.20.87.0/24", "198.20.99.0/24"}},
			{"Shadowserver", []string{"64.62.156.0/24", "64.62.197.0/24", "74.82.47.0/24", "184.105.139.0/24", "184.105.143.0/24", "184.105.247.0/24", "216.218.206.0/24"}},
			{"PaloAlto Expanse", []string{"198.235.24.0/24", "205.210.31.0/24"}},
			{"Stretchoid 扫描", []string{"192.241.128.0/17"}},
			{"Rapid7 Sonar", []string{"71.6.232.0/24"}},
			{"BinaryEdge", []string{"45.143.200.0/24", "193.163.125.0/24"}},
			{"高频 SSH 爆破集群", []string{"218.92.0.0/16"}},
			{"高频探测段", []string{"115.236.113.0/24"}},
			{"云主机扫描段", []string{"159.203.0.0/16"}},
			{"恶意漏洞扫描段", []string{"91.92.240.0/21"}},
			{"恶意端口扫描段", []string{"193.142.146.0/24", "45.148.10.0/24", "194.26.135.0/24", "79.124.58.0/24", "79.124.60.0/24"}},
			{"Tor/匿名扫描出口", []string{"185.220.101.0/24"}},
		}
		for _, g := range groups {
			for _, c := range g.cidrs {
				if _, ipNet, err := net.ParseCIDR(c); err == nil && ipNet != nil {
					parsedScannerCIDRs = append(parsedScannerCIDRs, knownScannerCIDR{net: ipNet, tag: g.tag})
				}
			}
		}
	})
}
func MatchScannerTag(ipStr, isp string) string {
	initScannerFingerprints()
	if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
		for _, item := range parsedScannerCIDRs {
			if item.net.Contains(ip) {
				return item.tag
			}
		}
	}
	lowerISP := strings.ToLower(isp)
	for _, r := range ispTagRules {
		if strings.Contains(lowerISP, r.substr) {
			return r.tag
		}
	}
	return ""
}
func ComputeSubnetCIDR(ipStr string) string { return ipgeo.ComputeSubnetCIDR(ipStr) }
func IsIgnoredInternalIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
			v4[0] == 255
	}
	return false
}
func NormalizeIPString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	} else if len(s) > 7 && strings.EqualFold(s[:7], "::ffff:") {
		if host, _, err := net.SplitHostPort(s[7:]); err == nil && host != "" {
			s = host
		} else {
			s = s[7:]
		}
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if len(s) > 7 && strings.EqualFold(s[:7], "::ffff:") {
		s = s[7:]
	}
	if pct := strings.IndexByte(s, '%'); pct > 0 {
		s = s[:pct]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
func formatSniffTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format(TimeLayout)
}
func statusPriority(status string) int {
	return cmp.Or(map[string]int{"banned": 3, "masqueraded": 2}[status], 1)
}

type SSPortProbeRule struct {
	Port        int
	OnlyStates  []string
	Vector      string
	StateVector map[string]string
	Status      string
}

func DefaultSSPortProbeRules() []SSPortProbeRule { return slices.Clone(defaultSSPortProbeRules) }

type SSProbeItem struct {
	IP, Vector, Status string
	Hits               int
}
type NFTSetEntry struct {
	IP         string
	ObservedAt time.Time
}
type SSHAuthEvent struct {
	Timestamp time.Time
	IP        string
	Username  string
	EventType string
}
type Fail2banTimeInfo struct {
	First, Last time.Time
	Hits        int
}

func ParseSSHAuthEvents(raw string, refNow time.Time) []SSHAuthEvent {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if refNow.IsZero() {
		refNow = time.Now()
	}
	var out []SSHAuthEvent
	appendEvent := func(line, rawIP, user, evType string) {
		ip := NormalizeIPString(rawIP)
		if ip == "" || IsIgnoredInternalIP(ip) {
			return
		}
		ts := ParseLogLineTimestamp(line, refNow)
		if ts.IsZero() {
			ts = refNow
		}
		out = append(out, SSHAuthEvent{
			Timestamp: ts,
			IP:        ip,
			Username:  sanitizeSSHUsername(user),
			EventType: evType,
		})
	}
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.Contains(trimmed, "Accepted ") {
			continue
		}
		switch {
		case reSSHFailedInvalid.MatchString(trimmed):
			m := reSSHFailedInvalid.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "invalid_user")
		case reSSHMaxAuthInvalid.MatchString(trimmed):
			m := reSSHMaxAuthInvalid.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "invalid_user")
		case reSSHInvalidPreauth.MatchString(trimmed):
			m := reSSHInvalidPreauth.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "invalid_user")
		case reSSHInvalidUser.MatchString(trimmed):
			m := reSSHInvalidUser.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "invalid_user")
		case reSSHFailedUser.MatchString(trimmed):
			m := reSSHFailedUser.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "failed_auth")
		case reSSHMaxAuthUser.MatchString(trimmed):
			m := reSSHMaxAuthUser.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "failed_auth")
		case reSSHAuthPreauth.MatchString(trimmed):
			m := reSSHAuthPreauth.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[2], m[1], "preauth_disconnect")
		case reSSHPreauthAnon.MatchString(trimmed):
			m := reSSHPreauthAnon.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[1], "", "preauth_disconnect")
		case reSSHKexProbe.MatchString(trimmed):
			m := reSSHKexProbe.FindStringSubmatch(trimmed)
			appendEvent(trimmed, m[1], "", "kex_probe")
		}
	}
	return out
}

func sanitizeSSHUsername(raw string) string {
	u := strings.TrimSpace(raw)
	if len(u) > 64 {
		u = u[:64]
	}
	return u
}

func (t *Tracker) triggerBackgroundSystemHarvestIfNeeded() {
	t.mu.RLock()
	enableProbe, lastHarvest := t.EnableSystemProbe, t.lastSystemHarvest
	t.mu.RUnlock()
	if !enableProbe || (!lastHarvest.IsZero() && time.Since(lastHarvest) < systemHarvestMinDT) || !t.systemBgRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer t.systemBgRunning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		t.maybeHarvestSystemSources(ctx, false)
	}()
}
func (t *Tracker) triggerBackgroundRemoteHarvestIfNeeded() {
	t.mu.RLock()
	rp, enableProbe := t.remote, t.EnableSystemProbe
	t.mu.RUnlock()
	if !enableProbe || rp == nil || rp.ListTargets == nil || rp.Exec == nil || !t.remoteBgRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer t.remoteBgRunning.Store(false)
		if nodes, err := rp.ListTargets(); err == nil && len(nodes) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			t.maybeHarvestRemoteTargets(ctx, nodes, "all", false)
		}
	}()
}
func (t *Tracker) maybeHarvestSystemSources(ctx context.Context, force bool) {
	now := time.Now()
	t.mu.Lock()
	if !t.EnableSystemProbe || (!force && !t.lastSystemHarvest.IsZero() && now.Sub(t.lastSystemHarvest) < systemHarvestMinDT) {
		t.mu.Unlock()
		return
	}
	t.lastSystemHarvest = now
	t.ensureNodeMetaLocked("local").lastHarvest = now
	t.bumpDataRevLocked()
	t.mu.Unlock()
	hCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if _, err := exec.LookPath("nft"); err == nil {
		if out, err := exec.CommandContext(hCtx, "nft", "list", "set", "inet", "security", "blocklist_ip4").Output(); err == nil {
			if entries := ParseNFTSetEntries(string(out), now); len(entries) > 0 {
				t.mu.Lock()
				t.recordNFTAndSSLocked("local", "本机网关", entries, nil, now)
				t.mu.Unlock()
			}
		}
	}
	harvestNFTKernelLogs(hCtx, t)
	if _, err := exec.LookPath("fail2ban-client"); err == nil {
		var f2bTimeMap map[string]Fail2banTimeInfo
		if raw, err := ReadTailBytes("/var/log/fail2ban.log", 64*1024); err == nil && len(raw) > 0 {
			f2bTimeMap = ParseFail2banLogTimestamps(string(raw), now)
		}
		for _, jail := range []string{"sshd", "recidive"} {
			if out, err := exec.CommandContext(hCtx, "fail2ban-client", "status", jail).Output(); err == nil {
				t.recordFail2banIPs("local", "本机网关", ParseFail2banBannedIPs(string(out)), f2bTimeMap)
			}
		}
	}
	if _, err := exec.LookPath("ss"); err == nil {
		if out, err := exec.CommandContext(hCtx, "ss", "-tan").Output(); err == nil {
			if probes := ParseSSExternalProbes(string(out)); len(probes) > 0 {
				probeNow := time.Now()
				t.mu.Lock()
				t.recordNFTAndSSLocked("local", "本机网关", nil, probes, probeNow)
				t.mu.Unlock()
			}
		}
	}
}
func (t *Tracker) recordNFTAndSSLocked(nodeID, nodeName string, entries []NFTSetEntry, probes []SSProbeItem, probeNow time.Time) {
	for _, ent := range entries {
		if !IsIgnoredInternalIP(ent.IP) {
			t.observeNodeAtLocked(nodeID, nodeName, ent.IP, "高危端口扫描拦截", "banned", 1, true, ent.ObservedAt, ent.ObservedAt)
		}
	}
	for _, p := range probes {
		if !IsIgnoredInternalIP(p.IP) {
			t.observeNodeAtLocked(nodeID, nodeName, p.IP, p.Vector, p.Status, p.Hits, true, time.Time{}, probeNow)
		}
	}
}
func (t *Tracker) recordFail2banIPs(nodeID, nodeName string, ips []string, f2bTimes map[string]Fail2banTimeInfo) {
	if len(ips) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, ip := range ips {
		if IsIgnoredInternalIP(ip) {
			continue
		}
		var ft, lt time.Time
		hits := 3
		if info, ok := f2bTimes[ip]; ok {
			ft, lt, hits = info.First, info.Last, max(hits, info.Hits)
		}
		t.observeNodeAtLocked(nodeID, nodeName, ip, "SSH 暴力破解", "banned", hits, true, ft, lt)
	}
}
func (t *Tracker) maybeHarvestRemoteTargets(ctx context.Context, remoteNodes []RemoteTarget, nodeScope string, force bool) {
	t.mu.RLock()
	rp := t.remote
	t.mu.RUnlock()
	if rp == nil || rp.Exec == nil {
		return
	}
	now := time.Now()
	var targets []RemoteTarget
	t.mu.Lock()
	for _, fn := range remoteNodes {
		if !fn.Enabled || (nodeScope != "all" && fn.ID != nodeScope) {
			continue
		}
		meta := t.ensureNodeMetaLocked(fn.ID)
		if force || meta.lastHarvest.IsZero() || now.Sub(meta.lastHarvest) >= fleetHarvestMinDT {
			meta.lastHarvest = now
			targets = append(targets, fn)
		}
	}
	if len(targets) > 0 {
		t.bumpDataRevLocked()
	}
	t.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	script := fmt.Sprintf("TELEMETRY_ADDR=%q\n%s", cmp.Or(strings.TrimSpace(rp.TelemetryAddr), telemetry.DefaultControllerAddr), remoteHarvestScriptBody)
	batchCtx, batchCancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 15*time.Second)
	defer batchCancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, fn := range targets {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			rCtx, cancel := context.WithTimeout(batchCtx, 10*time.Second)
			defer cancel()
			out, _, err := rp.Exec(rCtx, fn, script)
			t.mu.Lock()
			meta := t.ensureNodeMetaLocked(fn.ID)
			if err != nil {
				meta.lastError = err.Error()
				t.bumpDataRevLocked()
				t.mu.Unlock()
				return
			}
			if meta.lastError != "" {
				meta.lastError = ""
				t.bumpDataRevLocked()
			}
			t.mu.Unlock()
			t.IngestRemoteSniffOutput(fn.ID, cmp.Or(fn.Name, fn.ID), out)
		})
	}
	wg.Wait()
}
func (t *Tracker) IngestRemoteSniffOutput(nodeID, nodeName, raw string) {
	secs := map[string]*strings.Builder{"trusted": {}, "nft": {}, "f2b": {}, "kern": {}, "ssh_auth": {}, "ss": {}}
	cur := ""
	for line := range strings.SplitSeq(raw, "\n") {
		if next, ok := sectionAliases[strings.TrimSpace(line)]; ok {
			cur = next
			continue
		}
		if b := secs[cur]; b != nil {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if trustedStr := secs["trusted"].String(); trustedStr != "" {
		var clientIPs []string
		for _, m := range reSingBoxSourceIP.FindAllStringSubmatch(trustedStr, -1) {
			if len(m) == 2 && m[1] != "" {
				clientIPs = append(clientIPs, m[1])
			}
		}
		if len(clientIPs) > 0 {
			t.MarkTrustedClientIPs(clientIPs...)
		}
	}
	now := time.Now()
	nftEntries, f2bStr, ssProbes := ParseNFTSetEntries(secs["nft"].String(), now), secs["f2b"].String(), ParseSSExternalProbes(secs["ss"].String())
	if len(nftEntries) > 0 || len(ssProbes) > 0 {
		t.mu.Lock()
		t.recordNFTAndSSLocked(nodeID, nodeName, nftEntries, ssProbes, now)
		t.mu.Unlock()
	}
	t.recordFail2banIPs(nodeID, nodeName, ParseFail2banBannedIPs(f2bStr), ParseFail2banLogTimestamps(f2bStr, now))
	if kernStr := secs["kern"].String(); kernStr != "" {
		ingestNFTKernelLogContent(t, nodeID, nodeName, kernStr, now)
	}
	if sshAuthStr := secs["ssh_auth"].String(); sshAuthStr != "" {
		if evs := ParseSSHAuthEvents(sshAuthStr, now); len(evs) > 0 {
			if eng := t.SlowScanEngine(); eng != nil {
				eng.IngestEvents(nodeID, evs)
				t.mu.Lock()
				t.bumpDataRevLocked()
				t.mu.Unlock()
			}
		}
	}
}
func ParseNFTDuration(s string) time.Duration {
	if s = strings.TrimSpace(s); s == "" || strings.HasPrefix(s, "-") {
		return 0
	}
	const maxNFTDays = 3650
	var total time.Duration
	if before, after, hasDay := strings.Cut(s, "d"); hasDay {
		days, err := strconv.Atoi(before)
		if err != nil || days <= 0 {
			return 0
		}
		total += time.Duration(min(days, maxNFTDays)) * 24 * time.Hour
		s = after
	}
	if s != "" && !strings.HasPrefix(s, "-") {
		if rem, err := time.ParseDuration(s); err == nil && rem > 0 {
			total += min(rem, maxNFTDays*24*time.Hour)
		}
	}
	return max(0, total)
}
func ParseNFTSetEntries(raw string, refNow time.Time) []NFTSetEntry {
	seen, out := make(map[string]struct{}), make([]NFTSetEntry, 0, 32)
	remaining := raw
	for {
		_, rest, ok := strings.Cut(remaining, "elements = {")
		if !ok {
			break
		}
		sub, after, hasClose := strings.Cut(rest, "}")
		if hasClose {
			remaining = after
		} else {
			remaining = ""
		}
		for part := range strings.SplitSeq(sub, ",") {
			part = strings.TrimSpace(part)
			tok := reNFTAddrToken.FindString(part)
			if tok == "" {
				tok = reIPv4Token.FindString(part)
			}
			ip := NormalizeIPString(tok)
			if part == "" || tok == "" || strings.Contains(part, tok+"/") || ip == "" {
				continue
			}
			if _, exists := seen[ip]; exists {
				continue
			}
			seen[ip] = struct{}{}
			var observedAt time.Time
			timeoutDur := 7 * 24 * time.Hour
			if tm := reNFTTimeout.FindStringSubmatch(part); len(tm) == 2 {
				if d := ParseNFTDuration(tm[1]); d > 0 {
					timeoutDur = d
				}
			}
			if em := reNFTExpires.FindStringSubmatch(part); len(em) == 2 {
				if expDur := ParseNFTDuration(em[1]); expDur > 0 && timeoutDur >= expDur {
					if age := timeoutDur - expDur; age <= sniffEntryTTL {
						observedAt = refNow.Add(-age)
					} else {
						continue
					}
				}
			}
			out = append(out, NFTSetEntry{IP: ip, ObservedAt: observedAt})
		}
	}
	return out
}
func updateMinMaxTime(first, last *time.Time, ts time.Time) {
	if ts.IsZero() {
		return
	}
	if first.IsZero() || ts.Before(*first) {
		*first = ts
	}
	if last.IsZero() || ts.After(*last) {
		*last = ts
	}
}
func ParseFail2banLogTimestamps(raw string, refNow time.Time) map[string]Fail2banTimeInfo {
	out := make(map[string]Fail2banTimeInfo)
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 20 {
			continue
		}
		m := reFail2banLogIP.FindStringSubmatch(trimmed)
		if len(m) != 2 {
			continue
		}
		ip := NormalizeIPString(m[1])
		if ip == "" || IsIgnoredInternalIP(ip) {
			continue
		}
		ts, err := time.ParseInLocation(TimeLayout, trimmed[:19], refNow.Location())
		if err != nil {
			ts = ParseLogLineTimestamp(trimmed, refNow)
			if ts.IsZero() {
				continue
			}
		}
		info := out[ip]
		info.Hits++
		updateMinMaxTime(&info.First, &info.Last, ts)
		out[ip] = info
	}
	return out
}
func ParseLogLineTimestamp(line string, refNow time.Time) time.Time {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < 15 {
		return time.Time{}
	}
	if firstSpace := strings.IndexByte(trimmed, ' '); firstSpace > 18 {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if ts, err := time.Parse(layout, trimmed[:firstSpace]); err == nil {
				return ts
			}
		}
	}
	ts, err := time.ParseInLocation(time.Stamp, trimmed[:15], refNow.Location())
	if err != nil {
		return time.Time{}
	}
	withYear := time.Date(refNow.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, refNow.Location())
	if withYear.After(refNow.Add(24 * time.Hour)) {
		withYear = withYear.AddDate(-1, 0, 0)
	}
	return withYear
}
func harvestNFTKernelLogs(ctx context.Context, t *Tracker) {
	var content string
	for _, logPath := range []string{"/var/log/kern.log", "/var/log/syslog", "/var/log/messages"} {
		if raw, err := ReadTailBytes(logPath, 64*1024); err == nil && len(raw) > 0 {
			content = string(raw)
			break
		}
	}
	if content == "" {
		if out, err := exec.CommandContext(ctx, "dmesg").Output(); err == nil && len(out) > 0 {
			if len(out) > 64*1024 {
				out = out[len(out)-64*1024:]
				if nl := bytes.IndexByte(out, '\n'); nl >= 0 {
					out = out[nl+1:]
				} else {
					out = nil
				}
			}
			content = string(out)
		}
	}
	if content != "" {
		ingestNFTKernelLogContent(t, "local", "本机网关", content, time.Now())
	}
}
func classifyNFTLogVector(line, port string) (vector string, prio int) {
	switch {
	case strings.Contains(line, "SSH DailyLimit IPv4"):
		return "SSH 单日连接超限 (IPv4)", 4
	case strings.Contains(line, "SSH DailyLimit IPv6"):
		return "SSH 单日连接超限 (IPv6)", 4
	case strings.Contains(line, "SSH RateLimit IPv4"):
		return "SSH 速率超限 (IPv4)", 3
	case strings.Contains(line, "SSH RateLimit IPv6"):
		return "SSH 速率超限 (IPv6)", 3
	case port != "":
		return fmt.Sprintf("高危端口扫描 (:%s)", port), 1
	default:
		return "高危端口扫描", 0
	}
}

func ingestNFTKernelLogContent(t *Tracker, nodeID, nodeName, content string, refNow time.Time) {
	type nftHitAgg struct {
		hits                int
		port, vector        string
		vectorPrio          int
		firstTime, lastTime time.Time
	}
	aggByIP := make(map[string]*nftHitAgg)
	for line := range strings.SplitSeq(content, "\n") {
		if !strings.Contains(line, "[NFT]") {
			continue
		}
		m := reNFTLogLine.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		ip := NormalizeIPString(m[1])
		if ip == "" || IsIgnoredInternalIP(ip) {
			continue
		}
		ts := ParseLogLineTimestamp(line, refNow)
		vec, prio := classifyNFTLogVector(line, m[2])
		agg, exists := aggByIP[ip]
		if !exists {
			agg = &nftHitAgg{port: m[2], vector: vec, vectorPrio: prio}
			aggByIP[ip] = agg
		} else if prio >= agg.vectorPrio {
			agg.vector, agg.vectorPrio = vec, prio
		}
		agg.hits++
		agg.port = cmp.Or(m[2], agg.port)
		updateMinMaxTime(&agg.firstTime, &agg.lastTime, ts)
	}
	if len(aggByIP) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for ip, agg := range aggByIP {
		t.observeNodeAtLocked(nodeID, nodeName, ip, cmp.Or(agg.vector, "高危端口扫描"), "banned", agg.hits, true, agg.firstTime, agg.lastTime)
	}
}
func ReadTailBytes(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return nil, err
	}
	size, offset := st.Size(), int64(0)
	if size > maxBytes {
		offset = size - maxBytes
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, size-offset)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF && n == 0 {
		return nil, err
	}
	res := buf[:n]
	if offset > 0 {
		nl := bytes.IndexByte(res, '\n')
		if nl < 0 {
			return nil, nil
		}
		res = res[nl+1:]
	}
	return res, nil
}
func ParseFail2banBannedIPs(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for line := range strings.SplitSeq(raw, "\n") {
		if _, rest, found := strings.Cut(line, "Banned IP list:"); found {
			for tok := range strings.FieldsSeq(rest) {
				if ip := NormalizeIPString(tok); ip != "" {
					if _, ok := seen[ip]; !ok {
						seen[ip] = struct{}{}
						out = append(out, ip)
					}
				}
			}
		}
	}
	return out
}
func ParseSSExternalProbes(raw string) []SSProbeItem {
	return ParseSSExternalProbesWithRules(raw, defaultSSPortProbeRules)
}
func ParseSSExternalProbesWithRules(raw string, rules []SSPortProbeRule) []SSProbeItem {
	rulesByPort := make(map[int]SSPortProbeRule, len(rules))
	for _, r := range rules {
		rulesByPort[r.Port] = r
	}
	byIP := make(map[string]*SSProbeItem)
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] == "LISTEN" || fields[0] == "State" {
			continue
		}
		var localPort int
		if idx := strings.LastIndex(fields[3], ":"); idx >= 0 && idx+1 < len(fields[3]) {
			localPort, _ = strconv.Atoi(fields[3][idx+1:])
		}
		peerIP := NormalizeIPString(fields[4])
		rule, ok := rulesByPort[localPort]
		if !ok || peerIP == "" || IsIgnoredInternalIP(peerIP) || (len(rule.OnlyStates) > 0 && !slices.Contains(rule.OnlyStates, fields[0])) {
			continue
		}
		vec := cmp.Or(rule.StateVector[fields[0]], rule.Vector)
		if vec == "" {
			continue
		}
		if existing, exists := byIP[peerIP]; exists {
			existing.Hits++
		} else {
			byIP[peerIP] = &SSProbeItem{IP: peerIP, Vector: vec, Status: rule.Status, Hits: 1}
		}
	}
	out := make([]SSProbeItem, 0, len(byIP))
	for _, v := range byIP {
		out = append(out, *v)
	}
	return out
}
