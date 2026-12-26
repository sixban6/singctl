// 文件职责：提供 tailscaled Unix Socket LocalAPI 连接池客户端、候选端点过滤及 OpenWrt procd/ujail 进程沙盒管理。
package tailscale

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
)

const (
	DefaultTailscaledSocket, DefaultUjailBin, DefaultUjailCapsPath  = "/var/run/tailscale/tailscaled.sock", "/sbin/ujail", "/etc/capabilities/tailscale.json"
	DefaultUjailMarker, DefaultUjailMarkerV2, maxCandidateIPsPerFam = "# SINGCTL_UJAIL_SANDBOX", "# SINGCTL_UJAIL_SANDBOX_V2", 4
)

var (
	cgnatPrefix, thisNetPrefix        = netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8")
	ietfProtoPrefix, reservedV4Prefix = netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("240.0.0.0/4")
	nat64Prefix, discardV6Prefix      = netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("100::/64")
)

type PeerStatus struct {
	ID            string    `json:"id"`
	HostName      string    `json:"hostName"`
	DNSName       string    `json:"dnsName"`
	ShortName     string    `json:"shortName"`
	TailscaleIPs  []string  `json:"tailscaleIPs"`
	PrimaryRoutes []string  `json:"primaryRoutes,omitempty"`
	Online        bool      `json:"online"`
	Active        bool      `json:"active"`
	CurAddr       string    `json:"curAddr,omitempty"`
	Relay         string    `json:"relay,omitempty"`
	Addrs         []string  `json:"addrs,omitempty"`
	RxBytes       int64     `json:"rxBytes"`
	TxBytes       int64     `json:"txBytes"`
	LastHandshake time.Time `json:"lastHandshake,omitzero"`
}
type StatusSnapshot struct {
	BackendState string       `json:"backendState"`
	Self         PeerStatus   `json:"self"`
	Peers        []PeerStatus `json:"peers"`
}
type NetMapSnapshot struct {
	SelfEndpoints []string
	PeerEndpoints map[string][]string
	PacketFilter  *PacketFilterSnapshot
}
type PingResult struct {
	IP             string  `json:"IP"`
	Endpoint       string  `json:"Endpoint"`
	DERPRegionCode string  `json:"DERPRegionCode"`
	LatencySeconds float64 `json:"LatencySeconds"`
	Err            string  `json:"Err"`
}
type LocalAPIClient interface {
	Status(ctx context.Context) (*StatusSnapshot, error)
	NetMap(ctx context.Context) (*NetMapSnapshot, error)
	PingDisco(ctx context.Context, peerTSIP string) (*PingResult, error)
}
type UnixLocalAPIClient struct {
	SocketPath, TailscaleBin string
	NetMapRunner             func(ctx context.Context, binPath string) ([]byte, error)
	clientOnce               sync.Once
	httpClient               *http.Client
}

var defaultUnixLocalAPIClient = &UnixLocalAPIClient{}

func DefaultLocalAPIClient() LocalAPIClient { return defaultUnixLocalAPIClient }
func (c *UnixLocalAPIClient) HTTPClient() *http.Client {
	c.clientOnce.Do(func() {
		sock := cmp.Or(strings.TrimSpace(c.SocketPath), DefaultTailscaledSocket)
		c.httpClient = &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sock)
				}, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second}, Timeout: 8 * time.Second,
		}
	})
	return c.httpClient
}

type rawLocalPeer struct {
	ID, HostName, DNSName, CurAddr, Relay string
	TailscaleIPs, PrimaryRoutes, Addrs    []string
	Online, Active                        bool
	RxBytes, TxBytes                      int64
	LastHandshake                         time.Time
}

func toPeerStatus(r rawLocalPeer) PeerStatus {
	dns := strings.TrimSuffix(strings.TrimSpace(r.DNSName), ".")
	short, _, _ := strings.Cut(dns, ".")
	return PeerStatus{
		ID: strings.TrimSpace(r.ID), HostName: strings.TrimSpace(r.HostName), DNSName: dns,
		ShortName: cmp.Or(short, strings.TrimSpace(r.HostName), strings.TrimSpace(r.ID)), TailscaleIPs: slices.Clone(r.TailscaleIPs),
		PrimaryRoutes: slices.Clone(r.PrimaryRoutes), Online: r.Online, Active: r.Active, CurAddr: strings.TrimSpace(r.CurAddr),
		Relay: strings.TrimSpace(r.Relay), Addrs: slices.Clone(r.Addrs), RxBytes: r.RxBytes, TxBytes: r.TxBytes, LastHandshake: r.LastHandshake,
	}
}
func (c *UnixLocalAPIClient) doLocalJSON(ctx context.Context, op, method, path string, maxBytes int64, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://local-tailscaled.sock"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient().Do(req)
	if err != nil {
		return fmt.Errorf("localapi %s: %w", op, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return fmt.Errorf("read localapi %s: %w", op, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("localapi %s http %d: %s", op, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode localapi %s: %w", op, err)
	}
	return nil
}
func (c *UnixLocalAPIClient) Status(ctx context.Context) (*StatusSnapshot, error) {
	var raw struct {
		BackendState string
		Self         rawLocalPeer
		Peer         map[string]rawLocalPeer
	}
	if err := c.doLocalJSON(ctx, "status", http.MethodGet, "/localapi/v0/status", 4<<20, &raw); err != nil {
		return nil, err
	}
	peers := make([]PeerStatus, 0, len(raw.Peer))
	for _, p := range raw.Peer {
		peers = append(peers, toPeerStatus(p))
	}
	slices.SortFunc(peers, func(a, b PeerStatus) int {
		return cmp.Or(cmp.Compare(a.ShortName, b.ShortName), cmp.Compare(a.ID, b.ID))
	})
	return &StatusSnapshot{BackendState: strings.TrimSpace(raw.BackendState), Self: toPeerStatus(raw.Self), Peers: peers}, nil
}
func (c *UnixLocalAPIClient) NetMap(ctx context.Context) (*NetMapSnapshot, error) {
	bin := cmp.Or(strings.TrimSpace(c.TailscaleBin), FindInstalledTailscaleBin(), "tailscale")
	var rawBytes []byte
	var err error
	if c.NetMapRunner != nil {
		rawBytes, err = c.NetMapRunner(ctx, bin)
	} else {
		nmCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		rawBytes, err = exec.CommandContext(nmCtx, bin, "debug", "netmap").Output()
	}
	if err != nil {
		return nil, fmt.Errorf("tailscale debug netmap: %w", err)
	}
	var decoded struct {
		SelfNode struct{ Endpoints []string }
		Peers    []struct {
			StableID  string
			Endpoints []string
		}
	}
	if err := json.Unmarshal(rawBytes, &decoded); err != nil {
		return nil, fmt.Errorf("decode netmap: %w", err)
	}
	snap := &NetMapSnapshot{SelfEndpoints: slices.Clone(decoded.SelfNode.Endpoints), PeerEndpoints: make(map[string][]string, len(decoded.Peers)), PacketFilter: ParseNetmapPacketFilter(rawBytes)}
	for _, p := range decoded.Peers {
		if id := strings.TrimSpace(p.StableID); id != "" && len(p.Endpoints) > 0 {
			snap.PeerEndpoints[id] = slices.Clone(p.Endpoints)
		}
	}
	return snap, nil
}
func (c *UnixLocalAPIClient) PingDisco(ctx context.Context, peerTSIP string) (*PingResult, error) {
	var res PingResult
	if err := c.doLocalJSON(ctx, "ping", http.MethodPost, "/localapi/v0/ping?"+url.Values{"ip": {strings.TrimSpace(peerTSIP)}, "type": {"disco"}}.Encode(), 1<<20, &res); err != nil {
		return nil, err
	}
	return &res, nil
}
func parseEndpointAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}
func FilterPublicCandidateIPs(endpoints []string, selfIPs []netip.Addr) (v4, v6 []netip.Addr) {
	selfSet, seen := make(map[netip.Addr]struct{}, len(selfIPs)), make(map[netip.Addr]struct{}, len(endpoints))
	for _, ip := range selfIPs {
		if u := ip.Unmap(); u.IsValid() {
			selfSet[u] = struct{}{}
		}
	}
	for _, ep := range endpoints {
		addr, ok := parseEndpointAddr(ep)
		if !ok || !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
			(addr.Is4() && (cgnatPrefix.Contains(addr) || thisNetPrefix.Contains(addr) || ietfProtoPrefix.Contains(addr) || reservedV4Prefix.Contains(addr))) ||
			(addr.Is6() && (nat64Prefix.Contains(addr) || discardV6Prefix.Contains(addr))) {
			continue
		}
		if _, isSelf := selfSet[addr]; isSelf {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if addr.Is4() && len(v4) < maxCandidateIPsPerFam {
			v4 = append(v4, addr)
		} else if addr.Is6() && len(v6) < maxCandidateIPsPerFam {
			v6 = append(v6, addr)
		}
	}
	return v4, v6
}
func ExtractSelfIPs(status *StatusSnapshot, netmap *NetMapSnapshot, ifaceAddrs []netip.Addr) []netip.Addr {
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})
	addAddr := func(a netip.Addr) {
		if u := a.Unmap(); u.IsValid() {
			if _, dup := seen[u]; !dup {
				seen[u], out = struct{}{}, append(out, u)
			}
		}
	}
	for _, a := range ifaceAddrs {
		addAddr(a)
	}
	var rawLists [][]string
	if status != nil {
		rawLists = append(rawLists, status.Self.Addrs)
	}
	if netmap != nil {
		rawLists = append(rawLists, netmap.SelfEndpoints)
	}
	for _, rawList := range rawLists {
		for _, raw := range rawList {
			if a, ok := parseEndpointAddr(raw); ok {
				addAddr(a)
			}
		}
	}
	return out
}
func HostInterfaceAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, raw := range addrs {
		var ip net.IP
		switch v := raw.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			if parsed, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, parsed.Unmap())
			}
		}
	}
	return out
}
func MatchConfiguredPeer(rule config.TailscaleP2PPeerConfig, peers []PeerStatus, selfID string) (*PeerStatus, bool) {
	ruleID, ruleIP, ruleName := strings.TrimSpace(rule.ID), strings.TrimSpace(rule.TailscaleIP), strings.TrimSuffix(strings.TrimSpace(rule.Name), ".")
	find := func(pred func(PeerStatus) bool) (*PeerStatus, bool) {
		for i := range peers {
			if (selfID == "" || peers[i].ID != selfID) && pred(peers[i]) {
				cp := peers[i]
				return &cp, true
			}
		}
		return nil, false
	}
	for _, step := range []struct {
		ok   bool
		pred func(PeerStatus) bool
	}{
		{ruleID != "", func(p PeerStatus) bool { return p.ID == ruleID }},
		{ruleIP != "", func(p PeerStatus) bool { return slices.Contains(p.TailscaleIPs, ruleIP) }},
		{ruleName != "", func(p PeerStatus) bool {
			return strings.EqualFold(p.ShortName, ruleName) || strings.EqualFold(strings.TrimSuffix(p.DNSName, "."), ruleName) || strings.EqualFold(p.HostName, ruleName) || strings.EqualFold(p.ID, ruleName)
		}},
	} {
		if step.ok {
			if p, ok := find(step.pred); ok {
				return p, true
			}
		}
	}
	return nil, false
}

type UjailOptions struct {
	InitScriptPath, BackupPath, CapsFilePath, UjailBin, EnvBin, SocketPath string
	OpenWrtUjailSafe                                                       func() bool
	LookPath                                                               func(file string) (string, error)
	CapabilitiesProbe                                                      func(ctx context.Context, ujailBin string) bool
	EnvPassProbe                                                           func(ctx context.Context, ujailBin string) bool
	ServiceRunner                                                          func(ctx context.Context, script, action string) error
	ProbeFunc                                                              func(ctx context.Context, sockPath string) error
	ReadyTimeout                                                           time.Duration
}

func (o UjailOptions) runService(ctx context.Context, script, action string) error {
	if o.ServiceRunner != nil {
		return o.ServiceRunner(ctx, script, action)
	}
	if out, err := exec.CommandContext(ctx, script, action).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w (%s)", script, action, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func (o UjailOptions) probe(ctx context.Context, sockPath string) error {
	if o.ProbeFunc != nil {
		return o.ProbeFunc(ctx, sockPath)
	}
	client := &UnixLocalAPIClient{SocketPath: sockPath}
	defer client.HTTPClient().CloseIdleConnections()
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := client.Status(pCtx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(st.BackendState) == "" {
		return fmt.Errorf("empty BackendState in localapi status")
	}
	return nil
}
func BuildTailscaleCapabilitiesJSON() []byte {
	caps := []string{"CAP_NET_BIND_SERVICE", "CAP_NET_ADMIN", "CAP_NET_RAW"}
	raw, _ := json.MarshalIndent(struct {
		Bounding    []string `json:"bounding"`
		Effective   []string `json:"effective"`
		Ambient     []string `json:"ambient"`
		Permitted   []string `json:"permitted"`
		Inheritable []string `json:"inheritable"`
	}{caps, caps, caps, caps, caps}, "", "\t")
	return append(raw, '\n')
}
func ResolveUjailBin(explicit string, lookPath func(string) (string, error)) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("ujail binary not found at %s: %w", p, err)
		}
		return p, nil
	}
	for _, cand := range []string{DefaultUjailBin, "/usr/sbin/ujail"} {
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if p, err := lookPath("ujail"); err == nil && strings.TrimSpace(p) != "" {
		if _, statErr := os.Stat(p); statErr == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("ujail binary not found in /sbin/ujail, /usr/sbin/ujail or PATH")
}
func parseUjailHelpHasFlag(helpText, flag string) bool {
	trimmed := strings.TrimSpace(helpText)
	if trimmed == "" || (!strings.Contains(strings.ToLower(trimmed), "usage") && !strings.Contains(strings.ToLower(trimmed), "ujail")) {
		return true
	}
	for line := range strings.SplitSeq(trimmed, "\n") {
		lt := strings.TrimSpace(line)
		if strings.HasPrefix(lt, flag+" ") || strings.HasPrefix(lt, flag+"\t") || strings.Contains(lt, " "+flag+" ") || strings.Contains(lt, "\t"+flag+" ") {
			return true
		}
	}
	return false
}
func ParseUjailHelpSupportsCaps(helpText string) bool { return parseUjailHelpHasFlag(helpText, "-C") }
func ParseUjailHelpSupportsEnv(helpText string) bool  { return parseUjailHelpHasFlag(helpText, "-e") }

func isSafeProcdEnvPair(tok string) bool {
	k, v, ok := strings.Cut(tok, "=")
	if !ok || k == "" || v == "" {
		return false
	}
	for i := range len(k) {
		c := k[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	for i := range len(v) {
		c := v[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '/' || c == ':' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

func extractProcdEnvPairs(script string) []string {
	var order []string
	vals := make(map[string]string)
	for line := range strings.SplitSeq(script, "\n") {
		lt := strings.TrimSpace(line)
		var rest string
		switch {
		case strings.HasPrefix(lt, "procd_set_param env "):
			rest = strings.TrimPrefix(lt, "procd_set_param env ")
		case strings.HasPrefix(lt, "procd_append_param env "):
			rest = strings.TrimPrefix(lt, "procd_append_param env ")
		default:
			continue
		}
		for _, tok := range strings.Fields(rest) {
			if !isSafeProcdEnvPair(tok) {
				continue
			}
			k, _, _ := strings.Cut(tok, "=")
			if _, exists := vals[k]; !exists {
				order = append(order, k)
			}
			vals[k] = tok
		}
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, vals[k])
	}
	return out
}

func applyLegacyUjailEnvWrapper(script, envBin string, envPairs []string) string {
	if strings.TrimSpace(envBin) == "" || len(envPairs) == 0 {
		return script
	}
	lines := strings.Split(script, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "procd_set_param command ") {
			continue
		}
		idx := strings.Index(line, "/usr/sbin/tailscaled")
		if idx < 0 {
			continue
		}
		indentLen := len(line) - len(strings.TrimLeft(line, " \t"))
		lines[i] = line[:indentLen] + "procd_set_param command " + envBin + " " + strings.Join(envPairs, " ") + " " + line[idx:]
		break
	}
	res := strings.Join(lines, "\n")
	mounted := strings.Contains(res, " "+envBin+" ") || strings.Contains(res, " "+envBin+";") || strings.Contains(res, fmt.Sprintf("procd_add_jail_mount %q", envBin))
	if !mounted {
		mountLine := fmt.Sprintf("    [ -e %q ] && procd_add_jail_mount %q\n", envBin, envBin)
		if rwIdx := strings.Index(res, "procd_add_jail_mount_rw "); rwIdx >= 0 {
			if lineStart := strings.LastIndex(res[:rwIdx], "\n"); lineStart >= 0 {
				res = res[:lineStart+1] + mountLine + res[lineStart+1:]
			} else {
				res = mountLine + res
			}
		}
	}
	return res
}
// HasUjailSandboxMarker 检查 tailscale init 脚本是否包含 singctl 注入的 ujail 沙盒标记（V1 或 V2）。
func HasUjailSandboxMarker(initPath string) bool {
	p := cmp.Or(strings.TrimSpace(initPath), constant.TailscaleInitdScript)
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), DefaultUjailMarker)
}
func IsUjailAvailable() bool {
	if !sysinfo.IsOpenWrtUjailSafe() {
		return false
	}
	_, binErr := ResolveUjailBin("", exec.LookPath)
	_, initErr := os.Stat(constant.TailscaleInitdScript)
	return binErr == nil && initErr == nil
}
func ApplyUjailSandbox(ctx context.Context, enable bool, opts UjailOptions) (bool, error) {
	if enable {
		ujailSafe := sysinfo.IsOpenWrtUjailSafe
		if opts.OpenWrtUjailSafe != nil {
			ujailSafe = opts.OpenWrtUjailSafe
		}
		if !ujailSafe() {
			return false, fmt.Errorf("OpenWrt <= 21 存在旧版 libubox/ujail 24.855 天溢出缺陷 (FS#3943)，已禁用 Tailscale ujail 沙盒")
		}
	}
	initPath := cmp.Or(strings.TrimSpace(opts.InitScriptPath), constant.TailscaleInitdScript)
	backupPath := cmp.Or(strings.TrimSpace(opts.BackupPath), constant.TailscaleInitdScript+".singctl.bak")
	capsPath := cmp.Or(strings.TrimSpace(opts.CapsFilePath), DefaultUjailCapsPath)
	raw, err := os.ReadFile(initPath)
	if err != nil {
		if !enable && os.IsNotExist(err) {
			_ = os.Remove(capsPath)
			return false, nil
		}
		return false, fmt.Errorf("read tailscale init script: %w", err)
	}
	cur := string(raw)
	hasMarker, hasV2 := strings.Contains(cur, DefaultUjailMarker), strings.Contains(cur, DefaultUjailMarkerV2)
	if !enable {
		_ = os.Remove(capsPath)
		if !hasMarker {
			return false, nil
		}
		restoreBytes, err := os.ReadFile(backupPath)
		if err != nil {
			return false, fmt.Errorf("read tailscale init backup %s: %w", backupPath, err)
		}
		if err := os.WriteFile(initPath, restoreBytes, 0755); err != nil {
			return false, fmt.Errorf("restore init script: %w", err)
		}
		if err := opts.runService(ctx, initPath, "restart"); err != nil {
			return false, fmt.Errorf("restart tailscaled after disabling ujail: %w", err)
		}
		return true, nil
	}
	resolvedBin, err := ResolveUjailBin(opts.UjailBin, opts.LookPath)
	if err != nil {
		return false, err
	}
	var helpText string
	if opts.CapabilitiesProbe == nil || opts.EnvPassProbe == nil {
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, _ := exec.CommandContext(pCtx, resolvedBin, "-h").CombinedOutput()
		cancel()
		helpText = string(out)
	}
	supportsCaps, supportsEnv := ParseUjailHelpSupportsCaps(helpText), ParseUjailHelpSupportsEnv(helpText)
	if opts.CapabilitiesProbe != nil {
		supportsCaps = opts.CapabilitiesProbe(ctx, resolvedBin)
	}
	if opts.EnvPassProbe != nil {
		supportsEnv = opts.EnvPassProbe(ctx, resolvedBin)
	}
	if supportsCaps {
		if err := os.MkdirAll(filepath.Dir(capsPath), 0755); err != nil {
			return false, fmt.Errorf("create capabilities dir: %w", err)
		}
		if err := os.WriteFile(capsPath, BuildTailscaleCapabilitiesJSON(), 0644); err != nil {
			return false, fmt.Errorf("write capabilities file: %w", err)
		}
	} else {
		_ = os.Remove(capsPath)
	}
	envBin := cmp.Or(strings.TrimSpace(opts.EnvBin), "/usr/bin/env")
	envPairs := extractProcdEnvPairs(cur)
	_, envStatErr := os.Stat(envBin)
	needEnvWrap := !supportsEnv && len(envPairs) > 0 && envStatErr == nil
	var injected string
	if hasV2 {
		if !needEnvWrap {
			return false, nil
		}
		injected = applyLegacyUjailEnvWrapper(cur, envBin, envPairs)
		if injected == cur {
			return false, nil
		}
	} else {
		baseScript := cur
		if hasMarker {
			b, bErr := os.ReadFile(backupPath)
			if bErr != nil || strings.Contains(string(b), DefaultUjailMarker) {
				return false, fmt.Errorf("found legacy V1 ujail script without clean backup %s", backupPath)
			}
			baseScript = string(b)
		} else if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			if err := os.WriteFile(backupPath, raw, 0755); err != nil {
				return false, fmt.Errorf("backup init script: %w", err)
			}
		}
		idx := strings.LastIndex(baseScript, "procd_close_instance")
		if idx < 0 {
			return false, fmt.Errorf("unexpected tailscale init script layout: missing procd_close_instance")
		}
		jailLines := []string{"    mkdir -p /etc/tailscale /var/run/tailscale /var/lib/tailscale", "    " + DefaultUjailMarkerV2, "    procd_add_jail tailscale log procfs sysfs ronly"}
		if supportsCaps {
			jailLines = append(jailLines, fmt.Sprintf("    [ -f %q ] && procd_set_param capabilities %q", capsPath, capsPath), "    procd_set_param no_new_privs 1")
		}
		jailLines = append(jailLines,
			"    procd_add_jail_mount /usr/sbin/tailscaled /usr/sbin/tailscale /etc/ssl /etc/hosts /etc/resolv.conf",
			"    for _singctl_ro in /etc/ssl/certs /etc/ssl/cert.pem /etc/protocols /etc/services /etc/TZ /tmp/resolv.conf.d /usr/sbin/nft /usr/sbin/iptables /usr/sbin/ip6tables /usr/sbin/ipset /sbin/ip /usr/libexec/ip-full /bin/busybox /usr/bin/env; do",
			"        [ -e \"$_singctl_ro\" ] && procd_add_jail_mount \"$_singctl_ro\"",
			"    done",
			"    procd_add_jail_mount_rw /etc/tailscale /var/run/tailscale /var/lib/tailscale /dev/net/tun",
		)
		jailBlock := strings.Join(jailLines, "\n") + "\n"
		if lineStart := strings.LastIndex(baseScript[:idx], "\n"); lineStart >= 0 {
			injected = baseScript[:lineStart+1] + jailBlock + baseScript[lineStart+1:]
		} else {
			injected = jailBlock + baseScript
		}
		if needEnvWrap {
			injected = applyLegacyUjailEnvWrapper(injected, envBin, extractProcdEnvPairs(injected))
		}
	}
	if err := os.WriteFile(initPath, []byte(injected), 0755); err != nil {
		return false, fmt.Errorf("write ujail init script: %w", err)
	}
	rollback := func() { _ = os.WriteFile(initPath, raw, 0755); _ = opts.runService(ctx, initPath, "restart") }
	_ = opts.runService(ctx, initPath, "stop")
	_ = waitLocalAPIState(ctx, opts, 3*time.Second, false, 150*time.Millisecond)
	if err := opts.runService(ctx, initPath, "start"); err != nil {
		rollback()
		return false, fmt.Errorf("start jailed tailscaled failed (rolled back): %w", err)
	}
	if err := waitLocalAPIState(ctx, opts, cmp.Or(opts.ReadyTimeout, 8*time.Second), true, 200*time.Millisecond); err != nil {
		rollback()
		return false, fmt.Errorf("tailscaled LocalAPI unavailable under ujail (rolled back): %w", err)
	}
	return true, nil
}
func waitLocalAPIState(ctx context.Context, opts UjailOptions, maxWait time.Duration, wantReady bool, interval time.Duration) error {
	sockPath, deadline := cmp.Or(strings.TrimSpace(opts.SocketPath), DefaultTailscaledSocket), time.Now().Add(maxWait)
	var lastErr error
	for {
		err := opts.probe(ctx, sockPath)
		if (wantReady && err == nil) || (!wantReady && err != nil) {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			if wantReady {
				return fmt.Errorf("timeout waiting for %s (%v)", sockPath, lastErr)
			}
			return fmt.Errorf("timeout waiting for previous %s shutdown", sockPath)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}
