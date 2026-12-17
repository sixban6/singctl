// 文件职责：采集本地回环 Clash API 遥测快照、远端目标聚合脱敏、存量长连接精准踢断及配置文件热注入。
package telemetry

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"encoding/json"

	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox/clashapi"
)

const (
	DefaultControllerAddr = "127.0.0.1:9099"
	secretFileName        = ".telemetry_secret"
	maxHistoryPoints      = 30
	maxTopDomains         = 8
)

type RatePoint struct {
	Time    string `json:"time"`
	UpBps   int64  `json:"upBps"`
	DownBps int64  `json:"downBps"`
}

type ProtocolBreakdown struct {
	Hy2Connections     int   `json:"hy2Connections"`
	Hy2Bytes           int64 `json:"hy2Bytes"`
	RealityConnections int   `json:"realityConnections"`
	RealityBytes       int64 `json:"realityBytes"`
	OtherConnections   int   `json:"otherConnections"`
	OtherBytes         int64 `json:"otherBytes"`
}

type OutboundBreakdown struct {
	DirectConnections int   `json:"directConnections"`
	DirectBytes       int64 `json:"directBytes"`
	WarpConnections   int   `json:"warpConnections"`
	WarpBytes         int64 `json:"warpBytes"`
	OtherConnections  int   `json:"otherConnections"`
	OtherBytes        int64 `json:"otherBytes"`
}

type DomainStat struct {
	Domain      string `json:"domain"`
	Protocol    string `json:"protocol"`
	Outbound    string `json:"outbound"`
	Rule        string `json:"rule,omitempty"`
	Connections int    `json:"connections"`
	Bytes       int64  `json:"bytes"`
}

type ActiveDestinationGroup struct {
	Target        string `json:"target"`
	RootDomain    string `json:"rootDomain"`
	IsIP          bool   `json:"isIP"`
	Protocol      string `json:"protocol"`
	Outbound      string `json:"outbound"`
	Rule          string `json:"rule,omitempty"`
	Connections   int    `json:"connections"`
	UploadBytes   int64  `json:"uploadBytes"`
	DownloadBytes int64  `json:"downloadBytes"`
	TotalBytes    int64  `json:"totalBytes"`
}

type Snapshot struct {
	Enabled           bool              `json:"enabled"`
	Reachable         bool              `json:"reachable"`
	ControllerAddr    string            `json:"controllerAddr,omitempty"`
	Timestamp         string            `json:"timestamp"`
	UpBps             int64             `json:"upBps"`
	DownBps           int64             `json:"downBps"`
	UploadTotal       int64             `json:"uploadTotal"`
	DownloadTotal     int64             `json:"downloadTotal"`
	MemoryBytes       int64             `json:"memoryBytes,omitempty"`
	ActiveConnections int               `json:"activeConnections"`
	Protocols         ProtocolBreakdown `json:"protocols"`
	Outbounds         OutboundBreakdown `json:"outbounds"`
	TopDomains        []DomainStat      `json:"topDomains"`
	History           []RatePoint       `json:"history"`
	ActiveClientIPs   []string          `json:"-"`
	Message           string            `json:"message,omitempty"`
}

func EnsureSecret(configDir string) (string, error) {
	configDir = cmp.Or(strings.TrimSpace(configDir), constant.SingBoxConfigDir)
	secretPath := filepath.Join(configDir, secretFileName)
	if configDir != "" {
		if raw, err := os.ReadFile(secretPath); err == nil {
			if s := strings.TrimSpace(string(raw)); len(s) >= 16 {
				_ = os.Chmod(secretPath, 0600)
				return s, nil
			}
		}
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	sec := hex.EncodeToString(buf[:])
	if configDir != "" && os.MkdirAll(configDir, 0755) == nil {
		_ = fsx.WriteAtomic0600(secretPath, []byte(sec+"\n"))
	}
	return sec, nil
}

func ResolveConfig(singboxConfigPath string) (addr, secret string, enabled bool) {
	raw, err := os.ReadFile(cmp.Or(strings.TrimSpace(singboxConfigPath), constant.SingBoxConfigFile))
	if err != nil {
		return "", "", false
	}
	var parsed struct {
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
				Secret             string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return "", "", false
	}
	ctrl := strings.TrimSpace(parsed.Experimental.ClashAPI.ExternalController)
	return ctrl, strings.TrimSpace(parsed.Experimental.ClashAPI.Secret), ctrl != ""
}

func (c *Collector) resolveConfigSnapshot() (string, string, bool) {
	var rawPath string
	if c != nil {
		rawPath = c.ConfigPath
	}
	cfgPath := cmp.Or(strings.TrimSpace(rawPath), constant.SingBoxConfigFile)
	info, err := os.Stat(cfgPath)
	if err != nil {
		if c != nil {
			c.cfgMu.Lock()
			c.cachedCfgValid = false
			c.cfgMu.Unlock()
		}
		return "", "", false
	}
	if c == nil {
		return ResolveConfig(cfgPath)
	}
	statKey := configStatKey{path: cfgPath, size: info.Size(), modNano: info.ModTime().UnixNano()}
	c.cfgMu.RLock()
	if c.cachedCfgValid && c.cachedCfgKey == statKey {
		addr, sec, en := c.cachedAddr, c.cachedSecret, c.cachedEnabled
		c.cfgMu.RUnlock()
		return addr, sec, en
	}
	c.cfgMu.RUnlock()

	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if c.cachedCfgValid && c.cachedCfgKey == statKey {
		return c.cachedAddr, c.cachedSecret, c.cachedEnabled
	}
	c.cfgDiskReads.Add(1)
	addr, sec, en := ResolveConfig(cfgPath)
	c.cachedCfgKey, c.cachedAddr, c.cachedSecret, c.cachedEnabled, c.cachedCfgValid = statKey, addr, sec, en, true
	return addr, sec, en
}

func (c *Collector) ConfigDiskReads() int64 {
	if c == nil {
		return 0
	}
	return c.cfgDiskReads.Load()
}

func EnsureConfigTelemetry(singboxConfigPath string) (changed bool, addr, secret string, err error) {
	singboxConfigPath = cmp.Or(strings.TrimSpace(singboxConfigPath), constant.SingBoxConfigFile)
	raw, err := os.ReadFile(singboxConfigPath)
	if err != nil {
		return false, "", "", fmt.Errorf("读取 sing-box 配置失败: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, "", "", fmt.Errorf("解析 sing-box 配置失败: %w", err)
	}
	if doc == nil {
		return false, "", "", errors.New("sing-box 配置内容为空")
	}
	exp, _ := doc["experimental"].(map[string]any)
	if exp == nil {
		exp = make(map[string]any)
	}
	if clashAPI, _ := exp["clash_api"].(map[string]any); clashAPI != nil {
		eAddr, _ := clashAPI["external_controller"].(string)
		eSec, _ := clashAPI["secret"].(string)
		if isLoopbackAddr(eAddr) && strings.TrimSpace(eSec) != "" {
			return false, strings.TrimSpace(eAddr), strings.TrimSpace(eSec), nil
		}
	}
	sec, err := EnsureSecret(filepath.Dir(singboxConfigPath))
	if err != nil {
		return false, "", "", err
	}
	exp["clash_api"] = map[string]any{"external_controller": DefaultControllerAddr, "secret": sec}
	doc["experimental"] = exp
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, "", "", err
	}
	mode := os.FileMode(0600)
	if st, statErr := os.Stat(singboxConfigPath); statErr == nil {
		mode = st.Mode().Perm()
	}
	return true, DefaultControllerAddr, sec, fsx.WriteAtomic(singboxConfigPath, out, mode)
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type configStatKey struct {
	path          string
	size, modNano int64
}

type Collector struct {
	ConfigPath                    string
	HTTPClient                    *http.Client
	clashMu                       sync.Mutex
	clashClient                   *clashapi.Client
	clashBound                    *http.Client
	mu                            sync.Mutex
	lastSample                    time.Time
	lastUpTotal, lastDnTotal      int64
	lastUpBps, lastDnBps          int64
	history                       []RatePoint
	connCursors                   map[string]connRateCursor
	connLastTotalSample           time.Time
	connLastUpTotal, connLastDn   int64
	connLastUpBps, connLastDnBps  int64
	cfgMu                         sync.RWMutex
	cachedCfgKey                  configStatKey
	cachedAddr, cachedSecret      string
	cachedEnabled, cachedCfgValid bool
	cfgDiskReads                  atomic.Int64
}

func NewCollector(singboxConfigPath string) *Collector {
	return &Collector{
		ConfigPath:  singboxConfigPath,
		clashClient: clashapi.NewClient(clashapi.Options{ConfigPath: singboxConfigPath, RequestTimeout: 1500 * time.Millisecond}),
	}
}

func (c *Collector) clash() *clashapi.Client {
	if c == nil {
		return clashapi.NewClient(clashapi.Options{RequestTimeout: 1500 * time.Millisecond})
	}
	c.clashMu.Lock()
	defer c.clashMu.Unlock()
	if c.clashClient == nil || c.clashBound != c.HTTPClient {
		c.clashClient = clashapi.NewClient(clashapi.Options{ConfigPath: c.ConfigPath, RequestTimeout: 1500 * time.Millisecond, HTTPClient: c.HTTPClient})
		c.clashBound = c.HTTPClient
	}
	return c.clashClient
}

func (c *Collector) fetchVerifiedConnections(ctx context.Context) (addr, secret string, enabled bool, payload clashapi.ConnectionsSnapshot, err error) {
	addr, secret, enabled = c.resolveConfigSnapshot()
	if !enabled {
		return addr, secret, false, payload, errors.New("当前 sing-box 配置尚未开启本地流量遥测 (" + DefaultControllerAddr + ")")
	}
	if !isLoopbackAddr(addr) {
		return addr, secret, true, payload, errors.New("遥测地址非本地回环，已拒绝连接以保护安全")
	}
	payload, err = c.clash().ConnectionsAt(ctx, "http://"+addr, secret)
	if err == nil {
		return addr, secret, true, payload, nil
	}
	if se, ok := errors.AsType[*clashapi.StatusError](err); ok {
		return addr, secret, true, payload, fmt.Errorf("sing-box 遥测接口返回 HTTP %d", se.StatusCode)
	}
	if _, ok := errors.AsType[*clashapi.DecodeError](err); ok {
		return addr, secret, true, payload, errors.New("解析遥测数据失败")
	}
	return addr, secret, true, payload, errors.New("无法连接 sing-box 遥测接口，请确认 sing-box 正在运行")
}

func (c *Collector) Collect(ctx context.Context) Snapshot {
	now := time.Now()
	snap := Snapshot{Timestamp: now.Format(time.RFC3339), TopDomains: []DomainStat{}, History: []RatePoint{}}
	addr, _, enabled, payload, err := c.fetchVerifiedConnections(ctx)
	snap.Enabled, snap.ControllerAddr = enabled, addr
	if err != nil {
		snap.Message = err.Error()
		return snap
	}
	snap.Reachable, snap.UploadTotal, snap.DownloadTotal = true, payload.UploadTotal, payload.DownloadTotal
	snap.MemoryBytes, snap.ActiveConnections = payload.Memory, len(payload.Connections)
	snap.UpBps, snap.DownBps, snap.History = c.recordRateSample(now, payload.UploadTotal, payload.DownloadTotal)
	c.populateSnapshotBreakdowns(&snap, payload.Connections)
	return snap
}

func (c *Collector) recordRateSample(now time.Time, uploadTotal, downloadTotal int64) (int64, int64, []RatePoint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var upBps, dnBps int64
	if c.lastSample.IsZero() {
		c.lastSample, c.lastUpTotal, c.lastDnTotal = now, uploadTotal, downloadTotal
		c.history = append(c.history, RatePoint{Time: now.Format("15:04:05")})
	} else if dt := now.Sub(c.lastSample).Seconds(); dt >= 0.25 {
		if dUp, dDn := uploadTotal-c.lastUpTotal, downloadTotal-c.lastDnTotal; dUp >= 0 && dDn >= 0 {
			upBps, dnBps = int64(float64(dUp)/dt), int64(float64(dDn)/dt)
		}
		c.lastSample, c.lastUpTotal, c.lastDnTotal, c.lastUpBps, c.lastDnBps = now, uploadTotal, downloadTotal, upBps, dnBps
		c.history = append(c.history, RatePoint{Time: now.Format("15:04:05"), UpBps: upBps, DownBps: dnBps})
		if len(c.history) > maxHistoryPoints {
			c.history = c.history[len(c.history)-maxHistoryPoints:]
		}
	} else {
		upBps, dnBps = c.lastUpBps, c.lastDnBps
	}
	return upBps, dnBps, slices.Clone(c.history)
}

func addBucket(conns *int, bytes *int64, delta int64) { *conns++; *bytes += delta }

func (c *Collector) populateSnapshotBreakdowns(snap *Snapshot, conns []clashapi.Connection) {
	domainMap := make(map[string]*DomainStat, min(len(conns), 64))
	clientIPSet := make(map[string]struct{}, 8)
	for i := range conns {
		conn := &conns[i]
		if srcIP := strings.TrimSpace(conn.Metadata.SourceIP); srcIP != "" {
			clientIPSet[srcIP] = struct{}{}
		}
		tb, proto, outLabel := conn.Upload+conn.Download, classifyProtocol(conn.Metadata.Type), classifyOutbound(conn.Chains)
		switch proto {
		case "Hysteria2":
			addBucket(&snap.Protocols.Hy2Connections, &snap.Protocols.Hy2Bytes, tb)
		case "Reality":
			addBucket(&snap.Protocols.RealityConnections, &snap.Protocols.RealityBytes, tb)
		default:
			addBucket(&snap.Protocols.OtherConnections, &snap.Protocols.OtherBytes, tb)
		}
		switch outLabel {
		case "Direct":
			addBucket(&snap.Outbounds.DirectConnections, &snap.Outbounds.DirectBytes, tb)
		case "WARP":
			addBucket(&snap.Outbounds.WarpConnections, &snap.Outbounds.WarpBytes, tb)
		default:
			addBucket(&snap.Outbounds.OtherConnections, &snap.Outbounds.OtherBytes, tb)
		}
		target := cmp.Or(strings.TrimSpace(conn.Metadata.Host), strings.TrimSpace(conn.Metadata.DestinationIP), "unknown")
		if ex, ok := domainMap[target]; ok {
			ex.Connections++
			ex.Bytes += tb
		} else {
			domainMap[target] = &DomainStat{Domain: target, Protocol: proto, Outbound: outLabel, Rule: conn.Rule, Connections: 1, Bytes: tb}
		}
	}
	domains := make([]DomainStat, 0, len(domainMap))
	for _, d := range domainMap {
		domains = append(domains, *d)
	}
	slices.SortFunc(domains, func(a, b DomainStat) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(b.Connections, a.Connections))
	})
	if len(domains) > maxTopDomains {
		domains = domains[:maxTopDomains]
	}
	snap.TopDomains = domains
	for ip := range clientIPSet {
		snap.ActiveClientIPs = append(snap.ActiveClientIPs, ip)
	}
}

func (c *Collector) GetActiveDestinations(ctx context.Context, query, outboundFilter string) ([]ActiveDestinationGroup, error) {
	_, _, _, payload, err := c.fetchVerifiedConnections(ctx)
	if err != nil {
		return []ActiveDestinationGroup{}, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	obFilter := strings.ToUpper(strings.TrimSpace(outboundFilter))
	if obFilter == "DC" {
		obFilter = "DIRECT"
	}
	groupMap := make(map[string]*ActiveDestinationGroup)
	for _, conn := range payload.Connections {
		host, dstIP := strings.TrimSpace(conn.Metadata.Host), strings.TrimSpace(conn.Metadata.DestinationIP)
		target := cmp.Or(host, dstIP, "unknown")
		outLabel := classifyOutbound(conn.Chains)
		if target == "unknown" || (obFilter != "" && obFilter != "ALL" && !strings.EqualFold(outLabel, obFilter)) {
			continue
		}
		root := config.ExtractRootDomain(target)
		if q != "" && !strings.Contains(strings.ToLower(target), q) && !strings.Contains(strings.ToLower(root), q) &&
			!strings.Contains(strings.ToLower(dstIP), q) && !strings.Contains(strings.ToLower(conn.Rule), q) {
			continue
		}
		_, parseErr := netip.ParseAddr(target)
		key := target + "|" + outLabel
		if ex, ok := groupMap[key]; ok {
			ex.Connections++
			ex.UploadBytes, ex.DownloadBytes, ex.TotalBytes = ex.UploadBytes+conn.Upload, ex.DownloadBytes+conn.Download, ex.TotalBytes+conn.Upload+conn.Download
			ex.Rule = cmp.Or(ex.Rule, conn.Rule)
		} else {
			groupMap[key] = &ActiveDestinationGroup{
				Target: target, RootDomain: cmp.Or(root, target), IsIP: host == "" || parseErr == nil,
				Protocol: classifyProtocol(conn.Metadata.Type), Outbound: outLabel, Rule: conn.Rule,
				Connections: 1, UploadBytes: conn.Upload, DownloadBytes: conn.Download, TotalBytes: conn.Upload + conn.Download,
			}
		}
	}
	items := make([]ActiveDestinationGroup, 0, len(groupMap))
	for _, g := range groupMap {
		items = append(items, *g)
	}
	slices.SortFunc(items, func(a, b ActiveDestinationGroup) int {
		return cmp.Or(cmp.Compare(b.TotalBytes, a.TotalBytes), cmp.Compare(b.Connections, a.Connections), strings.Compare(a.Target, b.Target))
	})
	if len(items) > 100 {
		items = items[:100]
	}
	return items, nil
}

func (c *Collector) EvictMismatchedConnections(ctx context.Context, matchFn func(host, dstIP, rule, currentOutbound string) bool) (int, error) {
	if matchFn == nil {
		return 0, nil
	}
	addr, secret, enabled, payload, err := c.fetchVerifiedConnections(ctx)
	if !enabled || !isLoopbackAddr(addr) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	evicted, baseURL, clashCli := 0, "http://"+addr, c.clash()
	for _, conn := range payload.Connections {
		if conn.ID == "" || !matchFn(strings.TrimSpace(conn.Metadata.Host), strings.TrimSpace(conn.Metadata.DestinationIP), conn.Rule, classifyOutbound(conn.Chains)) {
			continue
		}
		delCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if clashCli.CloseConnectionAt(delCtx, baseURL, secret, conn.ID) == nil {
			evicted++
		}
		cancel()
	}
	return evicted, nil
}

func classifyProtocol(metaType string) string {
	lower := strings.ToLower(metaType)
	if strings.Contains(lower, "hysteria") {
		return "Hysteria2"
	}
	if strings.Contains(lower, "vless") || strings.Contains(lower, "reality") {
		return "Reality"
	}
	return "Other"
}

func classifyOutbound(chains []string) string {
	for _, ch := range chains {
		upper := strings.ToUpper(strings.TrimSpace(ch))
		if strings.Contains(upper, "WARP") {
			return "WARP"
		}
		if upper == "DC" || strings.Contains(upper, "DIRECT") {
			return "Direct"
		}
	}
	return "Direct"
}

func FormatRate(bps int64) string { return sysinfo.FormatRate(bps) }
func FormatBytes(b int64) string  { return sysinfo.FormatBytes(b) }
