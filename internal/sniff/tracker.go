// 文件职责：定义外部活跃嗅探追踪核心结构（Tracker 及三维态势汇总模型）、快照构建与 0600 异步持久化。
package sniff

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"net"
	"os"
	"singctl/internal/common/fsx"
	"singctl/internal/netdiag/ipgeo"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxTrackedSniffIPs   = 1000
	sniffEntryTTL        = 24 * time.Hour
	trustedClientTTL     = 2 * time.Hour
	systemHarvestMinDT   = 15 * time.Second
	fleetHarvestMinDT    = 5 * time.Minute
	sniffSaveMinDT       = 60 * time.Second
	TimeLayout           = "2006-01-02 15:04:05"
	BanSourceManualSniff = "manual_sniff"
)

type NodeRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host,omitempty"`
}
type NodeSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Host          string `json:"host,omitempty"`
	Online        bool   `json:"online"`
	TotalSniffIPs int    `json:"totalSniffIPs"`
	TotalSubnets  int    `json:"totalSubnets"`
	TotalBanned   int    `json:"totalBanned"`
	LastHarvestAt string `json:"lastHarvestAt,omitempty"`
	Error         string `json:"error,omitempty"`
}
type IPStat struct {
	IP                   string    `json:"ip"`
	Subnet               string    `json:"subnet"`
	Hits                 int       `json:"hits"`
	Vector               string    `json:"vector"`
	Status               string    `json:"status"`
	Country              string    `json:"country,omitempty"`
	CountryCode          string    `json:"countryCode,omitempty"`
	Flag                 string    `json:"flag,omitempty"`
	Geo                  string    `json:"geo,omitempty"`
	ISP                  string    `json:"isp,omitempty"`
	ScannerTag           string    `json:"scannerTag,omitempty"`
	ThreatType           string    `json:"threatType,omitempty"`
	ThreatTypes          []string  `json:"threatTypes,omitempty"`
	DistinctInvalidUsers int       `json:"distinctInvalidUsers,omitempty"`
	SSHEvents24h         int       `json:"sshEvents24h,omitempty"`
	FirstSeen            string    `json:"firstSeen"`
	LastSeen             string    `json:"lastSeen"`
	Nodes                []NodeRef `json:"nodes,omitempty"`
}
type SubnetStat struct {
	CIDR        string    `json:"cidr"`
	UniqueIPs   int       `json:"uniqueIPs"`
	TotalHits   int       `json:"totalHits"`
	BannedCount int       `json:"bannedCount"`
	Status      string    `json:"status"`
	Country     string    `json:"country,omitempty"`
	CountryCode string    `json:"countryCode,omitempty"`
	Flag        string    `json:"flag,omitempty"`
	ISP         string    `json:"isp,omitempty"`
	ScannerTag  string    `json:"scannerTag,omitempty"`
	SampleIPs   []string  `json:"sampleIPs,omitempty"`
	FirstSeen   string    `json:"firstSeen"`
	LastSeen    string    `json:"lastSeen"`
	Nodes       []NodeRef `json:"nodes,omitempty"`
}
type CountryStat struct {
	CountryCode   string  `json:"countryCode"`
	Country       string  `json:"country"`
	Flag          string  `json:"flag,omitempty"`
	UniqueIPs     int     `json:"uniqueIPs"`
	UniqueSubnets int     `json:"uniqueSubnets"`
	TotalHits     int     `json:"totalHits"`
	RatioPercent  float64 `json:"ratioPercent"`
}
type Summary struct {
	UpdatedAt      string         `json:"updatedAt"`
	SelectedNode   string         `json:"selectedNode"`
	Nodes          []NodeSummary  `json:"nodes,omitempty"`
	TotalSniffIPs  int            `json:"totalSniffIPs"`
	TotalSubnets   int            `json:"totalSubnets"`
	TotalCountries int            `json:"totalCountries"`
	TotalBannedIPs int            `json:"totalBannedIPs"`
	SlowScanMode   string         `json:"slowScanMode,omitempty"`
	DailySSHCap    int            `json:"dailySshCap,omitempty"`
	Threats        []ThreatSignal `json:"threats,omitempty"`
	TopIPs         []IPStat       `json:"topIPs"`
	TopSubnets     []SubnetStat   `json:"topSubnets"`
	TopCountries   []CountryStat  `json:"topCountries"`
}
type RemoteTarget struct {
	ID, Name, Host  string
	Enabled, Online bool
}
type RemoteExecFunc func(ctx context.Context, target RemoteTarget, script string) (stdout string, rttMs int, err error)
type RemoteProvider struct {
	ListTargets   func() ([]RemoteTarget, error)
	Revision      func() uint64
	Exec          RemoteExecFunc
	TelemetryAddr string
}
type LimiterAttempt struct {
	IP, Source string
	FailCount  int
	LastFail   time.Time
	Banned     bool
}
type BanLimiter interface {
	Revision() uint64
	ListAllAttempts() []LimiterAttempt
	BanManual(ip string, duration time.Duration, reason ...string)
	Unban(ip string) bool
}
type sniffRecord struct {
	ip, nodeID, nodeName, subnet, vector, status, scannerTag string
	hits                                                     int
	firstSeen, lastSeen                                      time.Time
}
type sniffPersistRecord struct {
	IP         string    `json:"ip"`
	NodeID     string    `json:"nodeId"`
	NodeName   string    `json:"nodeName,omitempty"`
	Subnet     string    `json:"subnet"`
	Hits       int       `json:"hits"`
	Vector     string    `json:"vector"`
	Status     string    `json:"status"`
	ScannerTag string    `json:"scannerTag,omitempty"`
	FirstSeen  time.Time `json:"firstSeen"`
	LastSeen   time.Time `json:"lastSeen"`
}
type sniffPersistDoc struct {
	BlockedCIDRs     []string             `json:"blockedCidrs,omitempty"`
	NodeBlockedCIDRs map[string][]string  `json:"nodeBlockedCidrs,omitempty"`
	Records          []sniffPersistRecord `json:"records"`
}
type nodeHarvestMeta struct {
	lastHarvest time.Time
	lastError   string
}
type snapshotCacheEntry struct {
	dataRev, geoRev, limiterRev, remoteRev, slowScanRev uint64
	nodeCount                                           int
	builtAt                                             time.Time
	summary                                             Summary
}
type Tracker struct {
	mu                               sync.RWMutex
	recordsByNode                    map[string]map[string]*sniffRecord
	nodeMeta                         map[string]*nodeHarvestMeta
	trustedClients                   map[string]time.Time
	manualBlockedCIDRs               map[string]*net.IPNet
	nodeBlockedCIDRs                 map[string]map[string]*net.IPNet
	lastSystemHarvest, lastPersistAt time.Time
	dirty, EnableSystemProbe         bool
	dataRev, writeSeq                uint64
	snapCache                        map[string]snapshotCacheEntry
	filePath                         string
	geo                              *ipgeo.Resolver
	limiter                          BanLimiter
	remote                           *RemoteProvider
	slowScan                         *SlowScanEngine
	remoteBgRunning, systemBgRunning atomic.Bool
	writer                           *fsx.AsyncSnapshotWriter
	snapshotRebuilds                 atomic.Int64
}

func NewTracker(geo *ipgeo.Resolver, limiter BanLimiter, filePath ...string) *Tracker {
	fp := ""
	if len(filePath) > 0 {
		fp = strings.TrimSpace(filePath[0])
	}
	t := &Tracker{
		recordsByNode: map[string]map[string]*sniffRecord{"local": {}}, nodeMeta: make(map[string]*nodeHarvestMeta),
		trustedClients: make(map[string]time.Time), manualBlockedCIDRs: make(map[string]*net.IPNet),
		nodeBlockedCIDRs: make(map[string]map[string]*net.IPNet), snapCache: make(map[string]snapshotCacheEntry),
		filePath: fp, geo: geo, limiter: limiter, EnableSystemProbe: true, writer: fsx.NewAsyncSnapshotWriter(fp, fsx.WriteAtomic0600),
	}
	t.loadLocked()
	var slowPath string
	if fp != "" {
		slowPath = fp + ".slowscan"
	}
	t.slowScan = NewSlowScanEngine(SlowScanOptions{
		FilePath:     slowPath,
		Mode:         ModeObserve,
		DailySSHCap:  DefaultDailySSHCap,
		ProtectedIPs: t.listProtectedIPsForSlowScan,
		HarvestFunc:  t.harvestRemoteForSlowScan,
	})
	return t
}
func (t *Tracker) SetRemoteProvider(p *RemoteProvider) { t.mu.Lock(); t.remote = p; t.mu.Unlock() }
func (t *Tracker) SlowScanEngine() *SlowScanEngine {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.slowScan
}
func (t *Tracker) SetSlowScanEngine(e *SlowScanEngine) {
	t.mu.Lock()
	t.slowScan = e
	t.bumpDataRevLocked()
	t.mu.Unlock()
}
func (t *Tracker) SnapshotRebuilds() int64 {
	if t == nil {
		return 0
	}
	return t.snapshotRebuilds.Load()
}
func (t *Tracker) markDirtyLocked()   { t.dirty = true; t.dataRev++ }
func (t *Tracker) bumpDataRevLocked() { t.dataRev++ }
func (t *Tracker) ensureNodeMapLocked(nodeID string) map[string]*sniffRecord {
	nodeID = cmp.Or(strings.TrimSpace(nodeID), "local")
	if m, ok := t.recordsByNode[nodeID]; ok {
		return m
	}
	m := make(map[string]*sniffRecord)
	t.recordsByNode[nodeID] = m
	return m
}
func (t *Tracker) ensureNodeMetaLocked(nodeID string) *nodeHarvestMeta {
	nodeID = cmp.Or(strings.TrimSpace(nodeID), "local")
	if meta, ok := t.nodeMeta[nodeID]; ok {
		return meta
	}
	meta := &nodeHarvestMeta{}
	t.nodeMeta[nodeID] = meta
	return meta
}
func (t *Tracker) MarkTrustedClientIPs(ips ...string) {
	var normIPs []string
	for _, raw := range ips {
		if ipStr := NormalizeIPString(raw); ipStr != "" {
			normIPs = append(normIPs, ipStr)
		}
	}
	if len(normIPs) == 0 {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, ipStr := range normIPs {
		t.trustedClients[ipStr] = now.Add(trustedClientTTL)
		for _, nodeMap := range t.recordsByNode {
			if rec, exists := nodeMap[ipStr]; exists && rec.status != "banned" {
				delete(nodeMap, ipStr)
				t.markDirtyLocked()
			}
		}
	}
}
func (t *Tracker) Observe(rawIP, vector, status string, hitsDelta int) {
	t.ObserveNode("local", "本机网关", rawIP, vector, status, hitsDelta)
}
func (t *Tracker) ObserveNode(nodeID, nodeName, rawIP, vector, status string, hitsDelta int) {
	t.ObserveNodeAt(nodeID, nodeName, rawIP, vector, status, hitsDelta, time.Time{}, time.Time{})
}
func (t *Tracker) ObserveNodeAt(nodeID, nodeName, rawIP, vector, status string, hitsDelta int, firstTime, lastTime time.Time) {
	if ipStr := NormalizeIPString(rawIP); ipStr != "" && !IsIgnoredInternalIP(ipStr) {
		t.mu.Lock()
		t.observeNodeAtLocked(nodeID, nodeName, ipStr, vector, status, hitsDelta, false, firstTime, lastTime)
		t.mu.Unlock()
	}
}
func (t *Tracker) resolveEffectiveBanStatusLocked(nodeID, ipStr, status string) string {
	if status == "banned" {
		return status
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return status
	}
	for _, cmap := range []map[string]*net.IPNet{t.manualBlockedCIDRs, t.nodeBlockedCIDRs[nodeID]} {
		for _, cidrNet := range cmap {
			if cidrNet.Contains(ip) {
				return "banned"
			}
		}
	}
	return status
}
func (t *Tracker) observeNodeAtLocked(nodeID, nodeName, ipStr, vector, status string, hitsDelta int, setExactHits bool, firstTime, lastTime time.Time) {
	now := time.Now()
	nodeID = cmp.Or(strings.TrimSpace(nodeID), "local")
	if nodeName == "" {
		nodeName = nodeID
		if nodeID == "local" {
			nodeName = "本机网关"
		}
	}
	if exp, trusted := t.trustedClients[ipStr]; trusted && now.Before(exp) && status != "banned" {
		return
	}
	hitsDelta, status = max(1, hitsDelta), t.resolveEffectiveBanStatusLocked(nodeID, ipStr, status)
	nodeMap := t.ensureNodeMapLocked(nodeID)
	rec, exists := nodeMap[ipStr]
	if !exists {
		if len(nodeMap) >= maxTrackedSniffIPs {
			t.evictOldestInMapLocked(nodeMap, now)
		}
		fs := cmp.Or(firstTime, lastTime, now)
		ls := lastTime
		if ls.IsZero() || ls.Before(fs) {
			ls = fs
		}
		nodeMap[ipStr] = &sniffRecord{
			ip: ipStr, nodeID: nodeID, nodeName: nodeName, subnet: ComputeSubnetCIDR(ipStr), hits: hitsDelta,
			vector: cmp.Or(vector, "异常端口探测"), status: cmp.Or(status, "observing"),
			scannerTag: MatchScannerTag(ipStr, ""), firstSeen: fs, lastSeen: ls,
		}
		t.markDirtyLocked()
		return
	}
	if nodeName != "" && rec.nodeName != nodeName {
		rec.nodeName = nodeName
		t.bumpDataRevLocked()
	}
	if rec.firstSeen.IsZero() {
		rec.firstSeen = cmp.Or(firstTime, rec.lastSeen, now)
		t.bumpDataRevLocked()
	} else if !firstTime.IsZero() && firstTime.Before(rec.firstSeen) {
		rec.firstSeen = firstTime
		t.markDirtyLocked()
	}
	if setExactHits {
		if !firstTime.IsZero() && !lastTime.IsZero() && lastTime.Before(rec.lastSeen) && rec.lastSeen.Sub(firstTime) > time.Minute &&
			(rec.vector == "高危端口扫描拦截" || rec.vector == "SSH 暴力破解") {
			rec.lastSeen = lastTime
			t.markDirtyLocked()
		}
		if !lastTime.IsZero() && lastTime.After(rec.lastSeen) {
			rec.lastSeen = lastTime
			t.markDirtyLocked()
		}
		if hitsDelta > rec.hits {
			rec.hits = hitsDelta
			if lastTime.IsZero() {
				rec.lastSeen = now
			}
			t.markDirtyLocked()
		}
	} else {
		rec.hits += hitsDelta
		rec.lastSeen = now
		if !lastTime.IsZero() && lastTime.After(rec.lastSeen) {
			rec.lastSeen = lastTime
		}
		t.markDirtyLocked()
	}
	if vector != "" && (rec.vector == "" || rec.vector == "异常端口探测" || status == "banned") && rec.vector != vector {
		rec.vector = vector
		t.markDirtyLocked()
	}
	if statusPriority(status) > statusPriority(rec.status) {
		rec.status = status
		if lastTime.IsZero() {
			rec.lastSeen = now
		}
		t.markDirtyLocked()
	}
}
func (t *Tracker) evictOldestInMapLocked(nodeMap map[string]*sniffRecord, now time.Time) {
	var oldestIP string
	var oldestTime time.Time
	for ip, rec := range nodeMap {
		if now.Sub(rec.lastSeen) > sniffEntryTTL {
			delete(nodeMap, ip)
			t.markDirtyLocked()
			continue
		}
		if oldestIP == "" || rec.lastSeen.Before(oldestTime) {
			oldestIP, oldestTime = ip, rec.lastSeen
		}
	}
	if len(nodeMap) >= maxTrackedSniffIPs && oldestIP != "" {
		delete(nodeMap, oldestIP)
		t.markDirtyLocked()
	}
}
func (t *Tracker) loadLocked() {
	if t.filePath == "" {
		return
	}
	data, err := os.ReadFile(t.filePath)
	if err != nil {
		return
	}
	var doc sniffPersistDoc
	if json.Unmarshal(data, &doc) != nil {
		return
	}
	now := time.Now()
	parseCIDRs := func(src []string, dst map[string]*net.IPNet) {
		for _, cidr := range src {
			if _, ipNet, err := net.ParseCIDR(cidr); err == nil && ipNet != nil {
				dst[ipNet.String()] = ipNet
			}
		}
	}
	parseCIDRs(doc.BlockedCIDRs, t.manualBlockedCIDRs)
	for nid, cidrs := range doc.NodeBlockedCIDRs {
		if t.nodeBlockedCIDRs[nid] == nil {
			t.nodeBlockedCIDRs[nid] = make(map[string]*net.IPNet)
		}
		parseCIDRs(cidrs, t.nodeBlockedCIDRs[nid])
	}
	for _, r := range doc.Records {
		ipStr := NormalizeIPString(r.IP)
		if ipStr == "" || IsIgnoredInternalIP(ipStr) || (!r.LastSeen.IsZero() && now.Sub(r.LastSeen) > sniffEntryTTL) {
			continue
		}
		ls, fs := cmp.Or(r.LastSeen, now), r.FirstSeen
		if fs.IsZero() || fs.After(ls) {
			fs = ls
		}
		nid := cmp.Or(strings.TrimSpace(r.NodeID), "local")
		t.ensureNodeMapLocked(nid)[ipStr] = &sniffRecord{
			ip: ipStr, nodeID: nid, nodeName: cmp.Or(r.NodeName, nid), subnet: cmp.Or(r.Subnet, ComputeSubnetCIDR(ipStr)),
			hits: max(1, r.Hits), vector: cmp.Or(r.Vector, "异常端口探测"), status: cmp.Or(r.Status, "observing"),
			scannerTag: cmp.Or(r.ScannerTag, MatchScannerTag(ipStr, "")), firstSeen: fs, lastSeen: ls,
		}
	}
}
func (t *Tracker) snapshotPersistBytesLocked(now time.Time, force bool) ([]byte, uint64) {
	if t.filePath == "" || (!force && (!t.dirty || (!t.lastPersistAt.IsZero() && now.Sub(t.lastPersistAt) < sniffSaveMinDT))) {
		return nil, 0
	}
	t.lastPersistAt, t.dirty = now, false
	doc := sniffPersistDoc{BlockedCIDRs: slices.Collect(maps.Keys(t.manualBlockedCIDRs)), NodeBlockedCIDRs: make(map[string][]string)}
	for nid, cmap := range t.nodeBlockedCIDRs {
		doc.NodeBlockedCIDRs[nid] = slices.Collect(maps.Keys(cmap))
	}
	for nid, nodeMap := range t.recordsByNode {
		for _, rec := range nodeMap {
			if now.Sub(rec.lastSeen) <= sniffEntryTTL {
				doc.Records = append(doc.Records, sniffPersistRecord{
					IP: rec.ip, NodeID: nid, NodeName: rec.nodeName, Subnet: rec.subnet, Hits: rec.hits,
					Vector: rec.vector, Status: rec.status, ScannerTag: rec.scannerTag, FirstSeen: rec.firstSeen, LastSeen: rec.lastSeen,
				})
			}
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, 0
	}
	t.writeSeq++
	return raw, t.writeSeq
}
func (t *Tracker) persistSnapshot(raw []byte, seq uint64, fastWait time.Duration) {
	if t != nil && t.filePath != "" && t.writer != nil && len(raw) > 0 {
		t.writer.Submit(raw, seq, fastWait)
	}
}
func (t *Tracker) Flush() {
	if t == nil {
		return
	}
	if eng := t.SlowScanEngine(); eng != nil {
		eng.Flush()
	}
	if t.filePath == "" || t.writer == nil {
		return
	}
	t.mu.Lock()
	raw, seq := t.snapshotPersistBytesLocked(time.Now(), true)
	t.mu.Unlock()
	t.persistSnapshot(raw, seq, 25*time.Millisecond)
	t.writer.Flush(500 * time.Millisecond)
}

type mergedSniffRecord struct {
	rec   sniffRecord
	nodes []NodeRef
}
type enrichedSniffItem struct {
	rec   sniffRecord
	nodes []NodeRef
	geo   ipgeo.Info
	tag   string
}

func (t *Tracker) Snapshot(ctx context.Context, activeProxyClientIPs ...string) Summary {
	return t.SnapshotForNode(ctx, "all", false, activeProxyClientIPs...)
}
func (t *Tracker) SnapshotForNode(ctx context.Context, nodeScope string, forceRefresh bool, activeProxyClientIPs ...string) Summary {
	if len(activeProxyClientIPs) > 0 {
		t.MarkTrustedClientIPs(activeProxyClientIPs...)
	}
	if !forceRefresh {
		t.triggerBackgroundSystemHarvestIfNeeded()
		t.triggerBackgroundRemoteHarvestIfNeeded()
		return t.buildSnapshot(ctx, nodeScope, false, true)
	}
	return t.buildSnapshot(ctx, nodeScope, true, false)
}
func (t *Tracker) currentDepsRevisions() (geoRev, limiterRev, remoteRev, slowScanRev uint64) {
	if t.geo != nil {
		geoRev = t.geo.Revision()
	}
	if t.limiter != nil {
		limiterRev = t.limiter.Revision()
	}
	t.mu.RLock()
	rp, ss := t.remote, t.slowScan
	t.mu.RUnlock()
	if rp != nil && rp.Revision != nil {
		remoteRev = rp.Revision()
	}
	if ss != nil {
		slowScanRev = ss.Revision()
	}
	return
}
func cloneSummary(src Summary) Summary {
	cp := src
	cp.Nodes, cp.TopIPs, cp.TopSubnets, cp.TopCountries, cp.Threats = slices.Clone(src.Nodes), slices.Clone(src.TopIPs), slices.Clone(src.TopSubnets), slices.Clone(src.TopCountries), slices.Clone(src.Threats)
	return cp
}
func (t *Tracker) buildSnapshot(ctx context.Context, nodeScope string, forceRefresh, nonBlocking bool) Summary {
	ctx, nodeScope = cmp.Or(ctx, context.Background()), cmp.Or(strings.TrimSpace(nodeScope), "all")
	remoteNodes, enableProbe := t.loadClusterRemoteTargets()
	if nonBlocking && !forceRefresh {
		geoRev, limiterRev, remoteRev, slowScanRev := t.currentDepsRevisions()
		t.mu.RLock()
		entry, hit := t.snapCache[nodeScope]
		curDataRev := t.dataRev
		t.mu.RUnlock()
		if hit && entry.dataRev == curDataRev && entry.geoRev == geoRev && entry.limiterRev == limiterRev &&
			entry.remoteRev == remoteRev && entry.slowScanRev == slowScanRev && entry.nodeCount == len(remoteNodes) && time.Since(entry.builtAt) < 5*time.Second {
			return cloneSummary(entry.summary)
		}
	}
	t.snapshotRebuilds.Add(1)
	startGeoRev, startLimiterRev, startRemoteRev, startSlowScanRev := t.currentDepsRevisions()
	if t.limiter != nil {
		if attempts := t.limiter.ListAllAttempts(); len(attempts) > 0 {
			t.mu.Lock()
			for _, att := range attempts {
				if !IsIgnoredInternalIP(att.IP) && att.Source != BanSourceManualSniff {
					st := "observing"
					if att.Banned {
						st = "banned"
					}
					t.observeNodeAtLocked("local", "本机网关", att.IP, "Web 管理端密码试探", st, att.FailCount, true, att.LastFail, att.LastFail)
				}
			}
			t.mu.Unlock()
		}
	}
	if !nonBlocking && (nodeScope == "all" || nodeScope == "local") {
		t.maybeHarvestSystemSources(ctx, forceRefresh)
	}
	if !nonBlocking && enableProbe && len(remoteNodes) > 0 && nodeScope != "local" {
		t.maybeHarvestRemoteTargets(ctx, remoteNodes, nodeScope, forceRefresh)
	}
	now := time.Now()
	nodeSummaries, mergedByIP, blockedCIDRs, builtDataRev := t.collectActiveSniffRecords(nodeScope, remoteNodes, now)
	if t != nil && t.filePath != "" && t.writer != nil {
		t.mu.Lock()
		raw, seq := t.snapshotPersistBytesLocked(now, false)
		t.mu.Unlock()
		t.persistSnapshot(raw, seq, 0)
	}
	enriched, totalBanned := t.resolveAndSortSniffIPs(ctx, mergedByIP, nonBlocking)
	topIPs := make([]IPStat, 0, len(enriched))
	for _, it := range enriched {
		topIPs = append(topIPs, IPStat{
			IP: it.rec.ip, Subnet: it.rec.subnet, Hits: it.rec.hits, Vector: it.rec.vector, Status: it.rec.status,
			Country: it.geo.Country, CountryCode: it.geo.CountryCode, Flag: it.geo.Flag, Geo: it.geo.Geo, ISP: it.geo.ISP,
			ScannerTag: it.tag, FirstSeen: formatSniffTime(it.rec.firstSeen), LastSeen: formatSniffTime(it.rec.lastSeen), Nodes: it.nodes,
		})
	}
	subnets, countries := aggregateSubnets(enriched, blockedCIDRs), aggregateCountries(enriched)
	summary := Summary{
		UpdatedAt: now.Format(time.RFC3339), SelectedNode: nodeScope, Nodes: nodeSummaries,
		TotalSniffIPs: len(enriched), TotalSubnets: len(subnets), TotalCountries: len(countries),
		TotalBannedIPs: totalBanned, TopIPs: topIPs, TopSubnets: subnets, TopCountries: countries,
	}
	if eng := t.SlowScanEngine(); eng != nil {
		eng.ApplyToSummary(&summary)
	}
	t.mu.Lock()
	if t.snapCache == nil || len(t.snapCache) >= 32 {
		t.snapCache = make(map[string]snapshotCacheEntry)
	}
	t.snapCache[nodeScope] = snapshotCacheEntry{builtDataRev, startGeoRev, startLimiterRev, startRemoteRev, startSlowScanRev, len(remoteNodes), time.Now(), cloneSummary(summary)}
	t.mu.Unlock()
	return summary
}
func (t *Tracker) loadClusterRemoteTargets() ([]RemoteTarget, bool) {
	t.mu.RLock()
	rp, enableProbe := t.remote, t.EnableSystemProbe
	t.mu.RUnlock()
	if rp == nil || rp.ListTargets == nil {
		return nil, enableProbe
	}
	list, err := rp.ListTargets()
	if err != nil {
		return nil, enableProbe
	}
	var hosts []string
	for _, rn := range list {
		if h := strings.TrimSpace(rn.Host); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > 0 {
		t.MarkTrustedClientIPs(hosts...)
	}
	return list, enableProbe
}
func appendUniqueNodeRef(nodes []NodeRef, ref NodeRef) []NodeRef {
	if slices.ContainsFunc(nodes, func(e NodeRef) bool {
		return e.ID == ref.ID
	}) {
		return nodes
	}
	return append(nodes, ref)
}
func (t *Tracker) buildSingleNodeSummaryLocked(nid, name, host string, online bool, clusterIPs, clusterSubnets, clusterBanned map[string]struct{}) NodeSummary {
	nm, subs, banned := t.recordsByNode[nid], make(map[string]struct{}), 0
	for _, rec := range nm {
		clusterIPs[rec.ip] = struct{}{}
		if rec.subnet != "" {
			subs[rec.subnet], clusterSubnets[rec.subnet] = struct{}{}, struct{}{}
		}
		if rec.status == "banned" {
			banned++
			clusterBanned[rec.ip] = struct{}{}
		}
	}
	var lastHarv, errStr string
	if meta := t.nodeMeta[nid]; meta != nil {
		lastHarv, errStr = formatSniffTime(meta.lastHarvest), meta.lastError
	}
	return NodeSummary{ID: nid, Name: name, Host: host, Online: online, TotalSniffIPs: len(nm), TotalSubnets: len(subs), TotalBanned: banned, LastHarvestAt: lastHarv, Error: errStr}
}
func (t *Tracker) collectActiveSniffRecords(nodeScope string, remoteNodes []RemoteTarget, now time.Time) ([]NodeSummary, map[string]*mergedSniffRecord, map[string]*net.IPNet, uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, nodeMap := range t.recordsByNode {
		for ip, rec := range nodeMap {
			exp, trusted := t.trustedClients[ip]
			if now.Sub(rec.lastSeen) > sniffEntryTTL || (trusted && now.Before(exp) && rec.status != "banned") {
				delete(nodeMap, ip)
				t.markDirtyLocked()
			}
		}
	}
	nodeInfoMap := map[string]NodeRef{
		"local": {ID: "local", Name: "本机网关"}}
	for _, fn := range remoteNodes {
		nodeInfoMap[fn.ID] = NodeRef{ID: fn.ID, Name: cmp.Or(fn.Name, fn.ID), Host: fn.Host}
	}
	clusterIPs, clusterSubnets, clusterBanned := make(map[string]struct{}), make(map[string]struct{}), make(map[string]struct{})
	localSum := t.buildSingleNodeSummaryLocked("local", "本机网关", "", true, clusterIPs, clusterSubnets, clusterBanned)
	remoteSums := make([]NodeSummary, 0, len(remoteNodes))
	for _, fn := range remoteNodes {
		remoteSums = append(remoteSums, t.buildSingleNodeSummaryLocked(fn.ID, cmp.Or(fn.Name, fn.ID), fn.Host, fn.Online, clusterIPs, clusterSubnets, clusterBanned))
	}
	for nid, nm := range t.recordsByNode {
		if _, exists := nodeInfoMap[nid]; nid != "local" && len(nm) > 0 && !exists {
			sampleName := nid
			for _, r := range nm {
				if r.nodeName != "" {
					sampleName = r.nodeName
					break
				}
			}
			nodeInfoMap[nid] = NodeRef{ID: nid, Name: sampleName}
			remoteSums = append(remoteSums, t.buildSingleNodeSummaryLocked(nid, sampleName, "", true, clusterIPs, clusterSubnets, clusterBanned))
		}
	}
	nodeSummaries := append([]NodeSummary{{ID: "all", Name: "全集群汇总", Online: true, TotalSniffIPs: len(clusterIPs), TotalSubnets: len(clusterSubnets), TotalBanned: len(clusterBanned), LastHarvestAt: formatSniffTime(now)}, localSum}, remoteSums...)
	mergedByIP := make(map[string]*mergedSniffRecord)
	mergeNode := func(nid string) {
		nRef, ok := nodeInfoMap[nid]
		if !ok {
			nRef = NodeRef{ID: nid, Name: nid}
		}
		for _, r := range t.recordsByNode[nid] {
			existing, ok := mergedByIP[r.ip]
			if !ok {
				cp := *r
				cp.firstSeen = cmp.Or(cp.firstSeen, cp.lastSeen)
				mergedByIP[r.ip] = &mergedSniffRecord{rec: cp, nodes: []NodeRef{nRef}}
				continue
			}
			existing.rec.hits += r.hits
			updateMinMaxTime(&existing.rec.firstSeen, &existing.rec.lastSeen, r.firstSeen)
			updateMinMaxTime(&existing.rec.firstSeen, &existing.rec.lastSeen, r.lastSeen)
			if statusPriority(r.status) > statusPriority(existing.rec.status) {
				existing.rec.status = r.status
			}
			if r.vector != "" && (existing.rec.vector == "" || existing.rec.vector == "异常端口探测") {
				existing.rec.vector = r.vector
			}
			existing.rec.scannerTag = cmp.Or(existing.rec.scannerTag, r.scannerTag)
			existing.nodes = appendUniqueNodeRef(existing.nodes, nRef)
		}
	}
	if nodeScope == "all" {
		mergeNode("local")
		for _, rs := range remoteSums {
			mergeNode(rs.ID)
		}
	} else {
		mergeNode(nodeScope)
	}
	blockedCIDRs := maps.Clone(t.manualBlockedCIDRs)
	if blockedCIDRs == nil {
		blockedCIDRs = make(map[string]*net.IPNet)
	}
	if nodeScope != "all" {
		maps.Copy(blockedCIDRs, t.nodeBlockedCIDRs[nodeScope])
	}
	return nodeSummaries, mergedByIP, blockedCIDRs, t.dataRev
}
func (t *Tracker) resolveAndSortSniffIPs(ctx context.Context, mergedByIP map[string]*mergedSniffRecord, nonBlocking bool) ([]enrichedSniffItem, int) {
	var geoMap map[string]ipgeo.Info
	if t.geo != nil && len(mergedByIP) > 0 {
		if ipList := slices.Collect(maps.Keys(mergedByIP)); nonBlocking {
			geoMap = t.geo.ResolveCachedOrEnqueue(ipList)
		} else {
			geoMap = t.geo.ResolveBatch(ctx, ipList)
		}
	}
	enriched, totalBanned := make([]enrichedSniffItem, 0, len(mergedByIP)), 0
	for _, m := range mergedByIP {
		geo := geoMap[m.rec.ip]
		if m.rec.status == "banned" {
			totalBanned++
		}
		enriched = append(enriched, enrichedSniffItem{rec: m.rec, nodes: m.nodes, geo: geo, tag: cmp.Or(m.rec.scannerTag, MatchScannerTag(m.rec.ip, geo.ISP))})
	}
	slices.SortFunc(enriched, func(a, b enrichedSniffItem) int {
		if c := cmp.Compare(b.rec.hits, a.rec.hits); c != 0 {
			return c
		}
		if !a.rec.lastSeen.Equal(b.rec.lastSeen) {
			if a.rec.lastSeen.After(b.rec.lastSeen) {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.rec.ip, b.rec.ip)
	})
	return enriched, totalBanned
}
func aggregateSubnets(enriched []enrichedSniffItem, blockedCIDRs map[string]*net.IPNet) []SubnetStat {
	type subnetAgg struct {
		cidr, country, countryCode, flag, isp, scannerTag string
		uniqueIPs, totalHits, bannedCount                 int
		samples                                           []string
		firstSeen, lastSeen                               time.Time
		nodes                                             []NodeRef
	}
	subnetMap := make(map[string]*subnetAgg)
	for _, it := range enriched {
		cidr := cmp.Or(it.rec.subnet, ComputeSubnetCIDR(it.rec.ip))
		if cidr == "" {
			continue
		}
		agg, exists := subnetMap[cidr]
		if !exists {
			agg = &subnetAgg{cidr: cidr, scannerTag: it.tag, firstSeen: it.rec.firstSeen, lastSeen: it.rec.lastSeen}
			subnetMap[cidr] = agg
		}
		agg.uniqueIPs, agg.totalHits = agg.uniqueIPs+1, agg.totalHits+it.rec.hits
		if it.rec.status == "banned" {
			agg.bannedCount++
		}
		updateMinMaxTime(&agg.firstSeen, &agg.lastSeen, it.rec.firstSeen)
		updateMinMaxTime(&agg.firstSeen, &agg.lastSeen, it.rec.lastSeen)
		if agg.country == "" && it.geo.Country != "" {
			agg.country, agg.countryCode, agg.flag = it.geo.Country, it.geo.CountryCode, it.geo.Flag
		}
		agg.isp, agg.scannerTag = cmp.Or(agg.isp, it.geo.ISP), cmp.Or(agg.scannerTag, it.tag)
		if len(agg.samples) < 5 {
			agg.samples = append(agg.samples, it.rec.ip)
		}
		for _, nRef := range it.nodes {
			agg.nodes = appendUniqueNodeRef(agg.nodes, nRef)
		}
	}
	subnets := make([]SubnetStat, 0, len(subnetMap))
	for _, agg := range subnetMap {
		st := "active"
		if _, wholeBanned := blockedCIDRs[agg.cidr]; wholeBanned || (agg.uniqueIPs > 0 && agg.bannedCount == agg.uniqueIPs) {
			st = "banned"
		} else if agg.bannedCount > 0 {
			st = "partial"
		}
		subnets = append(subnets, SubnetStat{
			CIDR: agg.cidr, UniqueIPs: agg.uniqueIPs, TotalHits: agg.totalHits, BannedCount: agg.bannedCount, Status: st,
			Country: agg.country, CountryCode: agg.countryCode, Flag: agg.flag, ISP: agg.isp, ScannerTag: agg.scannerTag,
			SampleIPs: agg.samples, FirstSeen: formatSniffTime(agg.firstSeen), LastSeen: formatSniffTime(agg.lastSeen), Nodes: agg.nodes,
		})
	}
	slices.SortFunc(subnets, func(a, b SubnetStat) int {
		return cmp.Or(cmp.Compare(b.UniqueIPs, a.UniqueIPs), cmp.Compare(b.TotalHits, a.TotalHits), cmp.Compare(a.CIDR, b.CIDR))
	})
	return subnets
}
func aggregateCountries(enriched []enrichedSniffItem) []CountryStat {
	type countryAgg struct {
		stat    CountryStat
		subnets map[string]struct{}
	}
	countryMap := make(map[string]*countryAgg)
	for _, it := range enriched {
		code, name, flag := strings.ToUpper(strings.TrimSpace(it.geo.CountryCode)), strings.TrimSpace(it.geo.Country), it.geo.Flag
		if code == "" {
			code, name, flag = "UNK", "解析中 / 未知地区", "🌐"
			if it.tag != "" {
				code, name, flag = "SCAN", it.tag, "🛰️"
			}
		} else if name == "" {
			name = ipgeo.ResolveCountryDisplayName(code, code)
		}
		cAgg, exists := countryMap[code]
		if !exists {
			cAgg = &countryAgg{stat: CountryStat{CountryCode: code, Country: name, Flag: flag}, subnets: make(map[string]struct{})}
			countryMap[code] = cAgg
		}
		cAgg.stat.UniqueIPs, cAgg.stat.TotalHits = cAgg.stat.UniqueIPs+1, cAgg.stat.TotalHits+it.rec.hits
		if it.rec.subnet != "" {
			cAgg.subnets[it.rec.subnet] = struct{}{}
		}
	}
	total, countries := len(enriched), make([]CountryStat, 0, len(countryMap))
	for _, cAgg := range countryMap {
		cAgg.stat.UniqueSubnets = len(cAgg.subnets)
		if total > 0 {
			cAgg.stat.RatioPercent = float64(int(float64(cAgg.stat.UniqueIPs)*1000.0/float64(total)+0.5)) / 10.0
		}
		countries = append(countries, cAgg.stat)
	}
	slices.SortFunc(countries, func(a, b CountryStat) int {
		return cmp.Or(cmp.Compare(b.UniqueIPs, a.UniqueIPs), cmp.Compare(b.TotalHits, a.TotalHits), cmp.Compare(a.CountryCode, b.CountryCode))
	})
	return countries
}
