// 文件职责：定义审计采集器 Collector 生命周期、低内存自适应有界控制、采样流水线与报告聚合入口。
package audit

import (
	"cmp"
	"context"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/rtnl"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	LowMemTotalThresholdBytes           = sysinfo.LowMemoryThresholdBytes
	LowMemAvailThresholdBytes           = sysinfo.LowMemoryAvailableThresholdBytes
	LowMemMaxTrackedFlows               = 256
	UltraLowMemMaxTrackedFlows          = 128
	DefaultMaxTrackedFlows              = maxPersistedFlows
	LowMemMaxTrackedConnCursors         = 512
	UltraLowMemMaxTrackedConnCursors    = 256
	LowMemDeviceRefreshInterval         = 2 * time.Minute
	UltraLowMemDeviceRefreshInterval    = 3 * time.Minute
	LowMemIPv6NeighRefreshInterval      = 3 * time.Minute
	UltraLowMemIPv6NeighRefreshInterval = 5 * time.Minute
	DefaultProfileHistoryMaxBytes       = 512 << 10
	LowMemProfileHistoryMaxBytes        = 128 << 10
	UltraLowMemProfileHistoryMaxBytes   = 96 << 10
	auditReadPathSaveDebounceSec        = 30
)

type connRateCursor struct {
	Upload, Download int64
	SampleAt         time.Time
}
type flowLiveRate struct{ upBps, downBps float64 }
type CollectorOptions struct {
	LowMemory                                          *bool
	MemTotalBytes, MemAvailableBytes                   uint64
	MaxTrackedFlows                                    int
	DeviceRefreshMinInterval, IPv6NeighRefreshInterval time.Duration
	RTNLClient                                         rtnl.Client
	L2PresenceInterval                                 time.Duration
	WiFiCmdRunner                                      WiFiCmdRunner
	WiFiInterfaces                                     []string
	Statfs                                             func(path string) (sysinfo.DiskSpace, error)
}
type CollectOptions struct {
	DeviceFilter, CallerIP, SortBy string
	OnlySuspect, EnableAI, SortAsc bool
	Limit                          int
}
type Collector struct {
	mu                                                                 sync.Mutex
	cfg                                                                *config.Config
	statePath, secret, clashCfgFp, profileHistoryPath                  string
	cachedStateFp, cachedEngineFp, cachedLeaseFp, cachedArpFp          string
	cachedHistoryFp, lastHistoryDate                                   string
	arpFile, hostsFile, odhcpdHostsFile, tzFile, uciSystemFile         string
	endpoints, leaseFiles                                              []string
	customEndpoints, stateDirty, lowMemory, ultraLowMemory, historyDirty bool
	clashClient                                                          *clashapi.Client
	nowFunc                                                              func() time.Time
	statfsFunc                                                           func(path string) (sysinfo.DiskSpace, error)
	ipv6NeighCmdFunc                                                   func() ([]byte, error)
	ptrLookupFunc                                                      func(ctx context.Context, ip string) (string, error)
	rtnlClient                                                         rtnl.Client
	l2Presence                                                         l2PresenceState
	cachedState                                                        *persistedAuditState
	lastSavedUnix, lastHistorySavedUnix, earliestFlowExpiryUnix        int64
	lastSavedAt, lastPollAt, selfIPsFetchedAt, lanDevsFetchedAt        time.Time
	ipv6NeighFetchedAt                                                 time.Time
	cachedIPv6Stamp                                                    time.Time
	connRateCursors                                                    map[string]connRateCursor
	flowLiveRates                                                      map[string]flowLiveRate
	flowActiveDetails                                                  map[string][]ActiveConnDetail
	cachedEngine                                                       *NonlinearEngine
	cachedSelfIPs                                                      map[string]bool
	cachedLeaseDevs, cachedMergedLANDevs                               map[string]lanDeviceInfo
	ipv6NeighCache                                                     map[string]string
	ptrCache                                                           map[string]ptrCacheEntry
	maxTrackedFlows, maxConnCursors, profileHistoryMaxBytes            int
	profileHistoryMaxBytesOverride                                     int
	maxProfileDevices, maxAppsPerDevice, historyDirtyNewMins           int
	cachedHistoryBytes                                                 int
	deviceRefreshInterval, ipv6RefreshInterval, selfIPsRefreshInterval time.Duration
	cachedHistory                                                      *persistedProfileHistory
	archiveStore                                                       *profileArchiveStore
	catalogStore                                                       *AppCatalogStore
	profileSeq                                                         uint64
	lastProfileEnvStatMono                                             time.Time
	cachedFlowIndex                                                    *profileFlowIndex
	cachedHistDigest                                                   *profileHistDigest
	cachedIdentityPlan                                                 *identityResolutionPlan
	profileCacheStamp                                                  profileCacheStamp
	profileReportCache                                                 map[profileCacheKey]*DeviceProfileReport
	houseOverviewCache                                                 map[DeviceProfileRange]*HouseProfileOverview
}

func IsLowMemoryAuditMemInfo(mi sysinfo.MemInfo) bool {
	return sysinfo.IsLowMemoryMemInfo(mi)
}
func NewCollector(cfg *config.Config) *Collector {
	return NewCollectorWithOptions(cfg, CollectorOptions{})
}
func NewCollectorWithOptions(cfg *config.Config, opts CollectorOptions) *Collector {
	histPath := filepath.Join(os.TempDir(), "singctl-audit-profile-history.json")
	if runtime.GOOS == "linux" {
		const dir = "/etc/singctl"
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			if probe, pErr := os.CreateTemp(dir, ".profile-probe-*"); pErr == nil {
				name := probe.Name()
				_ = probe.Close()
				_ = os.Remove(name)
				histPath = filepath.Join(dir, "audit-profile-history.json")
			}
		}
	}
	c := &Collector{
		cfg: cfg, statePath: defaultStatePath(), profileHistoryPath: histPath,
		endpoints: singbox.ClashAPIEndpoints(), secret: singbox.ClashAPISecret(),
		clashClient: clashapi.NewClient(clashapi.Options{RequestTimeout: 2500 * time.Millisecond}),
		leaseFiles:  []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/tmp/dnsmasq.leases"},
		arpFile:     "/proc/net/arp", hostsFile: "/etc/hosts", odhcpdHostsFile: "/tmp/hosts/odhcpd",
		tzFile: "/etc/TZ", uciSystemFile: "/etc/config/system", rtnlClient: opts.RTNLClient, statfsFunc: opts.Statfs,
		l2Presence: l2PresenceState{
			interval:      opts.L2PresenceInterval,
			wifiCmdRunner: opts.WiFiCmdRunner,
			wifiIfaces:    slices.Clone(opts.WiFiInterfaces),
		},
	}
	c.nowFunc = func() time.Time {
		if (c.tzFile == "" || c.tzFile == "/etc/TZ") && (c.uciSystemFile == "" || c.uciSystemFile == "/etc/config/system") && time.Local != nil && time.Local.String() != "UTC" {
			return time.Now().In(time.Local)
		}
		return time.Now().In(ResolveLocalLocationFromFiles(c.tzFile, c.uciSystemFile))
	}
	var lowMem, ultraLowMem bool
	if opts.LowMemory != nil {
		lowMem, ultraLowMem = *opts.LowMemory, *opts.LowMemory && sysinfo.IsUltraLowMemoryRAM(opts.MemTotalBytes)
	} else if opts.MemTotalBytes > 0 || opts.MemAvailableBytes > 0 {
		lowMem, ultraLowMem = IsLowMemoryAuditMemInfo(sysinfo.MemInfo{TotalBytes: opts.MemTotalBytes, AvailableBytes: opts.MemAvailableBytes}), sysinfo.IsUltraLowMemoryRAM(opts.MemTotalBytes)
	} else if mi, err := sysinfo.ReadMemInfo(); err == nil {
		lowMem, ultraLowMem = IsLowMemoryAuditMemInfo(mi), sysinfo.IsUltraLowMemoryRAM(mi.TotalBytes)
	}
	c.applyCollectorOptionsLocked(opts, lowMem, ultraLowMem)
	return c
}

type collectorMemTier struct {
	flows, cursors, devs, apps, histKB int
	devInt, v6Int, selfInt             time.Duration
}

func (c *Collector) applyCollectorOptionsLocked(opts CollectorOptions, lowMem, ultraLowMem bool) {
	c.lowMemory = lowMem
	c.ultraLowMemory = ultraLowMem && lowMem
	tier := collectorMemTier{
		DefaultMaxTrackedFlows, maxTrackedConnDeltas, 64, 24, DefaultProfileHistoryMaxBytes >> 10, 0, 15 * time.Second, 30 * time.Second}
	if ultraLowMem && lowMem {
		tier = collectorMemTier{UltraLowMemMaxTrackedFlows, UltraLowMemMaxTrackedConnCursors, 16, 10, UltraLowMemProfileHistoryMaxBytes >> 10, UltraLowMemDeviceRefreshInterval, UltraLowMemIPv6NeighRefreshInterval, 5 * time.Minute}
	} else if lowMem {
		tier = collectorMemTier{LowMemMaxTrackedFlows, LowMemMaxTrackedConnCursors, 24, 12, LowMemProfileHistoryMaxBytes >> 10, LowMemDeviceRefreshInterval, LowMemIPv6NeighRefreshInterval, 3 * time.Minute}
	}
	c.maxTrackedFlows, c.maxConnCursors = cmp.Or(opts.MaxTrackedFlows, tier.flows), tier.cursors
	c.deviceRefreshInterval, c.ipv6RefreshInterval = cmp.Or(opts.DeviceRefreshMinInterval, tier.devInt), cmp.Or(opts.IPv6NeighRefreshInterval, tier.v6Int)
	c.selfIPsRefreshInterval, c.maxProfileDevices, c.maxAppsPerDevice = tier.selfInt, tier.devs, tier.apps
	if c.profileHistoryMaxBytes <= 0 {
		c.profileHistoryMaxBytes = tier.histKB << 10
	}
}
func (c *Collector) SetTimezoneFilesForTest(tzFile, uciSystemFile string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tzFile, c.uciSystemFile = tzFile, uciSystemFile
}
func (c *Collector) SetEndpointsForTest(endpoints []string, secret, statePath string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.endpoints, c.secret, c.customEndpoints = endpoints, secret, true
	if statePath != "" {
		c.statePath, c.cachedState, c.cachedStateFp = statePath, nil, ""
		c.stateDirty, c.lastSavedUnix, c.lastSavedAt = false, 0, time.Time{}
		c.lastPollAt, c.connRateCursors, c.flowLiveRates, c.flowActiveDetails = time.Time{}, nil, nil, nil
		c.profileHistoryPath, c.cachedHistory, c.cachedHistoryFp, c.cachedHistoryBytes = statePath+".profile-history.json", nil, "", 0
		c.archiveStore = nil
		c.historyDirty, c.historyDirtyNewMins, c.lastHistorySavedUnix, c.lastHistoryDate, c.earliestFlowExpiryUnix = false, 0, 0, "", 0
		c.lastProfileEnvStatMono, c.cachedHistDigest = time.Time{}, nil
		c.l2Presence.lastProbeAt = time.Time{}
		c.profileSeq++
		ResetAICacheForTest(statePath + ".ai-cache.json")
	}
}
func (c *Collector) SetLeaseFilesForTest(leaseFiles []string, arpFile, hostsFile string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.leaseFiles, c.arpFile, c.hostsFile, c.odhcpdHostsFile = leaseFiles, arpFile, hostsFile, ""
	c.cachedLeaseDevs, c.cachedLeaseFp, c.cachedArpFp, c.cachedMergedLANDevs, c.lanDevsFetchedAt = nil, "", "", nil, time.Time{}
	c.cachedIPv6Stamp = time.Time{}
	c.lastProfileEnvStatMono = time.Time{}
	c.profileSeq++
}
func (c *Collector) SetNowFuncForTest(fn func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fn != nil {
		c.nowFunc = fn
	}
}
func (c *Collector) SetAppCatalogStoreForTest(store *AppCatalogStore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.catalogStore = store
	c.profileSeq++
}
func (c *Collector) effectiveCatalogStoreLocked() *AppCatalogStore {
	if c != nil && c.catalogStore != nil {
		return c.catalogStore
	}
	return DefaultAppCatalogStore()
}
func (c *Collector) SetPTRLookupFuncForTest(fn func(ctx context.Context, ip string) (string, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ptrLookupFunc, c.ptrCache, c.cachedMergedLANDevs, c.lanDevsFetchedAt = fn, nil, nil, time.Time{}
	c.cachedArpFp, c.cachedIPv6Stamp = "", time.Time{}
	c.lastProfileEnvStatMono = time.Time{}
	c.profileSeq++
}
func (c *Collector) IsLowMemoryMode() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lowMemory
}
func (c *Collector) MaxTrackedFlows() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.effectiveMaxFlowsLocked()
}
func (c *Collector) ProfileHistoryMaxBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cmp.Or(c.profileHistoryMaxBytes, DefaultProfileHistoryMaxBytes)
}
func (c *Collector) effectiveMaxFlowsLocked() int {
	return cmp.Or(c.maxTrackedFlows, DefaultMaxTrackedFlows)
}
func (c *Collector) currentTimeLocked() time.Time {
	if c.nowFunc != nil {
		return c.nowFunc()
	}
	return time.Now()
}
func (c *Collector) syncClashEndpointsLocked() {
	if c.customEndpoints {
		return
	}
	fp := auditFileFingerprint(constant.SingBoxConfigFile)
	if len(c.endpoints) > 0 && c.clashCfgFp == fp {
		return
	}
	c.endpoints, c.secret, c.clashCfgFp = singbox.ClashAPIEndpoints(), singbox.ClashAPISecret(), fp
}
func (c *Collector) UpdateConfig(cfg *config.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg = cfg
	if c.archiveStore != nil {
		c.archiveStore.invalidateBudget()
	}
	c.profileSeq++
	c.syncClashEndpointsLocked()
}
func (c *Collector) CollectWithConfig(ctx context.Context, cfg *config.Config, opts CollectOptions) *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg = cfg
	c.syncClashEndpointsLocked()
	return c.collectLocked(ctx, opts)
}
func (c *Collector) SampleActiveConnections(ctx context.Context) bool {
	return c.SampleActiveConnectionsDebounced(ctx, 0)
}

// SampleActiveConnectionsDebounced 采样活跃连接，并在脏状态下按 minSaveInterval 防抖落盘。
// 当 minSaveInterval <= 0 时退化为每次状态变更立即写盘（与 SampleActiveConnections 一致）。
func (c *Collector) SampleActiveConnectionsDebounced(ctx context.Context, minSaveInterval time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _, _, _, _, _, reachable := c.sampleActiveLocked(ctx, c.currentTimeLocked(), minSaveInterval, true)
	return reachable
}

// Flush 将内存中尚未落盘的脏审计状态与画像 14 天历史立即原子刷盘（幂等、并发安全，供优雅退出使用）。
func (c *Collector) Flush() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTimeLocked()
	if c.stateDirty && c.cachedState != nil && c.statePath != "" {
		c.saveStateLocked(c.cachedState, nil, now)
	}
	if c.historyDirty && c.profileHistoryPath != "" {
		c.flushProfileHistoryLocked(now)
	}
}

func (c *Collector) shouldSaveDirtyStateLocked(now time.Time, minSaveInterval time.Duration) bool {
	if minSaveInterval <= 0 || c.lastSavedUnix == 0 || c.lastSavedAt.IsZero() {
		return true
	}
	if now.Unix() < c.lastSavedUnix {
		return true
	}
	elapsed := now.Sub(c.lastSavedAt)
	return elapsed < 0 || elapsed >= minSaveInterval
}
func (c *Collector) Collect(ctx context.Context, opts CollectOptions) *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.collectLocked(ctx, opts)
}
func purgeBlockedFlows(state *persistedAuditState, selfIPs map[string]bool, devDirectory map[string]lanDeviceInfo, engine *NonlinearEngine) bool {
	before := len(state.Flows)
	maps.DeleteFunc(state.Flows, func(_ string, e *persistedFlowEntry) bool {
		return e == nil || engine.IsBlocked(normalizeSourceDeviceIP(e.DeviceIP, selfIPs, devDirectory), e.Target)
	})
	changed := len(state.Flows) != before
	for _, prof := range state.Profiles {
		if prof == nil {
			continue
		}
		normDev := normalizeSourceDeviceIP(prof.DeviceIP, selfIPs, devDirectory)
		for tgt := range prof.ShadowTargets {
			if engine.IsBlocked(normDev, tgt) {
				delete(prof.ShadowTargets, tgt)
				changed = true
			}
		}
		for _, app := range prof.Apps {
			if app == nil {
				continue
			}
			for tgt := range app.TargetBytes {
				if engine.IsBlocked(normDev, tgt) {
					delete(app.TargetBytes, tgt)
					changed = true
				}
			}
			if len(app.SampleTargets) == 0 {
				continue
			}
			kept := app.SampleTargets[:0]
			for _, t := range app.SampleTargets {
				if engine.IsBlocked(normDev, t) {
					changed = true
				} else {
					kept = append(kept, t)
				}
			}
			app.SampleTargets = kept
		}
	}
	return changed
}
func (c *Collector) sampleActiveLocked(ctx context.Context, now time.Time, minSaveInterval time.Duration, probeL2 bool) (
	state *persistedAuditState, activeByKey map[string][]string, devDirectory map[string]lanDeviceInfo,
	selfIPs map[string]bool, engine *NonlinearEngine, usedAddr string, reachable bool,
) {
	nowT := c.currentTimeLocked()
	if c.cachedSelfIPs == nil || c.selfIPsFetchedAt.IsZero() || nowT.Sub(c.selfIPsFetchedAt) < 0 || nowT.Sub(c.selfIPsFetchedAt) >= cmp.Or(c.selfIPsRefreshInterval, 30*time.Second) {
		c.cachedSelfIPs, c.selfIPsFetchedAt = collectLocalInterfaceIPs(), nowT
	}
	state, devDirectory, selfIPs, engine = c.loadStateLocked(now.Unix()), c.resolveLANDevicesLocked(), c.cachedSelfIPs, c.resolveEngineLocked()
	activeByKey = make(map[string][]string)
	connsResp, addr, err := c.fetchConnectionsLocked(ctx)
	candIPs := make([]string, 0, len(state.Flows)+16)
	if err == nil && connsResp != nil {
		for _, conn := range connsResp.Connections {
			if src := strings.TrimSpace(conn.Metadata.SourceIP); src != "" {
				candIPs = append(candIPs, src)
			}
		}
	}
	for _, e := range state.Flows {
		if e != nil && e.DeviceIP != "" {
			candIPs = append(candIPs, e.DeviceIP)
		}
	}
	if len(candIPs) > 0 {
		c.enrichSideRouterPTRDevicesLocked(ctx, devDirectory, selfIPs, candIPs)
	}
	if err != nil || connsResp == nil {
		if purgeBlockedFlows(state, selfIPs, devDirectory, engine) {
			c.stateDirty = true
			c.profileSeq++
			c.earliestFlowExpiryUnix = computeEarliestFlowExpiry(state.Flows)
			if c.statePath != "" {
				c.saveStateLocked(state, activeByKey, now)
			}
		}
		return state, activeByKey, devDirectory, selfIPs, engine, "", false
	}
	ingested := c.ingestConnectionsLocked(state, connsResp.Connections, devDirectory, selfIPs, activeByKey, engine, now)
	l2Updated := probeL2 && c.probeL2PresenceLocked(ctx, state, devDirectory, selfIPs, now)
	blockTrimmed := purgeBlockedFlows(state, selfIPs, devDirectory, engine)
	boundsTrimmed := c.enforceBoundsLocked(state, activeByKey, devDirectory, selfIPs, engine, now.Unix())
	if ingested || l2Updated || blockTrimmed || boundsTrimmed {
		c.stateDirty = true
		c.profileSeq++
		c.earliestFlowExpiryUnix = computeEarliestFlowExpiry(state.Flows)
	}
	missing := c.statePath != "" && (c.cachedStateFp == "" || strings.HasSuffix(c.cachedStateFp, "|missing"))
	needSave := (missing && len(state.Flows) > 0) || blockTrimmed ||
		(c.stateDirty && c.shouldSaveDirtyStateLocked(now, minSaveInterval)) ||
		(!c.stateDirty && c.lastSavedUnix > 0 && now.Unix()-c.lastSavedUnix >= 3600 && len(state.Flows) > 0)
	if needSave {
		c.saveStateLocked(state, activeByKey, now)
	}
	c.maybeFlushProfileHistoryLocked(now)
	return state, activeByKey, devDirectory, selfIPs, engine, addr, true
}
func engineConfigFingerprint(cfg *config.Config) string {
	if cfg == nil {
		return "nil"
	}
	var b strings.Builder
	b.WriteByte(map[bool]byte{true: '1', false: '0'}[cfg.Audit.IsPCDNBlockEnabled()])
	for _, s := range []string{cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain(), strings.TrimSpace(cfg.Server.ServerIP)} {
		b.WriteString("|" + s)
	}
	for _, sub := range cfg.Subs {
		b.WriteString("|s:" + sub.URL)
	}
	for _, w := range cfg.Audit.Whitelist {
		b.WriteString("|w:" + w)
	}
	for _, r := range cfg.CustomRules.Block {
		b.WriteString("|b:" + r.SourceIP + "@" + r.Target)
	}
	return b.String()
}
func (c *Collector) resolveEngineLocked() *NonlinearEngine {
	fp := engineConfigFingerprint(c.cfg)
	if c.cachedEngine != nil && c.cachedEngineFp == fp {
		return c.cachedEngine
	}
	c.cachedEngine, c.cachedEngineFp = NewNonlinearEngine(c.cfg), fp
	return c.cachedEngine
}
func resolveFlowDeviceIdentity(normDevIP string, entry *persistedFlowEntry, devDirectory map[string]lanDeviceInfo) (name, mac string) {
	if normDevIP == "127.0.0.1" || normDevIP == "::1" {
		return "本机网关 (Localhost)", ""
	}
	name, mac = entry.DeviceName, entry.DeviceMAC
	if info, ok := devDirectory[normDevIP]; ok {
		name, mac = cmp.Or(info.Name, name), cmp.Or(info.MAC, mac)
	}
	return cmp.Or(name, normDevIP), mac
}
func baseFlowRecord(e *persistedFlowEntry, normDevIP, devName string, activeCount int) FlowRecord {
	return FlowRecord{
		Key: e.Key, DeviceIP: normDevIP, DeviceName: devName, DeviceRole: InferDeviceRole(devName),
		Target: e.Target, RawHost: e.RawHost, DestIP: e.DestIP, DestPort: e.DestPort, IsDirectIP: e.IsDirectIP,
		Network: e.Network, Outbound: e.Outbound, UploadBytes: e.UploadBytes, DownloadBytes: e.DownloadBytes,
		ConnCount: e.ConnCount, ActiveConns: activeCount, ActiveSpanSec: max(int64(60), e.LastSeenUnix-e.FirstSeenUnix),
		NightHits: e.NightHits, IntervalCV: computeIntervalCV(e.ArrivalsUnix),
	}
}
func buildRawFlowRecords(cfg *config.Config, store *AppCatalogStore, state *persistedAuditState, activeByKey map[string][]string, liveRates map[string]flowLiveRate, activeDetails map[string][]ActiveConnDetail, devDirectory map[string]lanDeviceInfo, selfIPs map[string]bool, engine *NonlinearEngine, now time.Time) []FlowRecord {
	rawFlows, displayLoc := make([]FlowRecord, 0, len(state.Flows)), now.Location()
	for _, entry := range state.Flows {
		normDevIP := normalizeSourceDeviceIP(entry.DeviceIP, selfIPs, devDirectory)
		if engine.IsBlocked(normDevIP, entry.Target) {
			continue
		}
		devName, devMAC := resolveFlowDeviceIdentity(normDevIP, entry, devDirectory)
		devName, activeIDs := FormatFriendlyDeviceName(cfg, normDevIP, devMAC, devName), activeByKey[entry.Key]
		rec := baseFlowRecord(entry, normDevIP, devName, len(activeIDs))
		rec.DeviceMAC, rec.Chains, rec.Rule = devMAC, slices.Clone(entry.Chains), entry.Rule
		rec.AppName = cmp.Or(store.ClassifyApp(entry.Target, entry.DestIP, entry.Rule, entry.RawHost).Name, IdentifyApp(entry.Target, entry.DestIP, entry.Rule, entry.RawHost))
		rec.ThrottledRateKBps, rec.ActiveConnIDs = matchThrottleRateKBps(cfg, entry.Target, entry.DestPort), activeIDs
		rec.FirstSeen, rec.LastSeen = time.Unix(entry.FirstSeenUnix, 0).In(displayLoc).Format("15:04:05"), time.Unix(entry.LastSeenUnix, 0).In(displayLoc).Format("15:04:05")
		rec.LastSeenUnix, rec.AIReview = entry.LastSeenUnix, LookupCachedAIReview(entry.Target)
		if len(activeIDs) > 0 {
			if lr, ok := liveRates[entry.Key]; ok {
				rec.CurrentUploadBps, rec.CurrentDownloadBps = math.Round(lr.upBps*10)/10, math.Round(lr.downBps*10)/10
			}
			if activeDetails != nil {
				rec.ActiveConnDetails = slices.Clone(activeDetails[entry.Key])
			}
		}
		rawFlows = append(rawFlows, rec)
	}
	return rawFlows
}
func isIPv4Literal(ip string) bool {
	p := net.ParseIP(strings.TrimSpace(ip))
	return p != nil && p.To4() != nil
}
func accumulateDeviceSummary(deviceAgg map[string]*DeviceSummary, rec FlowRecord, rep *Report) {
	macNorm, aggKey := strings.ToLower(strings.TrimSpace(rec.DeviceMAC)), rec.DeviceIP
	if macNorm != "" {
		aggKey = "mac:" + macNorm
	}
	ds := deviceAgg[aggKey]
	if ds == nil {
		ds = &DeviceSummary{DeviceIP: rec.DeviceIP, DeviceName: rec.DeviceName, DeviceMAC: macNorm, DeviceRole: rec.DeviceRole}
		deviceAgg[aggKey] = ds
	} else {
		if isIPv4Literal(rec.DeviceIP) && !isIPv4Literal(ds.DeviceIP) {
			ds.DeviceIP = rec.DeviceIP
		}
		if rec.DeviceName != "" && rec.DeviceName != rec.DeviceIP && (ds.DeviceName == "" || ds.DeviceName == ds.DeviceIP) {
			ds.DeviceName, ds.DeviceRole = rec.DeviceName, InferDeviceRole(rec.DeviceName)
		}
	}
	ds.UploadBytes, ds.DownloadBytes, ds.FlowCount, ds.ActiveConns = ds.UploadBytes+rec.UploadBytes, ds.DownloadBytes+rec.DownloadBytes, ds.FlowCount+1, ds.ActiveConns+rec.ActiveConns
	if rec.State != EnforcementObserved {
		return
	}
	ds.MaxSecurityScore, ds.MaxPrivacyScore, ds.MaxRiskScore = max(ds.MaxSecurityScore, rec.SecurityScore), max(ds.MaxPrivacyScore, rec.PrivacyScore), max(ds.MaxRiskScore, rec.RiskScore)
	switch rec.Threat {
	case ThreatHighRisk:
		ds.HighRiskCount, rep.HighRiskFlows, rep.SuspiciousFlows = ds.HighRiskCount+1, rep.HighRiskFlows+1, rep.SuspiciousFlows+1
	case ThreatSuspicious:
		ds.SuspiciousCount, rep.SuspiciousFlows = ds.SuspiciousCount+1, rep.SuspiciousFlows+1
	}
}
func evaluateAndFilterFlows(engine *NonlinearEngine, rawFlows []FlowRecord, opts CollectOptions, rep *Report) ([]FlowRecord, map[string]*DeviceSummary) {
	engine.AnnotateDirectIPSubnetClusters(rawFlows)
	engine.AnnotatePCDNSwarmBehaviors(rawFlows)
	lowerFilter, deviceAgg, filtered := strings.ToLower(strings.TrimSpace(opts.DeviceFilter)), make(map[string]*DeviceSummary), make([]FlowRecord, 0, len(rawFlows))
	for i := range rawFlows {
		engine.EvaluateFlow(&rawFlows[i])
		rec := rawFlows[i]
		if rec.PCDNKind != "" {
			rep.PCDNDetectedFlows++
		}
		accumulateDeviceSummary(deviceAgg, rec, rep)
		if opts.OnlySuspect && (rec.State != EnforcementObserved || (rec.RiskScore < 35 && rec.Threat == ThreatNormal)) {
			continue
		}
		if lowerFilter == "" || (rec.SubnetCluster != nil && strings.Contains(strings.ToLower(rec.SubnetCluster.CIDR), lowerFilter)) ||
			slices.ContainsFunc([]string{rec.DeviceIP, rec.DeviceName, rec.DeviceMAC, rec.Target, rec.AppName}, func(f string) bool {
				return strings.Contains(strings.ToLower(f), lowerFilter)
			}) {
			filtered = append(filtered, rec)
		}
	}
	return filtered, deviceAgg
}
func (c *Collector) collectLocked(ctx context.Context, opts CollectOptions) *Report {
	now := c.nowFunc()
	rep := &Report{GeneratedAt: now.Format("2006-01-02 15:04:05"), Devices: []DeviceSummary{}, Flows: []FlowRecord{}, PCDNRuleCount: len(singbox.BuiltinPCDNDomainSuffixes)}
	if c.cfg == nil {
		rep.BlockRules = singbox.EffectiveBlockRules(nil)
		rep.BlockedCount, rep.PCDNBlockEnabled = len(rep.BlockRules), true
	} else {
		rep.BlockRules, rep.Throttles, rep.Whitelist = singbox.EffectiveBlockRules(c.cfg), slices.Clone(c.cfg.Audit.Throttles), slices.Clone(c.cfg.Audit.Whitelist)
		rep.BlockedCount, rep.WhitelistCount = len(rep.BlockRules), len(rep.Whitelist)
		rep.DirectDevices, rep.PCDNBlockEnabled = slices.Clone(c.cfg.Audit.DirectDevices), c.cfg.Audit.IsPCDNBlockEnabled()
	}
	state, activeByKey, devDirectory, selfIPs, engine, usedAddr, reachable := c.sampleActiveLocked(ctx, now, auditReadPathSaveDebounceSec*time.Second, false)
	if !reachable {
		if len(state.Flows) == 0 {
			rep.Message = "未检测到运行中的 sing-box 代理实例 (Clash API 不可达)"
			return rep
		}
		rep.Message = "当前 sing-box 控制端口不可达，正在展示最近缓存的设备审计快照"
	} else {
		rep.Reachable, rep.ControllerAddr = true, usedAddr
	}
	rawFlows := buildRawFlowRecords(c.cfg, c.effectiveCatalogStoreLocked(), state, activeByKey, c.flowLiveRates, c.flowActiveDetails, devDirectory, selfIPs, engine, now)
	allFlows, deviceAgg := evaluateAndFilterFlows(engine, rawFlows, opts, rep)
	devices := make([]DeviceSummary, 0, len(deviceAgg))
	for _, ds := range deviceAgg {
		ds.UploadRatio = math.Round((float64(ds.UploadBytes)/(float64(ds.DownloadBytes)+65536.0))*100) / 100
		ds.AllowOverseas = c.cfg == nil || c.cfg.Audit.IsDeviceOverseasAllowed(ds.DeviceIP)
		devices = append(devices, *ds)
	}
	slices.SortFunc(devices, func(a, b DeviceSummary) int {
		return cmp.Or(cmp.Compare(b.HighRiskCount, a.HighRiskCount), cmp.Compare(b.SuspiciousCount, a.SuspiciousCount), cmp.Compare(b.UploadBytes, a.UploadBytes))
	})
	rep.TotalFlows, rep.Devices = len(state.Flows), devices
	SortFlows(allFlows, opts.SortBy, opts.SortAsc)
	if limit := cmp.Or(opts.Limit, 100); limit > 0 && len(allFlows) > limit {
		allFlows = allFlows[:limit]
	}
	var aiCfg config.AuditAIConfig
	if c.cfg != nil {
		aiCfg = c.cfg.Audit.AI
	}
	advisor := NewAdvisor(aiCfg)
	rep.AIEnabled = opts.EnableAI || advisor.IsRemoteLLMConfigured()
	if opts.EnableAI {
		advisor.ReviewSuspiciousFlows(ctx, allFlows, opts.CallerIP)
		reEvaluated := false
		for i := range allFlows {
			if rev := allFlows[i].AIReview; rev != nil && rev.Verdict == AIDoNotBlock && allFlows[i].RiskScore > 28 && rev.Source != "" && rev.Source != "builtin_expert" && rev.Source != "trusted_baseline" {
				engine.EvaluateFlow(&allFlows[i])
				reEvaluated = true
			}
		}
		if reEvaluated {
			SortFlows(allFlows, opts.SortBy, opts.SortAsc)
		}
	}
	rep.Flows = allFlows
	return rep
}
func trimFlowsRiskAware(st *persistedAuditState, limit int, activeByKey map[string][]string, devDir map[string]lanDeviceInfo, selfIPs map[string]bool, engine *NonlinearEngine) bool {
	if st == nil || len(st.Flows) <= limit {
		return false
	}
	if engine == nil {
		engine = NewNonlinearEngine(nil)
	}
	entries, evalFlows := make([]*persistedFlowEntry, 0, len(st.Flows)), make([]FlowRecord, 0, len(st.Flows))
	for _, e := range st.Flows {
		if e == nil {
			continue
		}
		normDevIP := e.DeviceIP
		if selfIPs != nil || devDir != nil {
			normDevIP = normalizeSourceDeviceIP(e.DeviceIP, selfIPs, devDir)
		}
		devName, _ := resolveFlowDeviceIdentity(normDevIP, e, devDir)
		entries = append(entries, e)
		evalFlows = append(evalFlows, baseFlowRecord(e, normDevIP, devName, len(activeByKey[e.Key])))
	}
	engine.AnnotateDirectIPSubnetClusters(evalFlows)
	engine.AnnotatePCDNSwarmBehaviors(evalFlows)
	type scored struct {
		entry            *persistedFlowEntry
		tier, score, act int
	}
	cands := make([]scored, len(entries))
	for i := range evalFlows {
		engine.EvaluateFlow(&evalFlows[i])
		tier, f := 0, &evalFlows[i]
		if f.Threat == ThreatHighRisk || f.PCDNKind == "upload" || f.PCDNKind == "swarm" {
			tier = 3
		} else if f.Threat == ThreatSuspicious || f.PCDNKind != "" {
			tier = 2
		} else if f.Threat == ThreatNotice {
			tier = 1
		}
		act := 0
		if f.ActiveConns > 0 {
			act = 1
		}
		cands[i] = scored{entries[i], tier, f.RiskScore, act}
	}
	slices.SortFunc(cands, func(a, b scored) int {
		aProt, bProt := a.tier >= 2, b.tier >= 2
		if aProt != bProt {
			if aProt {
				return -1
			}
			return 1
		}
		if aProt {
			return cmp.Or(cmp.Compare(b.tier, a.tier), cmp.Compare(b.score, a.score), cmp.Compare(b.act, a.act),
				cmp.Compare(b.entry.UploadBytes, a.entry.UploadBytes), cmp.Compare(b.entry.LastSeenUnix, a.entry.LastSeenUnix), cmp.Compare(a.entry.Key, b.entry.Key))
		}
		return cmp.Or(cmp.Compare(b.act, a.act), cmp.Compare(b.tier, a.tier), cmp.Compare(b.score, a.score),
			cmp.Compare(b.entry.LastSeenUnix, a.entry.LastSeenUnix), cmp.Compare(b.entry.UploadBytes, a.entry.UploadBytes), cmp.Compare(a.entry.Key, b.entry.Key))
	})
	trimmed := make(map[string]*persistedFlowEntry, limit)
	for _, cand := range cands[:min(limit, len(cands))] {
		trimmed[cand.entry.Key] = cand.entry
	}
	st.Flows = trimmed
	return true
}
func pruneExcessConnCursors(st *persistedAuditState, maxCursors int, activeByKey map[string][]string, lowMem bool, nowUnix int64) bool {
	if st == nil || len(st.ConnCursors) <= maxCursors {
		return false
	}
	before, activeIDs, idleTTL := len(st.ConnCursors), make(map[string]struct{}, maxCursors), int64(7200)
	for _, ids := range activeByKey {
		for _, id := range ids {
			activeIDs[id] = struct{}{}
		}
	}
	if lowMem {
		idleTTL = 120
	}
	maps.DeleteFunc(st.ConnCursors, func(id string, cur connByteCursor) bool {
		_, active := activeIDs[id]
		return !active && nowUnix > 0 && nowUnix-cur.SeenUnix > idleTTL
	})
	if activeByKey != nil && len(st.ConnCursors) > maxCursors {
		maps.DeleteFunc(st.ConnCursors, func(id string, _ connByteCursor) bool {
			_, active := activeIDs[id]
			return !active
		})
	}
	if len(st.ConnCursors) > maxCursors {
		type cp struct {
			id  string
			cur connByteCursor
		}
		all := make([]cp, 0, len(st.ConnCursors))
		for id, cur := range st.ConnCursors {
			all = append(all, cp{id, cur})
		}
		slices.SortFunc(all, func(a, b cp) int {
			return cmp.Or(cmp.Compare(b.cur.SeenUnix, a.cur.SeenUnix), cmp.Compare(a.id, b.id))
		})
		capped := make(map[string]connByteCursor, maxCursors)
		for _, item := range all[:maxCursors] {
			capped[item.id] = item.cur
		}
		st.ConnCursors = capped
	} else if lowMem && before >= maxCursors*2 {
		st.ConnCursors = maps.Clone(st.ConnCursors)
	}
	return len(st.ConnCursors) != before
}
func (c *Collector) enforceBoundsLocked(st *persistedAuditState, activeByKey map[string][]string, devDir map[string]lanDeviceInfo, selfIPs map[string]bool, engine *NonlinearEngine, nowUnix int64) bool {
	if st == nil {
		return false
	}
	t1 := pruneExcessConnCursors(st, cmp.Or(c.maxConnCursors, maxTrackedConnDeltas), activeByKey, c.lowMemory, nowUnix)
	t2 := trimFlowsRiskAware(st, c.effectiveMaxFlowsLocked(), activeByKey, devDir, selfIPs, engine)
	t3 := trimLiveProfilesLocked(st, cmp.Or(c.maxProfileDevices, 64), cmp.Or(c.maxAppsPerDevice, 24))
	return t1 || t2 || t3
}
