// 文件职责：实现 SmartDNS 引擎适配器、内存盘逐包 24h 环形统计器、上游探测与写操作控制面。
package localdns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/smartdns"
)

const (
	statsSourceSmartDNS, statsSourceLabelSmartDNS                = "smartdns_audit", "SmartDNS 内存盘逐包审计"
	LowMemoryMaxDomainsPerBucket, StandardMaxDomainsPerBucket    = 256, 1024
	statsRingBuckets, maxTopBlockedDomains, maxTopQueriedDomains = 24, 12, 8
)

type hourBucket struct {
	hourKey, totalQueries, totalBlocked, latencySamples int64
	hasData                                             bool
	latencySumMs                                        float64
	queried, blocked                                    map[string]int64
}
type StatsRing struct {
	mu                  sync.Mutex
	maxDomainsPerBucket int
	buckets             [statsRingBuckets]hourBucket
}

func NewStatsRing(lowMemory bool) *StatsRing {
	if lowMemory {
		return NewStatsRingWithCap(LowMemoryMaxDomainsPerBucket)
	}
	return NewStatsRingWithCap(StandardMaxDomainsPerBucket)
}
func NewStatsRingWithCap(maxDomainsPerBucket int) *StatsRing {
	if maxDomainsPerBucket <= 0 {
		maxDomainsPerBucket = LowMemoryMaxDomainsPerBucket
	}
	return &StatsRing{maxDomainsPerBucket: maxDomainsPerBucket}
}
func normalizeStatsDomain(raw string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" || strings.ContainsAny(d, " \t\r\n") || net.ParseIP(d) != nil {
		return ""
	}
	return d
}
func hourKeyFor(ts time.Time) int64 {
	if ts.IsZero() {
		ts = time.Now()
	}
	return ts.UTC().Truncate(time.Hour).Unix() / 3600
}
func (r *StatsRing) Record(ts time.Time, domain string, blocked bool, latencyMs float64) {
	dom := normalizeStatsDomain(domain)
	if r == nil || dom == "" {
		return
	}
	hk := hourKeyFor(ts)
	r.mu.Lock()
	defer r.mu.Unlock()
	slot := (hk%int64(len(r.buckets)) + int64(len(r.buckets))) % int64(len(r.buckets))
	b := &r.buckets[slot]
	if b.hasData && hk < b.hourKey {
		return
	}
	if !b.hasData || hk > b.hourKey {
		b.hourKey, b.hasData, b.totalQueries, b.totalBlocked, b.latencySumMs, b.latencySamples = hk, true, 0, 0, 0, 0
		clear(b.queried)
		clear(b.blocked)
	}
	b.totalQueries++
	if latencyMs > 0 && !math.IsNaN(latencyMs) && !math.IsInf(latencyMs, 0) {
		b.latencySumMs += latencyMs
		b.latencySamples++
	}
	incBucket := func(m *map[string]int64, initCap int) {
		if *m == nil {
			*m = make(map[string]int64, min(initCap, r.maxDomainsPerBucket))
		}
		if _, exists := (*m)[dom]; exists || len(*m) < r.maxDomainsPerBucket {
			(*m)[dom]++
		}
	}
	incBucket(&b.queried, 64)
	if blocked {
		b.totalBlocked++
		incBucket(&b.blocked, 32)
	}
}
func (r *StatsRing) Snapshot(now time.Time, fallbackAvgLatencyMs float64) adguard.ControlStats {
	out := adguard.ControlStats{TopBlockedDomains: []adguard.DomainStatItem{}, TopQueriedDomains: []adguard.DomainStatItem{}}
	if r == nil {
		return out
	}
	nowHour, minHour := hourKeyFor(now), hourKeyFor(now)-(statsRingBuckets-1)
	r.mu.Lock()
	var totalQueries, totalBlocked, latencySamples int64
	var latencySumMs float64
	queriedTotals, blockedTotals := make(map[string]int64), make(map[string]int64)
	for i := range r.buckets {
		b := &r.buckets[i]
		if !b.hasData || b.hourKey < minHour || b.hourKey > nowHour {
			continue
		}
		totalQueries, totalBlocked, latencySumMs, latencySamples = totalQueries+b.totalQueries, totalBlocked+b.totalBlocked, latencySumMs+b.latencySumMs, latencySamples+b.latencySamples
		for dom, cnt := range b.queried {
			queriedTotals[dom] += cnt
		}
		for dom, cnt := range b.blocked {
			blockedTotals[dom] += cnt
		}
	}
	r.mu.Unlock()
	out.NumDNSQueries, out.NumBlockedFiltering = totalQueries, totalBlocked
	if totalQueries > 0 {
		out.BlockedPercent = math.Round(((float64(totalBlocked)/float64(totalQueries))*100)*10) / 10
	}
	if latencySamples > 0 {
		out.AvgProcessingMs = math.Round((latencySumMs/float64(latencySamples))*10) / 10
	} else if fallbackAvgLatencyMs > 0 && !math.IsNaN(fallbackAvgLatencyMs) && !math.IsInf(fallbackAvgLatencyMs, 0) {
		out.AvgProcessingMs = math.Round(fallbackAvgLatencyMs*10) / 10
	}
	out.TopQueriedDomains, out.TopBlockedDomains = topDomainItems(queriedTotals, maxTopQueriedDomains), topDomainItems(blockedTotals, maxTopBlockedDomains)
	return out
}
func topDomainItems(counts map[string]int64, limit int) []adguard.DomainStatItem {
	if len(counts) == 0 || limit <= 0 {
		return []adguard.DomainStatItem{}
	}
	items := make([]adguard.DomainStatItem, 0, len(counts))
	for dom, cnt := range counts {
		if cnt > 0 {
			items = append(items, adguard.DomainStatItem{Domain: dom, Count: cnt})
		}
	}
	slices.SortFunc(items, func(a, b adguard.DomainStatItem) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Domain, b.Domain))
	})
	return items[:min(len(items), limit)]
}
func (r *StatsRing) Reset() {
	if r != nil {
		r.mu.Lock()
		clear(r.buckets[:])
		r.mu.Unlock()
	}
}

type SmartDNSEngine struct {
	cfg    *config.Config
	deps   EngineDeps
	mgr    *smartdns.Manager
	stats  *StatsRing
	tailer *smartdns.AuditLogTailer
}

func NewSmartDNSEngine(cfg *config.Config, deps EngineDeps) *SmartDNSEngine {
	e := &SmartDNSEngine{
		cfg: cmp.Or(cfg, &config.Config{}), deps: deps, stats: cmp.Or(deps.SmartDNSStats, NewStatsRing(true)),
		tailer: cmp.Or(deps.SmartDNSTailer, smartdns.NewAuditLogTailer(cmp.Or(strings.TrimSpace(deps.SmartDNSAuditLogPath), constant.SmartDNSAuditLogPath))),
	}
	e.mgr = cmp.Or(deps.SmartDNSManager, e.buildManager())
	return e
}
func shouldSmartDNSBlockAAAA(cfg *config.Config) bool {
	return cfg == nil || cfg.Gateway.EffectiveIPv6Mode() == config.GatewayIPv6Off
}
func (e *SmartDNSEngine) binPath() string {
	return cmp.Or(strings.TrimSpace(e.deps.SmartDNSBinPath), constant.SmartDNSInstallPath)
}
func (e *SmartDNSEngine) configFilePath() string {
	return cmp.Or(strings.TrimSpace(e.deps.SmartDNSConfigFile), constant.SmartDNSConfigFile)
}
func (e *SmartDNSEngine) serviceName() string {
	return cmp.Or(strings.TrimSpace(e.deps.SmartDNSServiceName), constant.SmartDNSServiceName)
}
func (e *SmartDNSEngine) now() time.Time {
	if e.deps.NowFunc != nil {
		return e.deps.NowFunc()
	}
	return time.Now()
}
func (e *SmartDNSEngine) buildManager() *smartdns.Manager {
	rulesDir := cmp.Or(strings.TrimSpace(e.deps.SmartDNSRulesDir), constant.SmartDNSRulesDir)
	if strings.TrimSpace(e.deps.SmartDNSRulesDir) == "" && strings.TrimSpace(e.deps.SmartDNSConfigFile) != "" {
		rulesDir = filepath.Join(filepath.Dir(strings.TrimSpace(e.deps.SmartDNSConfigFile)), "smartdns-rules.d")
	}
	opts := smartdns.ManagerOptions{
		BinaryPath: e.binPath(), ConfigDir: cmp.Or(strings.TrimSpace(e.deps.SmartDNSConfigDir), constant.SmartDNSConfigDir),
		ConfigFile: e.configFilePath(), RulesDir: rulesDir, AuditLogPath: cmp.Or(strings.TrimSpace(e.deps.SmartDNSAuditLogPath), constant.SmartDNSAuditLogPath),
		LogFilePath: cmp.Or(strings.TrimSpace(e.deps.SmartDNSLogFilePath), smartdns.DefaultLogFilePath),
		PIDFilePath: cmp.Or(strings.TrimSpace(e.deps.SmartDNSPIDFilePath), smartdns.DefaultPIDFilePath), ServiceName: e.serviceName(), GOOS: e.deps.GOOS, GOARCH: e.deps.GOARCH,
		ServiceMgr: e.deps.ServiceMgr, ReadMemInfo: e.deps.ReadMemInfo, ReadDiskSpace: e.deps.ReadDiskSpace,
		HTTPClient: e.deps.HTTPClient, ProbeDNSFunc: e.deps.ProbeDNSFunc, Config: e.buildConfigInput(),
	}
	if ex := e.deps.SmartDNSExtraOpt; ex != nil {
		opts.DownloadFunc, opts.ExecVerifyFunc = ex.DownloadFunc, ex.ExecVerifyFunc
		opts.ReleaseAPIBase, opts.SystemdDir, opts.ProcdDir = cmp.Or(ex.ReleaseAPIBase, opts.ReleaseAPIBase), cmp.Or(ex.SystemdDir, opts.SystemdDir), cmp.Or(ex.ProcdDir, opts.ProcdDir)
	}
	return smartdns.NewManager(opts)
}
func validateUniqueDomains(raw []string, filter func(string) string) []string {
	out, seen := make([]string, 0, len(raw)), make(map[string]struct{}, len(raw))
	for _, item := range raw {
		clean := filter(item)
		if clean == "" {
			continue
		}
		if dom, err := smartdns.ValidateDomain(clean); err == nil {
			if _, dup := seen[dom]; !dup {
				seen[dom], out = struct{}{}, append(out, dom)
			}
		}
	}
	return out
}
func extractSmartDNSAuditBlockDomains(blocks []config.BlockRule) []string {
	raws := make([]string, 0, len(blocks))
	for _, b := range blocks {
		if raw := strings.TrimSpace(b.Target); raw != "" && !strings.HasPrefix(strings.ToLower(raw), "ruleset:") && strings.TrimSpace(b.SourceIP) == "" {
			raws = append(raws, raw)
		}
	}
	return validateUniqueDomains(raws, func(s string) string {
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(s), "*."), ".")
		if net.ParseIP(clean) != nil || strings.Contains(clean, "/") {
			return ""
		}
		return clean
	})
}
func (e *SmartDNSEngine) buildConfigInput() smartdns.ConfigInput {
	now, ups := e.now(), e.cfg.DNS.Upstreams
	if len(ups) == 0 {
		ups = smartdns.DefaultUpstreams()
	}
	wl := validateUniqueDomains(singbox.EffectiveAdBlockWhitelist(e.cfg), func(raw string) string { return strings.TrimPrefix(strings.TrimSpace(raw), "*.") })
	rewrites := make([]smartdns.RewriteEntry, 0, len(e.cfg.DNS.Rewrites))
	for _, r := range e.cfg.DNS.Rewrites {
		if dom, err := smartdns.ValidateDomain(strings.TrimPrefix(strings.TrimSpace(r.Domain), "*.")); err == nil {
			if ans, aErr := smartdns.ValidateRewriteAnswer(r.Answer); aErr == nil {
				rewrites = append(rewrites, smartdns.RewriteEntry{Domain: dom, Answer: ans})
			}
		}
	}
	totalRAM := sysinfo.TotalRAMBytes()
	if e.deps.ReadMemInfo != nil {
		if mi, err := e.deps.ReadMemInfo(); err == nil {
			totalRAM = mi.TotalBytes
		} else {
			totalRAM = 0
		}
	}
	return smartdns.ConfigInput{
		DNSPort: e.cfg.DNS.GetDNSPort(), Upstreams: slices.Clone(ups), UpstreamMode: smartdns.NormalizeUpstreamMode(e.cfg.DNS.UpstreamMode), Whitelist: wl, Rewrites: rewrites,
		AuditBlockedDomains: extractSmartDNSAuditBlockDomains(e.cfg.CustomRules.Block),
		EnabledFilters:      slices.Clone(e.cfg.DNS.SmartDNSFilters), BlockAAAA: shouldSmartDNSBlockAAAA(e.cfg),
		ProtectionPaused: e.cfg.DNS.IsAdblockPaused(now), MirrorURL: e.cfg.GitHub.MirrorURL,
		IsLowMemory: e.cfg.EffectiveLowMemory(totalRAM), IsUltraLowMemory: totalRAM > 0 && totalRAM <= smartdns.UltraLowTotalRAMBytes,
	}
}
func (e *SmartDNSEngine) ID() string { return constant.DNSEngineSmartDNS }
func (e *SmartDNSEngine) Meta() EngineMeta {
	return EngineMeta{ID: constant.DNSEngineSmartDNS, Name: "SmartDNS", Tagline: "C 语言极速多上游并发测速引擎，中小内存与小闪存路由首选，内存盘审计零磨损", DiskHint: "~3 MB", RAMHint: "~10 MB"}
}
func (e *SmartDNSEngine) Capabilities() Capabilities {
	return Capabilities{HasConfigPreview: true, HasQueryStats: true, HasFilterLists: true, HasCustomFilterURL: true, HasPauseProtection: true, CanClearCache: true, CanUninstall: true}
}
func (e *SmartDNSEngine) IsInstalled() bool {
	info, err := os.Stat(e.binPath())
	return err == nil && !info.IsDir()
}
func normalizeAuditEntryTime(ts, now time.Time) time.Time {
	if ts.IsZero() {
		return now
	}
	inWindow := func(t time.Time) bool { diff := now.Sub(t); return diff >= -30*time.Minute && diff <= 30*time.Minute }
	if inWindow(ts) {
		return ts
	}
	if asUTC := time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), ts.Nanosecond(), time.UTC); inWindow(asUTC) {
		return asUTC
	}
	return ts
}
func (e *SmartDNSEngine) DrainAuditLog() int {
	if e == nil || e.tailer == nil || e.stats == nil {
		return 0
	}
	entries, err := e.tailer.ReadNew()
	if err != nil || len(entries) == 0 {
		return 0
	}
	now, recorded := e.now(), 0
	for _, entry := range entries {
		if entry.Domain != "localhost" {
			e.stats.Record(normalizeAuditEntryTime(entry.Timestamp, now), entry.Domain, entry.Blocked, entry.LatencyMs)
			recorded++
		}
	}
	return recorded
}
func (e *SmartDNSEngine) Status(_ context.Context) EngineStatus {
	st := e.mgr.Status()
	return EngineStatus{Supported: st.Supported, Installed: st.Installed, Running: st.Running, DNSHealthy: st.DNSHealthy, Version: st.Version, DNSAddr: st.DNSAddr}
}
func smartDNSUpstreamModeLabel(mode string) string {
	switch smartdns.NormalizeUpstreamMode(mode) {
	case "parallel":
		return "多上游首包竞速（first-ping 优先返回最快测速结果）"
	case "load_balance":
		return "极速响应（fastest-response 跳过测速直接采用最快应答）"
	default:
		return "最快 IP 优选（fastest-ip 并发测速 ping/TCP 优选延迟最低的目标 IP）"
	}
}
func (e *SmartDNSEngine) buildFiltersAndPresets() ([]adguard.FilterItem, []adguard.PresetStatus) {
	curated, enabledSet := smartdns.CuratedFilterPresets(), make(map[string]bool, len(e.cfg.DNS.SmartDNSFilters))
	for _, u := range e.cfg.DNS.SmartDNSFilters {
		enabledSet[smartdns.MigrateLegacyFilterURL(u)] = true
	}
	presets, filters := make([]adguard.PresetStatus, 0, len(curated)), make([]adguard.FilterItem, 0, len(curated)+len(e.cfg.DNS.SmartDNSFilters))
	curatedURLs := make(map[string]bool, len(curated))
	var idCounter int64 = 1
	for _, p := range curated {
		curatedURLs[p.URL] = true
		on := enabledSet[p.URL]
		presets = append(presets, adguard.PresetStatus{FilterPreset: adguard.FilterPreset{ID: p.ID, Name: p.Name, Desc: p.Desc, URL: p.URL, Recommended: p.Recommended}, Installed: on, Enabled: on})
		if on {
			filters = append(filters, adguard.FilterItem{ID: idCounter, Enabled: true, Name: p.Name, URL: p.URL})
			idCounter++
		}
	}
	for _, rawURL := range e.cfg.DNS.SmartDNSFilters {
		if u := smartdns.MigrateLegacyFilterURL(rawURL); u != "" && !curatedURLs[u] {
			filters = append(filters, adguard.FilterItem{ID: idCounter, Enabled: true, Name: u, URL: u})
			idCounter++
		}
	}
	return filters, presets
}
func (e *SmartDNSEngine) Overview(_ context.Context, singboxLinked bool) *OverviewSnapshot {
	e.DrainAuditLog()
	now, st, ups := e.now(), e.mgr.Status(), e.cfg.DNS.Upstreams
	if len(ups) == 0 {
		ups = smartdns.DefaultUpstreams()
	}
	mode := smartdns.NormalizeUpstreamMode(e.cfg.DNS.UpstreamMode)
	upInfos := make([]adguard.UpstreamServerInfo, 0, len(ups))
	for _, u := range ups {
		upInfos = append(upInfos, adguard.DescribeUpstream(u))
	}
	filters, presets := e.buildFiltersAndPresets()
	rewrites := make([]adguard.RewriteEntry, 0, len(e.cfg.DNS.Rewrites))
	for _, r := range e.cfg.DNS.Rewrites {
		rewrites = append(rewrites, adguard.RewriteEntry{Domain: r.Domain, Answer: r.Answer})
	}
	paused := e.cfg.DNS.IsAdblockPaused(now)
	var disabledMs int64
	var disabledUntil string
	if paused && e.cfg.DNS.AdblockDisabledUntil > now.Unix() {
		disabledMs = (e.cfg.DNS.AdblockDisabledUntil - now.Unix()) * 1000
		disabledUntil = time.Unix(e.cfg.DNS.AdblockDisabledUntil, 0).UTC().Format(time.RFC3339)
	}
	isOpenWrt := sysinfo.IsOpenWrt()
	if e.deps.IsOpenWrt != nil {
		isOpenWrt = e.deps.IsOpenWrt()
	}
	upPresets := adguard.CuratedUpstreamPresets()
	if gwIP := strings.TrimSpace(e.deps.UpstreamGatewayIP); gwIP != "" {
		if ip := net.ParseIP(gwIP); ip != nil && ip.To4() != nil && ip.To4().IsPrivate() && !ip.IsLoopback() {
			upPresets = append([]adguard.UpstreamPreset{{Address: "udp://" + ip.To4().String() + ":53", Name: fmt.Sprintf("上级主路由网关 (%s) · 级联协同", ip.To4().String()), Protocol: "Gateway"}}, upPresets...)
		}
	}
	return &OverviewSnapshot{
		OverviewSnapshot: adguard.OverviewSnapshot{
			Supported: st.Supported, Installed: st.Installed, Enabled: e.cfg.DNS.IsEnabled(), Running: st.Running, DNSHealthy: st.DNSHealthy, SingBoxLinked: singboxLinked,
			IsOpenWrt: isOpenWrt, Version: st.Version, DNSAddr: st.DNSAddr, ProtectionEnabled: !paused, ProtectionDisabledDurationMs: disabledMs, ProtectionDisabledUntil: disabledUntil,
			UpstreamMode: mode, UpstreamModeLabel: smartDNSUpstreamModeLabel(mode), Upstreams: upInfos, UpstreamPresets: upPresets,
			Stats: e.stats.Snapshot(now, 0), Filters: filters, TotalRulesCount: len(filters), Presets: presets,
			WhitelistedDomains: cmpOrEmptySlice(slices.Clone(e.cfg.DNS.Whitelist)), AutoWhitelistedSubs: cmpOrEmptySlice(singbox.ExtractSubscriptionDomains(e.cfg)),
			AuditManagedCount: len(extractSmartDNSAuditBlockDomains(e.cfg.CustomRules.Block)), Rewrites: rewrites},
		BlockAAAA: shouldSmartDNSBlockAAAA(e.cfg), StatsSource: statsSourceSmartDNS, StatsSourceLabel: statsSourceLabelSmartDNS, Capabilities: e.Capabilities(),
	}
}
func cmpOrEmptySlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
func (e *SmartDNSEngine) ConfigPreview(ctx context.Context) (*ConfigPreview, error) {
	content, err := e.mgr.EffectiveConfigPreview()
	if err != nil {
		return nil, err
	}
	st := e.Status(ctx)
	return &ConfigPreview{Engine: constant.DNSEngineSmartDNS, Title: "SmartDNS 生效配置与受管规则预览", Path: e.configFilePath(), Content: content, RuntimeSummary: fmt.Sprintf("SmartDNS 隔离回环模式 | 监听: %s | 版本: %s | 屏蔽 AAAA: %v | 启用规则集: %d", st.DNSAddr, cmp.Or(st.Version, "未检测到"), shouldSmartDNSBlockAAAA(e.cfg), len(e.cfg.DNS.SmartDNSFilters))}, nil
}
func (e *SmartDNSEngine) saveAndApply(ctx context.Context) error {
	if err := saveConfigWithDeps(e.deps, e.cfg); err != nil {
		return err
	}
	return e.mgr.ApplyConfig(ctx, e.buildConfigInput())
}
func (e *SmartDNSEngine) Install(ctx context.Context, opts InstallOptions) error {
	_, err := e.mgr.Install(ctx, smartdns.InstallOptions{Config: e.buildConfigInput(), ForceDownload: opts.ForceDownload, ForceLowMemory: opts.ForceLowMemory, SkipWaitReady: opts.SkipWaitReady})
	return err
}
func (e *SmartDNSEngine) Start(ctx context.Context) error {
	if err := e.mgr.ApplyConfig(ctx, e.buildConfigInput()); err != nil {
		return err
	}
	return e.mgr.Start()
}
func (e *SmartDNSEngine) Stop(context.Context) error { return e.mgr.Stop() }
func (e *SmartDNSEngine) Disable(ctx context.Context) error {
	_ = e.mgr.Stop()
	return cmp.Or(e.deps.ServiceMgr, servicemgr.Detect(nil)).Disable(ctx, e.serviceName())
}
func (e *SmartDNSEngine) Restart(ctx context.Context) error {
	if err := e.mgr.ApplyConfig(ctx, e.buildConfigInput()); err != nil {
		return err
	}
	return e.mgr.Restart()
}
func (e *SmartDNSEngine) Uninstall(ctx context.Context, _ bool) error { return e.mgr.Uninstall(ctx) }
func (e *SmartDNSEngine) EnsureHealthy(context.Context) error         { return e.mgr.EnsureHealthy() }
func (e *SmartDNSEngine) ClearCache(context.Context) error            { return e.mgr.ClearCache() }
func (e *SmartDNSEngine) SetProtection(ctx context.Context, enabled bool, durationMinutes int) error {
	if enabled {
		e.cfg.DNS.AdblockDisabledUntil = 0
	} else if durationMinutes > 0 {
		e.cfg.DNS.AdblockDisabledUntil = e.now().Add(time.Duration(durationMinutes) * time.Minute).Unix()
	} else {
		e.cfg.DNS.AdblockDisabledUntil = -1
	}
	return e.saveAndApply(ctx)
}
func (e *SmartDNSEngine) ProbeUpstreams(ctx context.Context, domain string) *adguard.ProbeReport {
	targetDomain, dnsAddr, upstreams := cmp.Or(strings.TrimSpace(domain), constant.DefaultDNSProbeDomain), net.JoinHostPort("127.0.0.1", strconv.Itoa(e.cfg.DNS.GetDNSPort())), e.cfg.DNS.Upstreams
	if len(upstreams) == 0 {
		upstreams = smartdns.DefaultUpstreams()
	}
	mode := smartdns.NormalizeUpstreamMode(e.cfg.DNS.UpstreamMode)
	probeDNS, probeRes, probeList := resolveProbeFuncs(e.deps, constant.DNSEngineSmartDNS)
	return adguard.RunProbeReport(ctx, dnsAddr, targetDomain, mode, smartDNSUpstreamModeLabel(mode), "本地 SmartDNS 未返回有效解析记录", upstreams, func(addr, dom string) ([]string, time.Duration, error) {
		if err := probeDNS(addr, 1200*time.Millisecond); err != nil {
			return nil, 0, fmt.Errorf("本地 SmartDNS (%s) 未响应: %v", addr, err)
		}
		return probeRes(addr, dom, 3500*time.Millisecond)
	}, probeList)
}
func (e *SmartDNSEngine) SetUpstreams(ctx context.Context, rawUpstreams []string, rawMode string, resetDefault bool) (*UpstreamUpdateResult, error) {
	if resetDefault {
		rawUpstreams, rawMode = smartdns.DefaultUpstreams(), config.DNSUpstreamModeFastestIP
	}
	mode := smartdns.NormalizeUpstreamMode(rawMode)
	cleaned, notes, err := adguard.ApplyUpstreamPlan(ctx, adguard.UpstreamBatchSpec{
		RawUpstreams: rawUpstreams, SkipDupAndProbe: e.deps.SkipProbeForTest,
		EngineLabel: "SmartDNS", AllFailErrPrefix: "所选加密上游均无法完成解析验证，已拦截保存以防断网",
		PrevUpstreamsFn: func() ([]string, bool) {
			prev := e.cfg.DNS.Upstreams
			if len(prev) == 0 {
				prev = smartdns.DefaultUpstreams()
			}
			return prev, resetDefault || mode != smartdns.NormalizeUpstreamMode(e.cfg.DNS.UpstreamMode)
		},
		NormalizeFn: func(raw string) (string, string, string, error) {
			s := strings.TrimSpace(raw)
			lower, note := strings.ToLower(s), ""
			if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "tls://") || strings.HasPrefix(lower, "quic://") || strings.HasPrefix(lower, "h3://") {
				if norm, _, n, nErr := adguard.NormalizeAndValidateUpstream(s); nErr == nil {
					s, note = norm, n
				}
			} else if rest, ok := strings.CutPrefix(lower, "udp://"); ok {
				if ip := net.ParseIP(strings.TrimSpace(rest)); ip != nil && ip.To4() != nil {
					s = "udp://" + ip.To4().String() + ":53"
				}
			}
			if _, fErr := smartdns.FormatUpstreamDirective(s); fErr != nil {
				return "", "", "", fErr
			}
			return s, "", note, nil
		},
		ProbeableFn: func(lower string) bool {
			return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "tls://") || strings.HasPrefix(lower, "udp://")
		},
		LookupIPFn:        e.deps.LookupIPFunc,
		BypassFirewallFn:  e.deps.BypassFirewallFunc,
		ProbeUpstreamList: e.deps.ProbeUpstreamListFunc,
	})
	if err != nil {
		return nil, err
	}
	e.cfg.DNS.Upstreams, e.cfg.DNS.UpstreamMode = cleaned, mode
	if err := e.saveAndApply(ctx); err != nil {
		return nil, err
	}
	infos := make([]adguard.UpstreamServerInfo, 0, len(cleaned))
	for _, u := range cleaned {
		infos = append(infos, adguard.DescribeUpstream(u))
	}
	return &UpstreamUpdateResult{Upstreams: infos, UpstreamMode: mode, UpstreamModeLabel: smartDNSUpstreamModeLabel(mode), Notes: notes}, nil
}
func (e *SmartDNSEngine) updateStringList(ctx context.Context, list *[]string, drop func(string) bool, addVal string, add bool) error {
	updated := slices.DeleteFunc(slices.Clone(*list), drop)
	if add {
		updated = append(updated, addVal)
	}
	*list = updated
	return e.saveAndApply(ctx)
}
func (e *SmartDNSEngine) SetWhitelist(ctx context.Context, rawDomain string, allow bool) error {
	dom, err := smartdns.ValidateDomain(strings.TrimPrefix(strings.TrimSpace(rawDomain), "*."))
	if err != nil {
		return err
	}
	return e.updateStringList(ctx, &e.cfg.DNS.Whitelist, func(existing string) bool { return strings.EqualFold(strings.TrimSpace(existing), dom) }, dom, allow)
}
func (e *SmartDNSEngine) AddRewrite(ctx context.Context, domain, answer string) error {
	dom, err := smartdns.ValidateDomain(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
	if err != nil {
		return err
	}
	ans, err := smartdns.ValidateRewriteAnswer(answer)
	if err != nil {
		return err
	}
	rule := config.DNSRewriteRule{Domain: dom, Answer: ans}
	updated := slices.DeleteFunc(slices.Clone(e.cfg.DNS.Rewrites), func(existing config.DNSRewriteRule) bool {
		return strings.EqualFold(existing.Domain, rule.Domain) && existing.Answer == rule.Answer
	})
	e.cfg.DNS.Rewrites = append(updated, rule)
	return e.saveAndApply(ctx)
}
func (e *SmartDNSEngine) DeleteRewrite(ctx context.Context, domain, answer string) error {
	d, a := strings.ToLower(strings.TrimSpace(domain)), strings.TrimSpace(answer)
	if d == "" || a == "" {
		return errors.New("域名与目标记录不能为空")
	}
	e.cfg.DNS.Rewrites = slices.DeleteFunc(slices.Clone(e.cfg.DNS.Rewrites), func(r config.DNSRewriteRule) bool {
		return strings.EqualFold(strings.TrimSpace(r.Domain), d) && strings.TrimSpace(r.Answer) == a
	})
	return e.saveAndApply(ctx)
}
func (e *SmartDNSEngine) SetFilterState(ctx context.Context, filterURL, _ string, enabled bool) error {
	cleanURL, err := smartdns.ValidateFilterURL(smartdns.MigrateLegacyFilterURL(filterURL))
	if err != nil {
		return err
	}
	return e.updateStringList(ctx, &e.cfg.DNS.SmartDNSFilters, func(u string) bool { return smartdns.MigrateLegacyFilterURL(u) == cleanURL }, cleanURL, enabled)
}
func (e *SmartDNSEngine) RemoveFilter(ctx context.Context, filterURL string) error {
	return e.SetFilterState(ctx, filterURL, "", false)
}
func (e *SmartDNSEngine) RefreshFilters(ctx context.Context) error {
	return e.mgr.ApplyConfig(ctx, e.buildConfigInput())
}
func (e *SmartDNSEngine) SyncCommonConfig(ctx context.Context) error {
	return e.mgr.ApplyConfig(ctx, e.buildConfigInput())
}
func (e *SmartDNSEngine) SyncBlockRules(ctx context.Context, blocks []config.BlockRule) (bool, string, error) {
	if !e.IsInstalled() {
		return false, "not_installed", nil
	}
	in := e.buildConfigInput()
	in.AuditBlockedDomains = extractSmartDNSAuditBlockDomains(blocks)
	if err := e.mgr.ApplyConfig(ctx, in); err != nil {
		return false, "smartdns_error", err
	}
	return true, "smartdns_rules", nil
}
