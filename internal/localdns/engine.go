// 文件职责：定义双引擎防劫持 DNS 统一契约、硬件准入评估、自动选型、注册表调度与 sing-box 探活桥接。
package localdns

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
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
	AdGuardMinTotalRAMBytes, AdGuardMinAvailRAMBytes, AdGuardMinDiskMB    uint64 = 512 * 1024 * 1024, 256 * 1024 * 1024, 80
	SmartDNSMinTotalRAMBytes, SmartDNSMinAvailRAMBytes, SmartDNSMinDiskMB uint64 = smartdns.MinTotalRAMBytes, smartdns.MinAvailRAMBytes, smartdns.MinInstallDiskMB
)

var engineOrder = []string{constant.DNSEngineSmartDNS, constant.DNSEngineAdGuard}

type Capabilities struct {
	HasNativeWebPanel  bool `json:"hasNativeWebPanel"`
	HasConfigPreview   bool `json:"hasConfigPreview"`
	HasQueryStats      bool `json:"hasQueryStats"`
	HasFilterLists     bool `json:"hasFilterLists"`
	HasCustomFilterURL bool `json:"hasCustomFilterURL"`
	HasPauseProtection bool `json:"hasPauseProtection"`
	HasBlockAAAA       bool `json:"hasBlockAAAA"`
	CanClearCache      bool `json:"canClearCache"`
	CanUninstall       bool `json:"canUninstall"`
}
type EngineMeta struct{ ID, Name, Tagline, DiskHint, RAMHint string }
type EngineOption struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Tagline       string `json:"tagline"`
	Installed     bool   `json:"installed"`
	Active        bool   `json:"active"`
	Recommended   bool   `json:"recommended"`
	Eligible      bool   `json:"eligible"`
	BlockedReason string `json:"blockedReason,omitempty"`
	DiskHint      string `json:"diskHint"`
	RAMHint       string `json:"ramHint"`
	Version       string `json:"version,omitempty"`
}
type ConfigPreview struct {
	Engine         string `json:"engine"`
	Title          string `json:"title"`
	Path           string `json:"path"`
	Content        string `json:"content"`
	RuntimeSummary string `json:"runtimeSummary"`
}
type CredentialsInfo struct {
	WebURL   string `json:"webUrl"`
	Username string `json:"username"`
	Password string `json:"password"`
}
type EngineStatus struct {
	Supported, Installed, Running, DNSHealthy, WebHealthy bool
	Version, DNSAddr, WebAddr, WebURL                     string
}
type InstallOptions struct {
	Username                                                     string
	NonInteractive, ForceDownload, ForceLowMemory, SkipWaitReady bool
}
type UpstreamUpdateResult struct {
	Upstreams         []adguard.UpstreamServerInfo `json:"upstreams"`
	UpstreamMode      string                       `json:"upstreamMode"`
	UpstreamModeLabel string                       `json:"upstreamModeLabel"`
	Notes             []string                     `json:"notes,omitempty"`
}
type OverviewSnapshot struct {
	adguard.OverviewSnapshot
	ConfiguredEngine      string         `json:"configuredEngine"`
	ActiveEngine          string         `json:"activeEngine"`
	ActiveEngineLabel     string         `json:"activeEngineLabel"`
	RecommendedEngine     string         `json:"recommendedEngine"`
	RecommendedReason     string         `json:"recommendedReason"`
	WorkMode              string         `json:"workMode"`
	UpstreamGatewayIP     string         `json:"upstreamGatewayIp,omitempty"`
	FallbackDoHActive     bool           `json:"fallbackDoHActive"`
	BlockAAAA             bool           `json:"blockAAAA"`
	StatsSource           string         `json:"statsSource"`
	StatsSourceLabel      string         `json:"statsSourceLabel"`
	Capabilities          Capabilities   `json:"capabilities"`
	Engines               []EngineOption `json:"engines"`
	ManagedRewriteDomains []string       `json:"managedRewriteDomains,omitempty"`
}
type Engine interface {
	ID() string
	Meta() EngineMeta
	Capabilities() Capabilities
	IsInstalled() bool
	Status(ctx context.Context) EngineStatus
	Overview(ctx context.Context, singboxLinked bool) *OverviewSnapshot
	ConfigPreview(ctx context.Context) (*ConfigPreview, error)
	Install(ctx context.Context, opts InstallOptions) error
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Disable(ctx context.Context) error
	Restart(ctx context.Context) error
	Uninstall(ctx context.Context, purge bool) error
	EnsureHealthy(ctx context.Context) error
	SetProtection(ctx context.Context, enabled bool, durationMinutes int) error
	ClearCache(ctx context.Context) error
	ProbeUpstreams(ctx context.Context, domain string) *adguard.ProbeReport
	SetUpstreams(ctx context.Context, upstreams []string, mode string, resetDefault bool) (*UpstreamUpdateResult, error)
	SetWhitelist(ctx context.Context, domain string, allow bool) error
	AddRewrite(ctx context.Context, domain, answer string) error
	DeleteRewrite(ctx context.Context, domain, answer string) error
	SetFilterState(ctx context.Context, filterURL, name string, enabled bool) error
	RemoveFilter(ctx context.Context, filterURL string) error
	RefreshFilters(ctx context.Context) error
	SyncBlockRules(ctx context.Context, blocks []config.BlockRule) (applied bool, mode string, err error)
	SyncCommonConfig(ctx context.Context) error
}
type CredentialManager interface {
	Credentials(ctx context.Context) (*CredentialsInfo, error)
	ResetCredentials(ctx context.Context, newUsername string) (*CredentialsInfo, error)
}
type EngineDeps struct {
	ConfigPath, SingBoxConfigPath, SingBoxWorkConfigPath        string
	AdGuardBinPath, AdGuardConfigPath                           string
	SmartDNSBinPath, SmartDNSConfigDir, SmartDNSConfigFile      string
	SmartDNSRulesDir, SmartDNSAuditLogPath, SmartDNSLogFilePath string
	SmartDNSPIDFilePath, SmartDNSServiceName, UpstreamGatewayIP string
	GOOS, GOARCH                                                string
	SaveConfig                                                  func(cfg *config.Config) error
	ServiceMgr                                                  servicemgr.Manager
	HTTPClient                                                  *http.Client
	ReadMemInfo                                                 func() (sysinfo.MemInfo, error)
	ReadDiskSpace                                               func(path string) (sysinfo.DiskSpace, error)
	IsOpenWrt                                                   func() bool
	SkipProbeForTest                                            bool
	ProbeUpstreamListFunc                                       func(ctx context.Context, upstreams []string, domain string, timeout time.Duration) []adguard.UpstreamProbeItem
	LookupIPFunc                                                func(ctx context.Context, host string) ([]net.IP, error)
	BypassFirewallFunc                                          func(ips []string)
	ProbeDNSFunc                                                func(addr string, timeout time.Duration) error
	ProbeResolutionFunc                                         func(addr, domain string, timeout time.Duration) ([]string, time.Duration, error)
	CheckPortAvailableFunc                                      func(port int) bool
	PortReleasePollInterval                                     time.Duration
	SyncSingBoxDNSLocalFunc                                     func(ctx context.Context, sbCfgPath, workPath string, useExternal bool, dnsPort int) (bool, error)
	IsSingBoxRunningFunc                                        func() bool
	NowFunc                                                     func() time.Time
	SmartDNSStats                                               *StatsRing
	SmartDNSTailer                                              *smartdns.AuditLogTailer
	SmartDNSManager                                             *smartdns.Manager
	AdGuardManager                                              *adguard.Manager
	SmartDNSExtraOpt                                            *smartdns.ManagerOptions
	DnsmasqBridgeDeps                                           *DnsmasqBridgeDeps
}
type HardwareProfile struct {
	TotalRAMBytes, AvailRAMBytes, AvailDiskMB uint64
	DiskUnknown                               bool
}
type EngineEligibility struct {
	Eligible, DiskBlocked, MemoryBlocked bool
	BlockedReason                        string
}
type SelectionResult struct {
	RecommendedEngine, RecommendedReason, ActiveEngine string
	Eligibility                                        map[string]EngineEligibility
}

func ProbeHardwareProfile(binPath string, readMem func() (sysinfo.MemInfo, error), readDisk func(string) (sysinfo.DiskSpace, error)) HardwareProfile {
	var hp HardwareProfile
	if readMem == nil {
		readMem = sysinfo.ReadMemInfo
	}
	if mi, err := readMem(); err == nil {
		hp.TotalRAMBytes, hp.AvailRAMBytes = mi.TotalBytes, mi.AvailableBytes
	}
	if readDisk == nil {
		readDisk = sysinfo.Statfs
	}
	if ds, err := readDisk(cmp.Or(strings.TrimSpace(binPath), "/usr/bin")); err == nil {
		hp.AvailDiskMB = ds.AvailBytes / (1024 * 1024)
	} else {
		hp.DiskUnknown = true
	}
	return hp
}

type eligibilityRule struct {
	label, memPhrase, cmpOp       string
	minDiskMB, minTotal, minAvail uint64
	inclusiveBlock                bool
}

func evaluateEngineEligibility(hw HardwareProfile, isInstalled bool, r eligibilityRule) EngineEligibility {
	const mib = 1024 * 1024
	var reasons []string
	elig := EngineEligibility{Eligible: true}
	if !isInstalled && !hw.DiskUnknown && hw.AvailDiskMB < r.minDiskMB {
		elig.Eligible, elig.DiskBlocked = false, true
		reasons = append(reasons, fmt.Sprintf("闪存可用空间不足（当前剩余 %d MB，安装 %s 至少需要 %d MB）", hw.AvailDiskMB, r.label, r.minDiskMB))
	}
	if hw.TotalRAMBytes > 0 || hw.AvailRAMBytes > 0 {
		below := func(v, limit uint64) bool {
			return v > 0 && ((r.inclusiveBlock && v <= limit) || (!r.inclusiveBlock && v < limit))
		}
		if below(hw.TotalRAMBytes, r.minTotal) || below(hw.AvailRAMBytes, r.minAvail) {
			elig.Eligible, elig.MemoryBlocked = false, true
			reasons = append(reasons, fmt.Sprintf("内存未达 %s（总内存 %d MB / 可用 %d MB；%s %d MB 且可用 %s %d MB）",
				r.memPhrase, hw.TotalRAMBytes/mib, hw.AvailRAMBytes/mib, r.cmpOp, r.minTotal/mib, r.cmpOp, r.minAvail/mib))
		}
	}
	elig.BlockedReason = strings.Join(reasons, "；")
	return elig
}
func EvaluateEligibility(hw HardwareProfile, installed map[string]bool) map[string]EngineEligibility {
	return map[string]EngineEligibility{
		constant.DNSEngineSmartDNS: evaluateEngineEligibility(hw, installed[constant.DNSEngineSmartDNS], eligibilityRule{"SmartDNS", "SmartDNS 最低安全门槛", "至少需总内存 >=", SmartDNSMinDiskMB, SmartDNSMinTotalRAMBytes, SmartDNSMinAvailRAMBytes, false}),
		constant.DNSEngineAdGuard:  evaluateEngineEligibility(hw, installed[constant.DNSEngineAdGuard], eligibilityRule{"AdGuard Home", "AdGuard Home 推荐门槛", "建议总内存 >", AdGuardMinDiskMB, AdGuardMinTotalRAMBytes, AdGuardMinAvailRAMBytes, true}),
	}
}
func RecommendEngine(hw HardwareProfile, installed map[string]bool) SelectionResult {
	elig := EvaluateEligibility(hw, installed)
	pick := func(id, reason string) SelectionResult {
		return SelectionResult{RecommendedEngine: id, ActiveEngine: id, RecommendedReason: reason, Eligibility: elig}
	}
	switch {
	case installed[constant.DNSEngineAdGuard]:
		return pick(constant.DNSEngineAdGuard, "检测到本机已安装 AdGuard Home，自动沿用现有防劫持引擎并保留全部规则与查询统计")
	case installed[constant.DNSEngineSmartDNS]:
		return pick(constant.DNSEngineSmartDNS, "检测到本机已安装 SmartDNS，自动沿用极速多上游测速引擎与零闪存磨损审计")
	case elig[constant.DNSEngineAdGuard].Eligible:
		return pick(constant.DNSEngineAdGuard, "设备内存与闪存充裕，推荐安装 AdGuard Home 获得独立 Web 面板、完整查询日志与丰富过滤规则库")
	case elig[constant.DNSEngineSmartDNS].Eligible:
		return pick(constant.DNSEngineSmartDNS, "检测到中小内存或紧张闪存设备，推荐安装 SmartDNS 极速版（~3 MB 闪存 / ~10 MB 内存），支持多上游毫秒级竞速与内存盘审计")
	default:
		return pick(constant.DNSEngineSmartDNS, "检测到超低内存或极小闪存硬件环境，默认推荐最轻量的 SmartDNS（当前硬件受限，底层 sing-box 已启用纯 IP 加密 DoH 应急兜底防劫持）")
	}
}
func ResolveActiveEngine(configured string, _ bool, hw HardwareProfile, installed map[string]bool) SelectionResult {
	res := RecommendEngine(hw, installed)
	if c := strings.ToLower(strings.TrimSpace(configured)); c == constant.DNSEngineSmartDNS || c == constant.DNSEngineAdGuard {
		res.ActiveEngine = c
	}
	return res
}
func saveConfigWithDeps(deps EngineDeps, cfg *config.Config) error {
	if deps.SaveConfig != nil {
		return deps.SaveConfig(cfg)
	}
	if strings.TrimSpace(deps.ConfigPath) == "" {
		return nil
	}
	return config.Save(deps.ConfigPath, cfg)
}

type Registry struct {
	cfg     *config.Config
	deps    EngineDeps
	engines map[string]Engine
	order   []string
	sdEng   *SmartDNSEngine
	aghEng  *AdGuardEngine
}

func NewRegistry(cfg *config.Config, deps EngineDeps) *Registry {
	cfg = cmp.Or(cfg, &config.Config{})
	sdEng, aghEng := NewSmartDNSEngine(cfg, deps), NewAdGuardEngine(cfg, deps)
	return &Registry{cfg: cfg, deps: deps, sdEng: sdEng, aghEng: aghEng, engines: map[string]Engine{constant.DNSEngineSmartDNS: sdEng, constant.DNSEngineAdGuard: aghEng}, order: engineOrder}
}
func (r *Registry) Get(id string) (Engine, bool) {
	if r == nil {
		return nil, false
	}
	eng, ok := r.engines[strings.ToLower(strings.TrimSpace(id))]
	return eng, ok
}
func (r *Registry) All() []Engine {
	if r == nil {
		return nil
	}
	out := make([]Engine, 0, len(r.order))
	for _, id := range r.order {
		if eng, ok := r.engines[id]; ok {
			out = append(out, eng)
		}
	}
	return out
}
func (r *Registry) InstalledMap() map[string]bool {
	all := r.All()
	out := make(map[string]bool, len(all))
	for _, eng := range all {
		out[eng.ID()] = eng.IsInstalled()
	}
	return out
}
func (r *Registry) ProbeHardware() HardwareProfile {
	return ProbeHardwareProfile(cmp.Or(strings.TrimSpace(r.deps.SmartDNSBinPath), strings.TrimSpace(r.deps.AdGuardBinPath), "/usr/bin"), r.deps.ReadMemInfo, r.deps.ReadDiskSpace)
}
func (r *Registry) ResolveSelection() SelectionResult {
	return ResolveActiveEngine(r.cfg.DNS.GetEngine(), r.cfg.DNS.IsEnabled(), r.ProbeHardware(), r.InstalledMap())
}
func (r *Registry) ActiveEngine() Engine {
	return cmp.Or(r.engines[r.ResolveSelection().ActiveEngine], Engine(r.sdEng))
}
func (r *Registry) DrainSmartDNSAuditLog() int {
	if r == nil || r.sdEng == nil {
		return 0
	}
	return r.sdEng.DrainAuditLog()
}
func (r *Registry) sbConfigPath() string {
	return cmp.Or(strings.TrimSpace(r.deps.SingBoxConfigPath), constant.SingBoxConfigFile)
}
func (r *Registry) dnsmasqBridgeDeps() DnsmasqBridgeDeps {
	if r != nil && r.deps.DnsmasqBridgeDeps != nil {
		return *r.deps.DnsmasqBridgeDeps
	}
	return DnsmasqBridgeDeps{}
}
func (r *Registry) activeContext() (SelectionResult, Engine, bool, string) {
	sel := r.ResolveSelection()
	active := cmp.Or(r.engines[sel.ActiveEngine], Engine(r.sdEng))
	linked, _ := singbox.InspectSingBoxDNSLocal(r.sbConfigPath())
	return sel, active, linked, r.aghEng.LowMemoryGuardWarning()
}
func (r *Registry) Overview(ctx context.Context) *OverviewSnapshot {
	sel, active, linked, aghWarn := r.activeContext()
	snap := cmp.Or(active.Overview(ctx, linked), &OverviewSnapshot{})
	if aghWarn != "" {
		snap.LowMemoryBlocked, snap.LowMemoryWarning = true, aghWarn
	}
	snap.ConfiguredEngine, snap.ActiveEngine, snap.ActiveEngineLabel = r.cfg.DNS.GetEngine(), active.ID(), active.Meta().Name
	snap.RecommendedEngine, snap.RecommendedReason = sel.RecommendedEngine, sel.RecommendedReason
	snap.WorkMode, snap.UpstreamGatewayIP = r.cfg.EffectiveWorkMode(), strings.TrimSpace(r.deps.UpstreamGatewayIP)
	snap.FallbackDoHActive = !snap.Installed || !snap.Running || !r.cfg.DNS.IsEnabled() || !linked
	opts := make([]EngineOption, 0, len(r.order))
	for _, id := range r.order {
		eng := r.engines[id]
		meta, installed, elig, ver := eng.Meta(), eng.IsInstalled(), sel.Eligibility[id], ""
		if id == active.ID() {
			ver = snap.Version
		} else if installed {
			ver = eng.Status(ctx).Version
		}
		opts = append(opts, EngineOption{ID: meta.ID, Name: meta.Name, Tagline: meta.Tagline, Installed: installed, Active: id == active.ID(), Recommended: id == sel.RecommendedEngine, Eligible: elig.Eligible, BlockedReason: elig.BlockedReason, DiskHint: meta.DiskHint, RAMHint: meta.RAMHint, Version: ver})
	}
	snap.Capabilities, snap.Engines = active.Capabilities(), opts
	return snap
}
func (r *Registry) StatusSummary(ctx context.Context) map[string]any {
	sel, active, linked, aghWarn := r.activeContext()
	st := active.Status(ctx)
	return map[string]any{
		"supported": st.Supported, "installed": st.Installed, "enabled": r.cfg.DNS.IsEnabled(),
		"running": st.Running, "dnsHealthy": st.DNSHealthy, "webHealthy": st.WebHealthy, "singboxLinked": linked, "workMode": r.cfg.EffectiveWorkMode(),
		"fallbackDoHActive": !st.Installed || !st.Running || !r.cfg.DNS.IsEnabled() || !linked, "lowMemoryBlocked": aghWarn != "", "lowMemoryWarning": aghWarn,
		"version": st.Version, "dnsAddr": st.DNSAddr, "webUrl": st.WebURL, "configuredEngine": r.cfg.DNS.GetEngine(), "activeEngine": active.ID(),
		"activeEngineLabel": active.Meta().Name, "recommendedEngine": sel.RecommendedEngine,
	}
}
func resolveProbeFuncs(deps EngineDeps, engineID string) (func(string, time.Duration) error, func(string, string, time.Duration) ([]string, time.Duration, error), func(context.Context, []string, string, time.Duration) []adguard.UpstreamProbeItem) {
	probeDNS, probeRes, probeList := deps.ProbeDNSFunc, deps.ProbeResolutionFunc, deps.ProbeUpstreamListFunc
	if probeDNS == nil {
		probeDNS = adguard.ProbeDNS
		if engineID == constant.DNSEngineSmartDNS {
			probeDNS = smartdns.ProbeDNS
		}
	}
	if probeRes == nil {
		probeRes = adguard.ProbeUpstreamResolution
	}
	if probeList == nil {
		probeList = adguard.ProbeUpstreamList
	}
	return probeDNS, probeRes, probeList
}
func (r *Registry) MakeSingBoxProbe() func(engine string, dnsPort int) bool {
	return func(engine string, dnsPort int) bool {
		eng, ok := r.Get(engine)
		if !ok || !eng.IsInstalled() {
			return false
		}
		if dnsPort <= 0 || dnsPort > 65535 {
			dnsPort = r.cfg.DNS.GetDNSPort()
		}
		dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
		probeFn, _, _ := resolveProbeFuncs(r.deps, engine)
		return probeFn(dnsAddr, 800*time.Millisecond) == nil || (eng.EnsureHealthy(context.Background()) == nil && probeFn(dnsAddr, 800*time.Millisecond) == nil)
	}
}
