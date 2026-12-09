// 文件职责：协同编排双引擎本地 DNS 巡检容灾、本地域名 Split-DNS 应答器、主路由旁路由离线回退救生艇及宿主机低内存护栏调优。
package daemon

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/adguard"
	"singctl/internal/common/fsx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/gateway"
	"singctl/internal/homedomain"
	"singctl/internal/lanhttps"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/ntp"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/sqm"
	"singctl/internal/tailscale"
	"singctl/internal/vlan"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func (d *Daemon) buildLocalDNSRegistry(cfg *config.Config) *localdns.Registry {
	var deps localdns.EngineDeps
	if d.dnsDeps != nil {
		deps = *d.dnsDeps
	}
	deps.ConfigPath, deps.SmartDNSStats, deps.SmartDNSTailer = cmp.Or(deps.ConfigPath, d.configPath), cmp.Or(deps.SmartDNSStats, d.dnsSmartStats), cmp.Or(deps.SmartDNSTailer, d.smartDNSTailer)
	if deps.SaveConfig == nil {
		deps.SaveConfig = func(updated *config.Config) error {
			if strings.TrimSpace(deps.ConfigPath) != "" {
				if err := config.Save(deps.ConfigPath, updated); err != nil {
					return err
				}
			}
			if d.cfgStore != nil {
				d.cfgStore.Set(updated)
			}
			return nil
		}
	}
	return localdns.NewRegistry(cfg, deps)
}
func (d *Daemon) dnsSBPaths() (sbPath, workPath string) {
	sbPath = constant.SingBoxConfigFile
	if d.dnsDeps != nil && strings.TrimSpace(d.dnsDeps.SingBoxConfigPath) != "" {
		sbPath = strings.TrimSpace(d.dnsDeps.SingBoxConfigPath)
	}
	if d.dnsDeps != nil && strings.TrimSpace(d.dnsDeps.SingBoxWorkConfigPath) != "" {
		workPath = strings.TrimSpace(d.dnsDeps.SingBoxWorkConfigPath)
	} else if sbPath == constant.SingBoxConfigFile {
		workPath = constant.SingBoxWorkConfigFile
	}
	return sbPath, workPath
}
func (d *Daemon) syncLiveSingBoxDNSLocal(ctx context.Context, _ *config.Config, useExternal bool, dnsPort int) {
	sbPath, workPath := d.dnsSBPaths()
	if d.dnsDeps != nil && d.dnsDeps.SyncSingBoxDNSLocalFunc != nil {
		_, _ = d.dnsDeps.SyncSingBoxDNSLocalFunc(ctx, sbPath, workPath, useExternal, dnsPort)
		return
	}
	fallbackIP := ""
	if !useExternal {
		fallbackIP = singbox.ProbeSafeWANFallbackDNS(nil, nil)
	}
	_, _ = singbox.SyncLiveSingBoxDNSLocalWithFallback(ctx, sbPath, workPath, useExternal, dnsPort, fallbackIP)
}
func (d *Daemon) GuardLocalDNSOnce(ctx context.Context) {
	if d == nil || (runtime.GOOS != "linux" && d.dnsDeps == nil) {
		return
	}
	ctx, snap := cmp.Or(ctx, d.ctx), d.currentConfig()
	if snap == nil {
		return
	}
	cfg := snap.Clone()
	reg := d.buildLocalDNSRegistry(cfg)
	reg.DrainSmartDNSAuditLog()
	d.reconcileLocalDNSAdblockExpiry(ctx, cfg, reg)
	if active := reg.ActiveEngine(); active != nil && cfg.Watchdog.Guards.IsLocalDNSEnabled() &&
		(active.ID() == constant.DNSEngineAdGuard || active.ID() == constant.DNSEngineSmartDNS) {
		d.guardExternalDNSEngine(ctx, cfg, active)
	}
}

// GuardNTPRedirectOnce 巡检并在启用时自动恢复缺失的局域网 UDP 123 透明授时重定向规则。
func (d *Daemon) GuardNTPRedirectOnce(ctx context.Context) {
	if d == nil || (runtime.GOOS != "linux" && d.ntpSvc == nil) {
		return
	}
	snap := d.currentConfig()
	if snap == nil || !snap.NTP.Enabled || !snap.NTP.EffectiveServeLAN() || !snap.NTP.InterceptLAN {
		return
	}
	ctx = cmp.Or(ctx, d.ctx, context.Background())
	tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	svc := cmp.Or(d.ntpSvc, ntp.NewService(ntp.Deps{}))
	applied, warns := svc.EnsureLANIntercept(tCtx, snap.NTP)
	if len(warns) > 0 {
		logger.Warn("[Watchdog] 恢复局域网 UDP 123 透明授时重定向规则告警: %s", strings.Join(warns, "; "))
	} else if applied {
		logger.Info("[Watchdog] 已自动恢复局域网 UDP 123 透明授时重定向规则")
	}
}

// GuardSQMOnce 巡检并在启用时自动恢复缺失的 SQM/CAKE 智能流控队列。
func (d *Daemon) GuardSQMOnce(ctx context.Context) {
	if d == nil || (runtime.GOOS != "linux" && d.sqmSvc == nil) {
		return
	}
	snap := d.currentConfig()
	if snap == nil || !snap.SQM.Enabled {
		return
	}
	ctx = cmp.Or(ctx, d.ctx, context.Background())
	tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	svc := cmp.Or(d.sqmSvc, sqm.NewService(sqm.Deps{}))
	applied, warns := svc.EnsureRuntime(tCtx, snap.SQM)
	if len(warns) > 0 {
		logger.Warn("[Watchdog] 恢复 SQM/CAKE 队列规则告警: %s", strings.Join(warns, "; "))
	} else if applied {
		logger.Info("[Watchdog] 已在接口 %s 自动恢复 SQM/CAKE 智能流控", snap.SQM.Interface)
	}
}
func (d *Daemon) reconcileLocalDNSAdblockExpiry(ctx context.Context, cfg *config.Config, reg *localdns.Registry) {
	now := time.Now()
	if d.dnsDeps != nil && d.dnsDeps.NowFunc != nil {
		now = d.dnsDeps.NowFunc()
	}
	if cfg == nil || cfg.DNS.AdblockDisabledUntil <= 0 || now.Unix() < cfg.DNS.AdblockDisabledUntil {
		return
	}
	active := reg.ActiveEngine()
	if active == nil || !active.IsInstalled() || active.ID() == constant.DNSEngineAdGuard {
		return
	}
	if err := active.SetProtection(ctx, true, 0); err != nil {
		logger.Warn("[Watchdog] 去广告临时暂停到期自动恢复失败 (%s): %v", active.ID(), err)
		return
	}
	logger.Info("[Watchdog] 去广告临时暂停已到期，已自动恢复 %s 广告拦截保护", active.Meta().Name)
}
func (d *Daemon) guardExternalDNSEngine(ctx context.Context, cfg *config.Config, eng localdns.Engine) {
	if !cfg.DNS.IsEnabled() || !eng.IsInstalled() {
		return
	}
	dnsPort := cfg.DNS.GetDNSPort()
	sbPath, _ := d.dnsSBPaths()
	linked, _ := singbox.InspectSingBoxDNSLocal(sbPath)
	if err := eng.EnsureHealthy(ctx); err != nil {
		logger.Warn("[Watchdog] %s 自愈恢复失败: %v", eng.Meta().Name, err)
		if linked {
			logger.Warn("[Watchdog] 触发 DNS 应急降级：将 sing-box dns_local 临时切回安全应急上游 (optimistic: false)，保障全屋不断网")
			d.syncLiveSingBoxDNSLocal(ctx, cfg, false, dnsPort)
		}
		return
	}
	if !linked {
		logger.Info("[Watchdog] %s 已恢复在线，自动将 sing-box dns_local 切回本地防劫持引擎 (127.0.0.1:%d)", eng.Meta().Name, dnsPort)
		d.syncLiveSingBoxDNSLocal(ctx, cfg, true, dnsPort)
	}
}
func (d *Daemon) maybeTickLocalDNSAuditAndExpiryAsync() {
	if d == nil || (runtime.GOOS != "linux" && d.dnsDeps == nil) {
		return
	}
	d.runAsyncBounded(&d.dnsTickRunning, 5*time.Second, func(ctx context.Context) {
		if snap := d.currentConfig(); snap != nil {
			cfg := snap.Clone()
			reg := d.buildLocalDNSRegistry(cfg)
			reg.DrainSmartDNSAuditLog()
			d.reconcileLocalDNSAdblockExpiry(ctx, cfg, reg)
		}
	})
}

type HomeDomainWorkerDeps struct {
	ServeCtx          context.Context
	ConfigStore       *config.Store
	StateStore        *StateStore
	ListenAddrForTest string
	DiscoveryDeps     homedomain.DiscoveryDeps
	DnsmasqDeps       homedomain.DnsmasqDeps
	DNSDeps           *localdns.EngineDeps
}
type HomeDomainWorker struct {
	deps             HomeDomainWorkerDeps
	responder        *homedomain.TailscaleDNSResponder
	mu               sync.Mutex
	lastSuffix       string
	lastExtraDomains []string
}

func NewHomeDomainWorker(deps HomeDomainWorkerDeps) *HomeDomainWorker {
	return &HomeDomainWorker{
		deps: deps, responder: homedomain.NewResponder(homedomain.ResponderDeps{})}
}
func (w *HomeDomainWorker) publishStatus() {
	if w != nil && w.deps.StateStore != nil {
		st := w.responder.Status()
		w.deps.StateStore.Update(func(snap *DaemonRuntimeSnapshot) { snap.HomeDomainDNS = &st })
	}
}
func (w *HomeDomainWorker) Reconcile(ctx context.Context, cfg *config.Config) error {
	if w == nil {
		return nil
	}
	ctx = cmp.Or(ctx, context.Background())
	if cfg == nil {
		cfg = &config.Config{}
	}
	needDiscover := (cfg.HomeDomain.IsEnabled() && len(cfg.HomeDomain.Devices) > 0) || cfg.LANHTTPS.Enabled
	var disc homedomain.DiscoverySnapshot
	if needDiscover {
		disc = homedomain.DiscoverDevices(ctx, w.deps.DiscoveryDeps)
	}
	targetIP := cmp.Or(strings.TrimSpace(disc.Self.TailscaleIP), strings.TrimSpace(disc.Self.LANIP))
	suffix := cfg.HomeDomain.EffectiveSuffix()
	managed := homedomain.BuildCombinedManagedRewrites(cfg, "", targetIP)
	extraDomains := lanhttps.ManagedExtraDNSDomains(cfg)
	hasHomeSuffix := slices.ContainsFunc(managed, func(r config.DNSRewriteRule) bool {
		return r.Domain == suffix || strings.HasSuffix(r.Domain, "."+suffix)
	})
	active := len(managed) > 0
	wantTSDNS := active && cfg.HomeDomain.IsTailscaleDNSEnabled()

	w.mu.Lock()
	prevSuffix, prevExtra := w.lastSuffix, w.lastExtraDomains
	w.lastSuffix, w.lastExtraDomains = suffix, slices.Clone(extraDomains)
	w.mu.Unlock()

	w.responder.UpdateRecords(suffix, managed)
	if _, err := homedomain.ReconcileOpenWrtDnsmasq(ctx, homedomain.DnsmasqDesired{
		Enabled: hasHomeSuffix, Suffix: suffix, PrevSuffix: prevSuffix,
		ExtraDomains: extraDomains, PrevExtraDomains: prevExtra,
		LocalDNSPort: cfg.DNS.GetDNSPort(), ExcludeTailscale: wantTSDNS,
	}, w.deps.DnsmasqDeps); err != nil {
		logger.Warn("[HomeDomain] 同步 OpenWrt dnsmasq 本地域名协同配置失败: %v", err)
	}
	listenAddr := ""
	if wantTSDNS {
		if listenAddr = strings.TrimSpace(w.deps.ListenAddrForTest); listenAddr == "" {
			if tsIP := strings.TrimSpace(disc.Self.TailscaleIP); tsIP != "" {
				listenAddr = net.JoinHostPort(tsIP, "53")
			}
		}
	}
	if !wantTSDNS || listenAddr == "" {
		_ = w.responder.Close()
		w.publishStatus()
		return nil
	}
	serveCtx := cmp.Or(w.deps.ServeCtx, context.Background())
	if err := w.responder.Start(serveCtx, listenAddr); err != nil {
		select {
		case <-ctx.Done():
			w.publishStatus()
			return ctx.Err()
		case <-time.After(350 * time.Millisecond):
		}
		if retryErr := w.responder.Start(serveCtx, listenAddr); retryErr != nil {
			logger.Warn("[HomeDomain] 启动 Tailscale Split-DNS 应答器 (%s) 失败: %v", listenAddr, retryErr)
			w.publishStatus()
			return retryErr
		}
	}
	w.publishStatus()
	return nil
}
func (w *HomeDomainWorker) ReconcileDHCP(ctx context.Context) bool {
	if w == nil || w.deps.ConfigStore == nil {
		return false
	}
	cur := w.deps.ConfigStore.Get()
	if cur == nil || !cur.HomeDomain.IsEnabled() || !cur.HomeDomain.IsFollowDHCPEnabled() || len(cur.HomeDomain.Devices) == 0 {
		return false
	}
	disc := homedomain.DiscoverDevices(ctx, w.deps.DiscoveryDeps)
	var changed bool
	var updates []string
	var updated *config.Config
	if err := w.deps.ConfigStore.Update(func(nextCfg *config.Config) error {
		prevManaged := homedomain.BuildCombinedManagedRewrites(nextCfg, "", disc.Self.LANIP)
		prevSuffix := nextCfg.HomeDomain.EffectiveSuffix()
		prevExtra := lanhttps.ManagedExtraDNSDomains(nextCfg)
		c, u := homedomain.ReconcileDHCPAddresses(nextCfg, disc.LANDevices)
		if !c {
			return nil
		}
		changed, updates = true, u
		var activeEng localdns.Engine
		if w.deps.DNSDeps != nil {
			activeEng = localdns.NewRegistry(nextCfg, *w.deps.DNSDeps).ActiveEngine()
		}
		homedomain.SyncAllReconcile(ctx, nextCfg, prevManaged, prevSuffix, homedomain.SyncAllDeps{
			Engine: activeEng, DnsmasqDeps: w.deps.DnsmasqDeps, LANIP: disc.Self.LANIP, PrevExtraDomains: prevExtra,
		})
		updated = nextCfg.Clone()
		return nil
	}); err != nil {
		logger.Warn("[HomeDomain] DHCP 自动跟随保存配置失败: %v", err)
		return false
	}
	if !changed || updated == nil {
		return false
	}
	targetIP := cmp.Or(strings.TrimSpace(disc.Self.TailscaleIP), strings.TrimSpace(disc.Self.LANIP))
	w.responder.UpdateRecords(updated.HomeDomain.EffectiveSuffix(), homedomain.BuildCombinedManagedRewrites(updated, "", targetIP))
	w.publishStatus()
	logger.Info("[HomeDomain] DHCP 自动跟随已更新设备解析: %s", strings.Join(updates, ", "))
	return true
}
func (w *HomeDomainWorker) Close() error {
	if w == nil {
		return nil
	}
	err := w.responder.Close()
	w.publishStatus()
	return err
}
func (d *Daemon) ensureHomeDomainWorker() *HomeDomainWorker {
	worker := d.homeDomainWorker
	if worker == nil {
		worker = NewHomeDomainWorker(HomeDomainWorkerDeps{ServeCtx: d.ctx, ConfigStore: d.cfgStore, StateStore: d.effectiveStateStore(), DNSDeps: d.dnsDeps})
		d.homeDomainWorker = worker
	}
	return worker
}

const defaultSideRouterFailThreshold = 2

type SideRouterGuardDeps struct {
	SideRoutesFile string
	FailThreshold  int
	ProbeOnline    func(ctx context.Context, sideIP string) bool
	SuspendRoutes  func(ctx context.Context) error
	ApplyRoutes    func(ctx context.Context, spec vlan.VLANSideRouteSpec) error
	OnEvent        func(action string, healthy bool, summary string)
}
type SideRouterFailoverGuard struct {
	deps             SideRouterGuardDeps
	mu               sync.Mutex
	consecutiveFails int
	suspended        bool
}

func NewSideRouterFailoverGuard(deps SideRouterGuardDeps) *SideRouterFailoverGuard {
	deps.FailThreshold = cmp.Or(max(deps.FailThreshold, 0), defaultSideRouterFailThreshold)
	return &SideRouterFailoverGuard{deps: deps}
}
func (g *SideRouterFailoverGuard) emitEvent(action string, healthy bool, summary string) {
	if g.deps.OnEvent != nil {
		g.deps.OnEvent(action, healthy, summary)
	}
}
func (g *SideRouterFailoverGuard) IsSuspended() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.suspended
}
func (g *SideRouterFailoverGuard) resetFailState() {
	g.mu.Lock()
	g.consecutiveFails, g.suspended = 0, false
	g.mu.Unlock()
}
func (g *SideRouterFailoverGuard) setSuspended(v bool) { g.mu.Lock(); g.suspended = v; g.mu.Unlock() }
func (g *SideRouterFailoverGuard) EvaluateOnce(ctx context.Context, cfg *config.Config) {
	if g == nil || cfg == nil {
		return
	}
	sideIP := strings.TrimSpace(cfg.Gateway.SideRouterIP)
	if cfg.Gateway.IsSideRouter() || sideIP == "" {
		g.resetFailState()
		return
	}
	spec := vlan.ReadSideRouteSpec(cmp.Or(strings.TrimSpace(g.deps.SideRoutesFile), constant.VLANSideRoutesFile))
	if len(spec.CIDRs) == 0 {
		g.resetFailState()
		return
	}
	spec.SideRouterIP = sideIP
	online := cfg.Gateway.IsSideRouterFailoverEnabled() && ((g.deps.ProbeOnline != nil && g.deps.ProbeOnline(ctx, sideIP)) ||
		(g.deps.ProbeOnline == nil && gateway.ProbeSideRouterStatus(ctx, sideIP, gateway.SideRouterProbeDeps{}).Online))
	if !cfg.Gateway.IsSideRouterFailoverEnabled() || online {
		g.mu.Lock()
		wasSuspended := g.suspended
		g.consecutiveFails = 0
		g.mu.Unlock()
		if !wasSuspended {
			return
		}
		applyErr := error(nil)
		if g.deps.ApplyRoutes != nil {
			applyErr = g.deps.ApplyRoutes(ctx, spec)
		} else {
			applyErr = vlan.ApplyRuntimeSideRoutes(ctx, spec, nil)
		}
		if applyErr != nil {
			if cfg.Gateway.IsSideRouterFailoverEnabled() {
				logger.Warn("[SideRouterGuard] 旁路由 %s 恢复后重挂策略路由失败: %v", sideIP, applyErr)
			}
			return
		}
		g.setSuspended(false)
		if cfg.Gateway.IsSideRouterFailoverEnabled() {
			msg := "旁路由 (" + sideIP + ") 已恢复在线，已重新接管托管子网策略分流"
			logger.Success("[SideRouterGuard] %s", msg)
			g.emitEvent("SIDE_ROUTER_RECOVERED", true, msg)
		}
		return
	}
	g.mu.Lock()
	g.consecutiveFails++
	shouldSuspend := !g.suspended && g.consecutiveFails >= g.deps.FailThreshold
	g.mu.Unlock()
	if !shouldSuspend {
		return
	}
	suspendErr := error(nil)
	if g.deps.SuspendRoutes != nil {
		suspendErr = g.deps.SuspendRoutes(ctx)
	} else {
		suspendErr = vlan.SuspendRuntimeSideRoutes(ctx, nil)
	}
	if suspendErr != nil {
		logger.Warn("[SideRouterGuard] 旁路由 %s 离线，摘除策略路由失败: %v", sideIP, suspendErr)
		return
	}
	g.setSuspended(true)
	msg := "旁路由 (" + sideIP + ") 连续失联，已自动摘除策略路由并切回主路由直连逃生"
	logger.Warn("[SideRouterGuard] %s", msg)
	g.emitEvent("SIDE_ROUTER_FAILOVER", false, msg)
}
func reconcileMainRouterVLANState(ctx context.Context, cfg *config.Config) {
	if runtime.GOOS != "linux" || (cfg != nil && cfg.Gateway.IsSideRouter()) {
		return
	}
	if proxyCIDRs := vlan.ReadProxyBypassList(constant.VLANProxyBypassFile); len(proxyCIDRs) > 0 {
		_ = vlan.SyncRuntimeProxyBypass(ctx, constant.VLANProxyBypassFile, proxyCIDRs)
	}
	if dnsRules := vlan.ReadDNSBypassRules(constant.VLANDNSBypassFile); len(dnsRules) > 0 {
		_ = vlan.SyncRuntimeDNSBypass(ctx, constant.VLANDNSBypassFile, dnsRules)
	}
	sideSpec := vlan.ReadSideRouteSpec(constant.VLANSideRoutesFile)
	if sideSpec.SideRouterIP == "" && cfg != nil && cfg.ConfiguredWorkMode() == config.WorkModeDelegated {
		sideSpec.SideRouterIP = strings.TrimSpace(cfg.Gateway.SideRouterIP)
	}
	if sideSpec.SideRouterIP != "" {
		_ = vlan.ApplyRuntimeSideRoutes(ctx, sideSpec, nil)
	}
	if upgraded, err := vlan.ReconcileManagedIsolationRules(ctx, vlan.IsolationReconcileDeps{}); err != nil {
		logger.Warn("[VLAN-Isolation] 自动升级既有托管隔离规则失败: %v", err)
	} else if len(upgraded) > 0 {
		logger.Info("[VLAN-Isolation] 已自动无感升级既有隔离网段规则至全私网+Tailscale (fw3/fw4 兼容): %s", strings.Join(upgraded, ", "))
	}
}

const (
	staleTmpBackupMinBytes int64 = 1024 * 1024
	defaultLowMemSysctl          = "/etc/sysctl.d/99-singctl-lowmem.conf"
	defaultUserSysctl            = "/etc/sysctl.conf"
)

type LowMemHostTuneDeps struct {
	TotalRAMBytes                                                                                                   uint64
	IsOpenWrt, WebEmbedded, RestartTailscaleNow, RestartAdGuardNow                                                  bool
	TmpDir, ProcSysRoot, SysctlConfPath, UserSysctlConfPath, ZramCompAlgoPath, TailscaleInitdPath, TailscaleSystemd string
	AdGuardInitdPath, AdGuardSystemd, OpenWrtRcdDir                                                                 string
	ServiceMgr                                                                                                      servicemgr.Manager
	RunUCI                                                                                                          func(ctx context.Context, args ...string) (string, error)
}
type LowMemHostTuneResult struct {
	RemovedTmpBackups                                                            int
	FreedTmpBytes                                                                int64
	SysctlUpdatedKeys                                                            []string
	ZramAlgoUpdated                                                              string
	LogSizeCapped, DisabledStandaloneWeb, TailscaleEnvUpdated, AdGuardEnvUpdated bool
}

func (r LowMemHostTuneResult) AppliedAny() bool {
	return r.RemovedTmpBackups > 0 || len(r.SysctlUpdatedKeys) > 0 || r.ZramAlgoUpdated != "" || r.LogSizeCapped || r.DisabledStandaloneWeb || r.TailscaleEnvUpdated || r.AdGuardEnvUpdated
}
func SelectBestZramCompAlgo(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	var current string
	avail := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") && len(f) > 2 {
			name := f[1 : len(f)-1]
			current, avail[name] = name, struct{}{}
		} else {
			avail[f] = struct{}{}
		}
	}
	for _, pref := range []string{"zstd", "lz4", "lzo-rle"} {
		if _, ok := avail[pref]; ok {
			if current == pref {
				return ""
			}
			return pref
		}
	}
	return ""
}
func sweepStaleTmpBinaryBackups(tmpDir string) (int, int64) {
	if strings.TrimSpace(tmpDir) == "" {
		return 0, 0
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return 0, 0
	}
	removed, freed := 0, int64(0)
	for _, ent := range entries {
		lower := strings.ToLower(strings.TrimSpace(ent.Name()))
		if ent.IsDir() || !strings.HasPrefix(lower, "singctl.") || strings.Contains(lower, ".yaml") || strings.Contains(lower, ".json") ||
			strings.Contains(lower, ".conf") || strings.HasSuffix(lower, ".log") ||
			!(strings.HasSuffix(lower, ".bak") || strings.HasPrefix(lower, "singctl.bak.") || strings.HasSuffix(lower, ".bak.prev")) {
			continue
		}
		if info, err := ent.Info(); err == nil && info.Mode().IsRegular() && info.Size() >= staleTmpBackupMinBytes && os.Remove(filepath.Join(tmpDir, ent.Name())) == nil {
			removed++
			freed += info.Size()
		}
	}
	return removed, freed
}

type sysctlBound struct {
	key, relPath string
	target       int64
	isMax        bool
}

func applyLowMemSysctls(procSysRoot, sysctlConfPath, userSysctlConfPath string, totalRAMBytes uint64) []string {
	var bounds []sysctlBound
	switch {
	case sysinfo.IsUltraLowMemoryRAM(totalRAMBytes):
		bounds = []sysctlBound{{"net.netfilter.nf_conntrack_max", "net/netfilter/nf_conntrack_max", 16384, true}, {"vm.vfs_cache_pressure", "vm/vfs_cache_pressure", 150, false}, {"vm.min_free_kbytes", "vm/min_free_kbytes", 4096, true}}
	case sysinfo.IsLowMemoryRAM(totalRAMBytes):
		bounds = []sysctlBound{{"net.netfilter.nf_conntrack_max", "net/netfilter/nf_conntrack_max", 32768, true}, {"vm.vfs_cache_pressure", "vm/vfs_cache_pressure", 125, false}}
	}
	if len(bounds) == 0 || strings.TrimSpace(procSysRoot) == "" {
		return nil
	}
	userOverrides := make(map[string]bool)
	if raw, err := os.ReadFile(strings.TrimSpace(userSysctlConfPath)); err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
				if k, v, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
					userOverrides[strings.TrimSpace(k)] = true
				}
			}
		}
	}
	var updated []string
	persistLines := []string{"# Managed by singctl adaptive low-memory host tuner"}
	for _, b := range bounds {
		if userOverrides[b.key] {
			continue
		}
		targetStr := strconv.FormatInt(b.target, 10)
		persistLines = append(persistLines, fmt.Sprintf("%s = %s", b.key, targetStr))
		p := filepath.Join(procSysRoot, filepath.FromSlash(b.relPath))
		if raw, err := os.ReadFile(p); err == nil {
			if cur, pErr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); pErr == nil && ((b.isMax && cur > b.target) || (!b.isMax && cur < b.target)) && os.WriteFile(p, []byte(targetStr+"\n"), 0644) == nil {
				updated = append(updated, b.key)
			}
		}
	}
	if strings.TrimSpace(sysctlConfPath) != "" {
		content := strings.Join(persistLines, "\n") + "\n"
		if existing, _ := os.ReadFile(sysctlConfPath); string(existing) != content {
			if dir := filepath.Dir(sysctlConfPath); dir != "" {
				_ = os.MkdirAll(dir, 0755)
			}
			_ = fsx.WriteAtomic(sysctlConfPath, []byte(content), 0644)
		}
	}
	return updated
}
func restartUpdatedUnit(ctx context.Context, mgr servicemgr.Manager, svcType, unitName string) {
	if mgr == nil {
		return
	}
	if svcType == "systemd" {
		_ = mgr.DaemonReload(ctx)
	}
	if mgr.IsActive(ctx, unitName) {
		_ = mgr.Restart(ctx, unitName)
	}
}
func ReconcileLowMemHost(ctx context.Context, deps LowMemHostTuneDeps) LowMemHostTuneResult {
	var res LowMemHostTuneResult
	if deps.TotalRAMBytes == 0 {
		return res
	}
	ctx, runUCI := cmp.Or(ctx, context.Background()), deps.RunUCI
	if runUCI == nil {
		runUCI = func(c context.Context, args ...string) (string, error) {
			if _, err := exec.LookPath("uci"); err != nil {
				return "", err
			}
			out, err := exec.CommandContext(c, "uci", args...).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
	}
	res.RemovedTmpBackups, res.FreedTmpBytes = sweepStaleTmpBinaryBackups(deps.TmpDir)
	if sysinfo.IsLowMemoryRAM(deps.TotalRAMBytes) {
		res.SysctlUpdatedKeys = applyLowMemSysctls(deps.ProcSysRoot, deps.SysctlConfPath, deps.UserSysctlConfPath, deps.TotalRAMBytes)
		if deps.IsOpenWrt {
			uciCommitted := false
			if strings.TrimSpace(deps.ZramCompAlgoPath) != "" {
				if raw, err := os.ReadFile(deps.ZramCompAlgoPath); err == nil {
					if best := SelectBestZramCompAlgo(string(raw)); best != "" {
						if curUCI, _ := runUCI(ctx, "get", "system.@system[0].zram_comp_algo"); strings.TrimSpace(curUCI) != best {
							if _, sErr := runUCI(ctx, "set", "system.@system[0].zram_comp_algo="+best); sErr == nil {
								res.ZramAlgoUpdated, uciCommitted = best, true
							}
						}
					}
				}
			}
			if sysinfo.IsUltraLowMemoryRAM(deps.TotalRAMBytes) {
				if curLogSz, err := runUCI(ctx, "get", "system.@system[0].log_size"); err == nil {
					if n, pErr := strconv.Atoi(strings.TrimSpace(curLogSz)); pErr == nil && n > 64 {
						if _, sErr := runUCI(ctx, "set", "system.@system[0].log_size=64"); sErr == nil {
							res.LogSizeCapped, uciCommitted = true, true
						}
					}
				}
			}
			if uciCommitted {
				_, _ = runUCI(ctx, "commit", "system")
				if res.LogSizeCapped && deps.ServiceMgr != nil {
					_ = deps.ServiceMgr.Reload(ctx, "log")
				}
			}
			if deps.WebEmbedded && strings.TrimSpace(deps.OpenWrtRcdDir) != "" {
				if matches, _ := filepath.Glob(filepath.Join(deps.OpenWrtRcdDir, "S*singctl-web")); len(matches) > 0 {
					if deps.ServiceMgr != nil && deps.ServiceMgr.Disable(ctx, "singctl-web") == nil {
						res.DisabledStandaloneWeb = true
					}
					for _, m := range matches {
						if os.Remove(m) == nil {
							res.DisabledStandaloneWeb = true
						}
					}
				}
			}
		}
	}
	if changed, svcType, err := tailscale.EnsureLowMemServiceEnv(deps.TailscaleInitdPath, deps.TailscaleSystemd, deps.OpenWrtRcdDir, deps.TotalRAMBytes); err == nil && changed {
		res.TailscaleEnvUpdated = true
		if deps.RestartTailscaleNow {
			unitName := "tailscale"
			if svcType == "systemd" {
				unitName = "tailscaled"
			}
			restartUpdatedUnit(ctx, deps.ServiceMgr, svcType, unitName)
		}
	}
	if changed, svcType, err := adguard.EnsureMemoryLimitServiceEnv(deps.AdGuardInitdPath, deps.AdGuardSystemd, deps.TotalRAMBytes); err == nil && changed {
		res.AdGuardEnvUpdated = true
		if deps.RestartAdGuardNow {
			restartUpdatedUnit(ctx, deps.ServiceMgr, svcType, "AdGuardHome")
		}
	}
	return res
}
func ReconcileLowMemHostDefault(ctx context.Context, webEmbedded bool) LowMemHostTuneResult {
	if runtime.GOOS != "linux" {
		return LowMemHostTuneResult{}
	}
	totalRAM := sysinfo.TotalRAMBytes()
	if totalRAM == 0 {
		return LowMemHostTuneResult{}
	}
	res := ReconcileLowMemHost(ctx, LowMemHostTuneDeps{
		TotalRAMBytes: totalRAM, IsOpenWrt: servicemgr.IsOpenWrt(), WebEmbedded: webEmbedded,
		TmpDir: cmp.Or(defaultTempDir(), "/tmp"), ProcSysRoot: "/proc/sys", SysctlConfPath: defaultLowMemSysctl,
		UserSysctlConfPath: defaultUserSysctl, ZramCompAlgoPath: "/sys/block/zram0/comp_algorithm",
		TailscaleInitdPath: constant.TailscaleInitdScript, TailscaleSystemd: constant.TailscaleSystemdService,
		AdGuardInitdPath: constant.AdGuardInitdScript, AdGuardSystemd: constant.AdGuardSystemdService,
		OpenWrtRcdDir: "/etc/rc.d", ServiceMgr: servicemgr.Detect(nil), RestartTailscaleNow: true, RestartAdGuardNow: true,
	})
	if res.AppliedAny() {
		logger.Info("[LowMem-Tune] 宿主机内存护栏调优已生效: tmpCleanup=%d(%.1fMiB) sysctl=%v zram=%s log64=%v disableWeb=%v tailscaleEnv=%v adguardEnv=%v",
			res.RemovedTmpBackups, float64(res.FreedTmpBytes)/(1024*1024), res.SysctlUpdatedKeys, res.ZramAlgoUpdated,
			res.LogSizeCapped, res.DisabledStandaloneWeb, res.TailscaleEnvUpdated, res.AdGuardEnvUpdated)
	}
	return res
}
