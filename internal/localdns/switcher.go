// 文件职责：实现 AdGuard 引擎适配器、历史 OpenWrt dnsmasq 桥接无痕清理以及零断网双引擎原子切换编排器。
package localdns

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
)

const statsSourceAdGuard, statsSourceLabelAdGuard, defaultDnsmasqBridgeBackupPath = "adguard_api", "AdGuard Home 逐包 DNS 统计", "/etc/singctl/dnsmasq-bridge-backup.json"

type AdGuardEngine struct {
	cfg  *config.Config
	deps EngineDeps
	mgr  *adguard.Manager
}

func NewAdGuardEngine(cfg *config.Config, deps EngineDeps) *AdGuardEngine {
	cfg = cmp.Or(cfg, &config.Config{})
	mgr := deps.AdGuardManager
	if mgr == nil {
		mgr = adguard.NewManager(cfg, deps.ConfigPath)
		mgr.SetPathsForTest(deps.AdGuardBinPath, deps.AdGuardConfigPath)
		if deps.ReadMemInfo != nil {
			readMem := deps.ReadMemInfo
			mgr.SetReadMemInfoForTest(func() sysinfo.MemInfo { mi, _ := readMem(); return mi })
		}
		if svc, ok := deps.ServiceMgr.(*servicemgr.MockManager); ok {
			mgr.SetInstallHooksForTest(adguard.InstallHooks{
				IsRunning:    func() bool { return svc.IsActive(context.Background(), "AdGuardHome") },
				Stop:         func() error { return svc.Stop(context.Background(), "AdGuardHome") },
				StartService: func() error { return svc.Start(context.Background(), "AdGuardHome") },
			})
		}
	}
	return &AdGuardEngine{cfg: cfg, deps: deps, mgr: mgr}
}
func (e *AdGuardEngine) ID() string { return constant.DNSEngineAdGuard }
func (e *AdGuardEngine) Meta() EngineMeta {
	return EngineMeta{ID: constant.DNSEngineAdGuard, Name: "AdGuard Home", Tagline: "功能最全的独立防劫持面板，内置原生查询日志、客户端细粒度策略与全量规则库", DiskHint: "~80 MB", RAMHint: "~100 MB"}
}
func (e *AdGuardEngine) Capabilities() Capabilities {
	return Capabilities{HasNativeWebPanel: true, HasConfigPreview: true, HasQueryStats: true, HasFilterLists: true, HasCustomFilterURL: true, HasPauseProtection: true, CanClearCache: true, CanUninstall: true}
}
func (e *AdGuardEngine) configFilePath() string {
	return cmp.Or(e.mgr.ConfigFilePath(), strings.TrimSpace(e.deps.AdGuardConfigPath), constant.AdGuardConfigFile)
}
func (e *AdGuardEngine) IsInstalled() bool {
	if p := strings.TrimSpace(e.deps.AdGuardBinPath); p != "" {
		info, err := os.Stat(p)
		return err == nil && !info.IsDir()
	}
	return adguard.IsInstalled()
}
func (e *AdGuardEngine) LowMemoryGuardWarning() string { return e.mgr.LowMemoryGuardWarning() }
func (e *AdGuardEngine) Status(_ context.Context) EngineStatus {
	st := e.mgr.Status()
	return EngineStatus{Supported: adguard.IsSupportedPlatform(), Installed: st.Installed, Running: st.Running, DNSHealthy: st.DNSHealthy, WebHealthy: st.WebHealthy, Version: st.Version, DNSAddr: st.DNSAddr, WebAddr: st.WebAddr, WebURL: st.WebURL}
}
func (e *AdGuardEngine) Overview(ctx context.Context, singboxLinked bool) *OverviewSnapshot {
	base := cmp.Or(e.mgr.Overview(ctx, singboxLinked), &adguard.OverviewSnapshot{})
	return &OverviewSnapshot{OverviewSnapshot: *base, StatsSource: statsSourceAdGuard, StatsSourceLabel: statsSourceLabelAdGuard, Capabilities: e.Capabilities()}
}
func (e *AdGuardEngine) ConfigPreview(ctx context.Context) (*ConfigPreview, error) {
	cfgPath, st := e.configFilePath(), e.Status(ctx)
	var content string
	if raw, err := os.ReadFile(cfgPath); err == nil {
		var b strings.Builder
		for line := range strings.SplitSeq(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if lower := strings.ToLower(trimmed); strings.HasPrefix(lower, "password:") || strings.HasPrefix(lower, "private_key:") || strings.HasPrefix(lower, "certificate_chain:") {
				key, _, _ := strings.Cut(trimmed, ":")
				b.WriteString(line[:len(line)-len(strings.TrimLeft(line, " \t"))] + key + ": \"******\"\n")
			} else {
				b.WriteString(line + "\n")
			}
		}
		content = strings.TrimRight(b.String(), "\n") + "\n"
	} else if os.IsNotExist(err) {
		content = "# AdGuardHome.yaml 尚未生成（安装并启动 AdGuard Home 后自动创建）\n"
	} else {
		return nil, fmt.Errorf("读取 AdGuardHome.yaml 失败: %w", err)
	}
	return &ConfigPreview{Engine: constant.DNSEngineAdGuard, Title: "AdGuard Home 生效配置摘要（已脱敏）", Path: cfgPath, Content: content, RuntimeSummary: fmt.Sprintf("AdGuard Home 独立引擎 | DNS: %s | Web 面板: %s | 版本: %s", st.DNSAddr, st.WebURL, cmp.Or(st.Version, "未检测到"))}, nil
}
func (e *AdGuardEngine) Credentials(_ context.Context) (*CredentialsInfo, error) {
	st := e.mgr.Status()
	return &CredentialsInfo{WebURL: st.WebURL, Username: st.Username, Password: st.Password}, nil
}
func (e *AdGuardEngine) ResetCredentials(_ context.Context, newUsername string) (*CredentialsInfo, error) {
	user, pass, err := e.mgr.ResetCredentials(newUsername)
	if err != nil {
		return nil, err
	}
	if e.deps.SaveConfig != nil {
		_ = e.deps.SaveConfig(e.cfg)
	}
	return &CredentialsInfo{WebURL: e.mgr.Status().WebURL, Username: user, Password: pass}, nil
}
func (e *AdGuardEngine) Install(ctx context.Context, opts InstallOptions) error {
	_, err := e.mgr.Install(adguard.InstallOptions{Context: ctx, ConfigPath: e.deps.ConfigPath, Username: opts.Username, NonInteractive: opts.NonInteractive, ForceDownload: opts.ForceDownload, ForceLowMemory: opts.ForceLowMemory})
	return err
}
func (e *AdGuardEngine) Start(context.Context) error                   { return e.mgr.Start() }
func (e *AdGuardEngine) Stop(context.Context) error                    { return e.mgr.Stop() }
func (e *AdGuardEngine) Disable(context.Context) error                 { return e.mgr.Disable() }
func (e *AdGuardEngine) Restart(context.Context) error                 { return e.mgr.Restart() }
func (e *AdGuardEngine) Uninstall(_ context.Context, purge bool) error { return e.mgr.Uninstall(purge) }
func (e *AdGuardEngine) EnsureHealthy(context.Context) error           { return e.mgr.EnsureHealthy() }
func (e *AdGuardEngine) ClearCache(context.Context) error {
	return e.mgr.ClearCache(context.Background())
}
func (e *AdGuardEngine) ProbeUpstreams(ctx context.Context, d string) *adguard.ProbeReport {
	return e.mgr.ProbeAllUpstreams(ctx, d)
}
func (e *AdGuardEngine) SetProtection(ctx context.Context, on bool, mins int) error {
	return e.mgr.SetProtection(ctx, on, mins)
}
func (e *AdGuardEngine) SetWhitelist(ctx context.Context, dom string, allow bool) error {
	return e.mgr.SetDomainWhitelist(ctx, dom, allow)
}
func (e *AdGuardEngine) AddRewrite(ctx context.Context, dom, ans string) error {
	return e.mgr.AddRewrite(ctx, dom, ans)
}
func (e *AdGuardEngine) DeleteRewrite(ctx context.Context, dom, ans string) error {
	return e.mgr.DeleteRewrite(ctx, dom, ans)
}
func (e *AdGuardEngine) SetFilterState(ctx context.Context, u, name string, on bool) error {
	return e.mgr.SetFilterState(ctx, u, name, on)
}
func (e *AdGuardEngine) RemoveFilter(ctx context.Context, u string) error {
	return e.mgr.RemoveFilter(ctx, u)
}
func (e *AdGuardEngine) RefreshFilters(ctx context.Context) error { return e.mgr.RefreshFilters(ctx) }
func (e *AdGuardEngine) SyncBlockRules(ctx context.Context, blocks []config.BlockRule) (bool, string, error) {
	return e.mgr.SyncBlockRules(ctx, blocks)
}
func (e *AdGuardEngine) SetUpstreams(ctx context.Context, upstreams []string, mode string, resetDefault bool) (*UpstreamUpdateResult, error) {
	if resetDefault {
		upstreams, mode = adguard.DefaultUpstreams(), "parallel"
	}
	infos, normMode, notes, err := e.mgr.SetDNSUpstreams(ctx, upstreams, mode, e.deps.SkipProbeForTest)
	if err != nil {
		return nil, err
	}
	return &UpstreamUpdateResult{Upstreams: infos, UpstreamMode: normMode, UpstreamModeLabel: adguard.UpstreamModeDescription(normMode), Notes: notes}, nil
}
func (e *AdGuardEngine) SyncCommonConfig(ctx context.Context) error {
	if len(e.cfg.DNS.Upstreams) > 0 {
		mode := e.cfg.DNS.GetUpstreamMode()
		if mode == config.DNSUpstreamModeFastestIP {
			mode = "fastest_addr"
		}
		_, _, _, _ = e.mgr.SetDNSUpstreams(ctx, e.cfg.DNS.Upstreams, mode, true)
	}
	var subURLs []string
	for _, s := range e.cfg.Subs {
		if strings.TrimSpace(s.URL) != "" {
			subURLs = append(subURLs, s.URL)
		}
	}
	if len(subURLs) > 0 {
		_ = e.mgr.SyncSubscriptionWhitelist(ctx, subURLs)
	}
	for _, dom := range e.cfg.DNS.Whitelist {
		_ = e.mgr.SetDomainWhitelist(ctx, dom, true)
	}
	if len(e.cfg.DNS.Rewrites) > 0 {
		existing := e.mgr.Overview(ctx, false).Rewrites
		for _, rw := range e.cfg.DNS.Rewrites {
			if !slices.ContainsFunc(existing, func(x adguard.RewriteEntry) bool {
				return strings.EqualFold(x.Domain, rw.Domain) && x.Answer == rw.Answer
			}) {
				_ = e.mgr.AddRewrite(ctx, rw.Domain, rw.Answer)
			}
		}
	}
	if len(e.cfg.CustomRules.Block) > 0 {
		_, _, _ = e.mgr.SyncBlockRules(ctx, e.cfg.CustomRules.Block)
	}
	return nil
}
func (e *AdGuardEngine) HarvestCommonConfig(ctx context.Context) []string {
	ov := e.mgr.Overview(ctx, false)
	if ov == nil {
		return nil
	}
	var migrated, ups []string
	for _, u := range ov.Upstreams {
		if strings.TrimSpace(u.Address) != "" {
			ups = append(ups, u.Address)
		}
	}
	if len(ups) > 0 {
		e.cfg.DNS.Upstreams, migrated = ups, append(migrated, fmt.Sprintf("加密上游 (%d 条)", len(ups)))
	}
	if len(ov.WhitelistedDomains) > 0 {
		e.cfg.DNS.Whitelist, migrated = slices.Clone(ov.WhitelistedDomains), append(migrated, fmt.Sprintf("域名白名单 (%d 条)", len(ov.WhitelistedDomains)))
	}
	var rws []config.DNSRewriteRule
	for _, r := range ov.Rewrites {
		if rule := (config.DNSRewriteRule{Domain: r.Domain, Answer: r.Answer}); singbox.ValidateDNSRewriteRule(rule) == nil {
			rws = append(rws, rule)
		}
	}
	if len(rws) > 0 {
		e.cfg.DNS.Rewrites, migrated = rws, append(migrated, fmt.Sprintf("内网解析重写 (%d 条)", len(rws)))
	}
	return migrated
}

type DnsmasqBridgeDeps struct {
	IsOpenWrt     func() bool
	RunUCI        func(ctx context.Context, args ...string) (string, error)
	ReloadDnsmasq func(ctx context.Context) error
	BackupPath    string
}
type dnsmasqBridgeBackup struct {
	NoResolv string   `json:"noresolv"`
	Servers  []string `json:"servers,omitempty"`
}

func (d DnsmasqBridgeDeps) isOpenWrt() bool {
	if d.IsOpenWrt != nil {
		return d.IsOpenWrt()
	}
	if runtime.GOOS != "linux" || !sysinfo.IsOpenWrt() {
		return false
	}
	_, err := exec.LookPath("uci")
	return err == nil
}
func (d DnsmasqBridgeDeps) runUCI(ctx context.Context, args ...string) (string, error) {
	if d.RunUCI != nil {
		return d.RunUCI(ctx, args...)
	}
	cctx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "uci", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
func RestoreLegacyOpenWrtDnsmasqBridge(ctx context.Context, dnsPort int, deps DnsmasqBridgeDeps) (bool, error) {
	if !deps.isOpenWrt() {
		return false, nil
	}
	backupFile := cmp.Or(strings.TrimSpace(deps.BackupPath), defaultDnsmasqBridgeBackupPath)
	rawBackup, readErr := os.ReadFile(backupFile)
	hasBackup, isBridged := readErr == nil && len(rawBackup) > 0, false
	if noResolv, _ := deps.runUCI(ctx, "-q", "get", "dhcp.@dnsmasq[0].noresolv"); strings.TrimSpace(noResolv) == "1" {
		if dnsPort <= 0 || dnsPort > 65535 {
			dnsPort = 5353
		}
		want := "127.0.0.1#" + strconv.Itoa(dnsPort)
		serversRaw, _ := deps.runUCI(ctx, "-q", "get", "dhcp.@dnsmasq[0].server")
		for field := range strings.FieldsSeq(serversRaw) {
			if strings.Trim(field, "'\"") == want {
				isBridged = true
				break
			}
		}
	}
	if !hasBackup && !isBridged {
		return false, nil
	}
	if hasBackup {
		var snap dnsmasqBridgeBackup
		if json.Unmarshal(rawBackup, &snap) == nil {
			if snap.NoResolv != "" {
				_, _ = deps.runUCI(ctx, "set", "dhcp.@dnsmasq[0].noresolv="+snap.NoResolv)
			} else {
				_, _ = deps.runUCI(ctx, "delete", "dhcp.@dnsmasq[0].noresolv")
			}
			_, _ = deps.runUCI(ctx, "delete", "dhcp.@dnsmasq[0].server")
			for _, srv := range snap.Servers {
				if strings.TrimSpace(srv) != "" {
					_, _ = deps.runUCI(ctx, "add_list", "dhcp.@dnsmasq[0].server="+srv)
				}
			}
		}
		_ = os.Remove(backupFile)
	} else {
		_, _ = deps.runUCI(ctx, "delete", "dhcp.@dnsmasq[0].noresolv")
		_, _ = deps.runUCI(ctx, "delete", "dhcp.@dnsmasq[0].server")
	}
	if _, err := deps.runUCI(ctx, "commit", "dhcp"); err != nil {
		return false, fmt.Errorf("uci commit dhcp restore: %w", err)
	}
	var reloadErr error
	if deps.ReloadDnsmasq != nil {
		reloadErr = deps.ReloadDnsmasq(ctx)
	} else if mgr := servicemgr.Detect(nil); mgr.Kind() == servicemgr.InitProcd {
		reloadErr = mgr.Reload(cmp.Or(ctx, context.Background()), "dnsmasq")
	}
	if reloadErr != nil {
		return true, fmt.Errorf("reload dnsmasq restore: %w", reloadErr)
	}
	return true, nil
}

type SwitchRequest struct {
	TargetEngine                string `json:"engine"`
	ForceLowMemory              bool   `json:"forceLowMemory"`
	NonInteractive, SkipInstall bool   `json:"-"`
}
type SwitchResult struct {
	OK               bool              `json:"ok"`
	ConfiguredEngine string            `json:"configuredEngine"`
	ActiveEngine     string            `json:"activeEngine"`
	Switched         bool              `json:"switched"`
	MigratedItems    []string          `json:"migratedItems,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	Overview         *OverviewSnapshot `json:"overview,omitempty"`
}

var externalDNSFallbackPorts = []int{5354, 5355, 5335, 15353, 15354}

func isLoopbackDNSPortFree(port int) bool {
	if port <= 0 || port > 65535 || port == 53 {
		return false
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}
func (r *Registry) isTargetEngineRunning(ctx context.Context, desiredEngine string, targetEng Engine) bool {
	if targetEng == nil || !targetEng.IsInstalled() {
		return false
	}
	if desiredEngine == constant.DNSEngineSmartDNS {
		if svcMgr := cmp.Or(r.deps.ServiceMgr, servicemgr.Detect(nil)); svcMgr != nil {
			return svcMgr.IsActive(ctx, cmp.Or(strings.TrimSpace(r.deps.SmartDNSServiceName), constant.SmartDNSServiceName))
		}
	}
	return targetEng.Status(ctx).Running
}
func (r *Registry) ensureAvailableExternalDNSPort(ctx context.Context, origActive, desiredEngine string, targetEng Engine, currentPort int, waitForRelease bool) (int, string, error) {
	if origActive == desiredEngine && r.isTargetEngineRunning(ctx, desiredEngine, targetEng) && targetEng.Status(ctx).DNSHealthy {
		return currentPort, "", nil
	}
	checkFree := r.deps.CheckPortAvailableFunc
	if checkFree == nil {
		if r.deps.ServiceMgr != nil {
			return currentPort, "", nil
		}
		checkFree = isLoopbackDNSPortFree
	}
	if checkFree(currentPort) {
		return currentPort, "", nil
	}
	if waitForRelease {
		pollInterval := cmp.Or(max(0, r.deps.PortReleasePollInterval), 100*time.Millisecond)
		for range 15 {
			select {
			case <-ctx.Done():
				return currentPort, "", ctx.Err()
			case <-time.After(pollInterval):
			}
			if checkFree(currentPort) {
				return currentPort, "", nil
			}
		}
	}
	for _, cand := range externalDNSFallbackPorts {
		if cand != currentPort && checkFree(cand) {
			return cand, fmt.Sprintf("检测到本地端口 127.0.0.1:%d 已被其他服务（如 avahi-daemon mDNS）占用，已自动顺延至空闲回环端口 127.0.0.1:%d", currentPort, cand), nil
		}
	}
	return currentPort, "", fmt.Errorf("本地回环 DNS 端口 127.0.0.1:%d 及全部备选端口均被占用，请在 singctl.yaml 中手动指定空闲 dns.dns_port", currentPort)
}
func (r *Registry) saveConfig() error { return saveConfigWithDeps(r.deps, r.cfg) }
func (r *Registry) syncSingBoxDNSLocal(ctx context.Context, useExternal bool, dnsPort int) error {
	sbPath, workPath := r.sbConfigPath(), strings.TrimSpace(r.deps.SingBoxWorkConfigPath)
	if p := strings.TrimSpace(r.deps.SingBoxConfigPath); workPath == "" && (p == "" || p == constant.SingBoxConfigFile) {
		workPath = constant.SingBoxWorkConfigFile
	}
	if r.deps.SyncSingBoxDNSLocalFunc != nil {
		_, err := r.deps.SyncSingBoxDNSLocalFunc(ctx, sbPath, workPath, useExternal, dnsPort)
		return err
	}
	fallbackIP := ""
	if !useExternal {
		fallbackIP = singbox.ProbeSafeWANFallbackDNS(nil, nil)
	}
	_, err := singbox.SyncLiveSingBoxDNSLocalWithFallback(ctx, sbPath, workPath, useExternal, dnsPort, fallbackIP)
	return err
}
func (r *Registry) verifyExternalDNSReady(ctx context.Context, engineID string, dnsPort int) error {
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	probeDNS, probeRes, _ := resolveProbeFuncs(r.deps, engineID)
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error
	for attempts := range 16 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := probeDNS(dnsAddr, 800*time.Millisecond); err != nil {
			lastErr = fmt.Errorf("端口 %s 未就绪: %w", dnsAddr, err)
		} else if r.deps.SkipProbeForTest && r.deps.ProbeResolutionFunc == nil {
			return nil
		} else if ips, _, resErr := probeRes(dnsAddr, constant.DefaultDNSProbeDomain, 3*time.Second); resErr != nil || len(ips) == 0 {
			lastErr = fmt.Errorf("实测解析 %s 未返回有效记录", constant.DefaultDNSProbeDomain)
			if resErr != nil {
				lastErr = fmt.Errorf("实测解析 %s 失败: %w", constant.DefaultDNSProbeDomain, resErr)
			}
			if attempts >= 2 {
				return lastErr
			}
		} else {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return fmt.Errorf("%s (%s) 健康验收失败: %w", engineID, dnsAddr, lastErr)
}
func (r *Registry) SwitchEngine(ctx context.Context, req SwitchRequest) (*SwitchResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	targetPref := cmp.Or(strings.ToLower(strings.TrimSpace(req.TargetEngine)), constant.DNSEngineAuto)
	if !config.IsValidDNSEngine(targetPref) {
		return nil, fmt.Errorf("不支持的目标 DNS 引擎 %q（仅允许 auto / smartdns / adguard）", req.TargetEngine)
	}
	hw, installed := r.ProbeHardware(), r.InstalledMap()
	origSel := ResolveActiveEngine(r.cfg.DNS.GetEngine(), r.cfg.DNS.IsEnabled(), hw, installed)
	origConfigured, origEnabled, origActive := r.cfg.DNS.GetEngine(), r.cfg.DNS.IsEnabled(), origSel.ActiveEngine
	desiredEngine := targetPref
	if targetPref == constant.DNSEngineAuto {
		desiredEngine = RecommendEngine(hw, installed).RecommendedEngine
	}
	targetEng, ok := r.Get(desiredEngine)
	if !ok {
		return nil, fmt.Errorf("未注册的 DNS 引擎: %s", desiredEngine)
	}
	elig := origSel.Eligibility[desiredEngine]
	if elig.DiskBlocked && !installed[desiredEngine] {
		return nil, fmt.Errorf("硬件闪存护栏拦截：%s", elig.BlockedReason)
	}
	if elig.MemoryBlocked && !req.ForceLowMemory && !installed[desiredEngine] {
		return nil, fmt.Errorf("硬件内存护栏拦截：%s（如需强行安装请启用 ForceLowMemory）", elig.BlockedReason)
	}
	var harvested, warnings []string
	if origActive == constant.DNSEngineAdGuard && installed[constant.DNSEngineAdGuard] && desiredEngine != constant.DNSEngineAdGuard {
		harvested = r.aghEng.HarvestCommonConfig(ctx)
	}
	migratedItems, dnsPort, origDNSPort := slices.Clone(harvested), r.cfg.DNS.GetDNSPort(), r.cfg.DNS.DNSPort
	for _, spec := range []struct {
		prefix string
		count  int
	}{{"加密上游", len(r.cfg.DNS.Upstreams)}, {"域名白名单", len(r.cfg.DNS.Whitelist)}, {"内网解析重写", len(r.cfg.DNS.Rewrites)}, {"审计封禁规则", len(r.cfg.CustomRules.Block)}} {
		if spec.count > 0 && !slices.ContainsFunc(migratedItems, func(it string) bool { return strings.HasPrefix(it, spec.prefix) }) {
			migratedItems = append(migratedItems, fmt.Sprintf("%s (%d 条)", spec.prefix, spec.count))
		}
	}
	targetWasRunning := r.isTargetEngineRunning(ctx, desiredEngine, targetEng)
	targetWasHealthy := targetWasRunning && targetEng.Status(ctx).DNSHealthy
	var stoppedOrigExternal, startedTargetExternal bool
	rollback := func(cause error) (*SwitchResult, error) {
		logger.Warn("[LocalDNS] 切换至 %s 失败 (%v)，正在执行零断网自动回滚...", desiredEngine, cause)
		if startedTargetExternal && (!targetWasRunning || desiredEngine != origActive) {
			_ = targetEng.Disable(ctx)
		}
		r.cfg.DNS.SetEngine(origConfigured)
		r.cfg.DNS.SetEnabled(origEnabled)
		r.cfg.DNS.DNSPort = origDNSPort
		_ = r.saveConfig()
		restorePort := r.cfg.DNS.GetDNSPort()
		if stoppedOrigExternal && installed[origActive] {
			if origEng, hasOrig := r.Get(origActive); hasOrig && origEng.Start(ctx) == nil && r.verifyExternalDNSReady(ctx, origActive, restorePort) == nil {
				_ = r.syncSingBoxDNSLocal(ctx, true, restorePort)
				return nil, fmt.Errorf("切换至 %s 失败（已自动回滚恢复至 %s）: %w", desiredEngine, origActive, cause)
			}
		}
		_ = r.syncSingBoxDNSLocal(ctx, false, restorePort)
		return nil, fmt.Errorf("切换至 %s 失败（已维持 sing-box 安全兜底不断网）: %w", desiredEngine, cause)
	}
	if origActive != desiredEngine || !targetWasHealthy {
		if err := r.syncSingBoxDNSLocal(ctx, false, dnsPort); err != nil {
			warnings = append(warnings, fmt.Sprintf("切换 sing-box 安全桥告警: %v", err))
		}
	}
	if origActive != desiredEngine && installed[origActive] {
		if origEng, hasOrig := r.Get(origActive); hasOrig {
			if err := origEng.Disable(ctx); err != nil {
				warnings = append(warnings, fmt.Sprintf("停用旧引擎 %s 告警: %v", origActive, err))
			}
			stoppedOrigExternal = true
		}
	}
	chosenPort, portWarn, portErr := r.ensureAvailableExternalDNSPort(ctx, origActive, desiredEngine, targetEng, dnsPort, stoppedOrigExternal)
	if portErr != nil {
		return rollback(portErr)
	}
	if chosenPort != dnsPort {
		dnsPort, r.cfg.DNS.DNSPort = chosenPort, chosenPort
		if portWarn != "" {
			logger.Warn("[LocalDNS] %s", portWarn)
			warnings = append(warnings, portWarn)
		}
	}
	if !targetEng.IsInstalled() && !req.SkipInstall {
		logger.Info("[LocalDNS] 正在安装目标防劫持 DNS 引擎: %s（当前由 sing-box 安全兜底不断网）...", desiredEngine)
		if err := targetEng.Install(ctx, InstallOptions{NonInteractive: true, ForceLowMemory: req.ForceLowMemory, SkipWaitReady: true}); err != nil {
			return rollback(fmt.Errorf("安装 %s 失败: %w", desiredEngine, err))
		}
	}
	if err := targetEng.SyncCommonConfig(ctx); err != nil {
		return rollback(fmt.Errorf("同步公共配置至 %s 失败: %w", desiredEngine, err))
	}
	if err := targetEng.Start(ctx); err != nil {
		return rollback(fmt.Errorf("启动 %s 失败: %w", desiredEngine, err))
	}
	startedTargetExternal = true
	if err := r.verifyExternalDNSReady(ctx, desiredEngine, dnsPort); err != nil {
		return rollback(err)
	}
	_, _ = RestoreLegacyOpenWrtDnsmasqBridge(ctx, dnsPort, r.dnsmasqBridgeDeps())
	if err := r.syncSingBoxDNSLocal(ctx, true, dnsPort); err != nil {
		return rollback(fmt.Errorf("切换 sing-box dns_local 指向 %s 失败: %w", desiredEngine, err))
	}
	r.cfg.DNS.SetEngine(targetPref)
	r.cfg.DNS.SetEnabled(true)
	if err := r.saveConfig(); err != nil {
		return rollback(fmt.Errorf("持久化引擎配置至 singctl.yaml 失败: %w", err))
	}
	return &SwitchResult{OK: true, ConfiguredEngine: targetPref, ActiveEngine: desiredEngine, Switched: origActive != desiredEngine || origConfigured != targetPref || !origEnabled, MigratedItems: migratedItems, Warnings: warnings, Overview: r.Overview(ctx)}, nil
}
