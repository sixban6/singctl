// 文件职责：提供单机 WARP 探针（WarpProber）、非交互 warp-ctl 控制引擎、快速分流计算与三阶段自愈看门狗。
package deploy

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/telemetry"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ErrWarpQuickSwitchInBypass = errors.New("当前处于「紧急全直出旁路」模式，请先切换回「原生优先·按需分流」或「全局 WARP」后再调整单项目标")

type WarpDaemonStatus struct {
	Installed        bool   `json:"installed"`
	Running          bool   `json:"running"`
	TunnelHealthy    bool   `json:"tunnelHealthy"`
	SocksPort        int    `json:"socksPort"`
	WarpIP           string `json:"warpIp,omitempty"`
	WarpLoc          string `json:"warpLoc,omitempty"`
	Error            string `json:"error,omitempty"`
	DegradedFallback bool   `json:"degradedFallback,omitempty"`
	AutoHealStatus   string `json:"autoHealStatus,omitempty"`
	LastHealedAt     string `json:"lastHealedAt,omitempty"`
}
type WarpNodeSummary struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Host          string           `json:"host,omitempty"`
	IsLocal       bool             `json:"isLocal"`
	Online        bool             `json:"online"`
	Mode          string           `json:"mode"`
	Daemon        WarpDaemonStatus `json:"daemon"`
	DCConnCount   int              `json:"dcConnCount"`
	WarpConnCount int              `json:"warpConnCount"`
	UpdatedAt     string           `json:"updatedAt,omitempty"`
	Error         string           `json:"error,omitempty"`
}
type WarpRoutingStatusResponse struct {
	SelectedNode  string                   `json:"selectedNode,omitempty"`
	Nodes         []WarpNodeSummary        `json:"nodes,omitempty"`
	Daemon        WarpDaemonStatus         `json:"daemon"`
	Routing       config.WarpRoutingConfig `json:"routing"`
	Presets       []WarpPresetState        `json:"presets"`
	DCConnCount   int                      `json:"dcConnCount"`
	WarpConnCount int                      `json:"warpConnCount"`
}
type WarpCLIStatusArgs struct {
	Refresh bool `json:"refresh"`
}
type WarpCLIQuickSwitchArgs struct {
	Target   string `json:"target"`
	Outbound string `json:"outbound"`
}
type WarpCLIConnectionsArgs struct {
	Query    string `json:"q"`
	Outbound string `json:"outbound"`
}
type WarpCLIActionArgs struct {
	Action string `json:"action"`
}
type WarpCLIApplyResult struct {
	Message            string                    `json:"message"`
	EvictedConnections int                       `json:"evictedConnections"`
	MatchedPreset      string                    `json:"matchedPreset,omitempty"`
	Target             string                    `json:"target,omitempty"`
	Outbound           string                    `json:"outbound,omitempty"`
	Status             WarpRoutingStatusResponse `json:"status"`
}
type LocalWarpCLIOptions struct {
	ConfigPath, SingBoxConfigPath string
	ApplyDeps                     *LiveWarpApplyDeps
	DaemonProbe                   func(forceRefresh bool) WarpDaemonStatus
	RotateWarpFn                  func(prevIP string) (string, string, error)
	EnsureWarpFn                  func(cfg *config.Config) error
}

const warpExitCacheTTL, DefaultWarpWatchdogInterval = 5 * time.Minute, 45 * time.Second

type WarpProber struct {
	DaemonProbe         func(forceRefresh bool) WarpDaemonStatus
	PortChecker         func() bool
	ExitFetcher         func(timeout time.Duration) (ip, loc, traceRaw string, ok bool)
	mu                  sync.Mutex
	cachedIP, cachedLoc string
	cachedAt            time.Time
	refreshing          atomic.Bool
}

func NewWarpProber() *WarpProber { return &WarpProber{} }
func (p *WarpProber) SetCachedExit(ip, loc string, at time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.cachedIP, p.cachedLoc, p.cachedAt = ip, loc, at
	p.mu.Unlock()
}
func (p *WarpProber) CachedExitIP() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cachedIP
}
func (p *WarpProber) ClearCache() { p.SetCachedExit("", "", time.Time{}) }
func (p *WarpProber) Probe(forceRefresh bool) WarpDaemonStatus {
	if p != nil && p.DaemonProbe != nil {
		return p.DaemonProbe(forceRefresh)
	}
	_, errBin := exec.LookPath("wireproxy")
	_, _, hasConf := ResolveWireproxyConfigPaths()
	installed := errBin == nil || hasConf || IsWindtfWireproxyBinary(DefaultWireproxyBin)
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	running := serviceMgr().IsActive(ctx, "wireproxy")
	cancel()
	portCheck := CheckWarpSocksPort
	if p != nil && p.PortChecker != nil {
		portCheck = p.PortChecker
	}
	portOpen := portCheck()
	if portOpen {
		running, installed = true, true
	}
	status := WarpDaemonStatus{Installed: installed, Running: running, TunnelHealthy: portOpen, SocksPort: 40000}
	if !portOpen {
		switch {
		case !installed:
			status.Error = "尚未安装内置纯 Go wireproxy (WARP) 服务"
		case !running:
			status.Error = "wireproxy 服务未运行，127.0.0.1:40000 未监听"
		default:
			status.Error = "wireproxy 已启动但 127.0.0.1:40000 尚未就绪"
		}
		return status
	}
	if p == nil {
		if ip, loc, _, ok := FetchWarpExitInfo(2500 * time.Millisecond); ok && ip != "" {
			status.WarpIP, status.WarpLoc = ip, loc
		}
		return status
	}
	p.mu.Lock()
	cachedIP, cachedLoc := p.cachedIP, p.cachedLoc
	cacheFresh := !forceRefresh && cachedIP != "" && time.Since(p.cachedAt) < warpExitCacheTTL
	p.mu.Unlock()
	if cacheFresh {
		status.WarpIP, status.WarpLoc = cachedIP, cachedLoc
		return status
	}
	refreshWarpExit := func() (string, string, bool) {
		exitFetch := p.ExitFetcher
		if exitFetch == nil {
			exitFetch = FetchWarpExitInfo
		}
		ip, loc, _, ok := exitFetch(2500 * time.Millisecond)
		if ok && ip != "" {
			p.SetCachedExit(ip, loc, time.Now())
		}
		return ip, loc, ok && ip != ""
	}
	if !forceRefresh && cachedIP != "" {
		status.WarpIP, status.WarpLoc = cachedIP, cachedLoc
		fsx.TrySingleFlight(&p.refreshing, 4*time.Second, func(context.Context) { refreshWarpExit() })
		return status
	}
	if ip, loc, ok := refreshWarpExit(); ok {
		status.WarpIP, status.WarpLoc = ip, loc
	} else if cachedIP != "" {
		status.WarpIP, status.WarpLoc = cachedIP, cachedLoc
	}
	return status
}
func DiagnoseWARP(traceURLOverride ...string) map[string]any {
	traceURL := "https://cloudflare.com/cdn-cgi/trace"
	if len(traceURLOverride) > 0 && strings.TrimSpace(traceURLOverride[0]) != "" {
		traceURL = strings.TrimSpace(traceURLOverride[0])
	}
	client, err := newWarpSocksHTTPClient(4 * time.Second)
	if err != nil {
		return map[string]any{"connected": false, "error": err.Error()}
	}
	defer client.CloseIdleConnections()
	ip, loc, warpState, latency, _, err := fetchCloudflareTraceRaw(context.Background(), client, traceURL)
	if err != nil {
		return map[string]any{"connected": false, "error": err.Error()}
	}
	res := map[string]any{"connected": true, "latencyMs": latency, "warp": cmp.Or(warpState, "off")}
	if ip != "" {
		res["ip"] = ip
	}
	if loc != "" {
		res["loc"] = loc
	}
	return res
}

type warpController struct {
	cfgPath, sbPath string
	col             *telemetry.Collector
	prober          *WarpProber
	opts            LocalWarpCLIOptions
}

func newWarpController(opts LocalWarpCLIOptions) *warpController {
	sbPath := cmp.Or(strings.TrimSpace(opts.SingBoxConfigPath), constant.SingBoxConfigFile)
	prober := NewWarpProber()
	prober.DaemonProbe = opts.DaemonProbe
	return &warpController{cfgPath: cmp.Or(strings.TrimSpace(opts.ConfigPath), "/etc/singctl/singctl.yaml"), sbPath: sbPath, col: telemetry.NewCollector(sbPath), prober: prober, opts: opts}
}
func (c *warpController) buildStatus(ctx context.Context, cfg *config.Config, forceRefresh bool) WarpRoutingStatusResponse {
	wr := config.WarpRoutingConfig{Mode: config.WarpModeSplit, WarpDomains: []string{}, WarpCIDRs: []string{}, DirectDomains: []string{}, DirectCIDRs: []string{}}
	if cfg != nil {
		if norm, err := config.NormalizeWarpRouting(cfg.Server.WarpRouting); err == nil {
			wr = norm
		} else {
			wr = cfg.Server.WarpRouting
		}
	}
	snap := c.col.Collect(ctx)
	return WarpRoutingStatusResponse{Daemon: c.prober.Probe(forceRefresh), Routing: wr, Presets: BuildPresetStateList(wr), DCConnCount: snap.Outbounds.DirectConnections, WarpConnCount: snap.Outbounds.WarpConnections}
}
func (c *warpController) liveDeps(cfg *config.Config) *LiveWarpApplyDeps {
	var deps LiveWarpApplyDeps
	if c.opts.ApplyDeps != nil {
		deps = *c.opts.ApplyDeps
	}
	protected := slices.Clone(deps.ProtectedDomains)
	for _, dom := range CollectServerProtectedDomains(cfg) {
		if !slices.Contains(protected, dom) {
			protected = append(protected, dom)
		}
	}
	deps.ProtectedDomains = protected
	return &deps
}
func (c *warpController) applyRouting(ctx context.Context, targetWR config.WarpRoutingConfig) (WarpRoutingStatusResponse, int, error) {
	normalized, err := config.NormalizeWarpRouting(targetWR)
	if err != nil {
		return WarpRoutingStatusResponse{}, 0, err
	}
	cfg, loadErr := config.Load(c.cfgPath)
	if loadErr != nil || cfg == nil {
		return WarpRoutingStatusResponse{}, 0, fmt.Errorf("加载配置文件失败: %w", loadErr)
	}
	if _, applyErr := ApplyLiveWarpRouting(c.sbPath, normalized, c.liveDeps(cfg)); applyErr != nil && !errors.Is(applyErr, os.ErrNotExist) {
		return WarpRoutingStatusResponse{}, 0, applyErr
	}
	cfg.Server.WarpRouting = normalized
	if saveErr := config.Save(c.cfgPath, cfg); saveErr != nil {
		return WarpRoutingStatusResponse{}, 0, fmt.Errorf("持久化 singctl.yaml 失败: %w", saveErr)
	}
	protected := CollectServerProtectedDomains(cfg)
	evicted, _ := c.col.EvictMismatchedConnections(ctx, func(host, dstIP, ruleTag, currentOutbound string) bool {
		return ExpectedTargetOutbound(normalized, host, dstIP, ruleTag, protected...) != currentOutbound
	})
	return c.buildStatus(ctx, cfg, false), evicted, nil
}
func (c *warpController) execAction(ctx context.Context, payload []byte) ([]byte, error) {
	var args WarpCLIActionArgs
	if err := json.Unmarshal(payload, &args); err != nil {
		return nil, fmt.Errorf("解析 action 参数失败: %w", err)
	}
	evictWarp := func() int {
		n, _ := c.col.EvictMismatchedConnections(ctx, func(_, _, _, out string) bool { return out == "WARP" })
		return n
	}
	switch act := strings.ToLower(strings.TrimSpace(args.Action)); act {
	case "rekey":
		prevIP, rotateFn := "", c.opts.RotateWarpFn
		if rotateFn == nil {
			if ip, _, _, ok := FetchWarpExitInfo(1200 * time.Millisecond); ok && ip != "" {
				prevIP = strings.TrimSpace(ip)
			}
			rotateFn = RotateWarpIdentityFrom
		}
		newIP, newLoc, err := rotateFn(prevIP)
		if err != nil {
			return nil, err
		}
		evicted, daemon := evictWarp(), c.prober.Probe(false)
		daemon.WarpIP, daemon.WarpLoc = cmp.Or(newIP, daemon.WarpIP), cmp.Or(newLoc, daemon.WarpLoc)
		msg := fmt.Sprintf("已更换全新 WARP 出口 IP：%s (%s)", newIP, cmp.Or(newLoc, "Anycast"))
		if prevIP != "" && prevIP != newIP {
			msg = fmt.Sprintf("已更换全新 WARP 出口 IP：%s → %s (%s)", prevIP, newIP, cmp.Or(newLoc, "Anycast"))
		}
		return json.Marshal(map[string]any{"message": msg, "warpIp": newIP, "warpLoc": newLoc, "evictedConnections": evicted, "daemon": daemon})
	case "ensure":
		cfg, _ := config.Load(c.cfgPath)
		ensureFn := c.opts.EnsureWarpFn
		if ensureFn == nil {
			ensureFn = DeployWarpWithConfig
		}
		if err := ensureFn(cfg); err != nil {
			return nil, fmt.Errorf("一键部署/修复 WARP 失败: %w", err)
		}
		return json.Marshal(map[string]any{"message": "WARP (纯 Go wireproxy) 隧道已就绪，现可自由切换分流规则", "evictedConnections": evictWarp(), "daemon": c.prober.Probe(true)})
	case "enable_telemetry":
		changed, _, _, err := telemetry.EnsureConfigTelemetry(c.sbPath)
		if err != nil {
			return nil, fmt.Errorf("启用实时流量遥测失败: %w", err)
		}
		if changed {
			if err := serviceMgr().Restart(ctx, "sing-box"); err != nil {
				return nil, fmt.Errorf("已写入遥测配置，但重启 sing-box 失败: %w", err)
			}
			time.Sleep(350 * time.Millisecond)
		}
		return json.Marshal(map[string]any{"message": "实时流量与分流遥测已无损开启", "changed": changed, "daemon": c.prober.Probe(false)})
	default:
		return nil, fmt.Errorf("不支持的操作: %s", act)
	}
}
func ExecuteLocalWarpCLI(ctx context.Context, subcommand string, payload []byte, opts LocalWarpCLIOptions) ([]byte, error) {
	ctrl := newWarpController(opts)
	switch subcommand {
	case "status":
		var args WarpCLIStatusArgs
		if len(payload) > 0 {
			_ = json.Unmarshal(payload, &args)
		}
		cfg, _ := config.Load(ctrl.cfgPath)
		return json.Marshal(ctrl.buildStatus(ctx, cfg, args.Refresh))
	case "apply":
		var targetWR config.WarpRoutingConfig
		if err := json.Unmarshal(payload, &targetWR); err != nil {
			return nil, fmt.Errorf("解析 WARP 分流配置失败: %w", err)
		}
		st, evicted, err := ctrl.applyRouting(ctx, targetWR)
		if err != nil {
			return nil, err
		}
		msg := "WARP 分流策略已安全通过校验并零断流热更新"
		if evicted > 0 {
			msg = fmt.Sprintf("已热更新分流路由并平滑切换 %d 条存量连接", evicted)
		}
		return json.Marshal(WarpCLIApplyResult{Message: msg, EvictedConnections: evicted, Status: st})
	case "quick-switch":
		var args WarpCLIQuickSwitchArgs
		if err := json.Unmarshal(payload, &args); err != nil {
			return nil, fmt.Errorf("解析 quick-switch 参数失败: %w", err)
		}
		cfg, err := config.Load(ctrl.cfgPath)
		if err != nil || cfg == nil {
			return nil, fmt.Errorf("加载配置文件失败: %w", err)
		}
		nextWR, cleanTarget, targetOut, matchedPreset, err := ComputeQuickSwitchRouting(cfg.Server.WarpRouting, args.Target, args.Outbound)
		if err != nil {
			return nil, err
		}
		st, evicted, err := ctrl.applyRouting(ctx, nextWR)
		if err != nil {
			return nil, err
		}
		actionLabel := "切换至 WARP 出口"
		if targetOut == "DC" {
			actionLabel = "切回原生直出 (DC)"
		}
		msg := fmt.Sprintf("已将 %s %s", cleanTarget, actionLabel)
		if matchedPreset != "" {
			msg = fmt.Sprintf("已联动预设「%s」将 %s %s", matchedPreset, cleanTarget, actionLabel)
		}
		if evicted > 0 {
			msg += fmt.Sprintf("，并立即切换 %d 条活跃连接", evicted)
		}
		return json.Marshal(WarpCLIApplyResult{Message: msg, EvictedConnections: evicted, MatchedPreset: matchedPreset, Target: cleanTarget, Outbound: targetOut, Status: st})
	case "connections":
		var args WarpCLIConnectionsArgs
		if len(payload) > 0 {
			_ = json.Unmarshal(payload, &args)
		}
		items, err := ctrl.col.GetActiveDestinations(ctx, args.Query, args.Outbound)
		if err != nil {
			return json.Marshal(map[string]any{"enabled": false, "destinations": []telemetry.ActiveDestinationGroup{}, "total": 0, "message": err.Error()})
		}
		return json.Marshal(map[string]any{"enabled": true, "destinations": items, "total": len(items)})
	case "action":
		return ctrl.execAction(ctx, payload)
	default:
		return nil, fmt.Errorf("未知的 warp-ctl 子命令: %s", subcommand)
	}
}
func ComputeQuickSwitchRouting(current config.WarpRoutingConfig, rawTarget, rawOutbound string) (config.WarpRoutingConfig, string, string, string, error) {
	targetOut := strings.ToUpper(strings.TrimSpace(rawOutbound))
	switch targetOut {
	case "WARP":
	case "DC", "DIRECT":
		targetOut = "DC"
	default:
		return config.WarpRoutingConfig{}, "", "", "", errors.New("outbound 必须为 WARP 或 DC")
	}
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return config.WarpRoutingConfig{}, "", "", "", errors.New("请提供要切换的目标域名或 IP/CIDR")
	}
	isCIDR := false
	cleanTarget, err := config.CleanWarpCIDRRule(trimmed)
	if err == nil {
		isCIDR = true
	} else if cleanTarget, err = config.CleanWarpDomainRule(trimmed); err != nil {
		return config.WarpRoutingConfig{}, "", "", "", err
	}
	nextWR, err := config.NormalizeWarpRouting(current.Clone())
	if err != nil {
		return config.WarpRoutingConfig{}, "", "", "", err
	}
	if nextWR.NormalizedMode() == config.WarpModeBypass {
		return config.WarpRoutingConfig{}, "", "", "", ErrWarpQuickSwitchInBypass
	}
	appendUnique := func(list []string, val string) []string {
		if !slices.Contains(list, val) {
			return append(list, val)
		}
		return list
	}
	isGlobal := nextWR.NormalizedMode() == config.WarpModeGlobalWarp
	if isCIDR {
		if targetOut == "WARP" {
			nextWR.DirectCIDRs = removeStringFold(nextWR.DirectCIDRs, cleanTarget)
			if !isGlobal {
				nextWR.WarpCIDRs = appendUnique(nextWR.WarpCIDRs, cleanTarget)
			}
		} else {
			nextWR.WarpCIDRs = removeStringFold(nextWR.WarpCIDRs, cleanTarget)
			if isGlobal {
				nextWR.DirectCIDRs = appendUnique(nextWR.DirectCIDRs, cleanTarget)
			}
		}
		return nextWR, cleanTarget, targetOut, "", nil
	}
	bareHost := strings.TrimPrefix(strings.TrimPrefix(cleanTarget, "full:"), "keyword:")
	isModifier := strings.HasPrefix(cleanTarget, "full:") || strings.HasPrefix(cleanTarget, "keyword:")
	presetDef, hasPreset := FindPresetByHost(bareHost)
	matchedPreset := ""
	setPreset := func(val bool) {
		if nextWR.Presets == nil {
			nextWR.Presets = make(map[string]bool)
		}
		nextWR.Presets[presetDef.ID], matchedPreset = val, presetDef.Name
	}
	if targetOut == "WARP" {
		nextWR.DirectDomains = removeStringFold(nextWR.DirectDomains, cleanTarget)
		if !isModifier && hasPreset && !nextWR.IsPresetEnabled(presetDef.ID, presetDef.DefaultEnabled) {
			setPreset(true)
		} else if !isGlobal && (!hasPreset || isModifier) {
			nextWR.WarpDomains = appendUnique(nextWR.WarpDomains, cleanTarget)
		}
		return nextWR, cleanTarget, targetOut, matchedPreset, nil
	}
	nextWR.WarpDomains = removeStringFold(nextWR.WarpDomains, cleanTarget)
	if !isModifier && hasPreset && nextWR.IsPresetEnabled(presetDef.ID, presetDef.DefaultEnabled) {
		setPreset(false)
	}
	if isGlobal {
		nextWR.DirectDomains = appendUnique(nextWR.DirectDomains, cleanTarget)
	}
	return nextWR, cleanTarget, targetOut, matchedPreset, nil
}
func removeStringFold(items []string, target string) []string {
	t := strings.TrimSpace(target)
	return slices.DeleteFunc(slices.Clone(items), func(item string) bool { return strings.EqualFold(strings.TrimSpace(item), t) })
}

// --- WarpWatchdog ---
type WarpWatchdogDeps struct {
	HasLegacyFscarmen func() bool
	PurgeAndDeploy    func(cfg *config.Config) error
	ProbeRealTargets  func(timeout time.Duration) (ip, loc string, err error)
	SwitchEndpoint    func() (endpoint, ip, loc string, err error)
	RotateIdentity    func() (ip, loc string, err error)
}
type WarpWatchdogRuntime struct {
	ActionMu              *sync.Mutex
	SingBoxConfigPath     string
	LoadConfig            func(maxWait time.Duration) (*config.Config, error)
	LiveDepsForConfig     func(cfg *config.Config) *LiveWarpApplyDeps
	EvictAllWarpConns     func(ctx context.Context) int
	EvictMismatchedConns  func(ctx context.Context, cfg *config.Config)
	OnAudit               func(action string)
	OnExitIPUpdated       func(ip, loc string)
	OnWireproxyNormalized func()
}
type WarpWatchdog struct {
	rt                           WarpWatchdogRuntime
	privateMu, mu                sync.Mutex
	deps                         *WarpWatchdogDeps
	legacyChecked, bootSynced    bool
	degraded                     bool
	failStreak                   int
	autoHealStatus, lastHealedAt string
}

func NewWarpWatchdog(rt WarpWatchdogRuntime) *WarpWatchdog {
	w := &WarpWatchdog{rt: rt}
	if w.rt.ActionMu == nil {
		w.rt.ActionMu = &w.privateMu
	}
	return w
}
func (w *WarpWatchdog) withLock(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn()
}
func (w *WarpWatchdog) SetDeps(deps *WarpWatchdogDeps) {
	if w != nil {
		w.withLock(func() { w.deps = deps })
	}
}
func (w *WarpWatchdog) resolveDeps() (WarpWatchdogDeps, bool) {
	d := WarpWatchdogDeps{HasLegacyFscarmen: HasLegacyFscarmenWarp, PurgeAndDeploy: DeployWarpWithConfig, ProbeRealTargets: ProbeWarpRealTargets, SwitchEndpoint: SwitchWarpEndpoint, RotateIdentity: RotateWarpIdentity}
	var c *WarpWatchdogDeps
	w.withLock(func() { c = w.deps })
	if c == nil {
		return d, false
	}
	if c.HasLegacyFscarmen != nil {
		d.HasLegacyFscarmen = c.HasLegacyFscarmen
	}
	if c.PurgeAndDeploy != nil {
		d.PurgeAndDeploy = c.PurgeAndDeploy
	}
	if c.ProbeRealTargets != nil {
		d.ProbeRealTargets = c.ProbeRealTargets
	}
	if c.SwitchEndpoint != nil {
		d.SwitchEndpoint = c.SwitchEndpoint
	}
	if c.RotateIdentity != nil {
		d.RotateIdentity = c.RotateIdentity
	}
	return d, true
}
func (w *WarpWatchdog) sbConfigPath() string {
	return cmp.Or(strings.TrimSpace(w.rt.SingBoxConfigPath), constant.SingBoxConfigFile)
}
func (w *WarpWatchdog) liveDeps(cfg *config.Config) *LiveWarpApplyDeps {
	if w.rt.LiveDepsForConfig != nil {
		if d := w.rt.LiveDepsForConfig(cfg); d != nil {
			return d
		}
	}
	return &LiveWarpApplyDeps{ProtectedDomains: CollectServerProtectedDomains(cfg)}
}
func (w *WarpWatchdog) applyLive(cfg *config.Config, targetWR config.WarpRoutingConfig) error {
	_, err := ApplyLiveWarpRouting(w.sbConfigPath(), targetWR, w.liveDeps(cfg))
	return err
}
func (w *WarpWatchdog) evictAll(ctx context.Context) int {
	if w.rt.EvictAllWarpConns != nil {
		return w.rt.EvictAllWarpConns(ctx)
	}
	return 0
}
func (w *WarpWatchdog) recordAudit(action string) {
	if w.rt.OnAudit != nil {
		w.rt.OnAudit(action)
	}
}
func (w *WarpWatchdog) Start(ctx context.Context, interval time.Duration) {
	if w == nil {
		return
	}
	interval = cmp.Or(interval, DefaultWarpWatchdogInterval)
	go func() {
		bootTimer := time.NewTimer(6 * time.Second)
		defer bootTimer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-bootTimer.C:
			w.RunTick(ctx)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				w.RunTick(ctx)
			}
		}
	}()
}
func (w *WarpWatchdog) RunTick(ctx context.Context) {
	if w == nil || w.rt.LoadConfig == nil {
		return
	}
	cfg, err := w.rt.LoadConfig(200 * time.Millisecond)
	if err != nil || cfg == nil {
		return
	}
	d, hasCustomDeps := w.resolveDeps()
	w.syncBootAndPurgeLegacy(ctx, cfg, d, hasCustomDeps)
	var isDegraded, skip bool
	w.withLock(func() {
		isDegraded = w.degraded
		if !NeedsWarpTunnel(cfg.Server.WarpRouting) && !isDegraded {
			w.failStreak, skip = 0, true
		}
	})
	if skip {
		return
	}
	if ip, loc, probeErr := d.ProbeRealTargets(4 * time.Second); probeErr == nil {
		w.handleHealthyTick(ctx, cfg, ip, loc)
		return
	}
	w.handleUnhealthyTick(ctx, cfg, d, isDegraded)
}
func (w *WarpWatchdog) syncBootAndPurgeLegacy(ctx context.Context, cfg *config.Config, d WarpWatchdogDeps, hasCustomDeps bool) {
	var legacyChecked, alreadySynced bool
	w.withLock(func() { legacyChecked, alreadySynced = w.legacyChecked, w.bootSynced || w.degraded })
	if !legacyChecked {
		if d.HasLegacyFscarmen() {
			w.rt.ActionMu.Lock()
			deployErr := d.PurgeAndDeploy(cfg)
			w.rt.ActionMu.Unlock()
			if deployErr == nil {
				_ = w.evictAll(ctx)
				w.recordAudit("检测到旧版 fscarmen WARP 残留，已自动清理并迁移至内置纯 Go wireproxy 引擎 (MTU=1280)")
				logger.Success("已自动清理旧版 fscarmen WARP 并迁移至纯 Go wireproxy")
			} else {
				logger.Warn("WARP Watchdog 迁移旧版 fscarmen 失败: %v", deployErr)
			}
		}
		if !hasCustomDeps {
			w.rt.ActionMu.Lock()
			normalized := false
			if raw, rErr := os.ReadFile(DefaultWireproxyConf); rErr == nil {
				if norm, changed := NormalizeWireproxyConfigContent(string(raw)); changed && fsx.WriteAtomic0600(DefaultWireproxyConf, []byte(norm)) == nil {
					_ = restartWireproxyUnit()
					normalized = true
				}
			}
			w.rt.ActionMu.Unlock()
			if normalized && w.rt.OnWireproxyNormalized != nil {
				w.rt.OnWireproxyNormalized()
			}
		}
		w.withLock(func() { w.legacyChecked, alreadySynced = true, w.bootSynced || w.degraded })
	}
	if alreadySynced {
		return
	}
	if _, err := os.Stat(w.sbConfigPath()); err != nil {
		return
	}
	w.rt.ActionMu.Lock()
	liveDeps := w.liveDeps(cfg)
	checkPort := CheckWarpSocksPort
	if liveDeps.CheckWarpPort != nil {
		checkPort = liveDeps.CheckWarpPort
	}
	if NeedsWarpTunnel(cfg.Server.WarpRouting) && !checkPort() {
		w.rt.ActionMu.Unlock()
		return
	}
	_, applyErr := ApplyLiveWarpRouting(w.sbConfigPath(), cfg.Server.WarpRouting, liveDeps)
	w.rt.ActionMu.Unlock()
	if applyErr == nil {
		w.withLock(func() { w.bootSynced = true })
	}
}
func (w *WarpWatchdog) handleHealthyTick(ctx context.Context, cfg *config.Config, ip, loc string) {
	if ip != "" && w.rt.OnExitIPUpdated != nil {
		w.rt.OnExitIPUpdated(ip, loc)
	}
	var wasDegraded, needBootSync bool
	w.withLock(func() { wasDegraded, needBootSync, w.failStreak = w.degraded, !w.bootSynced, 0 })
	if !wasDegraded && !needBootSync {
		return
	}
	w.rt.ActionMu.Lock()
	applyErr := w.applyLive(cfg, cfg.Server.WarpRouting)
	w.rt.ActionMu.Unlock()
	if applyErr != nil && !errors.Is(applyErr, os.ErrNotExist) {
		return
	}
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	w.withLock(func() {
		w.bootSynced = true
		if wasDegraded {
			w.degraded, w.lastHealedAt = false, nowStr
			w.autoHealStatus = fmt.Sprintf("WARP 隧道已恢复健康 (%s)，已自动切回原有分流策略", cmp.Or(ip, "Connected"))
		}
	})
	if wasDegraded {
		if w.rt.EvictMismatchedConns != nil {
			w.rt.EvictMismatchedConns(ctx, cfg)
		}
		w.recordAudit(fmt.Sprintf("WARP 巡检确认隧道已恢复健康 [%s (%s)]，自动解除直出降级并恢复原有分流策略", cmp.Or(ip, "OK"), cmp.Or(loc, "Anycast")))
		logger.Success("WARP 隧道已恢复健康 (%s)，已自动恢复分流策略", ip)
	}
}
func (w *WarpWatchdog) handleUnhealthyTick(ctx context.Context, cfg *config.Config, d WarpWatchdogDeps, isDegraded bool) {
	var streak int
	w.withLock(func() { w.failStreak++; streak = w.failStreak })
	if isDegraded {
		if streak%4 == 0 {
			w.rt.ActionMu.Lock()
			if _, _, _, swErr := d.SwitchEndpoint(); swErr != nil {
				_, _, _ = d.RotateIdentity()
			}
			w.rt.ActionMu.Unlock()
		}
		return
	}
	if streak < 2 {
		return
	}
	w.rt.ActionMu.Lock()
	defer w.rt.ActionMu.Unlock()
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	finishHeal := func(ip, loc, statusMsg, auditFmt string, args ...any) {
		w.markHealed(ip, loc, statusMsg, nowStr)
		w.ensureHardExemptionsAfterHeal(cfg)
		w.recordAudit(fmt.Sprintf(auditFmt, append(args, w.evictAll(ctx))...))
	}
	if ep, epIP, epLoc, swErr := d.SwitchEndpoint(); swErr == nil {
		finishHeal(epIP, epLoc, fmt.Sprintf("自动自愈成功：已切换优选节点 %s 恢复连通", ep), "WARP 巡检自愈 [阶段1]：自动切换优选 Endpoint [%s] 恢复连通 (踢断旧流:%d)", ep)
		logger.Success("WARP 巡检自愈阶段 1 成功：Endpoint=%s", ep)
		return
	}
	if rotIP, rotLoc, rotErr := d.RotateIdentity(); rotErr == nil {
		if probeIP, probeLoc, pErr := d.ProbeRealTargets(4 * time.Second); pErr == nil {
			finalIP, finalLoc := cmp.Or(probeIP, rotIP), cmp.Or(probeLoc, rotLoc, "Anycast")
			finishHeal(finalIP, finalLoc, fmt.Sprintf("自动自愈成功：已更换 WARP IP %s (%s)", finalIP, finalLoc), "WARP 巡检自愈 [阶段2]：自动更换全新 WARP 出口 IP [%s (%s)] 恢复连通 (踢断旧流:%d)", finalIP, finalLoc)
			logger.Success("WARP 巡检自愈阶段 2 成功：IP=%s (%s)", finalIP, finalLoc)
			return
		}
	}
	if applyErr := w.applyLive(cfg, config.WarpRoutingConfig{Mode: config.WarpModeBypass}); applyErr != nil && !errors.Is(applyErr, os.ErrNotExist) {
		logger.Warn("WARP Watchdog 阶段 3 熔断降级写入失败: %v", applyErr)
		return
	}
	w.withLock(func() {
		w.degraded, w.bootSynced, w.failStreak, w.lastHealedAt = true, true, 0, nowStr
		w.autoHealStatus = "WARP 出口异常，已自动熔断降级至原生直出 (DC) 保障不断网，后台正持续探测自动回切"
	})
	w.recordAudit(fmt.Sprintf("WARP 巡检自愈 [阶段3·熔断保护]：切换节点与换 IP 均未恢复，已临时降级至原生直出 (DC) 保障不断网，待恢复后自动回切 (踢断旧流:%d)", w.evictAll(ctx)))
	logger.Warn("WARP 多次自愈未恢复，已触发阶段 3 熔断降级至 DC 直出 (singctl.yaml 已完整保留)")
}
func (w *WarpWatchdog) markHealed(ip, loc, statusMsg, nowStr string) {
	if ip != "" && w.rt.OnExitIPUpdated != nil {
		w.rt.OnExitIPUpdated(ip, loc)
	}
	w.withLock(func() { w.degraded, w.failStreak, w.autoHealStatus, w.lastHealedAt = false, 0, statusMsg, nowStr })
}
func (w *WarpWatchdog) ensureHardExemptionsAfterHeal(cfg *config.Config) {
	var synced bool
	w.withLock(func() { synced = w.bootSynced })
	if synced {
		return
	}
	if w.applyLive(cfg, cfg.Server.WarpRouting) == nil {
		w.withLock(func() { w.bootSynced = true })
	}
}
func (w *WarpWatchdog) ResetOnManualApply() {
	if w != nil {
		w.withLock(func() { w.degraded, w.failStreak, w.bootSynced = false, 0, true })
	}
}
func (w *WarpWatchdog) ClearHealBadgeIfHealthy() {
	if w != nil {
		w.withLock(func() {
			if !w.degraded {
				w.autoHealStatus, w.lastHealedAt = "", ""
			}
		})
	}
}
func (w *WarpWatchdog) RestoreSavedRoutingIfDegraded(cfg *config.Config) bool {
	if w == nil {
		return false
	}
	var degraded bool
	w.withLock(func() { degraded, w.failStreak = w.degraded, 0 })
	if !degraded || cfg == nil {
		return false
	}
	if applyErr := w.applyLive(cfg, cfg.Server.WarpRouting); applyErr != nil && !errors.Is(applyErr, os.ErrNotExist) {
		return false
	}
	w.withLock(func() {
		w.degraded, w.lastHealedAt = false, time.Now().Format("2006-01-02 15:04:05")
		w.autoHealStatus = "已手动恢复 WARP 隧道并切回原有分流策略"
	})
	return true
}
func (w *WarpWatchdog) DecorateDaemonStatus(status *WarpDaemonStatus) {
	if w == nil || status == nil {
		return
	}
	var degraded bool
	var healMsg, healedAt string
	w.withLock(func() { degraded, healMsg, healedAt = w.degraded, w.autoHealStatus, w.lastHealedAt })
	status.DegradedFallback = status.DegradedFallback || degraded
	status.AutoHealStatus = cmp.Or(status.AutoHealStatus, healMsg)
	status.LastHealedAt = cmp.Or(status.LastHealedAt, healedAt)
}
