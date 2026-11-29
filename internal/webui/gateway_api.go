// 文件职责：提供客户端主/旁路由网关拓扑探测、IPv6 智能双栈分流、流量卸载热开关与光猫探测/反向代理控制接口。
package webui

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/gateway"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/singbox"
	"singctl/internal/vlan"
)

func (s *Server) isSingBoxRunning() bool {
	if s.opts.SingBoxRunningForTest != nil {
		return s.opts.SingBoxRunningForTest()
	}
	return s.opts.GatewayProberForTest == nil && daemon.IsSingBoxRunning()
}

func (s *Server) probeGatewayTopology() gateway.TopologyInfo {
	if s.opts.GatewayProberForTest != nil {
		return s.opts.GatewayProberForTest()
	}
	return gateway.ProbeTopology()
}

func (s *Server) probeGatewayIPv6Status(ctx context.Context, gwCfg config.GatewayConfig, topo gateway.TopologyInfo) gateway.IPv6StatusInfo {
	if s.opts.GatewayProberForTest != nil {
		return gateway.IPv6StatusInfo{Supported: runtime.GOOS == "linux"}
	}
	return gateway.ProbeIPv6Status(ctx, gwCfg, topo)
}

func (s *Server) probeSideRouterStatus(ctx context.Context, cfg config.GatewayConfig) *gateway.SideRouterStatus {
	if cfg.EffectiveMode() == gateway.ModeSide || strings.TrimSpace(cfg.SideRouterIP) == "" {
		return nil
	}
	sideIP := strings.TrimSpace(cfg.SideRouterIP)
	if s.opts.GatewayProberForTest != nil {
		return &gateway.SideRouterStatus{Configured: true, IP: sideIP, LANDHCPMode: gateway.LANDHCPModeUnknown}
	}
	st := gateway.ProbeSideRouterStatus(ctx, sideIP, gateway.SideRouterProbeDeps{})
	return &st
}

func (s *Server) gatewayStatusSummary() map[string]any {
	mode, workMode, effWorkMode := gateway.ModeMain, config.WorkModeAuto, config.WorkModeAudit
	hasSubs, mainRouterIP, sideRouterIP, sideFailover, ipv6Mode := false, "", "", true, config.GatewayIPv6Off
	if cfg, err := s.loadConfigSnapshot(); err == nil && cfg != nil {
		mode = cfg.Gateway.EffectiveMode()
		workMode, effWorkMode, hasSubs = cfg.ConfiguredWorkMode(), cfg.EffectiveWorkMode(), cfg.HasRealSubs()
		mainRouterIP = strings.TrimSpace(cfg.Gateway.MainRouterIP)
		if mode == gateway.ModeMain {
			sideRouterIP = strings.TrimSpace(cfg.Gateway.SideRouterIP)
			sideFailover = cfg.Gateway.IsSideRouterFailoverEnabled()
		}
		ipv6Mode = cfg.Gateway.EffectiveIPv6Mode()
	}
	return map[string]any{
		"supported": runtime.GOOS == "linux", "mode": mode, "workMode": workMode, "effectiveWorkMode": effWorkMode,
		"hasSubs": hasSubs, "mainRouterIP": mainRouterIP, "sideRouterIP": sideRouterIP,
		"sideRouterFailover": sideFailover, "ipv6Mode": ipv6Mode,
	}
}

func (s *Server) gatewayStateFields(ctx context.Context, cfg *config.Config, gw config.GatewayConfig, topo gateway.TopologyInfo, ipv6Status gateway.IPv6StatusInfo) map[string]any {
	sideIP := ""
	if gw.EffectiveMode() == gateway.ModeMain {
		sideIP = strings.TrimSpace(gw.SideRouterIP)
	}
	return map[string]any{
		"mode": gw.EffectiveMode(), "workMode": cfg.ConfiguredWorkMode(), "effectiveWorkMode": cfg.EffectiveWorkMode(),
		"hasSubs": cfg.HasRealSubs(), "mainRouterIP": strings.TrimSpace(gw.MainRouterIP), "sideRouterIP": sideIP,
		"sideRouterFailover": gw.IsSideRouterFailoverEnabled(), "sideRouterStatus": s.probeSideRouterStatus(ctx, gw),
		"lanIface": strings.TrimSpace(gw.LANIface), "ipv6Mode": gw.EffectiveIPv6Mode(), "ipv6Status": ipv6Status,
		"flowOffloadStatus": s.probeGatewayFlowOffloadStatus(ctx), "topology": topo,
	}
}

func (s *Server) handleGatewayGet(r *http.Request) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.readConfigOrEmpty()
	topo := s.probeGatewayTopology()
	out := s.gatewayStateFields(r.Context(), cfg, cfg.Gateway, topo, s.probeGatewayIPv6Status(r.Context(), cfg.Gateway, topo))
	out["supported"] = runtime.GOOS == "linux" || s.opts.GatewayProberForTest != nil
	return out, nil
}

type gatewayPutReq struct {
	Mode               string  `json:"mode"`
	WorkMode           *string `json:"workMode,omitempty"`
	MainRouterIP       string  `json:"mainRouterIP"`
	SideRouterIP       *string `json:"sideRouterIP,omitempty"`
	SideRouterFailover *bool   `json:"sideRouterFailover,omitempty"`
	LANIface           string  `json:"lanIface,omitempty"`
	IPv6Mode           *string `json:"ipv6Mode,omitempty"`
	SafeCommit         bool    `json:"safeCommit,omitempty"`
	SafeCommitTTLSec   int     `json:"safeCommitTtlSec,omitempty"`
}

func (s *Server) handleGatewayPut(r *http.Request, body gatewayPutReq) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfgPath := configPathFor(s)
	origCfgBytes, origReadErr := os.ReadFile(cfgPath)
	cfg := s.loadMutableConfig()
	prevIPv6Mode, prevWorkMode := cfg.Gateway.EffectiveIPv6Mode(), cfg.EffectiveWorkMode()
	topo := s.probeGatewayTopology()
	rawMode := cmp.Or(strings.ToLower(strings.TrimSpace(body.Mode)), cfg.Gateway.EffectiveMode())

	desiredWorkMode, workModeRequested := cfg.ConfiguredWorkMode(), false
	if body.WorkMode != nil {
		normWM, valid := config.NormalizeWorkMode(*body.WorkMode)
		if !valid {
			return nil, httpx.BadRequest("无效的工作模式参数（仅支持 auto / audit / proxy / delegated）")
		}
		if normWM == config.WorkModeDelegated && rawMode == gateway.ModeSide {
			return nil, httpx.BadRequest("旁路由自身不能设为「旁路由托管」模式，请选择代理模式或审计模式")
		}
		if normWM == config.WorkModeProxy && !cfg.HasRealSubs() {
			return nil, httpx.BadRequest("切换到「代理模式」需要先添加至少一条订阅链接；无需订阅请选择「审计模式」")
		}
		desiredWorkMode, workModeRequested = normWM, true
	}

	nextSideIP := strings.TrimSpace(cfg.Gateway.SideRouterIP)
	if body.SideRouterIP != nil {
		var err error
		if nextSideIP, err = gateway.ValidateSideRouterIP(*body.SideRouterIP, topo.LANIP); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
	}

	desiredIPv6 := prevIPv6Mode
	if body.IPv6Mode != nil {
		normV6, valid := config.NormalizeGatewayIPv6Mode(*body.IPv6Mode)
		if !valid {
			return nil, httpx.BadRequest("无效的 ipv6Mode 参数（仅支持 off / cn_only / full）")
		}
		desiredIPv6 = normV6
	} else if rawMode == gateway.ModeSide {
		desiredIPv6 = config.GatewayIPv6Off
	}
	if rawMode == gateway.ModeSide && desiredIPv6 != config.GatewayIPv6Off {
		return nil, httpx.BadRequest("旁路由模式下不支持开启 IPv6 透明代理（主路由会广播 IPv6 网关并绕过旁路由，请先将 IPv6 模式设为关闭或切回主路由模式）")
	}

	prevSideIP := strings.TrimSpace(cfg.Gateway.SideRouterIP)
	nextGw := config.GatewayConfig{
		Mode: rawMode, WorkMode: desiredWorkMode, MainRouterIP: strings.TrimSpace(body.MainRouterIP),
		SideRouterIP: nextSideIP, SideRouterFailover: cfg.Gateway.SideRouterFailover,
		SingBoxEnabled: cfg.Gateway.SingBoxEnabled, ModemIP: cfg.Gateway.ModemIP,
		LANIface: strings.TrimSpace(body.LANIface), IPv6Mode: desiredIPv6,
	}
	if body.SideRouterFailover != nil {
		nextGw.SetSideRouterFailover(*body.SideRouterFailover)
	}
	if _, err := gateway.ResolveAndValidate(nextGw, topo); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if body.SafeCommit {
		if _, err := s.armSafeCommit(r.Context(), body.SafeCommitTTLSec, "网关模式/工作模式变更"); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
	}
	if nextGw.EffectiveMode() == gateway.ModeMain {
		nextGw.Mode, nextGw.MainRouterIP, nextGw.LANIface = gateway.ModeMain, "", ""
		if nextGw.SideRouterIP != "" || (workModeRequested && desiredWorkMode == config.WorkModeDelegated) {
			nextGw.WorkMode = config.WorkModeDelegated
		} else {
			nextGw.WorkMode = ""
		}
	} else {
		nextGw.SideRouterIP, nextGw.SideRouterFailover, nextGw.WorkMode = "", nil, ""
	}
	if workModeRequested && (desiredWorkMode == config.WorkModeAudit || desiredWorkMode == config.WorkModeProxy) {
		nextGw.SetSingBoxEnabled(true)
	}
	if nextGw.EffectiveIPv6Mode() == config.GatewayIPv6Off {
		nextGw.IPv6Mode = config.GatewayIPv6Off
	}
	cfg.Gateway = nextGw

	if err := backupConfig(cfgPath); err != nil {
		return nil, httpx.Internal("备份配置失败: " + err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存 singctl.yaml 失败: " + err.Error())
	}
	s.invalidateIOSCache()
	_ = s.newAdGuardManager(cfg).SyncGatewayMode(topo.LANIP)

	ipv6Changed := prevIPv6Mode != nextGw.EffectiveIPv6Mode()
	var ipv6Actions []string
	var ipv6Status gateway.IPv6StatusInfo
	appliedLive := false
	isRealHost := runtime.GOOS == "linux" && s.opts.GatewayProberForTest == nil

	if isRealHost && daemon.IsSingBoxRunning() {
		var gwErr error
		if nextGw.IsSideRouter() {
			gwErr = gateway.NewController().Apply(r.Context(), nextGw)
		} else {
			gwErr = gateway.NewController().Teardown(r.Context())
		}
		if gwErr != nil {
			return nil, httpx.Internal("配置已保存，但热应用网关规则失败: " + gwErr.Error())
		}
		appliedLive = true
	}
	if isRealHost && (ipv6Changed || nextGw.EffectiveIPv6Mode() != config.GatewayIPv6Off) {
		if v6Res, v6Err := gateway.NewController().SyncIPv6Host(r.Context(), nextGw); v6Err != nil {
			s.rollbackSavedConfigFile(cfgPath, origCfgBytes, origReadErr)
			return nil, httpx.Internal("自动配置宿主 IPv6 失败（已回滚）: " + v6Err.Error())
		} else if v6Res != nil {
			ipv6Actions, ipv6Status = v6Res.Actions, v6Res.Status
		}
	} else {
		ipv6Status = s.probeGatewayIPv6Status(r.Context(), nextGw, topo)
	}

	newEffectiveWorkMode := cfg.EffectiveWorkMode()
	needsWorkTransition := newEffectiveWorkMode != prevWorkMode || (cfg.NeedsSingBox() && !s.isSingBoxRunning()) || (!cfg.NeedsSingBox() && s.isSingBoxRunning())
	willApplyWorkMode := (workModeRequested && needsWorkTransition) || newEffectiveWorkMode != prevWorkMode || (!cfg.NeedsSingBox() && s.isSingBoxRunning())
	if !willApplyWorkMode && cfg.NeedsSingBox() {
		sbPath := s.sbConfigPath()
		if rawSBBytes, sbErr := os.ReadFile(sbPath); sbErr == nil && strings.TrimSpace(string(rawSBBytes)) != "" && (ipv6Changed || nextGw.EffectiveIPv6Mode() != config.GatewayIPv6Off || body.IPv6Mode != nil) {
			updatedJSON, convErr := singbox.ApplyIPv6ModeToConfigJSON(string(rawSBBytes), nextGw.EffectiveIPv6Mode())
			if convErr != nil {
				s.rollbackSavedConfigFile(cfgPath, origCfgBytes, origReadErr)
				return nil, httpx.Internal("编译 sing-box IPv6 规则失败: " + convErr.Error())
			}
			if liveErr := singbox.ApplyLiveSingBoxConfig(r.Context(), sbPath, s.sbWorkConfigPath(), updatedJSON, "ipv6"); liveErr != nil {
				s.rollbackSavedConfigFile(cfgPath, origCfgBytes, origReadErr)
				return nil, httpx.BadRequest("sing-box 配置校验或热重载失败: " + liveErr.Error())
			}
			if daemon.IsSingBoxRunning() {
				appliedLive = true
			}
		}
	}
	if ipv6Changed || body.IPv6Mode != nil {
		if active := s.newDNSRegistry(cfg).ActiveEngine(); active != nil && active.ID() == constant.DNSEngineSmartDNS && active.IsInstalled() {
			if syncErr := active.SyncCommonConfig(r.Context()); syncErr != nil {
				logger.Warn("[Gateway] 同步 SmartDNS AAAA 策略失败: %v", syncErr)
			}
		}
	}
	workModeMsg := ""
	if willApplyWorkMode {
		liveOK, wmMsg, wmErr := s.applyWorkModeLive(r.Context(), cfg, prevWorkMode, newEffectiveWorkMode)
		if wmErr != nil {
			s.rollbackSavedConfigFile(cfgPath, origCfgBytes, origReadErr)
			return nil, httpx.Internal("切换工作模式失败（已回滚）: " + wmErr.Error())
		}
		if liveOK {
			appliedLive = true
		}
		workModeMsg = wmMsg
		_ = daemon.NotifyReload()
	}

	if isRealHost {
		syncGatewayHostSideRoutes(r.Context(), nextGw, newEffectiveWorkMode, prevSideIP)
	}
	msg := formatGatewayPutMessage(nextGw, workModeMsg, body.IPv6Mode != nil || ipv6Changed, appliedLive)
	out := s.gatewayStateFields(r.Context(), cfg, nextGw, topo, ipv6Status)
	out["ok"], out["appliedLive"], out["message"], out["ipv6Actions"] = true, appliedLive, msg, ipv6Actions
	return out, nil
}

func syncGatewayHostSideRoutes(ctx context.Context, nextGw config.GatewayConfig, newEffectiveWorkMode, prevSideIP string) {
	if nextGw.EffectiveMode() == gateway.ModeMain && nextGw.SideRouterIP != "" {
		if dnsRules := vlan.ReadDNSBypassRules(constant.VLANDNSBypassFile); len(dnsRules) > 0 {
			_ = vlan.SyncRuntimeDNSBypass(ctx, constant.VLANDNSBypassFile, dnsRules)
		}
		sideSpec := vlan.ReadSideRouteSpec(constant.VLANSideRoutesFile)
		if newEffectiveWorkMode == config.WorkModeDelegated || len(sideSpec.CIDRs) > 0 || nextGw.SideRouterIP != prevSideIP {
			sideSpec.SideRouterIP = nextGw.SideRouterIP
			_ = vlan.SyncRuntimeSideRoutes(ctx, constant.VLANSideRoutesFile, sideSpec)
		}
	} else if nextGw.IsSideRouter() || nextGw.SideRouterIP == "" {
		if prevSpec := vlan.ReadSideRouteSpec(constant.VLANSideRoutesFile); prevSpec.SideRouterIP != "" || len(prevSpec.CIDRs) > 0 {
			_ = vlan.SyncRuntimeSideRoutes(ctx, constant.VLANSideRoutesFile, vlan.VLANSideRouteSpec{})
		}
	}
}

func formatGatewayPutMessage(nextGw config.GatewayConfig, workModeMsg string, ipv6Updated, appliedLive bool) string {
	switch {
	case workModeMsg != "":
		return workModeMsg
	case ipv6Updated:
		switch nextGw.EffectiveIPv6Mode() {
		case config.GatewayIPv6CNOnly:
			return "已启用 IPv6 智能双栈分流（国内原生 IPv6 + 海外纯 IPv4 零泄漏）并自动完成宿主配置"
		case config.GatewayIPv6Full:
			return "已启用 IPv6 全量双栈并自动完成宿主配置"
		default:
			if nextGw.IsSideRouter() {
				return "已切换为旁路由模式并关闭 IPv6"
			}
			return "已关闭 IPv6 分流并恢复纯 IPv4 模式"
		}
	case nextGw.IsSideRouter() && appliedLive:
		return "已切换为旁路由模式并即时热生效"
	case nextGw.IsSideRouter():
		return "已保存为旁路由模式，启动 sing-box 时自动生效"
	case appliedLive:
		return "已切回主路由模式并移除旁路由附加规则"
	default:
		return "已保存为主路由模式 (main)"
	}
}

func (s *Server) applyWorkModeLive(ctx context.Context, cfg *config.Config, _, targetMode string) (bool, string, error) {
	if s.opts.WorkModeApplyForTest != nil {
		return s.opts.WorkModeApplyForTest(ctx, cfg, targetMode)
	}
	if runtime.GOOS != "linux" {
		return false, "已保存工作模式（非 Linux 宿主机仅更新配置）", nil
	}
	switch targetMode {
	case config.WorkModeDelegated:
		if daemon.IsSingBoxRunning() {
			if err := singbox.New(cfg).Stop(); err != nil {
				return false, "", fmt.Errorf("停止本机 sing-box 内核失败: %w", err)
			}
		}
		gateway.CleanupLocalTProxyTables(ctx, nil)
		return true, "已切换为「旁路由托管（纯网关直通）」模式：本机 sing-box 与全局透明劫持已停用，分流交由旁路由处理", nil
	case config.WorkModeAudit, config.WorkModeProxy:
		sb := singbox.New(cfg)
		if err := sb.GenerateConfig(); err != nil {
			return false, "", fmt.Errorf("生成配置失败: %w", err)
		}
		if daemon.IsSingBoxRunning() {
			_ = sb.Stop()
		}
		_, _ = localdns.RestoreLegacyOpenWrtDnsmasqBridge(ctx, cfg.DNS.GetDNSPort(), localdns.DnsmasqBridgeDeps{})
		if err := sb.Start(); err != nil {
			return false, "", fmt.Errorf("启动内核失败: %w", err)
		}
		if targetMode == config.WorkModeAudit {
			return true, "已切换为「审计模式」（无需订阅，实时行为审计、PCDN 拦截与强劫持防绕过 DNS 已激活）", nil
		}
		return true, "已切换为「代理模式」（透明代理智能分流、完整审计与强劫持防绕过 DNS 已生效）", nil
	default:
		return false, "已保存工作模式", nil
	}
}

func (s *Server) probeGatewayFlowOffloadStatus(ctx context.Context) gateway.FlowOffloadStatus {
	if s.opts.FlowOffloadProberForTest != nil {
		return s.opts.FlowOffloadProberForTest(ctx)
	}
	if runtime.GOOS != "linux" {
		return gateway.FlowOffloadStatus{Supported: false}
	}
	return gateway.ProbeFlowOffloadStatus(ctx, gateway.FlowOffloadDeps{})
}

func (s *Server) applyGatewayFlowOffload(ctx context.Context, cfg *config.Config, enable bool) (gateway.FlowOffloadApplyResult, error) {
	if s.opts.FlowOffloadApplyForTest != nil {
		return s.opts.FlowOffloadApplyForTest(ctx, enable)
	}
	res, err := gateway.ApplyFlowOffload(ctx, enable, gateway.FlowOffloadDeps{})
	if err != nil {
		return gateway.FlowOffloadApplyResult{}, err
	}
	if runtime.GOOS == "linux" && cfg != nil {
		syncGatewayHostSideRoutes(ctx, cfg.Gateway, cfg.EffectiveWorkMode(), "")
		if cfg.Gateway.IsSideRouter() && daemon.IsSingBoxRunning() {
			_ = gateway.NewController().Apply(ctx, cfg.Gateway)
		}
	}
	return res, nil
}

func (s *Server) handleGatewayFlowOffloadPut(r *http.Request, body struct {
	Enabled          *bool `json:"enabled"`
	SafeCommit       bool  `json:"safeCommit,omitempty"`
	SafeCommitTtlSec int   `json:"safeCommitTtlSec,omitempty"`
}) (any, error) {
	if body.Enabled == nil {
		return nil, httpx.BadRequest("缺少必需参数 enabled (true/false)")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if body.SafeCommit {
		if _, err := s.armSafeCommit(r.Context(), body.SafeCommitTtlSec, "软硬件流量卸载切换"); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
	}
	res, err := s.applyGatewayFlowOffload(r.Context(), s.readConfigOrEmpty(), *body.Enabled)
	if err != nil {
		return nil, httpx.Internal("切换流量卸载失败: " + err.Error())
	}
	return map[string]any{
		"ok": true, "enabled": res.Enabled, "appliedLive": res.AppliedLive, "rebootRequired": res.RebootRequired,
		"restoredBackup": res.RestoredBackup, "actions": res.Actions, "message": res.Message, "flowOffloadStatus": res.Status,
	}, nil
}

type modemStatusHTTPResponse struct {
	gateway.ModemStatus
	Console     gateway.ModemProxyStatus        `json:"console"`
	Credentials gateway.ModemCredentialsSummary `json:"credentials"`
}

func (s *Server) modemDeps() gateway.ModemDeps {
	if s.opts.ModemDepsForTest != nil {
		return *s.opts.ModemDepsForTest
	}
	return gateway.ModemDeps{}
}

func (s *Server) modemVaultPath() string { return gateway.ModemVaultPath(configPathFor(s)) }

func (s *Server) buildModemStatusResponse(st gateway.ModemStatus) modemStatusHTTPResponse {
	return modemStatusHTTPResponse{
		ModemStatus: st, Console: s.modemProxy.Status(), Credentials: gateway.LoadModemCredentialsSummary(s.modemVaultPath()),
	}
}

func (s *Server) handleModemStatusGet(r *http.Request) (any, error) {
	return s.buildModemStatusResponse(gateway.ProbeModemStatus(r.Context(), s.readConfigOrEmpty().Gateway, s.probeGatewayTopology(), s.modemDeps())), nil
}

func (s *Server) handleModemConfigPut(r *http.Request, body struct {
	ModemIP string `json:"modemIP"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfgPath, cfg, topo := configPathFor(s), s.loadMutableConfig(), s.probeGatewayTopology()
	validIP, err := gateway.ValidateModemIP(body.ModemIP, topo.LANIP, cfg.Gateway.MainRouterIP, cfg.Gateway.SideRouterIP)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	cfg.Gateway.ModemIP = validIP
	if err := backupConfig(cfgPath); err != nil {
		return nil, httpx.Internal("备份配置失败: " + err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存配置失败: " + err.Error())
	}
	msg := "已恢复自动探测上游光猫地址"
	if validIP != "" {
		msg = "已保存上游光猫地址 " + validIP
	}
	return map[string]any{
		"ok": true, "message": msg, "status": s.buildModemStatusResponse(gateway.ProbeModemStatus(r.Context(), cfg.Gateway, topo, s.modemDeps())),
	}, nil
}

func (s *Server) handleModemBridgePut(r *http.Request, body struct {
	Enabled *bool  `json:"enabled"`
	ModemIP string `json:"modemIP"`
}) (any, error) {
	if body.Enabled == nil {
		return nil, httpx.BadRequest("缺少必需参数 enabled (true/false)")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg, topo, deps := s.loadMutableConfig(), s.probeGatewayTopology(), s.modemDeps()
	targetIP := strings.TrimSpace(body.ModemIP)
	if *body.Enabled {
		if targetIP == "" {
			probe := gateway.ProbeModemStatus(r.Context(), cfg.Gateway, topo, deps)
			targetIP = cmp.Or(strings.TrimSpace(cfg.Gateway.ModemIP), probe.EffectiveModemIP, "192.168.1.1")
		}
		var vErr error
		if targetIP, vErr = gateway.ValidateModemIP(targetIP, topo.LANIP, cfg.Gateway.MainRouterIP, cfg.Gateway.SideRouterIP); vErr != nil {
			return nil, httpx.BadRequest(vErr.Error())
		}
	}
	msg, err := gateway.ApplyModemBridgeHelper(r.Context(), *body.Enabled, targetIP, topo, deps)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if *body.Enabled && strings.TrimSpace(body.ModemIP) != "" && cfg.Gateway.ModemIP != targetIP {
		cfg.Gateway.ModemIP = targetIP
		if backupConfig(configPathFor(s)) == nil {
			_ = s.saveConfig(cfg)
		}
	}
	return map[string]any{
		"ok": true, "message": msg, "status": s.buildModemStatusResponse(gateway.ProbeModemStatus(r.Context(), cfg.Gateway, topo, deps)),
	}, nil
}

func (s *Server) handleModemConsoleOpenPost(r *http.Request, body struct {
	Scheme string `json:"scheme"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
}) (any, error) {
	cfg, topo := s.readConfigOrEmpty(), s.probeGatewayTopology()
	targetIP, scheme, port := strings.TrimSpace(body.IP), strings.TrimSpace(body.Scheme), body.Port
	if targetIP == "" || port == 0 {
		st := gateway.ProbeModemStatus(r.Context(), cfg.Gateway, topo, s.modemDeps())
		targetIP, scheme = cmp.Or(targetIP, st.EffectiveModemIP), cmp.Or(scheme, st.Scheme, "http")
		if port == 0 {
			port = st.Port
		}
	}
	if targetIP == "" {
		return nil, httpx.BadRequest("未探测到可用的上游光猫地址，请先手动填写光猫 IP")
	}
	consolePort := gateway.DefaultModemConsolePort
	if s.opts.ModemConsolePort != nil {
		consolePort = *s.opts.ModemConsolePort
	}
	sess, err := s.modemProxy.Open(gateway.ModemProxyTarget{Scheme: scheme, IP: targetIP, Port: port}, consolePort)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	return map[string]any{"ok": true, "session": sess, "console": s.modemProxy.Status()}, nil
}

func (s *Server) handleModemConsoleClosePost(_ *http.Request) (any, error) {
	_ = s.modemProxy.Close()
	return map[string]any{"ok": true, "running": false, "console": s.modemProxy.Status()}, nil
}

func (s *Server) handleModemCredentialsPut(_ *http.Request, body struct {
	Slot, Username, Password string
	Clear                    bool
}) (any, error) {
	s.modemVaultMu.Lock()
	summary, err := gateway.SaveModemCredentialSlot(s.modemVaultPath(), body.Slot, body.Username, body.Password, body.Clear, time.Now())
	s.modemVaultMu.Unlock()
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	msg := "已安全保存光猫凭据 (0600 加密落盘)"
	if body.Clear {
		msg = "已清空该槽位保存的光猫凭据"
	}
	return map[string]any{"ok": true, "message": msg, "credentials": summary}, nil
}

func (s *Server) handleModemCredentialsUsePost(_ *http.Request, body struct {
	Slot string `json:"slot"`
}) (any, error) {
	slot := strings.ToLower(strings.TrimSpace(body.Slot))
	if slot != gateway.ModemCredentialSlotSuper && slot != gateway.ModemCredentialSlotUser {
		return nil, httpx.BadRequest("不支持的光猫凭据槽位（仅允许 super 或 user）")
	}
	s.modemVaultMu.Lock()
	user, pass, err := gateway.ReadModemCredentialSecret(s.modemVaultPath(), slot)
	s.modemVaultMu.Unlock()
	if err != nil {
		return nil, httpx.NotFound(err.Error())
	}
	return map[string]any{"ok": true, "slot": slot, "username": user, "password": pass}, nil
}
