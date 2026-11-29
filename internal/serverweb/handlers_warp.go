// 文件职责：提供服务端 WARP 路由配置、单项目标秒切、活跃流查询与单机/全集群广播薄 HTTP 控制层（领域逻辑委托 deploy 与 fleet）。
package serverweb

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/telemetry"
)

type warpRuntime struct {
	actionMu sync.Mutex
	prober   *deploy.WarpProber
	watchdog *deploy.WarpWatchdog
	cluster  *fleet.WarpClusterCoordinator
}

func (s *Server) evictMismatchedForConfig(ctx context.Context, cfg *config.Config, wr config.WarpRoutingConfig) int {
	if s.telemetry == nil || cfg == nil {
		return 0
	}
	protected := deploy.CollectServerProtectedDomains(cfg)
	n, _ := s.telemetry.EvictMismatchedConnections(ctx, func(host, dstIP, ruleTag, currentOutbound string) bool {
		return deploy.ExpectedTargetOutbound(wr, host, dstIP, ruleTag, protected...) != currentOutbound
	})
	return n
}

func newWarpRuntime(s *Server) *warpRuntime {
	rt := &warpRuntime{
		prober:  deploy.NewWarpProber(),
		cluster: fleet.NewWarpClusterCoordinator(s.fleet),
	}
	rt.watchdog = deploy.NewWarpWatchdog(deploy.WarpWatchdogRuntime{
		ActionMu:          &rt.actionMu,
		SingBoxConfigPath: s.opts.SingBoxConfigPath,
		LoadConfig:        s.loadConfigBounded,
		LiveDepsForConfig: s.liveWarpDepsForConfig,
		EvictAllWarpConns: s.evictAllWarpConnections,
		EvictMismatchedConns: func(ctx context.Context, cfg *config.Config) {
			s.evictMismatchedForConfig(ctx, cfg, cfg.Server.WarpRouting)
		},
		OnAudit: func(action string) {
			if s.audit != nil {
				s.audit.Record("127.0.0.1", action)
			}
		},
		OnExitIPUpdated:       func(ip, loc string) { rt.prober.SetCachedExit(ip, loc, time.Now()) },
		OnWireproxyNormalized: func() { rt.prober.ClearCache() },
	})
	return rt
}

func (s *Server) ProbeWarpDaemon(forceRefresh bool) WarpDaemonStatus {
	st := s.warp.prober.Probe(forceRefresh)
	s.warp.watchdog.DecorateDaemonStatus(&st)
	return st
}

func (s *Server) RunWarpWatchdogTick(ctx context.Context) { s.warp.watchdog.RunTick(ctx) }

func (s *Server) buildWarpRoutingStatus(ctx context.Context, cfg *config.Config, forceRefresh bool) WarpRoutingStatusResponse {
	wr := config.WarpRoutingConfig{
		Mode: config.WarpModeSplit, WarpDomains: []string{}, WarpCIDRs: []string{}, DirectDomains: []string{}, DirectCIDRs: []string{},
	}
	if cfg != nil {
		if normalized, err := config.NormalizeWarpRouting(cfg.Server.WarpRouting); err == nil {
			wr = normalized
		} else {
			wr = cfg.Server.WarpRouting
		}
	}
	var dcCount, warpCount int
	if s.telemetry != nil {
		snap := s.telemetry.Collect(ctx)
		dcCount, warpCount = snap.Outbounds.DirectConnections, snap.Outbounds.WarpConnections
	}
	return WarpRoutingStatusResponse{
		Daemon: s.ProbeWarpDaemon(forceRefresh), Routing: wr, Presets: deploy.BuildPresetStateList(wr),
		DCConnCount: dcCount, WarpConnCount: warpCount,
	}
}

func (s *Server) buildClusterWarpStatus(ctx context.Context, cfg *config.Config, selectedNode string, forceRefresh bool) (WarpRoutingStatusResponse, error) {
	localResp := s.buildWarpRoutingStatus(ctx, cfg, forceRefresh && (selectedNode == "" || selectedNode == "local"))
	return s.warp.cluster.BuildClusterStatus(ctx, localResp, selectedNode, forceRefresh)
}

func (s *Server) handleGetWarpRouting(r *http.Request) (any, error) {
	forceRefresh := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	selectedNode := cmp.Or(strings.TrimSpace(r.URL.Query().Get("node")), "local")
	resp, err := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), selectedNode, forceRefresh)
	if err != nil {
		return nil, httpx.BadGateway(err.Error())
	}
	return resp, nil
}

func (s *Server) liveWarpDepsForConfig(cfg *config.Config) *deploy.LiveWarpApplyDeps {
	var deps deploy.LiveWarpApplyDeps
	if injected := s.snapshotDeps().WarpApplyDeps; injected != nil {
		deps = *injected
	}
	protected := slices.Clone(deps.ProtectedDomains)
	for _, dom := range deploy.CollectServerProtectedDomains(cfg) {
		if !slices.Contains(protected, dom) {
			protected = append(protected, dom)
		}
	}
	deps.ProtectedDomains = protected
	return &deps
}

func (s *Server) evictAllWarpConnections(ctx context.Context) int {
	if s.telemetry == nil {
		return 0
	}
	n, _ := s.telemetry.EvictMismatchedConnections(ctx, func(_, _, _, currentOutbound string) bool { return currentOutbound == "WARP" })
	return n
}

func (s *Server) applyWarpRoutingConfig(ctx context.Context, targetWR config.WarpRoutingConfig) (WarpRoutingStatusResponse, int, int, error) {
	normalized, err := config.NormalizeWarpRouting(targetWR)
	if err != nil {
		return WarpRoutingStatusResponse{}, http.StatusBadRequest, 0, err
	}
	s.warp.actionMu.Lock()
	defer s.warp.actionMu.Unlock()
	cfg, loadErr := s.loadMutableConfig()
	if loadErr != nil || cfg == nil {
		return WarpRoutingStatusResponse{}, http.StatusInternalServerError, 0, fmt.Errorf("加载配置文件失败: %w", loadErr)
	}
	sbCfgPath := cmp.Or(strings.TrimSpace(s.opts.SingBoxConfigPath), constant.SingBoxConfigFile)
	if _, applyErr := deploy.ApplyLiveWarpRouting(sbCfgPath, normalized, s.liveWarpDepsForConfig(cfg)); applyErr != nil {
		if errors.Is(applyErr, deploy.ErrWarpTunnelUnavailable) {
			return WarpRoutingStatusResponse{}, http.StatusConflict, 0, applyErr
		}
		if !errors.Is(applyErr, os.ErrNotExist) {
			return WarpRoutingStatusResponse{}, http.StatusInternalServerError, 0, applyErr
		}
	}
	cfg.Server.WarpRouting = normalized
	if saveErr := s.saveConfig(cfg); saveErr != nil {
		return WarpRoutingStatusResponse{}, http.StatusInternalServerError, 0, fmt.Errorf("持久化 singctl.yaml 失败: %w", saveErr)
	}
	s.warp.watchdog.ResetOnManualApply()
	evicted := s.evictMismatchedForConfig(ctx, cfg, normalized)
	return s.buildWarpRoutingStatus(ctx, cfg, false), http.StatusOK, evicted, nil
}

func (s *Server) lookupClusterNode(targetNode string) (fleet.Node, error) {
	fn, found := s.warp.cluster.FindEnabledNode(targetNode)
	if !found {
		return fleet.Node{}, httpx.NotFound("未找到集群子节点: " + targetNode)
	}
	return fn, nil
}

func warpNodeErr(fn fleet.Node, err error, extraConflict ...string) error {
	msg := fmt.Sprintf("[%s] %v", cmp.Or(fn.Name, fn.ID), err)
	if fleet.IsTunnelUnavailableErr(err) || (len(extraConflict) > 0 && strings.Contains(err.Error(), extraConflict[0])) {
		return httpx.Conflict(msg)
	}
	return httpx.Internal(msg)
}

func warpRoutingMutationPayload(msg string, evicted int, st WarpRoutingStatusResponse, extra map[string]any) map[string]any {
	out := map[string]any{
		"message": msg, "evictedConnections": evicted, "selectedNode": st.SelectedNode,
		"nodes": st.Nodes, "daemon": st.Daemon, "routing": st.Routing, "presets": st.Presets,
		"dcConnCount": st.DCConnCount, "warpConnCount": st.WarpConnCount,
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func (s *Server) handleUpdateWarpRouting(r *http.Request, body struct {
	config.WarpRoutingConfig
	Node        string `json:"node"`
	ViewNode    string `json:"viewNode"`
	SyncCluster bool   `json:"syncCluster"`
}) (any, error) {
	targetNode := cmp.Or(strings.TrimSpace(body.Node), "local")
	viewNode := cmp.Or(strings.TrimSpace(body.ViewNode), targetNode)
	if targetNode == "all" || body.SyncCluster {
		normalized, err := config.NormalizeWarpRouting(body.WarpRoutingConfig)
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		evicted, results, msg, conflict, applyErr := s.warp.cluster.BroadcastRouting(r.Context(), normalized, func(ctx context.Context) (int, error) {
			_, _, ev, lErr := s.applyWarpRoutingConfig(ctx, normalized)
			return ev, lErr
		})
		if applyErr != nil {
			if conflict {
				return nil, httpx.Conflict(applyErr.Error())
			}
			return nil, httpx.Internal(applyErr.Error())
		}
		st, _ := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), viewNode, false)
		s.recordAudit(r, fmt.Sprintf("全集群同步更新 WARP 智能分流策略 [模式:%s, 节点数:%d, 踢流:%d]", normalized.Mode, len(results), evicted))
		return warpRoutingMutationPayload(msg, evicted, st, map[string]any{"results": results}), nil
	}
	if targetNode != "local" {
		fn, err := s.lookupClusterNode(targetNode)
		if err != nil {
			return nil, err
		}
		normalized, err := config.NormalizeWarpRouting(body.WarpRoutingConfig)
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		res, applyErr := s.warp.cluster.ApplyRemoteNode(r.Context(), fn, normalized)
		if applyErr != nil {
			return nil, warpNodeErr(fn, applyErr)
		}
		st, _ := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), viewNode, false)
		s.recordAudit(r, fmt.Sprintf("更新子节点 [%s] WARP 分流策略 [模式:%s, 踢流:%d]", cmp.Or(fn.Name, fn.ID), res.Status.Routing.Mode, res.EvictedConnections))
		return warpRoutingMutationPayload(fmt.Sprintf("[%s] %s", cmp.Or(fn.Name, fn.ID), res.Message), res.EvictedConnections, st, nil), nil
	}
	st, httpCode, evicted, err := s.applyWarpRoutingConfig(r.Context(), body.WarpRoutingConfig)
	if err != nil {
		return nil, httpx.NewStatusError(httpCode, err.Error(), err)
	}
	if clusterResp, cErr := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), "local", false); cErr == nil {
		st = clusterResp
	}
	enabledCount := 0
	for _, p := range st.Presets {
		if p.Enabled {
			enabledCount++
		}
	}
	s.recordAudit(r, fmt.Sprintf("更新 WARP 智能分流策略 [模式:%s, 启用预设:%d, 自定义WARP:%d, 白名单:%d, 踢流:%d]",
		st.Routing.Mode, enabledCount, len(st.Routing.WarpDomains)+len(st.Routing.WarpCIDRs), len(st.Routing.DirectDomains)+len(st.Routing.DirectCIDRs), evicted))
	msg := "WARP 分流策略已安全通过校验并零断流热更新"
	if evicted > 0 {
		msg = fmt.Sprintf("已热更新分流路由并平滑切换 %d 条存量连接", evicted)
	}
	return warpRoutingMutationPayload(msg, evicted, st, nil), nil
}

func (s *Server) handleQuickSwitchWarp(r *http.Request, body struct {
	Target      string `json:"target"`
	Outbound    string `json:"outbound"`
	Node        string `json:"node"`
	ViewNode    string `json:"viewNode"`
	SyncCluster bool   `json:"syncCluster"`
}) (any, error) {
	if strings.TrimSpace(body.Target) == "" {
		return nil, httpx.BadRequest("请提供要切换的目标域名或 IP/CIDR")
	}
	targetNode := cmp.Or(strings.TrimSpace(body.Node), "local")
	viewNode := cmp.Or(strings.TrimSpace(body.ViewNode), targetNode)
	if targetNode == "all" || body.SyncCluster {
		cleanTarget, targetOut, matchedPreset, totalEvicted, items, summaryMsg, conflict, badReqErr := s.warp.cluster.BroadcastQuickSwitch(
			r.Context(), body.Target, body.Outbound,
			func(ctx context.Context) (int, bool, string, error) {
				cfg, err := s.loadConfigSnapshot()
				if err != nil || cfg == nil {
					return 0, false, "", errors.New("加载配置失败")
				}
				nextWR, _, _, _, qErr := deploy.ComputeQuickSwitchRouting(cfg.Server.WarpRouting, body.Target, body.Outbound)
				if qErr != nil {
					if errors.Is(qErr, deploy.ErrWarpQuickSwitchInBypass) {
						return 0, true, "当前处于紧急旁路，已跳过", nil
					}
					return 0, false, "", qErr
				}
				_, _, evicted, aErr := s.applyWarpRoutingConfig(ctx, nextWR)
				return evicted, false, "", aErr
			},
		)
		if badReqErr != nil {
			return nil, httpx.BadRequest(badReqErr.Error())
		}
		if conflict {
			firstMsg := "无可用节点"
			if len(items) > 0 {
				firstMsg = items[0].Message
			}
			return nil, httpx.Conflict("集群内暂无可执行快切的就绪节点：" + firstMsg)
		}
		st, _ := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), viewNode, false)
		s.recordAudit(r, fmt.Sprintf("全集群秒切目标 [%s] -> %s (节点数:%d, 踢断旧流:%d)", cleanTarget, targetOut, len(items), totalEvicted))
		return warpRoutingMutationPayload(summaryMsg, totalEvicted, st, map[string]any{
			"target": cleanTarget, "outbound": targetOut, "matchedPreset": matchedPreset, "results": items,
		}), nil
	}
	if targetNode != "local" {
		fn, err := s.lookupClusterNode(targetNode)
		if err != nil {
			return nil, err
		}
		res, err := s.warp.cluster.QuickSwitchRemoteNode(r.Context(), fn, body.Target, body.Outbound)
		if err != nil {
			return nil, warpNodeErr(fn, err, "紧急全直出旁路")
		}
		st, _ := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), viewNode, false)
		s.recordAudit(r, fmt.Sprintf("子节点 [%s] 一键秒切目标 [%s] -> %s (踢断旧流:%d)", cmp.Or(fn.Name, fn.ID), res.Target, res.Outbound, res.EvictedConnections))
		return warpRoutingMutationPayload(fmt.Sprintf("[%s] %s", cmp.Or(fn.Name, fn.ID), res.Message), res.EvictedConnections, st, map[string]any{
			"target": res.Target, "outbound": res.Outbound, "matchedPreset": res.MatchedPreset,
		}), nil
	}
	cfg, err := s.loadConfigSnapshot()
	if err != nil || cfg == nil {
		return nil, httpx.Internal("加载配置文件失败")
	}
	nextWR, cleanTarget, targetOut, matchedPresetName, qErr := deploy.ComputeQuickSwitchRouting(cfg.Server.WarpRouting, body.Target, body.Outbound)
	if qErr != nil {
		if errors.Is(qErr, deploy.ErrWarpQuickSwitchInBypass) {
			return nil, httpx.Conflict(qErr.Error())
		}
		return nil, httpx.BadRequest(qErr.Error())
	}
	st, httpCode, evicted, applyErr := s.applyWarpRoutingConfig(r.Context(), nextWR)
	if applyErr != nil {
		return nil, httpx.NewStatusError(httpCode, applyErr.Error(), applyErr)
	}
	if clusterResp, cErr := s.buildClusterWarpStatus(r.Context(), s.readConfigOrNil(), "local", false); cErr == nil {
		st.SelectedNode, st.Nodes = clusterResp.SelectedNode, clusterResp.Nodes
	}
	actionLabel := "切换至 WARP 出口"
	if targetOut == "DC" {
		actionLabel = "切回原生直出 (DC)"
	}
	s.recordAudit(r, fmt.Sprintf("一键秒切目标 [%s] -> %s (踢断旧流:%d)", cleanTarget, targetOut, evicted))
	msg := fmt.Sprintf("已将 %s %s", cleanTarget, actionLabel)
	if matchedPresetName != "" {
		msg = fmt.Sprintf("已联动预设「%s」将 %s %s", matchedPresetName, cleanTarget, actionLabel)
	}
	if evicted > 0 {
		msg += fmt.Sprintf("，并立即切换 %d 条活跃连接", evicted)
	}
	return warpRoutingMutationPayload(msg, evicted, st, map[string]any{
		"target": cleanTarget, "outbound": targetOut, "matchedPreset": matchedPresetName,
	}), nil
}

func (s *Server) handleGetWarpConnections(r *http.Request) (any, error) {
	q, outbound := r.URL.Query().Get("q"), r.URL.Query().Get("outbound")
	targetNode := cmp.Or(strings.TrimSpace(r.URL.Query().Get("node")), "local")
	if targetNode == "all" {
		return map[string]any{
			"enabled": true, "destinations": []telemetry.ActiveDestinationGroup{}, "total": 0,
			"message": "请选择具体节点胶囊透视该主机的实时出站连接",
		}, nil
	}
	if targetNode != "local" {
		fn, err := s.lookupClusterNode(targetNode)
		if err != nil {
			return nil, err
		}
		return s.warp.cluster.FetchRemoteConnections(r.Context(), fn, q, outbound), nil
	}
	if s.telemetry == nil {
		return map[string]any{
			"enabled": false, "destinations": []telemetry.ActiveDestinationGroup{}, "total": 0, "message": "遥测采集器未初始化",
		}, nil
	}
	items, err := s.telemetry.GetActiveDestinations(r.Context(), q, outbound)
	if err != nil {
		return map[string]any{
			"enabled": false, "destinations": []telemetry.ActiveDestinationGroup{}, "total": 0, "message": err.Error(),
		}, nil
	}
	return map[string]any{"enabled": true, "destinations": items, "total": len(items)}, nil
}

func (s *Server) rotateLocalWarpIdentity(ctx context.Context, fallbackLiveFetch bool) (prevIP, newIP, newLoc string, restored bool, evicted int, err error) {
	prevIP = strings.TrimSpace(s.warp.prober.CachedExitIP())
	if prevIP == "" && fallbackLiveFetch {
		if ip, _, _, fetched := deploy.FetchWarpExitInfo(1200 * time.Millisecond); fetched && ip != "" {
			prevIP = strings.TrimSpace(ip)
		}
	}
	rotateFn := s.snapshotDeps().WarpRotateIdentity
	if rotateFn == nil {
		rotateFn = deploy.RotateWarpIdentityFrom
	}
	newIP, newLoc, err = rotateFn(prevIP)
	if err != nil {
		return prevIP, "", "", false, 0, err
	}
	s.warp.prober.SetCachedExit(newIP, newLoc, time.Now())
	restored = s.warp.watchdog.RestoreSavedRoutingIfDegraded(s.readConfigOrNil())
	if !restored && fallbackLiveFetch {
		s.warp.watchdog.ClearHealBadgeIfHealthy()
	}
	evicted = s.evictAllWarpConnections(ctx)
	s.invalidateStatusCaches()
	return prevIP, newIP, newLoc, restored, evicted, nil
}

func (s *Server) runLocalWarpActionForCluster(ctx context.Context, action string) error {
	switch action {
	case "rekey":
		s.warp.actionMu.Lock()
		defer s.warp.actionMu.Unlock()
		_, _, _, _, _, err := s.rotateLocalWarpIdentity(ctx, false)
		return err
	case "ensure":
		s.warp.actionMu.Lock()
		defer s.warp.actionMu.Unlock()
		if err := deploy.DeployWarpWithConfig(s.readConfigOrNil()); err != nil {
			return err
		}
		_ = s.warp.watchdog.RestoreSavedRoutingIfDegraded(s.readConfigOrNil())
		_ = s.evictAllWarpConnections(ctx)
		s.invalidateStatusCaches()
		return nil
	case "enable_telemetry":
		changed, _, _, err := telemetry.EnsureConfigTelemetry(s.opts.SingBoxConfigPath)
		if err != nil {
			return err
		}
		if changed {
			if err := s.serviceMgr().Restart(ctx, "sing-box"); err != nil {
				return err
			}
			time.Sleep(350 * time.Millisecond)
		}
		return nil
	default:
		return fmt.Errorf("不支持的操作: %s", action)
	}
}

func (s *Server) handleWarpAction(r *http.Request, body struct {
	Action string `json:"action"`
	Node   string `json:"node"`
}) (any, error) {
	action := strings.ToLower(strings.TrimSpace(body.Action))
	targetNode := cmp.Or(strings.TrimSpace(body.Node), "local")
	if action != "rekey" && action != "ensure" && action != "enable_telemetry" {
		return nil, httpx.BadRequest("不支持的操作: " + action)
	}
	if targetNode == "all" {
		items, summaryMsg, auditMsg, err := s.warp.cluster.BroadcastAction(r.Context(), action, func(ctx context.Context) error {
			return s.runLocalWarpActionForCluster(ctx, action)
		})
		if err != nil {
			return nil, httpx.Internal(err.Error())
		}
		s.recordAudit(r, auditMsg)
		return map[string]any{"message": summaryMsg, "results": items, "daemon": s.ProbeWarpDaemon(false)}, nil
	}
	if targetNode != "local" {
		fn, err := s.lookupClusterNode(targetNode)
		if err != nil {
			return nil, err
		}
		res, err := s.warp.cluster.RunRemoteAction(r.Context(), fn, action)
		if err != nil {
			return nil, httpx.Internal(fmt.Sprintf("[%s] %v", cmp.Or(fn.Name, fn.ID), err))
		}
		if rawMsg, _ := res["message"].(string); rawMsg != "" {
			res["message"] = fmt.Sprintf("[%s] %s", cmp.Or(fn.Name, fn.ID), rawMsg)
		}
		s.recordAudit(r, fmt.Sprintf("子节点 [%s] 执行 WARP 控制指令 [%s]", cmp.Or(fn.Name, fn.ID), action))
		return res, nil
	}
	if action == "enable_telemetry" {
		if err := s.runLocalWarpActionForCluster(r.Context(), action); err != nil {
			return nil, httpx.Internal("启用实时流量遥测失败: " + err.Error())
		}
		s.recordAudit(r, "在 WARP 分流中心一键开启本机实时流量遥测")
		return map[string]any{"message": "本机实时流量遥测已无损开启", "daemon": s.ProbeWarpDaemon(false)}, nil
	}

	s.warp.actionMu.Lock()
	defer s.warp.actionMu.Unlock()
	switch action {
	case "rekey":
		prevIP, newIP, newLoc, restored, evicted, err := s.rotateLocalWarpIdentity(r.Context(), true)
		if err != nil {
			return nil, httpx.Internal(err.Error())
		}
		s.recordAudit(r, fmt.Sprintf("重新注册并切换 WARP 出口 IP [%s (%s)] (踢断旧流:%d)", newIP, cmp.Or(newLoc, "Unknown"), evicted))
		msg := fmt.Sprintf("已更换全新 WARP 出口 IP：%s (%s)", newIP, cmp.Or(newLoc, "Anycast"))
		if prevIP != "" && prevIP != newIP {
			msg = fmt.Sprintf("已更换全新 WARP 出口 IP：%s → %s (%s)", prevIP, newIP, cmp.Or(newLoc, "Anycast"))
		} else if prevIP != "" {
			msg = fmt.Sprintf("已重新注册 WARP 密钥，当前出口 IP 为 %s (%s)", newIP, cmp.Or(newLoc, "Anycast"))
		}
		if restored {
			msg += "，并已自动解除直出降级恢复原有分流策略"
		}
		if evicted > 0 {
			msg += fmt.Sprintf("（已立即切换 %d 条存量连接）", evicted)
		}
		return map[string]any{
			"message": msg, "warpIp": newIP, "warpLoc": newLoc, "evictedConnections": evicted, "daemon": s.ProbeWarpDaemon(false),
		}, nil
	case "ensure":
		if err := deploy.DeployWarpWithConfig(s.readConfigOrNil()); err != nil {
			return nil, httpx.Internal("一键部署/修复 WARP 失败: " + err.Error())
		}
		restored := s.warp.watchdog.RestoreSavedRoutingIfDegraded(s.readConfigOrNil())
		evicted := s.evictAllWarpConnections(r.Context())
		s.invalidateStatusCaches()
		daemon := s.ProbeWarpDaemon(true)
		s.recordAudit(r, fmt.Sprintf("一键部署并修复内置纯 Go WARP 隧道 (踢断旧流:%d)", evicted))
		msg := "WARP (纯 Go wireproxy) 本地隧道已就绪，现可自由切换任意分流规则"
		if restored {
			msg = "WARP 本地隧道已修复，并已自动恢复原有分流策略"
		}
		return map[string]any{"message": msg, "evictedConnections": evicted, "daemon": daemon}, nil
	}
	return nil, httpx.BadRequest("不支持的操作: " + action)
}
