// 文件职责：负责 Fleet 多节点 WARP 状态并发巡检缓存、远端 warp-ctl Base64 安全管道调用与全集群分流广播编排。
package fleet

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/telemetry"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	warpNodeCacheTTL         = 30 * time.Second
	warpConnsCacheTTL        = 10 * time.Second
	warpConnsErrCacheTTL     = 15 * time.Second
	warpConnsMaxCacheEntries = 256
)

type WarpClusterOpItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Success bool   `json:"success"`
	Skipped bool   `json:"skipped,omitempty"`
	Message string `json:"message"`
}
type warpNodeCacheEntry struct {
	resp      deploy.WarpRoutingStatusResponse
	online    bool
	errMsg    string
	fetchedAt time.Time
}
type warpConnsCacheKey struct {
	nodeID   string
	outbound string
}
type warpConnsCacheEntry struct {
	payload   map[string]any
	fetchedAt time.Time
	expiresAt time.Time
}
type warpConnsFlight struct {
	done    chan struct{}
	payload map[string]any
}
type WarpClusterCoordinator struct {
	mgr           *Manager
	Now           func() time.Time
	mu            sync.Mutex
	nodeCache     map[string]warpNodeCacheEntry
	connsCache    map[warpConnsCacheKey]warpConnsCacheEntry
	connsInflight map[warpConnsCacheKey]*warpConnsFlight
	refreshing    atomic.Bool
}

func (c *WarpClusterCoordinator) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *WarpClusterCoordinator) ConnectionsCacheLen() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.connsCache)
}

func NewWarpClusterCoordinator(mgr *Manager) *WarpClusterCoordinator {
	return &WarpClusterCoordinator{
		mgr:           mgr,
		nodeCache:     make(map[string]warpNodeCacheEntry),
		connsCache:    make(map[warpConnsCacheKey]warpConnsCacheEntry),
		connsInflight: make(map[warpConnsCacheKey]*warpConnsFlight),
	}
}
func BuildRemoteWarpCtlScript(subcommand string, payload any) (string, error) {
	switch subcommand {
	case "status", "apply", "quick-switch", "connections", "action":
	default:
		return "", fmt.Errorf("invalid warp-ctl subcommand: %q", subcommand)
	}
	var raw []byte
	if payload != nil {
		var err error
		if raw, err = json.Marshal(payload); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("set -e\nWARPCTL_B64='%s'\nprintf '%%s' \"$WARPCTL_B64\" | base64 -d | singctl --config /etc/singctl/singctl.yaml sr warp-ctl %s\n",
		base64.StdEncoding.EncodeToString(raw), subcommand), nil
}
func ExtractJSONObjectBytes(raw string) []byte {
	s := strings.TrimSpace(raw)
	if start, end := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}'); start >= 0 && end > start {
		return []byte(s[start : end+1])
	}
	return []byte(s)
}
func IsTunnelUnavailableErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return errors.Is(err, deploy.ErrWarpTunnelUnavailable) || strings.Contains(msg, "40000") || strings.Contains(msg, "未就绪") || strings.Contains(msg, "wireproxy")
}
func (c *WarpClusterCoordinator) ListEnabledNodes() []Node {
	if c == nil || c.mgr == nil || c.mgr.Store == nil {
		return nil
	}
	all, err := c.mgr.Store.List()
	if err != nil {
		return nil
	}
	return selectFleetNodes(all, nil, true)
}
func (c *WarpClusterCoordinator) FindEnabledNode(id string) (Node, bool) {
	for _, n := range c.ListEnabledNodes() {
		if n.ID == id {
			return n, true
		}
	}
	return Node{}, false
}
func (c *WarpClusterCoordinator) runner() RunnerFunc {
	if c != nil && c.mgr != nil {
		return c.mgr.runner()
	}
	return DefaultSSHRunner
}
func (c *WarpClusterCoordinator) putCache(nodeID string, resp deploy.WarpRoutingStatusResponse, online bool, errMsg string) {
	c.mu.Lock()
	if c.nodeCache == nil {
		c.nodeCache = make(map[string]warpNodeCacheEntry)
	}
	c.nodeCache[nodeID] = warpNodeCacheEntry{resp: resp, online: online, errMsg: errMsg, fetchedAt: time.Now()}
	c.mu.Unlock()
}
func (c *WarpClusterCoordinator) getCache(nodeID string) (warpNodeCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.nodeCache[nodeID]
	return ent, ok
}
func runRemoteWarpCtl[T any](ctx context.Context, c *WarpClusterCoordinator, node Node, subcmd string, payload any, timeout time.Duration) (T, error) {
	var zero T
	script, err := BuildRemoteWarpCtlScript(subcmd, payload)
	if err != nil {
		return zero, err
	}
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, _, runErr := c.runner()(rCtx, node, script)
	if runErr != nil {
		return zero, runErr
	}
	if err := json.Unmarshal(ExtractJSONObjectBytes(out), &zero); err != nil {
		return zero, fmt.Errorf("解析子节点响应失败: %w", err)
	}
	return zero, nil
}
func (c *WarpClusterCoordinator) fetchRemoteStatus(ctx context.Context, node Node, forceRefresh bool) (deploy.WarpRoutingStatusResponse, error) {
	resp, err := runRemoteWarpCtl[deploy.WarpRoutingStatusResponse](ctx, c, node, "status", deploy.WarpCLIStatusArgs{Refresh: forceRefresh}, 10*time.Second)
	if err != nil {
		c.putCache(node.ID, deploy.WarpRoutingStatusResponse{}, false, err.Error())
		return deploy.WarpRoutingStatusResponse{}, err
	}
	c.putCache(node.ID, resp, true, "")
	return resp, nil
}
func (c *WarpClusterCoordinator) refreshAllSync(ctx context.Context, forceRefresh bool) {
	if nodes := c.ListEnabledNodes(); len(nodes) > 0 {
		runBoundedFleetFanout(nodes, 6, func(node Node) struct{} { _, _ = c.fetchRemoteStatus(ctx, node, forceRefresh); return struct{}{} })
	}
}
func (c *WarpClusterCoordinator) refreshAllAsync(forceRefresh bool) {
	if len(c.ListEnabledNodes()) > 0 {
		fsx.TrySingleFlight(&c.refreshing, 18*time.Second, func(ctx context.Context) { c.refreshAllSync(ctx, forceRefresh) })
	}
}
func (c *WarpClusterCoordinator) buildNodeSummaries(localStatus deploy.WarpRoutingStatusResponse, fleetNodes []Node) ([]deploy.WarpNodeSummary, bool) {
	summaries := make([]deploy.WarpNodeSummary, 0, 1+len(fleetNodes))
	summaries = append(summaries, deploy.WarpNodeSummary{ID: "local", Name: "主控本机", IsLocal: true, Online: true, Mode: string(localStatus.Routing.NormalizedMode()), Daemon: localStatus.Daemon, DCConnCount: localStatus.DCConnCount, WarpConnCount: localStatus.WarpConnCount, UpdatedAt: time.Now().Format("15:04:05")})
	anyStale := false
	for _, fn := range fleetNodes {
		cached, ok := c.getCache(fn.ID)
		if !ok || time.Since(cached.fetchedAt) > warpNodeCacheTTL {
			anyStale = true
		}
		if ok && cached.online {
			summaries = append(summaries, deploy.WarpNodeSummary{ID: fn.ID, Name: cmp.Or(fn.Name, fn.ID), Host: fn.Domain, Online: true, Mode: string(cached.resp.Routing.NormalizedMode()), Daemon: cached.resp.Daemon, DCConnCount: cached.resp.DCConnCount, WarpConnCount: cached.resp.WarpConnCount, UpdatedAt: cached.fetchedAt.Format("15:04:05")})
			continue
		}
		errText := ""
		if ok {
			errText = cached.errMsg
		}
		summaries = append(summaries, deploy.WarpNodeSummary{ID: fn.ID, Name: cmp.Or(fn.Name, fn.ID), Host: fn.Domain, Online: fn.Online && errText == "", Mode: string(config.WarpModeSplit), Daemon: deploy.WarpDaemonStatus{SocksPort: 40000, Error: cmp.Or(errText, "正在同步子节点状态...")}, Error: errText})
	}
	return summaries, anyStale
}
func (c *WarpClusterCoordinator) BuildClusterStatus(ctx context.Context, localResp deploy.WarpRoutingStatusResponse, selectedNode string, forceRefresh bool) (deploy.WarpRoutingStatusResponse, error) {
	selectedNode = cmp.Or(strings.TrimSpace(selectedNode), "local")
	fleetNodes := c.ListEnabledNodes()
	if len(fleetNodes) == 0 {
		localResp.SelectedNode = "local"
		return localResp, nil
	}
	refreshIf := func(cond bool) {
		if cond {
			c.refreshAllAsync(false)
		}
	}
	finalize := func(resp deploy.WarpRoutingStatusResponse, sel string, force bool) (deploy.WarpRoutingStatusResponse, error) {
		summaries, anyStale := c.buildNodeSummaries(localResp, fleetNodes)
		refreshIf(!force && anyStale)
		resp.SelectedNode, resp.Nodes = sel, summaries
		return resp, nil
	}
	switch selectedNode {
	case "all":
		if forceRefresh {
			c.refreshAllSync(ctx, true)
		}
		summaries, anyStale := c.buildNodeSummaries(localResp, fleetNodes)
		refreshIf(!forceRefresh && anyStale)
		var totalDC, totalWarp, healthyNodes, installedNodes int
		for _, ns := range summaries {
			totalDC, totalWarp = totalDC+ns.DCConnCount, totalWarp+ns.WarpConnCount
			if ns.Daemon.TunnelHealthy {
				healthyNodes++
			}
			if ns.Daemon.Installed {
				installedNodes++
			}
		}
		aggDaemon := deploy.WarpDaemonStatus{Installed: installedNodes > 0, Running: healthyNodes > 0, TunnelHealthy: healthyNodes > 0, SocksPort: 40000, WarpIP: fmt.Sprintf("%d/%d 节点就绪", healthyNodes, len(summaries)), WarpLoc: "全集群"}
		if healthyNodes == 0 {
			aggDaemon.Error = "集群内暂无就绪的 WARP 隧道节点"
		}
		return deploy.WarpRoutingStatusResponse{SelectedNode: "all", Nodes: summaries, Daemon: aggDaemon, Routing: localResp.Routing, Presets: localResp.Presets, DCConnCount: totalDC, WarpConnCount: totalWarp}, nil
	case "local":
		return finalize(localResp, "local", false)
	}
	targetNode, ok := c.FindEnabledNode(selectedNode)
	if !ok {
		return deploy.WarpRoutingStatusResponse{}, fmt.Errorf("未找到集群子节点: %s", selectedNode)
	}
	var remoteResp deploy.WarpRoutingStatusResponse
	if cached, hasCache := c.getCache(selectedNode); !forceRefresh && hasCache && cached.online {
		remoteResp = cached.resp
		refreshIf(time.Since(cached.fetchedAt) > warpNodeCacheTTL)
	} else {
		var err error
		if remoteResp, err = c.fetchRemoteStatus(ctx, targetNode, forceRefresh); err != nil {
			return deploy.WarpRoutingStatusResponse{}, fmt.Errorf("连接子节点 [%s] 获取 WARP 状态失败: %w", cmp.Or(targetNode.Name, targetNode.ID), err)
		}
	}
	return finalize(remoteResp, selectedNode, forceRefresh)
}
func (c *WarpClusterCoordinator) applyAndCache(ctx context.Context, node Node, subcmd string, payload any) (deploy.WarpCLIApplyResult, error) {
	res, err := runRemoteWarpCtl[deploy.WarpCLIApplyResult](ctx, c, node, subcmd, payload, 15*time.Second)
	if err == nil {
		c.putCache(node.ID, res.Status, true, "")
	}
	return res, err
}
func (c *WarpClusterCoordinator) ApplyRemoteNode(ctx context.Context, node Node, targetWR config.WarpRoutingConfig) (deploy.WarpCLIApplyResult, error) {
	return c.applyAndCache(ctx, node, "apply", targetWR)
}
func (c *WarpClusterCoordinator) QuickSwitchRemoteNode(ctx context.Context, node Node, target, outbound string) (deploy.WarpCLIApplyResult, error) {
	return c.applyAndCache(ctx, node, "quick-switch", deploy.WarpCLIQuickSwitchArgs{Target: target, Outbound: outbound})
}
func (c *WarpClusterCoordinator) storeConnsCacheLocked(key warpConnsCacheKey, payload map[string]any, ttl time.Duration) {
	if c.connsCache == nil {
		c.connsCache = make(map[warpConnsCacheKey]warpConnsCacheEntry)
	}
	now := c.now()
	if _, exists := c.connsCache[key]; !exists && len(c.connsCache) >= warpConnsMaxCacheEntries {
		for k, v := range c.connsCache {
			if !now.Before(v.expiresAt) {
				delete(c.connsCache, k)
			}
		}
		if len(c.connsCache) >= warpConnsMaxCacheEntries {
			var oldestKey warpConnsCacheKey
			var oldestAt time.Time
			first := true
			for k, v := range c.connsCache {
				if first || v.fetchedAt.Before(oldestAt) {
					oldestKey, oldestAt, first = k, v.fetchedAt, false
				}
			}
			if !first {
				delete(c.connsCache, oldestKey)
			}
		}
	}
	c.connsCache[key] = warpConnsCacheEntry{
		payload:   maps.Clone(payload),
		fetchedAt: now,
		expiresAt: now.Add(ttl),
	}
}
func (c *WarpClusterCoordinator) FetchRemoteConnections(ctx context.Context, node Node, query, outbound string) map[string]any {
	ctx = cmp.Or(ctx, context.Background())
	errPayload := func(err error) map[string]any {
		return map[string]any{"enabled": false, "destinations": []telemetry.ActiveDestinationGroup{}, "total": 0, "message": fmt.Sprintf("连接子节点 [%s] 获取活跃流失败: %v", cmp.Or(node.Name, node.ID), err)}
	}
	if strings.TrimSpace(query) != "" {
		payload, err := runRemoteWarpCtl[map[string]any](ctx, c, node, "connections", deploy.WarpCLIConnectionsArgs{Query: query, Outbound: outbound}, 10*time.Second)
		if err != nil {
			return errPayload(err)
		}
		return payload
	}
	key := warpConnsCacheKey{nodeID: node.ID, outbound: strings.ToUpper(strings.TrimSpace(outbound))}
	now := c.now()
	c.mu.Lock()
	if ent, ok := c.connsCache[key]; ok && now.Before(ent.expiresAt) {
		cloned := maps.Clone(ent.payload)
		c.mu.Unlock()
		return cloned
	}
	if c.connsInflight == nil {
		c.connsInflight = make(map[warpConnsCacheKey]*warpConnsFlight)
	}
	if fl, ok := c.connsInflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-fl.done:
			return maps.Clone(fl.payload)
		case <-ctx.Done():
			return errPayload(ctx.Err())
		}
	}
	fl := &warpConnsFlight{done: make(chan struct{})}
	c.connsInflight[key] = fl
	c.mu.Unlock()

	payload, err := runRemoteWarpCtl[map[string]any](ctx, c, node, "connections", deploy.WarpCLIConnectionsArgs{Query: "", Outbound: outbound}, 10*time.Second)
	cacheTTL := warpConnsCacheTTL
	shouldCache := true
	if err != nil {
		payload = errPayload(err)
		cacheTTL = warpConnsErrCacheTTL
		if errors.Is(err, context.Canceled) {
			shouldCache = false
		}
	}
	c.mu.Lock()
	delete(c.connsInflight, key)
	if shouldCache {
		c.storeConnsCacheLocked(key, payload, cacheTTL)
	}
	fl.payload = maps.Clone(payload)
	close(fl.done)
	c.mu.Unlock()
	return maps.Clone(payload)
}
func (c *WarpClusterCoordinator) RunRemoteAction(ctx context.Context, node Node, action string) (map[string]any, error) {
	timeout := 35 * time.Second
	if action == "ensure" {
		timeout = 75 * time.Second
	}
	res, err := runRemoteWarpCtl[map[string]any](ctx, c, node, "action", deploy.WarpCLIActionArgs{Action: action}, timeout)
	if err != nil {
		return nil, err
	}
	_, _ = c.fetchRemoteStatus(ctx, node, false)
	return res, nil
}
func formatClusterSummaryMessage(actionTitle string, items []WarpClusterOpItem, totalEvicted int) string {
	okCount, skipCount := 0, 0
	var failedNames []string
	for _, it := range items {
		switch {
		case it.Success:
			okCount++
		case it.Skipped:
			skipCount++
		default:
			failedNames = append(failedNames, it.Name)
		}
	}
	msg := fmt.Sprintf("%s：全集群 %d/%d 台节点已零断流同步生效", actionTitle, okCount, len(items))
	if skipCount > 0 {
		msg += fmt.Sprintf("（%d 台未装/未就绪已自动跳过）", skipCount)
	}
	if len(failedNames) > 0 {
		msg += fmt.Sprintf("（失败：%s）", strings.Join(failedNames, "、"))
	}
	if totalEvicted > 0 {
		msg += fmt.Sprintf("，共平滑切换 %d 条连接", totalEvicted)
	}
	return msg
}
func (c *WarpClusterCoordinator) fanoutClusterOp(fleetNodes []Node, localFn func() WarpClusterOpItem, remoteFn func(Node) WarpClusterOpItem) ([]WarpClusterOpItem, int) {
	items := make([]WarpClusterOpItem, 1+len(fleetNodes))
	doneLocal := make(chan struct{})
	go func() { items[0] = localFn(); close(doneLocal) }()
	copy(items[1:], runBoundedFleetFanout(fleetNodes, 6, remoteFn))
	<-doneLocal
	okCount := 0
	for _, it := range items {
		if it.Success {
			okCount++
		}
	}
	return items, okCount
}
func clusterOpItem(id, name, okMsg, skipMsg string, skipOnErr bool, err error) WarpClusterOpItem {
	if err == nil {
		return WarpClusterOpItem{ID: id, Name: name, Success: true, Message: okMsg}
	}
	if skipOnErr {
		return WarpClusterOpItem{ID: id, Name: name, Skipped: true, Message: skipMsg}
	}
	return WarpClusterOpItem{ID: id, Name: name, Message: err.Error()}
}
func (c *WarpClusterCoordinator) BroadcastRouting(ctx context.Context, normalized config.WarpRoutingConfig, applyLocal func(context.Context) (int, error)) (int, []WarpClusterOpItem, string, bool, error) {
	var totalEvicted atomic.Int64
	nonBypass := normalized.NormalizedMode() != config.WarpModeBypass
	items, okCount := c.fanoutClusterOp(c.ListEnabledNodes(),
		func() WarpClusterOpItem {
			ev, err := applyLocal(ctx)
			if err == nil {
				totalEvicted.Add(int64(ev))
			}
			return clusterOpItem("local", "主控本机", "已热更新", "本地 WARP 隧道未就绪，已跳过", nonBypass && IsTunnelUnavailableErr(err), err)
		},
		func(node Node) WarpClusterOpItem {
			res, err := c.ApplyRemoteNode(ctx, node, normalized)
			if err == nil {
				totalEvicted.Add(int64(res.EvictedConnections))
			}
			return clusterOpItem(node.ID, cmp.Or(node.Name, node.ID), "已热更新", "WARP 隧道未就绪，已跳过防断流", nonBypass && IsTunnelUnavailableErr(err), err)
		},
	)
	if okCount > 0 {
		ev := int(totalEvicted.Load())
		return ev, items, formatClusterSummaryMessage("WARP 分流策略同步完成", items, ev), false, nil
	}
	return 0, items, "", true, fmt.Errorf("集群内暂无可应用 WARP 策略的就绪节点：%s", items[0].Message)
}
func (c *WarpClusterCoordinator) BroadcastQuickSwitch(ctx context.Context, rawTarget, rawOutbound string, applyLocal func(context.Context) (int, bool, string, error)) (cleanTarget, targetOut, matchedPreset string, totalEvicted int, items []WarpClusterOpItem, summaryMsg string, conflict bool, badReqErr error) {
	_, cleanTarget, targetOut, matchedPreset, vErr := deploy.ComputeQuickSwitchRouting(config.WarpRoutingConfig{Mode: config.WarpModeSplit}, rawTarget, rawOutbound)
	if vErr != nil {
		return "", "", "", 0, nil, "", false, vErr
	}
	var evictedSum atomic.Int64
	items, okCount := c.fanoutClusterOp(c.ListEnabledNodes(),
		func() WarpClusterOpItem {
			ev, skipped, skipMsg, err := applyLocal(ctx)
			if skipped {
				return WarpClusterOpItem{ID: "local", Name: "主控本机", Skipped: true, Message: skipMsg}
			}
			if err == nil {
				evictedSum.Add(int64(ev))
			}
			return clusterOpItem("local", "主控本机", "已秒切", "WARP 隧道未就绪，已跳过", IsTunnelUnavailableErr(err), err)
		},
		func(node Node) WarpClusterOpItem {
			res, err := c.QuickSwitchRemoteNode(ctx, node, rawTarget, rawOutbound)
			if err == nil {
				evictedSum.Add(int64(res.EvictedConnections))
			}
			skip := err != nil && (IsTunnelUnavailableErr(err) || strings.Contains(err.Error(), "紧急全直出旁路"))
			return clusterOpItem(node.ID, cmp.Or(node.Name, node.ID), "已秒切", "隧道未就绪或处于旁路，已跳过", skip, err)
		},
	)
	if okCount == 0 {
		return cleanTarget, targetOut, matchedPreset, 0, items, "", true, nil
	}
	actionLabel := "切换至 WARP"
	if targetOut == "DC" {
		actionLabel = "切回直出 DC"
	}
	ev := int(evictedSum.Load())
	return cleanTarget, targetOut, matchedPreset, ev, items, formatClusterSummaryMessage(fmt.Sprintf("已将 %s %s", cleanTarget, actionLabel), items, ev), false, nil
}
func (c *WarpClusterCoordinator) BroadcastAction(ctx context.Context, action string, runLocal func(context.Context) error) ([]WarpClusterOpItem, string, string, error) {
	items, okCount := c.fanoutClusterOp(c.ListEnabledNodes(),
		func() WarpClusterOpItem {
			return clusterOpItem("local", "主控本机", "执行成功", "", false, runLocal(ctx))
		},
		func(node Node) WarpClusterOpItem {
			_, err := c.RunRemoteAction(ctx, node, action)
			return clusterOpItem(node.ID, cmp.Or(node.Name, node.ID), "执行成功", "", false, err)
		},
	)
	if okCount == 0 {
		return items, "", "", fmt.Errorf("全集群执行 %s 失败: %s", action, items[0].Message)
	}
	labels := map[string]string{"ensure": "全集群一键部署/修复 WARP", "enable_telemetry": "全集群开启实时遥测"}
	label := cmp.Or(labels[action], "全集群批量更换 WARP IP")
	return items, fmt.Sprintf("%s完成：%d/%d 台节点执行成功", label, okCount, len(items)), fmt.Sprintf("%s (%d/%d 成功)", label, okCount, len(items)), nil
}
