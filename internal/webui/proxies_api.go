// 文件职责：提供客户端 WebUI 策略组拓扑、节点切换、延迟测速、模式切换与 /api/sb/traffic 实时速率按需采样接口（委托 clashapi）。
package webui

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
	"singctl/internal/daemon"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
)

const (
	trafficIdleStopWindow   = 15 * time.Second
	trafficCacheFreshWindow = 4 * time.Second
	trafficMemRetryCooldown = 5 * time.Minute
)

type SbProxyNodeMeta struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Delay  int    `json:"delay"`
	Tested bool   `json:"tested,omitempty"`
	UDP    bool   `json:"udp,omitempty"`
}

type SbProxyGroup struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	CanSelect     bool     `json:"canSelect"`
	Now           string   `json:"now,omitempty"`
	ResolvedChain []string `json:"resolvedChain,omitempty"`
	ResolvedNode  string   `json:"resolvedNode,omitempty"`
	ResolvedDelay int      `json:"resolvedDelay,omitempty"`
	All           []string `json:"all"`
	UsedBy        []string `json:"usedBy,omitempty"`
	UsedByCount   int      `json:"usedByCount,omitempty"`
	FailedOver    bool     `json:"failedOver,omitempty"`
	FailoverFrom  string   `json:"failoverFrom,omitempty"`
	FailoverSince string   `json:"failoverSince,omitempty"`
}

type SbProxiesSnapshot struct {
	Running      bool                       `json:"running"`
	Mode         string                     `json:"mode"`
	PrimaryGroup string                     `json:"primaryGroup,omitempty"`
	PrimaryNode  string                     `json:"primaryNode,omitempty"`
	PrimaryDelay int                        `json:"primaryDelay,omitempty"`
	Groups       []SbProxyGroup             `json:"groups"`
	Nodes        map[string]SbProxyNodeMeta `json:"nodes"`
	Error        string                     `json:"error,omitempty"`
}

type SbTrafficResponse struct {
	Running       bool   `json:"running"`
	Up            int64  `json:"up"`
	Down          int64  `json:"down"`
	UploadTotal   int64  `json:"uploadTotal"`
	DownloadTotal int64  `json:"downloadTotal"`
	Connections   int    `json:"connections"`
	Memory        int64  `json:"memory"`
	Error         string `json:"error,omitempty"`
}

func (s *Server) clashClient() *clashapi.Client {
	if s != nil && s.clash != nil {
		return s.clash
	}
	return clashapi.NewClient(clashapi.Options{ConfigPath: s.sbConfigPath()})
}

func (s *Server) invalidateClashCache() { s.clashClient().InvalidateCache() }

func (s *Server) clashEndpointAndSecret(ctx context.Context) (string, string, error) {
	return s.clashClient().ResolveEndpoint(ctx)
}

func (s *Server) buildSbProxiesSnapshot(ctx context.Context, base, secret string) (SbProxiesSnapshot, error) {
	cli := s.clashClient()
	proxies, err := cli.ProxiesAt(ctx, base, secret)
	if err != nil {
		return SbProxiesSnapshot{}, err
	}
	mode := "rule"
	if m, mErr := cli.ModeAt(ctx, base, secret); mErr == nil && m != "" {
		mode = m
	}
	usageMap, failoverMap := s.buildRoutingGroupUsageMap(), make(map[string]daemon.FailoverActiveItem)
	for _, act := range daemon.LoadRuntimeSnapshot().ActiveFailovers {
		failoverMap[act.Group] = act
	}
	var groups []SbProxyGroup
	referencedNodes := make(map[string]bool)
	for name, item := range proxies {
		if !clashapi.IsProxyGroupType(item.Type) || (strings.EqualFold(name, "GLOBAL") && !strings.EqualFold(mode, "global")) {
			continue
		}
		chain, leaf, leafDelay := clashapi.ResolveOutboundChain(proxies, item.Now)
		usedBy := usageMap[name]
		act, hasFailover := failoverMap[name]
		isFailedOver := hasFailover && strings.TrimSpace(item.Now) != "" && act.Current == item.Now
		var foFrom, foSince string
		if isFailedOver {
			foFrom, foSince = act.Origin, act.Since
		}
		groups = append(groups, SbProxyGroup{
			Name: name, Type: clashapi.CanonicalGroupType(item.Type), CanSelect: strings.EqualFold(item.Type, "Selector"),
			Now: item.Now, ResolvedChain: chain, ResolvedNode: leaf, ResolvedDelay: leafDelay,
			All: slices.Clone(item.All), UsedBy: usedBy, UsedByCount: len(usedBy),
			FailedOver: isFailedOver, FailoverFrom: foFrom, FailoverSince: foSince,
		})
		for _, child := range item.All {
			referencedNodes[child] = true
		}
		for _, k := range []string{item.Now, leaf} {
			if k != "" {
				referencedNodes[k] = true
			}
		}
	}
	slices.SortFunc(groups, func(a, b SbProxyGroup) int {
		if c := cmp.Compare(groupSortWeight(a.Name, a.Type, mode), groupSortWeight(b.Name, b.Type, mode)); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	nodes := make(map[string]SbProxyNodeMeta, len(referencedNodes))
	for name := range referencedNodes {
		if raw, ok := proxies[name]; ok {
			delay, tested := clashapi.LatestProxyDelay(raw)
			nodes[name] = SbProxyNodeMeta{Name: name, Type: raw.Type, Delay: delay, Tested: tested, UDP: raw.UDP}
		} else {
			nodes[name] = SbProxyNodeMeta{Name: name, Type: "Unknown"}
		}
	}
	primaryGroup, primaryNode, primaryDelay := pickPrimaryGroupSummary(groups, mode)
	return SbProxiesSnapshot{
		Running: true, Mode: mode, PrimaryGroup: primaryGroup, PrimaryNode: primaryNode, PrimaryDelay: primaryDelay,
		Groups: groups, Nodes: nodes,
	}, nil
}

func (s *Server) buildRoutingGroupUsageMap() map[string][]string {
	out := make(map[string][]string)
	rawSB, _ := os.ReadFile(s.sbConfigPath())
	for _, item := range singbox.BuildClientRoutingReport(s.readConfigOrEmpty(), string(rawSB)).Items {
		if dest := strings.TrimSpace(item.EffectiveDest); item.Enabled && dest != "" && !slices.Contains(out[dest], item.Name) {
			out[dest] = append(out[dest], item.Name)
		}
	}
	return out
}

func groupSortWeight(name, typ, mode string) int {
	if strings.EqualFold(name, "GLOBAL") {
		if strings.EqualFold(mode, "global") {
			return 0
		}
		return 50
	}
	if strings.EqualFold(typ, "Selector") {
		for i, cand := range []string{"proxy", "ai", "#vps", "#nodes"} {
			if strings.EqualFold(name, cand) {
				return i + 1
			}
		}
		return 10
	}
	if name == "#Auto" {
		return 20
	}
	return 30
}

func pickPrimaryGroupSummary(groups []SbProxyGroup, mode string) (string, string, int) {
	if len(groups) == 0 {
		return "", "", 0
	}
	find := func(pred func(SbProxyGroup) bool) (SbProxyGroup, bool) {
		for _, g := range groups {
			if pred(g) {
				return g, true
			}
		}
		return SbProxyGroup{}, false
	}
	var chosen SbProxyGroup
	var found bool
	if strings.EqualFold(mode, "global") {
		chosen, found = find(func(g SbProxyGroup) bool { return g.Name == "GLOBAL" })
	}
	if !found {
		chosen, found = find(func(g SbProxyGroup) bool { return g.Name == "Proxy" })
	}
	if !found {
		chosen, found = find(func(g SbProxyGroup) bool { return g.CanSelect })
	}
	if !found {
		chosen = groups[0]
	}
	return chosen.Name, cmp.Or(chosen.ResolvedNode, chosen.Now), chosen.ResolvedDelay
}

func isUtilityDirectOrBlockTag(tag string) bool {
	return slices.Contains([]string{"", "#dc", "directconn", "direct", "direct-out", "block", "block-out", "dns-out", "reject"}, strings.ToLower(strings.TrimSpace(tag)))
}

func formatClashCallErr(prefix string, err error) string {
	if se, ok := errors.AsType[*clashapi.StatusError](err); ok {
		return fmt.Sprintf("%s (HTTP %d): %s", prefix, se.StatusCode, se.Body)
	}
	return fmt.Sprintf("%s: %v", prefix, err)
}

func (s *Server) handleSbProxiesGet(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	errSnap := func(err error) SbProxiesSnapshot {
		return SbProxiesSnapshot{Running: false, Mode: "rule", Groups: []SbProxyGroup{}, Nodes: map[string]SbProxyNodeMeta{}, Error: err.Error()}
	}
	base, secret, err := s.clashEndpointAndSecret(ctx)
	if err != nil {
		return errSnap(err), nil
	}
	snap, err := s.buildSbProxiesSnapshot(ctx, base, secret)
	if err != nil {
		return errSnap(err), nil
	}
	return snap, nil
}

func (s *Server) withClashCall(parentCtx context.Context, timeout time.Duration) (context.Context, context.CancelFunc, string, string, *clashapi.Client, error) {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	base, secret, err := s.clashEndpointAndSecret(ctx)
	if err != nil {
		cancel()
		return nil, nil, "", "", nil, httpx.NewStatusError(http.StatusServiceUnavailable, err.Error(), err)
	}
	return ctx, cancel, base, secret, s.clashClient(), nil
}

func (s *Server) handleSbProxySwitchPut(r *http.Request, body struct{ Group, Target string }) (any, error) {
	group, target := strings.TrimSpace(body.Group), strings.TrimSpace(body.Target)
	if group == "" || target == "" {
		return nil, httpx.BadRequest("group 与 target 不能为空")
	}
	ctx, cancel, base, secret, cli, err := s.withClashCall(r.Context(), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer cancel()
	proxies, err := cli.ProxiesAt(ctx, base, secret)
	if err != nil {
		return nil, httpx.BadGateway("读取策略组信息失败")
	}
	grp, exists := proxies[group]
	if !exists {
		return nil, httpx.NotFound(fmt.Sprintf("策略组「%s」不存在", group))
	}
	if !strings.EqualFold(grp.Type, "Selector") {
		return nil, httpx.BadRequest(fmt.Sprintf("「%s」为 %s 自动优选分组，不可手动固定节点", group, grp.Type))
	}
	if !slices.Contains(grp.All, target) {
		return nil, httpx.BadRequest(fmt.Sprintf("节点「%s」不属于策略组「%s」", target, group))
	}
	if putErr := cli.SwitchSelectorAt(ctx, base, secret, group, target); putErr != nil {
		return nil, httpx.BadGateway(formatClashCallErr("切换节点失败", putErr))
	}
	for _, act := range daemon.LoadRuntimeSnapshot().ActiveFailovers {
		if act.Group == group && act.Current != target {
			daemon.UpdateRuntimeState(func(snap *daemon.DaemonRuntimeSnapshot) {
				filtered := slices.DeleteFunc(snap.ActiveFailovers, func(item daemon.FailoverActiveItem) bool {
					return item.Group == group && item.Current != target
				})
				snap.ActiveFailovers = filtered
				if len(filtered) == 0 {
					snap.ActiveFailovers = nil
				}
			})
			break
		}
	}
	resp := map[string]any{"ok": true, "group": group, "target": target, "message": fmt.Sprintf("已将「%s」切换至 %s", group, target)}
	if snapshot, snapErr := s.buildSbProxiesSnapshot(ctx, base, secret); snapErr == nil {
		resp["snapshot"] = snapshot
	}
	return resp, nil
}

func (s *Server) handleSbProxyDelayPost(r *http.Request, body struct {
	Group     string `json:"group,omitempty"`
	Node      string `json:"node,omitempty"`
	URL       string `json:"url,omitempty"`
	TimeoutMs int    `json:"timeoutMs,omitempty"`
}) (any, error) {
	group, node := strings.TrimSpace(body.Group), strings.TrimSpace(body.Node)
	if group == "" && node == "" {
		return nil, httpx.BadRequest("请指定待测速的 group 或 node")
	}
	testURL := cmp.Or(strings.TrimSpace(body.URL), clashapi.DefaultDelayProbeURL)
	if body.URL != "" {
		if err := clashapi.ValidateProbeURL(testURL); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
	}
	timeoutMs := min(8000, max(500, cmp.Or(body.TimeoutMs, clashapi.DefaultDelayTimeoutMs)))
	ctx, cancel, base, secret, cli, err := s.withClashCall(r.Context(), 35*time.Second)
	if err != nil {
		return nil, err
	}
	defer cancel()
	targets, statusCode, errMsg := collectDelayTargets(ctx, cli, base, secret, group, node)
	if statusCode != 0 {
		return nil, httpx.NewStatusError(statusCode, errMsg, nil)
	}
	delays := cli.ProbeDelaysBatchAt(ctx, base, secret, targets, testURL, timeoutMs, clashapi.DefaultDelayConcurrency)
	okCount := 0
	for _, d := range delays {
		if d > 0 {
			okCount++
		}
	}
	snapshot, _ := s.buildSbProxiesSnapshot(ctx, base, secret)
	return map[string]any{"ok": true, "url": testURL, "delays": delays, "testedCount": len(targets), "okCount": okCount, "snapshot": snapshot}, nil
}

func collectDelayTargets(ctx context.Context, cli *clashapi.Client, base, secret, group, node string) ([]string, int, string) {
	if node != "" {
		if isUtilityDirectOrBlockTag(node) {
			return nil, http.StatusBadRequest, "内置直连/阻断出站不支持测速"
		}
		return []string{node}, 0, ""
	}
	proxies, err := cli.ProxiesAt(ctx, base, secret)
	if err != nil {
		return nil, http.StatusBadGateway, "获取节点列表失败"
	}
	var targets []string
	seen := make(map[string]bool)
	addTarget := func(name string) {
		if name = strings.TrimSpace(name); name != "" && !seen[name] && !isUtilityDirectOrBlockTag(name) {
			seen[name] = true
			targets = append(targets, name)
		}
	}
	if group == "__all__" {
		for gName, item := range proxies {
			if !clashapi.IsProxyGroupType(item.Type) || strings.EqualFold(gName, "GLOBAL") {
				continue
			}
			for _, child := range item.All {
				if cItem, ok := proxies[child]; !ok || !clashapi.IsProxyGroupType(cItem.Type) {
					addTarget(child)
				}
			}
		}
		for gName, item := range proxies {
			if clashapi.IsProxyGroupType(item.Type) && !strings.EqualFold(gName, "GLOBAL") {
				addTarget(gName)
			}
		}
		return targets, 0, ""
	}
	grp, exists := proxies[group]
	if !exists {
		return nil, http.StatusNotFound, fmt.Sprintf("策略组「%s」不存在", group)
	}
	for _, child := range grp.All {
		addTarget(child)
	}
	return targets, 0, ""
}

func (s *Server) handleSbModePut(r *http.Request, body struct{ Mode string }) (any, error) {
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	modeLabel, valid := map[string]string{
		"rule": "智能分流 (Rule)", "global": "全局代理 (Global)", "direct": "全局直连 (Direct)",
	}[mode]
	if !valid {
		return nil, httpx.BadRequest("mode 仅支持 rule / global / direct")
	}
	ctx, cancel, base, secret, cli, err := s.withClashCall(r.Context(), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if patchErr := cli.PatchModeAt(ctx, base, secret, mode); patchErr != nil {
		return nil, httpx.BadGateway(formatClashCallErr("切换运行模式失败", patchErr))
	}
	snapshot, _ := s.buildSbProxiesSnapshot(ctx, base, secret)
	return map[string]any{"ok": true, "mode": mode, "message": "运行模式已切换为 " + modeLabel, "snapshot": snapshot}, nil
}

func (s *Server) handleSbTrafficGet(r *http.Request) (any, error) {
	now := time.Now()
	s.trafficMu.Lock()
	s.trafficLastReqAt = now
	if !s.trafficSampledAt.IsZero() && now.Sub(s.trafficSampledAt) < trafficCacheFreshWindow {
		snap := s.trafficState
		if snap.Running && !s.trafficRunning {
			s.startTrafficSamplerLocked()
		}
		s.trafficMu.Unlock()
		return snap, nil
	}
	s.trafficMu.Unlock()

	snap := s.sampleClashTrafficOnce(r.Context())
	s.trafficMu.Lock()
	s.trafficLastReqAt, s.trafficState, s.trafficSampledAt = time.Now(), snap, time.Now()
	if snap.Running && !s.trafficRunning {
		s.startTrafficSamplerLocked()
	}
	s.trafficMu.Unlock()
	return snap, nil
}

func probeClashMemory(ctx context.Context, cli *clashapi.Client, base, secret string) (int64, bool) {
	memCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	var mem struct {
		Inuse int64 `json:"inuse"`
	}
	if cli.ReadFirstStreamObjectAt(memCtx, base, secret, "/memory", &mem) {
		return mem.Inuse, true
	}
	return 0, false
}

func (s *Server) recordMemProbeResult(ok bool) {
	s.trafficMu.Lock()
	if ok {
		s.trafficMemUnsupportedUntil = time.Time{}
	} else {
		s.trafficMemUnsupportedUntil = time.Now().Add(trafficMemRetryCooldown)
	}
	s.trafficMu.Unlock()
}

func (s *Server) sampleClashTrafficOnce(parentCtx context.Context) SbTrafficResponse {
	ctx, cancel := context.WithTimeout(parentCtx, 2200*time.Millisecond)
	defer cancel()
	base, secret, err := s.clashEndpointAndSecret(ctx)
	if err != nil {
		return SbTrafficResponse{Running: false, Error: err.Error()}
	}
	s.trafficMu.Lock()
	skipMem := time.Now().Before(s.trafficMemUnsupportedUntil)
	s.trafficMu.Unlock()
	cli := s.clashClient()
	var connUp, connDown, rateUp, rateDown, memInuse int64
	var connCount int
	var connOK, tickOK, memOK bool
	var wg sync.WaitGroup
	wg.Go(func() { connUp, connDown, connCount, connOK = cli.ConnectionsSummaryAt(ctx, base, secret) })
	wg.Go(func() {
		tickCtx, c := context.WithTimeout(ctx, 1400*time.Millisecond)
		defer c()
		var tick struct{ Up, Down int64 }
		if cli.ReadFirstStreamObjectAt(tickCtx, base, secret, "/traffic", &tick) {
			rateUp, rateDown, tickOK = tick.Up, tick.Down, true
		}
	})
	if !skipMem {
		wg.Go(func() { memInuse, memOK = probeClashMemory(ctx, cli, base, secret) })
	}
	wg.Wait()
	if connOK && !skipMem {
		s.recordMemProbeResult(memOK)
	}
	if !connOK && !tickOK {
		s.invalidateClashCache()
		return SbTrafficResponse{Running: false, Error: clashapi.ErrUnreachable.Error()}
	}
	return SbTrafficResponse{Running: true, Up: rateUp, Down: rateDown, UploadTotal: connUp, DownloadTotal: connDown, Connections: connCount, Memory: memInuse}
}

func (s *Server) startTrafficSamplerLocked() {
	if s.trafficRunning {
		return
	}
	s.trafficRunning = true
	go s.runTrafficSampler()
}

func (s *Server) runTrafficSampler() {
	streamCtx, streamCancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		streamCancel()
		wg.Wait()
		s.trafficMu.Lock()
		s.trafficRunning = false
		s.trafficMu.Unlock()
	}()
	cli := s.clashClient()
	wg.Go(func() {
		for consecutiveFail := 0; streamCtx.Err() == nil; {
			probeCtx, probeCancel := context.WithTimeout(streamCtx, 1500*time.Millisecond)
			base, secret, err := s.clashEndpointAndSecret(probeCtx)
			probeCancel()
			gotAny := false
			if err == nil {
				err = cli.StreamTrafficAt(streamCtx, base, secret, func(up, down int64) {
					gotAny = true
					s.trafficMu.Lock()
					s.trafficState.Running, s.trafficState.Up, s.trafficState.Down, s.trafficSampledAt = true, up, down, time.Now()
					s.trafficMu.Unlock()
				})
			}
			if err != nil && !gotAny {
				if consecutiveFail++; consecutiveFail >= 2 {
					return
				}
			} else {
				consecutiveFail = 0
			}
			select {
			case <-streamCtx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	})
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for consecutiveConnFail, tickCount := 0, 0; ; {
		<-ticker.C
		s.trafficMu.Lock()
		idle, skipMem := time.Since(s.trafficLastReqAt) > trafficIdleStopWindow, time.Now().Before(s.trafficMemUnsupportedUntil)
		s.trafficMu.Unlock()
		if idle {
			return
		}
		tickCount++
		ctx, cancel := context.WithTimeout(streamCtx, 1500*time.Millisecond)
		base, secret, err := s.clashEndpointAndSecret(ctx)
		if err != nil {
			cancel()
			if consecutiveConnFail++; consecutiveConnFail >= 2 {
				s.trafficMu.Lock()
				s.trafficState, s.trafficSampledAt = SbTrafficResponse{Running: false, Error: err.Error()}, time.Now()
				s.trafficMu.Unlock()
				return
			}
			continue
		}
		connUp, connDown, connCount, connOK := cli.ConnectionsSummaryAt(ctx, base, secret)
		if !connOK {
			cancel()
			if consecutiveConnFail++; consecutiveConnFail >= 2 {
				s.invalidateClashCache()
				s.trafficMu.Lock()
				s.trafficState, s.trafficSampledAt = SbTrafficResponse{Running: false, Error: clashapi.ErrUnreachable.Error()}, time.Now()
				s.trafficMu.Unlock()
				return
			}
			continue
		}
		consecutiveConnFail = 0
		var memInuse int64
		var hasMemUpdate bool
		if !skipMem && tickCount%5 == 0 {
			memInuse, hasMemUpdate = probeClashMemory(ctx, cli, base, secret)
			if !hasMemUpdate {
				s.recordMemProbeResult(false)
			}
		}
		cancel()
		s.trafficMu.Lock()
		s.trafficState.Running, s.trafficState.Error = true, ""
		s.trafficState.UploadTotal, s.trafficState.DownloadTotal, s.trafficState.Connections = connUp, connDown, connCount
		if hasMemUpdate {
			s.trafficState.Memory = memInuse
		}
		s.trafficSampledAt = time.Now()
		s.trafficMu.Unlock()
	}
}
