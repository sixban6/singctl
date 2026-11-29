// 文件职责：提供客户端智能分流预设与自定义分组 (groups.yaml) 查询、预览编译与热重载回滚接口。
package webui

import (
	"cmp"
	"context"
	"net/http"
	"os"
	"slices"
	"strings"

	"singctl/configs"
	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/singbox"
)

func (s *Server) sbConfigPath() string {
	return cmp.Or(strings.TrimSpace(s.opts.SingBoxConfigPath), constant.SingBoxConfigFile)
}

func (s *Server) sbWorkConfigPath() string {
	if strings.TrimSpace(s.opts.SingBoxWorkConfigPath) != "" {
		return strings.TrimSpace(s.opts.SingBoxWorkConfigPath)
	}
	if strings.TrimSpace(s.opts.SingBoxConfigPath) != "" {
		return ""
	}
	return constant.SingBoxWorkConfigFile
}

func (s *Server) invalidateIOSCache() {
	s.iosMu.Lock()
	s.iosCacheKey, s.iosCacheVal = "", ""
	s.iosMu.Unlock()
}

type trafficRoutingPutRequest struct {
	Reset   bool                                  `json:"reset,omitempty"`
	Replace bool                                  `json:"replace,omitempty"`
	Presets map[string]config.TrafficRuleOverride `json:"presets,omitempty"`
}

func (s *Server) handleTrafficRoutingGet(_ *http.Request) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	rawSB, _ := os.ReadFile(s.sbConfigPath())
	return singbox.BuildClientRoutingReport(s.readConfigOrEmpty(), string(rawSB)), nil
}

func (s *Server) compileAndApplyTrafficRouting(ctx context.Context, prevRules []config.TrafficCustomRule, cfg *config.Config) (bool, string, error) {
	sbPath := s.sbConfigPath()
	rawSBBytes, sbErr := os.ReadFile(sbPath)
	rawSB := string(rawSBBytes)
	if sbErr != nil || strings.TrimSpace(rawSB) == "" {
		return false, rawSB, nil
	}
	updatedJSON, convErr := singbox.ApplyTrafficRoutingWithPrevRules(rawSB, prevRules, cfg.TrafficRouting, cfg.CustomRules)
	if convErr != nil {
		return false, rawSB, httpx.Internal("编译分流规则失败: " + convErr.Error())
	}
	if applyErr := singbox.ApplyLiveSingBoxConfig(ctx, sbPath, s.sbWorkConfigPath(), updatedJSON, "routing"); applyErr != nil {
		return false, rawSB, httpx.BadRequest("应用配置或 sing-box 校验失败: " + applyErr.Error())
	}
	if baseRaw, bErr := singbox.LoadBaseSnapshot(sbPath); bErr == nil && strings.TrimSpace(baseRaw) != "" {
		if updatedBase, uErr := singbox.ApplyTrafficRoutingWithPrevRules(baseRaw, prevRules, cfg.TrafficRouting, cfg.CustomRules); uErr == nil {
			_ = singbox.SaveBaseSnapshot(sbPath, updatedBase)
		}
	}
	return true, updatedJSON, nil
}

func (s *Server) handleTrafficRoutingPut(r *http.Request, body trafficRoutingPutRequest) (any, error) {
	sbPath := s.sbConfigPath()
	var applied bool
	var liveJSON string
	var prevRules []config.TrafficCustomRule
	cfg, err := s.updateConfigTx(configTxOptions{
		InvalidateIOS: true, SaveErrPrefix: "保存 singctl.yaml 失败: ",
		LiveApply: func(cfg *config.Config) error {
			var applyErr error
			applied, liveJSON, applyErr = s.compileAndApplyTrafficRouting(r.Context(), prevRules, cfg)
			return applyErr
		},
	}, func(cfg *config.Config) error {
		prevRules = slices.Clone(cfg.TrafficRouting.Rules)
		rawSBBytes, sbErr := os.ReadFile(sbPath)
		rawSB := string(rawSBBytes)
		groups, _ := singbox.InspectClientRoutingOutbounds(rawSB)
		groupTags := make([]string, len(groups))
		for i, g := range groups {
			groupTags[i] = g.Tag
		}
		nextPresets, valErr := mergeTrafficRoutingPresets(cfg, body, sbErr == nil && strings.TrimSpace(rawSB) != "", groupTags)
		if valErr != nil {
			return valErr
		}
		cfg.TrafficRouting = config.TrafficRoutingConfig{Presets: nextPresets, Rules: slices.Clone(prevRules)}.Normalized()
		return nil
	})
	if err != nil {
		return nil, err
	}
	msg := "分流策略已保存并触发热重载生效"
	if body.Reset {
		msg = "已恢复默认推荐分流策略并热重载生效"
	} else if !applied {
		msg = "分流策略已保存，将在下次生成 sing-box 配置时生效"
	}
	return map[string]any{"ok": true, "applied": applied, "message": msg, "report": singbox.BuildClientRoutingReport(cfg, liveJSON)}, nil
}

func mergeTrafficRoutingPresets(cfg *config.Config, body trafficRoutingPutRequest, hasLiveSB bool, groupTags []string) (map[string]config.TrafficRuleOverride, error) {
	nextPresets := make(map[string]config.TrafficRuleOverride)
	if body.Reset {
		return nextPresets, nil
	}
	if !body.Replace {
		for k, v := range cfg.TrafficRouting.Normalized().Presets {
			nextPresets[k] = v
		}
	}
	for rawID, ov := range body.Presets {
		id := strings.ToLower(strings.TrimSpace(rawID))
		preset, ok := singbox.LookupClientRoutingPreset(id)
		if !ok {
			return nil, httpx.BadRequest("未知的分流预设项: " + rawID)
		}
		cleanOutbound, err := config.CleanTrafficOutboundName(ov.Outbound)
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		if cleanOutbound != "" && hasLiveSB && !slices.Contains(groupTags, cleanOutbound) {
			return nil, httpx.BadRequest("当前 sing-box 配置中不存在策略组: " + cleanOutbound)
		}
		defOutbound := singbox.ResolvePresetDefaultOutbound(preset.PreferVPS, preset.PreferAuto, groupTags)
		prev := nextPresets[id]
		mergedEnabled := preset.DefaultOn
		if prev.Enabled != nil {
			mergedEnabled = *prev.Enabled
		}
		if ov.Enabled != nil {
			mergedEnabled = *ov.Enabled
		}
		mergedOutbound := cmp.Or(cleanOutbound, prev.Outbound)
		isDefOut := mergedOutbound == "" || mergedOutbound == defOutbound
		if mergedEnabled == preset.DefaultOn && isDefOut {
			delete(nextPresets, id)
			continue
		}
		outCopy := mergedOutbound
		if isDefOut {
			outCopy = ""
		}
		nextPresets[id] = config.TrafficRuleOverride{Enabled: &mergedEnabled, Outbound: outCopy}
	}
	return nextPresets, nil
}

type GroupTemplateSnippet struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
}

var builtinGroupTemplates = []GroupTemplateSnippet{
	{
		ID: "region_pools", Name: "常用地区测速池 (#HK / #JP / #SG / #US)",
		Description: "按语义宏自动归类港/日/新/美节点并开启自动测速择优，自动挂载进 Proxy 与分流中心",
		Content:     "version: 1\nmode: merge\n\ngroups:\n  - name: \"#HK\"\n    type: urltest\n    match: [\"@hk\"]\n    exclude: [\"@high_rate\"]\n    tolerance: 50\n  - name: \"#JP\"\n    type: urltest\n    match: [\"@jp\"]\n    exclude: [\"@high_rate\"]\n    tolerance: 50\n  - name: \"#SG\"\n    type: urltest\n    match: [\"@sg\"]\n    exclude: [\"@high_rate\"]\n    tolerance: 50\n  - name: \"#US\"\n    type: urltest\n    match: [\"@us\"]\n    exclude: [\"@high_rate\"]\n    tolerance: 80\n",
	},
	{
		ID: "streaming_split", Name: "流媒体专享组合组 (Streaming)",
		Description: "构建港/日/新子池并组合出独立的 Streaming 业务组，可在「智能分流中心」一键绑定 Netflix / YouTube",
		Content:     "version: 1\nmode: merge\n\ngroups:\n  - name: \"Streaming\"\n    type: selector\n    use: [\"#SG\", \"#JP\", \"#HK\", \"#VPS\"]\n    default: \"#SG\"\n    attach_to: []\n  - name: \"#SG\"\n    type: urltest\n    match: [\"@sg\"]\n    exclude: [\"@high_rate\"]\n  - name: \"#JP\"\n    type: urltest\n    match: [\"@jp\"]\n    exclude: [\"@high_rate\"]\n  - name: \"#HK\"\n    type: urltest\n    match: [\"@hk\"]\n    exclude: [\"@high_rate\"]\n",
	},
	{
		ID: "self_and_backup", Name: "自建协议筛选 + 看门狗主备容灾",
		Description: "按协议/订阅源精准圈选节点，并开启 failover 交由看门狗自动故障切换与恢复回切",
		Content:     "version: 1\nmode: merge\n\ngroups:\n  - name: \"#Self-Hy2\"\n    type: selector\n    match: [\"@self\"]\n    protocol: [\"hysteria2\"]\n  - name: \"WorkVIP\"\n    type: selector\n    use: [\"#Self-Hy2\", \"#VPS\", \"#Auto\"]\n    default: \"#Self-Hy2\"\n    failover: true\n",
	},
}

type GroupsGetResponse struct {
	Path          string                       `json:"path"`
	Exists        bool                         `json:"exists"`
	Content       string                       `json:"content"`
	HasLiveConfig bool                         `json:"hasLiveConfig"`
	Macros        []config.GroupMacroInfo      `json:"macros"`
	Templates     []GroupTemplateSnippet       `json:"templates"`
	Preview       *singbox.GroupsPreviewReport `json:"preview,omitempty"`
	ParseError    string                       `json:"parseError,omitempty"`
}

type GroupsPreviewRequest struct {
	Content string `json:"content"`
}

type GroupsPutRequest struct {
	Content string `json:"content"`
	Reset   bool   `json:"reset,omitempty"`
}

func (s *Server) handleGroupsGet(_ *http.Request) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	gPath := config.GroupsPathForConfig(configPathFor(s))
	rawDisk, readErr := os.ReadFile(gPath)
	exists := readErr == nil
	content := string(configs.DefaultGroupsYAML)
	if exists {
		content = string(rawDisk)
	}
	rawSBBytes, sbErr := os.ReadFile(s.sbConfigPath())
	rawSB := string(rawSBBytes)
	hasLiveSB := sbErr == nil && strings.TrimSpace(rawSB) != ""
	resp := GroupsGetResponse{
		Path: gPath, Exists: exists, Content: content, HasLiveConfig: hasLiveSB,
		Macros: config.BuiltinGroupMacros(), Templates: builtinGroupTemplates,
	}
	parsed, parseErr := config.ParseGroupsYAML([]byte(content))
	if parseErr != nil {
		resp.ParseError = parseErr.Error()
		parsed = &config.GroupsConfig{Version: 1, Mode: config.GroupsModeMerge}
	}
	if hasLiveSB {
		if _, preview, compErr := singbox.RecompileLiveConfigWithGroups(rawSB, cfg, parsed, ""); compErr != nil && resp.ParseError == "" {
			resp.ParseError = compErr.Error()
		} else {
			resp.Preview = preview
		}
	}
	return resp, nil
}

func (s *Server) handleGroupsPreviewPost(_ *http.Request, body GroupsPreviewRequest) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	parsed, err := config.ParseGroupsYAML([]byte(body.Content))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}
	rawSBBytes, sbErr := os.ReadFile(s.sbConfigPath())
	rawSB := string(rawSBBytes)
	if sbErr != nil || strings.TrimSpace(rawSB) == "" {
		return map[string]any{"ok": true, "hasLiveConfig": false, "preview": &singbox.GroupsPreviewReport{Mode: parsed.EffectiveMode()}}, nil
	}
	_, preview, compErr := singbox.RecompileLiveConfigWithGroups(rawSB, cfg, parsed, "")
	if compErr != nil {
		return map[string]any{"ok": false, "error": compErr.Error()}, nil
	}
	return map[string]any{"ok": true, "hasLiveConfig": true, "preview": preview}, nil
}

func (s *Server) handleGroupsPut(r *http.Request, body GroupsPutRequest) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	gPath := config.GroupsPathForConfig(configPathFor(s))
	prevDiskBytes, prevDiskErr := os.ReadFile(gPath)
	targetGC := &config.GroupsConfig{Version: 1, Mode: config.GroupsModeMerge}
	savedContent := string(configs.DefaultGroupsYAML)
	if !body.Reset {
		parsed, err := config.ParseGroupsYAML([]byte(body.Content))
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		targetGC, savedContent = parsed, body.Content
	}
	sbPath := s.sbConfigPath()
	rawSBBytes, sbErr := os.ReadFile(sbPath)
	rawSB := string(rawSBBytes)
	hasLiveSB := sbErr == nil && strings.TrimSpace(rawSB) != ""
	var updatedJSON string
	var preview *singbox.GroupsPreviewReport
	if hasLiveSB {
		var compErr error
		if updatedJSON, preview, compErr = singbox.RecompileLiveConfigWithGroups(rawSB, cfg, targetGC, ""); compErr != nil {
			return nil, httpx.BadRequest(compErr.Error())
		}
	}
	if body.Reset {
		_ = os.Remove(gPath)
	} else if _, err := config.SaveGroupsFile(gPath, []byte(savedContent)); err != nil {
		return nil, httpx.Internal(err.Error())
	}
	applied, liveJSON := false, rawSB
	if hasLiveSB {
		if applyErr := singbox.ApplyLiveSingBoxConfig(r.Context(), sbPath, s.sbWorkConfigPath(), updatedJSON, "groups"); applyErr != nil {
			if prevDiskErr == nil {
				_ = fsx.WriteAtomic0600(gPath, prevDiskBytes)
			} else {
				_ = os.Remove(gPath)
			}
			return nil, httpx.BadRequest("sing-box 校验或热重载失败: " + applyErr.Error())
		}
		if baseRaw, bErr := singbox.LoadBaseSnapshot(sbPath); bErr == nil && strings.TrimSpace(baseRaw) != "" {
			if updatedBase, _, uErr := singbox.RecompileLiveConfigWithGroups(baseRaw, cfg, targetGC, ""); uErr == nil {
				_ = singbox.SaveBaseSnapshot(sbPath, updatedBase)
			}
		}
		applied, liveJSON = true, updatedJSON
	}
	s.invalidateIOSCache()
	_ = daemon.NotifyReload()
	msg := "分组配置 (groups.yaml) 已保存并无损热重载生效"
	if body.Reset {
		msg = "已移除自定义分组并恢复默认内置策略组"
	} else if !applied {
		msg = "分组配置 (groups.yaml) 已保存，将在下次生成 sing-box 配置时生效"
	}
	return map[string]any{
		"ok": true, "exists": !body.Reset, "applied": applied, "content": savedContent,
		"message": msg, "preview": preview, "routingReport": singbox.BuildClientRoutingReport(cfg, liveJSON),
	}, nil
}
