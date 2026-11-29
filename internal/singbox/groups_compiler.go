// 文件职责：实现客户端策略组（groups.yaml）强类型编译流水线、拓扑环路检测、悬空引用自愈、预览报告与在线重编译。
package singbox

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/sixban6/singgen/pkg/singgen"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"singctl/internal/config"
	log "singctl/internal/logger"
	"singctl/internal/singbox/sboption"
	"slices"
	"strings"
)

const (
	DefaultURLTestURL       = "https://captive.apple.com/hotspot-detect.html"
	defaultURLTestURL       = DefaultURLTestURL
	defaultURLTestInterval  = "3m"
	defaultURLTestTolerance = 80
	builtinExcludeKeywords  = `网站|地址|剩余|过期|时间|有效|官网|流量|到期`
	builtinAutoExcludeRegex = `网站|地址|剩余|过期|时间|有效|官网|流量|到期|[2-9]倍|[0-9]{2,}倍|倍率|[2-9][xX]|[xX][2-9]`
)

var (
	builtinVPSRe      = regexp.MustCompile(`(?i)sec_`)
	builtinAutoExRe   = regexp.MustCompile(`(?i)(` + builtinAutoExcludeRegex + `)`)
	builtinNodesEx    = regexp.MustCompile(`(?i)(` + builtinExcludeKeywords + `)`)
	builtinGroupNames = []string{"Proxy", "AI", "#VPS", "#Auto", "#Nodes"}
)

type LeafOutboundInfo struct {
	Tag  string   `json:"tag"`
	Type string   `json:"type"`
	Subs []string `json:"subs,omitempty"`
}
type CompiledGroupPreview struct {
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Builtin        bool     `json:"builtin"`
	Customized     bool     `json:"customized"`
	FallbackUsed   bool     `json:"fallbackUsed,omitempty"`
	FallbackTag    string   `json:"fallbackTag,omitempty"`
	Default        string   `json:"default,omitempty"`
	AttachedTo     []string `json:"attachedTo,omitempty"`
	Failover       bool     `json:"failover,omitempty"`
	Members        []string `json:"members"`
	LeafMatchCount int      `json:"leafMatchCount"`
	TotalCount     int      `json:"totalCount"`
}
type GroupsPreviewReport struct {
	Mode            string                 `json:"mode"`
	DefaultOutbound string                 `json:"defaultOutbound,omitempty"`
	DNSDetour       string                 `json:"dnsDetour,omitempty"`
	TotalLeafNodes  int                    `json:"totalLeafNodes"`
	LeafNodes       []LeafOutboundInfo     `json:"leafNodes"`
	SubNames        []string               `json:"subNames,omitempty"`
	Groups          []CompiledGroupPreview `json:"groups"`
	Warnings        []string               `json:"warnings,omitempty"`
}

func isNonLeafOutboundType(obType string) bool {
	switch strings.ToLower(strings.TrimSpace(obType)) {
	case "selector", "urltest", "direct", "block", "dns":
		return true
	}
	return false
}
func ResolveSubNodeOrigins(cfg *config.Config, cacheDir string) map[string][]string {
	if cfg == nil || len(cfg.Subs) == 0 {
		return nil
	}
	if len(cfg.Subs) == 1 {
		return map[string][]string{"*": {cmp.Or(strings.TrimSpace(cfg.Subs[0].Name), "main")}}
	}
	dir := cmp.Or(strings.TrimSpace(cacheDir), singgen.DefaultCacheDir())
	if dir == "" {
		return nil
	}
	origins, ctx := make(map[string][]string), context.Background()
	for _, sub := range cfg.Subs {
		subName, subURL := strings.TrimSpace(sub.Name), strings.TrimSpace(sub.URL)
		if subName == "" || subURL == "" {
			continue
		}
		sum := sha256.Sum256([]byte(subURL))
		cacheFile := filepath.Join(dir, hex.EncodeToString(sum[:16])+".sub")
		if _, err := os.Stat(cacheFile); err != nil {
			continue
		}
		for _, tag := range collectSubNodeTagsFromCache(ctx, sub, cacheFile) {
			if !slices.Contains(origins[tag], subName) {
				origins[tag] = append(origins[tag], subName)
			}
		}
	}
	return origins
}
func collectSubNodeTagsFromCache(ctx context.Context, sub config.Subscription, cacheFile string) []string {
	opts := []singgen.Option{singgen.WithEmojiRemoval(sub.RemoveEmoji)}
	if hasSubNodeRules(sub) {
		if fp, err := newRuleFilteringParser(sub, nil); err == nil {
			if res, err := singgen.NewPipeline(singgen.WithPipelineOptions(opts...), singgen.WithCustomParser(fp)).Execute(ctx, cacheFile); err == nil && res != nil {
				var tags []string
				for _, ob := range res.Outbounds {
					if ob.Tag != "" && !isNonLeafOutboundType(ob.Type) {
						tags = append(tags, ob.Tag)
					}
				}
				return tags
			}
		}
	}
	nodes, err := singgen.ParseNodes(ctx, cacheFile, opts...)
	if err != nil {
		return nil
	}
	tags := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if tag := strings.TrimSpace(n.Tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}
func extractSubNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Subs))
	for i, s := range cfg.Subs {
		n := strings.TrimSpace(s.Name)
		if n == "" && len(cfg.Subs) == 1 && i == 0 {
			n = "main"
		}
		if n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}
func nodeBelongsToSubs(tag string, subOrigins map[string][]string) []string {
	if len(subOrigins) == 0 {
		return nil
	}
	if wildcard, ok := subOrigins["*"]; ok {
		return slices.Clone(wildcard)
	}
	if list, ok := subOrigins[tag]; ok {
		return slices.Clone(list)
	}
	if idx := strings.LastIndexByte(tag, '_'); idx > 0 {
		if list, ok := subOrigins[tag[:idx]]; ok {
			return slices.Clone(list)
		}
	}
	return nil
}
func partitionBuiltinLeafPools(leafTags []string) (vpsMembers, autoMembers, nodeMembers []string) {
	for _, tag := range leafTags {
		if builtinVPSRe.MatchString(tag) {
			vpsMembers = append(vpsMembers, tag)
		}
		if !builtinAutoExRe.MatchString(tag) {
			autoMembers = append(autoMembers, tag)
		}
		if !builtinNodesEx.MatchString(tag) {
			nodeMembers = append(nodeMembers, tag)
		}
	}
	if len(autoMembers) == 0 && len(leafTags) > 0 {
		autoMembers = slices.Clone(leafTags)
	}
	if len(nodeMembers) == 0 && len(leafTags) > 0 {
		nodeMembers = slices.Clone(leafTags)
	}
	return vpsMembers, autoMembers, nodeMembers
}
func buildStandardBuiltinSkeleton(leafTags []string) []sboption.Outbound {
	vpsMembers, autoMembers, nodeMembers := partitionBuiltinLeafPools(leafTags)
	var proxyCands, aiCands []string
	var pools []sboption.Outbound
	if len(vpsMembers) > 0 {
		proxyCands, aiCands = append(proxyCands, "#VPS"), append(aiCands, "#VPS")
		pools = append(pools, sboption.Outbound{Tag: "#VPS", Type: "selector", Outbounds: vpsMembers})
	}
	if len(autoMembers) > 0 {
		proxyCands = append(proxyCands, "#Auto")
		pools = append(pools, sboption.Outbound{Tag: "#Auto", Type: "urltest", Outbounds: autoMembers, URL: defaultURLTestURL, Interval: defaultURLTestInterval, Tolerance: defaultURLTestTolerance, InterruptExistConnections: new(false)})
	}
	if len(nodeMembers) > 0 {
		proxyCands, aiCands = append(proxyCands, "#Nodes"), append(aiCands, "#Nodes")
		pools = append(pools, sboption.Outbound{Tag: "#Nodes", Type: "selector", Outbounds: nodeMembers})
	}
	if slices.Contains(proxyCands, "#Auto") {
		aiCands = append(aiCands, "#Auto")
	}
	proxyCands = append(proxyCands, "#DC")
	if len(aiCands) == 0 {
		aiCands = append(aiCands, "#DC")
	}
	return append([]sboption.Outbound{
		{Tag: "Proxy", Type: "selector", Outbounds: proxyCands, InterruptExistConnections: new(true)},
		{Tag: "AI", Type: "selector", Outbounds: aiCands, InterruptExistConnections: new(true)},
	}, pools...)
}

type classifiedOutbounds struct {
	existingGroups, leafOutbounds, specialOutbounds []sboption.Outbound
	leafInfos                                       []LeafOutboundInfo
	leafSet                                         map[string]LeafOutboundInfo
	specialTags, endpointTags                       map[string]bool
	directFallback                                  string
}

func classifyDocOutbounds(doc *sboption.Document, subOrigins map[string][]string) classifiedOutbounds {
	c := classifiedOutbounds{leafSet: make(map[string]LeafOutboundInfo), specialTags: make(map[string]bool), endpointTags: make(map[string]bool), directFallback: "#DC"}
	for _, ob := range doc.Outbounds {
		tag, typ := strings.TrimSpace(ob.Tag), strings.ToLower(strings.TrimSpace(ob.Type))
		if tag == "" {
			continue
		}
		switch typ {
		case "selector", "urltest":
			c.existingGroups = append(c.existingGroups, ob.Clone())
		case "direct", "block", "dns":
			c.specialOutbounds = append(c.specialOutbounds, ob.Clone())
			c.specialTags[tag] = true
		default:
			c.leafOutbounds = append(c.leafOutbounds, ob)
			normProto, _ := config.NormalizeOutboundProtocol(typ)
			info := LeafOutboundInfo{Tag: tag, Type: cmp.Or(normProto, typ), Subs: nodeBelongsToSubs(tag, subOrigins)}
			c.leafInfos, c.leafSet[tag] = append(c.leafInfos, info), info
		}
	}
	if !c.specialTags["#DC"] {
		foundDirect := false
		for _, sp := range c.specialOutbounds {
			if strings.EqualFold(sp.Type, "direct") {
				c.directFallback, foundDirect = sp.Tag, true
				break
			}
		}
		if !foundDirect {
			c.specialOutbounds = append(c.specialOutbounds, sboption.Outbound{Tag: "#DC", Type: "direct"})
			c.specialTags["#DC"] = true
		}
	}
	for _, ep := range doc.Endpoints {
		if t := strings.TrimSpace(ep.Tag); t != "" {
			c.endpointTags[t] = true
		}
	}
	return c
}
func leafMatchesGroupSpec(leaf LeafOutboundInfo, spec config.GroupSpec, matchRe, excludeRe *regexp.Regexp) bool {
	if len(spec.FromSub) > 0 && !slices.ContainsFunc(spec.FromSub, func(want string) bool {
		t := strings.TrimSpace(want)
		return slices.ContainsFunc(leaf.Subs, func(got string) bool { return strings.EqualFold(t, got) })
	}) {
		return false
	}
	if len(spec.Protocol) > 0 && !slices.ContainsFunc(spec.Protocol, func(want string) bool { return strings.EqualFold(want, leaf.Type) }) {
		return false
	}
	return (excludeRe == nil || !excludeRe.MatchString(leaf.Tag)) && (matchRe == nil || matchRe.MatchString(leaf.Tag))
}
func collectGroupSpecMembers(spec config.GroupSpec, prevMembers []string, leafInfos []LeafOutboundInfo, matchRe, excludeRe *regexp.Regexp, validTargetExists func(string) bool, report *GroupsPreviewReport) []string {
	name := spec.EffectiveName()
	var members []string
	addMember := func(m string) {
		if m = strings.TrimSpace(m); m != "" && m != name && !slices.Contains(members, m) {
			members = append(members, m)
		}
	}
	usedAll := false
	for _, u := range spec.Use {
		if u == "{all}" {
			usedAll = true
		} else if validTargetExists(u) {
			addMember(u)
		} else {
			report.Warnings = append(report.Warnings, fmt.Sprintf("分组 [%s] 引用的目标 %q 当前不存在，已自动跳过", name, u))
		}
	}
	hasFilter := len(spec.EffectiveMatch()) > 0 || len(spec.Exclude) > 0 || len(spec.FromSub) > 0 || len(spec.Protocol) > 0
	if !hasFilter && !usedAll {
		if len(spec.Use) > 0 {
			return members
		}
		if len(prevMembers) > 0 {
			for _, pm := range prevMembers {
				if validTargetExists(pm) {
					addMember(pm)
				}
			}
			return members
		}
	}
	for _, leaf := range leafInfos {
		if leafMatchesGroupSpec(leaf, spec, matchRe, excludeRe) {
			addMember(leaf.Tag)
		}
	}
	return members
}
func resolveEmptyGroupFallback(name, rawFallback, directFallback string, validTargetExists func(string) bool, fallbackInfo map[string]string, report *GroupsPreviewReport) string {
	chosen := directFallback
	for _, cand := range []string{strings.TrimSpace(rawFallback), "#Auto", "#VPS", directFallback} {
		if cand != "" && cand != name && validTargetExists(cand) {
			chosen = cand
			break
		}
	}
	fallbackInfo[name] = chosen
	report.Warnings = append(report.Warnings, fmt.Sprintf("分组 [%s] 当前匹配到 0 个节点，已自动启用防断网兜底出站 [%s]", name, chosen))
	return chosen
}
func resolveInterruptFlag(specFlag, prevFlag *bool, defaultFalse bool) *bool {
	if v := cmp.Or(specFlag, prevFlag); v != nil {
		return new(*v)
	}
	if defaultFalse {
		return new(false)
	}
	return nil
}
func compileSingleGroupSpec(spec config.GroupSpec, prevGroup sboption.Outbound, leafInfos []LeafOutboundInfo, directFallback string, validTargetExists func(string) bool, fallbackInfo map[string]string, report *GroupsPreviewReport) (sboption.Outbound, error) {
	matchRe, err := config.CompileGroupMatcher(spec.EffectiveMatch())
	if err != nil {
		return sboption.Outbound{}, err
	}
	excludeRe, err := config.CompileGroupMatcher(spec.Exclude)
	if err != nil {
		return sboption.Outbound{}, err
	}
	name := spec.EffectiveName()
	members := collectGroupSpecMembers(spec, prevGroup.Outbounds, leafInfos, matchRe, excludeRe, validTargetExists, report)
	if len(members) == 0 {
		members = []string{resolveEmptyGroupFallback(name, spec.Fallback, directFallback, validTargetExists, fallbackInfo, report)}
	}
	out := sboption.Outbound{Tag: name, Type: spec.EffectiveType(), Outbounds: members}
	if out.Type == config.GroupTypeURLTest {
		out.URL = cmp.Or(strings.TrimSpace(spec.URL), prevGroup.URL, defaultURLTestURL)
		out.Interval = cmp.Or(strings.TrimSpace(spec.Interval), prevGroup.Interval, defaultURLTestInterval)
		out.Tolerance = cmp.Or(spec.Tolerance, prevGroup.Tolerance, defaultURLTestTolerance)
		out.InterruptExistConnections = resolveInterruptFlag(spec.InterruptExistConnections, prevGroup.InterruptExistConnections, true)
		return out, nil
	}
	out.InterruptExistConnections = resolveInterruptFlag(spec.InterruptExistConnections, prevGroup.InterruptExistConnections, false)
	if wantDefault := cmp.Or(strings.TrimSpace(spec.Default), prevGroup.Default); wantDefault != "" {
		if slices.Contains(out.Outbounds, wantDefault) {
			out.Default = wantDefault
		} else if strings.TrimSpace(spec.Default) != "" {
			report.Warnings = append(report.Warnings, fmt.Sprintf("分组 [%s] 指定的 default=%q 不在候选列表中，已自动忽略", out.Tag, spec.Default))
		}
	}
	return out, nil
}
func CompileGroupsIntoConfigJSON(rawJSON string, gc *config.GroupsConfig, subOrigins map[string][]string, subNames []string) (string, *GroupsPreviewReport, error) {
	var report *GroupsPreviewReport
	out, _, err := patchDocumentJSON(rawJSON, marshalPretty, false, "解析 sing-box JSON 失败", func(doc *sboption.Document) (bool, error) {
		var mutated bool
		var cErr error
		report, mutated, cErr = compileGroupsIntoDoc(doc, gc, subOrigins, subNames)
		return mutated, cErr
	})
	return out, report, err
}
func seedWorkingGroups(mode string, existingGroups []sboption.Outbound, specs []config.GroupSpec) (workingGroups []sboption.Outbound, idxByName map[string]int, userSet map[string]config.GroupSpec, newOrder []string) {
	idxByName = make(map[string]int)
	if mode == config.GroupsModeMerge {
		for _, eg := range existingGroups {
			idxByName[eg.Tag] = len(workingGroups)
			workingGroups = append(workingGroups, eg.Clone())
		}
	}
	userSet, newOrder = make(map[string]config.GroupSpec, len(specs)), make([]string, 0, len(specs))
	for _, spec := range specs {
		name := spec.EffectiveName()
		userSet[name] = spec
		if _, exists := idxByName[name]; !exists {
			idxByName[name] = len(workingGroups)
			workingGroups = append(workingGroups, sboption.Outbound{Tag: name, Type: spec.EffectiveType()})
			newOrder = append(newOrder, name)
		}
	}
	return workingGroups, idxByName, userSet, newOrder
}
func compileGroupsIntoDoc(doc *sboption.Document, gc *config.GroupsConfig, subOrigins map[string][]string, subNames []string) (*GroupsPreviewReport, bool, error) {
	cls := classifyDocOutbounds(doc, subOrigins)
	report := &GroupsPreviewReport{Mode: gc.EffectiveMode(), TotalLeafNodes: len(cls.leafInfos), LeafNodes: cls.leafInfos, SubNames: subNames}
	var (
		workingGroups  []sboption.Outbound
		userGroupSet   map[string]config.GroupSpec
		customizedSet  map[string]bool
		fallbackInfo   map[string]string
		attachedRecord map[string][]string
		mutated        bool
	)
	if gc == nil || gc.IsEmpty() {
		workingGroups = cls.existingGroups
	} else {
		mode := gc.EffectiveMode()
		var groupIndexByName map[string]int
		var newUserGroupOrder []string
		workingGroups, groupIndexByName, userGroupSet, newUserGroupOrder = seedWorkingGroups(mode, cls.existingGroups, gc.Groups)
		validTargetExists := func(tag string) bool {
			_, isGrp := groupIndexByName[tag]
			_, isLeaf := cls.leafSet[tag]
			return isGrp || isLeaf || cls.specialTags[tag] || cls.endpointTags[tag]
		}
		customizedSet, fallbackInfo, attachedRecord = make(map[string]bool, len(gc.Groups)), make(map[string]string), make(map[string][]string)
		for _, spec := range gc.Groups {
			name := spec.EffectiveName()
			customizedSet[name] = true
			idx := groupIndexByName[name]
			compiledGrp, err := compileSingleGroupSpec(spec, workingGroups[idx], cls.leafInfos, cls.directFallback, validTargetExists, fallbackInfo, report)
			if err != nil {
				return nil, false, err
			}
			workingGroups[idx] = compiledGrp
		}
		if mode == config.GroupsModeMerge {
			attachUserGroupsToParents(workingGroups, groupIndexByName, newUserGroupOrder, userGroupSet, cls.directFallback, attachedRecord)
			workingGroups = orderCompiledGroupOutbounds(workingGroups)
		}
		if cyclePath := detectOutboundCycle(workingGroups); len(cyclePath) > 0 {
			return nil, false, fmt.Errorf("策略组引用存在循环依赖: %s", strings.Join(cyclePath, " -> "))
		}
		doc.Outbounds = append(append(append(make([]sboption.Outbound, 0, len(workingGroups)+len(cls.leafOutbounds)+len(cls.specialOutbounds)), workingGroups...), cls.leafOutbounds...), cls.specialOutbounds...)
		mutated = true
	}
	prevWarns := len(report.Warnings)
	validAllTags := buildValidTagSet(workingGroups, cls.leafOutbounds, cls.specialTags, cls.endpointTags)
	healDanglingOutboundRefsInDoc(doc, validAllTags, resolvePrimaryGroupTag(validAllTags, workingGroups, cls.directFallback), cls.directFallback, report)
	report.DefaultOutbound, report.DNSDetour = extractEffectiveRoutingConventionsFromDoc(doc, cls.directFallback)
	report.Groups = buildPreviewFromGroupOutbounds(workingGroups, cls.leafSet, customizedSet, fallbackInfo, attachedRecord)
	for i := range report.Groups {
		if spec, ok := userGroupSet[report.Groups[i].Name]; ok && spec.Failover && report.Groups[i].Type == config.GroupTypeSelector {
			report.Groups[i].Failover = true
		}
	}
	return report, mutated || len(report.Warnings) > prevWarns, nil
}
func buildValidTagSet(groups, leaves []sboption.Outbound, specialTags, endpointTags map[string]bool) map[string]bool {
	valid := make(map[string]bool, len(groups)+len(leaves)+len(specialTags)+len(endpointTags))
	for _, list := range [][]sboption.Outbound{groups, leaves} {
		for _, ob := range list {
			valid[ob.Tag] = true
		}
	}
	maps.Copy(valid, specialTags)
	maps.Copy(valid, endpointTags)
	return valid
}
func resolvePrimaryGroupTag(validTags map[string]bool, groups []sboption.Outbound, directFallback string) string {
	if validTags["Proxy"] {
		return "Proxy"
	}
	if len(groups) > 0 {
		return groups[0].Tag
	}
	return directFallback
}
func attachUserGroupsToParents(workingGroups []sboption.Outbound, groupIndexByName map[string]int, newUserGroupOrder []string, userGroupSet map[string]config.GroupSpec, directFallback string, attachedRecord map[string][]string) {
	for _, newName := range newUserGroupOrder {
		var targets []string
		if spec := userGroupSet[newName]; spec.AttachTo.Set {
			targets = spec.AttachTo.Items
		} else if _, hasProxy := groupIndexByName["Proxy"]; hasProxy {
			targets = []string{"Proxy"}
		}
		for _, parentTag := range targets {
			pIdx, exists := groupIndexByName[parentTag]
			if !exists || parentTag == newName || !strings.EqualFold(workingGroups[pIdx].Type, config.GroupTypeSelector) {
				continue
			}
			if !slices.Contains(workingGroups[pIdx].Outbounds, newName) {
				workingGroups[pIdx].Outbounds = insertGroupBeforeNodesOrDirect(workingGroups[pIdx].Outbounds, newName, directFallback)
			}
			attachedRecord[newName] = append(attachedRecord[newName], parentTag)
		}
	}
}
func insertGroupBeforeNodesOrDirect(members []string, newGroup, directTag string) []string {
	if i := slices.IndexFunc(members, func(m string) bool { return m == "#Nodes" || m == directTag }); i >= 0 {
		return slices.Insert(slices.Clone(members), i, newGroup)
	}
	return append(slices.Clone(members), newGroup)
}
func orderCompiledGroupOutbounds(groups []sboption.Outbound) []sboption.Outbound {
	var top, hash []sboption.Outbound
	for _, g := range groups {
		if strings.HasPrefix(g.Tag, "#") {
			hash = append(hash, g)
		} else {
			top = append(top, g)
		}
	}
	return append(top, hash...)
}
func detectOutboundCycle(groups []sboption.Outbound) []string {
	adj, names := make(map[string][]string, len(groups)), make([]string, 0, len(groups))
	for _, g := range groups {
		names, adj[g.Tag] = append(names, g.Tag), g.Outbounds
	}
	state := make(map[string]int, len(groups))
	var stack []string
	var dfs func(string) []string
	dfs = func(u string) []string {
		state[u] = 1
		stack = append(stack, u)
		for _, v := range adj[u] {
			if _, isGroup := adj[v]; !isGroup {
				continue
			}
			if state[v] == 1 {
				return append(slices.Clone(stack[slices.Index(stack, v):]), v)
			}
			if state[v] == 0 {
				if cyc := dfs(v); len(cyc) > 0 {
					return cyc
				}
			}
		}
		stack, state[u] = stack[:len(stack)-1], 2
		return nil
	}
	for _, name := range names {
		if state[name] == 0 {
			if cyc := dfs(name); len(cyc) > 0 {
				return cyc
			}
		}
	}
	return nil
}
func healDanglingOutboundRefsInDoc(doc *sboption.Document, validTags map[string]bool, primaryGroup, directTag string, report *GroupsPreviewReport) {
	if doc.Route != nil {
		if finalTag := strings.TrimSpace(doc.Route.Final); finalTag != "" && !validTags[finalTag] {
			doc.Route.Final = primaryGroup
			report.Warnings = append(report.Warnings, fmt.Sprintf("route.final 原引用 [%s] 已不存在，已自动重绑定至 [%s]", finalTag, primaryGroup))
		}
		for i := range doc.Route.Rules {
			ob := strings.TrimSpace(doc.Route.Rules[i].Outbound)
			if ob == "" || validTags[ob] {
				continue
			}
			rep := primaryGroup
			if ob == "direct" {
				rep = directTag
			}
			doc.Route.Rules[i].Outbound = rep
			report.Warnings = append(report.Warnings, fmt.Sprintf("路由规则原出站 [%s] 已不存在，已自动重绑定至 [%s]", ob, rep))
		}
	}
	if doc.DNS != nil {
		for i := range doc.DNS.Servers {
			detour := strings.TrimSpace(doc.DNS.Servers[i].Detour)
			if detour == "" || validTags[detour] {
				continue
			}
			serverTag := cmp.Or(strings.TrimSpace(doc.DNS.Servers[i].Tag), "dns")
			detourRep, warnMsg := "", fmt.Sprintf("DNS [%s] 原出口 [%s] 已不存在，已自动回退为直连", serverTag, detour)
			if primaryGroup != directTag {
				detourRep, warnMsg = primaryGroup, fmt.Sprintf("DNS [%s] 原出口 [%s] 已不存在，已自动跟随默认兜底组 [%s]", serverTag, detour, primaryGroup)
			}
			doc.DNS.Servers[i].Detour = detourRep
			report.Warnings = append(report.Warnings, warnMsg)
		}
	}
}
func extractEffectiveRoutingConventionsFromDoc(doc *sboption.Document, directTag string) (defaultOutbound, dnsDetour string) {
	if doc.Route != nil {
		defaultOutbound = strings.TrimSpace(doc.Route.Final)
	}
	if doc.DNS != nil {
		for _, srv := range doc.DNS.Servers {
			if strings.TrimSpace(srv.Tag) == "dns_proxy" {
				dnsDetour = strings.TrimSpace(srv.Detour)
				break
			}
		}
	}
	return defaultOutbound, cmp.Or(dnsDetour, directTag)
}
func buildPreviewFromGroupOutbounds(groups []sboption.Outbound, leafSet map[string]LeafOutboundInfo, customized map[string]bool, fallbackInfo map[string]string, attachedRecord map[string][]string) []CompiledGroupPreview {
	parentRefs := make(map[string][]string)
	for _, g := range groups {
		for _, child := range g.Outbounds {
			if !slices.Contains(parentRefs[child], g.Tag) {
				parentRefs[child] = append(parentRefs[child], g.Tag)
			}
		}
	}
	out := make([]CompiledGroupPreview, 0, len(groups))
	for _, g := range groups {
		members, leafCnt := slices.Clone(g.Outbounds), 0
		for _, m := range members {
			if _, ok := leafSet[m]; ok {
				leafCnt++
			}
		}
		var fbTag string
		if fallbackInfo != nil {
			fbTag = fallbackInfo[g.Tag]
		}
		attached := parentRefs[g.Tag]
		if len(attached) == 0 && attachedRecord != nil {
			attached = attachedRecord[g.Tag]
		}
		out = append(out, CompiledGroupPreview{
			Name: g.Tag, Type: strings.ToLower(strings.TrimSpace(g.Type)),
			Builtin: slices.Contains(builtinGroupNames, g.Tag), Customized: customized != nil && customized[g.Tag],
			FallbackUsed: fbTag != "", FallbackTag: fbTag, Default: g.Default,
			AttachedTo: attached, Members: members, LeafMatchCount: leafCnt, TotalCount: len(members),
		})
	}
	return out
}
func (g *ConfigGenerator) injectGroupsInDoc(doc *sboption.Document) (bool, error) {
	if g == nil || g.config == nil || doc == nil || g.config.GroupsPath() == "" {
		return false, nil
	}
	gc, exists, err := config.LoadGroupsFile(g.config.GroupsPath())
	if err != nil || !exists || gc.IsEmpty() {
		return false, err
	}
	report, mutated, err := compileGroupsIntoDoc(doc, gc, ResolveSubNodeOrigins(g.config, g.cacheDir), extractSubNames(g.config))
	if err != nil {
		return false, err
	}
	if !g.silent && report != nil {
		log.Info("声明式策略组 (groups.yaml) 编译生效: mode=%s, 活跃策略组=%d 个", report.Mode, len(report.Groups))
		for _, w := range report.Warnings {
			log.Warn("⚠️ [groups.yaml] %s", w)
		}
	}
	return mutated, nil
}
func (g *ConfigGenerator) InjectGroupsForPlatform(rawJSON, _ string) (string, error) {
	if g == nil || g.config == nil || g.config.GroupsPath() == "" {
		return rawJSON, nil
	}
	gc, exists, err := config.LoadGroupsFile(g.config.GroupsPath())
	if err != nil || !exists || gc.IsEmpty() {
		return rawJSON, err
	}
	out, _, err := patchDocumentJSON(rawJSON, marshalPretty, false, "", func(doc *sboption.Document) (bool, error) {
		_, err := g.injectGroupsInDoc(doc)
		return err == nil, err
	})
	return out, err
}
func RecompileLiveConfigWithGroups(rawSBJSON string, cfg *config.Config, gc *config.GroupsConfig, cacheDir string) (string, *GroupsPreviewReport, error) {
	doc, err := sboption.ParseDocument([]byte(rawSBJSON))
	if err != nil {
		return "", nil, fmt.Errorf("解析当前 sing-box 配置失败: %w", err)
	}
	cls := classifyDocOutbounds(doc, nil)
	leafTags := make([]string, len(cls.leafInfos))
	for i, info := range cls.leafInfos {
		leafTags[i] = info.Tag
	}
	doc.Outbounds = append(append(buildStandardBuiltinSkeleton(leafTags), cls.leafOutbounds...), cls.specialOutbounds...)
	report, _, err := compileGroupsIntoDoc(doc, gc, ResolveSubNodeOrigins(cfg, cacheDir), extractSubNames(cfg))
	if err != nil {
		return "", nil, err
	}
	if cfg != nil {
		if len(cfg.CustomRules.Outbounds) > 0 {
			if err := applyCustomOutboundRulesInDoc(doc, cfg.CustomRules.Outbounds); err != nil {
				return "", nil, err
			}
		}
		applyTrafficRoutingToDoc(doc, cfg.TrafficRouting, cfg.CustomRules, "")
	}
	out, err := doc.MarshalPretty()
	return out, report, err
}
