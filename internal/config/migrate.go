// 文件职责：负责基于 YAML AST 的配置结构与注释无损迁移引擎（MigrateConfigBytes）及可扩展迁移阶段（ConfigMigrationStage）。
package config

import (
	"cmp"
	"fmt"
	"gopkg.in/yaml.v3"
	"singctl/configs"
	"strconv"
	"strings"
)

type ConfigMigrationStage struct {
	Name  string
	Apply func(mc *MigrationContext)
}
type MigrationContext struct {
	oldCfg     Config
	oldDocNode *yaml.Node
	rootNode   yaml.Node
	docNode    *yaml.Node
}

var defaultMigrationStages = []ConfigMigrationStage{
	{Name: "subs", Apply: migrateSubsStage},
	{Name: "github", Apply: migrateGitHubStage},
	{Name: "hy2", Apply: migrateHy2Stage},
	{Name: "dns", Apply: migrateDNSStage},
	{Name: "tailscale", Apply: migrateTailscaleStage},
	{Name: "server", Apply: migrateServerStage},
	{Name: "watchdog", Apply: migrateWatchdogStage},
	{Name: "client_top_level", Apply: migrateClientTopLevelStage},
	{Name: "shared_top_level", Apply: migrateSharedTopLevelStage},
}

func MigrateConfigBytes(oldData, templateData []byte, extraStages ...ConfigMigrationStage) ([]byte, error) {
	cleanOldData := preprocessConfigYAML(oldData)
	var oldCfg Config
	if err := yaml.Unmarshal(cleanOldData, &oldCfg); err != nil {
		return nil, fmt.Errorf("failed to parse old config: %w", err)
	}
	var oldRootNode, rootNode yaml.Node
	if err := yaml.Unmarshal(cleanOldData, &oldRootNode); err != nil {
		return nil, fmt.Errorf("failed to parse old config AST: %w", err)
	}
	var oldDocNode *yaml.Node
	if len(oldRootNode.Content) > 0 && oldRootNode.Content[0].Kind == yaml.MappingNode {
		oldDocNode = oldRootNode.Content[0]
	}
	if err := yaml.Unmarshal(templateData, &rootNode); err != nil {
		return nil, fmt.Errorf("failed to parse template AST: %w", err)
	}
	if len(rootNode.Content) == 0 || rootNode.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("template AST is empty")
	}
	mc := &MigrationContext{oldCfg: oldCfg, oldDocNode: oldDocNode, rootNode: rootNode, docNode: rootNode.Content[0]}
	mc.selectRoleTemplate()
	for _, stages := range [][]ConfigMigrationStage{defaultMigrationStages, extraStages} {
		for _, stage := range stages {
			if stage.Apply != nil {
				stage.Apply(mc)
			}
		}
	}
	newData, err := yaml.Marshal(&mc.rootNode)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal merged AST: %w", err)
	}
	return newData, nil
}
func hasYAMLKey(mapNode *yaml.Node, key string) bool {
	if mapNode == nil || mapNode.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			return true
		}
	}
	return false
}
func getYAMLSubMap(mapNode *yaml.Node, key string) *yaml.Node {
	if mapNode == nil || mapNode.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key && mapNode.Content[i+1].Kind == yaml.MappingNode {
			return mapNode.Content[i+1]
		}
	}
	return nil
}
func (mc *MigrationContext) selectRoleTemplate() {
	if !hasYAMLKey(mc.docNode, "subs") || !hasYAMLKey(mc.docNode, "server") {
		return
	}
	oldHasServer := hasYAMLKey(mc.oldDocNode, "server")
	oldHasClient := hasYAMLKey(mc.oldDocNode, "subs") || hasYAMLKey(mc.oldDocNode, "dns") || hasYAMLKey(mc.oldDocNode, "gateway") ||
		hasYAMLKey(mc.oldDocNode, "tailscale") || hasYAMLKey(mc.oldDocNode, "watchdog") || hasYAMLKey(mc.oldDocNode, "hy2") ||
		hasYAMLKey(mc.oldDocNode, "low_memory") || hasYAMLKey(mc.oldDocNode, "ntp") ||
		hasYAMLKey(mc.oldDocNode, "sqm") || hasYAMLKey(mc.oldDocNode, "lan_https")
	hasRealSub, hasRealServer := mc.oldCfg.HasRealSubs(), mc.oldCfg.HasActiveServerConfig()
	hasCustomClientFields := strings.TrimSpace(mc.oldCfg.Tailscale.AuthKey) != "" || !mc.oldCfg.Gateway.IsEmpty() ||
		strings.TrimSpace(string(mc.oldCfg.LowMemory)) != "" || strings.TrimSpace(mc.oldCfg.DNS.Password) != "" ||
		(mc.oldCfg.DNS.Enabled != nil && !*mc.oldCfg.DNS.Enabled)
	isServerOnly := (oldHasServer && !oldHasClient) || (hasRealServer && !hasRealSub && !hasCustomClientFields)
	isClientOnly := (!oldHasServer && oldHasClient) || (!hasRealServer && (hasRealSub || hasCustomClientFields))
	var overrideYAML []byte
	switch {
	case isServerOnly:
		overrideYAML = configs.ServerConfigYAML
	case isClientOnly:
		overrideYAML = configs.ClientConfigYAML
	default:
		return
	}
	var overrideRoot yaml.Node
	if yaml.Unmarshal(overrideYAML, &overrideRoot) == nil && len(overrideRoot.Content) > 0 {
		mc.rootNode = overrideRoot
		mc.docNode = mc.rootNode.Content[0]
	}
}
func (mc *MigrationContext) replaceNode(key string, val any) {
	var newNode yaml.Node
	b, err := yaml.Marshal(val)
	if err != nil || yaml.Unmarshal(b, &newNode) != nil || len(newNode.Content) == 0 {
		return
	}
	newChild, parent := newNode.Content[0], mc.docNode
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			orig := parent.Content[i+1]
			newChild.HeadComment, newChild.LineComment, newChild.FootComment = orig.HeadComment, orig.LineComment, orig.FootComment
			if orig.Kind == yaml.ScalarNode && newChild.Kind == yaml.ScalarNode {
				orig.Value = newChild.Value
			} else {
				parent.Content[i+1] = newChild
			}
			return
		}
	}
	parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, newChild)
}
func inferScalarTag(val string) string {
	if _, err := strconv.ParseInt(val, 10, 64); err == nil {
		return "!!int"
	}
	if val == "true" || val == "false" {
		return "!!bool"
	}
	return "!!str"
}
func (mc *MigrationContext) SetOrAddField(parentKey, childKey, childVal string) {
	mapNode := getYAMLSubMap(mc.docNode, parentKey)
	if mapNode == nil {
		return
	}
	for j := 0; j+1 < len(mapNode.Content); j += 2 {
		if mapNode.Content[j].Value == childKey {
			mapNode.Content[j+1].Value = childVal
			if tag := inferScalarTag(childVal); tag != "!!str" {
				mapNode.Content[j+1].Tag = tag
			}
			return
		}
	}
	mapNode.Content = append(mapNode.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: childKey},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: inferScalarTag(childVal), Value: childVal},
	)
}
func (mc *MigrationContext) setOrAddMapping(parentKey, childKey string, val any) {
	mapNode := getYAMLSubMap(mc.docNode, parentKey)
	if mapNode == nil {
		return
	}
	var newNode yaml.Node
	b, _ := yaml.Marshal(val)
	if yaml.Unmarshal(b, &newNode) != nil || len(newNode.Content) == 0 {
		return
	}
	childNode := newNode.Content[0]
	for j := 0; j+1 < len(mapNode.Content); j += 2 {
		if mapNode.Content[j].Value == childKey {
			mapNode.Content[j+1] = childNode
			return
		}
	}
	mapNode.Content = append(mapNode.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: childKey}, childNode)
}
func (mc *MigrationContext) removeField(parentKey, childKey string) {
	mapNode := getYAMLSubMap(mc.docNode, parentKey)
	if mapNode == nil {
		return
	}
	for j := 0; j+1 < len(mapNode.Content); j += 2 {
		if mapNode.Content[j].Value == childKey {
			mapNode.Content = append(mapNode.Content[:j], mapNode.Content[j+2:]...)
			return
		}
	}
}

type migKV struct{ key, val string }

func (mc *MigrationContext) copyStringsIf(oldMap *yaml.Node, parentKey string, fields []migKV, nonEmptyOnly bool) {
	for _, f := range fields {
		if hasYAMLKey(oldMap, f.key) && (!nonEmptyOnly || f.val != "") {
			mc.SetOrAddField(parentKey, f.key, f.val)
		}
	}
}
func migrateSubsStage(mc *MigrationContext) {
	for _, s := range mc.oldCfg.Subs {
		if s.URL != "" || s.Name != "" {
			mc.replaceNode("subs", mc.oldCfg.Subs)
			return
		}
	}
}
func migrateGitHubStage(mc *MigrationContext) {
	if oldGitHub := getYAMLSubMap(mc.oldDocNode, "github"); hasYAMLKey(oldGitHub, "mirror_url") {
		mc.SetOrAddField("github", "mirror_url", mc.oldCfg.GitHub.MirrorURL)
	}
}
func migrateHy2Stage(mc *MigrationContext) {
	if oldHy2 := getYAMLSubMap(mc.oldDocNode, "hy2"); oldHy2 != nil {
		mc.copyStringsIf(oldHy2, "hy2", []migKV{{"up", strconv.Itoa(mc.oldCfg.Hy2.Up)}, {"down", strconv.Itoa(mc.oldCfg.Hy2.Down)}}, false)
	}
}
func migrateDNSStage(mc *MigrationContext) {
	oldDNS := getYAMLSubMap(mc.oldDocNode, "dns")
	if oldDNS == nil {
		return
	}
	d := &mc.oldCfg.DNS
	if hasYAMLKey(oldDNS, "enabled") && d.Enabled != nil {
		mc.SetOrAddField("dns", "enabled", strconv.FormatBool(*d.Enabled))
	}
	mc.copyStringsIf(oldDNS, "dns", []migKV{{"engine", d.Engine}, {"username", d.Username}, {"password", d.Password}, {"upstream_mode", d.UpstreamMode}}, true)
	for _, iv := range []struct {
		key string
		val int
	}{{"dns_port", d.DNSPort}, {"web_port", d.WebPort}} {
		if hasYAMLKey(oldDNS, iv.key) && iv.val > 0 {
			mc.SetOrAddField("dns", iv.key, strconv.Itoa(iv.val))
		}
	}
	if hasYAMLKey(oldDNS, "block_aaaa") && d.BlockAAAA {
		mc.SetOrAddField("dns", "block_aaaa", "true")
	}
	if hasYAMLKey(oldDNS, "adblock_disabled_until") && d.AdblockDisabledUntil != 0 {
		mc.SetOrAddField("dns", "adblock_disabled_until", strconv.FormatInt(d.AdblockDisabledUntil, 10))
	}
	for _, m := range []struct {
		key string
		val []string
	}{{"upstreams", d.Upstreams}, {"whitelist", d.Whitelist}, {"disabled_ad_rule_sets", d.DisabledAdRuleSets}, {"smartdns_filters", d.SmartDNSFilters}} {
		if len(m.val) > 0 && hasYAMLKey(oldDNS, m.key) {
			mc.setOrAddMapping("dns", m.key, m.val)
		}
	}
	if hasYAMLKey(oldDNS, "rewrites") && len(d.Rewrites) > 0 {
		mc.setOrAddMapping("dns", "rewrites", d.Rewrites)
	}
}
func migrateTailscaleStage(mc *MigrationContext) {
	oldTS := getYAMLSubMap(mc.oldDocNode, "tailscale")
	if oldTS == nil {
		return
	}
	ts := &mc.oldCfg.Tailscale
	mc.copyStringsIf(oldTS, "tailscale", []migKV{{"auth_key", ts.AuthKey}, {"subnets", ts.Subnets}, {"use_build", strconv.FormatBool(ts.UseBuild)}}, false)
	for _, bv := range []struct {
		key string
		val *bool
	}{{"snat_subnet_routes", ts.SNATSubnetRoutes}, {"accept_routes", ts.AcceptRoutes}} {
		if bv.val != nil && hasYAMLKey(oldTS, bv.key) {
			mc.SetOrAddField("tailscale", bv.key, strconv.FormatBool(*bv.val))
		}
	}
	if hasYAMLKey(oldTS, "p2p_assist") && !ts.P2PAssist.IsZero() {
		mc.setOrAddMapping("tailscale", "p2p_assist", ts.P2PAssist)
	}
}
func migrateServerStage(mc *MigrationContext) {
	oldServer := getYAMLSubMap(mc.oldDocNode, "server")
	if oldServer == nil {
		return
	}
	s := &mc.oldCfg.Server
	for _, f := range []migKV{
		{"node_tag", s.NodeTag}, {"node_domain", cmp.Or(s.NodeDomain, s.SBDomain)},
		{"substore_domain", s.SubstoreDomain}, {"server_ip", s.ServerIP}, {"cf_dns_key", s.CFDNSKey},
	} {
		if f.val != "" || hasYAMLKey(oldServer, f.key) {
			mc.SetOrAddField("server", f.key, f.val)
		}
	}
	for _, pf := range []struct {
		key string
		val int
	}{{"hy2_port", s.Hy2Port}, {"vless_port", s.VlessPort}} {
		if pf.val > 0 && pf.val <= 65535 {
			mc.SetOrAddField("server", pf.key, strconv.Itoa(pf.val))
		} else if hasYAMLKey(oldServer, pf.key) {
			mc.removeField("server", pf.key)
		}
	}
	for _, k := range []string{"node_port", "tuic_domain", "tuic_port", "anytls_port"} {
		mc.removeField("server", k)
	}
	mc.copyStringsIf(oldServer, "server", []migKV{{"sni", s.Sni}, {"cors_allowed_origins", s.CorsAllowedOrigins}}, false)
	if hasYAMLKey(oldServer, "sb_domain") {
		mc.SetOrAddField("server", "sb_domain", s.SBDomain)
	} else {
		mc.removeField("server", "sb_domain")
	}
	if hasYAMLKey(oldServer, "web_terminal") {
		mc.setOrAddMapping("server", "web_terminal", s.WebTerminal)
	}
	if hasYAMLKey(oldServer, "web_admin") && (s.WebAdmin.Path != "" || s.WebAdmin.Enabled || s.WebAdmin.Password != "") {
		mc.setOrAddMapping("server", "web_admin", s.WebAdmin)
	}
	if hasYAMLKey(oldServer, "warp_routing") && !s.WarpRouting.IsEmpty() {
		mc.setOrAddMapping("server", "warp_routing", s.WarpRouting)
	}
	if hasYAMLKey(oldServer, "derp") && !s.Derp.IsEmpty() {
		mc.setOrAddMapping("server", "derp", s.Derp)
	}
}
func migrateWatchdogStage(mc *MigrationContext) {
	oldWD := getYAMLSubMap(mc.oldDocNode, "watchdog")
	if oldWD == nil {
		return
	}
	w := &mc.oldCfg.Watchdog
	mc.copyStringsIf(oldWD, "watchdog", []migKV{{"interval", strconv.Itoa(w.Interval)}, {"confirm_wait", strconv.Itoa(w.ConfirmWait)}, {"max_restarts", strconv.Itoa(w.MaxRestarts)}, {"sub_sync_interval", strconv.Itoa(w.SubSyncInterval)}}, false)
	for _, bv := range []struct {
		key string
		val *bool
	}{{"preserve_manual_config", w.PreserveManualConfig}, {"auto_start", w.AutoStart}} {
		if bv.val != nil && hasYAMLKey(oldWD, bv.key) {
			mc.SetOrAddField("watchdog", bv.key, strconv.FormatBool(*bv.val))
		}
	}
	if hasYAMLKey(oldWD, "auto_update") && !w.AutoUpdate.IsEmpty() {
		mc.setOrAddMapping("watchdog", "auto_update", w.AutoUpdate)
	}
	if hasYAMLKey(oldWD, "failover") && !w.Failover.IsEmpty() {
		mc.setOrAddMapping("watchdog", "failover", w.Failover)
	}
}
func (mc *MigrationContext) replaceTopLevelIfNonEmpty(key string, empty bool, val any) {
	if !empty && hasYAMLKey(mc.oldDocNode, key) {
		mc.replaceNode(key, val)
	}
}
func migrateClientTopLevelStage(mc *MigrationContext) {
	mc.replaceTopLevelIfNonEmpty("custom_rules", mc.oldCfg.CustomRules.IsEmpty(), mc.oldCfg.CustomRules)
	mc.replaceTopLevelIfNonEmpty("audit", mc.oldCfg.Audit.IsEmpty(), mc.oldCfg.Audit)
	mc.replaceTopLevelIfNonEmpty("traffic_routing", mc.oldCfg.TrafficRouting.IsEmpty(), mc.oldCfg.TrafficRouting)
	mc.replaceTopLevelIfNonEmpty("home_domain", mc.oldCfg.HomeDomain.IsEmpty(), mc.oldCfg.HomeDomain)
	mc.replaceTopLevelIfNonEmpty("ntp", mc.oldCfg.NTP.IsEmpty(), mc.oldCfg.NTP)
	mc.replaceTopLevelIfNonEmpty("sqm", mc.oldCfg.SQM.IsEmpty(), mc.oldCfg.SQM)
	mc.replaceTopLevelIfNonEmpty("lan_https", mc.oldCfg.LANHTTPS.IsEmpty(), mc.oldCfg.LANHTTPS)
	if oldGW := getYAMLSubMap(mc.oldDocNode, "gateway"); oldGW != nil && !mc.oldCfg.Gateway.IsEmpty() {
		if getYAMLSubMap(mc.docNode, "gateway") != nil {
			gw := &mc.oldCfg.Gateway
			mc.copyStringsIf(oldGW, "gateway", []migKV{{"mode", gw.Mode}, {"work_mode", gw.WorkMode}, {"main_router_ip", gw.MainRouterIP}, {"side_router_ip", gw.SideRouterIP}, {"lan_iface", gw.LANIface}, {"ipv6_mode", gw.IPv6Mode}}, true)
			if hasYAMLKey(oldGW, "side_router_failover") && gw.SideRouterFailover != nil {
				mc.SetOrAddField("gateway", "side_router_failover", strconv.FormatBool(*gw.SideRouterFailover))
			}
		} else {
			mc.replaceNode("gateway", mc.oldCfg.Gateway)
		}
	}
	mc.replaceTopLevelIfNonEmpty("low_memory", strings.TrimSpace(string(mc.oldCfg.LowMemory)) == "", mc.oldCfg.LowMemory)
}
func migrateSharedTopLevelStage(mc *MigrationContext) {
	mc.replaceTopLevelIfNonEmpty("firewall", mc.oldCfg.Firewall.IsEmpty(), mc.oldCfg.Firewall)
	mc.replaceTopLevelIfNonEmpty("notify", mc.oldCfg.Notify.IsEmpty(), mc.oldCfg.Notify)
	mc.replaceTopLevelIfNonEmpty("safe_commit", mc.oldCfg.SafeCommit.IsEmpty(), mc.oldCfg.SafeCommit)
}
