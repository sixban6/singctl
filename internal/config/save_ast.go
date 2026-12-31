// 文件职责：负责 YAML AST 注释无损合并保存（Save）、声明式角色字段清理规则与 Hy2 带宽原地更新。
package config

import (
	"cmp"
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"singctl/configs"
	"slices"
	"strconv"
	"strings"
)

type ASTSubtreeCleanupRule struct {
	Name                 string
	When                 func(cfg *Config, isServerDoc, isClientDoc bool) bool
	TargetDoc, ParentKey string
	DropChild            func(cfg *Config, childKey string) bool
	DropParentWhenEmpty  func(cfg *Config) bool
	RemoveTopLevel       bool
}

func dropChildKey(targetKey string) func(*Config, string) bool {
	return func(_ *Config, childKey string) bool { return childKey == targetKey }
}
func dropChildPreds(preds map[string]func(*Config) bool) func(*Config, string) bool {
	return func(cfg *Config, childKey string) bool { fn, ok := preds[childKey]; return ok && fn(cfg) }
}
func alwaysNonNil(cfg *Config, _, _ bool) bool { return cfg != nil }

var defaultSaveCleanupRules = []ASTSubtreeCleanupRule{
	{Name: "custom_rules_empty_block", When: func(cfg *Config, _, _ bool) bool { return cfg != nil && len(cfg.CustomRules.Block) == 0 },
		TargetDoc: "dst", ParentKey: "custom_rules", DropChild: dropChildKey("block"),
		DropParentWhenEmpty: func(cfg *Config) bool { return cfg.CustomRules.IsEmpty() }},
	{Name: "gateway_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "gateway", RemoveTopLevel: true},
	{Name: "home_domain_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "home_domain", RemoveTopLevel: true},
	{Name: "audit_stale_children", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "audit",
		DropChild: dropChildPreds(map[string]func(*Config) bool{
			"ai": func(*Config) bool { return true }, "whitelist": func(c *Config) bool { return len(c.Audit.Whitelist) == 0 },
			"throttles": func(c *Config) bool { return len(c.Audit.Throttles) == 0 }, "pcdn_block": func(c *Config) bool { return c.Audit.PCDNBlock == nil },
			"direct_devices": func(c *Config) bool { return len(c.Audit.DirectDevices) == 0 },
			"profile_merge":          func(*Config) bool { return true },
			"persons":                func(c *Config) bool { return len(c.Audit.Persons) == 0 },
			"history_max_mb":         func(c *Config) bool { return c.Audit.HistoryMaxMB == 0 },
			"history_retention_days": func(c *Config) bool { return c.Audit.HistoryRetentionDays == 0 },
		}),
		DropParentWhenEmpty: func(cfg *Config) bool { return cfg.Audit.IsEmpty() }},
	{Name: "firewall_stale_children", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "firewall",
		DropChild: dropChildPreds(map[string]func(*Config) bool{
			"ssh_rate_limit":              func(c *Config) bool { return c.Firewall.SSHRateLimit == nil },
			"ssh_rate_per_hour":           func(c *Config) bool { return c.Firewall.SSHRatePerHour == 0 },
			"ssh_rate_burst":              func(c *Config) bool { return c.Firewall.SSHRateBurst == 0 },
			"ssh_daily_limit":             func(c *Config) bool { return c.Firewall.SSHDailyLimit == 0 },
			"fail2ban_mode":               func(c *Config) bool { return strings.TrimSpace(c.Firewall.Fail2banMode) == "" },
			"fail2ban_findtime":           func(c *Config) bool { return strings.TrimSpace(c.Firewall.Fail2banFindTime) == "" },
			"fail2ban_maxretry":           func(c *Config) bool { return c.Firewall.Fail2banMaxRetry == 0 },
			"fail2ban_bantime":            func(c *Config) bool { return strings.TrimSpace(c.Firewall.Fail2banBanTime) == "" },
			"fail2ban_increment":          func(c *Config) bool { return c.Firewall.Fail2banIncrement == nil },
			"fail2ban_recidive":           func(c *Config) bool { return c.Firewall.Fail2banRecidive == nil },
			"fail2ban_recidive_all_ports": func(c *Config) bool { return !c.Firewall.Fail2banRecidiveAllPorts },
			"whitelist":                   func(c *Config) bool { return len(c.Firewall.Whitelist) == 0 },
			"extra_forever_ban":           func(c *Config) bool { return len(c.Firewall.ExtraForeverBan) == 0 },
			"protected_ports":             func(c *Config) bool { return len(c.Firewall.ProtectedPorts) == 0 },
		}),
		DropParentWhenEmpty: func(cfg *Config) bool { return cfg.Firewall.IsEmpty() }},
	{Name: "watchdog_failover_src", When: func(c *Config, _, _ bool) bool { return c != nil && c.Watchdog.Failover.IsEmpty() }, TargetDoc: "src", ParentKey: "watchdog", DropChild: dropChildKey("failover")},
	{Name: "watchdog_failover_dst", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "watchdog", DropChild: dropChildKey("failover")},
	{Name: "watchdog_auto_start_nil", When: func(c *Config, _, _ bool) bool { return c != nil && c.Watchdog.AutoStart == nil }, TargetDoc: "dst", ParentKey: "watchdog", DropChild: dropChildKey("auto_start")},
	{Name: "watchdog_auto_update_src", When: func(c *Config, _, _ bool) bool { return c != nil && c.Watchdog.AutoUpdate.IsEmpty() }, TargetDoc: "src", ParentKey: "watchdog", DropChild: dropChildKey("auto_update")},
	{Name: "watchdog_auto_update_dst", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "watchdog", DropChild: dropChildKey("auto_update")},
	{Name: "watchdog_guards_src", When: func(c *Config, _, _ bool) bool { return c != nil && c.Watchdog.Guards.IsEmpty() }, TargetDoc: "src", ParentKey: "watchdog", DropChild: dropChildKey("guards")},
	{Name: "watchdog_guards_dst", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "watchdog", DropChild: dropChildKey("guards")},
	{Name: "tailscale_optional_bools_nil", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "tailscale",
		DropChild: dropChildPreds(map[string]func(*Config) bool{
			"snat_subnet_routes": func(c *Config) bool { return c.Tailscale.SNATSubnetRoutes == nil },
			"accept_routes":      func(c *Config) bool { return c.Tailscale.AcceptRoutes == nil },
		})},
	{Name: "tailscale_p2p_assist_src", When: func(c *Config, _, _ bool) bool { return c != nil && c.Tailscale.P2PAssist.IsZero() }, TargetDoc: "src", ParentKey: "tailscale", DropChild: dropChildKey("p2p_assist")},
	{Name: "tailscale_p2p_assist_dst", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "tailscale", DropChild: dropChildKey("p2p_assist")},
	{Name: "server_warp_routing_src", When: func(c *Config, _, isClient bool) bool { return c != nil && !isClient && c.Server.WarpRouting.IsEmpty() }, TargetDoc: "src", ParentKey: "server", DropChild: dropChildKey("warp_routing")},
	{Name: "server_warp_routing_dst", When: func(c *Config, _, isClient bool) bool { return c != nil && !isClient }, TargetDoc: "dst", ParentKey: "server", DropChild: dropChildKey("warp_routing")},
	{Name: "server_derp_src", When: func(c *Config, _, isClient bool) bool { return c != nil && !isClient && c.Server.Derp.IsEmpty() }, TargetDoc: "src", ParentKey: "server", DropChild: dropChildKey("derp")},
	{Name: "server_derp_dst", When: func(c *Config, _, isClient bool) bool { return c != nil && !isClient }, TargetDoc: "dst", ParentKey: "server", DropChild: dropChildKey("derp")},
	{Name: "traffic_routing_replace", When: func(c *Config, isServer, _ bool) bool { return c != nil && !isServer }, TargetDoc: "dst", ParentKey: "traffic_routing", RemoveTopLevel: true},
	{Name: "dns_stale_children", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "dns",
		DropChild: dropChildPreds(map[string]func(*Config) bool{
			"engine": func(c *Config) bool { return strings.TrimSpace(c.DNS.Engine) == "" }, "upstreams": func(c *Config) bool { return len(c.DNS.Upstreams) == 0 },
			"upstream_mode": func(c *Config) bool { return strings.TrimSpace(c.DNS.UpstreamMode) == "" }, "whitelist": func(c *Config) bool { return len(c.DNS.Whitelist) == 0 },
			"rewrites": func(c *Config) bool { return len(c.DNS.Rewrites) == 0 }, "block_aaaa": func(c *Config) bool { return !c.DNS.BlockAAAA },
			"adblock_disabled_until": func(c *Config) bool { return c.DNS.AdblockDisabledUntil == 0 }, "disabled_ad_rule_sets": func(c *Config) bool { return len(c.DNS.DisabledAdRuleSets) == 0 },
			"smartdns_filters": func(c *Config) bool { return len(c.DNS.SmartDNSFilters) == 0 },
		})},
	{Name: "low_memory_clear", When: func(c *Config, _, _ bool) bool { return c != nil && strings.TrimSpace(string(c.LowMemory)) == "" }, TargetDoc: "dst", ParentKey: "low_memory", RemoveTopLevel: true},
	{Name: "notify_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "notify", RemoveTopLevel: true},
	{Name: "safe_commit_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "safe_commit", RemoveTopLevel: true},
	{Name: "ntp_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "ntp", RemoveTopLevel: true},
	{Name: "sqm_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "sqm", RemoveTopLevel: true},
	{Name: "lan_https_replace_subtree", When: alwaysNonNil, TargetDoc: "dst", ParentKey: "lan_https", RemoveTopLevel: true},
}

func SaveConfigBytesAST(existingData []byte, cfg *Config, extraRules ...ASTSubtreeCleanupRule) ([]byte, error) {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	if len(existingData) == 0 {
		switch {
		case cfg != nil && cfg.HasActiveServerConfig() && !cfg.HasRealSubs():
			existingData = configs.ServerConfigYAML
		case cfg != nil && !cfg.HasActiveServerConfig():
			existingData = configs.ClientConfigYAML
		default:
			existingData = configs.DefaultConfigYAML
		}
	}
	var oldRoot, newRoot yaml.Node
	if len(existingData) > 0 && yaml.Unmarshal(existingData, &oldRoot) == nil && yaml.Unmarshal(data, &newRoot) == nil {
		filterRoleNodesBeforeMergeWithRules(&oldRoot, &newRoot, cfg, slices.Concat(extraRules, defaultSaveCleanupRules))
		if mergeYAMLDocument(&oldRoot, &newRoot) {
			if mergedData, errMarshal := yaml.Marshal(&oldRoot); errMarshal == nil {
				data = mergedData
			}
		}
	}
	return data, nil
}
func Save(path string, cfg *Config) error {
	existingData, _ := os.ReadFile(path)
	data, err := SaveConfigBytesAST(existingData, cfg)
	if err != nil {
		return err
	}
	return writeFile0600Atomic(path, data, true)
}
func isSectionEmptyForAST(cfg *Config, key string) bool {
	if cfg == nil {
		return slices.Contains([]string{"audit", "custom_rules", "firewall", "traffic_routing", "gateway", "low_memory", "notify", "safe_commit", "ntp", "sqm", "lan_https"}, key)
	}
	m := map[string]func() bool{
		"audit": cfg.Audit.IsEmpty, "custom_rules": cfg.CustomRules.IsEmpty, "firewall": cfg.Firewall.IsEmpty, "traffic_routing": cfg.TrafficRouting.IsEmpty,
		"gateway": cfg.Gateway.IsEmpty, "low_memory": func() bool { return strings.TrimSpace(string(cfg.LowMemory)) == "" },
		"notify": cfg.Notify.IsEmpty, "safe_commit": cfg.SafeCommit.IsEmpty, "ntp": cfg.NTP.IsEmpty,
		"sqm": cfg.SQM.IsEmpty, "lan_https": cfg.LANHTTPS.IsEmpty,
	}
	fn, ok := m[key]
	return ok && fn()
}
func filterRoleNodesBeforeMergeWithRules(dstRoot, srcRoot *yaml.Node, cfg *Config, rules []ASTSubtreeCleanupRule) {
	if len(dstRoot.Content) == 0 || len(srcRoot.Content) == 0 {
		return
	}
	dstDoc, srcDoc := dstRoot.Content[0], srcRoot.Content[0]
	if dstDoc.Kind != yaml.MappingNode || srcDoc.Kind != yaml.MappingNode {
		return
	}
	dstHasServer, dstHasSubs := hasYAMLKey(dstDoc, "server"), hasYAMLKey(dstDoc, "subs")
	isServerDoc := dstHasServer && !dstHasSubs && (cfg == nil || !cfg.HasRealSubs())
	isClientDoc := !dstHasServer && (cfg == nil || !cfg.HasActiveServerConfig())
	filtered := make([]*yaml.Node, 0, len(srcDoc.Content))
	for i := 0; i+1 < len(srcDoc.Content); i += 2 {
		k, v := srcDoc.Content[i], srcDoc.Content[i+1]
		key := k.Value
		if isSectionEmptyForAST(cfg, key) || (isClientDoc && key == "server") ||
			(isServerDoc && !hasYAMLKey(dstDoc, key) && key != "server" && !((key == "custom_rules" || key == "firewall" || key == "notify" || key == "safe_commit") && !isSectionEmptyForAST(cfg, key))) {
			continue
		}
		filtered = append(filtered, k, v)
	}
	srcDoc.Content = filtered
	applyASTCleanupRules(dstDoc, srcDoc, cfg, isServerDoc, isClientDoc, rules)
	if srvMap := getYAMLSubMap(dstDoc, "server"); srvMap != nil && cfg != nil && (cfg.Server.WebAdmin.Enabled || cfg.Server.WebAdmin.Path != "" || cfg.Server.WebAdmin.Password != "") {
		for j := 0; j+1 < len(srvMap.Content); j += 2 {
			if strings.Contains(srvMap.Content[j+1].FootComment, "web_admin:") {
				srvMap.Content[j+1].FootComment = ""
			}
		}
	}
}
func applyASTCleanupRules(dstDoc, srcDoc *yaml.Node, cfg *Config, isServerDoc, isClientDoc bool, rules []ASTSubtreeCleanupRule) {
	for _, rule := range rules {
		if rule.When != nil && !rule.When(cfg, isServerDoc, isClientDoc) {
			continue
		}
		targets := []*yaml.Node{dstDoc}
		switch rule.TargetDoc {
		case "src":
			targets = []*yaml.Node{srcDoc}
		case "both":
			targets = []*yaml.Node{dstDoc, srcDoc}
		}
		for _, doc := range targets {
			if rule.RemoveTopLevel {
				removeTopLevelKey(doc, rule.ParentKey)
			} else if rule.DropChild != nil {
				dropParent := rule.DropParentWhenEmpty != nil && cfg != nil && rule.DropParentWhenEmpty(cfg)
				stripMappingChildKeys(doc, rule.ParentKey, func(childKey string) bool { return rule.DropChild(cfg, childKey) }, dropParent)
			}
		}
	}
}
func removeTopLevelKey(doc *yaml.Node, key string) {
	if doc == nil || doc.Kind != yaml.MappingNode {
		return
	}
	next := make([]*yaml.Node, 0, len(doc.Content))
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != key {
			next = append(next, doc.Content[i], doc.Content[i+1])
		}
	}
	doc.Content = next
}
func stripMappingChildKeys(doc *yaml.Node, parentKey string, shouldDrop func(string) bool, dropParentWhenEmpty bool) {
	if doc == nil || doc.Kind != yaml.MappingNode || shouldDrop == nil {
		return
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != parentKey || doc.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		sub, next := doc.Content[i+1], make([]*yaml.Node, 0, len(doc.Content[i+1].Content))
		for j := 0; j+1 < len(sub.Content); j += 2 {
			if !shouldDrop(sub.Content[j].Value) {
				next = append(next, sub.Content[j], sub.Content[j+1])
			}
		}
		sub.Content = next
		if len(sub.Content) == 0 && dropParentWhenEmpty {
			doc.Content = append(doc.Content[:i], doc.Content[i+2:]...)
		}
		break
	}
}
func mergeYAMLDocument(dstRoot, srcRoot *yaml.Node) bool {
	if dstRoot.Kind != yaml.DocumentNode || srcRoot.Kind != yaml.DocumentNode || len(dstRoot.Content) == 0 || len(srcRoot.Content) == 0 {
		return false
	}
	dstDoc, srcDoc := dstRoot.Content[0], srcRoot.Content[0]
	if dstDoc.Kind != yaml.MappingNode || srcDoc.Kind != yaml.MappingNode {
		return false
	}
	mergeYAMLMapping(dstDoc, srcDoc)
	return true
}
func mergeYAMLMapping(dst, src *yaml.Node) {
	for i := 0; i+1 < len(src.Content); i += 2 {
		srcKey, srcVal, found := src.Content[i], src.Content[i+1], false
		for j := 0; j+1 < len(dst.Content); j += 2 {
			if dst.Content[j].Value != srcKey.Value {
				continue
			}
			found = true
			dstVal := dst.Content[j+1]
			if dstVal.Kind == yaml.MappingNode && srcVal.Kind == yaml.MappingNode {
				mergeYAMLMapping(dstVal, srcVal)
			} else {
				head, line, foot := dstVal.HeadComment, dstVal.LineComment, dstVal.FootComment
				*dstVal = *srcVal
				dstVal.HeadComment, dstVal.LineComment, dstVal.FootComment = cmp.Or(dstVal.HeadComment, head), cmp.Or(dstVal.LineComment, line), cmp.Or(dstVal.FootComment, foot)
			}
			break
		}
		if !found {
			dst.Content = append(dst.Content, srcKey, srcVal)
		}
	}
}
func UpdateHy2Bandwidth(configPath string, up, down int) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}
	var rootNode yaml.Node
	if err := yaml.Unmarshal(data, &rootNode); err != nil {
		return fmt.Errorf("parse yaml AST: %w", err)
	}
	if len(rootNode.Content) == 0 || rootNode.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("invalid or empty yaml document")
	}
	docNode := rootNode.Content[0]
	hy2Map := getYAMLSubMap(docNode, "hy2")
	if hy2Map == nil {
		hy2Map = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		docNode.Content = append(docNode.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "hy2"}, hy2Map)
	}
	setInt := func(key string, val int) {
		s := strconv.Itoa(val)
		for j := 0; j+1 < len(hy2Map.Content); j += 2 {
			if hy2Map.Content[j].Value == key {
				hy2Map.Content[j+1].Value, hy2Map.Content[j+1].Tag = s, "!!int"
				return
			}
		}
		hy2Map.Content = append(hy2Map.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: s})
	}
	setInt("up", up)
	setInt("down", down)
	newData, err := yaml.Marshal(&rootNode)
	if err != nil {
		return fmt.Errorf("marshal updated AST: %w", err)
	}
	return writeFile0600Atomic(configPath, newData, false)
}
