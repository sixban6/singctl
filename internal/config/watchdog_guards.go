// 文件职责：定义看门狗细粒度守护开关（WatchdogGuardsConfig）、声明式守护项元数据表与单项/批量切换逻辑（默认全开）。
package config

import (
	"gopkg.in/yaml.v3"
	"slices"
	"strings"
)

const (
	GuardSingBoxProcess, GuardSingBoxDNS, GuardFailover, GuardSubSync, GuardRuleSetRefresh         = "singbox_process", "singbox_dns", "failover", "sub_sync", "ruleset_refresh"
	GuardLocalDNS, GuardWebUIGuard, GuardResourceGuard, GuardTailscaleOOM, GuardSideRouterFailover = "local_dns", "webui_guard", "resource_guard", "tailscale_oom", "side_router_failover"
	GuardCategoryProxy, GuardCategorySync, GuardCategorySystem                                     = "proxy", "sync", "system"
)

func boolPtrOrTrue(p *bool) bool { return p == nil || *p }
func setDefaultTrueBoolPtr(dst **bool, enabled bool) {
	if enabled {
		*dst = nil
		return
	}
	*dst = new(false)
}

type WatchdogGuardsConfig struct {
	SingBoxProcess *bool `yaml:"singbox_process,omitempty" json:"singbox_process,omitempty"`
	SingBoxDNS     *bool `yaml:"singbox_dns,omitempty" json:"singbox_dns,omitempty"`
	SubSync        *bool `yaml:"sub_sync,omitempty" json:"sub_sync,omitempty"`
	RuleSetRefresh *bool `yaml:"ruleset_refresh,omitempty" json:"ruleset_refresh,omitempty"`
	LocalDNS       *bool `yaml:"local_dns,omitempty" json:"local_dns,omitempty"`
	WebUIGuard     *bool `yaml:"webui_guard,omitempty" json:"webui_guard,omitempty"`
	ResourceGuard  *bool `yaml:"resource_guard,omitempty" json:"resource_guard,omitempty"`
}

func (g WatchdogGuardsConfig) IsEmpty() bool {
	return g.SingBoxProcess == nil && g.SingBoxDNS == nil && g.SubSync == nil &&
		g.RuleSetRefresh == nil && g.LocalDNS == nil && g.WebUIGuard == nil && g.ResourceGuard == nil
}
func (g WatchdogGuardsConfig) Clone() WatchdogGuardsConfig {
	return WatchdogGuardsConfig{SingBoxProcess: cloneBoolPtr(g.SingBoxProcess), SingBoxDNS: cloneBoolPtr(g.SingBoxDNS), SubSync: cloneBoolPtr(g.SubSync), RuleSetRefresh: cloneBoolPtr(g.RuleSetRefresh), LocalDNS: cloneBoolPtr(g.LocalDNS), WebUIGuard: cloneBoolPtr(g.WebUIGuard), ResourceGuard: cloneBoolPtr(g.ResourceGuard)}
}
func (g WatchdogGuardsConfig) IsSingBoxProcessEnabled() bool { return boolPtrOrTrue(g.SingBoxProcess) }
func (g WatchdogGuardsConfig) IsSingBoxDNSEnabled() bool     { return boolPtrOrTrue(g.SingBoxDNS) }
func (g WatchdogGuardsConfig) IsSubSyncEnabled() bool        { return boolPtrOrTrue(g.SubSync) }
func (g WatchdogGuardsConfig) IsRuleSetRefreshEnabled() bool { return boolPtrOrTrue(g.RuleSetRefresh) }
func (g WatchdogGuardsConfig) IsLocalDNSEnabled() bool       { return boolPtrOrTrue(g.LocalDNS) }
func (g WatchdogGuardsConfig) IsWebUIGuardEnabled() bool     { return boolPtrOrTrue(g.WebUIGuard) }
func (g WatchdogGuardsConfig) IsResourceGuardEnabled() bool  { return boolPtrOrTrue(g.ResourceGuard) }
func (g *WatchdogGuardsConfig) SetSingBoxProcess(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SingBoxProcess, v)
	}
}
func (g *WatchdogGuardsConfig) SetSingBoxDNS(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SingBoxDNS, v)
	}
}
func (g *WatchdogGuardsConfig) SetSubSync(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SubSync, v)
	}
}
func (g *WatchdogGuardsConfig) SetRuleSetRefresh(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.RuleSetRefresh, v)
	}
}
func (g *WatchdogGuardsConfig) SetLocalDNS(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.LocalDNS, v)
	}
}
func (g *WatchdogGuardsConfig) SetWebUIGuard(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.WebUIGuard, v)
	}
}
func (g *WatchdogGuardsConfig) SetResourceGuard(v bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.ResourceGuard, v)
	}
}
func (g *WatchdogGuardsConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain WatchdogGuardsConfig
	if err := node.Decode((*plain)(g)); err != nil {
		return err
	}
	for _, p := range []**bool{&g.SingBoxProcess, &g.SingBoxDNS, &g.SubSync, &g.RuleSetRefresh, &g.LocalDNS, &g.WebUIGuard, &g.ResourceGuard} {
		setDefaultTrueBoolPtr(p, boolPtrOrTrue(*p))
	}
	return nil
}
func (w WatchdogConfig) IsSubSyncEnabled() bool {
	return w.SubSyncInterval >= 0 && w.Guards.IsSubSyncEnabled()
}
func (w *WatchdogConfig) SetSubSyncEnabled(enabled bool) {
	if w == nil {
		return
	}
	w.Guards.SetSubSync(enabled)
	if enabled && w.SubSyncInterval < 0 {
		w.SubSyncInterval = 600
	}
}

type WatchdogGuardSpec struct {
	ID, Category, Title, Description string
	Conditional                      bool
	Applicable                       func(cfg *Config) bool
	Get                              func(cfg *Config) bool
	Set                              func(cfg *Config, enabled bool)
}

func alwaysApplicable(_ *Config) bool { return true }

var watchdogGuardSpecs = []WatchdogGuardSpec{
	{GuardSingBoxProcess, GuardCategoryProxy, "sing-box 进程崩溃拉起", "周期检测 sing-box 进程存活，异常退出或 OOM 后二次确认并自动拉起", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Guards.IsSingBoxProcessEnabled() }, func(c *Config, v bool) { c.Watchdog.Guards.SetSingBoxProcess(v) }},
	{GuardSingBoxDNS, GuardCategoryProxy, "sing-box 内部 DNS 假死自愈", "经 Clash API 探测内部 DNS 解析，连续假死时二次确认并自动重启恢复", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Guards.IsSingBoxDNSEnabled() }, func(c *Config, v bool) { c.Watchdog.Guards.SetSingBoxDNS(v) }},
	{GuardFailover, GuardCategoryProxy, "策略组自动故障切换", "巡检受保护策略组节点连通性，失效无缝切备、主节点恢复后自动回切", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Failover.IsEnabled() }, func(c *Config, v bool) { setDefaultTrueBoolPtr(&c.Watchdog.Failover.Enabled, v) }},
	{GuardSubSync, GuardCategorySync, "订阅节点无感热同步", "后台比对订阅节点指纹变化，预检通过后原子热切换并保留手动修改", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.IsSubSyncEnabled() }, func(c *Config, v bool) { c.Watchdog.SetSubSyncEnabled(v) }},
	{GuardRuleSetRefresh, GuardCategorySync, "规则集 (.srs) 静默刷新", "每 24 小时检查规则集缓存 TTL 并静默更新分流数据库", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Guards.IsRuleSetRefreshEnabled() }, func(c *Config, v bool) { c.Watchdog.Guards.SetRuleSetRefresh(v) }},
	{GuardLocalDNS, GuardCategorySystem, "本地防劫持 DNS 自愈与降级", "守护 AdGuard Home / SmartDNS，失活自愈失败时临时切换安全应急上游防断网", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Guards.IsLocalDNSEnabled() }, func(c *Config, v bool) { c.Watchdog.Guards.SetLocalDNS(v) }},
	{GuardWebUIGuard, GuardCategorySystem, "WebUI 面板保活与自愈", "合体模式隔离协程崩溃并退避拉起；独立后台模式进程退出或假死自动恢复", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Guards.IsWebUIGuardEnabled() }, func(c *Config, v bool) { c.Watchdog.Guards.SetWebUIGuard(v) }},
	{GuardResourceGuard, GuardCategorySystem, "宿主机内存与闪存预警", "巡检根分区/闪存占用 (≥88%) 与可用内存 (<48 MiB) 并推送预警与恢复通知", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.Watchdog.Guards.IsResourceGuardEnabled() }, func(c *Config, v bool) { c.Watchdog.Guards.SetResourceGuard(v) }},
	{GuardTailscaleOOM, GuardCategorySystem, "Tailscale 防 OOM 免疫保护", "持续锁定 tailscaled 进程 oom_score_adj=-1000，防止内存紧张时丢失远程运维通道", false, alwaysApplicable,
		func(c *Config) bool { return c == nil || c.SafeCommit.IsProtectTailscaleOOM() }, func(c *Config, v bool) { c.SafeCommit.SetProtectTailscaleOOM(v) }},
	{GuardSideRouterFailover, GuardCategorySystem, "旁路由离线救生艇", "主路由托管模式下探活旁路由，连续失联自动摘除策略路由切回主路由直连逃生", true,
		func(c *Config) bool {
			return c != nil && !c.Gateway.IsSideRouter() && strings.TrimSpace(c.Gateway.SideRouterIP) != ""
		},
		func(c *Config) bool { return c == nil || c.Gateway.IsSideRouterFailoverEnabled() }, func(c *Config, v bool) { c.Gateway.SetSideRouterFailover(v) }},
}

func WatchdogGuardSpecs() []WatchdogGuardSpec { return slices.Clone(watchdogGuardSpecs) }
func (c *Config) WatchdogGuardStates() map[string]bool {
	out := make(map[string]bool, len(watchdogGuardSpecs))
	for _, spec := range watchdogGuardSpecs {
		out[spec.ID] = spec.Get(c)
	}
	return out
}
func (c *Config) SetWatchdogGuard(id string, enabled bool) bool {
	if c == nil {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, spec := range watchdogGuardSpecs {
		if spec.ID == norm {
			spec.Set(c, enabled)
			return true
		}
	}
	return false
}
func (c *Config) SetAllWatchdogGuards(enabled bool) {
	if c == nil {
		return
	}
	for _, spec := range watchdogGuardSpecs {
		if spec.Applicable(c) || enabled {
			spec.Set(c, enabled)
		}
	}
}
func (c *Config) WatchdogGuardCounts() (enabled, total int, disabledIDs []string) {
	for _, spec := range watchdogGuardSpecs {
		if !spec.Applicable(c) {
			continue
		}
		total++
		if spec.Get(c) {
			enabled++
		} else {
			disabledIDs = append(disabledIDs, spec.ID)
		}
	}
	return enabled, total, disabledIDs
}
