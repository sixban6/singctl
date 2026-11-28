// 文件职责：定义看门狗细粒度守护开关（WatchdogGuardsConfig）、声明式守护项元数据表与单项/批量切换逻辑（默认全开）。
package config

import (
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// 看门狗细分守护项 ID 常量（9 项常规守护 + 1 项条件守护）。
const (
	GuardSingBoxProcess     = "singbox_process"
	GuardSingBoxDNS         = "singbox_dns"
	GuardFailover           = "failover"
	GuardSubSync            = "sub_sync"
	GuardRuleSetRefresh     = "ruleset_refresh"
	GuardLocalDNS           = "local_dns"
	GuardWebUIGuard         = "webui_guard"
	GuardResourceGuard      = "resource_guard"
	GuardTailscaleOOM       = "tailscale_oom"
	GuardSideRouterFailover = "side_router_failover"
)

const (
	GuardCategoryProxy  = "proxy"
	GuardCategorySync   = "sync"
	GuardCategorySystem = "system"
)

func boolPtrOrTrue(p *bool) bool {
	return p == nil || *p
}

func setDefaultTrueBoolPtr(dst **bool, enabled bool) {
	if enabled {
		*dst = nil
		return
	}
	*dst = new(false)
}

// WatchdogGuardsConfig 承载看门狗各子任务的独立开关（nil 表示默认开启，显式关闭写入 false）。
type WatchdogGuardsConfig struct {
	SingBoxProcess *bool `yaml:"singbox_process,omitempty" json:"singbox_process,omitempty"`
	SingBoxDNS     *bool `yaml:"singbox_dns,omitempty" json:"singbox_dns,omitempty"`
	SubSync        *bool `yaml:"sub_sync,omitempty" json:"sub_sync,omitempty"`
	RuleSetRefresh *bool `yaml:"ruleset_refresh,omitempty" json:"ruleset_refresh,omitempty"`
	LocalDNS       *bool `yaml:"local_dns,omitempty" json:"local_dns,omitempty"`
	WebUIGuard     *bool `yaml:"webui_guard,omitempty" json:"webui_guard,omitempty"`
	ResourceGuard  *bool `yaml:"resource_guard,omitempty" json:"resource_guard,omitempty"`
}

// IsEmpty 判断是否所有细分守护项均处于默认开启（未显式落盘）状态。
func (g WatchdogGuardsConfig) IsEmpty() bool {
	return g.SingBoxProcess == nil &&
		g.SingBoxDNS == nil &&
		g.SubSync == nil &&
		g.RuleSetRefresh == nil &&
		g.LocalDNS == nil &&
		g.WebUIGuard == nil &&
		g.ResourceGuard == nil
}

// Clone 返回 WatchdogGuardsConfig 的深拷贝。
func (g WatchdogGuardsConfig) Clone() WatchdogGuardsConfig {
	return WatchdogGuardsConfig{
		SingBoxProcess: cloneBoolPtr(g.SingBoxProcess),
		SingBoxDNS:     cloneBoolPtr(g.SingBoxDNS),
		SubSync:        cloneBoolPtr(g.SubSync),
		RuleSetRefresh: cloneBoolPtr(g.RuleSetRefresh),
		LocalDNS:       cloneBoolPtr(g.LocalDNS),
		WebUIGuard:     cloneBoolPtr(g.WebUIGuard),
		ResourceGuard:  cloneBoolPtr(g.ResourceGuard),
	}
}

func (g WatchdogGuardsConfig) IsSingBoxProcessEnabled() bool { return boolPtrOrTrue(g.SingBoxProcess) }
func (g WatchdogGuardsConfig) IsSingBoxDNSEnabled() bool     { return boolPtrOrTrue(g.SingBoxDNS) }
func (g WatchdogGuardsConfig) IsSubSyncEnabled() bool        { return boolPtrOrTrue(g.SubSync) }
func (g WatchdogGuardsConfig) IsRuleSetRefreshEnabled() bool { return boolPtrOrTrue(g.RuleSetRefresh) }
func (g WatchdogGuardsConfig) IsLocalDNSEnabled() bool       { return boolPtrOrTrue(g.LocalDNS) }
func (g WatchdogGuardsConfig) IsWebUIGuardEnabled() bool     { return boolPtrOrTrue(g.WebUIGuard) }
func (g WatchdogGuardsConfig) IsResourceGuardEnabled() bool  { return boolPtrOrTrue(g.ResourceGuard) }

func (g *WatchdogGuardsConfig) SetSingBoxProcess(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SingBoxProcess, enabled)
	}
}

func (g *WatchdogGuardsConfig) SetSingBoxDNS(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SingBoxDNS, enabled)
	}
}

func (g *WatchdogGuardsConfig) SetSubSync(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.SubSync, enabled)
	}
}

func (g *WatchdogGuardsConfig) SetRuleSetRefresh(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.RuleSetRefresh, enabled)
	}
}

func (g *WatchdogGuardsConfig) SetLocalDNS(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.LocalDNS, enabled)
	}
}

func (g *WatchdogGuardsConfig) SetWebUIGuard(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.WebUIGuard, enabled)
	}
}

func (g *WatchdogGuardsConfig) SetResourceGuard(enabled bool) {
	if g != nil {
		setDefaultTrueBoolPtr(&g.ResourceGuard, enabled)
	}
}

// UnmarshalYAML 解析 watchdog.guards 子块（对 true 保持 nil 以保持配置整洁，仅对 false 显式保存）。
func (g *WatchdogGuardsConfig) UnmarshalYAML(node *yaml.Node) error {
	var raw struct {
		SingBoxProcess *bool `yaml:"singbox_process"`
		SingBoxDNS     *bool `yaml:"singbox_dns"`
		SubSync        *bool `yaml:"sub_sync"`
		RuleSetRefresh *bool `yaml:"ruleset_refresh"`
		LocalDNS       *bool `yaml:"local_dns"`
		WebUIGuard     *bool `yaml:"webui_guard"`
		ResourceGuard  *bool `yaml:"resource_guard"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	g.SetSingBoxProcess(boolPtrOrTrue(raw.SingBoxProcess))
	g.SetSingBoxDNS(boolPtrOrTrue(raw.SingBoxDNS))
	g.SetSubSync(boolPtrOrTrue(raw.SubSync))
	g.SetRuleSetRefresh(boolPtrOrTrue(raw.RuleSetRefresh))
	g.SetLocalDNS(boolPtrOrTrue(raw.LocalDNS))
	g.SetWebUIGuard(boolPtrOrTrue(raw.WebUIGuard))
	g.SetResourceGuard(boolPtrOrTrue(raw.ResourceGuard))
	return nil
}

// IsSubSyncEnabled 返回是否开启后台订阅节点自动同步（兼容历史 sub_sync_interval: -1 与 guards.sub_sync）。
func (w WatchdogConfig) IsSubSyncEnabled() bool {
	if w.SubSyncInterval < 0 {
		return false
	}
	return w.Guards.IsSubSyncEnabled()
}

// SetSubSyncEnabled 设置后台订阅自动同步开关（关闭时保留用户已设正数间隔，开启时若间隔为负数则恢复默认 600 秒）。
func (w *WatchdogConfig) SetSubSyncEnabled(enabled bool) {
	if w == nil {
		return
	}
	w.Guards.SetSubSync(enabled)
	if enabled && w.SubSyncInterval < 0 {
		w.SubSyncInterval = 600
	}
}

// WatchdogGuardSpec 声明单个看门狗守护项的元数据与读写回调（单一事实来源，供后端与 WebUI 复用）。
type WatchdogGuardSpec struct {
	ID          string
	Category    string
	Title       string
	Description string
	Conditional bool
	Applicable  func(cfg *Config) bool
	Get         func(cfg *Config) bool
	Set         func(cfg *Config, enabled bool)
}

func alwaysApplicable(_ *Config) bool { return true }

var watchdogGuardSpecs = []WatchdogGuardSpec{
	{
		ID:          GuardSingBoxProcess,
		Category:    GuardCategoryProxy,
		Title:       "sing-box 进程崩溃拉起",
		Description: "周期检测 sing-box 进程存活，异常退出或 OOM 后二次确认并自动拉起",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Guards.IsSingBoxProcessEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.Guards.SetSingBoxProcess(enabled) },
	},
	{
		ID:          GuardSingBoxDNS,
		Category:    GuardCategoryProxy,
		Title:       "sing-box 内部 DNS 假死自愈",
		Description: "经 Clash API 探测内部 DNS 解析，连续假死时二次确认并自动重启恢复",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Guards.IsSingBoxDNSEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.Guards.SetSingBoxDNS(enabled) },
	},
	{
		ID:          GuardFailover,
		Category:    GuardCategoryProxy,
		Title:       "策略组自动故障切换",
		Description: "巡检受保护策略组节点连通性，失效无缝切备、主节点恢复后自动回切",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Failover.IsEnabled() },
		Set: func(cfg *Config, enabled bool) {
			if enabled {
				cfg.Watchdog.Failover.Enabled = nil
				return
			}
			cfg.Watchdog.Failover.Enabled = new(false)
		},
	},
	{
		ID:          GuardSubSync,
		Category:    GuardCategorySync,
		Title:       "订阅节点无感热同步",
		Description: "后台比对订阅节点指纹变化，预检通过后原子热切换并保留手动修改",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.IsSubSyncEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.SetSubSyncEnabled(enabled) },
	},
	{
		ID:          GuardRuleSetRefresh,
		Category:    GuardCategorySync,
		Title:       "规则集 (.srs) 静默刷新",
		Description: "每 24 小时检查规则集缓存 TTL 并静默更新分流数据库",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Guards.IsRuleSetRefreshEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.Guards.SetRuleSetRefresh(enabled) },
	},
	{
		ID:          GuardLocalDNS,
		Category:    GuardCategorySystem,
		Title:       "本地防劫持 DNS 自愈与降级",
		Description: "守护 AdGuard Home / SmartDNS，失活自愈失败时临时切换安全应急上游防断网",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Guards.IsLocalDNSEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.Guards.SetLocalDNS(enabled) },
	},
	{
		ID:          GuardWebUIGuard,
		Category:    GuardCategorySystem,
		Title:       "WebUI 面板保活与自愈",
		Description: "合体模式隔离协程崩溃并退避拉起；独立后台模式进程退出或假死自动恢复",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Guards.IsWebUIGuardEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.Guards.SetWebUIGuard(enabled) },
	},
	{
		ID:          GuardResourceGuard,
		Category:    GuardCategorySystem,
		Title:       "宿主机内存与闪存预警",
		Description: "巡检根分区/闪存占用 (≥88%) 与可用内存 (<48 MiB) 并推送预警与恢复通知",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.Watchdog.Guards.IsResourceGuardEnabled() },
		Set:         func(cfg *Config, enabled bool) { cfg.Watchdog.Guards.SetResourceGuard(enabled) },
	},
	{
		ID:          GuardTailscaleOOM,
		Category:    GuardCategorySystem,
		Title:       "Tailscale 防 OOM 免疫保护",
		Description: "持续锁定 tailscaled 进程 oom_score_adj=-1000，防止内存紧张时丢失远程运维通道",
		Applicable:  alwaysApplicable,
		Get:         func(cfg *Config) bool { return cfg == nil || cfg.SafeCommit.IsProtectTailscaleOOM() },
		Set:         func(cfg *Config, enabled bool) { cfg.SafeCommit.SetProtectTailscaleOOM(enabled) },
	},
	{
		ID:          GuardSideRouterFailover,
		Category:    GuardCategorySystem,
		Title:       "旁路由离线救生艇",
		Description: "主路由托管模式下探活旁路由，连续失联自动摘除策略路由切回主路由直连逃生",
		Conditional: true,
		Applicable: func(cfg *Config) bool {
			return cfg != nil && !cfg.Gateway.IsSideRouter() && strings.TrimSpace(cfg.Gateway.SideRouterIP) != ""
		},
		Get: func(cfg *Config) bool { return cfg == nil || cfg.Gateway.IsSideRouterFailoverEnabled() },
		Set: func(cfg *Config, enabled bool) { cfg.Gateway.SetSideRouterFailover(enabled) },
	},
}

// WatchdogGuardSpecs 返回所有看门狗守护项规格列表的副本。
func WatchdogGuardSpecs() []WatchdogGuardSpec {
	return slices.Clone(watchdogGuardSpecs)
}

// WatchdogGuardStates 返回所有看门狗守护项当前开关状态映射。
func (c *Config) WatchdogGuardStates() map[string]bool {
	out := make(map[string]bool, len(watchdogGuardSpecs))
	for _, spec := range watchdogGuardSpecs {
		out[spec.ID] = spec.Get(c)
	}
	return out
}

// SetWatchdogGuard 按 ID 设置单个看门狗守护项开关，未知 ID 返回 false。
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

// SetAllWatchdogGuards 批量开启或暂停所有适用当前拓扑的看门狗守护项。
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

// WatchdogGuardCounts 统计当前配置下已开启与总计适用的守护项数量及被关闭的 ID 列表。
func (c *Config) WatchdogGuardCounts() (enabled int, total int, disabledIDs []string) {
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
