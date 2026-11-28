// 文件职责：提供客户端看门狗守护与策略组容灾状态报告、参数配置更新及手动巡检触发接口。
package webui

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/singbox"
)

// WatchdogFailoverDTO 描述看门狗策略组容灾配置前端视图。
type WatchdogFailoverDTO struct {
	Enabled            bool     `json:"enabled"`
	Groups             []string `json:"groups"`
	IsDefaultGroups    bool     `json:"is_default_groups"`
	DefaultGroups      []string `json:"default_groups"`
	PatrolInterval     int      `json:"patrol_interval"`
	ProbeTimeoutMs     int      `json:"probe_timeout_ms"`
	ConfirmRetries     int      `json:"confirm_retries"`
	AutoFailback       bool     `json:"auto_failback"`
	FailbackCooldown   int      `json:"failback_cooldown"`
	MaxFailbackDelayMs int      `json:"max_failback_delay_ms"`
	ProbeURLs          []string `json:"probe_urls"`
	IsDefaultProbeURLs bool     `json:"is_default_probe_urls"`
}

// WatchdogGuardItemDTO 描述单项看门狗守护开关的前端展示与实时运行状态。
type WatchdogGuardItemDTO struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	Conditional bool   `json:"conditional,omitempty"`
	StatusLabel string `json:"statusLabel"`
	StatusTone  string `json:"statusTone"`
	Detail      string `json:"detail,omitempty"`
}

// WatchdogConfigDTO 描述看门狗守护参数前端视图。
type WatchdogConfigDTO struct {
	Interval        int                 `json:"interval"`
	ConfirmWait     int                 `json:"confirm_wait"`
	MaxRestarts     int                 `json:"max_restarts"`
	SubSyncEnabled  bool                `json:"sub_sync_enabled"`
	SubSyncInterval int                 `json:"sub_sync_interval"`
	Guards          map[string]bool     `json:"guards"`
	Failover        WatchdogFailoverDTO `json:"failover"`
}

// BuildWatchdogConfigDTO 根据配置构建看门狗前端有效参数 DTO。
func BuildWatchdogConfigDTO(cfg *config.Config) WatchdogConfigDTO {
	if cfg == nil {
		cfg = &config.Config{}
	}
	wd := cfg.Watchdog
	interval := wd.Interval
	if interval <= 0 {
		interval = 180
	}
	confirmWait := wd.ConfirmWait
	if confirmWait <= 0 {
		confirmWait = 30
	}
	maxRestarts := wd.MaxRestarts
	if maxRestarts <= 0 {
		maxRestarts = 3
	}
	subSyncEnabled := wd.IsSubSyncEnabled()
	subSyncInterval := wd.SubSyncInterval
	if subSyncInterval <= 0 {
		subSyncInterval = 600
	}

	fo := wd.Failover
	effGroups := fo.EffectiveGroups()
	effURLs := fo.EffectiveProbeURLs()
	cooldownSec := 180
	if fo.FailbackCooldown > 0 {
		cooldownSec = fo.FailbackCooldown
	}

	return WatchdogConfigDTO{
		Interval:        interval,
		ConfirmWait:     confirmWait,
		MaxRestarts:     maxRestarts,
		SubSyncEnabled:  subSyncEnabled,
		SubSyncInterval: subSyncInterval,
		Guards:          cfg.WatchdogGuardStates(),
		Failover: WatchdogFailoverDTO{
			Enabled:            fo.IsEnabled(),
			Groups:             effGroups,
			IsDefaultGroups:    len(fo.Groups) == 0 || slices.Equal(effGroups, config.DefaultWatchdogFailoverGroups),
			DefaultGroups:      slices.Clone(config.DefaultWatchdogFailoverGroups),
			PatrolInterval:     int(fo.EffectivePatrolInterval().Seconds()),
			ProbeTimeoutMs:     int(fo.EffectiveProbeTimeout().Milliseconds()),
			ConfirmRetries:     fo.EffectiveConfirmRetries(),
			AutoFailback:       fo.AutoFailbackEnabled(),
			FailbackCooldown:   cooldownSec,
			MaxFailbackDelayMs: fo.EffectiveMaxFailbackDelayMs(),
			ProbeURLs:          effURLs,
			IsDefaultProbeURLs: len(fo.ProbeURLs) == 0 || slices.Equal(effURLs, config.DefaultWatchdogProbeURLs),
		},
	}
}

func buildWatchdogConfigDTO(cfg *config.Config) WatchdogConfigDTO {
	return BuildWatchdogConfigDTO(cfg)
}

func (s *Server) buildWatchdogReport(cfg *config.Config) map[string]any {
	dto := buildWatchdogConfigDTO(cfg)
	snap := daemon.LoadRuntimeSnapshot()
	running := daemon.IsDaemonRunning()
	pid := 0
	if running {
		if p, err := daemon.ReadDaemonPid(); err == nil {
			pid = p
		}
	}
	limiter := daemon.NewRestartLimiterFromState(dto.MaxRestarts)

	logPath := daemon.GetDaemonLogPath()
	var logSize int64
	if fi, err := os.Stat(logPath); err == nil {
		logSize = fi.Size()
	}

	stale := running && daemon.IsDaemonBinaryStale()
	curVer := strings.TrimPrefix(strings.TrimSpace(s.opts.Version), "v")
	dmVer := strings.TrimPrefix(strings.TrimSpace(snap.DaemonVersion), "v")
	versionMismatch := running && (stale || (curVer != "" && curVer != "dev" && dmVer != "" && dmVer != "dev" && curVer != dmVer))

	// 快速查询当前 Clash Selector 列表（1.5s 超时，sing-box 未运行时不阻塞）
	var selectorGroups []daemon.SelectorGroupSummary
	if daemon.IsSingBoxRunning() {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		if list, err := daemon.InspectClashSelectors(
			ctx,
			singbox.ClashAPIEndpoints(),
			singbox.ClashAPISecret(),
			dto.Failover.Groups,
			snap.ActiveFailovers,
		); err == nil {
			selectorGroups = list
		}
		cancel()
	}

	// 若 sing-box 在线且处于默认策略组模式，则按实际存在的 Selector 自动对齐，避免展示不存在的历史分组
	if len(selectorGroups) > 0 && dto.Failover.IsDefaultGroups {
		liveSet := make(map[string]bool, len(selectorGroups))
		liveNames := make([]string, 0, len(selectorGroups))
		for _, g := range selectorGroups {
			liveSet[g.Name] = true
			liveNames = append(liveNames, g.Name)
		}
		var synced []string
		for _, g := range dto.Failover.Groups {
			if liveSet[g] {
				synced = append(synced, g)
			}
		}
		if len(synced) == 0 {
			synced = liveNames
		}
		dto.Failover.Groups = synced
		dto.Failover.DefaultGroups = slices.Clone(synced)
		for i := range selectorGroups {
			selectorGroups[i].Watched = slices.Contains(synced, selectorGroups[i].Name)
		}
	}

	aghInfo := map[string]any{
		"supported":         runtime.GOOS == "linux",
		"enabled":           cfg != nil && cfg.DNS.IsEnabled(),
		"installed":         false,
		"healthy":           false,
		"activeEngine":      constant.DNSEngineSmartDNS,
		"activeEngineLabel": "SmartDNS",
		"fallbackDoHActive": true,
	}
	if cfg != nil {
		reg := s.newDNSRegistry(cfg)
		if active := reg.ActiveEngine(); active != nil {
			st := active.Status(context.Background())
			aghInfo["activeEngine"] = active.ID()
			aghInfo["activeEngineLabel"] = active.Meta().Name
			aghInfo["installed"] = st.Installed
			aghInfo["healthy"] = st.DNSHealthy
			aghInfo["fallbackDoHActive"] = !st.Installed || !st.Running || !cfg.DNS.IsEnabled()
		}
	}

	maxLogBytes := int64(daemon.MaxDaemonLogBytes)
	if daemon.IsLowMemoryDevice() || snap.WebEmbedded {
		maxLogBytes = daemon.MaxLowMemDaemonLogBytes
	}

	webRunning := s.opts.EmbeddedInDaemon
	webEmbedded := s.opts.EmbeddedInDaemon || snap.WebEmbedded
	webListen := strings.TrimSpace(s.opts.Listen)
	webManagedBy := ""
	if st, ok := WebStatus(); ok {
		webRunning = true
		webEmbedded = st.Embedded
		webListen = cmp.Or(strings.TrimSpace(st.Listen), webListen)
		webManagedBy = st.ManagedBy
	} else if snap.WebEmbedded && running {
		webRunning = true
		webListen = cmp.Or(strings.TrimSpace(snap.WebEmbeddedListen), webListen, ":8090")
	}

	guardItems := buildWatchdogGuardItems(cfg, dto, snap, running, aghInfo, webRunning, webEmbedded, webListen)

	return map[string]any{
		"daemon": map[string]any{
			"running":           running,
			"pid":               pid,
			"daemonVersion":     snap.DaemonVersion,
			"singctlVersion":    s.opts.Version,
			"staleBinary":       stale,
			"versionMismatch":   versionMismatch,
			"startedAt":         snap.StartedAt,
			"restarts":          limiter.GetRestartCount(),
			"maxRestarts":       limiter.GetMaxRestarts(),
			"totalRestarts":     limiter.GetTotalRestarts(),
			"logPath":           logPath,
			"logSizeBytes":      logSize,
			"logMaxBytes":       maxLogBytes,
			"webEmbedded":       snap.WebEmbedded,
			"webEmbeddedListen": snap.WebEmbeddedListen,
		},
		"config":         dto,
		"guardItems":     guardItems,
		"webui": map[string]any{
			"running":   webRunning,
			"embedded":  webEmbedded,
			"listen":    webListen,
			"managedBy": webManagedBy,
		},
		"runtime":        snap,
		"selectorGroups": selectorGroups,
		"adguard":        aghInfo,
	}
}

func buildWatchdogGuardItems(
	cfg *config.Config,
	dto WatchdogConfigDTO,
	snap daemon.DaemonRuntimeSnapshot,
	daemonRunning bool,
	aghInfo map[string]any,
	webRunning, webEmbedded bool,
	webListen string,
) []WatchdogGuardItemDTO {
	if cfg == nil {
		cfg = &config.Config{}
	}
	needsSingBox := cfg.NeedsSingBox()
	specs := config.WatchdogGuardSpecs()
	items := make([]WatchdogGuardItemDTO, 0, len(specs))

	for _, spec := range specs {
		if !spec.Applicable(cfg) {
			continue
		}
		enabled := spec.Get(cfg)
		item := WatchdogGuardItemDTO{
			ID:          spec.ID,
			Category:    spec.Category,
			Title:       spec.Title,
			Description: spec.Description,
			Enabled:     enabled,
			Conditional: spec.Conditional,
		}

		if !enabled {
			item.StatusLabel = "已关闭"
			item.StatusTone = "neutral"
			item.Detail = buildGuardDisabledDetail(spec.ID, dto)
			items = append(items, item)
			continue
		}

		item.StatusLabel, item.StatusTone, item.Detail = buildGuardEnabledStatus(
			spec.ID, cfg, dto, snap, daemonRunning, needsSingBox, aghInfo, webRunning, webEmbedded, webListen,
		)
		items = append(items, item)
	}
	return items
}

func buildGuardDisabledDetail(id string, dto WatchdogConfigDTO) string {
	switch id {
	case config.GuardSingBoxProcess:
		return "sing-box 意外退出后不再自动拉起（便于手动调试）"
	case config.GuardSingBoxDNS:
		return "跳过 Clash API 内部 DNS 假死探测与重启"
	case config.GuardFailover:
		return "已暂停策略组切备，完全保留当前手动选点"
	case config.GuardSubSync:
		return fmt.Sprintf("已暂停后台同步（已保留 %d 分钟周期设置）", max(1, dto.SubSyncInterval/60))
	case config.GuardRuleSetRefresh:
		return "已暂停后台自动更新，仍可随时点击「立即更新」"
	case config.GuardLocalDNS:
		return "已暂停本地 DNS 自动重启与 dns_local 应急降级"
	case config.GuardWebUIGuard:
		return "已暂停 WebUI 崩溃退避自愈与独立进程探活拉起"
	case config.GuardResourceGuard:
		return "已暂停宿主机内存与闪存告警阈值巡检"
	case config.GuardTailscaleOOM:
		return "不再主动锁定 tailscaled 的 oom_score_adj=-1000"
	case config.GuardSideRouterFailover:
		return "旁路由失联时不再自动摘除托管子网策略路由"
	default:
		return "已手动关闭"
	}
}

func buildGuardEnabledStatus(
	id string,
	cfg *config.Config,
	dto WatchdogConfigDTO,
	snap daemon.DaemonRuntimeSnapshot,
	daemonRunning, needsSingBox bool,
	aghInfo map[string]any,
	webRunning, webEmbedded bool,
	webListen string,
) (label, tone, detail string) {
	waitLabel := "待启动"
	if daemonRunning {
		waitLabel = "守护中"
	}
	okOrNeutral := func() string {
		if daemonRunning {
			return "ok"
		}
		return "neutral"
	}

	switch id {
	case config.GuardSingBoxProcess:
		if !needsSingBox {
			return "当前模式免运行", "neutral", "旁路由托管或已手动停用 sing-box，本轮免拉起"
		}
		return waitLabel, okOrNeutral(), fmt.Sprintf("每 %ds 检测存活，异常等待 %ds 复核", dto.Interval, dto.ConfirmWait)
	case config.GuardSingBoxDNS:
		if !needsSingBox {
			return "当前模式免运行", "neutral", "当前未启用本机 sing-box 内核"
		}
		if daemonRunning && snap.LastHealthAt != "" {
			if snap.LastHealthOK && snap.LastHealthDelayMs > 0 {
				return fmt.Sprintf("%dms", snap.LastHealthDelayMs), "ok", fmt.Sprintf("最近检测正常 (%s)", snap.LastHealthAt)
			}
			if !snap.LastHealthOK {
				return "异常复核中", "warn", cmp.Or(snap.LastHealthDetail, "内部 DNS 响应异常")
			}
		}
		return waitLabel, okOrNeutral(), fmt.Sprintf("每 %ds 经 Clash API 探活内部 DNS", dto.Interval)
	case config.GuardFailover:
		if len(snap.ActiveFailovers) > 0 {
			return fmt.Sprintf("%d 组容灾中", len(snap.ActiveFailovers)), "warn", fmt.Sprintf("正由备选健康节点接管，冷却 %ds 自动回切", dto.Failover.FailbackCooldown)
		}
		if daemonRunning {
			return "巡检中", "ok", fmt.Sprintf("每 %ds 巡检 %d 组 · 复测 %d 次", dto.Failover.PatrolInterval, len(dto.Failover.Groups), dto.Failover.ConfirmRetries)
		}
		return "待启动", "neutral", fmt.Sprintf("已配置守护 %d 组", len(dto.Failover.Groups))
	case config.GuardSubSync:
		if !cfg.HasRealSubs() {
			return "待配置订阅", "neutral", "尚未配置有效订阅，配置后自动生效"
		}
		detail = fmt.Sprintf("每 %d 分钟静默比对并无感热重载", max(1, dto.SubSyncInterval/60))
		if snap.LastSubSyncAt != "" && snap.LastSubSyncResult != "" {
			detail = fmt.Sprintf("%s · %s", snap.LastSubSyncResult, snap.LastSubSyncAt)
		}
		return cmp.Or(ternaryStr(daemonRunning, "已启用", "待启动"), "已启用"), okOrNeutral(), detail
	case config.GuardRuleSetRefresh:
		detail = "每 24 小时自动校准分流规则集缓存"
		if snap.LastRuleSetAt != "" && snap.LastRuleSetResult != "" {
			detail = fmt.Sprintf("%s · %s", snap.LastRuleSetResult, snap.LastRuleSetAt)
		}
		return cmp.Or(ternaryStr(daemonRunning, "定时守护", "待启动"), "定时守护"), okOrNeutral(), detail
	case config.GuardLocalDNS:
		supported, _ := aghInfo["supported"].(bool)
		installed, _ := aghInfo["installed"].(bool)
		dnsEnabled, _ := aghInfo["enabled"].(bool)
		healthy, _ := aghInfo["healthy"].(bool)
		engineLabel, _ := aghInfo["activeEngineLabel"].(string)
		if !supported {
			return "仅 Linux", "neutral", "当前非 Linux 网关，自动跳过"
		}
		if !installed {
			return "内置 DoH 兜底", "accent", "未安装外部 DNS 引擎，由底层内置 DoH 兜底防劫持"
		}
		if !dnsEnabled {
			return "引擎已停用", "neutral", fmt.Sprintf("%s 当前在 DNS 设置中处于禁用状态", cmp.Or(engineLabel, "本地 DNS"))
		}
		if healthy {
			return "健康", "ok", fmt.Sprintf("正在守护 %s，失活时自动应急降级", cmp.Or(engineLabel, "本地 DNS"))
		}
		return "待自愈", "warn", fmt.Sprintf("%s 状态异常，下轮巡检将尝试自愈或降级", cmp.Or(engineLabel, "本地 DNS"))
	case config.GuardWebUIGuard:
		if webEmbedded {
			return "合体自愈中", "ok", fmt.Sprintf("单进程合体模式 (%s)，异常/panic 自动退避拉起", cmp.Or(webListen, ":8090"))
		}
		if webRunning {
			return "独立守护中", okOrNeutral(), fmt.Sprintf("独立后台 (%s)，意外退出或假死自动恢复", cmp.Or(webListen, ":8090"))
		}
		return "未启动面板", "neutral", "仅在 WebUI 后台运行期间负责保活，主动 web stop 不干扰"
	case config.GuardResourceGuard:
		return waitLabel, okOrNeutral(), "根分区/闪存 ≥88% 或可用内存 <48 MiB 时推送告警"
	case config.GuardTailscaleOOM:
		if runtime.GOOS != "linux" {
			return "仅 Linux", "neutral", "当前非 Linux 平台，自动跳过"
		}
		return waitLabel, okOrNeutral(), "持续锁定 tailscaled oom_score_adj=-1000"
	case config.GuardSideRouterFailover:
		ip := strings.TrimSpace(cfg.Gateway.SideRouterIP)
		return waitLabel, okOrNeutral(), fmt.Sprintf("持续探活旁路由 %s，连续失联自动直连逃生", ip)
	default:
		return waitLabel, okOrNeutral(), ""
	}
}

func (s *Server) handleWatchdogGet(w http.ResponseWriter, r *http.Request) {
	cfg := s.readConfigOrEmpty()
	writeJSON(w, http.StatusOK, s.buildWatchdogReport(cfg))
}

type watchdogConfigUpdateReq struct {
	Interval        *int            `json:"interval"`
	ConfirmWait     *int            `json:"confirm_wait"`
	MaxRestarts     *int            `json:"max_restarts"`
	SubSyncEnabled  *bool           `json:"sub_sync_enabled"`
	SubSyncInterval *int            `json:"sub_sync_interval"`
	Guards          map[string]bool `json:"guards"`
	AllGuards       *bool           `json:"all_guards"`
	Failover        *struct {
		Enabled            *bool    `json:"enabled"`
		Groups             []string `json:"groups"`
		HasGroups          bool     `json:"has_groups"`
		PatrolInterval     *int     `json:"patrol_interval"`
		ProbeTimeoutMs     *int     `json:"probe_timeout_ms"`
		ConfirmRetries     *int     `json:"confirm_retries"`
		AutoFailback       *bool    `json:"auto_failback"`
		FailbackCooldown   *int     `json:"failback_cooldown"`
		MaxFailbackDelayMs *int     `json:"max_failback_delay_ms"`
		ProbeURLs          []string `json:"probe_urls"`
		HasProbeURLs       bool     `json:"has_probe_urls"`
	} `json:"failover"`
}

func (s *Server) handleWatchdogConfigPut(w http.ResponseWriter, r *http.Request) {
	var req watchdogConfigUpdateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}

	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cfgPath := configPathFor(s)
	snap, loadErr := s.loadConfigSnapshot()
	var cfg *config.Config
	if loadErr == nil && snap != nil {
		cfg = snap.Clone()
	} else {
		cfg = &config.Config{
			Watchdog: config.WatchdogConfig{
				Interval:        180,
				ConfirmWait:     30,
				MaxRestarts:     3,
				SubSyncInterval: 600,
			},
		}
	}

	if req.Interval != nil {
		cfg.Watchdog.Interval = min(max(15, *req.Interval), 86400)
	}
	if req.ConfirmWait != nil {
		cfg.Watchdog.ConfirmWait = min(max(5, *req.ConfirmWait), 600)
	}
	if req.MaxRestarts != nil {
		cfg.Watchdog.MaxRestarts = min(max(1, *req.MaxRestarts), 50)
	}
	if req.SubSyncEnabled != nil {
		if !*req.SubSyncEnabled {
			cfg.Watchdog.SubSyncInterval = -1
			cfg.Watchdog.Guards.SetSubSync(true)
		} else {
			iv := 600
			if req.SubSyncInterval != nil && *req.SubSyncInterval > 0 {
				iv = min(max(60, *req.SubSyncInterval), 86400)
			} else if cfg.Watchdog.SubSyncInterval > 0 {
				iv = cfg.Watchdog.SubSyncInterval
			}
			cfg.Watchdog.SubSyncInterval = iv
			cfg.Watchdog.SetSubSyncEnabled(true)
		}
	} else if req.SubSyncInterval != nil {
		if *req.SubSyncInterval < 0 {
			cfg.Watchdog.SubSyncInterval = -1
			cfg.Watchdog.Guards.SetSubSync(true)
		} else {
			cfg.Watchdog.SubSyncInterval = min(max(60, *req.SubSyncInterval), 86400)
		}
	}
	if req.AllGuards != nil {
		cfg.SetAllWatchdogGuards(*req.AllGuards)
	}
	for k, v := range req.Guards {
		if !cfg.SetWatchdogGuard(k, v) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("未知的看门狗守护项 %q", k))
			return
		}
	}

	if req.Failover != nil {
		fo := &cfg.Watchdog.Failover
		if req.Failover.Enabled != nil {
			if *req.Failover.Enabled {
				fo.Enabled = nil // 默认即为开启，省略字段保持 YAML 清爽
			} else {
				v := false
				fo.Enabled = &v
			}
		}
		if req.Failover.HasGroups || req.Failover.Groups != nil {
			var cleaned []string
			for _, g := range req.Failover.Groups {
				g = strings.TrimSpace(g)
				if g != "" && !slices.Contains(cleaned, g) {
					cleaned = append(cleaned, g)
				}
			}
			if len(cleaned) == 0 || slices.Equal(cleaned, config.DefaultWatchdogFailoverGroups) {
				fo.Groups = nil
			} else {
				fo.Groups = cleaned
			}
		}
		if req.Failover.PatrolInterval != nil {
			v := min(max(10, *req.Failover.PatrolInterval), 3600)
			if v == 300 {
				fo.PatrolInterval = 0
			} else {
				fo.PatrolInterval = v
			}
		}
		if req.Failover.ProbeTimeoutMs != nil {
			v := min(max(500, *req.Failover.ProbeTimeoutMs), 15000)
			if v == 5000 {
				fo.ProbeTimeoutMs = 0
			} else {
				fo.ProbeTimeoutMs = v
			}
		}
		if req.Failover.ConfirmRetries != nil {
			v := min(max(0, *req.Failover.ConfirmRetries), 5)
			switch v {
			case 0:
				fo.ConfirmRetries = -1 // 显式不复测
			case 2:
				fo.ConfirmRetries = 0 // 默认复测 2 次，省略字段保持清爽
			default:
				fo.ConfirmRetries = v
			}
		}
		if req.Failover.AutoFailback != nil {
			if !*req.Failover.AutoFailback {
				fo.FailbackCooldown = -1
			} else {
				cd := 180
				if req.Failover.FailbackCooldown != nil && *req.Failover.FailbackCooldown >= 0 {
					cd = min(max(10, *req.Failover.FailbackCooldown), 86400)
				} else if fo.FailbackCooldown > 0 {
					cd = fo.FailbackCooldown
				}
				if cd == 180 {
					fo.FailbackCooldown = 0
				} else {
					fo.FailbackCooldown = cd
				}
			}
		} else if req.Failover.FailbackCooldown != nil {
			if *req.Failover.FailbackCooldown < 0 {
				fo.FailbackCooldown = -1
			} else {
				cd := min(max(10, *req.Failover.FailbackCooldown), 86400)
				if cd == 180 {
					fo.FailbackCooldown = 0
				} else {
					fo.FailbackCooldown = cd
				}
			}
		}
		if req.Failover.MaxFailbackDelayMs != nil {
			v := min(max(100, *req.Failover.MaxFailbackDelayMs), 5000)
			if v == 600 {
				fo.MaxFailbackDelayMs = 0
			} else {
				fo.MaxFailbackDelayMs = v
			}
		}
		if req.Failover.HasProbeURLs || req.Failover.ProbeURLs != nil {
			var urls []string
			for _, raw := range req.Failover.ProbeURLs {
				u := strings.TrimSpace(raw)
				if u == "" {
					continue
				}
				parsed, pErr := url.Parse(u)
				if pErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
					writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("无效的探测 URL %q（需以 http:// 或 https:// 开头）", u))
					return
				}
				if !slices.Contains(urls, u) {
					urls = append(urls, u)
				}
			}
			if len(urls) == 0 || slices.Equal(urls, config.DefaultWatchdogProbeURLs) {
				fo.ProbeURLs = nil
			} else {
				fo.ProbeURLs = urls
			}
		}
	}

	if err := backupConfig(cfgPath); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "备份配置失败: "+err.Error())
		return
	}
	if err := s.saveConfig(cfg); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "保存配置失败: "+err.Error())
		return
	}

	reloaded := daemon.NotifyReload()
	if !cfg.Watchdog.Failover.IsEnabled() {
		daemon.UpdateRuntimeState(func(snap *daemon.DaemonRuntimeSnapshot) {
			snap.ActiveFailovers = nil
		})
	}

	resp := s.buildWatchdogReport(cfg)
	resp["ok"] = true
	resp["daemonReloaded"] = reloaded
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWatchdogPatrolPost(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil || cfg == nil {
		writeJSONError(w, http.StatusInternalServerError, "加载配置失败")
		return
	}
	if !daemon.IsSingBoxRunning() {
		writeJSONError(w, http.StatusBadRequest, "sing-box 未运行，无法执行策略组容灾探测")
		return
	}

	if daemon.IsDaemonRunning() {
		daemon.NotifyReload()
		time.Sleep(800 * time.Millisecond)
	} else {
		prevSnap := daemon.LoadRuntimeSnapshot()
		st := daemon.NewGroupFailoverState()
		st.SingBoxConfigPath = cmp.Or(s.opts.SingBoxConfigPath, constant.SingBoxConfigFile)
		st.EnableWANGate = true
		st.ApplyConfig(cfg.Watchdog.Failover)
		st.RestoreSnapshot(prevSnap.ActiveFailovers)
		if st.ConfirmRetries > 1 {
			st.ConfirmRetries = 1
		}
		st.ConfirmRetryDelay = 1500 * time.Millisecond
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		st.Patrol(ctx, singbox.ClashAPIEndpoints(), singbox.ClashAPISecret())
		cancel()
		nowStr := time.Now().Format(time.DateTime)
		active := st.ActiveSnapshot()
		daemon.UpdateRuntimeState(func(snap *daemon.DaemonRuntimeSnapshot) {
			snap.LastFailoverAt = nowStr
			snap.ActiveFailovers = active
		})
	}

	resp := s.buildWatchdogReport(cfg)
	resp["ok"] = true
	writeJSON(w, http.StatusOK, resp)
}
