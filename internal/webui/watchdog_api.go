// 文件职责：提供客户端看门狗守护与策略组容灾状态报告、参数配置更新及手动巡检触发接口。
package webui

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/singbox"
)

type WatchdogFailoverDTO struct {
	Enabled, IsDefaultGroups, AutoFailback, IsDefaultProbeURLs                           bool
	Groups, DefaultGroups, ProbeURLs                                                     []string
	PatrolInterval, ProbeTimeoutMs, ConfirmRetries, FailbackCooldown, MaxFailbackDelayMs int
}

// MarshalJSON keeps lowercase camel/snake keys identical to the original DTO.
type watchdogFailoverJSON struct {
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

type WatchdogConfigDTO struct {
	Interval        int                  `json:"interval"`
	ConfirmWait     int                  `json:"confirm_wait"`
	MaxRestarts     int                  `json:"max_restarts"`
	SubSyncEnabled  bool                 `json:"sub_sync_enabled"`
	SubSyncInterval int                  `json:"sub_sync_interval"`
	Guards          map[string]bool      `json:"guards"`
	Failover        watchdogFailoverJSON `json:"failover"`
}

func BuildWatchdogConfigDTO(cfg *config.Config) WatchdogConfigDTO {
	if cfg == nil {
		cfg = &config.Config{}
	}
	wd, fo := cfg.Watchdog, cfg.Watchdog.Failover
	effGroups, effURLs := fo.EffectiveGroups(), fo.EffectiveProbeURLs()
	return WatchdogConfigDTO{
		Interval: cmp.Or(wd.Interval, 180), ConfirmWait: cmp.Or(wd.ConfirmWait, 30),
		MaxRestarts: cmp.Or(wd.MaxRestarts, 3), SubSyncEnabled: wd.IsSubSyncEnabled(),
		SubSyncInterval: cmp.Or(wd.SubSyncInterval, 600), Guards: cfg.WatchdogGuardStates(),
		Failover: watchdogFailoverJSON{
			Enabled: fo.IsEnabled(), Groups: effGroups,
			IsDefaultGroups: len(fo.Groups) == 0 || slices.Equal(effGroups, config.DefaultWatchdogFailoverGroups),
			DefaultGroups:   slices.Clone(config.DefaultWatchdogFailoverGroups),
			PatrolInterval:  int(fo.EffectivePatrolInterval().Seconds()), ProbeTimeoutMs: int(fo.EffectiveProbeTimeout().Milliseconds()),
			ConfirmRetries: fo.EffectiveConfirmRetries(), AutoFailback: fo.AutoFailbackEnabled(),
			FailbackCooldown: cmp.Or(max(0, fo.FailbackCooldown), 180), MaxFailbackDelayMs: fo.EffectiveMaxFailbackDelayMs(),
			ProbeURLs: effURLs, IsDefaultProbeURLs: len(fo.ProbeURLs) == 0 || slices.Equal(effURLs, config.DefaultWatchdogProbeURLs),
		},
	}
}

func (s *Server) buildWatchdogReport(cfg *config.Config) map[string]any {
	dto, snap, running := BuildWatchdogConfigDTO(cfg), daemon.LoadRuntimeSnapshot(), daemon.IsDaemonRunning()
	pid := 0
	if running {
		pid, _ = daemon.ReadDaemonPid()
	}
	limiter, logPath := daemon.NewRestartLimiterFromState(dto.MaxRestarts), daemon.GetDaemonLogPath()
	var logSize int64
	if fi, err := os.Stat(logPath); err == nil {
		logSize = fi.Size()
	}
	stale := running && daemon.IsDaemonBinaryStale()
	curVer, dmVer := strings.TrimPrefix(strings.TrimSpace(s.opts.Version), "v"), strings.TrimPrefix(strings.TrimSpace(snap.DaemonVersion), "v")
	versionMismatch := running && (stale || (curVer != "" && curVer != "dev" && dmVer != "" && dmVer != "dev" && curVer != dmVer))

	var selectorGroups []daemon.SelectorGroupSummary
	if daemon.IsSingBoxRunning() {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		if list, err := daemon.InspectClashSelectors(ctx, singbox.ClashAPIEndpoints(), singbox.ClashAPISecret(), dto.Failover.Groups, snap.ActiveFailovers); err == nil {
			selectorGroups = list
		}
		cancel()
	}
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
		dto.Failover.Groups, dto.Failover.DefaultGroups = synced, slices.Clone(synced)
		for i := range selectorGroups {
			selectorGroups[i].Watched = slices.Contains(synced, selectorGroups[i].Name)
		}
	}

	aghInfo := map[string]any{
		"supported": runtime.GOOS == "linux", "enabled": cfg != nil && cfg.DNS.IsEnabled(),
		"installed": false, "healthy": false, "activeEngine": constant.DNSEngineSmartDNS,
		"activeEngineLabel": "SmartDNS", "fallbackDoHActive": true,
	}
	if cfg != nil {
		if active := s.newDNSRegistry(cfg).ActiveEngine(); active != nil {
			st := active.Status(context.Background())
			aghInfo["activeEngine"], aghInfo["activeEngineLabel"] = active.ID(), active.Meta().Name
			aghInfo["installed"], aghInfo["healthy"] = st.Installed, st.DNSHealthy
			aghInfo["fallbackDoHActive"] = !st.Installed || !st.Running || !cfg.DNS.IsEnabled()
		}
	}
	maxLogBytes := int64(daemon.MaxDaemonLogBytes)
	if daemon.IsLowMemoryDevice() || snap.WebEmbedded {
		maxLogBytes = daemon.MaxLowMemDaemonLogBytes
	}
	webRunning, webEmbedded := s.opts.EmbeddedInDaemon, s.opts.EmbeddedInDaemon || snap.WebEmbedded
	webListen, webManagedBy := strings.TrimSpace(s.opts.Listen), ""
	if st, ok := WebStatus(); ok {
		webRunning, webEmbedded, webListen, webManagedBy = true, st.Embedded, cmp.Or(strings.TrimSpace(st.Listen), webListen), st.ManagedBy
	} else if snap.WebEmbedded && running {
		webRunning, webListen = true, cmp.Or(strings.TrimSpace(snap.WebEmbeddedListen), webListen, ":8090")
	}

	return map[string]any{
		"daemon": map[string]any{
			"running": running, "pid": pid, "daemonVersion": snap.DaemonVersion, "singctlVersion": s.opts.Version,
			"staleBinary": stale, "versionMismatch": versionMismatch, "startedAt": snap.StartedAt,
			"restarts": limiter.GetRestartCount(), "maxRestarts": limiter.GetMaxRestarts(), "totalRestarts": limiter.GetTotalRestarts(),
			"logPath": logPath, "logSizeBytes": logSize, "logMaxBytes": maxLogBytes,
			"webEmbedded": snap.WebEmbedded, "webEmbeddedListen": snap.WebEmbeddedListen,
		},
		"config": dto, "guardItems": buildWatchdogGuardItems(cfg, dto, snap, running, aghInfo, webRunning, webEmbedded, webListen),
		"webui":   map[string]any{"running": webRunning, "embedded": webEmbedded, "listen": webListen, "managedBy": webManagedBy},
		"runtime": snap, "selectorGroups": selectorGroups, "adguard": aghInfo,
	}
}

var guardDisabledDetails = map[string]string{
	config.GuardSingBoxProcess:     "sing-box 意外退出后不再自动拉起（便于手动调试）",
	config.GuardSingBoxDNS:         "跳过 Clash API 内部 DNS 假死探测与重启",
	config.GuardFailover:           "已暂停策略组切备，完全保留当前手动选点",
	config.GuardRuleSetRefresh:     "已暂停后台自动更新，仍可随时点击「立即更新」",
	config.GuardLocalDNS:           "已暂停本地 DNS 自动重启与 dns_local 应急降级",
	config.GuardWebUIGuard:         "已暂停 WebUI 崩溃退避自愈与独立进程探活拉起",
	config.GuardResourceGuard:      "已暂停宿主机内存与闪存告警阈值巡检",
	config.GuardTailscaleOOM:       "不再主动锁定 tailscaled 的 oom_score_adj=-1000",
	config.GuardSideRouterFailover: "旁路由失联时不再自动摘除托管子网策略路由",
}

func buildWatchdogGuardItems(cfg *config.Config, dto WatchdogConfigDTO, snap daemon.DaemonRuntimeSnapshot, daemonRunning bool, aghInfo map[string]any, webRunning, webEmbedded bool, webListen string) []WatchdogGuardItemDTO {
	if cfg == nil {
		cfg = &config.Config{}
	}
	needsSingBox, specs := cfg.NeedsSingBox(), config.WatchdogGuardSpecs()
	items := make([]WatchdogGuardItemDTO, 0, len(specs))
	for _, spec := range specs {
		if !spec.Applicable(cfg) {
			continue
		}
		enabled := spec.Get(cfg)
		item := WatchdogGuardItemDTO{
			ID: spec.ID, Category: spec.Category, Title: spec.Title,
			Description: spec.Description, Enabled: enabled, Conditional: spec.Conditional,
		}
		if !enabled {
			item.StatusLabel, item.StatusTone = "已关闭", "neutral"
			if spec.ID == config.GuardSubSync {
				item.Detail = fmt.Sprintf("已暂停后台同步（已保留 %d 分钟周期设置）", max(1, dto.SubSyncInterval/60))
			} else {
				item.Detail = cmp.Or(guardDisabledDetails[spec.ID], "已手动关闭")
			}
		} else {
			item.StatusLabel, item.StatusTone, item.Detail = buildGuardEnabledStatus(spec.ID, cfg, dto, snap, daemonRunning, needsSingBox, aghInfo, webRunning, webEmbedded, webListen)
		}
		items = append(items, item)
	}
	return items
}

func buildGuardEnabledStatus(id string, cfg *config.Config, dto WatchdogConfigDTO, snap daemon.DaemonRuntimeSnapshot, daemonRunning, needsSingBox bool, aghInfo map[string]any, webRunning, webEmbedded bool, webListen string) (string, string, string) {
	waitLabel, okTone := "待启动", "neutral"
	if daemonRunning {
		waitLabel, okTone = "守护中", "ok"
	}
	switch id {
	case config.GuardSingBoxProcess:
		if !needsSingBox {
			return "当前模式免运行", "neutral", "旁路由托管或已手动停用 sing-box，本轮免拉起"
		}
		return waitLabel, okTone, fmt.Sprintf("每 %ds 检测存活，异常等待 %ds 复核", dto.Interval, dto.ConfirmWait)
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
		return waitLabel, okTone, fmt.Sprintf("每 %ds 经 Clash API 探活内部 DNS", dto.Interval)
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
		detail := fmt.Sprintf("每 %d 分钟静默比对并无感热重载", max(1, dto.SubSyncInterval/60))
		if snap.LastSubSyncAt != "" && snap.LastSubSyncResult != "" {
			detail = fmt.Sprintf("%s · %s", snap.LastSubSyncResult, snap.LastSubSyncAt)
		}
		if daemonRunning {
			return "已启用", okTone, detail
		}
		return "待启动", okTone, detail
	case config.GuardRuleSetRefresh:
		detail := "每 24 小时自动校准分流规则集缓存"
		if snap.LastRuleSetAt != "" && snap.LastRuleSetResult != "" {
			detail = fmt.Sprintf("%s · %s", snap.LastRuleSetResult, snap.LastRuleSetAt)
		}
		if daemonRunning {
			return "定时守护", okTone, detail
		}
		return "待启动", okTone, detail
	case config.GuardLocalDNS:
		supported, _ := aghInfo["supported"].(bool)
		installed, _ := aghInfo["installed"].(bool)
		dnsEnabled, _ := aghInfo["enabled"].(bool)
		healthy, _ := aghInfo["healthy"].(bool)
		engLabel := cmp.Or(asStr(aghInfo["activeEngineLabel"]), "本地 DNS")
		switch {
		case !supported:
			return "仅 Linux", "neutral", "当前非 Linux 网关，自动跳过"
		case !installed:
			return "内置 DoH 兜底", "accent", "未安装外部 DNS 引擎，由底层内置 DoH 兜底防劫持"
		case !dnsEnabled:
			return "引擎已停用", "neutral", fmt.Sprintf("%s 当前在 DNS 设置中处于禁用状态", engLabel)
		case healthy:
			return "健康", "ok", fmt.Sprintf("正在守护 %s，失活时自动应急降级", engLabel)
		default:
			return "待自愈", "warn", fmt.Sprintf("%s 状态异常，下轮巡检将尝试自愈或降级", engLabel)
		}
	case config.GuardWebUIGuard:
		if webEmbedded {
			return "合体自愈中", "ok", fmt.Sprintf("单进程合体模式 (%s)，异常/panic 自动退避拉起", cmp.Or(webListen, ":8090"))
		}
		if webRunning {
			return "独立守护中", okTone, fmt.Sprintf("独立后台 (%s)，意外退出或假死自动恢复", cmp.Or(webListen, ":8090"))
		}
		return "未启动面板", "neutral", "仅在 WebUI 后台运行期间负责保活，主动 web stop 不干扰"
	case config.GuardResourceGuard:
		return waitLabel, okTone, "根分区/闪存 ≥88% 或可用内存 <48 MiB 时推送告警"
	case config.GuardTailscaleOOM:
		if runtime.GOOS != "linux" {
			return "仅 Linux", "neutral", "当前非 Linux 平台，自动跳过"
		}
		return waitLabel, okTone, "持续锁定 tailscaled oom_score_adj=-1000"
	case config.GuardSideRouterFailover:
		return waitLabel, okTone, fmt.Sprintf("持续探活旁路由 %s，连续失联自动直连逃生", strings.TrimSpace(cfg.Gateway.SideRouterIP))
	default:
		return waitLabel, okTone, ""
	}
}

func asStr(v any) string { s, _ := v.(string); return s }

func (s *Server) handleWatchdogGet(_ *http.Request) (any, error) {
	return s.buildWatchdogReport(s.readConfigOrEmpty()), nil
}

func (s *Server) handleWatchdogConfigPut(_ *http.Request, req struct {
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
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfgPath := configPathFor(s)
	cfg := &config.Config{Watchdog: config.WatchdogConfig{Interval: 180, ConfirmWait: 30, MaxRestarts: 3, SubSyncInterval: 600}}
	if snap, err := s.loadConfigSnapshot(); err == nil && snap != nil {
		cfg = snap.Clone()
	}
	setNorm := func(dst, src *int, lo, hi, def int) {
		if src == nil {
			return
		}
		v := min(max(lo, *src), hi)
		if def > 0 && v == def {
			v = 0
		}
		*dst = v
	}
	setNorm(&cfg.Watchdog.Interval, req.Interval, 15, 86400, 0)
	setNorm(&cfg.Watchdog.ConfirmWait, req.ConfirmWait, 5, 600, 0)
	setNorm(&cfg.Watchdog.MaxRestarts, req.MaxRestarts, 1, 50, 0)
	if req.SubSyncEnabled != nil {
		if !*req.SubSyncEnabled {
			cfg.Watchdog.SubSyncInterval = -1
			cfg.Watchdog.Guards.SetSubSync(true)
		} else {
			iv := cmp.Or(max(0, cfg.Watchdog.SubSyncInterval), 600)
			if req.SubSyncInterval != nil && *req.SubSyncInterval > 0 {
				iv = min(max(60, *req.SubSyncInterval), 86400)
			}
			cfg.Watchdog.SubSyncInterval = iv
			cfg.Watchdog.SetSubSyncEnabled(true)
		}
	} else if req.SubSyncInterval != nil {
		if *req.SubSyncInterval < 0 {
			cfg.Watchdog.SubSyncInterval = -1
			cfg.Watchdog.Guards.SetSubSync(true)
		} else {
			setNorm(&cfg.Watchdog.SubSyncInterval, req.SubSyncInterval, 60, 86400, 0)
		}
	}
	if req.AllGuards != nil {
		cfg.SetAllWatchdogGuards(*req.AllGuards)
	}
	for k, v := range req.Guards {
		if !cfg.SetWatchdogGuard(k, v) {
			return nil, httpx.BadRequest(fmt.Sprintf("未知的看门狗守护项 %q", k))
		}
	}
	if req.Failover != nil {
		fo := &cfg.Watchdog.Failover
		if req.Failover.Enabled != nil {
			if *req.Failover.Enabled {
				fo.Enabled = nil
			} else {
				fo.Enabled = new(false)
			}
		}
		if req.Failover.HasGroups || req.Failover.Groups != nil {
			var cleaned []string
			for _, g := range req.Failover.Groups {
				if g = strings.TrimSpace(g); g != "" && !slices.Contains(cleaned, g) {
					cleaned = append(cleaned, g)
				}
			}
			if len(cleaned) == 0 || slices.Equal(cleaned, config.DefaultWatchdogFailoverGroups) {
				fo.Groups = nil
			} else {
				fo.Groups = cleaned
			}
		}
		setNorm(&fo.PatrolInterval, req.Failover.PatrolInterval, 10, 3600, 300)
		setNorm(&fo.ProbeTimeoutMs, req.Failover.ProbeTimeoutMs, 500, 15000, 5000)
		if req.Failover.ConfirmRetries != nil {
			switch v := min(max(0, *req.Failover.ConfirmRetries), 5); v {
			case 0:
				fo.ConfirmRetries = -1
			case 2:
				fo.ConfirmRetries = 0
			default:
				fo.ConfirmRetries = v
			}
		}
		if req.Failover.AutoFailback != nil {
			if !*req.Failover.AutoFailback {
				fo.FailbackCooldown = -1
			} else if req.Failover.FailbackCooldown != nil && *req.Failover.FailbackCooldown >= 0 {
				setNorm(&fo.FailbackCooldown, req.Failover.FailbackCooldown, 10, 86400, 180)
			} else if fo.FailbackCooldown <= 0 {
				fo.FailbackCooldown = 0
			}
		} else if req.Failover.FailbackCooldown != nil {
			if *req.Failover.FailbackCooldown < 0 {
				fo.FailbackCooldown = -1
			} else {
				setNorm(&fo.FailbackCooldown, req.Failover.FailbackCooldown, 10, 86400, 180)
			}
		}
		setNorm(&fo.MaxFailbackDelayMs, req.Failover.MaxFailbackDelayMs, 100, 5000, 600)
		if req.Failover.HasProbeURLs || req.Failover.ProbeURLs != nil {
			var urls []string
			for _, raw := range req.Failover.ProbeURLs {
				u := strings.TrimSpace(raw)
				if u == "" {
					continue
				}
				if parsed, err := url.Parse(u); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
					return nil, httpx.BadRequest(fmt.Sprintf("无效的探测 URL %q（需以 http:// 或 https:// 开头）", u))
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
		return nil, httpx.Internal("备份配置失败: " + err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存配置失败: " + err.Error())
	}
	reloaded := daemon.NotifyReload()
	if !cfg.Watchdog.Failover.IsEnabled() {
		daemon.UpdateRuntimeState(func(snap *daemon.DaemonRuntimeSnapshot) { snap.ActiveFailovers = nil })
	}
	resp := s.buildWatchdogReport(cfg)
	resp["ok"], resp["daemonReloaded"] = true, reloaded
	return resp, nil
}

func (s *Server) handleWatchdogPatrolPost(r *http.Request) (any, error) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil || cfg == nil {
		return nil, httpx.Internal("加载配置失败")
	}
	if !daemon.IsSingBoxRunning() {
		return nil, httpx.BadRequest("sing-box 未运行，无法执行策略组容灾探测")
	}
	if daemon.IsDaemonRunning() {
		daemon.NotifyReload()
		time.Sleep(800 * time.Millisecond)
	} else {
		prevSnap, st := daemon.LoadRuntimeSnapshot(), daemon.NewGroupFailoverState()
		st.SingBoxConfigPath, st.EnableWANGate = cmp.Or(s.opts.SingBoxConfigPath, constant.SingBoxConfigFile), true
		st.ApplyConfig(cfg.Watchdog.Failover)
		st.RestoreSnapshot(prevSnap.ActiveFailovers)
		st.ConfirmRetries, st.ConfirmRetryDelay = min(st.ConfirmRetries, 1), 1500*time.Millisecond
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		st.Patrol(ctx, singbox.ClashAPIEndpoints(), singbox.ClashAPISecret())
		cancel()
		nowStr, active := time.Now().Format(time.DateTime), st.ActiveSnapshot()
		daemon.UpdateRuntimeState(func(snap *daemon.DaemonRuntimeSnapshot) { snap.LastFailoverAt, snap.ActiveFailovers = nowStr, active })
	}
	resp := s.buildWatchdogReport(cfg)
	resp["ok"] = true
	return resp, nil
}
