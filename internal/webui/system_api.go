// 文件职责：提供 Tailscale 局部配置、订阅源、GitHub 镜像、开机自启、自动更新与多渠道通知配置接口。
package webui

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"singctl/internal/adguard"
	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/gateway"
	"singctl/internal/notify"
)

func maskTailscaleAuthKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	if len(k) < 16 {
		return "********"
	}
	return k[:min(11, len(k)-4)] + "****" + k[len(k)-4:]
}

func normalizeAndValidateSubnets(raw string) (string, error) {
	if raw = strings.TrimSpace(raw); raw == "" {
		return "", nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return "", fmt.Errorf("通告子网格式无效 %q（示例: 192.168.1.0/24）: %w", p, err)
		}
		out = append(out, prefix.String())
	}
	return strings.Join(out, ","), nil
}

func tailscaleConfigResponse(cfg *config.Config) map[string]any {
	key := strings.TrimSpace(cfg.Tailscale.AuthKey)
	return map[string]any{
		"authKeySet": key != "", "authKeyHint": maskTailscaleAuthKey(key),
		"subnets": strings.TrimSpace(cfg.Tailscale.Subnets), "useBuild": cfg.Tailscale.UseBuild,
	}
}

func (s *Server) handleTailscaleConfigGet(_ *http.Request) (any, error) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil || cfg == nil {
		return nil, httpx.Internal("加载配置失败")
	}
	return tailscaleConfigResponse(cfg), nil
}

func (s *Server) handleTailscaleConfigPut(_ *http.Request, body struct {
	AuthKey      string `json:"authKey"`
	ClearAuthKey bool   `json:"clearAuthKey"`
	Subnets      string `json:"subnets"`
	UseBuild     *bool  `json:"useBuild"`
}) (any, error) {
	subnets, err := normalizeAndValidateSubnets(body.Subnets)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	var resp map[string]any
	if err := s.savePartialConfig(false, func(cfg *config.Config) error {
		if body.ClearAuthKey {
			cfg.Tailscale.AuthKey = ""
		} else if trimmed := strings.TrimSpace(body.AuthKey); trimmed != "" {
			cfg.Tailscale.AuthKey = trimmed
		}
		cfg.Tailscale.Subnets = subnets
		if body.UseBuild != nil {
			cfg.Tailscale.UseBuild = *body.UseBuild
		}
		resp = tailscaleConfigResponse(cfg)
		resp["ok"] = true
		return nil
	}); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Server) handleSbSubsPut(r *http.Request, body struct {
	Subs []SubDTO `json:"subs"`
	Hy2  struct {
		Up   int `json:"up"`
		Down int `json:"down"`
	} `json:"hy2"`
}) (any, error) {
	prevEffective := config.WorkModeAudit
	if prevSnap, err := s.loadConfigSnapshot(); err == nil && prevSnap != nil {
		prevEffective = prevSnap.EffectiveWorkMode()
	}
	if err := s.savePartialConfig(true, func(cfg *config.Config) error {
		applySubsToConfig(body.Subs, cfg)
		cfg.Hy2.Up, cfg.Hy2.Down = max(0, body.Hy2.Up), max(0, body.Hy2.Down)
		if cfg.Gateway.EffectiveMode() != gateway.ModeMain || strings.TrimSpace(cfg.Gateway.SideRouterIP) == "" {
			cfg.Gateway.WorkMode = ""
		}
		if len(cfg.Subs) > 0 {
			if valErr := cfg.ValidateSubs(); valErr != nil {
				return httpx.BadRequest(sanitizeSubErrorText(valErr))
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if nextCfg, err := s.loadConfigSnapshot(); err == nil && nextCfg != nil && prevEffective == config.WorkModeProxy && nextCfg.EffectiveWorkMode() == config.WorkModeAudit {
		if s.opts.WorkModeApplyForTest != nil || (runtime.GOOS == "linux" && daemon.IsSingBoxRunning()) {
			_, _, _ = s.applyWorkModeLive(r.Context(), nextCfg, prevEffective, config.WorkModeAudit)
			_ = daemon.NotifyReload()
		}
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) handleSystemMirrorPut(_ *http.Request, body struct {
	MirrorURL string `json:"mirrorUrl"`
}) (any, error) {
	u := strings.TrimSpace(body.MirrorURL)
	if u != "" {
		if strings.ContainsAny(u, " \t\r\n") {
			return nil, httpx.BadRequest("镜像地址不能包含空格或换行符")
		}
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" {
			return nil, httpx.BadRequest("GitHub 镜像地址格式无效（需为完整 http/https 地址）")
		}
		if scheme := strings.ToLower(parsed.Scheme); scheme != "http" && scheme != "https" {
			return nil, httpx.BadRequest("GitHub 镜像地址仅支持 http 或 https 协议")
		}
	}
	if err := s.savePartialConfig(false, func(cfg *config.Config) error { cfg.GitHub.MirrorURL = u; return nil }); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "mirrorUrl": u}, nil
}

func (s *Server) autoStartDeps() daemon.AutoStartDeps {
	return daemon.AutoStartDeps{
		ConfigPath: configPathFor(s), ExecutablePath: s.opts.ExecutablePath,
		ProcdInitDir: s.opts.AutoStartProcdDir, ServiceMgr: s.opts.AutoStartServiceMgr,
	}
}

func (s *Server) autoStartStatusSummary(ctx context.Context) daemon.AutoStartStatus {
	return daemon.InspectAutoStartStatus(ctx, s.readConfigOrEmpty(), s.autoStartDeps())
}

func (s *Server) handleAutoStartGet(r *http.Request) (any, error) {
	return s.autoStartStatusSummary(r.Context()), nil
}

func (s *Server) handleAutoStartPut(r *http.Request, req struct {
	Enabled *bool `json:"enabled"`
}) (any, error) {
	if req.Enabled == nil {
		return nil, httpx.BadRequest("请求参数无效：缺少 enabled 布尔开关")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	nextCfg := s.loadMutableConfig()
	nextCfg.Watchdog.SetAutoStart(*req.Enabled)
	if err := s.saveConfig(nextCfg); err != nil {
		return nil, httpx.Internal("保存 singctl.yaml 自启动配置失败: " + err.Error())
	}
	st, err := daemon.ReconcileAutoStart(r.Context(), nextCfg, *req.Enabled, s.autoStartDeps())
	if err != nil {
		return nil, httpx.Internal("同步系统开机自启服务失败: " + err.Error())
	}
	daemon.NotifyReload()
	msg := "已关闭路由器开机自启动与掉电恢复"
	if *req.Enabled {
		msg = "已开启路由器开机自启动与掉电恢复"
	}
	return map[string]any{"ok": true, "message": msg, "status": st}, nil
}

type autoUpdateComponentDTO struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Enabled        bool   `json:"enabled"`
	Installed      bool   `json:"installed"`
	CurrentVersion string `json:"currentVersion,omitempty"`
	LatestVersion  string `json:"latestVersion,omitempty"`
	LastCheckedAt  string `json:"lastCheckedAt,omitempty"`
	LastUpdatedAt  string `json:"lastUpdatedAt,omitempty"`
	Status         string `json:"status,omitempty"`
	Message        string `json:"message,omitempty"`
	LastError      string `json:"lastError,omitempty"`
}

type autoUpdateStatusDTO struct {
	SingCtl       bool                     `json:"singctl"`
	SingBox       bool                     `json:"singbox"`
	AdGuardHome   bool                     `json:"adguardHome"`
	Tailscale     bool                     `json:"tailscale"`
	IntervalHours int                      `json:"intervalHours"`
	DaemonRunning bool                     `json:"daemonRunning"`
	Components    []autoUpdateComponentDTO `json:"components"`
}

func (s *Server) buildAutoUpdateStatusDTO(cfg *config.Config) autoUpdateStatusDTO {
	if cfg == nil {
		cfg = &config.Config{}
	}
	au, snapMap := cfg.Watchdog.AutoUpdate, daemon.LoadRuntimeSnapshot().AutoUpdate
	var sbInstalled, aghInstalled, tsInstalled bool
	var sbVersion, aghVersion, tsVersion string
	if !s.opts.SkipAdGuardProbeForTest {
		sbSummary := singboxStatus()
		sbInstalled, _ = sbSummary["installed"].(bool)
		sbVersion, _ = sbSummary["version"].(string)
		if aghInstalled = adguard.IsInstalled(); aghInstalled {
			aghVersion = strings.TrimSpace(adguard.CachedBinaryVersion(constant.AdGuardInstallPath))
		}
		if _, err := exec.LookPath("tailscale"); err == nil {
			tsInstalled = true
			tsVersion, _ = s.tailscaleStatus(s.opts.ConfigPath)["version"].(string)
		}
	}
	scVer := strings.TrimSpace(s.opts.Version)
	if scVer != "" && scVer != "dev" && !strings.HasPrefix(scVer, "v") {
		scVer = "v" + scVer
	}
	mkItem := func(id, name, desc string, enabled, installed bool, curVer string) autoUpdateComponentDTO {
		st := snapMap[id]
		return autoUpdateComponentDTO{
			ID: id, Name: name, Description: desc, Enabled: enabled, Installed: installed,
			CurrentVersion: cmp.Or(strings.TrimSpace(curVer), st.CurrentVersion), LatestVersion: st.LatestVersion,
			LastCheckedAt: st.LastCheckedAt, LastUpdatedAt: st.LastUpdatedAt,
			Status: cmp.Or(st.Status, "idle"), Message: st.Message, LastError: st.LastError,
		}
	}
	return autoUpdateStatusDTO{
		SingCtl: au.SingCtl, SingBox: au.SingBox, AdGuardHome: au.AdGuardHome, Tailscale: au.Tailscale,
		IntervalHours: au.EffectiveIntervalHours(), DaemonRunning: daemon.IsDaemonRunning(),
		Components: []autoUpdateComponentDTO{
			mkItem(daemon.AutoUpdateComponentSingCtl, "SingCtl 本体", "自动识别完整版 / -lite 并校验 SHA-256，升级后平滑重启看门狗与 WebUI（不中断代理）", au.SingCtl, true, scVer),
			mkItem(daemon.AutoUpdateComponentSingBox, "sing-box 内核", "升级前备份旧版并执行 sing-box check 预校验，失败自动回滚；托管模式自动跳过", au.SingBox, sbInstalled, sbVersion),
			mkItem(daemon.AutoUpdateComponentAdGuard, "AdGuard Home", "仅检测到新版本时无损升级并重启，保留既有过滤规则与凭据；未安装自动跳过", au.AdGuardHome, aghInstalled, aghVersion),
			mkItem(daemon.AutoUpdateComponentTailscale, "Tailscale", "通过闪存与平台安全预检后移交脱离式切换器升级，连通性失败自动回滚旧版", au.Tailscale, tsInstalled, tsVersion),
		},
	}
}

func (s *Server) handleAutoUpdateGet(_ *http.Request) (any, error) {
	return s.buildAutoUpdateStatusDTO(s.readConfigOrEmpty()), nil
}

func (s *Server) handleAutoUpdatePut(_ *http.Request, req struct {
	SingCtl, SingBox, AdGuardHome, Tailscale *bool
	IntervalHours                            *int `json:"intervalHours"`
}) (any, error) {
	if req.SingCtl == nil && req.SingBox == nil && req.AdGuardHome == nil && req.Tailscale == nil && req.IntervalHours == nil {
		return nil, httpx.BadRequest("请求参数无效：至少需要提供一个自动更新开关或周期字段")
	}
	if req.IntervalHours != nil {
		if h := *req.IntervalHours; h != 0 && (h < config.MinAutoUpdateIntervalHours || h > config.MaxAutoUpdateIntervalHours) {
			return nil, httpx.BadRequest(fmt.Sprintf("检查周期必须在 %d~%d 小时之间（或填 0 使用默认 %d 小时）",
				config.MinAutoUpdateIntervalHours, config.MaxAutoUpdateIntervalHours, config.DefaultAutoUpdateIntervalHours))
		}
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	nextCfg := s.loadMutableConfig()
	au := nextCfg.Watchdog.AutoUpdate
	for _, pair := range []struct{ p, d *bool }{
		{req.SingCtl, &au.SingCtl}, {req.SingBox, &au.SingBox}, {req.AdGuardHome, &au.AdGuardHome}, {req.Tailscale, &au.Tailscale},
	} {
		if pair.p != nil {
			*pair.d = *pair.p
		}
	}
	if req.IntervalHours != nil {
		au.IntervalHours = *req.IntervalHours
	}
	if !au.AnyEnabled() && req.IntervalHours == nil {
		au.IntervalHours = 0
	}
	nextCfg.Watchdog.AutoUpdate = au
	if err := s.saveConfig(nextCfg); err != nil {
		return nil, httpx.Internal("保存 singctl.yaml 自动更新设置失败: " + err.Error())
	}
	daemon.NotifyReload()
	enabledCount := 0
	for _, v := range []bool{au.SingCtl, au.SingBox, au.AdGuardHome, au.Tailscale} {
		if v {
			enabledCount++
		}
	}
	msg := "已关闭全部组件自动更新"
	if enabledCount > 0 {
		msg = fmt.Sprintf("组件自动更新配置已保存（已启用 %d/4 项，每 %d 小时巡检）", enabledCount, au.EffectiveIntervalHours())
	}
	return map[string]any{"ok": true, "message": msg, "status": s.buildAutoUpdateStatusDTO(nextCfg)}, nil
}

func redactedNotifyConfigDTO(cfg config.NotifyConfig) config.NotifyConfig {
	norm := cfg.Clone()
	norm.CooldownMinutes, norm.DailyLimit, norm.QuietHours, norm.Events = cfg.EffectiveCooldownMinutes(), cfg.EffectiveDailyLimit(), cfg.EffectiveQuietHours(), cfg.EffectiveEvents()
	return norm.Redacted()
}

func decodeNotifyConfigBody(body io.Reader) (config.NotifyConfig, error) {
	raw, err := io.ReadAll(io.LimitReader(body, httpx.DefaultMaxBodyBytes))
	if err != nil {
		return config.NotifyConfig{}, err
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return config.NotifyConfig{}, err
	}
	target := raw
	if cfgRaw, ok := envelope["config"]; ok && len(cfgRaw) > 0 && string(cfgRaw) != "null" {
		target = cfgRaw
	}
	var cfg config.NotifyConfig
	err = json.Unmarshal(target, &cfg)
	return cfg, err
}

func (s *Server) handleNotifyConfigGet(_ *http.Request) (any, error) {
	cfg := s.readConfigOrEmpty()
	history := []notify.HistoryRecord{}
	if s.notifier != nil {
		s.notifier.UpdateOptions(notify.OptionsFromConfig(cfg.Notify))
		if recent := s.notifier.RecentHistory(); recent != nil {
			history = recent
		}
	}
	return map[string]any{"config": redactedNotifyConfigDTO(cfg.Notify), "secretStatus": cfg.Notify.SecretStatus(), "recentHistory": history}, nil
}

func (s *Server) handleNotifyConfigPut(r *http.Request) (any, error) {
	incoming, err := decodeNotifyConfigBody(r.Body)
	if err != nil {
		return nil, httpx.BadRequest("请求格式错误: " + err.Error())
	}
	updatedCfg, err := s.updateConfigTx(configTxOptions{SaveErrPrefix: "保存通知配置失败: "}, func(cfg *config.Config) error {
		merged := incoming.MergePreservingSecrets(cfg.Notify)
		if valErr := notify.ValidateConfig(merged); valErr != nil {
			return httpx.BadRequest(valErr.Error())
		}
		if merged.CooldownMinutes > 0 {
			merged.CooldownMinutes = merged.EffectiveCooldownMinutes()
		}
		if merged.DailyLimit > 0 {
			merged.DailyLimit = merged.EffectiveDailyLimit()
		}
		cfg.Notify = merged
		return nil
	})
	if err != nil {
		return nil, err
	}
	if s.notifier != nil {
		s.notifier.UpdateOptions(notify.OptionsFromConfig(updatedCfg.Notify))
	}
	return map[string]any{"ok": true, "config": redactedNotifyConfigDTO(updatedCfg.Notify), "secretStatus": updatedCfg.Notify.SecretStatus()}, nil
}

func (s *Server) handleNotifyTestPost(r *http.Request, body struct {
	Channel string               `json:"channel"`
	Config  *config.NotifyConfig `json:"config"`
}) (any, error) {
	effective := s.readConfigOrEmpty().Notify
	if body.Config != nil {
		effective = body.Config.MergePreservingSecrets(effective)
	}
	results, history := []notify.DeliveryResult{}, []notify.HistoryRecord{}
	if s.notifier != nil {
		if res := s.notifier.SendTest(r.Context(), notify.OptionsFromConfig(effective), body.Channel); res != nil {
			results = res
		}
		if recent := s.notifier.RecentHistory(); recent != nil {
			history = recent
		}
	}
	anySuccess := slices.ContainsFunc(results, func(r notify.DeliveryResult) bool { return r.OK })
	return map[string]any{"ok": anySuccess, "results": results, "recentHistory": history}, nil
}
