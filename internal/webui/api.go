// 文件职责：提供客户端 WebUI 状态概览、健康检查、singctl.yaml 结构化与源码读写、iOS 配置生成及备份原语。
package webui

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/firewall"
	"singctl/internal/lanhttps"
	"singctl/internal/ntp"
	"singctl/internal/singbox"
	"singctl/internal/sqm"
	"singctl/internal/tailscale"

	"gopkg.in/yaml.v3"
)

func (s *Server) collectStatusSnapshot(ctx context.Context) map[string]any {
	var (
		host, sb, dm, agh, ts, gw, cfg map[string]any
		fw                             firewall.QuickStatus
		as                             daemon.AutoStartStatus
		ntpQuick                       ntp.QuickSummary
		sqmQuick                       sqm.QuickSummary
		httpsQuick                     lanhttps.QuickSummary
	)
	var wg sync.WaitGroup
	run := func(fn func()) { wg.Add(1); go func() { defer wg.Done(); fn() }() }
	run(func() { host = s.hostInfo() })
	run(func() { sb = singboxStatus() })
	run(func() { dm = s.daemonStatusSummary() })
	run(func() { agh = s.dnsStatusSummary(ctx) })
	run(func() { ts = s.tailscaleStatus(s.opts.ConfigPath) })
	run(func() { fw = firewall.InspectQuickStatus() })
	run(func() { gw = s.gatewayStatusSummary() })
	run(func() { cfg = s.configSummary(s.opts.ConfigPath) })
	run(func() { as = s.autoStartStatusSummary(ctx) })
	run(func() { ntpQuick = s.ntpQuickSummary() })
	run(func() { sqmQuick = s.sqmQuickSummary() })
	run(func() { httpsQuick = s.lanHTTPSQuickSummary() })
	wg.Wait()
	if host != nil {
		host["capabilities"] = s.hostCapabilities(ctx, fw.Supported)
	}
	return map[string]any{
		"host": host, "singbox": sb, "daemon": dm, "dns": agh, "adguard": agh,
		"tailscale": ts, "firewall": fw, "gateway": gw, "config": cfg, "autoStart": as,
		"ntp": ntpQuick, "sqm": sqmQuick, "lanHttps": httpsQuick,
	}
}

func (s *Server) handleStatus(r *http.Request) (any, error) {
	var base map[string]any
	if s.statusCache != nil && r.URL.Query().Get("fresh") != "1" {
		if snap, err := s.statusCache.Get(r.Context()); snap != nil {
			base = snap
		} else if err != nil {
			base = s.collectStatusSnapshot(r.Context())
		}
	} else {
		base = s.collectStatusSnapshot(r.Context())
	}
	status := make(map[string]any, len(base)+4)
	maps.Copy(status, base)
	status["singctlVersion"] = s.opts.Version
	status["authEnabled"] = s.currentPassword() != ""
	status["sessionToken"] = s.SessionToken()
	status["safeCommit"] = s.safeCommitManager().Status()
	return status, nil
}

func (s *Server) daemonStatusSummary() map[string]any {
	maxRestartsCfg, failoverEnabled := 0, true
	var cfgSnap *config.Config
	if loaded, err := s.loadConfigSnapshot(); err == nil && loaded != nil {
		cfgSnap = loaded
		maxRestartsCfg = loaded.Watchdog.MaxRestarts
		failoverEnabled = loaded.Watchdog.Failover.IsEnabled()
	}
	enabledGuards, totalGuards, _ := cfgSnap.WatchdogGuardCounts()
	running := daemon.IsDaemonRunning()
	limiter := daemon.NewRestartLimiterFromState(maxRestartsCfg)
	snap := daemon.LoadRuntimeSnapshot()
	stale := running && daemon.IsDaemonBinaryStale()
	curVer := strings.TrimPrefix(strings.TrimSpace(s.opts.Version), "v")
	dmVer := strings.TrimPrefix(strings.TrimSpace(snap.DaemonVersion), "v")
	versionMismatch := running && (stale || (curVer != "" && curVer != "dev" && dmVer != "" && dmVer != "dev" && curVer != dmVer))
	return map[string]any{
		"running": running, "restarts": limiter.GetRestartCount(), "maxRestarts": limiter.GetMaxRestarts(),
		"totalRestarts": limiter.GetTotalRestarts(), "logPath": daemon.GetDaemonLogPath(),
		"daemonVersion": snap.DaemonVersion, "staleBinary": stale, "versionMismatch": versionMismatch,
		"lastHealthAt": snap.LastHealthAt, "lastHealthOK": snap.LastHealthOK, "failoverEnabled": failoverEnabled,
		"activeFailoverCount": len(snap.ActiveFailovers), "enabledGuards": enabledGuards, "totalGuards": totalGuards,
	}
}

func (s *Server) collectHostTelemetry() sysinfo.HostTelemetry {
	if s.opts.TelemetryDeps != nil {
		return sysinfo.CollectHostTelemetryWithDeps(s.cpuSampler, *s.opts.TelemetryDeps)
	}
	return sysinfo.CollectHostTelemetry(s.cpuSampler)
}

var cachedHostname = sync.OnceValue(func() string {
	h, _ := os.Hostname()
	return h
})

func (s *Server) hostCapabilities(ctx context.Context, fwSupported bool) HostCapabilities {
	if s != nil && s.opts.HostCapabilitiesForTest != nil {
		return *s.opts.HostCapabilitiesForTest
	}
	if s != nil && s.hostCapCache != nil {
		if caps, err := s.hostCapCache.Get(ctx); err == nil {
			caps.Firewall = fwSupported
			return caps
		}
	}
	return s.probeHostCapabilities(ctx, fwSupported)
}

func (s *Server) probeHostCapabilities(ctx context.Context, fwSupported bool) HostCapabilities {
	return HostCapabilities{
		Firewall: fwSupported, Vlan: s.vlanService().QuickSupported(),
		Wifi: s.wifiOptService().QuickSupported(), Chassis: s.wifiOptService().InspectChassis(ctx).Supported,
		NTP: s.ntpService().QuickSupported(),
		SQM: s.sqmService().QuickSupported(),
		LANHTTPS: true,
	}
}

func (s *Server) hostInfo() map[string]any {
	return map[string]any{
		"hostname": cachedHostname(), "os": runtime.GOOS, "arch": runtime.GOARCH,
		"openwrt": isOpenWrtSystem(), "lanIP": netx.LocalLANIPv4(), "telemetry": s.collectHostTelemetry(),
	}
}

func isOpenWrtSystem() bool { return sysinfo.IsOpenWrt() }

type sbVersionCacheEntry struct {
	mtimeNano, size int64
	version         string
}

var (
	sbVersionCacheMu sync.Mutex
	sbVersionCache   = make(map[string]sbVersionCacheEntry)
)

func cachedSingBoxVersion(binPath string) string {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		return ""
	}
	sbVersionCacheMu.Lock()
	if ent, ok := sbVersionCache[binPath]; ok && ent.mtimeNano == info.ModTime().UnixNano() && ent.size == info.Size() {
		sbVersionCacheMu.Unlock()
		return ent.version
	}
	sbVersionCacheMu.Unlock()
	v, err := shortCommand(3*time.Second, binPath, "version")
	if err != nil {
		return ""
	}
	parsed, err := singbox.ParseSingBoxVersionOutput(v)
	if err != nil {
		return ""
	}
	sbVersionCacheMu.Lock()
	sbVersionCache[binPath] = sbVersionCacheEntry{mtimeNano: info.ModTime().UnixNano(), size: info.Size(), version: parsed}
	sbVersionCacheMu.Unlock()
	return parsed
}

func singboxStatus() map[string]any {
	binPath := constant.SingBoxInstallDir
	installed := fileExists(binPath)
	if !installed {
		if looked, err := exec.LookPath("sing-box"); err == nil {
			installed, binPath = true, looked
		}
	}
	version := ""
	if installed {
		version = cachedSingBoxVersion(binPath)
	}
	return map[string]any{
		"running": daemon.IsSingBoxRunning(), "installed": installed, "version": version,
		"configExists": fileExists(constant.SingBoxConfigFile), "configPath": constant.SingBoxConfigFile,
	}
}

func (s *Server) loadTargetConfig(path string) (*config.Config, error) {
	if path == configPathFor(s) {
		return s.loadConfigSnapshot()
	}
	return config.Load(path)
}

func (s *Server) tailscaleStatus(configPath string) map[string]any {
	authKeySet, subnets := false, ""
	if cfg, err := s.loadTargetConfig(configPath); err == nil && cfg != nil {
		authKeySet, subnets = strings.TrimSpace(cfg.Tailscale.AuthKey) != "", strings.TrimSpace(cfg.Tailscale.Subnets)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return tailscale.InspectHostStatus(ctx, tailscale.HostStatusOptions{
		AuthKeyConfigured: authKeySet, ConfiguredSubnets: subnets,
		DaemonProcProbe: func() bool { return proc.PgrepMatch("tailscaled") },
	})
}

func (s *Server) configSummary(path string) map[string]any {
	summary := map[string]any{"path": path, "exists": fileExists(path), "subs": []map[string]any{}}
	cfg, err := s.loadTargetConfig(path)
	if err != nil {
		summary["error"] = err.Error()
		return summary
	}
	subs := make([]map[string]any, 0, len(cfg.Subs))
	for _, sub := range cfg.Subs {
		subs = append(subs, map[string]any{"name": sub.Name, "urlHint": MaskURL(sub.URL)})
	}
	summary["subs"] = subs
	return summary
}

func MaskURL(u string) string {
	if u == "" {
		return ""
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return "******"
	}
	scheme := parsed.Scheme
	if scheme == "" {
		scheme = "https"
	}
	return scheme + "://******"
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func shortCommand(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (s *Server) handleHealth(_ *http.Request) (any, error) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil {
		return nil, httpx.Internal("加载配置失败: " + err.Error())
	}
	res := daemon.NewMonitor(cfg).CheckHealth()
	return map[string]any{
		"healthy": res.Healthy, "dnsOK": res.DNSOK, "failedReason": res.FailedReason,
		"details": res.Details, "checkTime": res.CheckTime.Format(time.DateTime),
	}, nil
}

type SubDTO struct {
	Name          string              `json:"name"`
	URL           string              `json:"url"`
	SkipTlsVerify bool                `json:"skip_tls_verify"`
	RemoveEmoji   bool                `json:"remove_emoji"`
	Include       *string             `json:"include,omitempty"`
	Exclude       *string             `json:"exclude,omitempty"`
	Rename        []config.RenameRule `json:"rename,omitempty"`
}

type ConfigDTO struct {
	Subs   []SubDTO `json:"subs"`
	GitHub struct {
		MirrorURL string `json:"mirror_url"`
	} `json:"github"`
	Hy2 struct {
		Up   int `json:"up"`
		Down int `json:"down"`
	} `json:"hy2"`
	Tailscale struct {
		AuthKey  string `json:"auth_key"`
		UseBuild bool   `json:"use_build"`
		Subnets  string `json:"subnets"`
	} `json:"tailscale"`
	Server struct {
		SBDomain string `json:"sb_domain"`
		CFDNSKey string `json:"cf_dns_key"`
		Sni      string `json:"sni"`
	} `json:"server"`
}

func configPathFor(s *Server) string { return s.opts.ConfigPath }

func (s *Server) handleConfigGet(_ *http.Request) (any, error) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil {
		return nil, httpx.Internal("加载配置失败: " + err.Error())
	}
	var dto ConfigDTO
	for _, sub := range cfg.Subs {
		item := SubDTO{Name: sub.Name, URL: sub.URL, SkipTlsVerify: sub.SkipTlsVerify, RemoveEmoji: sub.RemoveEmoji, Rename: sub.Rename}
		if sub.Include != "" {
			inc := sub.Include
			item.Include = &inc
		}
		if sub.Exclude != "" {
			exc := sub.Exclude
			item.Exclude = &exc
		}
		dto.Subs = append(dto.Subs, item)
	}
	dto.GitHub.MirrorURL = cfg.GitHub.MirrorURL
	dto.Hy2.Up, dto.Hy2.Down = cfg.Hy2.Up, cfg.Hy2.Down
	dto.Tailscale.AuthKey, dto.Tailscale.UseBuild, dto.Tailscale.Subnets = cfg.Tailscale.AuthKey, cfg.Tailscale.UseBuild, cfg.Tailscale.Subnets
	dto.Server.SBDomain, dto.Server.CFDNSKey, dto.Server.Sni = cfg.Server.SBDomain, cfg.Server.CFDNSKey, cfg.Server.Sni
	return map[string]any{"path": configPathFor(s), "config": dto}, nil
}

func (s *Server) handleConfigPut(_ *http.Request, dto ConfigDTO) (any, error) {
	if _, err := s.updateConfigTx(configTxOptions{SyncAdGuard: true}, func(cfg *config.Config) error {
		dto.ApplyTo(cfg)
		if len(cfg.Subs) > 0 {
			if valErr := cfg.ValidateSubs(); valErr != nil {
				return httpx.BadRequest(sanitizeSubErrorText(valErr))
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (dto ConfigDTO) ApplyTo(cfg *config.Config) {
	applySubsToConfig(dto.Subs, cfg)
	cfg.GitHub.MirrorURL = strings.TrimSpace(dto.GitHub.MirrorURL)
	cfg.Hy2.Up, cfg.Hy2.Down = dto.Hy2.Up, dto.Hy2.Down
	cfg.Tailscale.AuthKey = strings.TrimSpace(dto.Tailscale.AuthKey)
	cfg.Tailscale.UseBuild = dto.Tailscale.UseBuild
	cfg.Tailscale.Subnets = strings.TrimSpace(dto.Tailscale.Subnets)
	cfg.Server.SBDomain = strings.TrimSpace(dto.Server.SBDomain)
	cfg.Server.CFDNSKey = strings.TrimSpace(dto.Server.CFDNSKey)
	cfg.Server.Sni = strings.TrimSpace(dto.Server.Sni)
}

func applySubsToConfig(subDTOs []SubDTO, cfg *config.Config) {
	prevByName := make(map[string]config.Subscription, len(cfg.Subs))
	prevByURL := make(map[string]config.Subscription, len(cfg.Subs))
	for _, old := range cfg.Subs {
		if old.Name != "" {
			prevByName[old.Name] = old
		}
		if old.URL != "" {
			prevByURL[old.URL] = old
		}
	}
	cfg.Subs = make([]config.Subscription, 0, len(subDTOs))
	for _, sub := range subDTOs {
		name, u := strings.TrimSpace(sub.Name), strings.TrimSpace(sub.URL)
		prev, ok := prevByName[name]
		if !ok || name == "" {
			prev, ok = prevByURL[u]
		}
		next := config.Subscription{Name: name, URL: u, SkipTlsVerify: sub.SkipTlsVerify, RemoveEmoji: sub.RemoveEmoji}
		if ok {
			next.Include, next.Exclude, next.Rename = prev.Include, prev.Exclude, prev.Rename
		}
		if sub.Include != nil {
			next.Include = strings.TrimSpace(*sub.Include)
		}
		if sub.Exclude != nil {
			next.Exclude = strings.TrimSpace(*sub.Exclude)
		}
		if sub.Rename != nil {
			next.Rename = sub.Rename
		}
		cfg.Subs = append(cfg.Subs, next)
	}
}

func (s *Server) handleConfigRawGet(_ *http.Request) (any, error) {
	data, err := os.ReadFile(configPathFor(s))
	if err != nil {
		return nil, httpx.NotFound("读取配置失败: " + err.Error())
	}
	return map[string]any{"path": configPathFor(s), "content": string(data)}, nil
}

func (s *Server) handleConfigRawPut(_ *http.Request, body struct {
	Content string `json:"content"`
}) (any, error) {
	var cfg config.Config
	if err := yaml.Unmarshal([]byte(body.Content), &cfg); err != nil {
		return nil, httpx.BadRequest("YAML 语法错误: " + err.Error())
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if err := backupConfig(configPathFor(s)); err != nil {
		return nil, httpx.Internal("备份配置失败: " + err.Error())
	}
	if err := fsx.WriteAtomic0600(configPathFor(s), []byte(body.Content)); err != nil {
		return nil, httpx.Internal("写入配置失败: " + err.Error())
	}
	s.invalidateConfigStore()
	s.invalidateIOSCache()
	s.syncAdGuardSubWhitelistAsync(&cfg)
	_ = daemon.NotifyReload()
	return map[string]any{"ok": true}, nil
}

var IOSGenerate = func(cfg *config.Config) (string, error) {
	return singbox.NewConfigGenerator(cfg).GenerateForPlatform(singbox.PlatformIOS)
}

func (s *Server) handleIOSConfig(w http.ResponseWriter, _ *http.Request) {
	cfgPath := configPathFor(s)
	cacheKey := ""
	if fi, err := os.Stat(cfgPath); err == nil {
		cacheKey = fmt.Sprintf("%s|%d|%d", cfgPath, fi.ModTime().UnixNano(), fi.Size())
		if gfi, gErr := os.Stat(config.GroupsPathForConfig(cfgPath)); gErr == nil {
			cacheKey += fmt.Sprintf("|g:%d|%d", gfi.ModTime().UnixNano(), gfi.Size())
		}
	}
	s.iosMu.Lock()
	if cacheKey != "" && cacheKey == s.iosCacheKey && s.iosCacheVal != "" {
		content := s.iosCacheVal
		s.iosMu.Unlock()
		s.writeIOSConfig(w, content)
		return
	}
	s.iosMu.Unlock()

	cfg, err := s.loadConfigSnapshot()
	if err != nil {
		httpx.WriteError(w, httpx.Internal("读取配置失败: "+err.Error()))
		return
	}
	if err := cfg.ValidateSubs(); err != nil {
		httpx.WriteError(w, httpx.BadRequest("订阅未配置: "+sanitizeSubErrorText(err)))
		return
	}
	genFn := s.opts.IOSGenerator
	if genFn == nil {
		genFn = IOSGenerate
	}
	configJSON, err := genFn(cfg)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("生成 iOS 配置失败: "+sanitizeSubErrorText(err)))
		return
	}
	if err := singbox.CheckIOSCompatibility(configJSON); err != nil {
		httpx.WriteError(w, httpx.Internal(err.Error()))
		return
	}
	if cacheKey != "" {
		s.iosMu.Lock()
		s.iosCacheKey, s.iosCacheVal = cacheKey, configJSON
		s.iosMu.Unlock()
	}
	s.writeIOSConfig(w, configJSON)
}

func (s *Server) writeIOSConfig(w http.ResponseWriter, configJSON string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="singctl-ios.json"`)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(configJSON))
}

func (s *Server) handleIOSConfigURL(_ *http.Request) (any, error) {
	ni, err := netx.Get()
	if err != nil || ni.LANIPv4 == "" {
		return nil, httpx.Internal("无法获取局域网 IP: " + err.Error())
	}
	_, port, err := net.SplitHostPort(s.opts.Listen)
	if err != nil || port == "" {
		return nil, httpx.Internal("无法解析监听端口: " + s.opts.Listen)
	}
	targetURL := fmt.Sprintf("http://%s:%s/api/gen/ios", ni.LANIPv4, port)
	if tok := s.SessionToken(); tok != "" {
		targetURL += "?token=" + url.QueryEscape(tok)
	}
	return map[string]string{
		"url":       targetURL,
		"importUrl": "sing-box://import-remote-profile?url=" + url.QueryEscape(targetURL),
	}, nil
}

func backupConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	backup := fmt.Sprintf("%s.webui-bak-%s", path, time.Now().Format("20060102-150405"))
	if err := os.WriteFile(backup, data, 0600); err != nil {
		return err
	}
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), filepath.Base(path)+".webui-bak-*"))
	sort.Strings(matches)
	for i := 0; i < len(matches)-3; i++ {
		_ = os.Remove(matches[i])
	}
	return nil
}
