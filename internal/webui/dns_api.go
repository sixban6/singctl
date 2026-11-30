// 文件职责：提供客户端 WebUI 双引擎防劫持 DNS、分层防绕过、DNS 泄漏实测、浏览器 DoH 检测与 SmartDNS 采集循环接口。
package webui

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/common/httpx"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/gateway"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/netdiag"
	"singctl/internal/netdiag/dohprobe"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
	"singctl/internal/tailscale"
)

func (s *Server) newAdGuardManager(cfg *config.Config) *adguard.Manager {
	mgr := adguard.NewManager(cfg, s.opts.ConfigPath)
	mgr.SetPathsForTest(s.opts.AdGuardBinPath, s.opts.AdGuardConfigPath)
	if s.opts.AdGuardMemInfoForTest != nil {
		mgr.SetReadMemInfoForTest(s.opts.AdGuardMemInfoForTest)
	}
	return mgr
}

func (s *Server) adguardBinPath() string {
	return cmp.Or(strings.TrimSpace(s.opts.AdGuardBinPath), constant.AdGuardInstallPath)
}
func (s *Server) adguardConfigFilePath() string {
	return cmp.Or(strings.TrimSpace(s.opts.AdGuardConfigPath), constant.AdGuardConfigFile)
}
func (s *Server) smartDNSBinPath() string {
	return cmp.Or(strings.TrimSpace(s.opts.SmartDNSBinPath), constant.SmartDNSInstallPath)
}
func (s *Server) smartDNSConfigFilePath() string {
	return cmp.Or(strings.TrimSpace(s.opts.SmartDNSConfigPath), constant.SmartDNSConfigFile)
}

func (s *Server) syncAdGuardSubWhitelistAsync(cfg *config.Config) {
	if cfg == nil || len(cfg.Subs) == 0 {
		return
	}
	var urls []string
	for _, sub := range cfg.Subs {
		if strings.TrimSpace(sub.URL) != "" {
			urls = append(urls, sub.URL)
		}
	}
	if len(urls) == 0 {
		return
	}
	cfgCopy := cfg.Clone()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.newAdGuardManager(cfgCopy).SyncSubscriptionWhitelist(ctx, urls)
		if active := s.newDNSRegistry(cfgCopy).ActiveEngine(); active != nil && active.ID() == constant.DNSEngineSmartDNS && active.IsInstalled() {
			_ = active.SyncCommonConfig(ctx)
		}
	}()
}

func (s *Server) newDNSRegistry(cfg *config.Config) *localdns.Registry {
	var readMem func() (sysinfo.MemInfo, error)
	if s.opts.AdGuardMemInfoForTest != nil {
		fn := s.opts.AdGuardMemInfoForTest
		readMem = func() (sysinfo.MemInfo, error) { return fn(), nil }
	}
	upstreamGW := ""
	if (cfg == nil || cfg.Gateway.EffectiveMode() != gateway.ModeSide) && (runtime.GOOS == "linux" || s.opts.GatewayProberForTest != nil) {
		upstreamGW = strings.TrimSpace(s.probeGatewayTopology().CurrentGatewayIP)
	}
	return localdns.NewRegistry(cfg, localdns.EngineDeps{
		ConfigPath: s.opts.ConfigPath, SaveConfig: s.saveConfig,
		SingBoxConfigPath: s.sbConfigPath(), SingBoxWorkConfigPath: s.sbWorkConfigPath(),
		AdGuardBinPath: s.opts.AdGuardBinPath, AdGuardConfigPath: s.opts.AdGuardConfigPath,
		SmartDNSBinPath: s.opts.SmartDNSBinPath, SmartDNSConfigFile: s.opts.SmartDNSConfigPath,
		SmartDNSRulesDir: s.opts.SmartDNSRulesDir, SmartDNSAuditLogPath: s.opts.SmartDNSAuditLogPath,
		ServiceMgr: s.opts.LocalDNSServiceMgr, ReadMemInfo: readMem, ReadDiskSpace: s.opts.DiskSpaceForTest,
		SkipProbeForTest: s.opts.SkipAdGuardProbeForTest, ProbeUpstreamListFunc: s.opts.DNSProbeUpstreamForTest,
		ProbeDNSFunc: s.opts.LocalDNSProbeDNSForTest, ProbeResolutionFunc: s.opts.LocalDNSProbeResForTest,
		SyncSingBoxDNSLocalFunc: s.opts.LocalDNSSyncSingBoxDNSLocalForTest, NowFunc: s.now,
		SmartDNSStats: s.smartDNSStatsRing, SmartDNSTailer: s.smartDNSTailer, UpstreamGatewayIP: upstreamGW,
	})
}

func (s *Server) runDNSTelemetryLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reg := s.newDNSRegistry(s.readConfigOrEmpty())
			if active := reg.ActiveEngine(); active != nil && active.ID() == constant.DNSEngineSmartDNS && active.IsInstalled() {
				reg.DrainSmartDNSAuditLog()
			}
		}
	}
}

func (s *Server) dnsStatusSummary(ctx context.Context) map[string]any {
	return s.newDNSRegistry(s.readConfigOrEmpty()).StatusSummary(ctx)
}

func (s *Server) handleDNSOverviewGet(r *http.Request) (any, error) {
	cfg := s.readConfigOrEmpty()
	ov := s.newDNSRegistry(cfg).Overview(r.Context())
	if ov != nil {
		if managed := cfg.HomeDomain.ManagedDomainMap(); len(managed) > 0 {
			domains := make([]string, 0, len(managed))
			for d := range managed {
				domains = append(domains, d)
			}
			slices.Sort(domains)
			ov.ManagedRewriteDomains = domains
		}
	}
	return ov, nil
}

func (s *Server) handleDNSCredentialsGet(r *http.Request) (any, error) {
	reg := s.newDNSRegistry(s.readConfigOrEmpty())
	if cm, ok := reg.ActiveEngine().(localdns.CredentialManager); ok {
		creds, err := cm.Credentials(r.Context())
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		return creds, nil
	}
	if aghEng, ok := reg.Get(constant.DNSEngineAdGuard); ok {
		if cm, ok := aghEng.(localdns.CredentialManager); ok {
			if creds, err := cm.Credentials(r.Context()); err == nil {
				return creds, nil
			}
		}
	}
	return localdns.CredentialsInfo{}, nil
}

func (s *Server) handleDNSCredentialsResetPost(r *http.Request) (any, error) {
	var body struct{ Username string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	aghEng, ok := s.newDNSRegistry(s.loadMutableConfig()).Get(constant.DNSEngineAdGuard)
	if !ok {
		return nil, httpx.BadRequest("当前环境未注册 AdGuard Home 凭据管理模块")
	}
	cm, ok := aghEng.(localdns.CredentialManager)
	if !ok {
		return nil, httpx.BadRequest("当前引擎不支持重置面板凭据")
	}
	creds, err := cm.ResetCredentials(r.Context(), body.Username)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.invalidateConfigStore()
	return creds, nil
}

func (s *Server) handleDNSConfigPreviewGet(r *http.Request) (any, error) {
	eng := s.newDNSRegistry(s.readConfigOrEmpty()).ActiveEngine()
	if eng == nil {
		return nil, httpx.NotFound("未找到活跃的防劫持 DNS 引擎")
	}
	preview, err := eng.ConfigPreview(r.Context())
	if err != nil {
		return nil, httpx.BadGateway(err.Error())
	}
	return preview, nil
}

func (s *Server) handleDNSEngineSwitchPost(r *http.Request, body struct {
	localdns.SwitchRequest
	SafeCommit       bool `json:"safeCommit,omitempty"`
	SafeCommitTTLSec int  `json:"safeCommitTtlSec,omitempty"`
}) (any, error) {
	body.NonInteractive = true
	if body.SafeCommit {
		if _, err := s.armSafeCommit(r.Context(), body.SafeCommitTTLSec, "DNS 引擎切换"); err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	res, err := s.newDNSRegistry(s.loadMutableConfig()).SwitchEngine(r.Context(), body.SwitchRequest)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.invalidateIOSCache()
	_ = daemon.NotifyReload()
	return res, nil
}

func (s *Server) withActiveDNSMutation(fn func(cfg *config.Config, eng localdns.Engine) (any, error)) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	out, err := fn(cfg, s.newDNSRegistry(cfg).ActiveEngine())
	if err != nil {
		return nil, err
	}
	_ = daemon.NotifyReload()
	return out, nil
}

func (s *Server) handleDNSProtectionPost(r *http.Request, body struct {
	Enabled         bool `json:"enabled"`
	DurationMinutes int  `json:"durationMinutes"`
}) (any, error) {
	return s.withActiveDNSMutation(func(_ *config.Config, eng localdns.Engine) (any, error) {
		if err := eng.SetProtection(r.Context(), body.Enabled, body.DurationMinutes); err != nil {
			return nil, httpx.BadGateway(err.Error())
		}
		return map[string]any{"ok": true}, nil
	})
}

func (s *Server) handleDNSCacheClearPost(r *http.Request) (any, error) {
	if err := s.newDNSRegistry(s.readConfigOrEmpty()).ActiveEngine().ClearCache(r.Context()); err != nil {
		return nil, httpx.BadGateway(err.Error())
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) handleDNSProbePost(r *http.Request) (any, error) {
	return s.newDNSRegistry(s.readConfigOrEmpty()).ActiveEngine().ProbeUpstreams(r.Context(), constant.DefaultDNSProbeDomain), nil
}

func (s *Server) handleDNSUpstreamsPost(r *http.Request, body struct {
	Upstreams    []string `json:"upstreams"`
	UpstreamMode string   `json:"upstreamMode"`
	ResetDefault bool     `json:"resetDefault"`
}) (any, error) {
	return s.withActiveDNSMutation(func(_ *config.Config, eng localdns.Engine) (any, error) {
		res, err := eng.SetUpstreams(r.Context(), body.Upstreams, body.UpstreamMode, body.ResetDefault)
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		return map[string]any{
			"ok": true, "upstreams": res.Upstreams, "upstreamMode": res.UpstreamMode,
			"upstreamModeLabel": cmp.Or(res.UpstreamModeLabel, adguard.UpstreamModeDescription(res.UpstreamMode)), "notes": res.Notes,
		}, nil
	})
}

func (s *Server) patchLiveSB(ctx context.Context, reason string, transform func(raw string) (string, bool, error)) error {
	sbPath := s.sbConfigPath()
	rawBytes, err := os.ReadFile(sbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	updated, changed, err := transform(string(rawBytes))
	if err != nil || !changed {
		return err
	}
	return singbox.ApplyLiveSingBoxConfig(ctx, sbPath, s.sbWorkConfigPath(), updated, reason)
}

func (s *Server) syncSingBoxAdBlockWhitelist(ctx context.Context, oldManaged, newManaged []string) error {
	return s.patchLiveSB(ctx, "whitelist", func(raw string) (string, bool, error) {
		return singbox.SyncAdBlockWhitelistInConfigJSON(raw, oldManaged, newManaged)
	})
}

func (s *Server) syncSingBoxDNSBypassGuard(ctx context.Context, cfg *config.Config) error {
	return s.patchLiveSB(ctx, "bypassguard", func(raw string) (string, bool, error) {
		return singbox.ApplyDNSBypassGuardToConfigJSON(raw, cfg)
	})
}

func (s *Server) handleDNSWhitelistPost(r *http.Request, body struct{ Domain, Action string }) (any, error) {
	dom, valid := singbox.NormalizeWhitelistDomain(body.Domain)
	if !valid {
		return nil, httpx.BadRequest("请输入合法的域名（如 example.com）")
	}
	allow := strings.ToLower(strings.TrimSpace(body.Action)) != "remove"
	var oldManaged []string
	_, err := s.updateConfigTx(configTxOptions{
		InvalidateIOS: true,
		LiveApply: func(cfg *config.Config) error {
			if err := s.newDNSRegistry(cfg).ActiveEngine().SetWhitelist(r.Context(), dom, allow); err != nil {
				return httpx.BadRequest(err.Error())
			}
			if sbErr := s.syncSingBoxAdBlockWhitelist(r.Context(), oldManaged, singbox.EffectiveAdBlockWhitelist(cfg)); sbErr != nil {
				logger.Warn("[DNS] 热同步 sing-box 去广告白名单失败: %v", sbErr)
			}
			if bgErr := s.syncSingBoxDNSBypassGuard(r.Context(), cfg); bgErr != nil {
				logger.Warn("[DNS] 热同步 sing-box 防绕过白名单豁免失败: %v", bgErr)
			}
			return nil
		},
	}, func(cfg *config.Config) error {
		oldManaged = singbox.EffectiveAdBlockWhitelist(cfg)
		updated := make([]string, 0, len(cfg.DNS.Whitelist)+1)
		for _, item := range cfg.DNS.Whitelist {
			if norm, v := singbox.NormalizeWhitelistDomain(item); (v && norm == dom) || strings.EqualFold(strings.TrimSpace(item), dom) {
				continue
			}
			updated = append(updated, item)
		}
		if allow && !slices.Contains(updated, dom) {
			updated = append(updated, dom)
		}
		cfg.DNS.Whitelist = updated
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) handleDNSRewritesPost(r *http.Request, body struct{ Action, Domain, Answer string }) (any, error) {
	return s.withActiveDNSMutation(func(cfg *config.Config, eng localdns.Engine) (any, error) {
		switch strings.ToLower(strings.TrimSpace(body.Action)) {
		case "delete", "remove":
			normDom := strings.ToLower(strings.Trim(strings.TrimSpace(body.Domain), "."))
			if managed := cfg.HomeDomain.ManagedDomainMap(); managed != nil {
				if _, isManaged := managed[normDom]; isManaged {
					return nil, httpx.BadRequest("该记录由「本地域名」设备名册自动托管，请前往「网络中心 → 本地域名」中编辑或删除")
				}
			}
			if err := eng.DeleteRewrite(r.Context(), body.Domain, body.Answer); err != nil {
				return nil, httpx.BadRequest(err.Error())
			}
		default:
			if err := eng.AddRewrite(r.Context(), body.Domain, body.Answer); err != nil {
				return nil, httpx.BadRequest(err.Error())
			}
		}
		return map[string]any{"ok": true}, nil
	})
}

func (s *Server) handleDNSFiltersPost(r *http.Request, body struct {
	Action  string `json:"action"`
	URL     string `json:"url"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}) (any, error) {
	return s.withActiveDNSMutation(func(_ *config.Config, eng localdns.Engine) (any, error) {
		var err error
		switch strings.ToLower(strings.TrimSpace(body.Action)) {
		case "refresh":
			if err = eng.RefreshFilters(r.Context()); err != nil {
				return nil, httpx.BadGateway(err.Error())
			}
		case "remove", "delete":
			err = eng.RemoveFilter(r.Context(), body.URL)
		case "add":
			err = eng.SetFilterState(r.Context(), body.URL, body.Name, true)
		default:
			err = eng.SetFilterState(r.Context(), body.URL, body.Name, body.Enabled)
		}
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		return map[string]any{"ok": true}, nil
	})
}

func (s *Server) handleDNSBypassGuardGet(_ *http.Request) (any, error) {
	return singbox.InspectDNSBypassGuardStatus(s.readConfigOrEmpty()), nil
}

func (s *Server) handleDNSBypassGuardPost(r *http.Request, body struct {
	Enabled         *bool           `json:"enabled"`
	Layers          map[string]bool `json:"layers,omitempty"`
	AppGroups       map[string]bool `json:"appGroups,omitempty"`
	ExemptSourceIPs []string        `json:"exemptSourceIps"`
}) (any, error) {
	normExempt, err := config.NormalizeExemptSourceIPs(body.ExemptSourceIPs)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	normAppGroups := make(map[string]bool, len(body.AppGroups))
	for rawID, on := range body.AppGroups {
		id := strings.ToLower(strings.TrimSpace(rawID))
		if !config.IsKnownDNSBypassAppGroup(id) {
			return nil, httpx.BadRequest(fmt.Sprintf("未知的 App HTTPDNS 分组: %q", rawID))
		}
		normAppGroups[id] = on
	}
	var oldManagedWL []string
	var wechatChanged bool
	var nextSnap singbox.DNSBypassGuardSnapshot
	if _, txErr := s.updateConfigTx(configTxOptions{
		InvalidateIOS: true,
		LiveApply: func(cfg *config.Config) error {
			if err := s.syncSingBoxDNSBypassGuard(r.Context(), cfg); err != nil {
				return httpx.BadGateway("热同步 sing-box 防绕过策略失败: " + err.Error())
			}
			if wechatChanged {
				if wlErr := s.syncSingBoxAdBlockWhitelist(r.Context(), oldManagedWL, singbox.EffectiveAdBlockWhitelist(cfg)); wlErr != nil {
					logger.Warn("[DNS] 同步微信白名单互斥状态失败: %v", wlErr)
				}
				if eng := s.newDNSRegistry(cfg).ActiveEngine(); eng != nil && eng.IsInstalled() {
					_ = eng.SyncCommonConfig(r.Context())
				}
			}
			nextSnap = singbox.InspectDNSBypassGuardStatus(cfg)
			return nil
		},
	}, func(cfg *config.Config) error {
		prevWeChat := singbox.IsWeChatHTTPDNSRejectActive(cfg)
		oldManagedWL = singbox.EffectiveAdBlockWhitelist(cfg)
		nextBG := cfg.DNS.BypassGuard.Clone()
		if body.Enabled != nil {
			v := *body.Enabled
			nextBG.Enabled = &v
		}
		for k, v := range body.Layers {
			val := v
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "dotdoq", "dot_doq":
				nextBG.Layers.DoTDoQ = &val
			case "publicdoh", "public_doh":
				nextBG.Layers.PublicDoH = &val
			case "sdkhttpdns", "sdk_httpdns":
				nextBG.Layers.SDKHTTPDNS = &val
			case "apphttpdns", "app_httpdns":
				nextBG.Layers.AppHTTPDNS = &val
			default:
				return httpx.BadRequest(fmt.Sprintf("未知的防绕过层级: %q", k))
			}
		}
		if len(normAppGroups) > 0 {
			if nextBG.AppGroups == nil {
				nextBG.AppGroups = make(map[string]bool, len(normAppGroups))
			}
			for id, on := range normAppGroups {
				nextBG.AppGroups[id] = on
			}
		}
		nextBG.ExemptSourceIPs = normExempt
		cfg.DNS.BypassGuard = nextBG
		wechatChanged = prevWeChat != singbox.IsWeChatHTTPDNSRejectActive(cfg)
		return nil
	}); txErr != nil {
		return nil, txErr
	}
	return map[string]any{"ok": true, "bypassGuard": nextSnap}, nil
}

func (s *Server) handleDNSLeakTestPost(r *http.Request, body struct {
	Mode   string `json:"mode"`
	Rounds int    `json:"rounds"`
}) (any, error) {
	gatewayRounds := 8
	if body.Rounds > 0 {
		gatewayRounds = min(max(body.Rounds, 1), 20)
	} else if strings.EqualFold(strings.TrimSpace(body.Mode), "deep") {
		gatewayRounds = 16
	}
	cfg, topo := s.readConfigOrEmpty(), s.probeGatewayTopology()
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.DNS.GetDNSPort()))
	aghHealthy := adguard.ProbeDNSWithRetry(dnsAddr, 800*time.Millisecond, 2, 150*time.Millisecond) == nil
	if !aghHealthy {
		if active := s.newDNSRegistry(cfg).ActiveEngine(); active != nil {
			aghHealthy = active.Status(r.Context()).DNSHealthy
		}
	}
	var ipv6Status gateway.IPv6StatusInfo
	if s.opts.GatewayProberForTest == nil {
		ipv6Status = gateway.ProbeIPv6Status(r.Context(), cfg.Gateway, topo)
	}
	opts := netdiag.DNSLeakTestOptions{
		IPv6Mode: cfg.Gateway.EffectiveIPv6Mode(), GatewayMode: cfg.Gateway.EffectiveMode(),
		SingBoxRunning: daemon.IsSingBoxRunning(), AdGuardHealthy: aghHealthy,
		IPv6Status: ipv6Status, GatewayRounds: gatewayRounds,
	}
	if s.opts.DNSLeakRunnerForTest != nil {
		return s.opts.DNSLeakRunnerForTest(r.Context(), opts), nil
	}
	return netdiag.RunDNSLeakTest(r.Context(), opts), nil
}

type BrowserDoHClashConn = dohprobe.ClashConn
type BrowserDoHCheckResponse = dohprobe.CheckResponse

type BrowserDoHTestHooks struct {
	ClientIP          string
	PeerIPsForMAC     func(clientIP string) []string
	ClashConnections  func(ctx context.Context) ([]BrowserDoHClashConn, error)
	GatewayEDNSProber func(ctx context.Context) (*netdiag.DNSResolverProfile, error)
	SingBoxRunning    func() bool
}

func newBrowserDoHProber(hooks *BrowserDoHTestHooks, clashCli *clashapi.Client) *dohprobe.Prober {
	if hooks == nil {
		return dohprobe.NewProber(dohprobe.Deps{SingBoxRunning: daemon.IsSingBoxRunning, ClashClient: clashCli})
	}
	return dohprobe.NewProber(dohprobe.Deps{
		ClientIP: hooks.ClientIP,
		PeerIPsForMAC: func(_ context.Context, ip string) []string {
			if hooks.PeerIPsForMAC != nil {
				return hooks.PeerIPsForMAC(ip)
			}
			return nil
		},
		ClashConnections: func(ctx context.Context) ([]dohprobe.ClashConn, error) {
			if hooks.ClashConnections != nil {
				return hooks.ClashConnections(ctx)
			}
			return nil, nil
		},
		GatewayEDNSProber: func(ctx context.Context) (*netdiag.DNSResolverProfile, error) {
			if hooks.GatewayEDNSProber != nil {
				return hooks.GatewayEDNSProber(ctx)
			}
			return nil, nil
		},
		SingBoxRunning: hooks.SingBoxRunning,
	})
}

func (s *Server) handleBrowserDoHCheckPost(r *http.Request) (any, error) {
	var body dohprobe.CheckRequest
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			return nil, httpx.BadRequest("无效的浏览器 DoH 检测请求参数: " + err.Error())
		}
	}
	prober := s.dohProber
	if prober == nil {
		prober = newBrowserDoHProber(s.opts.BrowserDoHForTest, s.clashClient())
	}
	clientIP := prober.ResolveClientIP(r)
	viaTS := tailscale.IsTailscaleAddr(clientIP)
	if !viaTS && s.opts.BrowserDoHForTest == nil {
		viaTS = tailscale.IsTailscaleRequest(r)
	}
	return prober.Check(r.Context(), clientIP, viaTS, body), nil
}
