// 文件职责：提供客户端防火墙加固概览/封禁/白名单治理，以及本地域名与设备名册（/api/home-domain*）增删改查接口。
package webui

import (
	"cmp"
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/firewall"
	"singctl/internal/homedomain"
	"singctl/internal/lanhttps"
	"singctl/internal/localdns"
	"singctl/internal/singbox"
)

func (s *Server) firewallOverview(ctx context.Context, cfg *config.Config, callerIP string, q firewall.OverviewQuery) any {
	return firewall.BuildOverview(ctx, cfg, callerIP, q)
}

func (s *Server) fwOverviewResp(ctx context.Context, cfg *config.Config, callerIP, msg string, extra ...func(map[string]any)) map[string]any {
	out := map[string]any{
		"ok": true, "message": msg,
		"overview": s.firewallOverview(ctx, cfg, callerIP, firewall.OverviewQuery{Page: 1, PageSize: 25}),
	}
	for _, fn := range extra {
		fn(out)
	}
	return out
}

func (s *Server) handleFirewallOverviewGet(r *http.Request) (any, error) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(strings.TrimSpace(q.Get("page")))
	pageSize, _ := strconv.Atoi(strings.TrimSpace(q.Get("pageSize")))
	return s.firewallOverview(r.Context(), s.readConfigOrEmpty(), httpx.RemoteHost(r), firewall.OverviewQuery{
		Scope: strings.TrimSpace(q.Get("scope")), Search: strings.TrimSpace(q.Get("search")),
		SortBy: strings.TrimSpace(q.Get("sort")), Page: page, PageSize: pageSize,
	}), nil
}

func (s *Server) handleFirewallLogsGet(r *http.Request) (any, error) {
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return map[string]any{"ok": true, "events": firewall.ReadRecentNFTLogs(limit)}, nil
}

func (s *Server) saveFirewallConfig(cfg *config.Config, errPrefix string) error {
	if strings.TrimSpace(s.opts.ConfigPath) == "" {
		return nil
	}
	if err := s.saveConfig(cfg); err != nil {
		return httpx.Internal(errPrefix + err.Error())
	}
	return nil
}

func (s *Server) handleFirewallApplyPost(r *http.Request, req struct {
	Mode            string `json:"mode"`
	BanTimeoutDays  int    `json:"banTimeoutDays"`
	PingLimitPerSec int    `json:"pingLimitPerSec"`
	ProtectedPorts  []int  `json:"protectedPorts"`
	ResetDefaults   bool   `json:"resetDefaults"`
}) (any, error) {
	callerIP := httpx.RemoteHost(r)
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.readConfigOrEmpty().Clone()
	if req.ResetDefaults {
		cfg.Firewall = config.FirewallConfig{}
	} else {
		if m := strings.TrimSpace(req.Mode); m != "" {
			if strings.EqualFold(m, "minimal") {
				cfg.Firewall.Mode = "minimal"
			} else {
				cfg.Firewall.Mode = "standard"
			}
		}
		if req.BanTimeoutDays > 0 {
			cfg.Firewall.BanTimeoutDays = min(30, max(1, req.BanTimeoutDays))
		}
		if req.PingLimitPerSec > 0 {
			cfg.Firewall.PingLimitPerSec = min(100, max(1, req.PingLimitPerSec))
		}
		if req.ProtectedPorts != nil {
			var cleanPorts []int
			for _, p := range req.ProtectedPorts {
				if p > 0 && p <= 65535 && !slices.Contains(cleanPorts, p) {
					cleanPorts = append(cleanPorts, p)
				}
			}
			cfg.Firewall.ProtectedPorts = cleanPorts
		}
	}
	if err := s.saveFirewallConfig(cfg, "保存防火墙配置失败: "); err != nil {
		return nil, err
	}
	if err := firewall.EnableWithOptions(firewall.OptionsFromConfig(cfg, callerIP), true); err != nil {
		return nil, httpx.BadRequest("应用防火墙规则失败: " + err.Error())
	}
	return s.fwOverviewResp(r.Context(), cfg, callerIP, "防火墙加固规则已生效并保留现有白名单与动态黑名单"), nil
}

func (s *Server) handleFirewallDisablePost(r *http.Request) (any, error) {
	if err := firewall.Disable(); err != nil {
		return nil, httpx.BadRequest("移除防火墙规则失败: " + err.Error())
	}
	return s.fwOverviewResp(r.Context(), s.readConfigOrEmpty(), httpx.RemoteHost(r), "已关闭防火墙加固并清理内核规则与自启脚本"), nil
}

func (s *Server) handleFirewallBanPost(r *http.Request, req struct {
	Target      string `json:"target"`
	Scope       string `json:"scope"`
	TimeoutDays int    `json:"timeoutDays"`
}) (any, error) {
	scope := cmp.Or(strings.ToLower(strings.TrimSpace(req.Scope)), "dynamic")
	if scope != "dynamic" && scope != "forever" {
		return nil, httpx.BadRequest("不支持的 scope 参数 (支持 dynamic / forever)")
	}
	callerIP := httpx.RemoteHost(r)
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.readConfigOrEmpty().Clone()
	norm, _, err := firewall.AddBanLive(req.Target, scope, req.TimeoutDays, callerIP, cfg)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if scope == "forever" && !slices.Contains(cfg.Firewall.ExtraForeverBan, norm) {
		cfg.Firewall.ExtraForeverBan = append(cfg.Firewall.ExtraForeverBan, norm)
		if err := s.saveFirewallConfig(cfg, "持久化永久封禁列表失败: "); err != nil {
			return nil, err
		}
	}
	return s.fwOverviewResp(r.Context(), cfg, callerIP, "已立即封禁 "+norm, func(m map[string]any) {
		m["target"], m["scope"] = norm, scope
	}), nil
}

func (s *Server) handleFirewallUnbanPost(r *http.Request, req struct {
	Target string `json:"target"`
	Scope  string `json:"scope"`
}) (any, error) {
	if err := firewall.RemoveBanLive(req.Target, req.Scope); err != nil {
		return nil, httpx.BadRequest("解封失败: " + err.Error())
	}
	callerIP := httpx.RemoteHost(r)
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.readConfigOrEmpty().Clone()
	trimmed := strings.TrimSpace(req.Target)
	beforeLen := len(cfg.Firewall.ExtraForeverBan)
	cfg.Firewall.ExtraForeverBan = slices.DeleteFunc(cfg.Firewall.ExtraForeverBan, func(item string) bool {
		return strings.EqualFold(strings.TrimSpace(item), trimmed)
	})
	if len(cfg.Firewall.ExtraForeverBan) != beforeLen {
		if err := s.saveFirewallConfig(cfg, "更新配置失败: "); err != nil {
			return nil, err
		}
	}
	return s.fwOverviewResp(r.Context(), cfg, callerIP, "已解封 "+trimmed), nil
}

func (s *Server) handleFirewallClearDynamicPost(r *http.Request, req struct {
	Family string `json:"family"`
}) (any, error) {
	if err := firewall.ClearDynamicBansLive(req.Family); err != nil {
		return nil, httpx.BadRequest("清空动态黑名单失败: " + err.Error())
	}
	return s.fwOverviewResp(r.Context(), s.readConfigOrEmpty(), httpx.RemoteHost(r), "已清空动态黑名单"), nil
}

func (s *Server) handleFirewallWhitelistPost(r *http.Request, req struct {
	Action string `json:"action"`
	Target string `json:"target"`
}) (any, error) {
	norm, isV6, err := firewall.ValidateWhitelistTarget(req.Target)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	action := cmp.Or(strings.ToLower(strings.TrimSpace(req.Action)), "add")
	if action != "add" && action != "remove" {
		return nil, httpx.BadRequest("不支持的 action 参数 (支持 add / remove)")
	}
	if action == "remove" && firewall.IsBuiltinWhitelist(norm) {
		return nil, httpx.BadRequest("安全拦截: 系统内置私网/Tailscale 防锁死白名单不可删除")
	}
	callerIP := httpx.RemoteHost(r)
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.readConfigOrEmpty().Clone()
	if action == "add" {
		if !slices.Contains(cfg.Firewall.Whitelist, norm) && !firewall.IsBuiltinWhitelist(norm) {
			cfg.Firewall.Whitelist = append(cfg.Firewall.Whitelist, norm)
		}
	} else {
		cfg.Firewall.Whitelist = slices.DeleteFunc(cfg.Firewall.Whitelist, func(item string) bool {
			n, _, vErr := firewall.ValidateWhitelistTarget(item)
			return (vErr == nil && n == norm) || strings.EqualFold(strings.TrimSpace(item), norm)
		})
	}
	if err := s.saveFirewallConfig(cfg, "保存白名单失败: "); err != nil {
		return nil, err
	}
	needReload, syncErr := firewall.SyncWhitelistElementLive(norm, isV6, action == "add")
	if syncErr != nil {
		return nil, httpx.BadRequest("同步内核白名单集合失败: " + syncErr.Error())
	}
	if needReload {
		_ = firewall.EnableWithOptions(firewall.OptionsFromConfig(cfg, callerIP), true)
	}
	msg := "已将 " + norm + " 加入防火墙信任白名单"
	if action == "remove" {
		msg = "已将 " + norm + " 移出防火墙信任白名单"
	}
	return s.fwOverviewResp(r.Context(), cfg, callerIP, msg, func(m map[string]any) {
		m["target"], m["whitelist"] = norm, cfg.Firewall.Whitelist
	}), nil
}

type HomeDomainTestHooks struct {
	Discovery       func(ctx context.Context) homedomain.DiscoverySnapshot
	DnsmasqDeps     homedomain.DnsmasqDeps
	ProbeFunc       func(ctx context.Context, addr, domain string, timeout time.Duration) ([]string, time.Duration, error)
	ResponderStatus func() homedomain.ResponderStatus
	ReloadSingBox   func(ctx context.Context) error
	DNSEngine       localdns.Engine
}

type homeDomainDeviceView struct {
	config.HomeDomainDevice
	FQDN         string                      `json:"fqdn"`
	Online       bool                        `json:"online"`
	Reachability homedomain.ReachabilityInfo `json:"reachability"`
}

type homeDomainSplitDNSGuide struct {
	NameserverIP   string `json:"nameserverIp,omitempty"`
	Domain         string `json:"domain"`
	AdminDNSURL    string `json:"adminDnsUrl"`
	TailscaleReady bool   `json:"tailscaleReady"`
}

type homeDomainOverviewResponse struct {
	Enabled             bool                                 `json:"enabled"`
	Suffix              string                               `json:"suffix"`
	TailscaleDNS        bool                                 `json:"tailscaleDns"`
	FollowDHCP          bool                                 `json:"followDhcp"`
	Self                homedomain.SelfRouterInfo            `json:"self"`
	Devices             []homeDomainDeviceView               `json:"devices"`
	DiscoveredLAN       []homedomain.DiscoveredLANDevice     `json:"discoveredLan"`
	DiscoveredTailscale []homedomain.DiscoveredTailscalePeer `json:"discoveredTailscale"`
	DNSEngine           string                               `json:"dnsEngine"`
	DNSEngineLabel      string                               `json:"dnsEngineLabel"`
	DNSHealthy          bool                                 `json:"dnsHealthy"`
	Responder           homedomain.ResponderStatus           `json:"responder"`
	SplitDNSGuide       homeDomainSplitDNSGuide              `json:"splitDnsGuide"`
	Warnings            []string                             `json:"warnings,omitempty"`
}

func (s *Server) discoverHomeDomain(ctx context.Context) homedomain.DiscoverySnapshot {
	if s.opts.HomeDomainForTest != nil && s.opts.HomeDomainForTest.Discovery != nil {
		return s.opts.HomeDomainForTest.Discovery(ctx)
	}
	return homedomain.DiscoverDevices(ctx, homedomain.DiscoveryDeps{})
}

func (s *Server) readHomeDomainResponderStatus(cfg *config.Config) homedomain.ResponderStatus {
	if s.opts.HomeDomainForTest != nil && s.opts.HomeDomainForTest.ResponderStatus != nil {
		return s.opts.HomeDomainForTest.ResponderStatus()
	}
	if snap := daemon.LoadRuntimeSnapshot(); snap.HomeDomainDNS != nil {
		return *snap.HomeDomainDNS
	}
	upstream, lanIP := s.lanHTTPSUpstreamAndLANIP()
	return homedomain.ResponderStatus{Suffix: cfg.HomeDomain.EffectiveSuffix(), RecordCount: len(homedomain.BuildCombinedManagedRewrites(cfg, upstream, lanIP))}
}

func (s *Server) buildHomeDomainOverview(ctx context.Context, cfg *config.Config, warnings []string) homeDomainOverviewResponse {
	disc, suffix := s.discoverHomeDomain(ctx), cfg.HomeDomain.EffectiveSuffix()
	advPrefixes := homedomain.ParseAdvertisedPrefixes(disc.Self.AdvertisedSubnets)
	onlineByIP := make(map[string]bool, len(disc.LANDevices)+len(disc.TailscalePeers)+2)
	onlineByMAC := make(map[string]bool, len(disc.LANDevices))
	for _, ip := range []string{disc.Self.LANIP, disc.Self.TailscaleIP} {
		if ip != "" {
			onlineByIP[ip] = true
		}
	}
	for _, d := range disc.LANDevices {
		if d.Online {
			onlineByIP[d.IP] = true
			if mac := config.NormalizeMAC(d.MAC); mac != "" {
				onlineByMAC[mac] = true
			}
		}
	}
	for _, p := range disc.TailscalePeers {
		if p.Online && p.TailscaleIP != "" {
			onlineByIP[p.TailscaleIP] = true
		}
	}
	namedIPs, namedMACs := make(map[string]bool, len(cfg.HomeDomain.Devices)), make(map[string]bool, len(cfg.HomeDomain.Devices))
	devices := make([]homeDomainDeviceView, 0, len(cfg.HomeDomain.Devices))
	for _, d := range cfg.HomeDomain.Devices {
		alias, ip, mac := strings.ToLower(strings.TrimSpace(d.Alias)), strings.TrimSpace(d.IP), config.NormalizeMAC(d.MAC)
		if ip != "" {
			namedIPs[ip] = true
		}
		if mac != "" {
			namedMACs[mac] = true
		}
		devices = append(devices, homeDomainDeviceView{
			HomeDomainDevice: d, FQDN: alias + "." + suffix, Online: onlineByIP[ip] || (mac != "" && onlineByMAC[mac]),
			Reachability: homedomain.EvaluateReachability(d, advPrefixes, disc.TailscalePeers),
		})
	}
	slices.SortFunc(devices, func(a, b homeDomainDeviceView) int { return cmp.Compare(a.Alias, b.Alias) })
	var unmatchedLAN []homedomain.DiscoveredLANDevice
	for _, d := range disc.LANDevices {
		mac := config.NormalizeMAC(d.MAC)
		if !namedIPs[d.IP] && (mac == "" || !namedMACs[mac]) {
			unmatchedLAN = append(unmatchedLAN, d)
		}
	}
	var unmatchedTS []homedomain.DiscoveredTailscalePeer
	for _, p := range disc.TailscalePeers {
		if !namedIPs[p.TailscaleIP] {
			unmatchedTS = append(unmatchedTS, p)
		}
	}
	dnsEngID, dnsEngLabel, dnsHealthy := "", "内置 DoH 兜底", false
	if activeEng := s.newDNSRegistry(cfg).ActiveEngine(); activeEng != nil {
		dnsEngID, dnsEngLabel, dnsHealthy = activeEng.ID(), activeEng.Meta().Name, activeEng.Status(ctx).DNSHealthy
	}
	return homeDomainOverviewResponse{
		Enabled: cfg.HomeDomain.IsEnabled(), Suffix: suffix, TailscaleDNS: cfg.HomeDomain.IsTailscaleDNSEnabled(),
		FollowDHCP: cfg.HomeDomain.IsFollowDHCPEnabled(), Self: disc.Self, Devices: devices,
		DiscoveredLAN: unmatchedLAN, DiscoveredTailscale: unmatchedTS,
		DNSEngine: dnsEngID, DNSEngineLabel: dnsEngLabel, DNSHealthy: dnsHealthy,
		Responder: s.readHomeDomainResponderStatus(cfg),
		SplitDNSGuide: homeDomainSplitDNSGuide{
			NameserverIP: disc.Self.TailscaleIP, Domain: suffix,
			AdminDNSURL: "https://login.tailscale.com/admin/dns", TailscaleReady: disc.Self.TailscaleOnline && disc.Self.TailscaleIP != "",
		},
		Warnings: warnings,
	}
}

func (s *Server) activeLocalDNSEngine(cfg *config.Config) localdns.Engine {
	if s.opts.HomeDomainForTest != nil && s.opts.HomeDomainForTest.DNSEngine != nil {
		return s.opts.HomeDomainForTest.DNSEngine
	}
	if (s.opts.SkipAdGuardProbeForTest || s.opts.LANHTTPSServiceForTest != nil) &&
		s.opts.AdGuardBinPath == "" && s.opts.SmartDNSBinPath == "" && s.opts.LocalDNSServiceMgr == nil {
		return nil
	}
	return s.newDNSRegistry(cfg).ActiveEngine()
}

func (s *Server) captureManagedDNSState(cfg *config.Config) (prevManaged []config.DNSRewriteRule, prevSuffix string, prevExtra []string) {
	if cfg == nil {
		return nil, config.DefaultHomeDomainSuffix, nil
	}
	upstream, lanIP := s.lanHTTPSUpstreamAndLANIP()
	return homedomain.BuildCombinedManagedRewrites(cfg, upstream, lanIP), cfg.HomeDomain.EffectiveSuffix(), lanhttps.ManagedExtraDNSDomains(cfg)
}

func (s *Server) syncHomeDomainAll(ctx context.Context, cfg *config.Config, prevManaged []config.DNSRewriteRule, prevSuffix string, prevExtra []string) homedomain.SyncResult {
	var dmDeps homedomain.DnsmasqDeps
	var applySB func(context.Context, string, string) error
	var reloadSB func(context.Context) error
	skipSB := false
	if s.opts.HomeDomainForTest != nil {
		dmDeps, reloadSB = s.opts.HomeDomainForTest.DnsmasqDeps, s.opts.HomeDomainForTest.ReloadSingBox
	} else if s.opts.SkipAdGuardProbeForTest || s.opts.LANHTTPSServiceForTest != nil {
		dmDeps = homedomain.DnsmasqDeps{IsOpenWrt: func() bool { return false }}
		if strings.TrimSpace(s.opts.SingBoxConfigPath) == "" {
			skipSB = true
		}
	} else {
		workPath := s.sbWorkConfigPath()
		applySB = func(aCtx context.Context, sbPath, updatedJSON string) error {
			return singbox.ApplyLiveSingBoxConfig(aCtx, sbPath, workPath, updatedJSON, "homedomain")
		}
	}
	upstream, lanIP := s.lanHTTPSUpstreamAndLANIP()
	return homedomain.SyncAllReconcile(ctx, cfg, prevManaged, prevSuffix, homedomain.SyncAllDeps{
		Engine: s.activeLocalDNSEngine(cfg), SingBoxConfigPath: s.sbConfigPath(), SkipSingBoxPatch: skipSB,
		DnsmasqDeps: dmDeps, ApplySingBoxConfig: applySB, ReloadSingBox: reloadSB,
		LANIP: lanIP, WebUIUpstream: upstream, PrevExtraDomains: prevExtra,
	})
}

func (s *Server) handleHomeDomainGet(r *http.Request) (any, error) {
	return s.buildHomeDomainOverview(r.Context(), s.readConfigOrEmpty(), nil), nil
}

func (s *Server) finishHomeDomainMutation(ctx context.Context, cfg *config.Config, prevManaged []config.DNSRewriteRule, prevSuffix string, prevExtra []string) (any, error) {
	syncRes := s.syncHomeDomainAll(ctx, cfg, prevManaged, prevSuffix, prevExtra)
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存配置失败: " + err.Error())
	}
	if cfg.LANHTTPS.Enabled {
		s.lanHTTPSApplyMu.Lock()
		applyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, applyErr := s.lanHTTPSService().Apply(applyCtx, cfg)
		cancel()
		s.lanHTTPSApplyMu.Unlock()
		if applyErr != nil {
			syncRes.Warnings = append(syncRes.Warnings, "同步更新内网 HTTPS 反代与证书失败: "+applyErr.Error())
		}
		s.setLANHTTPSDNSWarns(syncRes.Warnings)
	}
	_ = daemon.NotifyReload()
	return s.buildHomeDomainOverview(ctx, cfg, syncRes.Warnings), nil
}

func (s *Server) handleHomeDomainSettingsPut(r *http.Request, req struct {
	Enabled      *bool  `json:"enabled"`
	Suffix       string `json:"suffix"`
	TailscaleDNS *bool  `json:"tailscaleDns"`
	FollowDHCP   *bool  `json:"followDhcp"`
}) (any, error) {
	normSuffix, err := config.NormalizeHomeDomainSuffix(req.Suffix)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	prevManaged, prevSuffix, prevExtra := s.captureManagedDNSState(cfg)
	if req.Enabled != nil {
		cfg.HomeDomain.SetEnabled(*req.Enabled)
	}
	cfg.HomeDomain.Suffix = normSuffix
	if req.TailscaleDNS != nil {
		cfg.HomeDomain.SetTailscaleDNSEnabled(*req.TailscaleDNS)
	}
	if req.FollowDHCP != nil {
		cfg.HomeDomain.SetFollowDHCPEnabled(*req.FollowDHCP)
	}
	if err := cfg.HomeDomain.Validate(); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	return s.finishHomeDomainMutation(r.Context(), cfg, prevManaged, prevSuffix, prevExtra)
}

func (s *Server) handleHomeDomainDeviceUpsertPost(r *http.Request, req struct {
	OriginalAlias, Alias, DisplayName, IP, MAC, Source, Note string
	Wildcard                                                 bool
	Services                                                 []config.HomeDomainService
}) (any, error) {
	alias, err := config.NormalizeDeviceAlias(req.Alias)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	ipAddr, ipErr := netip.ParseAddr(strings.TrimSpace(req.IP))
	if ipErr != nil || ipAddr.IsUnspecified() || ipAddr.IsMulticast() {
		return nil, httpx.BadRequest("请输入合法的目标 IPv4 或 IPv6 地址")
	}
	mac := config.NormalizeMAC(req.MAC)
	if strings.TrimSpace(req.MAC) != "" && mac == "" {
		return nil, httpx.BadRequest("MAC 地址格式不合法（示例 aa:bb:cc:dd:ee:ff）")
	}
	cleanSvcs := make([]config.HomeDomainService, 0, len(req.Services))
	for _, svc := range req.Services {
		scheme := cmp.Or(strings.ToLower(strings.TrimSpace(svc.Scheme)), "http")
		if scheme != "http" && scheme != "https" && scheme != "ssh" {
			return nil, httpx.BadRequest("快捷服务协议仅支持 http / https / ssh")
		}
		if svc.Port < 0 || svc.Port > 65535 {
			return nil, httpx.BadRequest("快捷服务端口超出合法范围 (0~65535)")
		}
		cleanSvcs = append(cleanSvcs, config.HomeDomainService{Label: cmp.Or(strings.TrimSpace(svc.Label), strings.ToUpper(scheme)), Scheme: scheme, Port: svc.Port})
	}
	dev := config.HomeDomainDevice{
		Alias: alias, DisplayName: strings.TrimSpace(req.DisplayName), IP: ipAddr.Unmap().String(), MAC: mac,
		Source: cmp.Or(strings.ToLower(strings.TrimSpace(req.Source)), "manual"), Wildcard: req.Wildcard, Services: cleanSvcs, Note: strings.TrimSpace(req.Note),
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	prevManaged, prevSuffix, prevExtra := s.captureManagedDNSState(cfg)
	origKey := cmp.Or(strings.ToLower(strings.TrimSpace(req.OriginalAlias)), alias)
	replaced := false
	for i := range cfg.HomeDomain.Devices {
		curAlias := strings.ToLower(strings.TrimSpace(cfg.HomeDomain.Devices[i].Alias))
		if curAlias == alias && curAlias != origKey {
			return nil, httpx.BadRequest("短域名 " + alias + " 已被其他设备占用，请换一个名称")
		}
		if curAlias == origKey {
			cfg.HomeDomain.Devices[i], replaced = dev, true
		}
	}
	if !replaced {
		cfg.HomeDomain.Devices = append(cfg.HomeDomain.Devices, dev)
	}
	if err := cfg.HomeDomain.Validate(); err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	return s.finishHomeDomainMutation(r.Context(), cfg, prevManaged, prevSuffix, prevExtra)
}

func (s *Server) handleHomeDomainDeviceDelete(r *http.Request) (any, error) {
	targetAlias := strings.ToLower(strings.TrimSpace(r.PathValue("alias")))
	if targetAlias == "" {
		return nil, httpx.BadRequest("缺少待删除的设备短域名")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg := s.loadMutableConfig()
	prevManaged, prevSuffix, prevExtra := s.captureManagedDNSState(cfg)
	before := len(cfg.HomeDomain.Devices)
	cfg.HomeDomain.Devices = slices.DeleteFunc(slices.Clone(cfg.HomeDomain.Devices), func(d config.HomeDomainDevice) bool {
		return strings.EqualFold(strings.TrimSpace(d.Alias), targetAlias)
	})
	if len(cfg.HomeDomain.Devices) == before {
		return nil, httpx.NotFound("未找到指定设备: " + targetAlias)
	}
	return s.finishHomeDomainMutation(r.Context(), cfg, prevManaged, prevSuffix, prevExtra)
}

func (s *Server) handleHomeDomainVerifyPost(r *http.Request) (any, error) {
	cfg, disc := s.readConfigOrEmpty(), s.discoverHomeDomain(r.Context())
	join53 := func(ip string) string {
		if ip == "" {
			return ""
		}
		return net.JoinHostPort(ip, "53")
	}
	var probeFn func(ctx context.Context, addr, domain string, timeout time.Duration) ([]string, time.Duration, error)
	if s.opts.HomeDomainForTest != nil {
		probeFn = s.opts.HomeDomainForTest.ProbeFunc
	}
	_, fallbackLANIP := s.lanHTTPSUpstreamAndLANIP()
	return homedomain.Verify(r.Context(), cfg, homedomain.VerifyDeps{
		LocalDNSAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.DNS.GetDNSPort())),
		LanDNSAddr:   join53(disc.Self.LANIP), TailscaleDNSAddr: join53(disc.Self.TailscaleIP),
		LANIP:             cmp.Or(disc.Self.LANIP, fallbackLANIP),
		TailscaleIP:       disc.Self.TailscaleIP,
		AdvertisedSubnets: disc.Self.AdvertisedSubnets, TailscalePeers: disc.TailscalePeers, ProbeFunc: probeFn,
	}), nil
}
