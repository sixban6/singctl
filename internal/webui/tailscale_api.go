// 文件职责：提供 Tailscale 统一组网拓扑、P2P 零常驻暴露防线与零失联升级前体检/状态接口。
package webui

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/tailscale"
)

type TailscaleP2PTestHooks struct {
	Controller        *tailscale.P2PAssistController
	FW4Available      bool
	UjailAvailable    bool
	UjailHasMarker    func() bool
	UjailApply        func(ctx context.Context, enable bool) (bool, error)
	Now               func() time.Time
	DefaultLANCIDR    string
	LiveSubnets       string
	RouteOutput       string
	LeaseText         string
	NeighText         string
	MeshSync          func(ctx context.Context, subnetsCSV string, acceptRoutes bool) error
	MeshSyncWithMode  func(ctx context.Context, mode, subnetsCSV string, acceptRoutes, exitNode bool) error
	MeshSyncFull      func(ctx context.Context, opts tailscale.SyncLiveMeshOptions, mode string) error
	SNATSync          func(ctx context.Context, enabled bool, subnetsCSV string) error
	ExitNodeNAT66Sync func(ctx context.Context, enabled bool) error
	DropbearSSHSync   func(ctx context.Context, enabled bool) error
	DaemonRunning     func() bool
	FallbackInterval  time.Duration
}

type TailscaleUpgradeTestHooks struct {
	Preflight func(ctx context.Context) (*tailscale.UpgradePreflight, error)
	ReadState func() (*tailscale.UpgradeState, error)
	StatusFn  func(configPath string) map[string]any
	Paths     tailscale.UpgradePaths
}

func (s *Server) tailscaleP2PNow() time.Time {
	if s.opts.TailscaleP2PForTest != nil && s.opts.TailscaleP2PForTest.Now != nil {
		return s.opts.TailscaleP2PForTest.Now()
	}
	return time.Now()
}

func (s *Server) defaultLANCIDR() string {
	if s.opts.TailscaleP2PForTest != nil && strings.TrimSpace(s.opts.TailscaleP2PForTest.DefaultLANCIDR) != "" {
		return strings.TrimSpace(s.opts.TailscaleP2PForTest.DefaultLANCIDR)
	}
	sub, _ := netx.GetLANSubnet()
	return sub
}

func (s *Server) effectiveProtectedLANCIDRs() string {
	if cfg, err := s.loadConfigSnapshot(); err == nil && cfg != nil {
		if rm := strings.ToLower(strings.TrimSpace(cfg.Tailscale.P2PAssist.RoleMode)); rm == "client" || rm == "exit" {
			return ""
		}
		if strings.TrimSpace(cfg.Tailscale.Subnets) != "" {
			return strings.TrimSpace(cfg.Tailscale.Subnets)
		}
	}
	return s.defaultLANCIDR()
}

func (s *Server) tailscaleP2PController() *tailscale.P2PAssistController {
	if s.opts.TailscaleP2PForTest != nil && s.opts.TailscaleP2PForTest.Controller != nil {
		return s.opts.TailscaleP2PForTest.Controller
	}
	s.tsP2PMu.Lock()
	defer s.tsP2PMu.Unlock()
	if s.tsP2PCtrl == nil {
		s.tsP2PCtrl = &tailscale.P2PAssistController{
			FW4:            &tailscale.FW4Manager{},
			DefaultLANCIDR: s.effectiveProtectedLANCIDRs,
		}
	}
	return s.tsP2PCtrl
}

func (s *Server) fw4Available() bool {
	if s.opts.TailscaleP2PForTest != nil {
		return s.opts.TailscaleP2PForTest.FW4Available
	}
	return runtime.GOOS == "linux" && tailscale.IsFW4Available()
}

func (s *Server) ujailAvailable() bool {
	if s.opts.TailscaleP2PForTest != nil {
		return s.opts.TailscaleP2PForTest.UjailAvailable
	}
	return runtime.GOOS == "linux" && tailscale.IsUjailAvailable()
}

func (s *Server) ujailHasMarker() bool {
	if s.opts.TailscaleP2PForTest != nil {
		if s.opts.TailscaleP2PForTest.UjailHasMarker != nil {
			return s.opts.TailscaleP2PForTest.UjailHasMarker()
		}
		return false
	}
	return runtime.GOOS == "linux" && tailscale.HasUjailSandboxMarker("")
}

func (s *Server) shouldSyncTailscaleUjail(prevUjail, nextUjail bool) bool {
	if s.ujailAvailable() {
		return prevUjail != nextUjail || nextUjail
	}
	return !nextUjail && s.ujailHasMarker()
}

func (s *Server) isDaemonRunning() bool {
	if s.opts.TailscaleP2PForTest != nil && s.opts.TailscaleP2PForTest.DaemonRunning != nil {
		return s.opts.TailscaleP2PForTest.DaemonRunning()
	}
	return daemon.IsDaemonRunning()
}

func (s *Server) tailscaleP2PFallbackInterval() time.Duration {
	if s.opts.TailscaleP2PForTest != nil && s.opts.TailscaleP2PForTest.FallbackInterval > 0 {
		return s.opts.TailscaleP2PForTest.FallbackInterval
	}
	return 3 * time.Second
}

func (s *Server) runTailscaleP2PFallbackOnce(ctx context.Context) {
	cfg, err := s.loadConfigSnapshot()
	if err != nil || cfg == nil || !cfg.Tailscale.P2PAssist.Enabled || s.isDaemonRunning() {
		s.tsP2PFallbackActive.Store(false)
		return
	}
	if !s.tsP2PFallbackBusy.CompareAndSwap(false, true) {
		return
	}
	defer s.tsP2PFallbackBusy.Store(false)
	s.tsP2PFallbackActive.Store(true)
	rCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, _ = s.tailscaleP2PController().Reconcile(rCtx, cfg.Tailscale.P2PAssist)
}

func (s *Server) buildTailscaleP2PReportWithNetMap(ctx context.Context, cfg *config.Config) (map[string]any, *tailscale.NetMapSnapshot) {
	fw4OK := s.fw4Available()
	dmRun := s.isDaemonRunning()
	var netmapSnap *tailscale.NetMapSnapshot
	report := tailscale.BuildP2PReport(ctx, tailscale.P2PReportOptions{
		Config: cfg, Controller: s.tailscaleP2PController(),
		DaemonRuntime: daemon.LoadRuntimeSnapshot().TailscaleP2P, DaemonRunning: dmRun,
		Supported: runtime.GOOS == "linux" || s.opts.TailscaleP2PForTest != nil,
		IsOpenWrt: isOpenWrtSystem() || fw4OK, FW4Available: fw4OK, UjailAvailable: s.ujailAvailable(),
		DefaultLANCIDR: s.effectiveProtectedLANCIDRs(), Now: s.tailscaleP2PNow(),
		OnNetMap: func(nm *tailscale.NetMapSnapshot) { netmapSnap = nm },
	})
	report["webuiFallbackActive"] = !dmRun && s.tsP2PFallbackActive.Load()
	return report, netmapSnap
}

func (s *Server) applyTailscaleUjailSandbox(ctx context.Context, enable bool) error {
	if s.opts.TailscaleP2PForTest != nil {
		if s.opts.TailscaleP2PForTest.UjailApply != nil {
			_, err := s.opts.TailscaleP2PForTest.UjailApply(ctx, enable)
			return err
		}
		return nil
	}
	if runtime.GOOS == "linux" {
		_, err := tailscale.ApplyUjailSandbox(ctx, enable, tailscale.UjailOptions{})
		return err
	}
	return nil
}

func (s *Server) handleTailscaleMeshGet(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	return s.buildTailscaleMeshPayload(ctx, s.readConfigOrEmpty()), nil
}

func (s *Server) handleTailscaleMeshPut(r *http.Request, body struct {
	Mode             string                            `json:"mode,omitempty"`
	Subnets          []string                          `json:"subnets"`
	LocalRules       []config.TailscaleLocalSubnetRule `json:"local_rules,omitempty"`
	Peers            []config.TailscaleP2PPeerConfig   `json:"peers"`
	JITWindowSec     *int                              `json:"jit_window_sec,omitempty"`
	CooldownSec      *int                              `json:"cooldown_sec,omitempty"`
	SandboxUjail     *bool                             `json:"sandbox_ujail,omitempty"`
	DownstreamAssist *bool                             `json:"downstream_assist,omitempty"`
	SNATSubnetRoutes *bool                             `json:"snat_subnet_routes,omitempty"`
	AcceptRoutes     *bool                             `json:"accept_routes,omitempty"`
}) (any, error) {
	reqMode := strings.ToLower(strings.TrimSpace(body.Mode))
	if reqMode != "" && !slices.Contains([]string{"client", "router", "exit", "gateway"}, reqMode) {
		return nil, httpx.BadRequest("运行角色无效（仅支持 client / router / exit / gateway）")
	}
	subnetsCSV, hasGatewaysOrBidir, err := normalizeMeshSubnetsAndPolicy(body.Subnets, body.Peers)
	if err != nil {
		return nil, err
	}
	curP2P := s.readConfigOrEmpty().Tailscale.P2PAssist
	localRules := body.LocalRules
	if localRules == nil && len(body.Subnets) == 0 && (reqMode == "client" || reqMode == "exit") {
		localRules = curP2P.LocalRules
	}
	p2pReq := config.TailscaleP2PAssistConfig{
		Enabled: true, RoleMode: reqMode, JITWindowSec: curP2P.JITWindowSec, CooldownSec: curP2P.CooldownSec,
		PayloadFilter: new(true), DownstreamAssist: curP2P.DownstreamAssist, SandboxUjail: curP2P.SandboxUjail,
		ListenPort: curP2P.ListenPort, LocalRules: localRules, Peers: body.Peers,
	}
	if body.JITWindowSec != nil {
		p2pReq.JITWindowSec = *body.JITWindowSec
	}
	if body.CooldownSec != nil {
		p2pReq.CooldownSec = *body.CooldownSec
	}
	if body.SandboxUjail != nil {
		p2pReq.SandboxUjail = new(*body.SandboxUjail)
	}
	if body.DownstreamAssist != nil {
		p2pReq.DownstreamAssist = new(*body.DownstreamAssist)
	}
	normalizedP2P, err := tailscale.NormalizeAndValidateP2PAssistConfig(p2pReq)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	var (
		prevP2P          config.TailscaleP2PAssistConfig
		prevSubnets      string
		prevRoleMode     string
		prevSNAT         bool
		prevAcceptRoutes bool
		effectiveSNAT    bool
		effectiveAccept  bool
		appliedLive      bool
		applyMode        string
	)
	cfg, txErr := s.updateConfigTx(configTxOptions{
		LiveApply: func(*config.Config) error {
			shouldApplyFW := (runtime.GOOS == "linux" && s.fw4Available()) || s.opts.TailscaleP2PForTest != nil
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			if shouldApplyFW {
				snap, applyErr := s.tailscaleP2PController().Reconcile(ctx, normalizedP2P)
				if applyErr != nil {
					return httpx.Internal("应用组网访问防火墙规则失败（已自动回滚配置）: " + applyErr.Error())
				}
				appliedLive, applyMode = true, snap.ApplyMode
			}
			prevLiveSubnets, prevExitActive := resolveLiveModeTargets(prevRoleMode, prevSubnets, "")
			nextLiveSubnets, nextExitActive := resolveLiveModeTargets(reqMode, subnetsCSV, prevRoleMode)
			prevSNATActive := prevSNAT && prevLiveSubnets != ""
			nextSNATActive := effectiveSNAT && nextLiveSubnets != ""
			rollbackP2P := func() {
				if shouldApplyFW {
					_, _ = s.tailscaleP2PController().Reconcile(ctx, prevP2P)
				}
			}
			if err := s.applyMeshRuntimeRouting(ctx, reqMode, subnetsCSV, effectiveAccept, effectiveSNAT); err != nil {
				rollbackP2P()
				return httpx.Internal("同步运行中 Tailscale 路由失败（已自动回滚）: " + err.Error())
			}
			if err := s.applyMeshSubnetSNAT(ctx, nextSNATActive, nextLiveSubnets); err != nil {
				_ = s.applyMeshRuntimeRouting(ctx, prevRoleMode, prevSubnets, prevAcceptRoutes, prevSNAT)
				_ = s.applyMeshSubnetSNAT(ctx, prevSNATActive, prevLiveSubnets)
				rollbackP2P()
				return httpx.Internal("同步 OpenWrt 子网回程 SNAT 规则失败（已自动回滚）: " + err.Error())
			}
			if err := s.applyMeshExitNodeNAT66(ctx, nextExitActive); err != nil {
				_ = s.applyMeshExitNodeNAT66(ctx, prevExitActive)
				_ = s.applyMeshSubnetSNAT(ctx, prevSNATActive, prevLiveSubnets)
				_ = s.applyMeshRuntimeRouting(ctx, prevRoleMode, prevSubnets, prevAcceptRoutes, prevSNAT)
				rollbackP2P()
				return httpx.Internal("同步 OpenWrt 出口节点 IPv6 NAT66 规则失败（已自动回滚）: " + err.Error())
			}
			prevUjail, nextUjail := prevP2P.EffectiveSandboxUjail(), normalizedP2P.EffectiveSandboxUjail()
			if s.shouldSyncTailscaleUjail(prevUjail, nextUjail) {
				if uErr := s.applyTailscaleUjailSandbox(ctx, nextUjail); uErr != nil {
					_ = s.applyMeshExitNodeNAT66(ctx, prevExitActive)
					_ = s.applyMeshSubnetSNAT(ctx, prevSNATActive, prevLiveSubnets)
					_ = s.applyMeshRuntimeRouting(ctx, prevRoleMode, prevSubnets, prevAcceptRoutes, prevSNAT)
					rollbackP2P()
					return httpx.Internal("切换 ujail 沙盒失败（已自动回滚）: " + uErr.Error())
				}
			}
			s.syncMeshDropbearSSHBestEffort(ctx)
			return nil
		},
	}, func(cfg *config.Config) error {
		prevP2P = cfg.Tailscale.P2PAssist
		prevSubnets = strings.TrimSpace(cfg.Tailscale.Subnets)
		prevRoleMode = strings.ToLower(strings.TrimSpace(cfg.Tailscale.P2PAssist.RoleMode))
		prevSNAT = cfg.Tailscale.EffectiveSNATSubnetRoutes(cfg.Gateway.Mode)
		prevAcceptRoutes = len(cfg.Tailscale.P2PAssist.Peers) > 0
		if cfg.Tailscale.AcceptRoutes != nil {
			prevAcceptRoutes = *cfg.Tailscale.AcceptRoutes
		}
		if subnetsCSV != "" || (reqMode != "client" && reqMode != "exit") {
			cfg.Tailscale.Subnets = subnetsCSV
		}
		if body.SNATSubnetRoutes != nil {
			cfg.Tailscale.SNATSubnetRoutes = new(*body.SNATSubnetRoutes)
		}
		if body.AcceptRoutes != nil {
			cfg.Tailscale.AcceptRoutes = new(*body.AcceptRoutes)
		}
		cfg.Tailscale.P2PAssist = normalizedP2P
		effectiveSNAT = cfg.Tailscale.EffectiveSNATSubnetRoutes(cfg.Gateway.Mode)
		effectiveAccept = hasGatewaysOrBidir
		if cfg.Tailscale.AcceptRoutes != nil {
			effectiveAccept = *cfg.Tailscale.AcceptRoutes
		}
		return nil
	})
	if txErr != nil {
		return nil, txErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	return map[string]any{
		"ok": true, "appliedLive": appliedLive, "applyMode": applyMode,
		"message": "已保存并立即生效组网角色、网段设备权限与互信策略", "mesh": s.buildTailscaleMeshPayload(ctx, cfg),
	}, nil
}

func resolveLiveModeTargets(reqMode, subnetsCSV, currentLiveMode string) (string, bool) {
	switch reqMode {
	case "client":
		return "", false
	case "exit":
		return "", true
	case "router":
		return subnetsCSV, false
	case "gateway":
		return subnetsCSV, true
	default:
		return subnetsCSV, currentLiveMode == "gateway" || currentLiveMode == "exit"
	}
}

func (s *Server) applyMeshRuntimeRouting(ctx context.Context, reqMode, subnetsCSV string, acceptRoutes, snatSubnetRoutes bool) error {
	if hooks := s.opts.TailscaleP2PForTest; hooks != nil {
		liveSubnets, exitActive := resolveLiveModeTargets(reqMode, subnetsCSV, "")
		if hooks.MeshSync != nil {
			if err := hooks.MeshSync(ctx, liveSubnets, acceptRoutes); err != nil {
				return err
			}
		}
		if hooks.MeshSyncWithMode != nil {
			if err := hooks.MeshSyncWithMode(ctx, reqMode, liveSubnets, acceptRoutes, exitActive); err != nil {
				return err
			}
		}
		if hooks.MeshSyncFull != nil {
			return hooks.MeshSyncFull(ctx, tailscale.SyncLiveMeshOptions{
				SubnetsCSV:        liveSubnets,
				AcceptRoutes:      acceptRoutes,
				SNATSubnetRoutes:  snatSubnetRoutes,
				IsOpenWrt:         hooks.FW4Available,
				AdvertiseExitNode: new(exitActive),
			}, reqMode)
		}
		return nil
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	bin := tailscale.FindInstalledTailscaleBin()
	if bin == "" {
		return nil
	}
	bs := tailscale.QueryBackendStatus(ctx, bin, nil)
	if !bs.Running || !strings.EqualFold(bs.State, "Running") {
		return nil
	}
	isOW := isOpenWrtSystem()
	liveSubnets, exitActive := resolveLiveModeTargets(reqMode, subnetsCSV, bs.Mode)
	if err := tailscale.SyncLiveTailscaleMesh(ctx, tailscale.SyncLiveMeshOptions{
		BinPath: bin, SubnetsCSV: liveSubnets, AcceptRoutes: acceptRoutes,
		SNATSubnetRoutes: snatSubnetRoutes, IsOpenWrt: isOW, AdvertiseExitNode: &exitActive,
	}); err != nil {
		return err
	}
	var shieldCIDRs []string
	if def := s.defaultLANCIDR(); def != "" {
		shieldCIDRs = append(shieldCIDRs, def)
	}
	if liveSubnets != "" {
		shieldCIDRs = append(shieldCIDRs, liveSubnets)
	}
	return tailscale.SyncLANCoexistenceShield(ctx, tailscale.LANShieldOptions{
		BinPath: bin, LocalCIDRs: shieldCIDRs, LocalLANIP: lanIPv4(),
		AdvertiseLocalLAN: liveSubnets != "", IsOpenWrt: isOW, EnsureNetfilterOff: isOW,
	})
}

func (s *Server) applyMeshSubnetSNAT(ctx context.Context, enabled bool, subnetsCSV string) error {
	if hooks := s.opts.TailscaleP2PForTest; hooks != nil {
		if hooks.SNATSync != nil {
			return hooks.SNATSync(ctx, enabled, subnetsCSV)
		}
		return nil
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	return tailscale.SyncSubnetSNAT(ctx, tailscale.SubnetSNATOptions{
		Enabled:    enabled,
		SubnetsCSV: subnetsCSV,
		IsOpenWrt:  isOpenWrtSystem(),
	})
}

func (s *Server) applyMeshExitNodeNAT66(ctx context.Context, enabled bool) error {
	if hooks := s.opts.TailscaleP2PForTest; hooks != nil {
		if hooks.ExitNodeNAT66Sync != nil {
			return hooks.ExitNodeNAT66Sync(ctx, enabled)
		}
		return nil
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	return tailscale.SyncExitNodeNAT66(ctx, tailscale.ExitNodeNAT66Options{
		Enabled:   enabled,
		IsOpenWrt: isOpenWrtSystem(),
	})
}

func (s *Server) syncMeshDropbearSSHBestEffort(ctx context.Context) {
	if hooks := s.opts.TailscaleP2PForTest; hooks != nil {
		if hooks.DropbearSSHSync != nil {
			_ = hooks.DropbearSSHSync(ctx, true)
		}
		return
	}
	if runtime.GOOS != "linux" || !isOpenWrtSystem() {
		return
	}
	bin := tailscale.FindInstalledTailscaleBin()
	if bin == "" {
		return
	}
	bs := tailscale.QueryBackendStatus(ctx, bin, nil)
	if !bs.Running || !strings.EqualFold(bs.State, "Running") {
		return
	}
	_, _ = tailscale.SyncTailscaleDropbearSSH(ctx, tailscale.DropbearSSHOptions{
		Enabled:   true,
		IsOpenWrt: true,
	})
}

func normalizeMeshSubnetsAndPolicy(rawSubnets []string, peers []config.TailscaleP2PPeerConfig) (string, bool, error) {
	seen, out := make(map[string]struct{}, len(rawSubnets)), make([]string, 0, len(rawSubnets))
	for _, raw := range rawSubnets {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if p == "0.0.0.0/0" || p == "::/0" {
			return "", false, httpx.BadRequest("组网范围仅允许填写本地私网 CIDR（出口节点请直接选择「出口节点」或「全能网关」）")
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return "", false, httpx.BadRequest("通告子网格式无效 " + p + "（示例: 192.168.1.0/24）")
		}
		addr, bits := pfx.Addr(), pfx.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return "", false, httpx.BadRequest("通告子网格式无效 " + p + "（示例: 192.168.1.0/24）")
			}
			addr, bits = addr.Unmap(), bits-96
		}
		normPfx := netip.PrefixFrom(addr, bits).Masked()
		if !normPfx.IsValid() {
			return "", false, httpx.BadRequest("通告子网格式无效 " + p + "（示例: 192.168.1.0/24）")
		}
		if normPfx.Bits() == 0 {
			return "", false, httpx.BadRequest("组网范围仅允许填写本地私网 CIDR（出口节点请直接选择「出口节点」或「全能网关」）")
		}
		norm := normPfx.String()
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	shouldAcceptRoutes := len(peers) > 0 || slices.ContainsFunc(peers, func(p config.TailscaleP2PPeerConfig) bool {
		m, ok := config.NormalizeTailscaleAccessMode(p.AccessMode)
		return ok && (m == config.TailscaleAccessBidirectional || m == config.TailscaleAccessBidirectionalTimed)
	})
	return strings.Join(out, ","), shouldAcceptRoutes, nil
}

func (s *Server) collectVLANHints(ctx context.Context) []tailscale.VLANHint {
	if (s.opts.TailscaleP2PForTest != nil || runtime.GOOS != "linux") && s.opts.VLANServiceForTest == nil {
		return nil
	}
	ov, err := s.vlanService().Overview(ctx, "")
	if err != nil || ov == nil {
		return nil
	}
	hints := make([]tailscale.VLANHint, 0, len(ov.Segments))
	for _, seg := range ov.Segments {
		ssid := ""
		if seg.Wireless != nil && seg.Wireless.Enabled {
			ssid = strings.TrimSpace(seg.Wireless.SSID)
		}
		hints = append(hints, tailscale.VLANHint{
			ID: seg.ID, DisplayName: seg.DisplayName, CIDR: seg.CIDR, VLANID: seg.VLANID,
			SSID: ssid, IsPrimaryLAN: seg.IsPrimaryLAN, OnlineClients: seg.OnlineClients,
		})
	}
	return hints
}

func buildDeviceNicknamesMap(cfg *config.Config) map[string]string {
	if cfg == nil || len(cfg.HomeDomain.Devices) == 0 {
		return nil
	}
	out := make(map[string]string, len(cfg.HomeDomain.Devices))
	for _, d := range cfg.HomeDomain.Devices {
		if ip, name := strings.TrimSpace(d.IP), cmp.Or(strings.TrimSpace(d.DisplayName), strings.TrimSpace(d.Alias)); ip != "" && name != "" {
			out[ip] = name
		}
	}
	return out
}

func effectiveMeshAcceptRoutes(cfg *config.Config, liveAcceptRoutes, liveStatusRunning bool) bool {
	if cfg != nil && cfg.Tailscale.AcceptRoutes != nil {
		return *cfg.Tailscale.AcceptRoutes
	}
	if cfg != nil && len(cfg.Tailscale.P2PAssist.Peers) > 0 {
		return true
	}
	if liveStatusRunning {
		return liveAcceptRoutes
	}
	return false
}

func (s *Server) buildTailscaleMeshPayload(ctx context.Context, cfg *config.Config) map[string]any {
	if cfg == nil {
		cfg = &config.Config{}
	}
	tsStatus := s.tailscaleStatus(configPathFor(s))
	liveSubnets, _ := tsStatus["liveSubnets"].(string)
	tsRunning, _ := tsStatus["running"].(bool)
	tsStatusRunning := tsRunning
	tsAcceptRoutes, _ := tsStatus["acceptRoutes"].(bool)
	var routeOut, leaseText, neighText string
	if h := s.opts.TailscaleP2PForTest; h != nil {
		liveSubnets = cmp.Or(liveSubnets, strings.TrimSpace(h.LiveSubnets))
		routeOut, leaseText, neighText = h.RouteOutput, h.LeaseText, h.NeighText
	}
	roleMode := strings.ToLower(strings.TrimSpace(cfg.Tailscale.P2PAssist.RoleMode))
	gwMode := strings.ToLower(strings.TrimSpace(cfg.Gateway.Mode))
	localNets := tailscale.DiscoverLocalNetworks(ctx, tailscale.DiscoverOptions{
		PrimaryLANCIDR: s.defaultLANCIDR(), ConfiguredSubnets: cfg.Tailscale.Subnets, LiveAdvertisedSubnets: liveSubnets,
		ExplicitEmptySubnets: roleMode == "client" || roleMode == "exit", SelfLANIP: lanIPv4(),
		LocalRules: cfg.Tailscale.P2PAssist.LocalRules, DeviceNicknames: buildDeviceNicknamesMap(cfg),
		VLANHints: s.collectVLANHints(ctx), RouteOutput: routeOut, LeaseText: leaseText, NeighText: neighText,
	})
	p2pReport, netmapSnap := s.buildTailscaleP2PReportWithNetMap(ctx, cfg)
	var pfSnap *tailscale.PacketFilterSnapshot
	if netmapSnap != nil {
		pfSnap = netmapSnap.PacketFilter
	}
	tailscale.AnnotateLocalNetworksACL(localNets, pfSnap)
	if !tsRunning {
		tsRunning, _ = p2pReport["tailscaleRunning"].(bool)
	}
	allPeers, _ := p2pReport["peers"].([]tailscale.P2PPeerView)
	gatewayPeers, personalDevices := make([]tailscale.P2PPeerView, 0), make([]tailscale.P2PPeerView, 0)
	for _, p := range allPeers {
		if len(p.PrimaryRoutes) > 0 || p.Configured {
			gatewayPeers = append(gatewayPeers, p)
		} else {
			personalDevices = append(personalDevices, p)
		}
	}
	return map[string]any{
		"gatewayRole": cfg.Gateway.EffectiveMode(), "gatewayMode": gwMode, "roleMode": roleMode,
		"snatSubnetRoutes":           cfg.Tailscale.EffectiveSNATSubnetRoutes(cfg.Gateway.Mode),
		"snatSubnetRoutesConfigured": cfg.Tailscale.SNATSubnetRoutes,
		"recommendedSnat":            strings.EqualFold(gwMode, "side"),
		"acceptRoutes":               effectiveMeshAcceptRoutes(cfg, tsAcceptRoutes, tsStatusRunning),
		"acceptRoutesConfigured":     cfg.Tailscale.AcceptRoutes,
		"webPasswordConfigured":      s.currentPassword() != "",
		"lanShieldActive":            tsRunning && (runtime.GOOS == "linux" || s.opts.TailscaleP2PForTest != nil),
		"tailscaleStatus":            tsStatus, "config": tailscaleConfigResponse(cfg), "localNetworks": localNets,
		"cloudAcl": tailscale.SummarizeCloudACL(localNets, pfSnap), "p2p": p2pReport,
		"gatewayPeers": gatewayPeers, "personalDevices": personalDevices,
	}
}

func (s *Server) handleTailscaleP2PGet(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rep, _ := s.buildTailscaleP2PReportWithNetMap(ctx, s.readConfigOrEmpty())
	return rep, nil
}

func (s *Server) handleTailscaleP2PPut(r *http.Request, req config.TailscaleP2PAssistConfig) (any, error) {
	normalized, err := tailscale.NormalizeAndValidateP2PAssistConfig(req)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	var prevP2P config.TailscaleP2PAssistConfig
	var appliedLive bool
	var applyMode string
	cfg, txErr := s.updateConfigTx(configTxOptions{
		LiveApply: func(*config.Config) error {
			shouldApplyFW := (runtime.GOOS == "linux" && s.fw4Available()) || s.opts.TailscaleP2PForTest != nil
			if !shouldApplyFW && !(runtime.GOOS == "linux" && !normalized.EffectiveSandboxUjail() && s.ujailHasMarker()) {
				return nil
			}
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			if shouldApplyFW {
				snap, applyErr := s.tailscaleP2PController().Reconcile(ctx, normalized)
				if applyErr != nil {
					return httpx.Internal("应用防火墙防线规则失败（已自动回滚配置）: " + applyErr.Error())
				}
				appliedLive, applyMode = true, snap.ApplyMode
			}
			prevUjail, nextUjail := prevP2P.EffectiveSandboxUjail(), normalized.EffectiveSandboxUjail()
			if s.shouldSyncTailscaleUjail(prevUjail, nextUjail) {
				if uErr := s.applyTailscaleUjailSandbox(ctx, nextUjail); uErr != nil {
					if shouldApplyFW {
						_, _ = s.tailscaleP2PController().Reconcile(ctx, prevP2P)
					}
					return httpx.Internal("切换 ujail 沙盒失败（已自动回滚）: " + uErr.Error())
				}
			}
			return nil
		},
	}, func(cfg *config.Config) error {
		prevP2P, cfg.Tailscale.P2PAssist = cfg.Tailscale.P2PAssist, normalized
		return nil
	})
	if txErr != nil {
		return nil, txErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	resp, _ := s.buildTailscaleP2PReportWithNetMap(ctx, cfg)
	if applyMode != "" {
		if rt, ok := resp["runtime"].(tailscale.P2PRuntimeSnapshot); ok {
			rt.ApplyMode = applyMode
			resp["runtime"] = rt
		}
	}
	resp["ok"], resp["appliedLive"], resp["applyMode"] = true, appliedLive, applyMode
	resp["message"] = "已关闭 Tailscale P2P 防线并清理相关规则"
	if normalized.Enabled {
		resp["message"] = "已保存并实时生效 Tailscale P2P 零常驻暴露防线"
	}
	return resp, nil
}

func (s *Server) handleTailscaleP2PPokePost(r *http.Request, body struct{ ID, Name string }) (any, error) {
	target := cmp.Or(strings.TrimSpace(body.ID), strings.TrimSpace(body.Name))
	if target == "" {
		return nil, httpx.BadRequest("请指定要测试瞬时打洞的目标节点 ID 或名称")
	}
	cfg, err := s.loadConfigSnapshot()
	if err != nil || cfg == nil {
		return nil, httpx.Internal("读取配置失败")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := s.tailscaleP2PController().PokePeer(ctx, cfg.Tailscale.P2PAssist, target)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	rep, _ := s.buildTailscaleP2PReportWithNetMap(ctx, cfg)
	return map[string]any{
		"ok": true, "direct": res.Direct, "curAddr": res.CurAddr, "relay": res.Relay,
		"latencyMs": res.LatencyMs, "pinholeMs": res.PinholeMs, "candidateCount": res.CandidateCount,
		"message": res.Message, "report": rep,
	}, nil
}

func (s *Server) upgradePaths() tailscale.UpgradePaths {
	if s.opts.TailscaleUpgradeForTest != nil {
		return s.opts.TailscaleUpgradeForTest.Paths
	}
	return tailscale.UpgradePaths{}
}

func (s *Server) readTailscaleUpgradeState() (*tailscale.UpgradeState, error) {
	if s.opts.TailscaleUpgradeForTest != nil && s.opts.TailscaleUpgradeForTest.ReadState != nil {
		return s.opts.TailscaleUpgradeForTest.ReadState()
	}
	return tailscale.ReadUpgradeState(s.upgradePaths())
}

func (s *Server) handleTailscaleUpgradePreflightGet(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	var pre *tailscale.UpgradePreflight
	var err error
	if s.opts.TailscaleUpgradeForTest != nil && s.opts.TailscaleUpgradeForTest.Preflight != nil {
		pre, err = s.opts.TailscaleUpgradeForTest.Preflight(ctx)
	} else {
		mirror := ""
		var tsCfg config.TailscaleConfig
		if cfg, loadErr := s.loadConfigSnapshot(); loadErr == nil && cfg != nil {
			mirror, tsCfg = cfg.GitHub.MirrorURL, cfg.Tailscale
		}
		pre, err = tailscale.New(mirror, &tsCfg).PreflightUpgrade(ctx, tailscale.UpgradeOptions{Paths: s.upgradePaths()})
	}
	if err != nil {
		return nil, httpx.Internal("执行 Tailscale 升级前体检失败: " + err.Error())
	}
	if pre == nil {
		return nil, httpx.Internal("Tailscale 升级体检返回空结果")
	}
	pre.ViaTailscale = tailscale.IsTailscaleRequest(r)
	if pre.ActiveSwap == nil {
		if st, readErr := s.readTailscaleUpgradeState(); readErr == nil && st != nil {
			pre.ActiveSwap = st
		}
	}
	return pre, nil
}

func (s *Server) handleTailscaleUpgradeStatusGet(_ *http.Request) (any, error) {
	st, err := s.readTailscaleUpgradeState()
	if err != nil {
		return nil, httpx.Internal("读取 Tailscale 升级状态失败: " + err.Error())
	}
	if st == nil {
		st = &tailscale.UpgradeState{Phase: tailscale.UpgradePhaseIdle}
	}
	tsStatus := s.tailscaleStatus(configPathFor(s))
	if s.opts.TailscaleUpgradeForTest != nil && s.opts.TailscaleUpgradeForTest.StatusFn != nil {
		tsStatus = s.opts.TailscaleUpgradeForTest.StatusFn(configPathFor(s))
	}
	return map[string]any{"state": st, "tailscale": tsStatus}, nil
}
