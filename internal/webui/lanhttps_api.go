// 文件职责：提供客户端 WebUI 纯内网 HTTPS 反向代理控制面、路由删改恢复、Cloudflare 域名探测、DNS 自动联动、脱敏密钥保留事务、证书续签、CA/Apple 描述文件下载及生命周期托管。
package webui

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/config"
	"singctl/internal/homedomain"
	"singctl/internal/lanhttps"
	"singctl/internal/logger"
)

type lanHTTPSConfigPutRequest struct {
	Enabled        bool                   `json:"enabled"`
	ListenPort     int                    `json:"listenPort"`
	CertMode       string                 `json:"certMode"`
	Domain         string                 `json:"domain"`
	CFDNSKey       string                 `json:"cfDnsKey"`
	ClearCFDNSKey  bool                   `json:"clearCfDnsKey"`
	AutoHomeDomain *bool                  `json:"autoHomeDomain"`
	Routes         []config.LANHTTPSRoute `json:"routes"`
	ExcludedHosts  []string               `json:"excludedHosts"`
}

type lanHTTPSRestoreRequest struct {
	Host string `json:"host"`
}

type lanHTTPSCFZonesRequest struct {
	CFDNSKey string  `json:"cfDnsKey"`
	Prefix   *string `json:"prefix"`
	UseApex  bool    `json:"useApex"`
}

type lanHTTPSCFZoneView struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Status             string `json:"status"`
	SuggestedSubdomain string `json:"suggestedSubdomain"`
}

func resolveLocalWebUIUpstream(listen string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil || port == "" || port == "0" {
		return "http://127.0.0.1:8090"
	}
	return fmt.Sprintf("http://127.0.0.1:%s", port)
}

func (s *Server) lanHTTPSService() *lanhttps.Service {
	if s != nil && s.opts.LANHTTPSServiceForTest != nil {
		return s.opts.LANHTTPSServiceForTest
	}
	s.lanHTTPSMu.Lock()
	defer s.lanHTTPSMu.Unlock()
	if s.lanHTTPSSvc == nil {
		s.lanHTTPSSvc = lanhttps.NewService(lanhttps.Deps{
			WebUIUpstream: resolveLocalWebUIUpstream(s.opts.Listen),
		})
	}
	return s.lanHTTPSSvc
}

func (s *Server) lanHTTPSUpstreamAndLANIP() (upstream, lanIP string) {
	svc := s.lanHTTPSService()
	return svc.WebUIUpstream(), svc.LANIP()
}

func (s *Server) lanHTTPSQuickSummary() lanhttps.QuickSummary {
	return s.lanHTTPSService().QuickStatus(s.readConfigOrEmpty().LANHTTPS)
}

func (s *Server) setLANHTTPSDNSWarns(warns []string) {
	s.lanHTTPSMu.Lock()
	s.lanHTTPSDNSWarns = slices.Clone(warns)
	s.lanHTTPSMu.Unlock()
}

func (s *Server) getLANHTTPSDNSWarns() []string {
	s.lanHTTPSMu.Lock()
	defer s.lanHTTPSMu.Unlock()
	return slices.Clone(s.lanHTTPSDNSWarns)
}

func (s *Server) enrichLANHTTPSStatus(cfg *config.Config, st lanhttps.StatusReport, syncRes *homedomain.SyncResult) lanhttps.StatusReport {
	var warns []string
	if syncRes != nil {
		warns = append(warns, syncRes.Warnings...)
	} else {
		warns = append(warns, s.getLANHTTPSDNSWarns()...)
	}
	eng := s.activeLocalDNSEngine(cfg)
	if eng != nil && eng.IsInstalled() {
		st.DNSEngine = eng.Meta().Name
	} else {
		st.DNSEngine = ""
	}
	upstream, lanIP := s.lanHTTPSUpstreamAndLANIP()
	if st.LANIP == "" {
		st.LANIP = lanIP
	}
	if cfg != nil && cfg.LANHTTPS.Enabled {
		if st.LANIP == "" {
			st.DNSSynced = false
			warns = append(warns, "未检测到主局域网 IPv4 地址，无法自动生成局域网 DNS 解析记录")
		} else {
			rewritesSynced := lanhttps.AreManagedDNSRewritesSynced(cfg, upstream, st.LANIP)
			if st.DNSEngine == "" {
				st.DNSSynced = false
				warns = append(warns, "未检测到已安装的 AdGuard Home 或 SmartDNS 本地 DNS 引擎，局域网设备可能无法自动解析自定义域名")
			} else {
				if !rewritesSynced {
					warns = append(warns, "部分内网 HTTPS 域名尚未写入本地 DNS 重写表，请点击保存以触发同步")
				}
				st.DNSSynced = rewritesSynced && len(warns) == 0
			}
		}
	} else {
		st.DNSSynced = false
	}
	if len(warns) > 0 {
		st.DNSWarnings = warns
	} else {
		st.DNSWarnings = nil
	}
	return st
}

func (s *Server) applyLANHTTPSMutationTx(ctx context.Context, mutate func(cfg *config.Config) error) (lanhttps.ApplyResult, error) {
	svc := s.lanHTTPSService()
	s.lanHTTPSApplyMu.Lock()
	defer s.lanHTTPSApplyMu.Unlock()

	var (
		prevManaged []config.DNSRewriteRule
		prevSuffix  string
		prevExtra   []string
		applyRes    lanhttps.ApplyResult
	)
	updatedCfg, err := s.updateConfigTx(configTxOptions{
		SaveErrPrefix: "保存内网 HTTPS 配置失败: ",
		LiveApply: func(cfg *config.Config) error {
			applyCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
			defer cancel()
			res, aErr := svc.Apply(applyCtx, cfg)
			if aErr != nil {
				logger.Warn("[LAN-HTTPS] 配置应用失败（已自动回滚）: %v", aErr)
				return aErr
			}
			syncRes := s.syncHomeDomainAll(applyCtx, cfg, prevManaged, prevSuffix, prevExtra)
			if saveErr := s.saveConfig(cfg); saveErr != nil {
				syncRes.Warnings = append(syncRes.Warnings, "回写 DNS 重写配置失败: "+saveErr.Error())
			}
			s.setLANHTTPSDNSWarns(syncRes.Warnings)
			res.Status = s.enrichLANHTTPSStatus(cfg, res.Status, &syncRes)
			applyRes = res
			return nil
		},
	}, func(cfg *config.Config) error {
		prevManaged, prevSuffix, prevExtra = s.captureManagedDNSState(cfg)
		return mutate(cfg)
	})
	if err != nil {
		return lanhttps.ApplyResult{}, err
	}
	if updatedCfg != nil {
		s.invalidateStatusCache()
	}
	return applyRes, nil
}

func (s *Server) handleLANHTTPSStatusGet(_ *http.Request) (any, error) {
	cfg := s.readConfigOrEmpty()
	st := s.lanHTTPSService().Status(cfg)
	return s.enrichLANHTTPSStatus(cfg, st, nil), nil
}

func (s *Server) handleLANHTTPSConfigPut(r *http.Request, req lanHTTPSConfigPutRequest) (any, error) {
	applyRes, err := s.applyLANHTTPSMutationTx(r.Context(), func(cfg *config.Config) error {
		quickToggleOff := !req.Enabled && req.ListenPort == 0 && strings.TrimSpace(req.CertMode) == "" &&
			strings.TrimSpace(req.Domain) == "" && strings.TrimSpace(req.CFDNSKey) == "" && !req.ClearCFDNSKey &&
			req.AutoHomeDomain == nil && req.Routes == nil && req.ExcludedHosts == nil
		if quickToggleOff {
			next := cfg.LANHTTPS.Clone()
			next.Enabled = false
			if next.IsEmpty() {
				cfg.LANHTTPS = config.LANHTTPSConfig{}
			} else {
				cfg.LANHTTPS = next
			}
			return nil
		}

		next := config.LANHTTPSConfig{
			Enabled:        req.Enabled,
			ListenPort:     req.ListenPort,
			CertMode:       strings.TrimSpace(req.CertMode),
			Domain:         strings.TrimSpace(req.Domain),
			CFDNSKey:       strings.TrimSpace(req.CFDNSKey),
			AutoHomeDomain: req.AutoHomeDomain,
			Routes:         req.Routes,
		}
		// Preserve saved Cloudflare Token when caller omits cfDnsKey unless explicitly cleared.
		if next.CFDNSKey == "" && !req.ClearCFDNSKey {
			next.CFDNSKey = strings.TrimSpace(cfg.LANHTTPS.CFDNSKey)
		}
		// Preserve ExcludedHosts when caller omits the field; normalize when explicitly provided.
		if req.ExcludedHosts != nil {
			next.ExcludedHosts = config.NormalizeExcludedHosts(req.ExcludedHosts)
		} else {
			next.ExcludedHosts = config.NormalizeExcludedHosts(cfg.LANHTTPS.ExcludedHosts)
		}
		if req.Enabled {
			if err := lanhttps.ValidateConfig(next, resolveLocalWebUIUpstream(s.opts.Listen)); err != nil {
				return httpx.BadRequest("内网 HTTPS 配置校验失败: " + err.Error())
			}
		}
		if next.IsEmpty() {
			cfg.LANHTTPS = config.LANHTTPSConfig{}
			return nil
		}
		cfg.LANHTTPS = next.Clone()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":      true,
		"message": applyRes.Message,
		"status":  applyRes.Status,
	}, nil
}

func (s *Server) handleLANHTTPSRouteDelete(r *http.Request) (any, error) {
	rawHost := r.PathValue("host")
	host, err := lanhttps.ValidateRouteHost(rawHost)
	if err != nil || strings.HasPrefix(host, "*.") {
		return nil, httpx.BadRequest("待删除的代理域名格式不合法: " + strings.TrimSpace(rawHost))
	}

	var removedCustom bool
	applyRes, err := s.applyLANHTTPSMutationTx(r.Context(), func(cfg *config.Config) error {
		filtered := make([]config.LANHTTPSRoute, 0, len(cfg.LANHTTPS.Routes))
		for _, rt := range cfg.LANHTTPS.Routes {
			normHost, vErr := lanhttps.ValidateRouteHost(rt.Host)
			if (vErr == nil && normHost == host) || strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(rt.Host), "."), host) {
				removedCustom = true
				continue
			}
			filtered = append(filtered, rt)
		}
		if removedCustom {
			cfg.LANHTTPS.Routes = filtered
			return nil
		}
		cfg.LANHTTPS.ExcludedHosts = config.NormalizeExcludedHosts(append(slices.Clone(cfg.LANHTTPS.ExcludedHosts), host))
		return nil
	})
	if err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("已隐藏内置反代入口 %s 并同步更新 DNS 解析", host)
	if removedCustom {
		msg = fmt.Sprintf("已删除自定义反代入口 %s 并同步更新 DNS 解析", host)
	}
	return map[string]any{
		"ok":      true,
		"message": msg,
		"status":  applyRes.Status,
	}, nil
}

func (s *Server) handleLANHTTPSRestoreAutoPost(r *http.Request, req lanHTTPSRestoreRequest) (any, error) {
	target := strings.TrimSpace(req.Host)
	var normTarget string
	if target != "" {
		var err error
		normTarget, err = lanhttps.ValidateRouteHost(target)
		if err != nil {
			return nil, httpx.BadRequest("待恢复的域名格式不合法: " + target)
		}
	}

	applyRes, err := s.applyLANHTTPSMutationTx(r.Context(), func(cfg *config.Config) error {
		if normTarget == "" {
			cfg.LANHTTPS.ExcludedHosts = nil
			return nil
		}
		remaining := slices.DeleteFunc(config.NormalizeExcludedHosts(cfg.LANHTTPS.ExcludedHosts), func(h string) bool {
			return h == normTarget
		})
		cfg.LANHTTPS.ExcludedHosts = config.NormalizeExcludedHosts(remaining)
		return nil
	})
	if err != nil {
		return nil, err
	}
	msg := "已恢复全部已隐藏的内置反代入口并同步 DNS 解析"
	if normTarget != "" {
		msg = fmt.Sprintf("已恢复内置反代入口 %s 并同步 DNS 解析", normTarget)
	}
	return map[string]any{
		"ok":      true,
		"message": msg,
		"status":  applyRes.Status,
	}, nil
}

func sanitizeCFSubdomainPrefix(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		return "home"
	}
	return out
}

func (s *Server) handleLANHTTPSCFZonesPost(r *http.Request, req lanHTTPSCFZonesRequest) (any, error) {
	tok := strings.TrimSpace(req.CFDNSKey)
	if tok == "" {
		tok = strings.TrimSpace(s.readConfigOrEmpty().LANHTTPS.CFDNSKey)
	}
	if tok == "" {
		return nil, httpx.BadRequest("请先填写 Cloudflare DNS API Token（或先保存 Token 后再探测）")
	}
	useApex := req.UseApex || (req.Prefix != nil && strings.TrimSpace(*req.Prefix) == "")
	prefix := ""
	if !useApex {
		rawPrefix := ""
		if req.Prefix != nil {
			rawPrefix = *req.Prefix
		}
		prefix = sanitizeCFSubdomainPrefix(rawPrefix)
	}
	qCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	zones, err := s.lanHTTPSService().ListCFZones(qCtx, tok)
	if err != nil {
		safeMsg := strings.ReplaceAll(err.Error(), tok, "***")
		return nil, httpx.BadRequest("探测 Cloudflare 域名失败: " + safeMsg)
	}
	views := make([]lanHTTPSCFZoneView, 0, len(zones))
	for _, z := range zones {
		suggested := z.Name
		if prefix != "" {
			suggested = prefix + "." + z.Name
		}
		views = append(views, lanHTTPSCFZoneView{
			ID:                 z.ID,
			Name:               z.Name,
			Status:             z.Status,
			SuggestedSubdomain: suggested,
		})
	}
	return map[string]any{
		"ok":    true,
		"zones": views,
	}, nil
}

func (s *Server) handleLANHTTPSRenewPost(r *http.Request, _ struct{}) (any, error) {
	cfg := s.readConfigOrEmpty()
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	st, err := s.lanHTTPSService().RenewCert(ctx, cfg)
	if err != nil {
		logger.Warn("[LAN-HTTPS] 证书续签失败: %v", err)
		return nil, httpx.BadRequest("内网 HTTPS 证书续签失败: " + err.Error())
	}
	s.invalidateStatusCache()
	return map[string]any{"ok": true, "status": s.enrichLANHTTPSStatus(cfg, st, nil)}, nil
}

func (s *Server) handleLANHTTPSCACertGet(w http.ResponseWriter, _ *http.Request) {
	pemBytes, err := s.lanHTTPSService().ExportCACert()
	if err != nil {
		httpx.WriteJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="singctl-lan-ca.crt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

func (s *Server) handleLANHTTPSAppleProfileGet(w http.ResponseWriter, _ *http.Request) {
	mcBytes, err := s.lanHTTPSService().ExportAppleProfile()
	if err != nil {
		httpx.WriteJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="singctl-lan-ca.mobileconfig"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(mcBytes)
}

func (s *Server) startLANHTTPSBootLifecycle(bgCtx context.Context) (cancelBoot context.CancelFunc, done chan struct{}) {
	cfg := s.readConfigOrEmpty()
	if cfg == nil || !cfg.LANHTTPS.Enabled {
		return nil, nil
	}
	bootCtx, cancel := context.WithCancel(bgCtx)
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		defer cancel()
		tCtx, tCancel := context.WithTimeout(bootCtx, 30*time.Second)
		defer tCancel()
		if _, err := s.lanHTTPSService().Apply(tCtx, cfg); err != nil {
			logger.Warn("[LAN-HTTPS] 开机自动启动纯内网 HTTPS 反代失败: %v", err)
			return
		}
		upstream, lanIP := s.lanHTTPSUpstreamAndLANIP()
		if lanIP != "" && !lanhttps.AreManagedDNSRewritesSynced(cfg, upstream, lanIP) {
			s.cfgMu.Lock()
			cur := s.loadMutableConfig()
			if cur.LANHTTPS.Enabled {
				prevManaged, prevSuffix, prevExtra := s.captureManagedDNSState(cur)
				syncRes := s.syncHomeDomainAll(tCtx, cur, prevManaged, prevSuffix, prevExtra)
				s.setLANHTTPSDNSWarns(syncRes.Warnings)
				if err := s.saveConfig(cur); err != nil {
					logger.Warn("[LAN-HTTPS] 开机同步本地 DNS 重写保存配置失败: %v", err)
				}
			}
			s.cfgMu.Unlock()
		}
	}()
	return cancel, ch
}

func (s *Server) closeLANHTTPS(cancelBoot context.CancelFunc, done chan struct{}, wg *sync.WaitGroup) {
	if cancelBoot != nil {
		cancelBoot()
	}
	if done != nil {
		<-done
	}
	if wg != nil {
		wg.Wait()
	}
	if svc := s.lanHTTPSService(); svc != nil {
		_ = svc.Close()
	}
}
