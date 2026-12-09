// 文件职责：提供纯内网 HTTPS 服务的证书签发/热加载、私网监听生命周期、ACME 自动续期与 CA/Apple 描述文件导出编排。
package lanhttps

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"singctl/internal/common/acmedns"
	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/logger"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultStateDir = "/etc/singctl/lan-https"

type Deps struct {
	StateDir        string
	WebUIUpstream   string
	BindAddrsFn     func() []string
	LANIPFunc       func() string
	ACMEObtainFunc  func(ctx context.Context, token, email string, domains []string) (certPEM, keyPEM []byte, err error)
	ListCFZonesFunc func(ctx context.Context, token string) ([]acmedns.CFZoneInfo, error)
	ListenPortZero  bool
	ProbeLivePort   bool
}

type QuickSummary struct {
	Supported  bool   `json:"supported"`
	Enabled    bool   `json:"enabled"`
	Running    bool   `json:"running"`
	ListenPort int    `json:"listenPort"`
	CertMode   string `json:"certMode,omitempty"`
}

type StatusReport struct {
	Supported       bool                  `json:"supported"`
	Enabled         bool                  `json:"enabled"`
	Running         bool                  `json:"running"`
	ListenPort      int                   `json:"listenPort"`
	CertMode        string                `json:"certMode"`
	ListenAddrs     []string              `json:"listenAddrs,omitempty"`
	EffectiveRoutes []EffectiveRoute      `json:"effectiveRoutes,omitempty"`
	ExcludedHosts   []string              `json:"excludedHosts,omitempty"`
	LANIP           string                `json:"lanIp,omitempty"`
	DNSSynced       bool                  `json:"dnsSynced"`
	DNSEngine       string                `json:"dnsEngine,omitempty"`
	DNSWarnings     []string              `json:"dnsWarnings,omitempty"`
	Cert            *acmedns.CertSummary  `json:"cert,omitempty"`
	HasLocalCA      bool                  `json:"hasLocalCa"`
	HasCFDNSKey     bool                  `json:"hasCfDnsKey"`
	Config          config.LANHTTPSConfig `json:"config"`
	Warnings        []string              `json:"warnings,omitempty"`
}

type ApplyResult struct {
	OK      bool         `json:"ok"`
	Message string       `json:"message"`
	Status  StatusReport `json:"status"`
}

type Service struct {
	deps       Deps
	mu         sync.Mutex
	activeLS   *listenerSet
	certPtr    atomic.Pointer[tls.Certificate]
	tablePtr   atomic.Pointer[runtimeProxyTable]
	renewStop  context.CancelFunc
	renewDone  chan struct{}
	lastErr    string
	lastConfig config.LANHTTPSConfig
}

func NewService(deps Deps) *Service { return &Service{deps: deps} }

func (s *Service) stateDir() string {
	if s != nil && strings.TrimSpace(s.deps.StateDir) != "" {
		return strings.TrimSpace(s.deps.StateDir)
	}
	return defaultStateDir
}

func (s *Service) localCADir() string { return filepath.Join(s.stateDir(), "local-ca") }
func (s *Service) acmeDir() string    { return filepath.Join(s.stateDir(), "acme-cf") }

func (s *Service) webUIUpstream() string {
	if s != nil && strings.TrimSpace(s.deps.WebUIUpstream) != "" {
		return strings.TrimSpace(s.deps.WebUIUpstream)
	}
	return "http://127.0.0.1:8090"
}

func (s *Service) bindAddrs() []string {
	if s != nil && s.deps.BindAddrsFn != nil {
		return s.deps.BindAddrsFn()
	}
	return SystemPrivateBindAddrs()
}

func (s *Service) lanIP() string {
	if s != nil && s.deps.LANIPFunc != nil {
		return strings.TrimSpace(s.deps.LANIPFunc())
	}
	return strings.TrimSpace(netx.GetPrimaryLANIPv4())
}

func (s *Service) LANIP() string         { return s.lanIP() }
func (s *Service) WebUIUpstream() string { return s.webUIUpstream() }

func (s *Service) ListCFZones(ctx context.Context, token string) ([]acmedns.CFZoneInfo, error) {
	ctx = cmp.Or(ctx, context.Background())
	tok := strings.TrimSpace(token)
	if tok == "" {
		return nil, errors.New("Cloudflare DNS API Token 不能为空")
	}
	if strings.ContainsAny(tok, "\r\n \t") {
		return nil, errors.New("Cloudflare DNS API Token 包含非法空白或控制字符")
	}
	if s != nil && s.deps.ListCFZonesFunc != nil {
		return s.deps.ListCFZonesFunc(ctx, tok)
	}
	return acmedns.NewCloudflareDNS01Client(tok, acmedns.CFOptions{}).ListZones(ctx)
}

func (s *Service) QuickStatus(cfg config.LANHTTPSConfig) QuickSummary {
	s.mu.Lock()
	running := s.activeLS != nil
	s.mu.Unlock()
	return QuickSummary{
		Supported:  true,
		Enabled:    cfg.Enabled,
		Running:    running,
		ListenPort: cfg.EffectiveListenPort(),
		CertMode:   cfg.EffectiveCertMode(),
	}
}

func (s *Service) Status(cfg *config.Config) StatusReport {
	var lc config.LANHTTPSConfig
	if cfg != nil {
		lc = cfg.LANHTTPS
	}
	routes := ResolveEffectiveRoutes(cfg, s.webUIUpstream(), s.lanIP(), true)
	s.mu.Lock()
	running := s.activeLS != nil
	var listenAddrs []string
	if s.activeLS != nil {
		listenAddrs = slices.Clone(s.activeLS.addrs)
	}
	lastErr := s.lastErr
	s.mu.Unlock()

	if !running && lc.Enabled && s.deps.ProbeLivePort {
		port := lc.EffectiveListenPort()
		if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond); err == nil {
			_ = conn.Close()
			running = true
			for _, ip := range s.bindAddrs() {
				listenAddrs = append(listenAddrs, net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
			}
		}
	}

	return s.buildStatusReport(cfg, running, listenAddrs, routes, lastErr)
}

func (s *Service) buildStatusReport(cfg *config.Config, running bool, listenAddrs []string, routes []EffectiveRoute, lastErr string) StatusReport {
	var lc config.LANHTTPSConfig
	if cfg != nil {
		lc = cfg.LANHTTPS
	}
	var certSum *acmedns.CertSummary
	certPath := filepath.Join(s.localCADir(), "leaf.crt")
	if lc.EffectiveCertMode() == config.LANHTTPSCertModeACMECF {
		certPath = filepath.Join(s.acmeDir(), "leaf.crt")
	}
	if sum, err := acmedns.InspectCertFile(certPath); err == nil {
		certSum = &sum
	}
	_, caErr := os.Stat(filepath.Join(s.localCADir(), "ca.crt"))

	hasCFKey := strings.TrimSpace(lc.CFDNSKey) != ""
	maskedCfg := lc.Clone()
	maskedCfg.CFDNSKey = ""
	excluded := config.NormalizeExcludedHosts(lc.ExcludedHosts)
	maskedCfg.ExcludedHosts = excluded
	lanIP := s.lanIP()
	dnsSynced := lc.Enabled && AreManagedDNSRewritesSynced(cfg, s.webUIUpstream(), lanIP)

	var warnings []string
	if lastErr != "" {
		warnings = append(warnings, lastErr)
	}
	return StatusReport{
		Supported:       true,
		Enabled:         lc.Enabled,
		Running:         running,
		ListenPort:      lc.EffectiveListenPort(),
		CertMode:        lc.EffectiveCertMode(),
		ListenAddrs:     listenAddrs,
		EffectiveRoutes: routes,
		ExcludedHosts:   excluded,
		LANIP:           lanIP,
		DNSSynced:       dnsSynced,
		Cert:            certSum,
		HasLocalCA:      caErr == nil,
		HasCFDNSKey:     hasCFKey,
		Config:          maskedCfg,
		Warnings:        warnings,
	}
}

func (s *Service) serveHTTP(w http.ResponseWriter, r *http.Request) {
	tbl := s.tablePtr.Load()
	if tbl == nil {
		http.Error(w, "LAN HTTPS table not initialized", http.StatusServiceUnavailable)
		return
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if handler, ok := tbl.byHost[host]; ok {
		handler.ServeHTTP(w, r)
		return
	}
	if _, skipped := tbl.excluded[host]; skipped {
		http.Error(w, "LAN HTTPS host disabled: "+host, http.StatusNotFound)
		return
	}
	if tbl.defaultH != nil {
		tbl.defaultH.ServeHTTP(w, r)
		return
	}
	http.Error(w, "unknown LAN HTTPS host "+host, http.StatusNotFound)
}

func (s *Service) setLastErr(msg string) {
	s.mu.Lock()
	s.lastErr = msg
	s.mu.Unlock()
}

func (s *Service) Apply(ctx context.Context, cfg *config.Config) (ApplyResult, error) {
	ctx = cmp.Or(ctx, context.Background())
	if cfg == nil {
		cfg = &config.Config{}
	}
	if !cfg.LANHTTPS.Enabled {
		return s.Disable(cfg)
	}
	if err := ValidateConfig(cfg.LANHTTPS, s.webUIUpstream()); err != nil {
		s.setLastErr(err.Error())
		logger.Warn("[LAN-HTTPS] 配置校验失败: %v", err)
		return ApplyResult{}, err
	}

	bindAddrs := s.bindAddrs()
	routes := ResolveEffectiveRoutes(cfg, s.webUIUpstream(), s.lanIP(), true)
	if err := s.ensureAndLoadCert(ctx, cfg, routes, bindAddrs, false); err != nil {
		s.setLastErr(err.Error())
		logger.Warn("[LAN-HTTPS] 签发或加载证书失败: %v", err)
		return ApplyResult{}, err
	}
	s.tablePtr.Store(compileProxyTable(routes, cfg.LANHTTPS.ExcludedHosts, s.webUIUpstream()))

	s.mu.Lock()
	defer s.mu.Unlock()
	desiredPort := cfg.LANHTTPS.EffectiveListenPort()
	if s.activeLS != nil && s.activeLS.port != desiredPort {
		s.activeLS.closeAll()
		s.activeLS = nil
	}
	if s.activeLS == nil {
		ls, err := startPrivateTLSListeners(desiredPort, bindAddrs, http.HandlerFunc(s.serveHTTP), &s.certPtr, s.deps.ListenPortZero)
		if err != nil {
			s.lastErr = err.Error()
			logger.Warn("[LAN-HTTPS] 启动私网 TLS 监听失败: %v", err)
			return ApplyResult{}, err
		}
		s.activeLS = ls
	}
	s.lastErr = ""
	s.lastConfig = cfg.LANHTTPS.Clone()
	s.restartRenewalLoopLocked(cfg.Clone())

	st := s.statusLocked(cfg, routes)
	return ApplyResult{
		OK:      true,
		Message: fmt.Sprintf("纯内网 HTTPS 代理已启用（%s 模式，监听私网端口 %d）", cfg.LANHTTPS.EffectiveCertMode(), desiredPort),
		Status:  st,
	}, nil
}

func (s *Service) statusLocked(cfg *config.Config, routes []EffectiveRoute) StatusReport {
	var addrs []string
	if s.activeLS != nil {
		addrs = slices.Clone(s.activeLS.addrs)
	}
	return s.buildStatusReport(cfg, s.activeLS != nil, addrs, routes, s.lastErr)
}

func (s *Service) Disable(cfg *config.Config) (ApplyResult, error) {
	s.stopRenewalLoop()
	s.mu.Lock()
	ls := s.activeLS
	s.activeLS = nil
	s.lastErr = ""
	s.mu.Unlock()
	if ls != nil {
		ls.closeAll()
	}
	return ApplyResult{
		OK:      true,
		Message: "已关闭纯内网 HTTPS 反向代理并释放私网监听端口",
		Status:  s.Status(cfg),
	}, nil
}

func (s *Service) RenewCert(ctx context.Context, cfg *config.Config) (StatusReport, error) {
	ctx = cmp.Or(ctx, context.Background())
	if cfg == nil || !cfg.LANHTTPS.Enabled {
		return s.Status(cfg), errors.New("请先启用纯内网 HTTPS 服务再续签证书")
	}
	bindAddrs := s.bindAddrs()
	routes := ResolveEffectiveRoutes(cfg, s.webUIUpstream(), s.lanIP(), true)
	if err := s.ensureAndLoadCert(ctx, cfg, routes, bindAddrs, true); err != nil {
		s.setLastErr(err.Error())
		logger.Warn("[LAN-HTTPS] 续签内网 HTTPS 证书失败: %v", err)
		return s.Status(cfg), err
	}
	s.setLastErr("")
	return s.Status(cfg), nil
}

func (s *Service) EnsureCerts(ctx context.Context, cfg *config.Config) error {
	ctx = cmp.Or(ctx, context.Background())
	if cfg == nil || !cfg.LANHTTPS.Enabled {
		return nil
	}
	if err := ValidateConfig(cfg.LANHTTPS, s.webUIUpstream()); err != nil {
		return err
	}
	bindAddrs := s.bindAddrs()
	routes := ResolveEffectiveRoutes(cfg, s.webUIUpstream(), s.lanIP(), true)
	return s.ensureAndLoadCert(ctx, cfg, routes, bindAddrs, false)
}

func (s *Service) ensureAndLoadCert(ctx context.Context, cfg *config.Config, routes []EffectiveRoute, bindAddrs []string, force bool) error {
	if err := os.MkdirAll(s.stateDir(), 0700); err != nil {
		return err
	}
	_ = os.Chmod(s.stateDir(), 0700)

	if cfg.LANHTTPS.EffectiveCertMode() == config.LANHTTPSCertModeACMECF {
		return s.ensureACMECert(ctx, cfg, force)
	}
	caDir := s.localCADir()
	certPath := filepath.Join(caDir, "leaf.crt")
	keyPath := filepath.Join(caDir, "leaf.key")
	sans := CollectCertSANs(cfg, routes, bindAddrs)

	needIssue := force
	if !needIssue {
		sum, err := acmedns.InspectCertFile(certPath)
		if err != nil || !sum.Valid || sum.DaysRemaining < 30 || sum.NotAfter.Sub(sum.NotBefore) > 397*24*time.Hour || !slicesEqualFoldSet(sum.SANs, sans) {
			needIssue = true
		}
	}
	if needIssue {
		bundle, err := acmedns.IssueLocalLeafCert(caDir, sans, 365)
		if err != nil {
			return err
		}
		pair, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
		if err != nil {
			return err
		}
		s.certPtr.Store(&pair)
		return nil
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		bundle, iErr := acmedns.IssueLocalLeafCert(caDir, sans, 365)
		if iErr != nil {
			return iErr
		}
		pair, err = tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
		if err != nil {
			return err
		}
	}
	s.certPtr.Store(&pair)
	return nil
}

func (s *Service) ensureACMECert(ctx context.Context, cfg *config.Config, force bool) error {
	dir := s.acmeDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	certPath := filepath.Join(dir, "leaf.crt")
	keyPath := filepath.Join(dir, "leaf.key")

	needObtain := force
	if !needObtain {
		sum, err := acmedns.InspectCertFile(certPath)
		if err != nil || !sum.Valid || sum.DaysRemaining < 30 {
			needObtain = true
		}
	}
	if !needObtain {
		if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			s.certPtr.Store(&pair)
			return nil
		}
	}

	dom := strings.ToLower(strings.TrimSpace(cfg.LANHTTPS.Domain))
	domains := []string{dom}
	if dom != "" && !strings.HasPrefix(dom, "*.") {
		domains = append(domains, "*."+dom)
	}
	obtainFn := s.deps.ACMEObtainFunc
	if obtainFn == nil {
		acctKeyPath := filepath.Join(dir, "account.key")
		obtainFn = func(c context.Context, token, email string, doms []string) ([]byte, []byte, error) {
			return acmedns.NewCloudflareDNS01Client(token, acmedns.CFOptions{
				AccountKeyPath: acctKeyPath,
			}).ObtainCertificate(c, email, doms)
		}
	}
	certPEM, keyPEM, err := obtainFn(ctx, cfg.LANHTTPS.CFDNSKey, "", domains)
	if err != nil {
		err = fmt.Errorf("ACME DNS-01 签发证书失败: %w", err)
		s.setLastErr(err.Error())
		logger.Warn("[LAN-HTTPS] %v", err)
		return err
	}
	if err := fsx.WriteAtomic0600(keyPath, keyPEM); err != nil {
		return err
	}
	if err := fsx.WriteAtomic(certPath, certPEM, 0644); err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	s.certPtr.Store(&pair)
	return nil
}

func (s *Service) ExportCACert() ([]byte, error) {
	ca, err := acmedns.EnsureLocalCA(s.localCADir(), "SingCtl LAN Root CA")
	if err != nil {
		return nil, err
	}
	return ca.CertPEM, nil
}

func (s *Service) ExportAppleProfile() ([]byte, error) {
	caPEM, err := s.ExportCACert()
	if err != nil {
		return nil, err
	}
	return acmedns.BuildAppleMobileConfig(caPEM, "SingCtl LAN Root CA")
}

func (s *Service) restartRenewalLoopLocked(cfg *config.Config) {
	s.stopRenewalLoopLocked()
	if cfg == nil || !cfg.LANHTTPS.Enabled || cfg.LANHTTPS.EffectiveCertMode() != config.LANHTTPSCertModeACMECF {
		return
	}
	rCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.renewStop, s.renewDone = cancel, done
	go func() {
		defer close(done)
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-rCtx.Done():
				return
			case <-ticker.C:
				cCtx, cCancel := context.WithTimeout(rCtx, 2*time.Minute)
				if err := s.ensureACMECert(cCtx, cfg, false); err != nil {
					logger.Warn("[LANHTTPS] 自动续签 ACME 证书失败: %v", err)
				}
				cCancel()
			}
		}
	}()
}

func (s *Service) stopRenewalLoopLocked() {
	if s.renewStop != nil {
		s.renewStop()
		done := s.renewDone
		s.renewStop, s.renewDone = nil, nil
		if done != nil {
			s.mu.Unlock()
			<-done
			s.mu.Lock()
		}
	}
}

func (s *Service) stopRenewalLoop() {
	s.mu.Lock()
	s.stopRenewalLoopLocked()
	s.mu.Unlock()
}

func (s *Service) Close() error {
	s.stopRenewalLoop()
	s.mu.Lock()
	ls := s.activeLS
	s.activeLS = nil
	s.mu.Unlock()
	if ls != nil {
		ls.closeAll()
	}
	return nil
}

func slicesEqualFoldSet(existing, want []string) bool {
	if len(want) > len(existing) {
		return false
	}
	for _, w := range want {
		found := false
		for _, e := range existing {
			if strings.EqualFold(e, w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
