// 文件职责：覆盖纯内网 HTTPS 反向代理的 SSRF 校验、私网接口隔离、自动路由合入、TLS 1.3 实网代理、CA 导出及 ACME 续期测试。
package lanhttps_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/acmedns"
	"singctl/internal/config"
	"singctl/internal/lanhttps"
)

func TestValidateUpstreamAndConfig_SSRFAndInjection(t *testing.T) {
	t.Parallel()

	for _, badTarget := range []string{
		"",
		"http://8.8.8.8:80",
		"https://1.1.1.1",
		"http://example.com:8080",
		"file:///etc/passwd",
		"gopher://127.0.0.1:70",
		"http://127.0.0.1:80\nallow all",
	} {
		if err := lanhttps.ValidateUpstreamURL(badTarget); err == nil {
			t.Errorf("expected ValidateUpstreamURL to reject %q", badTarget)
		}
	}

	for _, okTarget := range []string{
		"http://127.0.0.1:8090",
		"http://192.168.1.1:80",
		"https://192.168.1.20:5001",
		"http://100.64.0.1:3000",
		"http://[::1]:8090",
	} {
		if err := lanhttps.ValidateUpstreamURL(okTarget); err != nil {
			t.Errorf("expected ValidateUpstreamURL to allow %q, got %v", okTarget, err)
		}
	}

	// Reject public domain/token missing in acme_cf mode and WAN interface binding.
	if err := lanhttps.ValidateConfig(config.LANHTTPSConfig{
		Enabled:  true,
		CertMode: config.LANHTTPSCertModeACMECF,
		Domain:   "bad host",
		CFDNSKey: "cf-test-token",
	}, ""); err == nil {
		t.Fatal("expected bad acme domain to fail validation")
	}
	if err := lanhttps.ValidateConfig(config.LANHTTPSConfig{
		Enabled:  true,
		CertMode: config.LANHTTPSCertModeACMECF,
		Domain:   "lan.example.com",
		CFDNSKey: "",
	}, ""); err == nil {
		t.Fatal("expected missing CF token to fail validation in acme_cf mode")
	}

	// Private bind IP filter must reject WAN interface and public IPs.
	ifaces := []lanhttps.InterfaceInfo{
		{Name: "pppoe-wan", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.10")}},
		{Name: "br-lan", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("fe80::1")}},
		{Name: "tailscale0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("100.64.10.5")}},
		{Name: "lo", Up: true, Loopback: true, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
	}
	binds := lanhttps.SelectPrivateBindAddrs(ifaces)
	for _, want := range []string{"127.0.0.1", "192.168.1.1", "100.64.10.5"} {
		if !slices.Contains(binds, want) {
			t.Fatalf("missing private bind addr %q in %v", want, binds)
		}
	}
	for _, forbid := range []string{"198.51.100.10", "fe80::1"} {
		if slices.Contains(binds, forbid) {
			t.Fatalf("forbidden WAN/link-local addr %q leaked into %v", forbid, binds)
		}
	}
}

func TestResolveEffectiveRoutes_AutoHomeDomainAndOverride(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix: "home",
			Devices: []config.HomeDomainDevice{
				{Alias: "gw", IP: "192.168.1.1"},
				{Alias: "nas", IP: "192.168.1.20", Services: []config.HomeDomainService{{Label: "dsm", Scheme: "http", Port: 5000}}},
			},
		},
		DNS: config.ClientDNSConfig{
			Engine:  "adguard",
			WebPort: 3000,
		},
		LANHTTPS: config.LANHTTPSConfig{
			Enabled:  true,
			CertMode: config.LANHTTPSCertModeLocalCA,
			Routes: []config.LANHTTPSRoute{
				{Host: "gw.home", Target: "http://127.0.0.1:8090"},
				{Host: "pve.home", Target: "https://192.168.1.30:8006", InsecureSkipVerify: true},
			},
		},
	}
	routes := lanhttps.ResolveEffectiveRoutes(cfg, "http://127.0.0.1:8090", "192.168.1.1", true)
	byHost := make(map[string]lanhttps.EffectiveRoute)
	for _, r := range routes {
		byHost[r.Host] = r
	}
	if byHost["gw.home"].Target != "http://127.0.0.1:8090" {
		t.Fatalf("expected custom override for gw.home, got %+v", byHost["gw.home"])
	}
	if byHost["pve.home"].Target != "https://192.168.1.30:8006" || !byHost["pve.home"].InsecureSkipVerify {
		t.Fatalf("expected custom pve.home route, got %+v", byHost["pve.home"])
	}
	if byHost["dsm.nas.home"].Target != "http://192.168.1.20:5000" {
		t.Fatalf("expected service route dsm.nas.home, got %+v", byHost["dsm.nas.home"])
	}
	if byHost["adguard.home"].Target != "http://192.168.1.1:3000" {
		t.Fatalf("expected auto adguard.home route targeting lanIP, got %+v", byHost["adguard.home"])
	}
	// Empty lanIP falls back to 127.0.0.1; IPv6 lanIP is bracketed.
	routesNoLAN := lanhttps.ResolveEffectiveRoutes(cfg, "http://127.0.0.1:8090", "", true)
	if !slices.ContainsFunc(routesNoLAN, func(r lanhttps.EffectiveRoute) bool {
		return r.Host == "adguard.home" && r.Target == "http://127.0.0.1:3000"
	}) {
		t.Fatalf("expected adguard.home fallback to 127.0.0.1 when lanIP empty: %+v", routesNoLAN)
	}
	routesV6 := lanhttps.ResolveEffectiveRoutes(cfg, "http://127.0.0.1:8090", "fd00::1", true)
	if !slices.ContainsFunc(routesV6, func(r lanhttps.EffectiveRoute) bool {
		return r.Host == "adguard.home" && r.Target == "http://[fd00::1]:3000"
	}) {
		t.Fatalf("expected bracketed IPv6 target for adguard.home: %+v", routesV6)
	}
}

func TestService_LocalCAE2EProxy_HotReload_And_ACMECF(t *testing.T) {
	t.Parallel()

	upstreamWebUI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto-Seen", r.Header.Get("X-Forwarded-Proto"))
		w.Header().Set("X-Host-Seen", r.Header.Get("X-Forwarded-Host"))
		_, _ = io.WriteString(w, "webui-ok:"+r.URL.Path)
	}))
	defer upstreamWebUI.Close()

	upstreamNAS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "nas-ok:"+r.URL.Path)
	}))
	defer upstreamNAS.Close()

	stateDir := t.TempDir()
	svc := lanhttps.NewService(lanhttps.Deps{
		StateDir:       stateDir,
		WebUIUpstream:  upstreamWebUI.URL,
		BindAddrsFn:    func() []string { return []string{"127.0.0.1"} },
		ListenPortZero: true,
	})
	defer func() { _ = svc.Close() }()

	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{Suffix: "home"},
		LANHTTPS: config.LANHTTPSConfig{
			Enabled:  true,
			CertMode: config.LANHTTPSCertModeLocalCA,
			Routes: []config.LANHTTPSRoute{
				{Host: "gw.home", Target: upstreamWebUI.URL},
				{Host: "nas.home", Target: upstreamNAS.URL},
			},
		},
	}

	res, err := svc.Apply(t.Context(), cfg)
	if err != nil || !res.OK || !res.Status.Running || len(res.Status.ListenAddrs) == 0 {
		t.Fatalf("Apply local_ca failed: err=%v res=%+v", err, res)
	}
	listenAddr := res.Status.ListenAddrs[0]

	// Verify 0600 permissions on private keys.
	caKeyInfo, err := os.Stat(filepath.Join(stateDir, "local-ca", "ca.key"))
	if err != nil || caKeyInfo.Mode().Perm() != 0600 {
		t.Fatalf("ca.key perm = %v (err=%v), want 0600", caKeyInfo.Mode().Perm(), err)
	}
	leafKeyInfo, err := os.Stat(filepath.Join(stateDir, "local-ca", "leaf.key"))
	if err != nil || leafKeyInfo.Mode().Perm() != 0600 {
		t.Fatalf("leaf.key perm = %v (err=%v), want 0600", leafKeyInfo.Mode().Perm(), err)
	}

	// Verify TLS 1.3 HTTPS client request trusting exported CA cert.
	caPEM, err := svc.ExportCACert()
	if err != nil || len(caPEM) == 0 {
		t.Fatalf("ExportCACert failed: %v", err)
	}
	mcBytes, err := svc.ExportAppleProfile()
	if err != nil || !strings.Contains(string(mcBytes), "com.apple.security.root") {
		t.Fatalf("ExportAppleProfile failed: err=%v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA PEM failed")
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "gw.home",
				MinVersion: tls.VersionTLS13,
			},
		},
	}

	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+listenAddr+"/dashboard", nil)
	req1.Host = "gw.home"
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("HTTPS GET gw.home failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || string(body1) != "webui-ok:/dashboard" || resp1.Header.Get("X-Proto-Seen") != "https" {
		t.Fatalf("unexpected webui proxy response: code=%d body=%q headers=%v", resp1.StatusCode, string(body1), resp1.Header)
	}

	// Test routing to second host nas.home.
	clientNAS := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "nas.home"},
		},
	}
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+listenAddr+"/files", nil)
	req2.Host = "nas.home"
	resp2, err := clientNAS.Do(req2)
	if err != nil {
		t.Fatalf("HTTPS GET nas.home failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "nas-ok:/files" {
		t.Fatalf("unexpected nas proxy response: code=%d body=%q", resp2.StatusCode, string(body2))
	}

	// Verify ACME Cloudflare mode invokes ACMEObtainFunc and saves 0600 key.
	var acmeCalled atomic.Int32
	tmpCA := t.TempDir()
	leafBundle, err := acmedns.IssueLocalLeafCert(tmpCA, []string{"*.lan.example.com", "lan.example.com"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	acmeDir := t.TempDir()
	acmeSvc := lanhttps.NewService(lanhttps.Deps{
		StateDir:       acmeDir,
		WebUIUpstream:  upstreamWebUI.URL,
		BindAddrsFn:    func() []string { return []string{"127.0.0.1"} },
		ListenPortZero: true,
		ACMEObtainFunc: func(_ context.Context, token, email string, domains []string) ([]byte, []byte, error) {
			acmeCalled.Add(1)
			if token != "cf-test-token" || !slices.Contains(domains, "*.lan.example.com") {
				return nil, nil, context.Canceled
			}
			return leafBundle.CertPEM, leafBundle.KeyPEM, nil
		},
	})
	defer func() { _ = acmeSvc.Close() }()

	acmeCfg := &config.Config{
		LANHTTPS: config.LANHTTPSConfig{
			Enabled:  true,
			CertMode: config.LANHTTPSCertModeACMECF,
			Domain:   "lan.example.com",
			CFDNSKey: "cf-test-token",
		},
	}
	acmeRes, err := acmeSvc.Apply(t.Context(), acmeCfg)
	if err != nil || !acmeRes.OK || acmeCalled.Load() != 1 || acmeRes.Status.Cert == nil || !acmeRes.Status.Cert.Valid {
		t.Fatalf("ACME Apply failed: err=%v calls=%d res=%+v", err, acmeCalled.Load(), acmeRes)
	}
	if !acmeRes.Status.HasCFDNSKey || acmeRes.Status.Config.CFDNSKey != "" {
		t.Fatalf("Status should mask CFDNSKey while reporting HasCFDNSKey=true, got %+v", acmeRes.Status)
	}
	acmeStatus := acmeSvc.Status(acmeCfg)
	if !acmeStatus.HasCFDNSKey || acmeStatus.Config.CFDNSKey != "" {
		t.Fatalf("Status() should mask CFDNSKey, got %+v", acmeStatus)
	}
	acmeKeyInfo, err := os.Stat(filepath.Join(acmeDir, "acme-cf", "leaf.key"))
	if err != nil || acmeKeyInfo.Mode().Perm() != 0600 {
		t.Fatalf("acme key perm = %v (err=%v), want 0600", acmeKeyInfo.Mode().Perm(), err)
	}

	// Disable cleanly closes listeners.
	disRes, err := svc.Apply(t.Context(), &config.Config{LANHTTPS: config.LANHTTPSConfig{Enabled: false}})
	if err != nil || !disRes.OK || disRes.Status.Running {
		t.Fatalf("Disable failed: err=%v res=%+v", err, disRes)
	}
}

func TestResolveEffectiveRoutes_ExcludedHostsAndACMECFAuto(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix: "home",
			Devices: []config.HomeDomainDevice{
				{Alias: "nas", IP: "192.168.1.20"},
				{Alias: "media", IP: "192.168.1.21", Services: []config.HomeDomainService{{Label: "jellyfin", Scheme: "http", Port: 8096}}},
			},
		},
		DNS: config.ClientDNSConfig{
			Engine:  "adguard",
			WebPort: 3000,
		},
		LANHTTPS: config.LANHTTPSConfig{
			Enabled:       true,
			CertMode:      config.LANHTTPSCertModeACMECF,
			Domain:        "lan.example.com",
			CFDNSKey:      "cf-test-token",
			ExcludedHosts: []string{"LUCI.HOME.", "nas.home", "adguard.lan.example.com"},
			Routes: []config.LANHTTPSRoute{
				{Host: "pve.lan.example.com", Target: "https://192.168.1.30:8006", InsecureSkipVerify: true},
			},
		},
	}

	routes := lanhttps.ResolveEffectiveRoutes(cfg, "http://127.0.0.1:8090", "192.168.1.1", true)
	byHost := make(map[string]lanhttps.EffectiveRoute, len(routes))
	for _, r := range routes {
		byHost[r.Host] = r
	}

	// Excluded auto & home_domain hosts must be skipped.
	for _, skipped := range []string{"luci.home", "nas.home", "adguard.lan.example.com"} {
		if _, exists := byHost[skipped]; exists {
			t.Fatalf("excluded host %q should have been skipped, got routes=%+v", skipped, routes)
		}
	}
	// Non-excluded .home auto & device routes remain.
	for _, want := range []string{"singctl.home", "router.home", "adguard.home", "jellyfin.media.home"} {
		if _, ok := byHost[want]; !ok {
			t.Fatalf("expected route %q in %+v", want, routes)
		}
	}
	// ACME CF mode must auto-generate singctl/luci/router.<domain> (and adguard.<domain> unless excluded) as source "auto".
	for _, want := range []string{"singctl.lan.example.com", "luci.lan.example.com", "router.lan.example.com"} {
		r, ok := byHost[want]
		if !ok || r.Source != "auto" {
			t.Fatalf("expected acme_cf auto route %q, got %+v (exists=%v)", want, r, ok)
		}
	}
	if r, ok := byHost["pve.lan.example.com"]; !ok || r.Source != "custom" {
		t.Fatalf("expected custom route pve.lan.example.com, got %+v", r)
	}

	// Verify adguard.<domain> is generated when AdGuard active and not excluded, and omitted when SmartDNS is configured.
	cfg2 := cfg.Clone()
	cfg2.LANHTTPS.ExcludedHosts = nil
	r2 := lanhttps.ResolveEffectiveRoutes(cfg2, "http://127.0.0.1:8090", "192.168.1.1", true)
	if !slices.ContainsFunc(r2, func(r lanhttps.EffectiveRoute) bool {
		return r.Host == "adguard.lan.example.com" && r.Source == "auto" && r.Target == "http://192.168.1.1:3000"
	}) {
		t.Fatalf("expected adguard.lan.example.com auto route targeting lanIP when AdGuard active: %+v", r2)
	}
	cfg2.DNS.Engine = "smartdns"
	r3 := lanhttps.ResolveEffectiveRoutes(cfg2, "http://127.0.0.1:8090", "192.168.1.1", true)
	if slices.ContainsFunc(r3, func(r lanhttps.EffectiveRoute) bool { return strings.HasPrefix(r.Host, "adguard.") }) {
		t.Fatalf("adguard.* should not be generated when SmartDNS is active: %+v", r3)
	}
}

func TestBuildManagedDNSRewrites_AndStatusFieldsAndListCFZones(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{Suffix: "home"},
		DNS:        config.ClientDNSConfig{Engine: "adguard", WebPort: 3000},
		LANHTTPS: config.LANHTTPSConfig{
			Enabled:       true,
			CertMode:      config.LANHTTPSCertModeACMECF,
			Domain:        "lan.example.com",
			CFDNSKey:      "cf-test-token",
			ExcludedHosts: []string{"luci.home"},
			Routes: []config.LANHTTPSRoute{
				{Host: "pve.internal.lan", Target: "https://192.168.1.30:8006"},
			},
		},
	}

	rewrites := lanhttps.BuildManagedDNSRewrites(cfg, "http://127.0.0.1:8090", "192.168.1.1")
	if len(rewrites) == 0 {
		t.Fatal("expected non-empty managed DNS rewrites")
	}
	for _, wantHost := range []string{"singctl.home", "router.home", "adguard.home", "singctl.lan.example.com", "pve.internal.lan"} {
		if !slices.Contains(rewrites, config.DNSRewriteRule{Domain: wantHost, Answer: "192.168.1.1"}) {
			t.Fatalf("missing managed rewrite %s -> 192.168.1.1 in %+v", wantHost, rewrites)
		}
	}
	if slices.ContainsFunc(rewrites, func(r config.DNSRewriteRule) bool { return r.Domain == "luci.home" }) {
		t.Fatalf("excluded host luci.home must not appear in managed DNS rewrites: %+v", rewrites)
	}
	if lanhttps.AreManagedDNSRewritesSynced(cfg, "http://127.0.0.1:8090", "192.168.1.1") {
		t.Fatal("expected AreManagedDNSRewritesSynced=false before rewrites are written")
	}
	cfg.DNS.Rewrites = slices.Clone(rewrites)
	if !lanhttps.AreManagedDNSRewritesSynced(cfg, "http://127.0.0.1:8090", "192.168.1.1") {
		t.Fatal("expected AreManagedDNSRewritesSynced=true after all rewrites present")
	}

	extras := lanhttps.ManagedExtraDNSDomains(cfg)
	if !slices.Equal(extras, []string{"lan.example.com", "pve.internal.lan"}) {
		t.Fatalf("ManagedExtraDNSDomains = %v, want [lan.example.com pve.internal.lan]", extras)
	}

	// Disabled or invalid IP returns nil.
	cfgOff := cfg.Clone()
	cfgOff.LANHTTPS.Enabled = false
	if got := lanhttps.BuildManagedDNSRewrites(cfgOff, "http://127.0.0.1:8090", "192.168.1.1"); len(got) != 0 {
		t.Fatalf("disabled LANHTTPS must return nil rewrites, got %+v", got)
	}
	if got := lanhttps.BuildManagedDNSRewrites(cfg, "http://127.0.0.1:8090", "not-an-ip"); len(got) != 0 {
		t.Fatalf("invalid target IP must return nil rewrites, got %+v", got)
	}

	// Service Status exposes LANIP, ExcludedHosts, DNSSynced, and ListCFZones delegates to Deps.
	svc := lanhttps.NewService(lanhttps.Deps{
		StateDir:      t.TempDir(),
		WebUIUpstream: "http://127.0.0.1:8090",
		LANIPFunc:     func() string { return "192.168.1.1" },
		ListCFZonesFunc: func(_ context.Context, tok string) ([]acmedns.CFZoneInfo, error) {
			if tok != "cf-test-token" {
				return nil, context.Canceled
			}
			return []acmedns.CFZoneInfo{{ID: "z1", Name: "example.com", Status: "active"}}, nil
		},
	})
	st := svc.Status(cfg)
	if st.LANIP != "192.168.1.1" || !slices.Equal(st.ExcludedHosts, []string{"luci.home"}) || !st.DNSSynced {
		t.Fatalf("unexpected StatusReport new fields: %+v", st)
	}
	zones, err := svc.ListCFZones(t.Context(), "cf-test-token")
	if err != nil || len(zones) != 1 || zones[0].Name != "example.com" {
		t.Fatalf("ListCFZones failed: err=%v zones=%+v", err, zones)
	}
	if _, err := svc.ListCFZones(t.Context(), ""); err == nil {
		t.Fatal("expected error for empty token in ListCFZones")
	}

	// Verify local_ca issues <= 366-day leaf cert and Apply records lastErr into Status.Warnings on ACME error.
	caDir := t.TempDir()
	caSvc := lanhttps.NewService(lanhttps.Deps{
		StateDir:       caDir,
		WebUIUpstream:  "http://127.0.0.1:8090",
		BindAddrsFn:    func() []string { return []string{"127.0.0.1"} },
		LANIPFunc:      func() string { return "192.168.1.1" },
		ListenPortZero: true,
	})
	defer func() { _ = caSvc.Close() }()
	localCfg := &config.Config{LANHTTPS: config.LANHTTPSConfig{Enabled: true, CertMode: config.LANHTTPSCertModeLocalCA}}
	localRes, err := caSvc.Apply(t.Context(), localCfg)
	if err != nil || localRes.Status.Cert == nil {
		t.Fatalf("local Apply failed: err=%v res=%+v", err, localRes)
	}
	if lifetime := localRes.Status.Cert.NotAfter.Sub(localRes.Status.Cert.NotBefore); lifetime > 366*24*time.Hour {
		t.Fatalf("local_ca leaf lifetime %v exceeds 366d (Apple 398d cap)", lifetime)
	}

	failACMESvc := lanhttps.NewService(lanhttps.Deps{
		StateDir:      t.TempDir(),
		WebUIUpstream: "http://127.0.0.1:8090",
		BindAddrsFn:   func() []string { return []string{"127.0.0.1"} },
		ACMEObtainFunc: func(context.Context, string, string, []string) ([]byte, []byte, error) {
			return nil, nil, context.DeadlineExceeded
		},
	})
	failCfg := &config.Config{LANHTTPS: config.LANHTTPSConfig{Enabled: true, CertMode: config.LANHTTPSCertModeACMECF, Domain: "lan.example.com", CFDNSKey: "cf-test-token"}}
	if _, err := failACMESvc.Apply(t.Context(), failCfg); err == nil {
		t.Fatal("expected ACME failure")
	}
	failSt := failACMESvc.Status(failCfg)
	if len(failSt.Warnings) == 0 || !strings.Contains(failSt.Warnings[0], "ACME") {
		t.Fatalf("expected Apply error recorded in Status.Warnings, got %+v", failSt.Warnings)
	}
}
