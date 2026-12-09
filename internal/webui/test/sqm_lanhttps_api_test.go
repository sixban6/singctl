// 文件职责：覆盖客户端 WebUI SQM/CAKE 智能流控、纯内网 HTTPS 反代开关、证书导出与生命周期启停边界单测。
package webui_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/acmedns"
	"singctl/internal/config"
	"singctl/internal/homedomain"
	"singctl/internal/lanhttps"
	"singctl/internal/localdns"
	"singctl/internal/sqm"
	"singctl/internal/testkit"
	"singctl/internal/webui"
	"sync"
)

func TestWebUI_SQMAndLANHTTPS_APIAndLifecycle(t *testing.T) {
	t.Parallel()
	tmpRoot := t.TempDir()
	cfgPath := filepath.Join(tmpRoot, "singctl.yaml")
	ok(t, os.WriteFile(cfgPath, []byte("subs:\n  - name: main\n    url: https://sub.example.com/s\nhome_domain:\n  suffix: home\n  alias: gw\n"), 0600))

	// SQM mock
	var sqmActive atomic.Bool
	var tcCalls atomic.Int32
	var forceFailSQM atomic.Bool
	sqmSvc := sqm.NewService(sqm.Deps{
		GOOS:         "linux",
		IsOpenWrt:    func() bool { return true },
		StateDir:     filepath.Join(tmpRoot, "sqm-state"),
		WANIfFn:      func() string { return "pppoe-wan" },
		ModuleLoaded: func(string) bool { return true },
		CPUCount:     func() int { return 4 },
		LookPath: func(file string) (string, error) {
			if file == "tc" || file == "apk" {
				return "/sbin/" + file, nil
			}
			return "", errors.New("not found")
		},
		ProbeFunc: func(_ context.Context, opts sqm.ProbeOptions) (sqm.BufferbloatReport, error) {
			upKbps := 42000
			if opts.PlanUploadMbps > 0 {
				upKbps = opts.PlanUploadMbps * 880
			}
			downKbps := 0
			mode := "upload_only"
			if opts.PlanDownloadMbps > 0 {
				downKbps = opts.PlanDownloadMbps * 880
				mode = "bidirectional"
			}
			return sqm.BufferbloatReport{
				CheckedAt:               time.Now(),
				WANInterface:            "pppoe-wan",
				ProbeValid:              true,
				ProbeTarget:             "223.5.5.5:443",
				DownloadSource:          "阿里云镜像 (mirrors.aliyun.com)",
				Grade:                   "C",
				ShouldEnable:            true,
				RecommendedMode:         mode,
				RecommendedUploadKbps:   upKbps,
				RecommendedDownloadKbps: downKbps,
				Reason:                  "上行满载时延迟膨胀明显，建议开启上行 CAKE",
				IdleRTTMs:               12.0,
				DownloadRTTMs:           18.0,
				DownloadDeltaMs:         6.0,
				DownloadMbps:            420.0,
				UploadRTTMs:             145.0,
				UploadDeltaMs:           133.0,
				UploadMbps:              47.0,
			}, nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if forceFailSQM.Load() && name == "tc" && slices.Contains(args, "replace") {
				return []byte("simulated tc error"), errors.New("exit 1")
			}
			if name == "tc" && slices.Contains(args, "show") {
				if !sqmActive.Load() {
					return []byte("qdisc fq_codel 0: dev pppoe-wan root refcnt 2\n"), nil
				}
				return []byte("qdisc cake 8001: dev pppoe-wan root refcnt 2 bandwidth 42000Kbit diffserv4\n Sent 1000 bytes 10 pkt (dropped 1, overlimits 0 requeues 0)\n"), nil
			}
			if name == "tc" && slices.Contains(args, "replace") {
				tcCalls.Add(1)
				sqmActive.Store(true)
			}
			if name == "tc" && slices.Contains(args, "del") {
				sqmActive.Store(false)
			}
			return []byte("OK\n"), nil
		},
	})

	// LAN HTTPS mock
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied:" + r.URL.Path))
	}))
	defer upstream.Close()

	bundle, err := acmedns.IssueLocalLeafCert(t.TempDir(), []string{"*.lan.example.com", "lan.example.com"}, 90)
	ok(t, err)
	lanHTTPSState := filepath.Join(tmpRoot, "lan-https")
	var acmeCalls atomic.Int32
	lanHTTPSSvc := lanhttps.NewService(lanhttps.Deps{
		StateDir:       lanHTTPSState,
		WebUIUpstream:  upstream.URL,
		BindAddrsFn:    func() []string { return []string{"127.0.0.1"} },
		LANIPFunc:      func() string { return "192.168.1.1" },
		ListenPortZero: true,
		ACMEObtainFunc: func(_ context.Context, token, _ string, _ []string) ([]byte, []byte, error) {
			acmeCalls.Add(1)
			if token != "cf-secret-token" {
				return nil, nil, errors.New("bad token")
			}
			return bundle.CertPEM, bundle.KeyPEM, nil
		},
	})
	defer func() { _ = lanHTTPSSvc.Close() }()

	s := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.SQMServiceForTest = sqmSvc
		o.LANHTTPSServiceForTest = lanHTTPSSvc
	})

	// 1. /api/status must include fast sqm & lanHttps summaries without triggering probe/tc.
	st0 := doMap(t, s, http.MethodGet, "/api/status", nil)
	hostMap, _ := st0["host"].(map[string]any)
	caps, _ := hostMap["capabilities"].(map[string]any)
	chk(t, caps["sqm"] == true && caps["lanHttps"] == true, "capabilities missing sqm/lanHttps: ", caps)
	sqmQ, _ := st0["sqm"].(map[string]any)
	httpsQ, _ := st0["lanHttps"].(map[string]any)
	chk(t, sqmQ != nil && sqmQ["supported"] == true && sqmQ["enabled"] == false, "status.sqm mismatch: ", sqmQ)
	chk(t, httpsQ != nil && httpsQ["supported"] == true && httpsQ["enabled"] == false, "status.lanHttps mismatch: ", httpsQ)
	chk(t, tcCalls.Load() == 0, "/api/status must not run tc replace")

	// 2. SQM probe (default + plan bandwidth forwarding + invalid plan rejection) & enable/rollback/disable.
	probeResp := doMap(t, s, http.MethodPost, "/api/sqm/probe", map[string]any{})
	chk(t, probeResp["ok"] == true, "SQM probe failed: ", probeResp)
	repMap, _ := probeResp["report"].(map[string]any)
	chk(t, repMap != nil && repMap["recommendedMode"] == "upload_only" && repMap["probeValid"] == true && repMap["probeTarget"] == "223.5.5.5:443", "unexpected probe report: ", probeResp)

	planProbe := doMap(t, s, http.MethodPost, "/api/sqm/probe", map[string]any{"planUploadMbps": 100, "planDownloadMbps": 1000})
	planRep, _ := planProbe["report"].(map[string]any)
	chk(t, planRep["recommendedMode"] == "bidirectional" && planRep["recommendedUploadKbps"] == float64(88000) && planRep["recommendedDownloadKbps"] == float64(880000), "plan bandwidth forwarding failed: ", planProbe)
	mustCode(t, s, http.MethodPost, "/api/sqm/probe", map[string]any{"planUploadMbps": -10}, http.StatusBadRequest)
	mustCode(t, s, http.MethodPost, "/api/sqm/probe", map[string]any{"planDownloadMbps": 20000}, http.StatusBadRequest)

	mustCode(t, s, http.MethodPut, "/api/sqm", map[string]any{"enabled": true, "interface": "bad;iface", "uploadKbps": 42000}, http.StatusBadRequest)

	enableSQM := doMap(t, s, http.MethodPut, "/api/sqm", map[string]any{"enabled": true, "interface": "pppoe-wan", "uploadKbps": 42000, "downloadKbps": 0})
	chk(t, enableSQM["ok"] == true && loadCfg(t, cfgPath).SQM.Enabled, "SQM enable failed: ", enableSQM)
	testkit.AssertPerm0600(t, cfgPath)

	forceFailSQM.Store(true)
	mustCode(t, s, http.MethodPut, "/api/sqm", map[string]any{"enabled": true, "interface": "pppoe-wan", "uploadKbps": 50000}, http.StatusBadRequest)
	forceFailSQM.Store(false)
	chk(t, loadCfg(t, cfgPath).SQM.UploadKbps == 42000, "SQM rollback did not restore UploadKbps=42000")

	offSQM := doMap(t, s, http.MethodPut, "/api/sqm", map[string]any{"enabled": false})
	chk(t, offSQM["ok"] == true && !loadCfg(t, cfgPath).SQM.Enabled, "SQM disable failed: ", offSQM)

	// 3. LAN HTTPS: reject SSRF target, enable local_ca, export CA/Apple profile, test TLS proxy.
	mustCode(t, s, http.MethodPut, "/api/lan-https", map[string]any{
		"enabled": true,
		"routes":  []map[string]any{{"host": "bad.home", "target": "http://203.0.113.10:8080"}},
	}, http.StatusBadRequest)

	enableHTTPS := doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{
		"enabled":  true,
		"certMode": "local_ca",
	})
	chk(t, enableHTTPS["ok"] == true && loadCfg(t, cfgPath).LANHTTPS.Enabled, "LAN HTTPS enable failed: ", enableHTTPS)
	httpsSt := doMap(t, s, http.MethodGet, "/api/lan-https", nil)
	addrs, _ := httpsSt["listenAddrs"].([]any)
	chk(t, httpsSt["running"] == true && len(addrs) > 0, "expected active TLS listener: ", httpsSt)

	caRec := testkit.DoWebUIReq(t, s, http.MethodGet, "/api/lan-https/ca.crt", nil)
	testkit.AssertStatus(t, caRec, http.StatusOK)
	chk(t, strings.Contains(caRec.Header().Get("Content-Type"), "x509-ca-cert") && strings.Contains(caRec.Body.String(), "BEGIN CERTIFICATE"), "bad ca.crt resp")

	mcRec := testkit.DoWebUIReq(t, s, http.MethodGet, "/api/lan-https/ca.mobileconfig", nil)
	testkit.AssertStatus(t, mcRec, http.StatusOK)
	chk(t, strings.Contains(mcRec.Body.String(), "com.apple.security.root"), "bad mobileconfig resp")

	pool := x509.NewCertPool()
	chk(t, pool.AppendCertsFromPEM(caRec.Body.Bytes()), "append ca failed")
	cli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "gw.home", MinVersion: tls.VersionTLS13}}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addrs[0].(string)+"/hello", nil)
	req.Host = "gw.home"
	resp, err := cli.Do(req)
	ok(t, err)
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	chk(t, resp.StatusCode == http.StatusOK && string(bodyBytes) == "proxied:/hello", "HTTPS proxy mismatch: ", resp.StatusCode, string(bodyBytes))

	// 4. Switch to acme_cf with CFDNSKey, confirm GET masks secret, and empty cfDnsKey preserves existing secret.
	_ = doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{
		"enabled":  true,
		"certMode": "acme_cf",
		"domain":   "lan.example.com",
		"cfDnsKey": "cf-secret-token",
	})
	chk(t, acmeCalls.Load() == 1, "expected ACME obtain once")
	maskedGet := doMap(t, s, http.MethodGet, "/api/lan-https", nil)
	cfgGet, _ := maskedGet["config"].(map[string]any)
	chk(t, maskedGet["hasCfDnsKey"] == true && (cfgGet["cfDnsKey"] == nil || cfgGet["cfDnsKey"] == ""), "CFDNSKey must be masked: ", maskedGet)

	// Re-PUT with empty cfDnsKey preserves saved token & Renew triggers ACME with saved token.
	_ = doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{
		"enabled":  true,
		"certMode": "acme_cf",
		"domain":   "lan.example.com",
	})
	chk(t, loadCfg(t, cfgPath).LANHTTPS.CFDNSKey == "cf-secret-token", "blank cfDnsKey should preserve existing secret")
	_ = doMap(t, s, http.MethodPost, "/api/lan-https/renew", map[string]any{})
	chk(t, acmeCalls.Load() == 2, "expected renew to invoke ACME with preserved token")

	_ = doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{"enabled": false})
	chk(t, !loadCfg(t, cfgPath).LANHTTPS.Enabled, "LAN HTTPS disable should persist false")
}

func TestWebUI_LifecycleBootStartsLANHTTPSAndSQMWithoutRace(t *testing.T) {
	t.Parallel()
	tmpRoot := t.TempDir()
	cfgPath := filepath.Join(tmpRoot, "singctl.yaml")
	ok(t, os.WriteFile(cfgPath, []byte("sqm:\n  enabled: true\n  interface: pppoe-wan\n  upload_kbps: 42000\nlan_https:\n  enabled: true\n  cert_mode: local_ca\n"), 0600))

	var tcApplied, httpsStarted atomic.Bool
	sqmSvc := sqm.NewService(sqm.Deps{
		GOOS:         "linux",
		IsOpenWrt:    func() bool { return true },
		StateDir:     filepath.Join(tmpRoot, "sqm-state"),
		WANIfFn:      func() string { return "pppoe-wan" },
		ModuleLoaded: func(string) bool { return true },
		CPUCount:     func() int { return 4 },
		LookPath:     func(file string) (string, error) { return "/sbin/" + file, nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "tc" && slices.Contains(args, "replace") {
				tcApplied.Store(true)
			}
			if name == "tc" && slices.Contains(args, "show") {
				if tcApplied.Load() {
					return []byte("qdisc cake 8001: dev pppoe-wan root\n"), nil
				}
				return []byte("qdisc fq_codel 0: dev pppoe-wan root\n"), nil
			}
			return []byte("OK\n"), nil
		},
	})
	lanHTTPSSvc := lanhttps.NewService(lanhttps.Deps{
		StateDir:       filepath.Join(tmpRoot, "lan-https"),
		WebUIUpstream:  "http://127.0.0.1:8090",
		BindAddrsFn:    func() []string { return []string{"127.0.0.1"} },
		LANIPFunc:      func() string { return "192.168.1.1" },
		ListenPortZero: true,
	})

	srv := webui.New(webui.Options{
		ConfigPath:             cfgPath,
		Listen:                 "127.0.0.1:0",
		SQMServiceForTest:      sqmSvc,
		LANHTTPSServiceForTest: lanHTTPSSvc,
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeContext(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if tcApplied.Load() && lanHTTPSSvc.QuickStatus(config.LANHTTPSConfig{Enabled: true}).Running {
			httpsStarted.Store(true)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !httpsStarted.Load() {
		t.Fatalf("boot sync timeout: tcApplied=%v httpsRunning=%v", tcApplied.Load(), lanHTTPSSvc.QuickStatus(config.LANHTTPSConfig{Enabled: true}).Running)
	}
	cancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("ServeContext err = %v", err)
	}
}

type recordingDNSEngine struct {
	localdns.Engine
	id        string
	name      string
	installed bool
	mu        sync.Mutex
	added     []config.DNSRewriteRule
	deleted   []config.DNSRewriteRule
}

func (m *recordingDNSEngine) ID() string                { return m.id }
func (m *recordingDNSEngine) Meta() localdns.EngineMeta { return localdns.EngineMeta{ID: m.id, Name: m.name} }
func (m *recordingDNSEngine) IsInstalled() bool         { return m.installed }
func (m *recordingDNSEngine) AddRewrite(_ context.Context, d, a string) error {
	m.mu.Lock()
	m.added = append(m.added, config.DNSRewriteRule{Domain: d, Answer: a})
	m.mu.Unlock()
	return nil
}
func (m *recordingDNSEngine) DeleteRewrite(_ context.Context, d, a string) error {
	m.mu.Lock()
	m.deleted = append(m.deleted, config.DNSRewriteRule{Domain: d, Answer: a})
	m.mu.Unlock()
	return nil
}
func (m *recordingDNSEngine) reset() (added, deleted []config.DNSRewriteRule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	added, deleted = m.added, m.deleted
	m.added, m.deleted = nil, nil
	return added, deleted
}

func TestWebUI_LANHTTPS_DeleteRestore_DNSSync_HomeDomainCrossSync_AndCFZones(t *testing.T) {
	t.Parallel()
	tmpRoot := t.TempDir()
	cfgPath := filepath.Join(tmpRoot, "singctl.yaml")
	sbPath := filepath.Join(tmpRoot, "config.json")
	initCfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix: "home",
			Devices: []config.HomeDomainDevice{
				{Alias: "nas", DisplayName: "家庭NAS", IP: "192.168.1.20"},
			},
		},
		DNS: config.ClientDNSConfig{
			Engine:  "adguard",
			WebPort: 3000,
			Rewrites: []config.DNSRewriteRule{
				{Domain: "custom.example.com", Answer: "198.51.100.5"},
				{Domain: "nas.home", Answer: "192.168.1.20"},
			},
		},
	}
	ok(t, config.Save(cfgPath, initCfg))
	testkit.WriteFile0600(t, sbPath, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[]},"route":{"rules":[{"protocol":"dns","action":"hijack-dns"}],"final":"#VPS"}}`))

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("webui-ok"))
	}))
	defer upstream.Close()

	dnsEng := &recordingDNSEngine{id: "adguard", name: "AdGuard Home", installed: true}
	var uciMu sync.Mutex
	uciLists := map[string][]string{}
	dmDeps := homedomain.DnsmasqDeps{
		IsOpenWrt: func() bool { return true },
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			uciMu.Lock()
			defer uciMu.Unlock()
			if len(args) >= 2 && args[0] == "-q" && args[1] == "get" {
				return strings.Join(uciLists[args[2]], " "), nil
			}
			if len(args) >= 2 && (args[0] == "add_list" || args[0] == "del_list") {
				k, v, _ := strings.Cut(args[1], "=")
				if args[0] == "add_list" {
					uciLists[k] = append(uciLists[k], v)
				} else {
					uciLists[k] = slices.DeleteFunc(uciLists[k], func(x string) bool { return x == v })
				}
			}
			return "", nil
		},
		ReloadDnsmasq: func(context.Context) error { return nil },
	}

	lanSvc := lanhttps.NewService(lanhttps.Deps{
		StateDir:       filepath.Join(tmpRoot, "lan-https"),
		WebUIUpstream:  upstream.URL,
		BindAddrsFn:    func() []string { return []string{"127.0.0.1"} },
		LANIPFunc:      func() string { return "192.168.1.1" },
		ListenPortZero: true,
		ListCFZonesFunc: func(_ context.Context, token string) ([]acmedns.CFZoneInfo, error) {
			if token == "bad-secret-tok" {
				return nil, errors.New("HTTP 403 unauthorized for bad-secret-tok")
			}
			if token != "cf-live-tok" && token != "cf-saved-tok" {
				return nil, errors.New("HTTP 401 invalid token")
			}
			return []acmedns.CFZoneInfo{
				{ID: "z1", Name: "example.com", Status: "active"},
				{ID: "z2", Name: "lab.example.org", Status: "active"},
			}, nil
		},
	})
	defer func() { _ = lanSvc.Close() }()

	s := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.SingBoxConfigPath = sbPath
		o.LANHTTPSServiceForTest = lanSvc
		o.HomeDomainForTest = &webui.HomeDomainTestHooks{
			DNSEngine:   dnsEng,
			DnsmasqDeps: dmDeps,
			Discovery: func(context.Context) homedomain.DiscoverySnapshot {
				return homedomain.DiscoverySnapshot{
					Self: homedomain.SelfRouterInfo{Hostname: "gw", LANIP: "192.168.1.1", TailscaleIP: "100.64.0.1", TailscaleOnline: true},
				}
			},
		}
	})

	// 1. Enable LAN HTTPS -> syncs DNS rewrites, upgrades nas.home -> 192.168.1.1, reports dnsSynced + dnsEngine + lanIp.
	enResp := doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{"enabled": true, "certMode": "local_ca"})
	stMap, _ := enResp["status"].(map[string]any)
	chk(t, enResp["ok"] == true && stMap["dnsSynced"] == true && stMap["dnsEngine"] == "AdGuard Home" && stMap["lanIp"] == "192.168.1.1", "enable status mismatch: ", enResp)
	added, deleted := dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}), "old nas.home not deleted: ", deleted)
	chk(t, slices.Contains(added, config.DNSRewriteRule{Domain: "singctl.home", Answer: "192.168.1.1"}) &&
		slices.Contains(added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.1"}), "expected proxied rewrites added: ", added)
	testkit.AssertPerm0600(t, cfgPath)
	chk(t, strings.Contains(readStr(t, sbPath), `"home"`), "sing-box config should be patched with home suffix")

	// 2. Delete built-in route luci.home -> added to excludedHosts, removed from DNS & returns 404 over TLS.
	delAuto := doMap(t, s, http.MethodDelete, "/api/lan-https/routes/luci.home", nil)
	delAutoSt, _ := delAuto["status"].(map[string]any)
	exHosts, _ := delAutoSt["excludedHosts"].([]any)
	chk(t, delAuto["ok"] == true && slices.Contains(exHosts, any("luci.home")), "luci.home should be in excludedHosts: ", delAuto)
	_, deleted = dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "luci.home", Answer: "192.168.1.1"}), "luci.home rewrite should be deleted: ", deleted)

	// Verify TLS request to excluded host luci.home returns 404.
	caRec := testkit.DoWebUIReq(t, s, http.MethodGet, "/api/lan-https/ca.crt", nil)
	pool := x509.NewCertPool()
	chk(t, pool.AppendCertsFromPEM(caRec.Body.Bytes()), "append ca failed")
	addrs, _ := delAutoSt["listenAddrs"].([]any)
	cli404 := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "luci.home"}}}
	req404, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addrs[0].(string)+"/", nil)
	req404.Host = "luci.home"
	resp404, err := cli404.Do(req404)
	ok(t, err)
	_ = resp404.Body.Close()
	chk(t, resp404.StatusCode == http.StatusNotFound, "excluded host luci.home should return 404, got ", resp404.StatusCode)

	// 3. Delete home_domain device route nas.home -> reverts DNS back to direct 192.168.1.20!
	_ = doMap(t, s, http.MethodDelete, "/api/lan-https/routes/nas.home", nil)
	added, deleted = dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.1"}) &&
		slices.Contains(added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}), "deleting nas.home proxy must restore direct IP: del=", deleted, " add=", added)

	// 4. PUT adding custom route (omitting excludedHosts) preserves excludedHosts; DELETE removes custom route cleanly.
	_ = doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{
		"enabled":  true,
		"certMode": "local_ca",
		"routes":   []map[string]any{{"host": "pve.home", "target": "https://192.168.1.30:8006", "insecureSkipVerify": true}},
	})
	cfgAfterCustom := loadCfg(t, cfgPath)
	chk(t, slices.Contains(cfgAfterCustom.LANHTTPS.ExcludedHosts, "luci.home") && slices.Contains(cfgAfterCustom.LANHTTPS.ExcludedHosts, "nas.home"), "PUT omitting excludedHosts must preserve them")
	added, _ = dnsEng.reset()
	chk(t, slices.Contains(added, config.DNSRewriteRule{Domain: "pve.home", Answer: "192.168.1.1"}), "custom pve.home DNS rewrite missing: ", added)

	_ = doMap(t, s, http.MethodDelete, "/api/lan-https/routes/pve.home", nil)
	cfgAfterDelCustom := loadCfg(t, cfgPath)
	chk(t, len(cfgAfterDelCustom.LANHTTPS.Routes) == 0 && !slices.Contains(cfgAfterDelCustom.LANHTTPS.ExcludedHosts, "pve.home"), "deleting custom route should remove from Routes without polluting ExcludedHosts")
	_, deleted = dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "pve.home", Answer: "192.168.1.1"}), "deleted custom pve.home should be removed from DNS")
	mustCode(t, s, http.MethodDelete, "/api/lan-https/routes/bad%20host", nil, http.StatusBadRequest)

	// 5. Restore single excluded host (luci.home), then restore all (clears nas.home exclusion).
	restOne := doMap(t, s, http.MethodPost, "/api/lan-https/routes/restore", map[string]any{"host": "luci.home"})
	restOneSt, _ := restOne["status"].(map[string]any)
	chk(t, !slices.Contains(restOneSt["excludedHosts"].([]any), any("luci.home")) && slices.Contains(restOneSt["excludedHosts"].([]any), any("nas.home")), "single restore mismatch: ", restOne)
	added, _ = dnsEng.reset()
	chk(t, slices.Contains(added, config.DNSRewriteRule{Domain: "luci.home", Answer: "192.168.1.1"}), "restoring luci.home should re-add DNS rewrite")

	restAll := doMap(t, s, http.MethodPost, "/api/lan-https/routes/restore", map[string]any{})
	restAllSt, _ := restAll["status"].(map[string]any)
	chk(t, restAllSt["excludedHosts"] == nil, "restore all should clear excludedHosts: ", restAllSt)
	added, deleted = dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}) &&
		slices.Contains(added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.1"}), "restore all should re-proxy nas.home DNS")

	// 6. Cross-sync from /api/home-domain/devices while LAN HTTPS is enabled.
	_ = doMap(t, s, http.MethodPost, "/api/home-domain/devices", map[string]any{"alias": "plex", "displayName": "Plex", "ip": "192.168.1.25"})
	added, _ = dnsEng.reset()
	chk(t, slices.Contains(added, config.DNSRewriteRule{Domain: "plex.home", Answer: "192.168.1.1"}), "new home-domain device should get proxied DNS rewrite when LANHTTPS enabled: ", added)
	stAfterDev := doMap(t, s, http.MethodGet, "/api/lan-https", nil)
	effRaw, _ := stAfterDev["effectiveRoutes"].([]any)
	hasPlexRoute := slices.ContainsFunc(effRaw, func(item any) bool {
		m, _ := item.(map[string]any)
		return m["host"] == "plex.home"
	})
	chk(t, hasPlexRoute, "LANHTTPS effectiveRoutes should include new device plex.home")
	mustCode(t, s, http.MethodDelete, "/api/home-domain/devices/plex", nil, http.StatusOK)
	_, deleted = dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "plex.home", Answer: "192.168.1.1"}), "deleted device should remove DNS rewrite")

	// 7. POST /api/lan-https/cf-zones: missing token -> 400, fresh token -> 200, saved token fallback -> 200, error never leaks secret.
	mustCode(t, s, http.MethodPost, "/api/lan-https/cf-zones", map[string]any{}, http.StatusBadRequest)
	zResp := doMap(t, s, http.MethodPost, "/api/lan-https/cf-zones", map[string]any{"cfDnsKey": "cf-live-tok", "prefix": "LAN"})
	zonesRaw, _ := zResp["zones"].([]any)
	chk(t, zResp["ok"] == true && len(zonesRaw) == 2 && zonesRaw[0].(map[string]any)["suggestedSubdomain"] == "lan.example.com", "cf-zones fresh token mismatch: ", zResp)

	errRec := mustCode(t, s, http.MethodPost, "/api/lan-https/cf-zones", map[string]any{"cfDnsKey": "bad-secret-tok"}, http.StatusBadRequest)
	noSub(t, errRec.Body.String(), "bad-secret-tok")

	// Save a token via PUT (still local_ca or acme_cf) then probe with blank cfDnsKey.
	cfgWithKey := loadCfg(t, cfgPath).Clone()
	cfgWithKey.LANHTTPS.CFDNSKey = "cf-saved-tok"
	ok(t, config.Save(cfgPath, cfgWithKey))
	s.ConfigStore().Invalidate()
	zSaved := doMap(t, s, http.MethodPost, "/api/lan-https/cf-zones", map[string]any{})
	savedZones, _ := zSaved["zones"].([]any)
	chk(t, zSaved["ok"] == true && len(savedZones) == 2 && savedZones[0].(map[string]any)["suggestedSubdomain"] == "home.example.com", "cf-zones saved fallback mismatch: ", zSaved)

	// Explicit empty prefix or useApex=true returns bare apex domain directly (example.com).
	zApex1 := doMap(t, s, http.MethodPost, "/api/lan-https/cf-zones", map[string]any{"prefix": ""})
	apexZones1, _ := zApex1["zones"].([]any)
	chk(t, zApex1["ok"] == true && len(apexZones1) == 2 && apexZones1[0].(map[string]any)["suggestedSubdomain"] == "example.com", "cf-zones empty prefix apex mismatch: ", zApex1)
	zApex2 := doMap(t, s, http.MethodPost, "/api/lan-https/cf-zones", map[string]any{"prefix": "", "useApex": true})
	apexZones2, _ := zApex2["zones"].([]any)
	chk(t, zApex2["ok"] == true && len(apexZones2) == 2 && apexZones2[0].(map[string]any)["suggestedSubdomain"] == "example.com", "cf-zones useApex mismatch: ", zApex2)

	// 8. Disable LAN HTTPS cleans up auto DNS rewrites, restores nas.home -> 192.168.1.20, and preserves saved CFDNSKey.
	dnsEng.reset()
	_ = doMap(t, s, http.MethodPut, "/api/lan-https", map[string]any{"enabled": false})
	added, deleted = dnsEng.reset()
	chk(t, slices.Contains(deleted, config.DNSRewriteRule{Domain: "singctl.home", Answer: "192.168.1.1"}) &&
		slices.Contains(added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}), "disable must clean auto rewrites and restore nas.home: del=", deleted, " add=", added)
	finalCfg := loadCfg(t, cfgPath)
	chk(t, !finalCfg.LANHTTPS.Enabled && finalCfg.LANHTTPS.CFDNSKey == "cf-saved-tok" &&
		slices.Contains(finalCfg.DNS.Rewrites, config.DNSRewriteRule{Domain: "custom.example.com", Answer: "198.51.100.5"}) &&
		slices.Contains(finalCfg.DNS.Rewrites, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}), "final config mismatch: ", finalCfg.DNS.Rewrites)
}
