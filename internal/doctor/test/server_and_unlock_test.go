//go:build !lite

// 文件职责：覆盖服务端/客户端体检注册表、离线确定性探针、Web 终端 mTLS 证书保险库状态及流媒体/AI 解锁探测（非 lite 构建）。
package doctor_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/doctor"
	"singctl/internal/subhub"
)

func TestDoctorRegistry_ServerClientMtlsAndConcurrency(t *testing.T) {
	reg := doctor.NewRegistry()
	reg.Register(
		doctor.Check{ID: "srv-1", Scope: doctor.ScopeServer, Run: func(context.Context, *config.Config, doctor.Deps) []doctor.DoctorItem { return []doctor.DoctorItem{{Name: "S1", Category: "system", Status: "ok"}} }},
		doctor.Check{ID: "cli-1", Scope: doctor.ScopeClient, Run: func(context.Context, *config.Config, doctor.Deps) []doctor.DoctorItem { return []doctor.DoctorItem{{Name: "C1", Category: "network", Status: "warn"}} }},
		doctor.Check{ID: "srv-2", Scope: doctor.ScopeServer, Run: func(context.Context, *config.Config, doctor.Deps) []doctor.DoctorItem { return []doctor.DoctorItem{{Name: "S2", Category: "security", Status: "fail"}} }},
	)
	if sr := reg.RunScope(t.Context(), doctor.ScopeServer, nil, doctor.Deps{}, "healthy"); len(sr.Items) != 2 || sr.Items[0].Name != "S1" || sr.Score != 80 {
		t.Fatalf("server reg: %+v", sr)
	}
	if cr := reg.RunScope(t.Context(), doctor.ScopeClient, nil, doctor.Deps{}, "healthy"); len(cr.Items) != 1 || cr.Score != 95 {
		t.Fatalf("client reg: %+v", cr)
	}

	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	files := map[string][]byte{
		"/etc/os-release":                           []byte("PRETTY_NAME=\"Debian GNU/Linux 12\"\n"),
		"/proc/sys/net/ipv4/tcp_congestion_control": []byte("bbr\n"),
		constant.SingBoxConfigFile:                  []byte(`{"inbounds":[{"type":"hysteria2","tls":{"certificate_path":"/var/lib/caddy/node.example.com.crt"}}]}`),
	}
	deps := doctor.Deps{
		GOOS: "linux", GOARCH: "amd64", NumCPU: 4, Now: func() time.Time { return now },
		ReadFile:     func(p string) ([]byte, error) { if b, ok := files[p]; ok { return b, nil }; return nil, os.ErrNotExist },
		FileExists:   func(p string) bool { _, ok := files[p]; return ok || p == "/etc/caddy/Caddyfile" },
		FileNonEmpty: func(p string) bool { b, ok := files[p]; return ok && len(b) > 0 },
		DialTCP:      func(string, time.Duration) error { return nil },
		HTTPGetStatus: func(u string, _ time.Duration) (int, time.Duration, error) {
			if u == "http://"+subhub.DefaultListenAddr+"/healthz" || u == "https://cp.cloudflare.com/generate_204" {
				return http.StatusOK, 8 * time.Millisecond, nil
			}
			return 0, 0, errors.New("unexpected: " + u)
		},
		ProbeServerTLS:       func(string, int) (doctor.TLSPeerInfo, error) { return doctor.TLSPeerInfo{NotAfter: now.Add(60 * 24 * time.Hour), TLSVersion: "1.3"}, nil },
		ProbeRealitySNI:      func(string) (time.Duration, string, error) { return 6 * time.Millisecond, "1.3", nil },
		LookupValidCaddyCert: func(string) (string, string) { return "/var/lib/caddy/node.example.com.crt", "/var/lib/caddy/node.example.com.key" },
		IsServiceActive:      func(string) bool { return true },
		CheckMediaUnlock: func() *doctor.MediaUnlockReport {
			return &doctor.MediaUnlockReport{
				Direct: doctor.ExitProfile{Available: true, ExitIP: "198.51.100.10", ExitLoc: "LAX", OpenAI: doctor.ServiceUnlockStatus{Status: "unlocked", Region: "US"}, Netflix: doctor.ServiceUnlockStatus{Status: "unlocked"}},
				WARP:   doctor.ExitProfile{Available: true, ExitIP: "198.51.100.20", ExitLoc: "SJC", OpenAI: doctor.ServiceUnlockStatus{Status: "unlocked", Region: "US"}, Netflix: doctor.ServiceUnlockStatus{Status: "partially_unlocked"}},
			}
		},
	}
	srvCfg := &config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com", Sni: "www.example.com", WebAdmin: config.WebAdminConfig{Port: 8092, Path: "/sr/panel"}}}
	if !doctor.IsServerEnvironmentWithDeps(srvCfg, deps) {
		t.Fatal("IsServerEnvironmentWithDeps=false")
	}
	if sr := doctor.RunServerDoctorWithDeps(t.Context(), srvCfg, deps); sr.Score != 100 {
		t.Fatalf("healthy server score=%d items=%+v", sr.Score, sr.Items)
	}

	deg := deps
	deg.ReadFile = func(p string) ([]byte, error) {
		if p == constant.SingBoxConfigFile {
			return []byte(`{"inbounds":[{"type":"hysteria2","tls":{"certificate_path":"/var/lib/caddy/certificates/local/node.crt"}}]}`), nil
		}
		if p == "/proc/sys/net/ipv4/tcp_congestion_control" {
			return []byte("cubic\n"), nil
		}
		return deps.ReadFile(p)
	}
	deg.ProbeServerTLS = func(string, int) (doctor.TLSPeerInfo, error) { return doctor.TLSPeerInfo{NotAfter: now.Add(-24 * time.Hour), TLSVersion: "1.3"}, nil }
	deg.IsServiceActive = func(string) bool { return false }
	if dr := doctor.RunServerDoctorWithDeps(t.Context(), srvCfg, deg); dr.Score >= 60 {
		t.Fatalf("degraded score=%d", dr.Score)
	}

	cliCfg := &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://sub.example.com/api/v1"}}}
	if cr := doctor.RunClientDoctorWithDeps(t.Context(), cliCfg, deps); cr.Score != 100 {
		t.Fatalf("healthy client score=%d items=%+v", cr.Score, cr.Items)
	}
	if empty := doctor.RunClientDoctorWithDeps(t.Context(), &config.Config{}, deps); empty.Score >= 100 {
		t.Fatalf("empty subs client score=%d", empty.Score)
	}

	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			_ = doctor.RunServerDoctorWithDeps(t.Context(), srvCfg, deps)
			_ = doctor.RunClientDoctorWithDeps(t.Context(), cliCfg, deps)
		})
	}
	wg.Wait()

	// WebTerminal mTLS vault states
	base := t.TempDir()
	vaultDir, caddyDir := filepath.Join(base, "singctl/mtls"), filepath.Join(base, "caddy/mtls")
	origV, origC, origCA := constant.SingctlMtlsDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert
	t.Cleanup(func() { constant.SingctlMtlsDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert = origV, origC, origCA })
	constant.SingctlMtlsDir, constant.CaddyMtlsDir, constant.CaddyMtlsCACert = vaultDir, caddyDir, filepath.Join(vaultDir, "ca.crt")
	off := doctor.Deps{GOOS: "linux", GOARCH: "amd64", NumCPU: 2, ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }, DialTCP: deps.DialTCP, HTTPGetStatus: func(string, time.Duration) (int, time.Duration, error) { return http.StatusOK, time.Millisecond, nil }, ProbeRealitySNI: deps.ProbeRealitySNI, IsServiceActive: deps.IsServiceActive, CheckMediaUnlock: func() *doctor.MediaUnlockReport { return nil }}
	findMtls := func(rep *doctor.DoctorReport) (doctor.DoctorItem, bool) {
		for _, it := range rep.Items {
			if it.Name == "Web 终端 mTLS 证书" {
				return it, true
			}
		}
		return doctor.DoctorItem{}, false
	}
	if _, ok := findMtls(doctor.RunServerDoctorWithDeps(t.Context(), &config.Config{}, off)); ok {
		t.Fatal("disabled WebTerminal should omit mTLS item")
	}
	mCfg := &config.Config{Server: config.ServerConfig{WebTerminal: config.WebTerminalConfig{Enabled: true}}}
	if it, ok := findMtls(doctor.RunServerDoctorWithDeps(t.Context(), mCfg, off)); !ok || it.Status != "fail" || !strings.Contains(it.Detail, "singctl sr term install") {
		t.Fatalf("missing vault CA: %+v ok=%v", it, ok)
	}
	if err := deploy.SaveMtlsBundleToVault(map[string][]byte{"ca.crt": []byte("-----BEGIN CERTIFICATE-----\nVAULT-CA\n-----END CERTIFICATE-----\n")}); err != nil {
		t.Fatal(err)
	}
	mCfg.Server.WebTerminal.MtlsCA = "/etc/caddy/mtls/ca.crt"
	if it, ok := findMtls(doctor.RunServerDoctorWithDeps(t.Context(), mCfg, off)); !ok || it.Status != "warn" || !strings.Contains(it.Detail, "singctl sr sync") {
		t.Fatalf("legacy CA warn: %+v ok=%v", it, ok)
	}
	deploy.UpgradeLegacyMtlsConfig(mCfg)
	if it, ok := findMtls(doctor.RunServerDoctorWithDeps(t.Context(), mCfg, off)); !ok || it.Status != "ok" {
		t.Fatalf("upgraded CA: %+v ok=%v", it, ok)
	}
}

type mockUnlockRT string

func (m mockUnlockRT) RoundTrip(req *http.Request) (*http.Response, error) {
	mk := func(code int, body string) *http.Response {
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
	}
	u := req.URL.String()
	switch {
	case strings.Contains(u, "cdn-cgi/trace") && strings.Contains(u, "chatgpt.com") && m == "originals_and_blocked":
		return mk(403, "error code: 1020"), nil
	case strings.Contains(u, "cdn-cgi/trace"):
		return mk(200, "ip=198.51.100.10\nloc=US\n"), nil
	case strings.Contains(u, "netflix.com/title/81280792"):
		if m == "unlocked" {
			return mk(200, "ok"), nil
		}
		return mk(404, "not available"), nil
	case strings.Contains(u, "netflix.com/title/80018499"):
		if m == "originals_and_blocked" {
			return mk(200, "originals ok"), nil
		}
		return mk(403, "blocked"), nil
	case strings.Contains(u, "youtube.com/premium"):
		if m == "originals_and_blocked" {
			return mk(200, "Premium is not available in your country"), nil
		}
		return mk(200, "YouTube Premium"), nil
	case strings.Contains(u, "disneyplus.com"):
		if m == "originals_and_blocked" {
			return mk(403, "forbidden"), nil
		}
		return mk(200, "Disney+"), nil
	case strings.Contains(u, "google.com/search") && m == "captcha":
		return mk(429, "detected unusual traffic"), nil
	default:
		return mk(200, "search results"), nil
	}
}

func TestMediaUnlockDiagnostics_And_ReportFormatting(t *testing.T) {
	t.Parallel()
	p1 := doctor.RunExitDiagnostics("direct", &http.Client{Transport: mockUnlockRT("unlocked")}, false)
	if p1.ExitIP != "198.51.100.10" || p1.ExitLoc != "US" || p1.OpenAI.Status != "unlocked" || p1.Netflix.Status != "unlocked" || p1.YouTube.Status != "unlocked" || p1.Disney.Status != "unlocked" || p1.Google.Status != "unlocked" {
		t.Fatalf("unlocked: %+v", p1)
	}
	p2 := doctor.RunExitDiagnostics("warp", &http.Client{Transport: mockUnlockRT("originals_and_blocked")}, true)
	if p2.OpenAI.Status != "locked" || p2.Netflix.Status != "partially_unlocked" || p2.YouTube.Status != "locked" || p2.Disney.Status != "locked" || doctor.FormatProfileSummary(&p2) == "" {
		t.Fatalf("restricted: %+v", p2)
	}
	if p3 := doctor.RunExitDiagnostics("direct", &http.Client{Transport: mockUnlockRT("captcha")}, false); p3.Google.Status != "warn" {
		t.Fatalf("captcha: %+v", p3.Google)
	}
	if doctor.IsServerEnvironment(&config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com"}}) || !doctor.IsServerEnvironment(&config.Config{Server: config.ServerConfig{NodeDomain: "us1.example.com"}}) {
		t.Fatal("IsServerEnvironment mismatch")
	}
	rep := &doctor.DoctorReport{Items: []doctor.DoctorItem{{Category: "system", Name: "BBR", Status: "ok"}, {Category: "network", Name: "Google", Status: "warn"}}}
	doctor.FinalizeReport(rep, "all good")
	if rep.Score <= 0 || rep.Score >= 100 {
		t.Fatalf("score=%d", rep.Score)
	}
	doctor.PrintDoctorReport(rep)
}
