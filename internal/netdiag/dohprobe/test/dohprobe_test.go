// 文件职责：覆盖 dohprobe 两阶段流量差分、双栈关联、Anycast 防误报、ClashAPI 接入与并发竞态测试。
package dohprobe_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"singctl/internal/netdiag"
	"singctl/internal/netdiag/dohprobe"
	"singctl/internal/singbox/clashapi"
)

func TestHelpers_And_SkipGuards(t *testing.T) {
	if dohprobe.NormalizeIPString("[fd00:1::50%eth0]") != "fd00:1::50" || dohprobe.NormalizeIPString("bad") != "" {
		t.Fatal("NormalizeIPString failed")
	}
	if !dohprobe.IsPrivateLANAddr("192.168.1.50") || !dohprobe.IsPrivateLANAddr("fd00:1::50") {
		t.Fatal("expected LAN addrs recognized")
	}
	for _, s := range []string{"", "127.0.0.1", "::1", "100.64.0.10", "fd7a:115c:a1e0::1", "198.51.100.20"} {
		if dohprobe.IsPrivateLANAddr(s) {
			t.Fatalf("%q must not be private LAN", s)
		}
	}
	if dohprobe.NormalizeDNSOrgFamily("Google Public DNS", "203.0.113.8") != "google" ||
		dohprobe.NormalizeDNSOrgFamily("", "1.1.1.1") != "cloudflare" ||
		dohprobe.NormalizeDNSOrgFamily("Alibaba Cloud", "223.5.5.5") != "alibaba" {
		t.Fatal("NormalizeDNSOrgFamily mismatch")
	}

	p := dohprobe.NewProber(dohprobe.Deps{
		ClashConnections:  func(context.Context) ([]dohprobe.ClashConn, error) { return nil, errors.New("offline") },
		GatewayEDNSProber: func(context.Context) (*netdiag.DNSResolverProfile, error) { return nil, errors.New("offline") },
	})
	for _, tc := range []struct{ remote, xff, want string }{
		{"127.0.0.1:54321", "192.168.1.88, 127.0.0.1", "192.168.1.88"},
		{"192.168.1.77:51000", "192.168.1.1", "192.168.1.77"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/dns/browser-doh", nil)
		req.RemoteAddr = tc.remote
		req.Header.Set("X-Forwarded-For", tc.xff)
		if got := p.ResolveClientIP(req); got != tc.want {
			t.Fatalf("ResolveClientIP(%s)=%q want %q", tc.remote, got, tc.want)
		}
	}

	if r := p.Check(t.Context(), "100.64.0.10", true, dohprobe.CheckRequest{}); r.Status != "skipped_remote" || !r.ViaTailscale || r.IsLANClient {
		t.Fatalf("tailscale skip: %+v", r)
	}
	if r := p.Check(t.Context(), "127.0.0.1", false, dohprobe.CheckRequest{}); r.Status != "skipped_remote" || r.ViaTailscale || r.IsLANClient {
		t.Fatalf("loopback skip: %+v", r)
	}
	if r := p.Check(t.Context(), "192.168.1.50", false, dohprobe.CheckRequest{}); r.Status != "unavailable" || r.Confidence != "none" {
		t.Fatalf("unavailable guard: %+v", r)
	}
}

func TestProber_DetectionCases(t *testing.T) {
	ctx := t.Context()
	cleanProber := dohprobe.NewProber(dohprobe.Deps{
		ClashConnections: func(context.Context) ([]dohprobe.ClashConn, error) {
			return []dohprobe.ClashConn{{SourceIP: "192.168.1.50", DestIP: "198.51.100.20", DestPort: "443", Host: "api.example.com", Network: "tcp", Rule: "Match"}}, nil
		},
		GatewayEDNSProber: func(context.Context) (*netdiag.DNSResolverProfile, error) {
			return &netdiag.DNSResolverProfile{IP: "198.51.100.1", CountryCode: "US", ISP: "Google LLC"}, nil
		},
	})
	if r := cleanProber.Check(ctx, "192.168.1.50", false, dohprobe.CheckRequest{
		BrowserSamples: []dohprobe.EDNSSample{{DNSIP: "203.0.113.8", CountryCode: "US", ISP: "Google Public DNS"}}, BrowserProbeAttempted: 2,
	}); r.Status != "clean" {
		t.Fatalf("same Google org expected clean, got %+v", r)
	}

	siblingProber := dohprobe.NewProber(dohprobe.Deps{
		PeerIPsForMAC: func(_ context.Context, ip string) []string {
			if ip == "192.168.1.50" {
				return []string{"fd00:1::50"}
			}
			return nil
		},
		ClashConnections: func(context.Context) ([]dohprobe.ClashConn, error) {
			return []dohprobe.ClashConn{
				{SourceIP: "192.168.1.99", DestIP: "8.8.8.8", DestPort: "443", Host: "dns.google", Network: "tcp"},
				{SourceIP: "fd00:1::50", DestIP: "1.1.1.1", DestPort: "443", Network: "tcp", Rule: "REJECT"},
			}, nil
		},
		GatewayEDNSProber: func(context.Context) (*netdiag.DNSResolverProfile, error) {
			return &netdiag.DNSResolverProfile{IP: "198.51.100.2", CountryCode: "SG", ISP: "Cloudflare, Inc."}, nil
		},
	})
	if r := siblingProber.Check(ctx, "192.168.1.50", false, dohprobe.CheckRequest{BrowserProbeAttempted: 2}); r.Status != "detected" || r.Confidence != "high" || r.DetectedProvider != "Cloudflare DoH" || len(r.MatchedEndpoints) != 1 || r.MatchedEndpoints[0].SourceIP != "fd00:1::50" {
		t.Fatalf("sibling IPv6 DoH: %+v", r)
	}
	if r := siblingProber.Check(ctx, "192.168.1.55", false, dohprobe.CheckRequest{BrowserProbeAttempted: 2}); r.Status != "clean" {
		t.Fatalf("isolated device: %+v", r)
	}

	ednsOnly := dohprobe.NewProber(dohprobe.Deps{
		ClashConnections: func(context.Context) ([]dohprobe.ClashConn, error) { return nil, nil },
		GatewayEDNSProber: func(context.Context) (*netdiag.DNSResolverProfile, error) {
			return &netdiag.DNSResolverProfile{IP: "198.51.100.1", CountryCode: "JP", ISP: "Google LLC"}, nil
		},
	})
	for _, tc := range []struct {
		name, status, conf, provider string
		req                          dohprobe.CheckRequest
	}{
		{"conflict", "detected", "medium", "", dohprobe.CheckRequest{BrowserProbeAttempted: 2, BrowserProbeFailed: 2}},
		{"cn_leak", "suspected", "", "AliDNS", dohprobe.CheckRequest{BrowserSamples: []dohprobe.EDNSSample{{DNSIP: "203.0.113.114", CountryCode: "CN", ISP: "AliDNS"}}, BrowserProbeAttempted: 2}},
		{"mismatch", "suspected", "medium", "", dohprobe.CheckRequest{BrowserSamples: []dohprobe.EDNSSample{{DNSIP: "203.0.113.9", CountryCode: "CH", ISP: "Quad9"}}, BrowserProbeAttempted: 2}},
	} {
		r := ednsOnly.Check(ctx, "192.168.1.50", false, tc.req)
		if r.Status != tc.status || (tc.conf != "" && r.Confidence != tc.conf) || (tc.provider != "" && r.DetectedProvider != tc.provider) {
			t.Fatalf("%s: got %+v", tc.name, r)
		}
	}
}

func TestProber_TwoPhaseDelta_And_Race(t *testing.T) {
	var mu sync.Mutex
	upBytes, downBytes := int64(2000), int64(3000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"version":"1.14.0"}`))
		case "/connections":
			mu.Lock()
			u, d := upBytes, downBytes
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []map[string]any{{"id": "k1", "upload": u, "download": d, "rule": "RuleSet", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.50", "destinationIP": "8.8.4.4", "destinationPort": "443", "host": "dns.google"}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := dohprobe.NewProber(dohprobe.Deps{
		SingBoxRunning: func() bool { return true },
		ClashClient:    clashapi.NewClient(clashapi.Options{Endpoints: []string{srv.URL}}),
		PeerIPsForMAC:  func(context.Context, string) []string { return nil },
		GatewayEDNSProber: func(context.Context) (*netdiag.DNSResolverProfile, error) {
			return &netdiag.DNSResolverProfile{IP: "198.51.100.1", CountryCode: "US", ISP: "Google LLC"}, nil
		},
	})
	ctx := t.Context()

	b1 := p.Check(ctx, "192.168.1.50", false, dohprobe.CheckRequest{Phase: "begin"})
	mu.Lock()
	upBytes += 12
	downBytes += 12
	mu.Unlock()
	if f1 := p.Check(ctx, "192.168.1.50", false, dohprobe.CheckRequest{Phase: "finish", ProbeID: b1.ProbeID, BrowserSamples: []dohprobe.EDNSSample{{DNSIP: "203.0.113.8", CountryCode: "US", ISP: "Google LLC"}}, BrowserProbeAttempted: 3}); b1.Status != "pending" || b1.ProbeID == "" || f1.Status != "clean" || f1.IdleLeftoverCount != 1 {
		t.Fatalf("idle delta failed: b1=%+v f1=%+v", b1, f1)
	}

	b2 := p.Check(ctx, "192.168.1.50", false, dohprobe.CheckRequest{Phase: "begin"})
	mu.Lock()
	upBytes += 480
	downBytes += 720
	mu.Unlock()
	if f2 := p.Check(ctx, "192.168.1.50", false, dohprobe.CheckRequest{Phase: "finish", ProbeID: b2.ProbeID, BrowserSamples: []dohprobe.EDNSSample{{DNSIP: "203.0.113.8", CountryCode: "US", ISP: "Google LLC"}}, BrowserProbeAttempted: 3}); f2.Status != "detected" || f2.DetectedProvider != "Google Public DoH" {
		t.Fatalf("active growth failed: %+v", f2)
	}

	var wg sync.WaitGroup
	for i := range 8 {
		addr := "192.168.1." + string(rune('2'+i)) + "0"
		wg.Go(func() {
			b := p.Check(ctx, addr, false, dohprobe.CheckRequest{Phase: "begin"})
			_ = p.Check(ctx, addr, false, dohprobe.CheckRequest{Phase: "finish", ProbeID: b.ProbeID})
		})
	}
	wg.Wait()
}
