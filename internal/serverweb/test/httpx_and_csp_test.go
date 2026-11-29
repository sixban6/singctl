// 文件职责：合并验证 serverweb 接入 common/httpx 的请求体上限/畸形 JSON 拦截、严格零外联 CSP 安全头与静态缓存契约。
package serverweb_test

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"singctl/internal/common/httpx"
	"singctl/internal/serverweb"
	"singctl/internal/testkit"
)

var scriptTagRE = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)

func TestServerWeb_HTTPXBodyLimitsAndStrictCSP(t *testing.T) {
	srv, tmpDir := testkit.NewTestServerWeb(t, func(o *serverweb.Options) {
		o.SingBoxConfigPath = filepath.Join(filepath.Dir(o.ConfigPath), "config.json")
	})
	testkit.WriteFile0600(t, filepath.Join(tmpDir, "config.json"), []byte(`{"inbounds":[]}`))

	oversized := `{"sni":"` + strings.Repeat("a", int(httpx.DefaultMaxBodyBytes)+1024) + `.example.com"}`
	for _, tc := range []struct {
		method, path, ct, body string
		wantCode               int
	}{
		{http.MethodPut, "/api/server/sni", "text/plain", `{"sni":"www.example.com"}`, http.StatusUnsupportedMediaType},
		{http.MethodPut, "/api/server/sni", "application/json", oversized, http.StatusRequestEntityTooLarge},
		{http.MethodPut, "/api/server/sni", "application/json", `{"sni":"www.example.com"}{"injected":true}`, http.StatusBadRequest},
		{http.MethodPost, "/api/server/backup/restore", "application/json", `{"passphrase":"StrongPass#2026","data":"` + strings.Repeat("x", int(httpx.DefaultMaxBodyBytes)+1024) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		testkit.AssertStatus(t, testkit.DoJSONReq(t, srv.Mux, tc.method, tc.path, tc.body, "Content-Type", tc.ct, "RemoteAddr", "127.0.0.1:41000", "Authorization", "Basic b3BzYWRtaW46UGFzc3dvcmQxMjM="), tc.wantCode)
	}

	srv.SniffTracker().Observe("198.51.100.77", "TLS/443 握手探测", "masqueraded", 4)
	snap := testkit.DecodeJSONMap(t, testkit.CheckResp(t, testkit.DoServerReq(t, srv, http.MethodGet, "/api/server/telemetry/snapshot", nil), http.StatusOK))
	if sn, _ := snap["sniffing"].(map[string]any); sn == nil || sn["totalSniffIPs"] != float64(1) {
		t.Fatalf("unexpected sniffing=%v", snap["sniffing"])
	}

	rec := testkit.DoJSONReq(t, srv.Mux, http.MethodGet, "/", nil)
	testkit.AssertStatus(t, rec, http.StatusOK)
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control=%q", cc)
	}
	html := rec.Body.String()
	idx := strings.Index(html, "assets/")
	if idx < 0 {
		t.Fatal("missing assets/ in index.html")
	}
	assetPath := "/" + html[idx:idx+strings.IndexAny(html[idx:], `"' >`)]
	assetRec := testkit.DoJSONReq(t, srv.Mux, http.MethodGet, assetPath, nil)
	if testkit.AssertStatus(t, assetRec, http.StatusOK); assetRec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("immutable Cache-Control=%q", assetRec.Header().Get("Cache-Control"))
	}

	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "connect-src 'self'", "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
	if strings.Contains(csp, "'unsafe-eval'") || strings.Contains(csp, "https://") {
		t.Errorf("CSP unsafe/external: %q", csp)
	}
	for seg := range strings.SplitSeq(csp, ";") {
		if seg = strings.TrimSpace(seg); strings.HasPrefix(seg, "script-src") && strings.Contains(seg, "'unsafe-inline'") {
			t.Errorf("script-src unsafe-inline: %q", seg)
		}
	}
	for _, m := range scriptTagRE.FindAllStringSubmatch(html, -1) {
		if !strings.Contains(strings.ToLower(m[1]), "src=") && strings.TrimSpace(m[2]) != "" {
			t.Error("index.html must not contain inline <script>")
		}
	}
	apiRec := testkit.DoJSONReq(t, srv.Mux, http.MethodGet, "/api/server/status", nil)
	if apiRec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP on API response")
	}
	for _, hdr := range [][2]string{{"X-Content-Type-Options", "nosniff"}, {"X-Frame-Options", "DENY"}, {"Referrer-Policy", "no-referrer"}} {
		if rec.Header().Get(hdr[0]) != hdr[1] || apiRec.Header().Get(hdr[0]) != hdr[1] {
			t.Errorf("hdr %s mismatch", hdr[0])
		}
	}
}
