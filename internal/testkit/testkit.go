// 文件职责：提供控制面与集成测试共享的临时配置、Web 实例构造、HTTP JSON 请求与响应断言辅助函数。
package testkit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/serverweb"
	"singctl/internal/webui"
)

// WriteFile0600 writes data with 0600 permissions, creating parent directories if needed.
func WriteFile0600(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// NewTempConfig creates a temp directory and persists cfg to singctl.yaml with 0600 permissions.
func NewTempConfig(t *testing.T, cfg *config.Config) string {
	t.Helper()
	if cfg == nil {
		cfg = &config.Config{}
	}
	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("save temp config %s: %v", cfgPath, err)
	}
	return cfgPath
}

// NewTempConfigYAML creates a temp directory and writes raw YAML to singctl.yaml with 0600 permissions.
func NewTempConfigYAML(t *testing.T, rawYAML string) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	WriteFile0600(t, cfgPath, []byte(rawYAML))
	return cfgPath
}

// NewTestWebUI creates a webui.Server wired to a temp singctl.yaml (if ConfigPath is unset) and safe test defaults.
func NewTestWebUI(t *testing.T, mutators ...func(*webui.Options)) (*webui.Server, string) {
	t.Helper()
	opts := webui.Options{
		SkipAdGuardProbeForTest: true,
		DisableAuditIPC:         true,
	}
	for _, fn := range mutators {
		if fn != nil {
			fn(&opts)
		}
	}
	if opts.ConfigPath == "" && opts.ConfigStore == nil {
		opts.ConfigPath = NewTempConfig(t, &config.Config{})
	}
	return webui.New(opts), opts.ConfigPath
}

// NewTestServerWeb creates a serverweb.Server isolated in a temp dir and closes its limiter on cleanup.
func NewTestServerWeb(t *testing.T, mutators ...func(*serverweb.Options)) (*serverweb.Server, string) {
	t.Helper()
	tmpDir := t.TempDir()
	opts := serverweb.Options{
		ConfigPath:    filepath.Join(tmpDir, "singctl.yaml"),
		SubStoreDir:   filepath.Join(tmpDir, "sub-store"),
		FleetFilePath: filepath.Join(tmpDir, "fleet.yaml"),
		BanFilePath:   filepath.Join(tmpDir, ".serverweb_bans.json"),
		AuditFilePath: filepath.Join(tmpDir, ".serverweb_audit.json"),
		Username:      "opsadmin",
		Password:      "Password123",
	}
	for _, fn := range mutators {
		if fn != nil {
			fn(&opts)
		}
	}
	if opts.ConfigPath != "" {
		if _, err := os.Stat(opts.ConfigPath); os.IsNotExist(err) {
			WriteFile0600(t, opts.ConfigPath, []byte("server:\n  node_domain: \"node.example.com\"\n  substore_domain: \"sub.example.com\"\n"))
		}
	}
	srv := serverweb.New(opts)
	t.Cleanup(srv.Limiter().Close)
	srv.SniffTracker().EnableSystemProbe = false
	return srv, tmpDir
}

func buildReqBody(t *testing.T, method, path string, body any) io.Reader {
	t.Helper()
	switch v := body.(type) {
	case nil:
		return nil
	case string:
		if v == "" {
			return nil
		}
		return strings.NewReader(v)
	case []byte:
		if len(v) == 0 {
			return nil
		}
		return bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %s %s body: %v", method, path, err)
		}
		return bytes.NewReader(b)
	}
}

// DoJSONReq executes an HTTP request against handler with optional JSON/raw body and key-value headers.
func DoJSONReq(t *testing.T, handler http.Handler, method, path string, body any, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	if len(headers)%2 != 0 {
		t.Fatalf("DoJSONReq headers must be key/value pairs, got %d args", len(headers))
	}
	req := httptest.NewRequest(method, path, buildReqBody(t, method, path, body))
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		if strings.EqualFold(headers[i], "RemoteAddr") {
			req.RemoteAddr = headers[i+1]
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// DoWebUIReq sends an HTTP request to webui.Server with X-Requested-With and optional Bearer token.
func DoWebUIReq(t *testing.T, srv *webui.Server, method, path string, body any, token ...string) *httptest.ResponseRecorder {
	t.Helper()
	var hdrs []string
	if method != http.MethodGet && method != http.MethodHead {
		hdrs = append(hdrs, "X-Requested-With", "SingCtlWebUI")
	}
	if len(token) > 0 && token[0] != "" {
		hdrs = append(hdrs, "Authorization", "Bearer "+token[0])
	}
	return DoJSONReq(t, srv.Mux, method, path, body, hdrs...)
}

// DoServerReq sends a Basic-Auth loopback HTTP request to serverweb.Server.
func DoServerReq(t *testing.T, srv *serverweb.Server, method, path string, body any, creds ...string) *httptest.ResponseRecorder {
	t.Helper()
	user, pass := "opsadmin", "Password123"
	if len(creds) >= 2 {
		user, pass = creds[0], creds[1]
	}
	req := httptest.NewRequest(method, path, buildReqBody(t, method, path, body))
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	req.RemoteAddr = "127.0.0.1:41000"
	rec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(rec, req)
	return rec
}

// AssertStatus fails immediately if rec.Code != wantCode.
func AssertStatus(t *testing.T, rec *httptest.ResponseRecorder, wantCode int) {
	t.Helper()
	if rec.Code != wantCode {
		t.Fatalf("status=%d, want %d; body=%s", rec.Code, wantCode, rec.Body.String())
	}
}

// DecodeJSONMap unmarshals rec.Body into a map[string]any.
func DecodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	return DecodeJSON[map[string]any](t, rec)
}

// DecodeJSON unmarshals rec.Body into T.
func DecodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON into %T: %v; body=%s", out, err, rec.Body.String())
	}
	return out
}

// AssertPerm0600 fails if any path does not exist or lacks 0600 permissions.
func AssertPerm0600(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("file %s stat=(%v,%v), want 0600", p, fi, err)
		}
	}
}

// AssertNoErr fails immediately if err != nil.
func AssertNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// CheckResp asserts HTTP status wantCode and that rec.Body contains all substrs, returning rec.
func CheckResp(t *testing.T, rec *httptest.ResponseRecorder, wantCode int, substrs ...string) *httptest.ResponseRecorder {
	t.Helper()
	AssertStatus(t, rec, wantCode)
	body := rec.Body.String()
	for _, sub := range substrs {
		if !strings.Contains(body, sub) {
			t.Fatalf("body missing %q; body=%s", sub, body)
		}
	}
	return rec
}
