package test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/daemon"

	"github.com/ulikunitz/xz"
)

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func chk(t testing.TB, cond bool, msg string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(msg, args...)
	}
}
func hasAll(t testing.TB, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		chk(t, strings.Contains(s, sub), "missing %q in %q", sub, s)
	}
}
func noSub(t testing.TB, s string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		chk(t, !strings.Contains(s, b), "unexpected %q in %q", b, s)
	}
}
func freeAddr(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	a := l.Addr().String()
	_ = l.Close()
	return a
}
func withTestPaths(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	daemon.PidFilePathOverride, daemon.StateFilePathOverride, daemon.DaemonLogPathOverride = filepath.Join(d, daemon.PidFileName), filepath.Join(d, daemon.StateFileName), filepath.Join(d, "singctl-daemon.log")
	t.Cleanup(func() {
		daemon.PidFilePathOverride, daemon.StateFilePathOverride, daemon.DaemonLogPathOverride = "", "", ""
	})
}
func encodeURISub(lines ...string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}
func startSubMockServer(t *testing.T, payload string, headers ...string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		_, _ = w.Write([]byte(payload))
	}))
	t.Cleanup(ts.Close)
	return ts
}
func startJSONMockServer(t *testing.T, v any) *httptest.Server {
	t.Helper()
	b, _ := json.Marshal(v)
	return startSubMockServer(t, string(b), "Content-Type", "application/json")
}
func writeExec(t testing.TB, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	ok(t, os.MkdirAll(filepath.Dir(p), 0755))
	ok(t, os.WriteFile(p, []byte(body), 0755))
}
func makeArchiveBytes(isZip bool, files map[string]string, mode ...int64) []byte {
	var buf bytes.Buffer
	if isZip {
		zw := zip.NewWriter(&buf)
		for n, c := range files {
			w, _ := zw.Create(n)
			_, _ = w.Write([]byte(c))
		}
		_ = zw.Close()
		return buf.Bytes()
	}
	m := append(mode, 0o755)[0]
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for n, c := range files {
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: m, Size: int64(len(c))})
		_, _ = tw.Write([]byte(c))
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}
func makeTarXzBytes(t testing.TB, files map[string]string, mode ...int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	m := append(mode, 0o755)[0]
	xw, err := xz.NewWriter(&buf)
	ok(t, err)
	tw := tar.NewWriter(xw)
	for n, c := range files {
		ok(t, tw.WriteHeader(&tar.Header{Name: n, Mode: m, Size: int64(len(c))}))
		_, err := tw.Write([]byte(c))
		ok(t, err)
	}
	ok(t, tw.Close())
	ok(t, xw.Close())
	return buf.Bytes()
}
func runSh(t *testing.T, shBin, script string, env []string, args ...string) (string, error) {
	t.Helper()
	shBin = cmp.Or(shBin, "sh")
	c := exec.CommandContext(t.Context(), shBin, append([]string{"-c", script, shBin}, args...)...)
	if env != nil {
		c.Env = env
	}
	out, err := c.CombinedOutput()
	return string(out), err
}
func runInst(t *testing.T, shBin, extraEnv, body string, args ...string) (string, error) {
	t.Helper()
	installSh, _ := filepath.Abs("../install.sh")
	return runSh(t, shBin, "set -e; export SINGCTL_INSTALL_LIB_ONLY=1 "+extraEnv+"; . \""+installSh+"\"; "+body, nil, args...)
}
func decMap(r *http.Request) map[string]any {
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	return m
}
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	ok(t, err)
	os.Stdout = w
	defer func() { os.Stdout = orig }()
	fn()
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}
