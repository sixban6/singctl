// 文件职责：提供 singbox_test 包共享轻量测试替身、断言、并发竞赛辅助与 TarGz/脚本检查。
package singbox_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ulikunitz/xz"
	"singctl/internal/config"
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
		chk(t, strings.Contains(s, sub), "missing %q", sub)
	}
}
func noSub(t testing.TB, s string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		chk(t, !strings.Contains(s, b), "unexpected %q", b)
	}
}
func raceN(n int, fn func()) {
	var wg sync.WaitGroup
	for range n {
		wg.Go(fn)
	}
	wg.Wait()
}
func wFile(t testing.TB, path, body string, perm os.FileMode) {
	t.Helper()
	ok(t, os.MkdirAll(filepath.Dir(path), 0755))
	ok(t, os.WriteFile(path, []byte(body), perm))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

type recordedFWTxCall struct {
	Stdin, Name string
	Args        []string
}
type mockFWTxRunner struct {
	calls []recordedFWTxCall
	fn    func(stdin, name string, args ...string) ([]byte, error)
}

func (m *mockFWTxRunner) RunStdin(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, recordedFWTxCall{Stdin: stdin, Name: name, Args: append([]string(nil), args...)})
	if m.fn != nil {
		return m.fn(stdin, name, args...)
	}
	return nil, nil
}

type stubGatewayOrchestrator struct {
	applyCalls, teardownCalls int
	applyErr, teardownErr     error
}

func (s *stubGatewayOrchestrator) Apply(context.Context, config.GatewayConfig) error {
	s.applyCalls++
	return s.applyErr
}
func (s *stubGatewayOrchestrator) Teardown(context.Context) error {
	s.teardownCalls++
	return s.teardownErr
}
func runShSyntaxCheck(t *testing.T, name, script string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	ok(t, os.WriteFile(p, []byte(script), 0700))
	if out, err := exec.CommandContext(t.Context(), "/bin/sh", "-n", p).CombinedOutput(); err != nil {
		t.Fatalf("/bin/sh -n %s: %v\n%s", name, err, out)
	}
}
func stripMainInvocation(script string) string {
	var kept []string
	for line := range strings.SplitSeq(script, "\n") {
		if strings.TrimSpace(line) != "main" {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n") + "\n"
}
func writeMockExec(t *testing.T, binDir, name, body string) {
	wFile(t, filepath.Join(binDir, name), "#!/bin/sh\n"+body+"\n", 0755)
}
func buildSingBoxTarGz(t *testing.T, entryPath, content string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, f := range [][2]string{{entryPath, content}, {"LICENSE", "GPL-3.0\n"}} {
		_ = tw.WriteHeader(&tar.Header{Name: f[0], Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f[1]))})
		_, _ = tw.Write([]byte(f[1]))
	}
	_ = tw.Close()
	_ = gw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}
func buildSingBoxTarXz(t *testing.T, entryPath, content string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	xw, err := xz.NewWriter(&buf)
	ok(t, err)
	tw := tar.NewWriter(xw)
	for _, f := range [][2]string{{entryPath, content}, {"LICENSE", "GPL-3.0\n"}} {
		ok(t, tw.WriteHeader(&tar.Header{Name: f[0], Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f[1]))}))
		_, err = tw.Write([]byte(f[1]))
		ok(t, err)
	}
	ok(t, tw.Close())
	ok(t, xw.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}
