package tailscale_upgrade_e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"singctl/internal/tailscale"
)

const e2eImageTag = "singctl-openwrt24-e2e:local"

func TestTailscaleUpgradeOpenWrtE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt Tailscale Upgrade Docker E2E in -short mode")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed, skipping E2E test")
	}
	ctx := t.Context()
	if out, err := exec.CommandContext(ctx, "docker", "info").CombinedOutput(); err != nil {
		t.Skipf("docker daemon unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	workDir := t.TempDir()
	repoRoot, _ := filepath.Abs("../../..")
	if exec.CommandContext(ctx, "docker", "image", "inspect", e2eImageTag).Run() != nil {
		mustRun(t, ctx, "docker", "build", "-t", e2eImageTag, filepath.Join(repoRoot, "test", "docker_env"))
	}
	archOut, targetArch := strings.ToLower(mustRun(t, ctx, "docker", "image", "inspect", "--format", "{{.Architecture}}", e2eImageTag)), runtime.GOARCH
	if strings.Contains(archOut, "arm64") || strings.Contains(archOut, "aarch64") {
		targetArch = "arm64"
	} else if strings.Contains(archOut, "amd64") || strings.Contains(archOut, "x86_64") {
		targetArch = "amd64"
	}

	singctlBin := filepath.Join(workDir, "singctl")
	buildGoBinary(t, ctx, repoRoot, targetArch, "", singctlBin, "./cmd/singctl")
	toolsDir := writeMockSources(t, workDir)
	good194, good1104, crash11048, mockSrv := filepath.Join(workDir, "ts-1.94.2"), filepath.Join(workDir, "ts-1.104.7"), filepath.Join(workDir, "ts-1.104.8"), filepath.Join(workDir, "mock-gh")
	buildGoBinary(t, ctx, toolsDir, targetArch, "-s -w -X main.FakeVersion=1.94.2 -X main.CrashDaemon=false", good194, "./fakets")
	buildGoBinary(t, ctx, toolsDir, targetArch, "-s -w -X main.FakeVersion=1.104.7 -X main.CrashDaemon=false", good1104, "./fakets")
	buildGoBinary(t, ctx, toolsDir, targetArch, "-s -w -X main.FakeVersion=1.104.8 -X main.CrashDaemon=true", crash11048, "./fakets")
	buildGoBinary(t, ctx, toolsDir, targetArch, "-s -w", mockSrv, "./mockgh")

	cName := fmt.Sprintf("sc-ts-upg-%d", time.Now().UnixNano()%1000000)
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", cName).Run()
	})
	mustRun(t, ctx, "docker", "run", "-d", "--name", cName,
		"-v", singctlBin+":/usr/bin/singctl:ro", "-v", good194+":/opt/bins/tailscaled-1.94.2:ro",
		"-v", good1104+":/opt/bins/tailscaled-1.104.7:ro", "-v", crash11048+":/opt/bins/tailscaled-1.104.8:ro",
		"-v", mockSrv+":/usr/bin/mock-gh:ro", e2eImageTag, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /etc/singctl /var/run/tailscale && exec sleep 3600")

	mustExec(t, ctx, cName, fmt.Sprintf("cat > /etc/init.d/tailscale <<'INITEOF'\n#!/bin/sh\nPIDFILE=/var/run/tailscale/fake.pid\ncase \"$1\" in\n  start) mkdir -p /var/run/tailscale; /usr/sbin/tailscaled --socket=/var/run/tailscale/tailscaled.sock --port=41641 </dev/null >/tmp/fake-tsd.log 2>&1 &; echo \"$!\" > \"$PIDFILE\" ;;\n  stop) [ -f \"$PIDFILE\" ] && { PID=$(cat \"$PIDFILE\" 2>/dev/null || true); [ -n \"$PID\" ] && kill \"$PID\" 2>/dev/null || true; rm -f \"$PIDFILE\"; }; killall -9 tailscaled 2>/dev/null || true ;;\n  *) exit 1 ;;\nesac\nINITEOF\nchmod 755 /etc/init.d/tailscale\nprintf \"subs: []\\n\" > /etc/singctl/singctl.yaml && chmod 600 /etc/singctl/singctl.yaml\ncp /opt/bins/tailscaled-1.94.2 /usr/sbin/tailscaled && chmod 755 /usr/sbin/tailscaled && ln -sf tailscaled /usr/sbin/tailscale\n/etc/init.d/tailscale start\nmock-gh -arch %s -ca /tmp/e2e-ca.pem -good /opt/bins/tailscaled-1.104.7 -bad /opt/bins/tailscaled-1.104.8 </dev/null >/tmp/mock-gh.log 2>&1 &\ni=0; while [ \"$i\" -lt 20 ]; do [ -f /tmp/e2e-ca.pem ] && [ -S /var/run/tailscale/tailscaled.sock ] && break; sleep 1; i=$((i+1)); done\ngrep -q \"api.github.com\" /etc/hosts || printf \"\\n127.0.0.1 api.github.com\\n\" >> /etc/hosts\n[ -f /tmp/e2e-ca.pem ] && [ -S /var/run/tailscale/tailscaled.sock ]", targetArch))
	if ver := strings.TrimSpace(mustExec(t, ctx, cName, "/usr/sbin/tailscale version")); ver != "1.94.2" {
		t.Fatalf("baseline version=%q, want 1.94.2", ver)
	}

	// Scenario 1: Happy path (--no-wait, zero TMPDIR) -> 1.104.7 Running, 0600 state
	handoff := mustExec(t, ctx, cName, `set -e; mkdir -p /tmp/e2e-tmpdir; out=$(SSL_CERT_FILE=/tmp/e2e-ca.pem TMPDIR=/tmp/e2e-tmpdir singctl --config /etc/singctl/singctl.yaml ts update --no-wait); printf '%s\n' "$out"; [ "$(ls -A /tmp/e2e-tmpdir | wc -l)" = "0" ]`)
	if !strings.Contains(handoff, tailscale.TailscaleSwapHandoffMarker) {
		t.Fatalf("missing handoff marker: %s", handoff)
	}
	st := waitContainerStateTerminal(t, ctx, cName, 25*time.Second)
	if st.Phase != tailscale.UpgradePhaseSucceeded || st.RolledBack {
		t.Fatalf("Scenario 1 expected succeeded, got %+v\n%s", st, st.LogTail)
	}
	for _, chk := range [][2]string{{"/usr/sbin/tailscale version", "1.104.7"}, {"readlink /usr/sbin/tailscale", "tailscaled"}, {"ls -a /usr/sbin | grep '^\\.tailscale' || true", ""}} {
		if got := strings.TrimSpace(mustExec(t, ctx, cName, chk[0])); got != chk[1] {
			t.Fatalf("Scenario 1 %q = %q, want %q", chk[0], got, chk[1])
		}
	}
	if !strings.Contains(mustExec(t, ctx, cName, "/usr/sbin/tailscale --socket=/var/run/tailscale/tailscaled.sock status --json"), `"Running"`) || !strings.HasPrefix(strings.TrimSpace(mustExec(t, ctx, cName, "ls -l /tmp/singctl-ts-upgrade.state | awk '{print $1}'")), "-rw-------") {
		t.Fatal("Scenario 1 status/0600 check failed")
	}

	// Scenario 2: Crashing 1.104.8 auto-rollback to 1.94.2 Running
	mustExec(t, ctx, cName, "set -e; /etc/init.d/tailscale stop; rm -f /tmp/singctl-ts-upgrade.state /tmp/singctl-ts-upgrade.log /tmp/singctl-ts-upgrade.lock; cp /opt/bins/tailscaled-1.94.2 /usr/sbin/tailscaled && chmod 755 /usr/sbin/tailscaled && ln -sf tailscaled /usr/sbin/tailscale; /etc/init.d/tailscale start; i=0; while [ \"$i\" -lt 10 ]; do [ -S /var/run/tailscale/tailscaled.sock ] && break; sleep 1; i=$((i+1)); done; touch /tmp/mock-mode-bad")
	if rbOut, rbErr := execIn(ctx, cName, "SSL_CERT_FILE=/tmp/e2e-ca.pem singctl --config /etc/singctl/singctl.yaml ts update --timeout 6"); rbErr == nil {
		t.Fatalf("Scenario 2 expected rollback error: %s", rbOut)
	}
	var stRB tailscale.UpgradeState
	if json.Unmarshal([]byte(mustExec(t, ctx, cName, "cat /tmp/singctl-ts-upgrade.state")), &stRB) != nil || stRB.Phase != tailscale.UpgradePhaseRolledBack || !stRB.RolledBack ||
		strings.TrimSpace(mustExec(t, ctx, cName, "/usr/sbin/tailscale version")) != "1.94.2" ||
		!strings.Contains(mustExec(t, ctx, cName, "/usr/sbin/tailscale --socket=/var/run/tailscale/tailscaled.sock status --json"), `"Running"`) ||
		strings.TrimSpace(mustExec(t, ctx, cName, "ls -a /usr/sbin | grep '^\\.tailscale' || true")) != "" {
		t.Fatalf("Scenario 2 rollback assertions failed: %+v", stRB)
	}
}

func waitContainerStateTerminal(t *testing.T, ctx context.Context, cName string, timeout time.Duration) tailscale.UpgradeState {
	t.Helper()
	for dl := time.Now().Add(timeout); time.Now().Before(dl); time.Sleep(500 * time.Millisecond) {
		raw, err := execIn(ctx, cName, "cat /tmp/singctl-ts-upgrade.state 2>/dev/null || true")
		var st tailscale.UpgradeState
		if err == nil && json.Unmarshal([]byte(raw), &st) == nil && (st.Phase == tailscale.UpgradePhaseSucceeded || st.Phase == tailscale.UpgradePhaseRolledBack || st.Phase == tailscale.UpgradePhaseFailed) {
			st.LogTail, _ = execIn(ctx, cName, "cat /tmp/singctl-ts-upgrade.log 2>/dev/null || true")
			return st
		}
	}
	out, _ := execIn(ctx, cName, "cat /tmp/singctl-ts-upgrade.log 2>/dev/null || true")
	t.Fatalf("timed out waiting terminal phase; log:\n%s", out)
	return tailscale.UpgradeState{}
}
func buildGoBinary(t *testing.T, ctx context.Context, srcDir, arch, ldflags, outPath, pkg string) {
	t.Helper()
	args := []string{"build"}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	cmd := exec.CommandContext(ctx, "go", append(args, "-o", outPath, pkg)...)
	cmd.Dir, cmd.Env = srcDir, append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s failed: %v\n%s", pkg, err, out)
	}
}
func writeMockSources(t *testing.T, workDir string) string {
	t.Helper()
	tDir := filepath.Join(workDir, "mocktools")
	for _, s := range []string{"fakets", "mockgh"} {
		_ = os.MkdirAll(filepath.Join(tDir, s), 0755)
	}
	_ = os.WriteFile(filepath.Join(tDir, "go.mod"), []byte("module e2emock\n\ngo 1.24\n"), 0644)
	_ = os.WriteFile(filepath.Join(tDir, "fakets/main.go"), []byte(`package main
import ("context"; "fmt"; "io"; "net"; "net/http"; "os"; "os/signal"; "path/filepath"; "strings"; "syscall")
var FakeVersion, CrashDaemon = "1.94.2", "false"
func main() {
	base, args := filepath.Base(os.Args[0]), os.Args[1:]
	if len(args) == 1 && ((args[0] == "--version" && strings.Contains(base, "tailscaled")) || (args[0] == "version" && !strings.Contains(base, "tailscaled"))) { fmt.Println(FakeVersion); return }
	sock, status := "/var/run/tailscale/tailscaled.sock", false; for _, a := range args { if s, ok := strings.CutPrefix(a, "--socket="); ok { sock = s } else if a == "status" { status = true } }
	if status { c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", sock) }}}; r, err := c.Get("http://local-tailscaled.sock/localapi/v0/status"); if err != nil { os.Exit(1) }; defer r.Body.Close(); _, _ = io.Copy(os.Stdout, r.Body); return }
	if CrashDaemon == "true" { os.Exit(1) }; _ = os.Remove(sock); ln, err := net.Listen("unix", sock); if err != nil { os.Exit(1) }; mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/status", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Type", "application/json"); fmt.Fprintf(w, "{\"Version\":%q,\"BackendState\":\"Running\",\"Self\":{\"ID\":\"nSelf\",\"HostName\":\"OpenWrt\"},\"Peer\":{}}\n", FakeVersion) })
	srv := &http.Server{Handler: mux}; go func() { _ = srv.Serve(ln) }(); ch := make(chan os.Signal, 1); signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM); <-ch; _ = srv.Close(); _ = os.Remove(sock)
}`), 0644)
	_ = os.WriteFile(filepath.Join(tDir, "mockgh/main.go"), []byte(`package main
import ("archive/tar"; "bytes"; "compress/gzip"; "crypto/ecdsa"; "crypto/elliptic"; "crypto/rand"; "crypto/sha256"; "crypto/tls"; "crypto/x509"; "crypto/x509/pkix"; "encoding/hex"; "encoding/json"; "encoding/pem"; "flag"; "fmt"; "math/big"; "net"; "net/http"; "os"; "time")
func makePkg(binP, ver, arch string) ([]byte, string) { b, err := os.ReadFile(binP); if err != nil { panic(err) }; p := fmt.Sprintf("tailscale_%s_%s", ver, arch); var buf bytes.Buffer; gw := gzip.NewWriter(&buf); tw := tar.NewWriter(gw); _ = tw.WriteHeader(&tar.Header{Name: p+"/tailscaled", Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(b))}); _, _ = tw.Write(b); _ = tw.WriteHeader(&tar.Header{Name: p+"/tailscale", Typeflag: tar.TypeSymlink, Mode: 0777, Linkname: "tailscaled"}); _ = tw.Close(); _ = gw.Close(); s := sha256.Sum256(buf.Bytes()); return buf.Bytes(), hex.EncodeToString(s[:]) }
func makeTLS(caP string) tls.Certificate { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "api.github.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24*time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment|x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, DNSNames: []string{"api.github.com","localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}; der, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k); cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}); kDER, _ := x509.MarshalECPrivateKey(k); _ = os.WriteFile(caP, cPEM, 0644); cert, _ := tls.X509KeyPair(cPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})); return cert }
func main() { arch, caP, goodP, badP := flag.String("arch", "arm64", ""), flag.String("ca", "/tmp/e2e-ca.pem", ""), flag.String("good", "", ""), flag.String("bad", "", ""); flag.Parse(); goodB, goodS := makePkg(*goodP, "1.104.7", *arch); badB, badS := makePkg(*badP, "1.104.8", *arch); cert := makeTLS(*caP); isBad := func() bool { _, e := os.Stat("/tmp/mock-mode-bad"); return e == nil }; mux := http.NewServeMux(); mux.HandleFunc("/repos/sixban6/singctl/releases/tags/tailscale-latest", func(w http.ResponseWriter, _ *http.Request) { v, sz, sum := "1.104.7", len(goodB), goodS; if isBad() { v, sz, sum = "1.104.8", len(badB), badS }; name := fmt.Sprintf("tailscale_%s_%s.tgz", v, *arch); w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "tailscale-latest", "assets": []map[string]any{{"name": name, "browser_download_url": "https://api.github.com/assets/"+name, "size": sz, "digest": "sha256:"+sum}}}) }); mux.HandleFunc("/assets/", func(w http.ResponseWriter, _ *http.Request) { if isBad() { _, _ = w.Write(badB); return }; _, _ = w.Write(goodB) }); panic((&http.Server{Addr: "127.0.0.1:443", Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}).ListenAndServeTLS("", "")) }`), 0644)
	return tDir
}
func mustRun(t *testing.T, ctx context.Context, name string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
	return string(out)
}
func execIn(ctx context.Context, container, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", container, "/bin/sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
func mustExec(t *testing.T, ctx context.Context, container, script string) string {
	t.Helper()
	out, err := execIn(ctx, container, script)
	if err != nil {
		t.Fatalf("exec in %s failed: %v\n%s", container, err, out)
	}
	return out
}
