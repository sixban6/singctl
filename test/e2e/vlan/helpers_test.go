// 文件职责：提供 OpenWrt VLAN Docker 多容器集群 E2E 测试的镜像探测、交叉编译、UCI 播种、netns 探针与容器命令辅助函数。
package vlan_e2e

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
)

const (
	openWrt24Image = "openwrt/rootfs:aarch64_generic"
	openWrt21Image = "immortalwrt/rootfs:armvirt-64-openwrt-21.02"
	openWrtIptImg  = "singctl-openwrt24-e2e:local"
)

func imageExists(ctx context.Context, image string) bool {
	return exec.CommandContext(ctx, "docker", "image", "inspect", image).Run() == nil
}

func requireDockerAndImage(t *testing.T, ctx context.Context, image string) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed, skipping E2E test")
	}
	if out, err := exec.CommandContext(ctx, "docker", "info").CombinedOutput(); err != nil {
		t.Skipf("docker daemon unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if !imageExists(ctx, image) {
		t.Skipf("cached OpenWrt image %s not present locally", image)
	}
}

func detectImageGoArch(t *testing.T, ctx context.Context, image string) string {
	t.Helper()
	out := strings.ToLower(mustRun(t, ctx, "docker", "image", "inspect", "--format", "{{.Architecture}}", image))
	if out2, err := exec.CommandContext(ctx, "docker", "run", "--rm", image, "uname", "-m").CombinedOutput(); err == nil {
		out = strings.ToLower(string(out2))
	}
	switch {
	case strings.Contains(out, "arm64"), strings.Contains(out, "aarch64"):
		return "arm64"
	case strings.Contains(out, "amd64"), strings.Contains(out, "x86_64"):
		return "amd64"
	default:
		return runtime.GOARCH
	}
}

func crossCompileSingCtl(t *testing.T, ctx context.Context, repoRoot, workDir, targetArch string) string {
	return crossCompileSingCtlWithTags(t, ctx, repoRoot, workDir, targetArch, "lite")
}
func crossCompileSingCtlFull(t *testing.T, ctx context.Context, repoRoot, workDir, targetArch string) string {
	return crossCompileSingCtlWithTags(t, ctx, repoRoot, workDir, targetArch, "")
}
func crossCompileSingCtlWithTags(t *testing.T, ctx context.Context, repoRoot, workDir, targetArch, buildTags string) string {
	t.Helper()
	suffix, args := "full", []string{"build"}
	if buildTags != "" {
		suffix, args = buildTags, append(args, "-tags", buildTags)
	}
	outBin := filepath.Join(workDir, "singctl-"+suffix+"-"+targetArch)
	cmd := exec.CommandContext(ctx, "go", append(args, "-o", outBin, "./cmd/singctl")...)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+targetArch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-compile singctl (%s) linux/%s failed: %v\n%s", suffix, targetArch, err, out)
	}
	return outBin
}

func uciWriteFilesCmd(netCfg, dhcpCfg, wireCfg, fwCfg string) string {
	return fmt.Sprintf("cat > /etc/config/network <<'EOF'\n%s\nEOF\ncat > /etc/config/dhcp <<'EOF'\n%s\nEOF\ncat > /etc/config/wireless <<'EOF'\n%s\nEOF\ncat > /etc/config/firewall <<'EOF'\n%s\nEOF", netCfg, dhcpCfg, wireCfg, fwCfg)
}

func buildProbeHelper(t *testing.T, ctx context.Context, workDir, targetArch string) string {
	t.Helper()
	dir := filepath.Join(workDir, "probe-"+targetArch)
	_ = os.MkdirAll(dir, 0755)
	src := `package main
import ("bytes"; "context"; "encoding/binary"; "encoding/json"; "fmt"; "io"; "net"; "net/http"; "os"; "os/exec"; "os/signal"; "path/filepath"; "strconv"; "strings"; "sync"; "sync/atomic"; "syscall"; "time"; "unsafe")
type nsReq struct { Op, Cmd, Method, URL, LocalIP, Body, Addr, Tag string }
type nsResp struct { OK bool; Status int; Output, Error string }
func doHTTP(method, u, localIP, jb string) (int, string, error) {
	var body io.Reader; if jb != "" { body = bytes.NewBufferString(jb) }
	d := &net.Dialer{Timeout: 3*time.Second}; if localIP != "" && localIP != "-" { d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(localIP)} }
	req, err := http.NewRequest(method, u, body); if err != nil { return 0, "", err }
	if body != nil || (method != "GET" && method != "HEAD") { req.Header.Set("Content-Type", "application/json") }
	resp, err := (&http.Client{Timeout: 35*time.Second, Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}).Do(req); if err != nil { return 0, "", err }; defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body); return resp.StatusCode, strings.TrimSpace(string(raw)), nil
}
func runServe(addr, tag string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain"); w.WriteHeader(200); _, _ = fmt.Fprintf(w, "HOLD:%s:from=%s\n", tag, r.RemoteAddr); if fl, ok := w.(http.Flusher); ok { fl.Flush() }
		tm := time.NewTimer(30*time.Second); defer tm.Stop(); select { case <-r.Context().Done(): case <-tm.C: }
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "OK:%s:from=%s\n", tag, r.RemoteAddr) })
	return http.ListenAndServe(addr, mux)
}
func decodeName(pkt []byte, off int) (string, int, bool) {
	var ls []string; cur, jumped, next := off, false, 0
	for range 64 {
		if cur >= len(pkt) { break }; l := int(pkt[cur])
		if l == 0 { if !jumped { next = cur+1 }; return strings.Join(ls, "."), next, true }
		if l&0xC0 == 0xC0 { if cur+1 >= len(pkt) { return "", 0, false }; if !jumped { next, jumped = cur+2, true }; cur = int(l&0x3F)<<8 | int(pkt[cur+1]); continue }
		cur++; if cur+l > len(pkt) { return "", 0, false }; ls = append(ls, string(pkt[cur:cur+l])); cur += l
	}
	return "", 0, false
}
func runDNSServe(addr, spec string) error {
	recs := map[string]net.IP{}
	for _, e := range strings.Split(spec, ",") { if k, v, ok := strings.Cut(strings.TrimSpace(e), "="); ok { if ip := net.ParseIP(strings.TrimSpace(v)).To4(); ip != nil { recs[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(k)), ".")] = ip } } }
	pc, err := net.ListenPacket("udp4", addr); if err != nil { return err }; defer pc.Close(); buf := make([]byte, 1500)
	for { n, ra, err := pc.ReadFrom(buf); if err != nil || n < 12 { continue }; req := buf[:n]; qn, qe, ok := decodeName(req, 12); if !ok || qe+4 > n { continue }
		qt, qc := binary.BigEndian.Uint16(req[qe:qe+2]), binary.BigEndian.Uint16(req[qe+2:qe+4]); ip, found := recs[strings.ToLower(strings.TrimSuffix(qn, "."))]; var resp bytes.Buffer
		hdr := make([]byte, 12); copy(hdr[:2], req[:2]); flags := uint16(0x8400) | (binary.BigEndian.Uint16(req[2:4]) & 0x0100); binary.BigEndian.PutUint16(hdr[4:6], 1)
		if qt == 1 && qc == 1 && found { binary.BigEndian.PutUint16(hdr[2:4], flags); binary.BigEndian.PutUint16(hdr[6:8], 1) } else { binary.BigEndian.PutUint16(hdr[2:4], flags|3) }
		resp.Write(hdr); resp.Write(req[12:qe+4]); if qt == 1 && qc == 1 && found { resp.Write([]byte{0xC0,0x0C,0,1,0,1,0,0,0,0x3C,0,4}); resp.Write(ip.To4()) }; _, _ = pc.WriteTo(resp.Bytes(), ra) }
}
func doDNSQuery(srv, domain string) (string, error) {
	if !strings.Contains(srv, ":") { srv += ":53" }; c, err := net.DialTimeout("udp4", srv, 3*time.Second); if err != nil { return "", err }; defer c.Close(); _ = c.SetDeadline(time.Now().Add(3*time.Second))
	var req bytes.Buffer; req.Write([]byte{0x12,0x34,1,0,0,1,0,0,0,0,0,0}); for _, p := range strings.Split(strings.Trim(strings.ToLower(domain), "."), ".") { if p != "" { req.WriteByte(byte(len(p))); req.WriteString(p) } }
	req.Write([]byte{0,0,1,0,1}); if _, err := c.Write(req.Bytes()); err != nil { return "", err }; buf := make([]byte, 1500); n, err := c.Read(buf); if err != nil || n < 12 { return "", fmt.Errorf("read: %v", err) }
	anc := int(binary.BigEndian.Uint16(buf[6:8])); if buf[3]&0x0F != 0 || anc == 0 { return "", fmt.Errorf("rcode=%d", buf[3]&0x0F) }
	_, off, ok := decodeName(buf[:n], 12); if !ok || off+4 > n { return "", fmt.Errorf("bad q") }; off += 4; var ips []string
	for range anc { if off >= n { break }; _, no, ok := decodeName(buf[:n], off); if !ok || no+10 > n { break }; rt, rl := binary.BigEndian.Uint16(buf[no:no+2]), int(binary.BigEndian.Uint16(buf[no+8:no+10])); ro := no+10; if ro+rl > n { break }; if rt == 1 && rl == 4 { ips = append(ips, net.IP(buf[ro:ro+4]).String()) }; off = ro+rl }
	if len(ips) == 0 { return "", fmt.Errorf("no A") }; return strings.Join(ips, ","), nil
}
type shimConn struct { id, srcIP, srcPort, dstIP, dstPort, start string; up, down atomic.Int64; l, r net.Conn }
func origDst(c net.Conn) (net.IP, int, bool) {
	rc, err := c.(*net.TCPConn).SyscallConn(); if err != nil { return nil, 0, false }; var sa [16]byte; sl := uint32(16); var en syscall.Errno
	if err := rc.Control(func(fd uintptr) { _, _, en = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 80, uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&sl)), 0) }); err != nil || en != 0 { return nil, 0, false }
	p := int(binary.BigEndian.Uint16(sa[2:4])); ip := net.IPv4(sa[4], sa[5], sa[6], sa[7]); return ip, p, p > 0 && !ip.IsUnspecified()
}
func runSingBoxShim(args []string) int {
	if len(args) == 0 { return 2 }; if args[0] == "check" { p := "/etc/sing-box/config.json"; for i := 1; i < len(args)-1; i++ { if args[i] == "-c" { p = args[i+1] } }; b, e := os.ReadFile(p); if e != nil || !json.Valid(b) { return 1 }; return 0 }
	if args[0] != "run" { return 0 }; sig := make(chan os.Signal, 2); signal.Notify(sig, syscall.SIGHUP); go func() { for range sig {} }()
	var mu sync.Mutex; conns := map[string]*shimConn{}; var seq atomic.Uint64; mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{\"version\":\"1.12.0-e2e-shim\"}")) })
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{\"proxies\":{\"Proxy\":{\"type\":\"Selector\",\"now\":\"node-a\",\"all\":[\"node-a\"]}}}")) })
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock(); defer mu.Unlock(); if r.Method == http.MethodDelete { for k, sc := range conns { _ = sc.l.Close(); _ = sc.r.Close(); delete(conns, k) }; w.WriteHeader(204); return }
		list := make([]map[string]any, 0, len(conns)); var ut, dt int64
		for _, sc := range conns { u, d := sc.up.Load(), sc.down.Load(); ut += u; dt += d; list = append(list, map[string]any{"id": sc.id, "upload": u, "download": d, "start": sc.start, "chains": []string{"Proxy","node-a"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "type": "tproxy", "sourceIP": sc.srcIP, "sourcePort": sc.srcPort, "destinationIP": sc.dstIP, "destinationPort": sc.dstPort}}) }
		_ = json.NewEncoder(w).Encode(map[string]any{"downloadTotal": dt, "uploadTotal": ut, "memory": 1024, "connections": list})
	})
	mux.HandleFunc("/connections/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete { w.WriteHeader(405); return }; id := strings.TrimPrefix(r.URL.Path, "/connections/"); mu.Lock(); sc, ok := conns[id]; if ok { delete(conns, id) }; mu.Unlock(); if ok && sc != nil { _ = sc.l.Close(); _ = sc.r.Close() }; w.WriteHeader(204)
	})
	go func() { if err := http.ListenAndServe("127.0.0.1:9090", mux); err != nil { os.Exit(1) } }()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { var e error; _ = c.Control(func(fd uintptr) { e = syscall.SetsockoptInt(int(fd), 0, 19, 1) }); return e }}
	ln, err := lc.Listen(context.Background(), "tcp4", ":7895"); if err != nil { return 1 }; defer ln.Close()
	up := &net.Dialer{Timeout: 5*time.Second, Control: func(_, _ string, c syscall.RawConn) error { var e error; _ = c.Control(func(fd uintptr) { e = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 0xff) }); return e }}
	for { cc, err := ln.Accept(); if err != nil { continue }
		go func(c net.Conn) {
			defer c.Close(); ra, _ := c.RemoteAddr().(*net.TCPAddr); la, _ := c.LocalAddr().(*net.TCPAddr); if ra == nil || la == nil { return }
			di, dp := la.IP, la.Port; if dp == 7895 { if oi, op, ok := origDst(c); ok && op != 7895 { di, dp = oi, op } }
			u, err := up.Dial("tcp4", net.JoinHostPort(di.String(), strconv.Itoa(dp))); if err != nil { return }; defer u.Close()
			id := fmt.Sprintf("conn-%d", seq.Add(1)); sc := &shimConn{id: id, srcIP: ra.IP.String(), srcPort: strconv.Itoa(ra.Port), dstIP: di.String(), dstPort: strconv.Itoa(dp), start: time.Now().UTC().Format(time.RFC3339Nano), l: c, r: u}
			mu.Lock(); conns[id] = sc; mu.Unlock(); defer func() { mu.Lock(); delete(conns, id); mu.Unlock() }()
			var wg sync.WaitGroup; wg.Add(2); cp := func(dst, src net.Conn, ctr *atomic.Int64) { defer wg.Done(); buf := make([]byte, 32*1024); for { n, e := src.Read(buf); if n > 0 { ctr.Add(int64(n)); if _, we := dst.Write(buf[:n]); we != nil { break } }; if e != nil { break } }; if tc, ok := dst.(*net.TCPConn); ok { _ = tc.CloseWrite() } }
			go cp(u, c, &sc.up); go cp(c, u, &sc.down); wg.Wait()
		}(cc) }
}
func runNetNSAgent(pidF, sock string) {
	_ = os.WriteFile(pidF, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644); _ = os.Remove(sock); ln, err := net.Listen("unix", sock); if err != nil { os.Exit(1) }; defer ln.Close()
	for { c, err := ln.Accept(); if err != nil { continue }
		go func(c net.Conn) { defer c.Close(); var q nsReq; if err := json.NewDecoder(c).Decode(&q); err != nil { _ = json.NewEncoder(c).Encode(nsResp{Error: err.Error()}); return }; var rp nsResp
			switch q.Op {
			case "sh": out, e := exec.Command("/bin/sh", "-c", "export PATH=/usr/sbin:/usr/bin:/sbin:/bin; "+q.Cmd).CombinedOutput(); rp = nsResp{OK: e == nil, Output: strings.TrimSpace(string(out))}; if e != nil { rp.Error = e.Error() }
			case "http": cd, bd, e := doHTTP(q.Method, q.URL, q.LocalIP, q.Body); rp = nsResp{OK: e == nil, Status: cd, Output: bd}; if e != nil { rp.Error = e.Error() }
			case "dns": out, e := doDNSQuery(q.Addr, q.Tag); rp = nsResp{OK: e == nil, Output: out}; if e != nil { rp.Error = e.Error() }
			case "serve": go func(a, t string) { _ = runServe(a, t) }(q.Addr, q.Tag); time.Sleep(100*time.Millisecond); rp.OK = true
			default: rp.Error = "unknown op"
			}; _ = json.NewEncoder(c).Encode(rp)
		}(c) }
}
func main() {
	if len(os.Args) > 0 && filepath.Base(os.Args[0]) == "sing-box" { os.Exit(runSingBoxShim(os.Args[1:])) }
	if len(os.Args) < 2 { os.Exit(2) }
	switch os.Args[1] {
	case "singbox-shim": os.Exit(runSingBoxShim(os.Args[2:]))
	case "serve": if err := runServe(os.Args[2], os.Args[3]); err != nil { os.Exit(1) }
	case "dns-serve": if err := runDNSServe(os.Args[2], os.Args[3]); err != nil { os.Exit(1) }
	case "dns-query": out, err := doDNSQuery(os.Args[2], os.Args[3]); if err != nil { fmt.Fprintf(os.Stderr, "ERR:%v\n", err); os.Exit(1) }; fmt.Println(out)
	case "http": li, bd := "-", ""; if len(os.Args) >= 5 { li = os.Args[4] }; if len(os.Args) >= 6 { bd = os.Args[5] }; c, o, err := doHTTP(os.Args[2], os.Args[3], li, bd); if err != nil { fmt.Fprintf(os.Stderr, "ERR:%v\n", err); os.Exit(1) }; fmt.Printf("STATUS=%d\n%s", c, o)
	case "netns-spawn": cmd := exec.Command(os.Args[0], "netns-agent", os.Args[2], os.Args[3]); cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Setsid: true}; if err := cmd.Start(); err != nil { os.Exit(1) }; fmt.Println(cmd.Process.Pid)
	case "netns-agent": runNetNSAgent(os.Args[2], os.Args[3])
	case "netns-ctl":
		q := nsReq{Op: os.Args[3]}; switch q.Op { case "sh": q.Cmd = os.Args[4]; case "http": q.Method, q.URL = os.Args[4], os.Args[5]; if len(os.Args) >= 7 { q.LocalIP = os.Args[6] }; if len(os.Args) >= 8 { q.Body = os.Args[7] }; case "dns", "serve": q.Addr, q.Tag = os.Args[4], os.Args[5] }
		c, err := net.DialTimeout("unix", os.Args[2], 35*time.Second); if err != nil { os.Exit(1) }; defer c.Close(); _ = c.SetDeadline(time.Now().Add(40*time.Second)); _ = json.NewEncoder(c).Encode(q)
		var rp nsResp; if err := json.NewDecoder(c).Decode(&rp); err != nil || !rp.OK { fmt.Fprintf(os.Stderr, "ERR:%s\n%s\n", rp.Error, rp.Output); os.Exit(1) }
		if q.Op == "http" { fmt.Printf("STATUS=%d\n%s", rp.Status, rp.Output) } else { fmt.Print(rp.Output) }
	default: os.Exit(2)
	}
}`
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0644)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module vlanprobe\n\ngo 1.24\n"), 0644)
	outBin := filepath.Join(workDir, "vlan-probe-"+targetArch)
	cmd := exec.CommandContext(ctx, "go", "build", "-o", outBin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+targetArch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build probe helper linux/%s failed: %v\n%s", targetArch, err, out)
	}
	return outBin
}

func mustRun(t *testing.T, ctx context.Context, name string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
	return string(out)
}
func dockerExec(ctx context.Context, c, sh string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", c, "/bin/sh", "-c", `export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"; `+sh).CombinedOutput()
	return string(out), err
}
func mustDockerExec(t *testing.T, ctx context.Context, c, sh string) string {
	t.Helper()
	out, err := dockerExec(ctx, c, sh)
	if err != nil {
		t.Fatalf("docker exec %s failed: %v\ncmd:\n%s\nout:\n%s", c, err, sh, out)
	}
	return out
}
func probeHTTP(ctx context.Context, c, method, url, localIP, jb string) (int, string, error) {
	if localIP == "" {
		localIP = "-"
	}
	args := []string{"exec", c, "/usr/bin/vlan-probe", "http", method, url, localIP}
	if jb != "" {
		args = append(args, jb)
	}
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return parseProbeHTTPOut(string(out), err)
}
func probeNetNSHTTP(ctx context.Context, c, sock, method, url, localIP, jb string) (int, string, error) {
	if localIP == "" {
		localIP = "-"
	}
	args := []string{"exec", c, "/usr/bin/vlan-probe", "netns-ctl", sock, "http", method, url, localIP}
	if jb != "" {
		args = append(args, jb)
	}
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return parseProbeHTTPOut(string(out), err)
}
func probeNetNSDNS(ctx context.Context, c, sock, srv, dom string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", c, "/usr/bin/vlan-probe", "netns-ctl", sock, "dns", srv, dom).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
func mustNetNSSh(t *testing.T, ctx context.Context, c, sock, sh string) string {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "exec", c, "/usr/bin/vlan-probe", "netns-ctl", sock, "sh", sh).CombinedOutput()
	if err != nil {
		t.Fatalf("netns sh (%s) failed: %v\nout:\n%s", sock, err, out)
	}
	return string(out)
}
func mustNetNSJSON(t *testing.T, ctx context.Context, c, sock, method, url string, payload any) (int, string) {
	t.Helper()
	body := ""
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = string(raw)
	}
	code, out, err := probeNetNSHTTP(ctx, c, sock, method, url, "-", body)
	if err != nil {
		t.Fatalf("netns %s %s (%s) failed: %v (%s)", method, url, sock, err, out)
	}
	return code, out
}
func parseProbeHTTPOut(text string, err error) (int, string, error) {
	if err != nil {
		return 0, text, err
	}
	first, body, _ := strings.Cut(text, "\n")
	var code int
	if _, scanErr := fmt.Sscanf(strings.TrimSpace(first), "STATUS=%d", &code); scanErr != nil {
		return 0, text, fmt.Errorf("parse status from %q: %w", first, scanErr)
	}
	return code, strings.TrimSpace(body), nil
}
func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	for dl := time.Now().Add(timeout); time.Now().Before(dl); time.Sleep(250 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", desc)
}
func wireContainerVeth(t *testing.T, ctx context.Context, c1, if1, c2, if2 string) {
	t.Helper()
	p1 := strings.TrimSpace(mustRun(t, ctx, "docker", "inspect", "-f", "{{.State.Pid}}", c1))
	p2 := strings.TrimSpace(mustRun(t, ctx, "docker", "inspect", "-f", "{{.State.Pid}}", c2))
	mustRun(t, ctx, "docker", "run", "--rm", "--privileged", "--pid=host", "--network=host", openWrt24Image, "/bin/sh", "-c", fmt.Sprintf("ip link add vx type veth && ip link set vx netns %s && ip link set veth0 netns %s", p1, p2))
	mustDockerExec(t, ctx, c1, fmt.Sprintf("ip link set vx name %s && ip link set %s up", if1, if1))
	mustDockerExec(t, ctx, c2, fmt.Sprintf("ip link set veth0 name %s && ip link set %s up", if2, if2))
}
