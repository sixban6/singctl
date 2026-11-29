package siderouter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	e2eImageTag                                               = "singctl-openwrt24-e2e:local"
	wanSubnet, wanGW, wanSrvIP, wanCNIP, wanGlobIP, mainWANIP = "198.51.100.0/24", "198.51.100.254", "198.51.100.10", "198.51.100.20", "198.51.100.30", "198.51.100.2"
	lanSubnet, lanBridge, mainLANIP, sideLANIP, cliLANIP      = "192.168.100.0/24", "192.168.100.254", "192.168.100.1", "192.168.100.2", "192.168.100.100"
	aliDoHIP, googleDoH                                       = "223.5.5.5", "8.8.8.8"
)

func TestSideRouterClusterE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt 4-node side-router cluster E2E in -short mode")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed, skipping E2E test")
	}
	ctx := t.Context()
	if out, err := exec.CommandContext(ctx, "docker", "info").CombinedOutput(); err != nil {
		t.Skipf("docker daemon unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	repoRoot, _ := filepath.Abs("../../..")
	workDir := t.TempDir()
	singctlBin := filepath.Join(workDir, "singctl")
	bCmd := exec.CommandContext(ctx, "go", "build", "-o", singctlBin, "./cmd/singctl")
	bCmd.Dir, bCmd.Env = repoRoot, append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := bCmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-compile singctl failed: %v\n%s", err, out)
	}
	wanHelperBin := buildWANHelperBinary(t, ctx, workDir)
	ensureOpenWrtE2EImage(t, ctx, workDir)

	prefix := fmt.Sprintf("sc-owrt-%d", time.Now().UnixNano()%1000000)
	wanNet, lanNet := prefix+"-wan", prefix+"-lan"
	wanC, mainC, sideC, cliC := prefix+"-wan-srv", prefix+"-main-rtr", prefix+"-side-rtr", prefix+"-lan-cli"
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", cliC, sideC, mainC, wanC).Run()
		_ = exec.CommandContext(cctx, "docker", "network", "rm", lanNet, wanNet).Run()
	})

	mustRun(t, ctx, "docker", "network", "create", "--subnet="+wanSubnet, "--gateway="+wanGW, wanNet)
	mustRun(t, ctx, "docker", "network", "create", "--subnet="+lanSubnet, "--gateway="+lanBridge, lanNet)
	startC := func(name, netN, ip string, extra ...string) {
		args := append([]string{"run", "-d", "--name", name, "--hostname", name, "--privileged", "--sysctl", "net.ipv4.ip_forward=1", "--network", netN, "--ip", ip}, extra...)
		mustRun(t, ctx, "docker", append(args, e2eImageTag, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/resolv.conf.d && exec sleep 3600")...)
	}
	startC(wanC, wanNet, wanSrvIP, "-v", wanHelperBin+":/usr/bin/wan-helper:ro")
	startC(mainC, wanNet, mainWANIP)
	mustRun(t, ctx, "docker", "network", "connect", "--ip", mainLANIP, lanNet, mainC)
	startC(sideC, lanNet, sideLANIP, "-v", singctlBin+":/usr/bin/singctl:ro")
	startC(cliC, lanNet, cliLANIP)

	caPEM := setupWANServer(t, ctx, wanC)
	mustExec(t, ctx, mainC, fmt.Sprintf("set -e\nWAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^198\\.51\\.100\\./ {print $2; exit}')\nLAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^192\\.168\\.100\\./ {print $2; exit}')\nip link set dev \"$WAN_IF\" mtu 1492; ip route replace default via %s dev \"$WAN_IF\"\nsysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.\"$LAN_IF\".send_redirects=0 >/dev/null\n/usr/sbin/dnsmasq --port=53 --no-resolv --server=%s --pid-file=/var/run/dnsmasq.pid\nnft -f - << NFTEOF\nflush ruleset\ntable inet main_fw { chain forward { type filter hook forward priority filter; policy accept; ct state invalid drop; ip daddr { %s, %s } drop; }; chain postrouting { type nat hook postrouting priority srcnat; policy accept; oifname \"$WAN_IF\" masquerade; } }\nNFTEOF", wanSrvIP, sideLANIP, wanGlobIP, googleDoH))
	mustExec(t, ctx, cliC, fmt.Sprintf("set -e\nip route replace default via %s\nprintf 'nameserver %s\\noptions timeout:2 attempts:2\\n' > /etc/resolv.conf", sideLANIP, sideLANIP))
	mustExec(t, ctx, sideC, fmt.Sprintf("set -e\ncat << 'CAEOF' >> /etc/ssl/certs/ca-certificates.crt\n%s\nCAEOF\nip route replace default via %s\nprintf 'nameserver 127.0.0.1\\n' > /etc/resolv.conf; printf 'nameserver %s\\n' > /tmp/resolv.conf.d/resolv.conf.auto\n/usr/sbin/dnsmasq --port=53 --resolv-file=/tmp/resolv.conf.d/resolv.conf.auto --pid-file=/var/run/dnsmasq.pid\n/sbin/fw4 print 2>/dev/null | nft -f -\nsysctl -w net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth0.rp_filter=1 net.ipv4.conf.all.src_valid_mark=1 >/dev/null", caPEM, mainLANIP, sideLANIP))

	if udp := mustExec(t, ctx, sideC, "cat /proc/net/udp"); !strings.Contains(strings.ToUpper(udp), "00000000:0035") {
		t.Fatalf("dnsmasq not on :53:\n%s", udp)
	}
	if out, err := execIn(ctx, cliC, fmt.Sprintf("curl -fsS --connect-timeout 2 --max-time 3 http://%s/", wanCNIP)); err == nil {
		t.Fatalf("curl should fail before setup: %s", out)
	}

	mustExec(t, ctx, sideC, fmt.Sprintf("set -e\nmkdir -p /etc/singctl\ncat << 'EOF' > /etc/singctl/singctl.yaml\nsubs:\n  - name: \"main\"\n    url: \"http://%s:8080/sub\"\n    skip_tls_verify: true\n    remove-emoji: true\ngithub: { mirror_url: \"https://gh-proxy.com\" }\nhy2: { up: 20, down: 200 }\ndns: { enabled: true, dns_port: 5353, web_port: 3000 }\ngateway: { mode: \"side\", main_router_ip: \"%s\" }\ncustom_rules:\n  dns: [{ domain_suffix: [\"example.com\"], server: \"dns_local\" }]\n  route: [{ action: \"route\", domain_suffix: [\"cn.example.com\"], outbound: \"#DC\" }, { action: \"route\", domain_suffix: [\"global.example.com\"], outbound: \"Proxy\" }]\nEOF\nchmod 600 /etc/singctl/singctl.yaml\nsingctl dns install --non-interactive -c /etc/singctl/singctl.yaml\nsingctl sb gen -c /etc/singctl/singctl.yaml\nsingctl sb start -c /etc/singctl/singctl.yaml", wanSrvIP, mainLANIP))

	if nftSide := mustExec(t, ctx, sideC, "nft list table inet singctl-side"); strings.Contains(nftSide, "dport 53") {
		t.Fatalf("singctl-side hijacked :53:\n%s", nftSide)
	}
	nftTables := mustExec(t, ctx, sideC, "nft list tables")
	for _, tbl := range []string{"inet fw4", "inet sing-box", "inet singctl-side"} {
		if !strings.Contains(nftTables, tbl) {
			t.Fatalf("missing table %q", tbl)
		}
	}
	sbCfg := mustExec(t, ctx, sideC, "cat /etc/sing-box/config.json")
	if !strings.Contains(sbCfg, `"server_port": 5353`) && !strings.Contains(sbCfg, `"server_port":5353`) {
		t.Fatal("missing dns_local :5353")
	}
	if agh := mustExec(t, ctx, sideC, "cat /etc/AdGuardHome/AdGuardHome.yaml"); !strings.Contains(agh, "use_private_ptr_resolvers: false") {
		t.Fatalf("AdGuard missing use_private_ptr_resolvers: false:\n%s", agh)
	}

	for _, chk := range [][3]string{{cliC, "ping -c 2 -W 3 cn.example.com", wanCNIP}, {cliC, "nslookup global.example.com " + sideLANIP + " || ping -c 1 -W 2 global.example.com || true", wanGlobIP}, {sideC, "ping -c 2 -W 3 cn.example.com", wanCNIP}, {sideC, "nslookup cn.example.com " + mainLANIP, wanCNIP}} {
		if out := mustExec(t, ctx, chk[0], chk[1]); !strings.Contains(out, chk[2]) {
			t.Fatalf("%s (%s) missing %q:\n%s", chk[0], chk[1], chk[2], out)
		}
	}
	var doh struct {
		AliHits int64 `json:"aliHits"`
	}
	_ = json.Unmarshal([]byte(mustExec(t, ctx, wanC, fmt.Sprintf("curl -fsS http://%s:8080/doh-hits", wanSrvIP))), &doh)
	if doh.AliHits < 1 || strings.TrimSpace(mustExec(t, ctx, cliC, "curl -fsS --connect-timeout 4 --max-time 6 http://cn.example.com/")) != "CN_DIRECT_OK" || strings.TrimSpace(mustExec(t, ctx, cliC, "curl -fsS --connect-timeout 4 --max-time 6 http://global.example.com/")) != "GLOBAL_PROXY_OK" {
		t.Fatalf("DoH/HTTP traffic check failed: aliHits=%d", doh.AliHits)
	}
	for _, u := range []string{"http://cn.example.com/large", "http://global.example.com/large"} {
		if n, err := strconv.Atoi(strings.TrimSpace(mustExec(t, ctx, cliC, "curl -fsS --connect-timeout 4 --max-time 8 "+u+" | wc -c"))); err != nil || n != 131072 {
			t.Fatalf("128KB %s bad: %d %v", u, n, err)
		}
	}

	verifyClientSourceIPPreserved(t, ctx, cliC, sideC, sbCfg)
	mustExec(t, ctx, sideC, "/sbin/fw4 print 2>/dev/null | nft -f -")
	if strings.TrimSpace(mustExec(t, ctx, cliC, "curl -fsS --connect-timeout 4 --max-time 6 http://cn.example.com/")) != "CN_DIRECT_OK" || strings.TrimSpace(mustExec(t, ctx, cliC, "curl -fsS --connect-timeout 4 --max-time 6 http://global.example.com/")) != "GLOBAL_PROXY_OK" {
		t.Fatal("traffic broke after fw4 reload")
	}
	mustExec(t, ctx, sideC, "ip route del default || true\nsingctl sb restart -c /etc/singctl/singctl.yaml")
	if rt := mustExec(t, ctx, sideC, "ip route show default"); !strings.Contains(rt, mainLANIP) || strings.TrimSpace(mustExec(t, ctx, cliC, "curl -fsS --connect-timeout 4 --max-time 6 http://global.example.com/")) != "GLOBAL_PROXY_OK" {
		t.Fatalf("route self-heal failed: %s", rt)
	}
	mustExec(t, ctx, sideC, "singctl sb stop -c /etc/singctl/singctl.yaml")
	if strings.Contains(mustExec(t, ctx, sideC, "nft list tables"), "inet singctl-side") ||
		strings.TrimSpace(mustExec(t, ctx, sideC, "ls /usr/share/nftables.d/chain-pre/*/singctl-side.nft 2>/dev/null || echo CLEAN")) != "CLEAN" ||
		strings.TrimSpace(mustExec(t, ctx, sideC, "sysctl -n net.ipv4.conf.eth0.rp_filter")) != "1" ||
		strings.TrimSpace(mustExec(t, ctx, sideC, "cat /tmp/resolv.conf.d/resolv.conf.auto")) != "nameserver "+sideLANIP ||
		strings.Contains(mustExec(t, ctx, sideC, "ip rule show"), "lookup 100") {
		t.Fatal("clean sb stop verification failed")
	}
}

func ensureOpenWrtE2EImage(t *testing.T, ctx context.Context, workDir string) {
	t.Helper()
	if exec.CommandContext(ctx, "docker", "image", "inspect", e2eImageTag).Run() == nil {
		return
	}
	owrtTag, arch := "x86-64-openwrt-24.10", "amd64"
	if runtime.GOARCH == "arm64" {
		owrtTag, arch = "armsr-armv8-openwrt-24.10", "arm64"
	}
	df := fmt.Sprintf("FROM debian:bookworm-slim AS downloader\nENV DEBIAN_FRONTEND=noninteractive\nRUN apt-get update -qq && apt-get install -y --no-install-recommends ca-certificates curl tar && rm -rf /var/lib/apt/lists/*\nRUN mkdir -p /out && SB_VER=\"1.14.4\" && (curl -fsSL --connect-timeout 10 \"https://github.com/SagerNet/sing-box/releases/download/v${SB_VER}/sing-box-${SB_VER}-linux-%s-musl.tar.gz\" -o /tmp/sb.tgz || curl -fsSL --connect-timeout 15 \"https://gh-proxy.com/https://github.com/SagerNet/sing-box/releases/download/v${SB_VER}/sing-box-${SB_VER}-linux-%s-musl.tar.gz\" -o /tmp/sb.tgz) && tar -xzf /tmp/sb.tgz -C /tmp && install -m 0755 /tmp/sing-box-*/sing-box /out/sing-box && AGH_VER=\"v0.107.57\" && (curl -fsSL --connect-timeout 10 \"https://github.com/AdguardTeam/AdGuardHome/releases/download/${AGH_VER}/AdGuardHome_linux_%s.tar.gz\" -o /tmp/agh.tgz || curl -fsSL --connect-timeout 15 \"https://gh-proxy.com/https://github.com/AdguardTeam/AdGuardHome/releases/download/${AGH_VER}/AdGuardHome_linux_%s.tar.gz\" -o /tmp/agh.tgz) && tar -xzf /tmp/agh.tgz -C /tmp && install -m 0755 /tmp/AdGuardHome/AdGuardHome /out/AdGuardHome\nFROM openwrt/rootfs:%s\nRUN mkdir -p /var/lock /var/run /tmp/resolv.conf.d && opkg update && opkg install curl ca-bundle && rm -rf /tmp/opkg-lists\nCOPY --from=downloader /out/sing-box /usr/bin/sing-box\nCOPY --from=downloader /out/AdGuardHome /usr/bin/AdGuardHome\n", arch, arch, arch, arch, owrtTag)
	dfPath := filepath.Join(workDir, "Dockerfile.openwrt-e2e")
	_ = os.WriteFile(dfPath, []byte(df), 0644)
	mustRun(t, ctx, "docker", "build", "-t", e2eImageTag, "-f", dfPath, workDir)
}

func buildWANHelperBinary(t *testing.T, ctx context.Context, workDir string) string {
	t.Helper()
	hDir := filepath.Join(workDir, "wanhelper")
	_ = os.MkdirAll(hDir, 0755)
	_ = os.WriteFile(filepath.Join(hDir, "go.mod"), []byte("module wanhelper\n\ngo 1.24\n"), 0644)
	_ = os.WriteFile(filepath.Join(hDir, "main.go"), []byte(`package main
import ("crypto/ecdsa"; "crypto/elliptic"; "crypto/rand"; "crypto/tls"; "crypto/x509"; "crypto/x509/pkix"; "encoding/base64"; "encoding/binary"; "encoding/json"; "encoding/pem"; "io"; "math/big"; "net"; "net/http"; "os"; "strings"; "sync/atomic"; "time")
var aliHits, googleHits atomic.Int64
var records = map[string][4]byte{"cn.example.com.": {198,51,100,20}, "global.example.com.": {198,51,100,30}, "sub.example.com.": {198,51,100,10}, "localhost.": {127,0,0,1}}
func buildDNSReply(req []byte) []byte {
	if len(req) < 12 { return nil }; idx := 12; var labels []string
	for idx < len(req) && req[idx] != 0 { l := int(req[idx]); idx++; if idx+l > len(req) { return nil }; labels = append(labels, strings.ToLower(string(req[idx:idx+l]))); idx += l }
	if idx+5 > len(req) { return nil }; qe := idx+1; qt := binary.BigEndian.Uint16(req[qe:qe+2]); q := req[12:qe+4]; resp := make([]byte, 12, 128); copy(resp[:2], req[:2]); resp[2], resp[3] = 0x81, 0x80; binary.BigEndian.PutUint16(resp[4:6], 1)
	if ip, ok := records[strings.Join(labels, ".")+"."]; ok && qt == 1 { binary.BigEndian.PutUint16(resp[6:8], 1); resp = append(resp, q...); return append(resp, 0xc0,0x0c,0,1,0,1,0,0,0,0x3c,0,4, ip[0],ip[1],ip[2],ip[3]) }
	return append(resp, q...)
}
func genCerts(caOut string) tls.Certificate {
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); ct := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SingCtl E2E Root CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24*time.Hour), KeyUsage: x509.KeyUsageCertSign|x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
	cd, _ := x509.CreateCertificate(rand.Reader, ct, ct, &ck.PublicKey, ck); _ = os.WriteFile(caOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cd}), 0644)
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); st := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SingCtl E2E DoH"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24*time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("223.5.5.5"), net.ParseIP("223.6.6.6"), net.ParseIP("1.12.12.12"), net.ParseIP("8.8.8.8"), net.ParseIP("198.51.100.10")}, DNSNames: []string{"dns.alidns.com","dns.google"}}
	sd, _ := x509.CreateCertificate(rand.Reader, st, ct, &sk.PublicKey, ck); kd, _ := x509.MarshalECPrivateKey(sk); pair, _ := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sd}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})); return pair
}
func serveUDPDNS(addr string) { pc, err := net.ListenPacket("udp4", addr); if err != nil { return }; buf := make([]byte, 2048); for { n, ra, err := pc.ReadFrom(buf); if err == nil { if r := buildDNSReply(buf[:n]); len(r) > 0 { _, _ = pc.WriteTo(r, ra) } } } }
func serveDoH(ip string, cert tls.Certificate, cnt *atomic.Int64) {
	mux := http.NewServeMux(); mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		var raw []byte; if r.Method == http.MethodGet { raw, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns")) } else { raw, _ = io.ReadAll(io.LimitReader(r.Body, 4096)) }
		rep := buildDNSReply(raw); if len(rep) == 0 { http.Error(w, "bad", 400); return }; cnt.Add(1); w.Header().Set("Content-Type", "application/dns-message"); _, _ = w.Write(rep)
	})
	if ln, err := net.Listen("tcp4", ip+":443"); err == nil { _ = (&http.Server{Handler: mux}).Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})) }
}
func serveSite(addr, body, sub string) {
	mux := http.NewServeMux(); mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sub": _, _ = w.Write([]byte(sub))
		case "/doh-hits": _ = json.NewEncoder(w).Encode(map[string]int64{"aliHits": aliHits.Load(), "googleHits": googleHits.Load()})
		case "/large": c := strings.Repeat("X", 1024); for range 128 { _, _ = w.Write([]byte(c)) }
		case "/hold": _, _ = w.Write([]byte("HOLD_START\n")); if f, ok := w.(http.Flusher); ok { f.Flush() }; time.Sleep(2500*time.Millisecond); _, _ = w.Write([]byte("HOLD_DONE\n"))
		default: _, _ = w.Write([]byte(body))
		}
	}); _ = http.ListenAndServe(addr, mux)
}
func main() { cert := genCerts("/tmp/e2e-ca.crt"); if len(os.Args) > 1 && os.Args[1] == "--gen-ca-only" { return }; go serveUDPDNS("0.0.0.0:53"); go serveDoH("223.5.5.5", cert, &aliHits); go serveDoH("8.8.8.8", cert, &googleHits); go serveSite("198.51.100.10:8080", "SUB_ROOT", os.Getenv("SUB_PAYLOAD")); go serveSite("198.51.100.20:80", "CN_DIRECT_OK", ""); serveSite("198.51.100.30:80", "GLOBAL_PROXY_OK", "") }`), 0644)
	outBin := filepath.Join(workDir, "wan-helper")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", outBin, ".")
	cmd.Dir, cmd.Env = hDir, append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build wan-helper failed: %v\n%s", err, out)
	}
	return outBin
}

func setupWANServer(t *testing.T, ctx context.Context, wanC string) string {
	t.Helper()
	ssURI := fmt.Sprintf("ss://%s@%s:8388#TestWANNode\n", base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:singctl-e2e-pass")), wanSrvIP)
	return strings.TrimSpace(mustExec(t, ctx, wanC, fmt.Sprintf("set -e\nfor x in %s/24 %s/24 %s/32 %s/32; do ip addr add \"$x\" dev eth0 || true; done\nip route replace %s via %s\nexport SUB_PAYLOAD=%q\n/usr/bin/wan-helper </dev/null >/tmp/wan_helper.log 2>&1 &\nmkdir -p /etc/sing-box\necho '{\"log\":{\"level\":\"warn\"},\"inbounds\":[{\"type\":\"shadowsocks\",\"tag\":\"ss-in\",\"listen\":\"%s\",\"listen_port\":8388,\"method\":\"aes-128-gcm\",\"password\":\"singctl-e2e-pass\"}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}' > /etc/sing-box/server.json\n/usr/bin/sing-box run -c /etc/sing-box/server.json </dev/null >/tmp/wan_singbox.log 2>&1 &\nfor i in 1 2 3 4 5 6 7 8 9 10; do [ -s /tmp/e2e-ca.crt ] && break; sleep 1; done\ncat /tmp/e2e-ca.crt", wanCNIP, wanGlobIP, aliDoHIP, googleDoH, lanSubnet, mainWANIP, base64.StdEncoding.EncodeToString([]byte(ssURI)), wanSrvIP)))
}

func verifyClientSourceIPPreserved(t *testing.T, ctx context.Context, cliC, sideC, rawCfg string) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		_, err := execIn(ctx, cliC, "curl -fsS --max-time 6 http://global.example.com/hold >/dev/null")
		errCh <- err
	}()
	time.Sleep(700 * time.Millisecond)
	var doc struct {
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
				Secret             string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal([]byte(rawCfg), &doc); err != nil {
		t.Fatal(err)
	}
	connJSON := mustExec(t, ctx, sideC, fmt.Sprintf(`curl -fsS -H "Authorization: Bearer %s" "http://%s/connections"`, doc.Experimental.ClashAPI.Secret, doc.Experimental.ClashAPI.ExternalController))
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	var snap struct {
		Connections []struct {
			Metadata struct {
				SourceIP string `json:"sourceIP"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	_ = json.Unmarshal([]byte(connJSON), &snap)
	for _, c := range snap.Connections {
		if c.Metadata.SourceIP == cliLANIP {
			return
		}
	}
	t.Fatalf("expected sourceIP %s in /connections: %s", cliLANIP, connJSON)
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
