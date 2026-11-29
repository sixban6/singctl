package tailscale_p2p_e2e

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/tailscale"
)

const (
	e2eImageTag                                              = "singctl-openwrt24-e2e:local"
	wanSubnet, wanGW, routerWANIP, peerAWANIP, peerBWANIP    = "198.51.100.0/24", "198.51.100.254", "198.51.100.100", "198.51.100.10", "198.51.100.20"
	lanSubnet, lanGW, routerLANIP, lanSrvIP                  = "192.168.180.0/24", "192.168.180.254", "192.168.180.1", "192.168.180.10"
	tsSubnet, tsGW, routerTSIP, remoteRtrTSIP, adminLaptopIP = "100.64.200.0/24", "100.64.200.254", "100.64.200.1", "100.64.200.2", "100.64.200.99"
	remoteLANIP, remoteSubnet                                = "192.168.55.10", "192.168.55.0/24"
)

func TestTailscaleP2PDefenseOpenWrtE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt Tailscale P2P Defense Docker E2E in -short mode")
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
	probeBin := buildProbeHelperBinary(t, ctx, workDir, targetArch)
	nftDropInDir := filepath.Join(workDir, "nftables.d")
	_ = os.MkdirAll(nftDropInDir, 0755)

	prefix := fmt.Sprintf("sc-tsp2p-%d", time.Now().UnixNano()%1000000)
	wanNet, lanNet, tsNet := prefix+"-wan", prefix+"-lan", prefix+"-ts"
	routerC, peerAC, peerBC, lanSrvC, tsPeersC := prefix+"-router", prefix+"-peera", prefix+"-peerb", prefix+"-lansrv", prefix+"-tspeers"
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", tsPeersC, lanSrvC, peerBC, peerAC, routerC).Run()
		_ = exec.CommandContext(cctx, "docker", "network", "rm", tsNet, lanNet, wanNet).Run()
	})

	for _, n := range [][3]string{{wanSubnet, wanGW, wanNet}, {lanSubnet, lanGW, lanNet}, {tsSubnet, tsGW, tsNet}} {
		mustRun(t, ctx, "docker", "network", "create", "--subnet="+n[0], "--gateway="+n[1], n[2])
	}
	startC := func(name, netN, ip string, extra ...string) {
		args := append([]string{"run", "-d", "--name", name, "--hostname", name, "--cap-add=NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1", "--network", netN, "--ip", ip}, extra...)
		mustRun(t, ctx, "docker", append(args, e2eImageTag, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/resolv.conf.d && exec sleep 3600")...)
	}
	startC(routerC, wanNet, routerWANIP, "-v", probeBin+":/usr/bin/p2p-probe:ro", "-v", nftDropInDir+":/usr/share/nftables.d")
	mustRun(t, ctx, "docker", "network", "connect", "--ip", routerLANIP, lanNet, routerC)
	mustRun(t, ctx, "docker", "network", "connect", "--ip", routerTSIP, tsNet, routerC)
	for _, c := range [][3]string{{peerAC, wanNet, peerAWANIP}, {peerBC, wanNet, peerBWANIP}, {lanSrvC, lanNet, lanSrvIP}, {tsPeersC, tsNet, remoteRtrTSIP}} {
		startC(c[0], c[1], c[2], "-v", probeBin+":/usr/bin/p2p-probe:ro")
	}

	mustExec(t, ctx, routerC, fmt.Sprintf("set -e\nWAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^198\\.51\\.100\\./ {print $2; exit}')\nLAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^192\\.168\\.180\\./ {print $2; exit}')\nTS_IF=$(ip -o -4 addr show | awk '$4 ~ /^100\\.64\\.200\\./ {print $2; exit}')\n[ \"$TS_IF\" != \"tailscale0\" ] && { ip link set \"$TS_IF\" down; ip link set \"$TS_IF\" name tailscale0; ip link set tailscale0 up; ip addr replace %s/24 dev tailscale0; }\nip route replace %s via %s dev tailscale0\ncat << FWEOF > /etc/config/firewall\nconfig defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n\toption synflood_protect '1'\nconfig zone\n\toption name 'lan'\n\tlist device \"$LAN_IF\"\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\nconfig zone\n\toption name 'wan'\n\tlist device \"$WAN_IF\"\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n\toption masq '1'\nconfig zone\n\toption name 'tailscale'\n\tlist device 'tailscale0'\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\n\toption masq '1'\nconfig forwarding\n\toption src 'lan'\n\toption dest 'wan'\nconfig forwarding\n\toption src 'tailscale'\n\toption dest 'lan'\nconfig forwarding\n\toption src 'lan'\n\toption dest 'tailscale'\nconfig forwarding\n\toption src 'tailscale'\n\toption dest 'wan'\nFWEOF\nmkdir -p /etc/nftables.d /usr/share/nftables.d && /sbin/fw4 -q check && /sbin/fw4 -q start\np2p-probe udp-echo %s:41641 /tmp/udp41641.count </dev/null >/tmp/udp41641.log 2>&1 &\np2p-probe tcp-echo %s:8090 </dev/null >/tmp/tcp8090.log 2>&1 &\nfor i in 1 2 3 4 5; do [ -f /tmp/udp41641.count ] && break; sleep 1; done", routerTSIP, remoteSubnet, remoteRtrTSIP, routerWANIP, routerTSIP))
	mustExec(t, ctx, lanSrvC, fmt.Sprintf("set -e\nip route replace default via %s\np2p-probe tcp-echo %s:8445 </dev/null >/tmp/tcp8445.log 2>&1 &\np2p-probe tcp-echo %s:8080 </dev/null >/tmp/tcp8080.log 2>&1 &\nsleep 1", routerLANIP, lanSrvIP, lanSrvIP))
	mustExec(t, ctx, tsPeersC, fmt.Sprintf("set -e\nTS_DEV=$(ip -o -4 addr show | awk '$4 ~ /^100\\.64\\.200\\./ {print $2; exit}')\nip addr add %s/24 dev \"$TS_DEV\" || true; ip addr add %s/24 dev \"$TS_DEV\" || true\nip route replace %s via %s dev \"$TS_DEV\"\np2p-probe tcp-echo %s:9001 </dev/null >/tmp/tcp9001.log 2>&1 &\nsleep 1", remoteLANIP, adminLaptopIP, lanSubnet, routerTSIP, remoteRtrTSIP))

	fw4Mgr := &tailscale.FW4Manager{BaseDir: nftDropInDir, Runner: func(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", routerC, name}, args...)...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		return cmd.CombinedOutput()
	}}
	now := time.Now().UTC()
	resolved := []tailscale.ResolvedPeerACL{{
		Config:       config.TailscaleP2PPeerConfig{ID: "nRemoteRouter", Name: "router-remote", TailscaleIP: remoteRtrTSIP, JITEnabled: true, AccessMode: config.TailscaleAccessOutboundOnly},
		TailscaleIPs: []string{remoteRtrTSIP}, PrimaryRoutes: []string{remoteSubnet},
	}}
	p2pCfg := config.TailscaleP2PAssistConfig{Enabled: true, JITWindowSec: 8, ListenPort: 41641}
	apply := func(wantMode string) {
		t.Helper()
		dropIns, err := tailscale.RenderFW4DropIns(p2pCfg, resolved, lanSubnet, now)
		if err != nil {
			t.Fatal(err)
		}
		if mode, err := fw4Mgr.Apply(ctx, dropIns); err != nil || (wantMode != "" && mode != wantMode) {
			t.Fatalf("Apply got mode=%q err=%v want=%q", mode, err, wantMode)
		}
	}
	sendUDPDelta := func(c, src string, kinds ...string) int {
		var sb strings.Builder
		sb.WriteString("set -e\n")
		for _, k := range kinds {
			fmt.Fprintf(&sb, "p2p-probe udp-send %s %s:41641 %s\n", src, routerWANIP, k)
		}
		c0, _ := strconv.Atoi(strings.TrimSpace(mustExec(t, ctx, routerC, "cat /tmp/udp41641.count")))
		mustExec(t, ctx, c, sb.String())
		time.Sleep(220 * time.Millisecond)
		c1, _ := strconv.Atoi(strings.TrimSpace(mustExec(t, ctx, routerC, "cat /tmp/udp41641.count")))
		return c1 - c0
	}
	assertTCPBlocked := func(srcIP, dstAddr, desc string) {
		if out, err := execIn(ctx, tsPeersC, fmt.Sprintf("p2p-probe tcp-dial %s %s", srcIP, dstAddr)); err == nil {
			t.Fatalf("SECURITY VIOLATION [%s]: %s", desc, out)
		}
	}

	// 1-4: Idle zero-exposure, JIT pinhole + L2 payload filter, 5-tuple conntrack lock + CGNAT neighbor immunity
	apply(tailscale.ApplyModeFW4Reload)
	if cnt, _ := fw4Mgr.CountOpenPinholes(ctx); cnt != 0 || sendUDPDelta(peerAC, peerAWANIP+":0", "disco", "wg1") != 0 {
		t.Fatalf("idle zero-exposure violated: cnt=%d", cnt)
	}
	if err := fw4Mgr.OpenPinhole(ctx, []netip.Addr{netip.MustParseAddr(peerAWANIP)}, nil, 8); err != nil {
		t.Fatal(err)
	}
	if cnt, ips := fw4Mgr.CountOpenPinholes(ctx); cnt != 1 || len(ips) != 1 || ips[0] != peerAWANIP {
		t.Fatalf("expected pinhole for %s: cnt=%d ips=%v", peerAWANIP, cnt, ips)
	}
	if sendUDPDelta(peerBC, peerBWANIP+":0", "disco", "wg1") != 0 || sendUDPDelta(peerAC, peerAWANIP+":0", "garbage", "wg1bad") != 0 || sendUDPDelta(peerAC, peerAWANIP+":0", "disco", "wg1", "stun") != 3 {
		t.Fatal("pinhole L2/peer filtering mismatch")
	}
	mustExec(t, ctx, peerAC, fmt.Sprintf("p2p-probe udp-exchange %s:51001 %s:41641 disco", peerAWANIP, routerWANIP))
	if err := fw4Mgr.ClosePinhole(ctx, []netip.Addr{netip.MustParseAddr(peerAWANIP)}, nil); err != nil {
		t.Fatal(err)
	}
	if cnt, _ := fw4Mgr.CountOpenPinholes(ctx); cnt != 0 {
		t.Fatalf("pinhole not closed: %d", cnt)
	}
	mustExec(t, ctx, peerAC, fmt.Sprintf("p2p-probe udp-exchange %s:51001 %s:41641 data", peerAWANIP, routerWANIP))
	if d := sendUDPDelta(peerAC, peerAWANIP+":51002", "disco"); d != 0 {
		t.Fatalf("CGNAT neighbor penetrated: %d", d)
	}

	// 5-8: outbound_only, bidirectional_timed active/expired, nft_direct fallback under broken fw4, clean teardown
	assertTCPBlocked(remoteRtrTSIP, routerTSIP+":8090", "outbound_only peer->mgmt")
	assertTCPBlocked(remoteRtrTSIP, lanSrvIP+":8445", "outbound_only peer->lanSrv")
	assertTCPBlocked(remoteLANIP, lanSrvIP+":8445", "outbound_only remoteLAN->lanSrv")
	mustExec(t, ctx, lanSrvC, fmt.Sprintf("p2p-probe tcp-dial %s %s:9001", lanSrvIP, remoteRtrTSIP))
	mustExec(t, ctx, tsPeersC, fmt.Sprintf("p2p-probe tcp-dial %s %s:8090\np2p-probe tcp-dial %s %s:8445", adminLaptopIP, routerTSIP, adminLaptopIP, lanSrvIP))

	resolved[0].Config.AccessMode, resolved[0].Config.BidirectionalUntil, resolved[0].Config.AllowedLANTargets = config.TailscaleAccessBidirectionalTimed, now.Add(10*time.Minute).Format(time.RFC3339), []string{lanSrvIP + ":8445"}
	apply(tailscale.ApplyModeFW4Reload)
	mustExec(t, ctx, tsPeersC, fmt.Sprintf("p2p-probe tcp-dial %s %s:8445\np2p-probe tcp-dial %s %s:8445", remoteRtrTSIP, lanSrvIP, remoteLANIP, lanSrvIP))
	assertTCPBlocked(remoteRtrTSIP, lanSrvIP+":8080", "bidirectional_timed non-allowed port")
	assertTCPBlocked(remoteRtrTSIP, routerTSIP+":8090", "bidirectional_timed mgmt blocked")
	resolved[0].Config.BidirectionalUntil = now.Add(-1 * time.Minute).Format(time.RFC3339)
	apply("")
	assertTCPBlocked(remoteRtrTSIP, lanSrvIP+":8445", "expired bidirectional_timed")

	mustExec(t, ctx, routerC, "mkdir -p /etc/nftables.d && printf 'broken_thirdparty_token {\\n' > /etc/nftables.d/99-broken-thirdparty.nft")
	resolved[0].Config.AccessMode, resolved[0].Config.BidirectionalUntil = config.TailscaleAccessBidirectional, ""
	apply(tailscale.ApplyModeNFTDirect)
	mustExec(t, ctx, tsPeersC, fmt.Sprintf("p2p-probe tcp-dial %s %s:8445", remoteRtrTSIP, lanSrvIP))
	assertTCPBlocked(remoteRtrTSIP, lanSrvIP+":8080", "nft_direct non-allowed port")

	if err := fw4Mgr.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	tbl := mustExec(t, ctx, routerC, "nft list table inet fw4")
	for _, g := range []string{"TS_JIT_ALLOW4", "TS_JIT_ALLOW6", "singctl_ts_jit_guard", "singctl_ts_input_acl", "singctl_ts_forward_acl"} {
		if strings.Contains(tbl, g) {
			t.Fatalf("%s remains in fw4", g)
		}
	}
	mustExec(t, ctx, routerC, "rm -f /etc/nftables.d/99-broken-thirdparty.nft && /sbin/fw4 -q check")
}

func buildProbeHelperBinary(t *testing.T, ctx context.Context, workDir, targetArch string) string {
	t.Helper()
	pDir := filepath.Join(workDir, "probe")
	_ = os.MkdirAll(pDir, 0755)
	_ = os.WriteFile(filepath.Join(pDir, "go.mod"), []byte("module p2pprobe\n\ngo 1.24\n"), 0644)
	_ = os.WriteFile(filepath.Join(pDir, "main.go"), []byte(`package main
import ("bufio"; "fmt"; "net"; "os"; "sync/atomic"; "time")
func payloadFor(k string) []byte {
	switch k {
	case "disco": p := make([]byte, 80); copy(p[:6], []byte{0x54,0x53,0xf0,0x9f,0x92,0xac}); return p
	case "wg1": p := make([]byte, 148); p[0] = 0x01; return p
	case "wg1bad": p := make([]byte, 200); p[0] = 0x01; return p
	case "stun": p := make([]byte, 20); p[1] = 0x01; copy(p[4:8], []byte{0x21,0x12,0xa4,0x42}); p[8] = 0x11; return p
	case "garbage": return []byte("GARBAGE_PROBE_PACKET")
	case "data": return []byte("ESTABLISHED_DIRECT_DATA")
	default: return []byte(k)
	}
}
func main() {
	if len(os.Args) < 2 { os.Exit(2) }
	switch os.Args[1] {
	case "udp-echo":
		pc, err := net.ListenPacket("udp4", os.Args[2]); if err != nil { os.Exit(1) }; _ = os.WriteFile(os.Args[3], []byte("0\n"), 0644); var cnt atomic.Int64; buf := make([]byte, 4096)
		for { n, ra, err := pc.ReadFrom(buf); if err != nil || n == 0 { continue }; tmp := os.Args[3] + ".tmp"; _ = os.WriteFile(tmp, []byte(fmt.Sprintf("%d\n", cnt.Add(1))), 0644); _ = os.Rename(tmp, os.Args[3]); _, _ = pc.WriteTo([]byte("PONG"), ra) }
	case "udp-send", "udp-exchange":
		pc, err := net.ListenPacket("udp4", os.Args[2]); if err != nil { os.Exit(1) }; defer pc.Close(); ra, err := net.ResolveUDPAddr("udp4", os.Args[3]); if err != nil { os.Exit(1) }
		if _, err := pc.WriteTo(payloadFor(os.Args[4]), ra); err != nil { os.Exit(1) }
		if os.Args[1] == "udp-exchange" { _ = pc.SetReadDeadline(time.Now().Add(1500*time.Millisecond)); buf := make([]byte, 256); if n, _, err := pc.ReadFrom(buf); err != nil || string(buf[:n]) != "PONG" { os.Exit(1) } }
	case "tcp-echo":
		ln, err := net.Listen("tcp4", os.Args[2]); if err != nil { os.Exit(1) }; for { c, err := ln.Accept(); if err != nil { continue }; go func(c net.Conn) { defer c.Close(); _ = c.SetDeadline(time.Now().Add(3*time.Second)); _, _ = bufio.NewReader(c).ReadString('\n'); _, _ = c.Write([]byte("PONG\n")) }(c) }
	case "tcp-dial":
		c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(os.Args[2])}, Timeout: 1200*time.Millisecond}).Dial("tcp4", os.Args[3]); if err != nil { os.Exit(1) }; defer c.Close()
		_ = c.SetDeadline(time.Now().Add(1500*time.Millisecond)); _, _ = c.Write([]byte("PING\n")); if l, err := bufio.NewReader(c).ReadString('\n'); err != nil || l != "PONG\n" { os.Exit(1) }
	}
}`), 0644)
	outBin := filepath.Join(workDir, "p2p-probe")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", outBin, ".")
	cmd.Dir, cmd.Env = pDir, append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+targetArch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build p2p-probe failed: %v\n%s", err, out)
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
