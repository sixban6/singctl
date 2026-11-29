// 文件职责：使用真实 OpenWrt Docker 多容器集群端到端验证 VLAN 自动分段、UCI 实写、netifd/fw4 隔离、透明代理绕行与 Safe Commit 自动回滚。
package vlan_e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/singbox/scripts"
	"singctl/internal/vlan"
)

func TestVLANClusterOpenWrt24E2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt VLAN Docker cluster E2E in -short mode")
	}
	ctx := t.Context()
	requireDockerAndImage(t, ctx, openWrt24Image)
	repoRoot, _ := filepath.Abs("../../..")
	workDir := t.TempDir()
	arch := detectImageGoArch(t, ctx, openWrt24Image)
	singctlBin, probeBin := crossCompileSingCtl(t, ctx, repoRoot, workDir, arch), buildProbeHelper(t, ctx, workDir, arch)

	prefix := fmt.Sprintf("sc-vlan-%d", time.Now().UnixNano()%1000000)
	wanNet, upC, rtrC := prefix+"-wan", prefix+"-upstream", prefix+"-router"
	const mgmtSock, iotSock = "/tmp/ns-mgmt.sock", "/tmp/ns-iot.sock"
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = dockerExec(cctx, rtrC, `/usr/bin/singctl web stop >/dev/null 2>&1 || true; killall netifd ubusd vlan-probe >/dev/null 2>&1 || true; for i in br-lan.28 br-lan.30 br-lan lan1 lan2 lan3 lan4; do ip link del "$i" 2>/dev/null || true; done`)
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", rtrC, upC).Run()
		_ = exec.CommandContext(cctx, "docker", "network", "rm", wanNet).Run()
	})

	mustRun(t, ctx, "docker", "network", "create", "--subnet=198.51.100.0/24", "--gateway=198.51.100.254", wanNet)
	startC := func(name, ip string, mounts ...string) {
		args := []string{"run", "-d", "--name", name, "--hostname", name, "--privileged", "--sysctl", "net.ipv4.ip_forward=1", "--network", wanNet, "--ip", ip}
		for _, m := range mounts {
			args = append(args, "-v", m)
		}
		mustRun(t, ctx, "docker", append(args, openWrt24Image, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/run /var/state && exec sleep 3600")...)
	}
	startC(upC, "198.51.100.1", probeBin+":/usr/bin/vlan-probe:ro")
	startC(rtrC, "198.51.100.2", singctlBin+":/usr/bin/singctl:ro", probeBin+":/usr/bin/vlan-probe:ro")
	mustDockerExec(t, ctx, upC, "ip addr add 198.51.100.10/24 dev eth0; ip addr add 203.0.113.20/32 dev lo; ip route replace 192.168.29.0/24 via 198.51.100.2; ip route replace 192.168.20.0/24 via 198.51.100.2\n/usr/bin/vlan-probe serve 198.51.100.1:8080 upstream-lan </dev/null >/tmp/up-lan.log 2>&1 &\n/usr/bin/vlan-probe serve 203.0.113.20:8080 public-net </dev/null >/tmp/up-pub.log 2>&1 &")

	uciCmd := uciWriteFilesCmd(
		"config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\nconfig device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\tlist ports 'lan3'\n\tlist ports 'lan4'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.29.1'\n\toption netmask '255.255.255.0'\nconfig interface 'wan'\n\toption device 'eth0'\n\toption proto 'static'\n\toption ipaddr '198.51.100.2'\n\toption netmask '255.255.255.0'\n\toption gateway '198.51.100.1'",
		"config dnsmasq\n\toption domainneeded '1'\n\toption localise_queries '1'\n\toption rebind_protection '1'\n\toption local '/lan/'\n\toption domain 'lan'\n\toption expandhosts '1'\n\toption leasefile '/tmp/dhcp.leases'\nconfig dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'\n\toption leasetime '12h'\nconfig dhcp 'wan'\n\toption interface 'wan'\n\toption ignore '1'",
		"config wifi-device 'MT7986_1_1'\n\toption type 'mtwifi'\n\toption phy 'ra0'\n\toption band '2g'\nconfig wifi-device 'MT7986_1_2'\n\toption type 'mtwifi'\n\toption phy 'rax0'\n\toption band '5g'",
		"config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\nconfig zone\n\toption name 'lan'\n\tlist network 'lan'\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n\toption masq '1'\nconfig forwarding\n\toption src 'lan'\n\toption dest 'wan'",
	)
	mustDockerExec(t, ctx, rtrC, fmt.Sprintf(`set -e
MGMT_PID=$(/usr/bin/vlan-probe netns-spawn /tmp/ns-mgmt.pid %s)
IOT_PID=$(/usr/bin/vlan-probe netns-spawn /tmp/ns-iot.pid %s)
sleep 1
ip link add lan1 type veth && ip link set veth0 name mgmt0 && ip link set mgmt0 netns "$MGMT_PID" && ip link set lan1 up
ip link add lan3 type veth && ip link set veth0 name iot0 && ip link set iot0 netns "$IOT_PID" && ip link set lan3 up
ip link add lan2 type dummy && ip link set lan2 down; ip link add lan4 type dummy && ip link set lan4 down
echo '{"model":{"id":"netcore,n60-pro-e2e","name":"Netcore N60 Pro (Docker E2E)"},"network":{"lan":{"ports":["lan0","lan1","lan2","lan3","lan4","lan5"]},"wan":{"device":"eth0"}}}' > /etc/board.json
%s
mkdir -p /etc/singctl /etc/sing-box
printf "singbox:\n  config_path: /etc/sing-box/config.json\n" > /etc/singctl/singctl.yaml && chmod 0600 /etc/singctl/singctl.yaml
/sbin/ubusd </dev/null >/tmp/ubusd.log 2>&1 &; sleep 1
/sbin/netifd </dev/null >/tmp/netifd.log 2>&1 &; sleep 2
ip route replace default via 198.51.100.1 dev eth0
fw4 start >/tmp/fw4-init.log 2>&1 || /etc/init.d/firewall restart >/tmp/fw4-init.log 2>&1 || { cat /tmp/fw4-init.log; exit 1; }
nft -f - <<'NFTEOF'
table inet sing-box { chain prerouting { type filter hook prerouting priority mangle; policy accept; fib daddr type local accept; ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept; meta l4proto { tcp, udp } counter comment "singbox-tproxy-hit"; } }
NFTEOF
/usr/bin/singctl web start --no-service -c /etc/singctl/singctl.yaml -l :8090 </dev/null >/tmp/singctl-web-e2e.log 2>&1 || { cat /tmp/singctl-web-e2e.log; exit 1; }`, mgmtSock, iotSock, uciCmd))

	mustNetNSSh(t, ctx, rtrC, mgmtSock, "ip link set lo up; ip link set mgmt0 up; ip addr add 192.168.29.50/24 dev mgmt0; ip route replace default via 192.168.29.1")
	mustNetNSSh(t, ctx, rtrC, iotSock, "ip link set lo up; ip link set iot0 up; ip addr add 192.168.29.60/24 dev iot0; ip route replace default via 192.168.29.1")
	mustDockerExec(t, ctx, rtrC, "/usr/bin/vlan-probe netns-ctl "+iotSock+" serve 0.0.0.0:8088 iot-device")
	waitUntil(t, 15*time.Second, "mgmt reaches WebUI", func() bool {
		c, _, e := probeNetNSHTTP(ctx, rtrC, mgmtSock, "GET", "http://192.168.29.1:8090/api/vlan/overview", "-", "")
		return e == nil && c == 200
	})

	// Stage 1-2: Topology probe, phantom port filtering, & lockout prevention
	_, ovRaw := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "GET", "http://192.168.29.1:8090/api/vlan/overview", nil)
	var ov vlan.Overview
	if json.Unmarshal([]byte(ovRaw), &ov) != nil || !ov.Supported || ov.Driver != vlan.DriverDSA || ov.CallerSegmentID != "lan" || ov.CallerIP != "192.168.29.50" {
		t.Fatalf("unexpected overview: %s", ovRaw)
	}
	ports := map[string]vlan.PortInfo{}
	for _, p := range ov.Ports {
		ports[p.Name] = p
	}
	if _, b0 := ports["lan0"]; b0 || func() bool { _, b := ports["lan5"]; return b }() || !ports["lan1"].IsMgmt || ports["lan3"].IsMgmt {
		t.Fatalf("unexpected ports: %+v", ports)
	}
	if c, b := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/vlan/apply", vlan.SaveSegmentRequest{ID: "iot", VLANID: 28, IPAddr: "192.168.20.1", ProxyMode: vlan.ProxyModeDirect, Ports: map[string]string{"lan1": vlan.PortModeAccess}, Policy: vlan.SecurityPolicy{AllowWAN: true}}); c != 400 {
		t.Fatalf("expected 400 locking lan1, got %d %s", c, b)
	}
	if c, b := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "DELETE", "http://192.168.29.1:8090/api/vlan/segment/lan", nil); c != 400 {
		t.Fatalf("expected 400 deleting lan, got %d %s", c, b)
	}

	// Stage 3-4: Create VLAN 28 (iot direct bypass + HA allow), confirm, check data-plane isolation
	iotReq := vlan.SaveSegmentRequest{
		ID: "iot", DisplayName: "智能家居隔离网", Preset: vlan.PresetIoT, VLANID: 28, IPAddr: "192.168.20.1", ProxyMode: vlan.ProxyModeDirect,
		Ports: map[string]string{"lan3": vlan.PortModeAccess}, TTLSec: 180,
		Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true, AllowFromMainLAN: true, TrustedSourceIPs: []string{"198.51.100.10"}, AllowMDNS: true},
	}
	code, applyBody := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/vlan/apply", iotReq)
	var applyRes struct {
		OK              bool   `json:"ok"`
		SafeCommitToken string `json:"safeCommitToken"`
	}
	if code != 200 || json.Unmarshal([]byte(applyBody), &applyRes) != nil || !applyRes.OK || applyRes.SafeCommitToken == "" {
		t.Fatalf("apply iot failed: %d %s", code, applyBody)
	}
	waitUntil(t, 12*time.Second, "br-lan.28 192.168.20.1/24", func() bool {
		out, err := dockerExec(ctx, rtrC, "ip -4 addr show dev br-lan.28 2>/dev/null")
		return err == nil && strings.Contains(out, "192.168.20.1/24")
	})
	if c, ovA := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "GET", "http://192.168.29.1:8090/api/vlan/overview", nil); c != 200 || !strings.Contains(ovA, `"id":"iot"`) {
		t.Fatalf("mgmt lost access: %d %s", c, ovA)
	}
	bypass := mustDockerExec(t, ctx, rtrC, "ls -l /etc/singctl/vlan-proxy-bypass.list; cat /etc/singctl/vlan-proxy-bypass.list; nft list chain inet sing-box prerouting; nft list chain inet fw4 input_iot; nft list chain inet fw4 forward_iot")
	for _, w := range []string{"-rw-------", "192.168.20.0/24", "singctl-vlan-bypass", "SingCtl-Block-Mgmt-iot", "SingCtl-Block-Upstream-iot"} {
		if !strings.Contains(bypass, w) {
			t.Fatalf("bypass missing %q:\n%s", w, bypass)
		}
	}
	mustNetNSSh(t, ctx, rtrC, iotSock, "ip addr flush dev iot0; ip addr add 192.168.20.50/24 dev iot0; ip link set iot0 up; ip route replace default via 192.168.20.1")
	waitUntil(t, 10*time.Second, "iot reaches 203.0.113.20", func() bool {
		c, b, e := probeNetNSHTTP(ctx, rtrC, iotSock, "GET", "http://203.0.113.20:8080/", "-", "")
		return e == nil && c == 200 && strings.Contains(b, "OK:public-net")
	})
	if nftCnt := mustDockerExec(t, ctx, rtrC, "nft list chain inet sing-box prerouting"); !strings.Contains(nftCnt, `ip saddr 192.168.20.0/24`) || !strings.Contains(nftCnt, `packets 0 bytes 0 comment "singbox-tproxy-hit"`) {
		t.Fatalf("expected 0 tproxy hits:\n%s", nftCnt)
	}
	for _, url := range []string{"http://192.168.20.1:8090/", "http://198.51.100.1:8080/"} {
		if c, b, e := probeNetNSHTTP(ctx, rtrC, iotSock, "GET", url, "-", ""); e == nil {
			t.Fatalf("iot reached blocked %s (%d %s)", url, c, b)
		}
	}
	if c, b, e := probeHTTP(ctx, upC, "GET", "http://192.168.20.50:8088/", "198.51.100.10", ""); e != nil || c != 200 || !strings.Contains(b, "OK:iot-device") {
		t.Fatalf("trusted HA failed: %d %s %v", c, b, e)
	}
	if c, b, e := probeHTTP(ctx, upC, "GET", "http://192.168.20.50:8088/", "198.51.100.1", ""); e == nil {
		t.Fatalf("untrusted reached iot:8088 (%d %s)", c, b)
	}
	if c, cb := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/safe-commit/confirm", map[string]string{"token": applyRes.SafeCommitToken}); c != 200 || !strings.Contains(cb, `"confirmed":true`) {
		t.Fatalf("confirm failed: %d %s", c, cb)
	}

	// Stage 5-8: Boot script fw_apply, follow mode removes bypass, Safe Commit rollback restores UCI+wireless, delete iot
	sp := filepath.Join(workDir, "openwrt_nft_lib.sh")
	_ = os.WriteFile(sp, []byte(stripScriptMain(scripts.GetOpenWrtStartScript(scripts.BackendNFTables))), 0700)
	mustRun(t, ctx, "docker", "cp", sp, rtrC+":/tmp/openwrt_nft_lib.sh")
	if out := mustDockerExec(t, ctx, rtrC, ". /tmp/openwrt_nft_lib.sh && fw_apply && cat /etc/sing-box/singbox.nft"); !strings.Contains(out, `ip saddr { 192.168.20.0/24 } fib daddr type != local accept comment "singctl-vlan-bypass"`) {
		t.Fatalf("singbox.nft missing bypass:\n%s", out)
	}
	iotReq.ProxyMode = vlan.ProxyModeFollow
	if c, b := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/vlan/apply", iotReq); c != 200 {
		t.Fatalf("switch follow failed: %d %s", c, b)
	}
	if out := mustDockerExec(t, ctx, rtrC, "cat /etc/singctl/vlan-proxy-bypass.list; nft list chain inet sing-box prerouting"); strings.Contains(out, "192.168.20.0/24") {
		t.Fatalf("follow mode kept bypass:\n%s", out)
	}
	mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/safe-commit/confirm", map[string]string{})

	guestReq := vlan.SaveSegmentRequest{
		ID: "guest", DisplayName: "访客隔离网", Preset: vlan.PresetGuest, VLANID: 30, IPAddr: "192.168.30.1", ProxyMode: vlan.ProxyModeDirect, TTLSec: 180,
		Wireless: &vlan.WirelessSpec{Enabled: true, Radio: "MT7986_1_1", SSID: "Guest-E2E", Password: "GuestPass1234", Encryption: "sae-mixed", Isolate: true},
		Policy:   vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	}
	if c, b := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/vlan/apply", guestReq); c != 200 {
		t.Fatalf("apply guest failed: %d %s", c, b)
	}
	if strings.TrimSpace(mustDockerExec(t, ctx, rtrC, "uci get network.guest.ipaddr")) != "192.168.30.1" {
		t.Fatal("guest network missing before rollback")
	}
	if c, rb := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/safe-commit/rollback", map[string]string{"trigger": "e2e-verify"}); c != 200 || !strings.Contains(rb, `"openwrt_network:reload"`) {
		t.Fatalf("rollback failed: %d %s", c, rb)
	}
	for _, cmd := range []string{"uci -q get network.guest.ipaddr", "uci -q get wireless.singctl_vlan_guest.ssid"} {
		if out, err := dockerExec(ctx, rtrC, cmd); err == nil && strings.TrimSpace(out) != "" {
			t.Fatalf("%q still set after rollback: %s", cmd, out)
		}
	}
	if c, b := mustNetNSJSON(t, ctx, rtrC, mgmtSock, "DELETE", "http://192.168.29.1:8090/api/vlan/segment/iot", nil); c != 200 || !strings.Contains(b, `"ok":true`) {
		t.Fatalf("delete iot failed: %d %s", c, b)
	}
	if out, err := dockerExec(ctx, rtrC, "uci -q get network.iot.ipaddr"); err == nil && strings.TrimSpace(out) != "" {
		t.Fatalf("network.iot remains: %s", out)
	}
	mustNetNSJSON(t, ctx, rtrC, mgmtSock, "POST", "http://192.168.29.1:8090/api/safe-commit/confirm", map[string]string{})
}

func TestVLANProxyBypassIPTablesOpenWrtE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt iptables VLAN bypass E2E in -short mode")
	}
	ctx := t.Context()
	requireDockerAndImage(t, ctx, openWrtIptImg)
	sp := filepath.Join(t.TempDir(), "openwrt_ipt_lib.sh")
	_ = os.WriteFile(sp, []byte(stripScriptMain(scripts.GetOpenWrtStartScript(scripts.BackendIPTables))), 0700)
	cname := fmt.Sprintf("sc-vlan-ipt-%d", time.Now().UnixNano()%1000000)
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", cname).Run()
	})
	mustRun(t, ctx, "docker", "run", "-d", "--name", cname, "--privileged", "-v", sp+":/tmp/openwrt_ipt_lib.sh:ro", openWrtIptImg, "/bin/sh", "-c", "exec sleep 300")
	out := mustDockerExec(t, ctx, cname, "mkdir -p /etc/singctl\nprintf '# Managed\\n192.168.20.0/24\\n192.168.30.0/24\\n' > /etc/singctl/vlan-proxy-bypass.list && chmod 0600 /etc/singctl/vlan-proxy-bypass.list\n. /tmp/openwrt_ipt_lib.sh && collect_vlan_proxy_bypass_cidrs\necho \"COLLECTED=$BYPASS_VLAN_V4_CIDRS\"\niptables -t mangle -N SING_BOX\niptables -t mangle -A SING_BOX -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true\nfor cidr in $BYPASS_VLAN_V4_CIDRS; do iptables -t mangle -A SING_BOX -s \"$cidr\" -m comment --comment singctl-vlan-bypass -j RETURN 2>/dev/null || iptables -t mangle -A SING_BOX -s \"$cidr\" -j RETURN; done\niptables -t mangle -S SING_BOX && fw_stop_cleanup")
	for _, w := range []string{"COLLECTED=192.168.20.0/24 192.168.30.0/24", "-A SING_BOX -s 192.168.20.0/24", "-A SING_BOX -s 192.168.30.0/24"} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q:\n%s", w, out)
		}
	}
}

func stripScriptMain(s string) string {
	for _, sep := range []string{"\nmain ", "\nmain\n"} {
		if idx := strings.LastIndex(s, sep); idx > 0 {
			return s[:idx] + "\n"
		}
	}
	return s
}
