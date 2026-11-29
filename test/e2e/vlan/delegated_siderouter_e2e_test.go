// 文件职责：使用真实 OpenWrt 24 与 OpenWrt 21 Docker 多容器集群端到端验证主/旁路由联动、防火墙重载持久化、真实 IP 透传与故障回切。
package vlan_e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/vlan"
)

func TestOpenWrt24DelegatedVLANToSideRouterE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt 24 delegated+side_router Docker E2E in -short mode")
	}
	runDelegatedSideRouterMatrixE2E(t, false)
}

func TestOpenWrt24DelegatedVLANToOpenWrt21SideRouterE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt 24 -> OpenWrt 21.02 side_router Docker E2E in -short mode")
	}
	runDelegatedSideRouterMatrixE2E(t, true)
}

func runDelegatedSideRouterMatrixE2E(t *testing.T, sideOpenWrt21 bool) {
	ctx := t.Context()
	requireDockerAndImage(t, ctx, openWrt24Image)
	sideImage, tag := openWrt24Image, "ow24"
	if sideOpenWrt21 {
		requireDockerAndImage(t, ctx, openWrt21Image)
		sideImage, tag = openWrt21Image, "ow21"
	}

	repoRoot, _ := filepath.Abs("../../..")
	workDir := t.TempDir()
	mainArch, sideArch := detectImageGoArch(t, ctx, openWrt24Image), detectImageGoArch(t, ctx, sideImage)
	singctlMainBin, singctlSideBin := crossCompileSingCtl(t, ctx, repoRoot, workDir, mainArch), crossCompileSingCtlFull(t, ctx, repoRoot, workDir, sideArch)
	mainProbeBin := buildProbeHelper(t, ctx, workDir, mainArch)
	sideProbeBin := mainProbeBin
	if sideArch != mainArch {
		sideProbeBin = buildProbeHelper(t, ctx, workDir, sideArch)
	}

	prefix := fmt.Sprintf("sc-del-%s-%d", tag, time.Now().UnixNano()%100000)
	wanNet, wanC, mainC, sideC := prefix+"-wan", prefix+"-wan", prefix+"-main", prefix+"-side"
	const mgmtSock, vlanSock = "/tmp/ns-mgmt.sock", "/tmp/ns-vlan.sock"
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_, _ = dockerExec(cctx, mainC, `/usr/bin/singctl daemon stop >/dev/null 2>&1 || true; /etc/init.d/dnsmasq stop >/dev/null 2>&1 || true; killall netifd procd ubusd dnsmasq vlan-probe singctl >/dev/null 2>&1 || true; for i in br-lan.8 br-lan.1 br-lan lan1 lan2 lan3 lan4; do ip link del "$i" 2>/dev/null || true; done`)
		_, _ = dockerExec(cctx, sideC, `/usr/bin/singctl web stop >/dev/null 2>&1 || true; /etc/init.d/dnsmasq stop >/dev/null 2>&1 || true; killall netifd procd ubusd dnsmasq sing-box vlan-probe singctl >/dev/null 2>&1 || true`)
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", mainC, sideC, wanC).Run()
		_ = exec.CommandContext(cctx, "docker", "network", "rm", wanNet).Run()
	})

	mustRun(t, ctx, "docker", "network", "create", "--subnet=198.51.100.0/24", "--gateway=198.51.100.254", wanNet)
	mustRun(t, ctx, "docker", "run", "-d", "--name", wanC, "--hostname", wanC, "--privileged", "--sysctl", "net.ipv4.ip_forward=1", "--network", wanNet, "--ip", "198.51.100.1", "-v", mainProbeBin+":/usr/bin/vlan-probe:ro", openWrt24Image, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/run /var/state && exec sleep 3600")
	mustRun(t, ctx, "docker", "run", "-d", "--name", mainC, "--hostname", mainC, "--privileged", "--sysctl", "net.ipv4.ip_forward=1", "--network", wanNet, "--ip", "198.51.100.2", "-v", singctlMainBin+":/usr/bin/singctl:ro", "-v", mainProbeBin+":/usr/bin/vlan-probe:ro", openWrt24Image, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/run /var/state && exec sleep 3600")
	mustRun(t, ctx, "docker", "run", "-d", "--name", sideC, "--hostname", sideC, "--privileged", "--sysctl", "net.ipv4.ip_forward=1", "--network", "none", "-v", singctlSideBin+":/usr/bin/singctl:ro", "-v", sideProbeBin+":/usr/bin/vlan-probe:ro", "-v", sideProbeBin+":/usr/bin/sing-box:ro", sideImage, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/run /var/state && exec sleep 3600")
	wireContainerVeth(t, ctx, mainC, "lan2", sideC, "eth0")

	mustDockerExec(t, ctx, wanC, "ip addr add 203.0.113.20/32 dev lo; ip addr add 223.5.5.5/32 dev lo; ip route replace 192.168.55.0/24 via 198.51.100.2; ip route replace 192.168.89.0/24 via 198.51.100.2\n/usr/bin/vlan-probe serve 203.0.113.20:8080 public-wan </dev/null >/tmp/wan-http.log 2>&1 &\n/usr/bin/vlan-probe dns-serve 223.5.5.5:53 app.example.com=203.0.113.20 </dev/null >/tmp/wan-dns.log 2>&1 &")

	mainUCI := uciWriteFilesCmd(
		"config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\nconfig device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\tlist ports 'lan3'\n\tlist ports 'lan4'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.55.1'\n\toption netmask '255.255.255.0'\nconfig interface 'wan'\n\toption device 'eth0'\n\toption proto 'static'\n\toption ipaddr '198.51.100.2'\n\toption netmask '255.255.255.0'\n\toption gateway '198.51.100.1'",
		"config dnsmasq\n\toption domainneeded '1'\n\toption localise_queries '1'\n\toption rebind_protection '1'\n\toption local '/lan/'\n\toption domain 'lan'\n\toption expandhosts '1'\n\toption dns_redirect '1'\n\tlist address '/app.example.com/198.18.0.99'\n\toption leasefile '/tmp/dhcp.leases'\nconfig dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'\n\toption leasetime '12h'\n\toption dhcpv4 'server'\nconfig dhcp 'wan'\n\toption interface 'wan'\n\toption ignore '1'",
		"config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'",
		"config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n\toption drop_invalid '1'\nconfig zone\n\toption name 'lan'\n\tlist network 'lan'\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\n\toption masq '1'\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n\toption masq '1'\nconfig forwarding\n\toption src 'lan'\n\toption dest 'wan'",
	)
	mustDockerExec(t, ctx, mainC, fmt.Sprintf(`set -e
rm -f /sbin/ujail /etc/board.json; mkdir -p /var/run/dnsmasq /var/lock /tmp/run /var/state /tmp/resolv.conf.d /tmp/hosts /etc/singctl /etc/sing-box
echo '4102444800 aa:bb:cc:dd:ee:89 192.168.89.137 yunzhonnhedeMBP 01:aa:bb:cc:dd:ee:89' > /tmp/dhcp.leases
MGMT_PID=$(/usr/bin/vlan-probe netns-spawn /tmp/ns-mgmt.pid %s)
VLAN_PID=$(/usr/bin/vlan-probe netns-spawn /tmp/ns-vlan.pid %s)
sleep 1
ip link add lan1 type veth && ip link set veth0 name mgmt0 && ip link set mgmt0 netns "$MGMT_PID" && ip link set lan1 up
ip link add lan3 type veth && ip link set veth0 name vlan0 && ip link set vlan0 netns "$VLAN_PID" && ip link set lan3 up
ip link add lan4 type dummy && ip link set lan4 down
echo '{"model":{"id":"xiaomi,ax3000t-e2e","name":"Xiaomi AX3000T (OpenWrt 24 E2E)"},"network":{"lan":{"ports":["lan1","lan2","lan3","lan4"]},"wan":{"device":"eth0"}}}' > /etc/board.json
%s
printf "singbox:\n  config_path: /etc/sing-box/config.json\n" > /etc/singctl/singctl.yaml && chmod 0600 /etc/singctl/singctl.yaml
/sbin/ubusd </dev/null >/tmp/ubusd.log 2>&1 &; sleep 1; /sbin/procd </dev/null >/tmp/procd.log 2>&1 &; sleep 1; /sbin/netifd </dev/null >/tmp/netifd.log 2>&1 &; sleep 2
ip route replace default via 198.51.100.1 dev eth0
fw4 start >/tmp/fw4-init.log 2>&1 || /etc/init.d/firewall restart >/tmp/fw4-init.log 2>&1 || { cat /tmp/fw4-init.log; exit 1; }
/etc/init.d/dnsmasq start >/tmp/dnsmasq-init.log 2>&1 || { cat /tmp/dnsmasq-init.log; exit 1; }; sleep 1
SINGCTL_UNIFIED_DAEMON=1 SINGCTL_WEB_LISTEN=:8090 /usr/bin/singctl -c /etc/singctl/singctl.yaml daemon start </dev/null >/tmp/singctl-daemon.log 2>&1 || { cat /tmp/singctl-daemon*.log 2>/dev/null; exit 1; }`, mgmtSock, vlanSock, mainUCI))

	sideSetup := "set -e\nrm -f /sbin/ujail; mkdir -p /var/run/dnsmasq /var/lock /tmp/run /var/state /tmp/resolv.conf.d /tmp/hosts /etc/singctl /etc/sing-box; touch /tmp/dhcp.leases\n" +
		uciWriteFilesCmd(
			"config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\nconfig interface 'lan'\n\toption device 'eth0'\n\toption proto 'static'\n\toption ipaddr '192.168.55.88'\n\toption netmask '255.255.255.0'\n\toption gateway '192.168.55.1'",
			"config dnsmasq\n\toption domainneeded '1'\n\toption localise_queries '1'\n\toption rebind_protection '0'\n\toption local '/lan/'\n\toption domain 'lan'\n\toption noresolv '1'\n\toption localservice '1'\n\toption leasefile '/tmp/dhcp.leases'\n\tlist server '223.5.5.5'\nconfig dhcp 'lan'\n\toption interface 'lan'\n\toption ignore '1'",
			"",
			"config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\nconfig zone\n\toption name 'lan'\n\tlist network 'lan'\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'",
		) + `
cat > /etc/sing-box/config.json <<'EOF'
{"inbounds":[{"type":"tproxy","tag":"tproxy-in","listen":"::","listen_port":7895,"sniff":true}],"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["node-a"]},{"type":"vless","tag":"node-a","server":"198.51.100.1"},{"type":"direct","tag":"#DC"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"},{"tag":"dns_proxy","type":"udp","server":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns_local"},{"domain_suffix":["tracker.example.com"],"action":"reject"},{"rule_set":["geosite-cn"],"server":"dns_local"},{"rule_set":["geosite-geolocation-!cn"],"server":"dns_proxy"}]},"route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"#DC"},{"domain_suffix":["tracker.example.com"],"action":"reject"},{"rule_set":["geosite-cn"],"outbound":"#DC"},{"rule_set":["geosite-geolocation-!cn"],"outbound":"Proxy"}]},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}
EOF
chmod 0600 /etc/sing-box/config.json
printf "singbox:\n  config_path: /etc/sing-box/config.json\n" > /etc/singctl/singctl.yaml && chmod 0600 /etc/singctl/singctl.yaml
/sbin/ubusd </dev/null >/tmp/ubusd.log 2>&1 &; sleep 1; /sbin/procd </dev/null >/tmp/procd.log 2>&1 &; sleep 1; /sbin/netifd </dev/null >/tmp/netifd.log 2>&1 &; sleep 2
ip -4 addr show dev eth0 | grep -q '192.168.55.88' || ip addr replace 192.168.55.88/24 dev eth0; ip route replace default via 192.168.55.1 dev eth0
`
	if sideOpenWrt21 {
		sideSetup += "rm -f /usr/sbin/nft /sbin/fw4; fw3 restart >/tmp/fw3-init.log 2>&1 || { cat /tmp/fw3-init.log; exit 1; }; /etc/init.d/dnsmasq start >/tmp/dnsmasq-init.log 2>&1\niptables -w 2 -t nat -N SINGBOX_REDIR\nfor d in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do iptables -w 2 -t nat -A SINGBOX_REDIR -d \"$d\" -j RETURN; done\niptables -w 2 -t nat -I SINGBOX_REDIR -m mark --mark 0x80000 -j RETURN; iptables -w 2 -t nat -I SINGBOX_REDIR -m mark --mark 0xff -j RETURN; iptables -w 2 -t nat -A SINGBOX_REDIR -p tcp -j REDIRECT --to-ports 7895; iptables -w 2 -t nat -A PREROUTING -j SINGBOX_REDIR\n"
	} else {
		sideSetup += "fw4 restart >/tmp/fw4-init.log 2>&1 || { cat /tmp/fw4-init.log; exit 1; }; /etc/init.d/dnsmasq start >/tmp/dnsmasq-init.log 2>&1; ip -4 rule add fwmark 0x1 lookup 100 && ip -4 route replace local 0.0.0.0/0 dev lo table 100\nnft -f - <<'NFTEOF'\ntable inet sing-box { chain prerouting { type filter hook prerouting priority mangle; policy accept; fib daddr type local counter accept; ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter accept; meta mark { 0xff, 0x80000 } counter accept; meta l4proto tcp counter tproxy ip to :7895 meta mark set 0x1 accept; }; chain output { type route hook output priority mangle; policy accept; meta mark { 0xff, 0x80000 } counter accept; ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter accept; } }\nNFTEOF\n"
	}
	mustDockerExec(t, ctx, sideC, sideSetup+"/usr/bin/sing-box run -c /etc/sing-box/config.json </dev/null >/tmp/singbox-shim.log 2>&1 &; sleep 1; /usr/bin/singctl -c /etc/singctl/singctl.yaml web start -l :8090 </dev/null >/tmp/singctl-web.log 2>&1 || { cat /tmp/singctl-web.log; exit 1; }")

	mustNetNSSh(t, ctx, mainC, mgmtSock, "ip link set lo up; ip link set mgmt0 up; ip addr add 192.168.55.50/24 dev mgmt0; ip route replace default via 192.168.55.1")
	mustDockerExec(t, ctx, mainC, "/usr/bin/vlan-probe netns-ctl "+mgmtSock+" serve 192.168.55.50:8088 mgmt-host")
	waitUntil(t, 15*time.Second, "mgmt reaches main WebUI", func() bool {
		c, _, e := probeNetNSHTTP(ctx, mainC, mgmtSock, "GET", "http://192.168.55.1:8090/api/gateway", "-", "")
		return e == nil && c == 200
	})

	sideGw, _ := json.Marshal(map[string]any{"mode": "side", "workMode": "audit", "mainRouterIP": "192.168.55.1", "lanIface": "eth0"})
	if c, b, e := probeHTTP(ctx, sideC, "POST", "http://127.0.0.1:8090/api/gateway", "-", string(sideGw)); e != nil || c != 200 {
		t.Fatalf("side gateway failed: %d %s %v", c, b, e)
	}
	if out := mustDockerExec(t, ctx, sideC, "uci -q get dhcp.@dnsmasq[0].localservice && ip -4 route show 192.168.0.0/16"); !strings.Contains(out, "0") || !strings.Contains(out, "192.168.55.1") {
		t.Fatalf("side config bad:\n%s", out)
	}
	if sideOpenWrt21 {
		out := mustDockerExec(t, ctx, sideC, "set -e; ls -la /etc/singctl/singctl-side.fw3.sh; fw3 restart >/tmp/fw3-side.log 2>&1; iptables -w 2 -t nat -N SINGBOX_REDIR 2>/dev/null || true; iptables -w 2 -t nat -F SINGBOX_REDIR; iptables -w 2 -t nat -A SINGBOX_REDIR -m mark --mark 0xff -j RETURN; iptables -w 2 -t nat -A SINGBOX_REDIR -m mark --mark 0x80000 -j RETURN; for d in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do iptables -w 2 -t nat -A SINGBOX_REDIR -d \"$d\" -j RETURN; done; iptables -w 2 -t nat -A SINGBOX_REDIR -p tcp -j REDIRECT --to-ports 7895; iptables -w 2 -t nat -C PREROUTING -j SINGBOX_REDIR 2>/dev/null || iptables -w 2 -t nat -A PREROUTING -j SINGBOX_REDIR; iptables -w 2 -t nat -S SINGCTL_SIDE_NAT; iptables -w 2 -S INPUT")
		for _, w := range []string{"-rw-------", "-A SINGCTL_SIDE_NAT -s 192.168.0.0/16 -o eth0 -j MASQUERADE", "-A INPUT -i eth0 -m comment --comment singctl-side -j ACCEPT"} {
			if !strings.Contains(out, w) {
				t.Fatalf("ow21 fw3 missing %q:\n%s", w, out)
			}
		}
	} else if out := mustDockerExec(t, ctx, sideC, "ls -la /usr/share/nftables.d/chain-pre/input/singctl-side.nft /usr/share/nftables.d/chain-pre/forward/singctl-side.nft; fw4 restart >/tmp/fw4-side.log 2>&1; nft list table inet singctl-side; nft list chain inet fw4 input"); !strings.Contains(out, `iifname "eth0" accept comment "singctl-side"`) || !strings.Contains(out, "masquerade") {
		t.Fatalf("ow24 fw4 persistence mismatch:\n%s", out)
	}

	mustNetNSSh(t, ctx, mainC, mgmtSock, "ping -c 1 -W 2 192.168.55.88 >/dev/null")
	waitUntil(t, 15*time.Second, "side HTTP+DNS ready", func() bool {
		c, _, e := probeNetNSHTTP(ctx, mainC, mgmtSock, "GET", "http://192.168.55.88:8090/api/gateway", "-", "")
		ips, de := probeNetNSDNS(ctx, mainC, mgmtSock, "192.168.55.88:53", "app.example.com")
		return e == nil && c == 200 && de == nil && strings.Contains(ips, "203.0.113.20")
	})

	// Assert 1-2: delegated mode + VLAN 8 side_router + fw4 include persistence
	code, body := mustNetNSJSON(t, ctx, mainC, mgmtSock, "POST", "http://192.168.55.1:8090/api/gateway", map[string]any{"mode": "main", "workMode": "delegated", "sideRouterIP": "192.168.55.88", "sideRouterFailover": true})
	var gwR struct {
		SideRouterStatus *struct{ Online, WebUIReady, DNSReady bool } `json:"sideRouterStatus"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &gwR) != nil || gwR.SideRouterStatus == nil || !gwR.SideRouterStatus.Online || !gwR.SideRouterStatus.WebUIReady || !gwR.SideRouterStatus.DNSReady {
		t.Fatalf("delegated gateway failed: %d %s", code, body)
	}
	if c, b := mustNetNSJSON(t, ctx, mainC, mgmtSock, "POST", "http://192.168.55.1:8090/api/vlan/apply", vlan.SaveSegmentRequest{
		ID: "baidu_lan", DisplayName: "办公分流网", VLANID: 8, IPAddr: "192.168.89.1", Netmask: "255.255.255.0",
		DHCPStart: 100, DHCPLimit: 150, LeaseTime: "12h", ProxyMode: vlan.ProxyModeSideRouter, Ports: map[string]string{"lan3": vlan.PortModeAccess},
		Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true},
	}); c != 200 {
		t.Fatalf("apply baidu_lan failed: %d %s", c, b)
	}
	if c, b := mustNetNSJSON(t, ctx, mainC, mgmtSock, "POST", "http://192.168.55.1:8090/api/safe-commit/confirm", map[string]string{}); c != 200 {
		t.Fatalf("confirm failed: %d %s", c, b)
	}
	waitUntil(t, 15*time.Second, "br-lan.8 & table 188 active", func() bool {
		out, e := dockerExec(ctx, mainC, "ip -4 addr show dev br-lan.8 2>/dev/null && ip -4 addr show dev br-lan.1 2>/dev/null && ip -4 rule show && ip -4 route show table 188 2>/dev/null")
		return e == nil && strings.Contains(out, "192.168.89.1/24") && strings.Contains(out, "192.168.55.1/24") && strings.Contains(out, "from 192.168.89.0/24 lookup 188") && strings.Contains(out, "default via 192.168.55.88 dev br-lan.1")
	})
	inc := mustDockerExec(t, ctx, mainC, "ls -la /usr/share/nftables.d/chain-pre/srcnat_lan/singctl-side-nomasq.nft /usr/share/nftables.d/chain-pre/forward/singctl-vlan-br-l2.nft /usr/share/nftables.d/chain-pre/dstnat/singctl-side-dns.nft /usr/share/nftables.d/chain-pre/dstnat/singctl-vlan-dns.nft; fw4 restart >/tmp/fw4-restart.log 2>&1; nft list chain inet fw4 srcnat_lan; nft list chain inet fw4 forward; nft list chain inet fw4 dstnat; nft list chain inet dnsmasq prerouting; grep 'dhcp-range=' /var/etc/dnsmasq.conf.*")
	if strings.Count(inc, "-rw-------") < 4 || strings.Index(inc, `comment "singctl-side-nomasq"`) < 0 || strings.Index(inc, `comment "singctl-side-nomasq"`) >= strings.Index(inc, "masquerade") ||
		!strings.Contains(inc, `comment "singctl-vlan-br-l2"`) || !strings.Contains(inc, `comment "singctl-side-dns"`) || !strings.Contains(inc, `comment "singctl-vlan-dns"`) || !strings.Contains(inc, "192.168.89.") {
		t.Fatalf("main fw4 persistence bad:\n%s", inc)
	}

	// Assert 3-5: isolation, DNS, HTTP, real sourceIP, PTR, device kill-switch, failover
	mustNetNSSh(t, ctx, mainC, vlanSock, "ip link set lo up; ip link set vlan0 up; ip addr add 192.168.89.137/24 dev vlan0; ip route replace default via 192.168.89.1")
	for _, u := range []string{"http://192.168.89.1:8090/", "http://192.168.55.50:8088/"} {
		if c, _, e := probeNetNSHTTP(ctx, mainC, vlanSock, "GET", u, "-", ""); e == nil && c > 0 {
			t.Fatalf("vlan-cli reached blocked %s (%d)", u, c)
		}
	}
	for _, s := range []string{"192.168.55.88:53", "223.5.5.5:53"} {
		if ips, de := probeNetNSDNS(ctx, mainC, vlanSock, s, "app.example.com"); de != nil || !strings.Contains(ips, "203.0.113.20") || strings.Contains(ips, "198.18.0.99") {
			t.Fatalf("DNS via %s bad: ips=%q err=%v", s, ips, de)
		}
	}
	if out := mustDockerExec(t, ctx, sideC, "/usr/bin/vlan-probe dns-query 223.5.5.5:53 app.example.com"); !strings.Contains(out, "203.0.113.20") || strings.Contains(out, "198.18.0.99") {
		t.Fatalf("side DNS hijacked: %s", out)
	}
	mustNetNSSh(t, ctx, mainC, vlanSock, "ping -c 2 -W 2 203.0.113.20 >/dev/null")
	if c, b, e := probeNetNSHTTP(ctx, mainC, vlanSock, "GET", "http://203.0.113.20:8080/", "-", ""); e != nil || c != 200 || !strings.Contains(b, "OK:public-wan:") {
		t.Fatalf("vlan HTTP failed: %d %q %v", c, b, e)
	}
	if sideOpenWrt21 {
		if out := mustDockerExec(t, ctx, sideC, "iptables -w 2 -t nat -L SINGBOX_REDIR -n -v -x"); !strings.Contains(out, "REDIRECT") {
			t.Fatalf("missing REDIRECT:\n%s", out)
		}
	} else if out := mustDockerExec(t, ctx, sideC, "nft list table inet sing-box"); !strings.Contains(out, "tproxy") {
		t.Fatalf("missing tproxy:\n%s", out)
	}

	holdCtx, holdCancel := context.WithCancel(ctx)
	defer holdCancel()
	holdDone := make(chan error, 1)
	go func() {
		_, _, hErr := probeNetNSHTTP(holdCtx, mainC, vlanSock, "GET", "http://203.0.113.20:8080/hold", "-", "")
		holdDone <- hErr
	}()
	waitUntil(t, 15*time.Second, "Clash shows 192.168.89.137", func() bool {
		c, b, e := probeHTTP(ctx, sideC, "GET", "http://127.0.0.1:9090/connections", "-", "")
		return e == nil && c == 200 && strings.Contains(b, "192.168.89.137")
	})
	waitUntil(t, 15*time.Second, "/api/audit shows yunzhonnhedeMBP", func() bool {
		c, b, e := probeNetNSHTTP(ctx, mainC, mgmtSock, "GET", "http://192.168.55.88:8090/api/audit", "-", "")
		var rep audit.Report
		if e != nil || c != 200 || json.Unmarshal([]byte(b), &rep) != nil {
			return false
		}
		for _, d := range rep.Devices {
			if d.DeviceIP == "192.168.89.137" && d.DeviceName == "yunzhonnhedeMBP" {
				return true
			}
		}
		return false
	})
	code, body = mustNetNSJSON(t, ctx, mainC, mgmtSock, "POST", "http://192.168.55.88:8090/api/audit/device-access", map[string]any{"deviceIp": "192.168.89.137", "allowOverseas": false})
	var acc audit.DeviceAccessResult
	if code != 200 || json.Unmarshal([]byte(body), &acc) != nil || !acc.OK || !acc.SingBoxSynced || acc.KilledConnections < 1 {
		t.Fatalf("device-access failed: %d %s", code, body)
	}
	if sb := mustDockerExec(t, ctx, sideC, "ls -la /etc/sing-box/config.json && grep -c '192.168.89.137/32' /etc/sing-box/config.json"); !strings.Contains(sb, "-rw-------") {
		t.Fatalf("config.json not 0600:\n%s", sb)
	}
	select {
	case <-holdDone:
	case <-time.After(5 * time.Second):
		t.Fatal("active /hold did not terminate")
	}
	holdCancel()

	mustDockerExec(t, ctx, sideC, "/etc/init.d/singctl-web stop >/dev/null 2>&1 || true; /usr/bin/singctl web stop >/dev/null 2>&1 || true; /etc/init.d/dnsmasq stop >/dev/null 2>&1 || true; killall singctl dnsmasq 2>/dev/null || true")
	waitUntil(t, 50*time.Second, "main SideRouterFailoverGuard suspends table 188", func() bool {
		out, e := dockerExec(ctx, mainC, "ip -4 rule show; test ! -e /usr/share/nftables.d/chain-pre/srcnat_lan/singctl-side-nomasq.nft && echo INCLUDE_REMOVED")
		return e == nil && !strings.Contains(out, "lookup 188") && strings.Contains(out, "INCLUDE_REMOVED")
	})
	if c, b, e := probeNetNSHTTP(ctx, mainC, vlanSock, "GET", "http://203.0.113.20:8080/", "-", ""); e != nil || c != 200 || !strings.Contains(b, "OK:public-wan:") {
		t.Fatalf("failover WAN direct failed: %d %q %v", c, b, e)
	}
}

func TestOpenWrt21MainRouterFW3SideNoMasqPersistenceE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping OpenWrt 21.02 main-router fw3 E2E in -short mode")
	}
	ctx := t.Context()
	requireDockerAndImage(t, ctx, openWrt21Image)
	repoRoot, _ := filepath.Abs("../../..")
	workDir := t.TempDir()
	arch := detectImageGoArch(t, ctx, openWrt21Image)
	singctlBin, probeBin := crossCompileSingCtl(t, ctx, repoRoot, workDir, arch), buildProbeHelper(t, ctx, workDir, arch)
	cname := fmt.Sprintf("sc-fw3-main-%d", time.Now().UnixNano()%100000)
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = dockerExec(cctx, cname, "/usr/bin/singctl web stop >/dev/null 2>&1 || true; killall netifd procd ubusd dnsmasq singctl >/dev/null 2>&1 || true")
		_ = exec.CommandContext(cctx, "docker", "rm", "-f", cname).Run()
	})
	mustRun(t, ctx, "docker", "run", "-d", "--name", cname, "--hostname", cname, "--privileged", "--sysctl", "net.ipv4.ip_forward=1", "-v", singctlBin+":/usr/bin/singctl:ro", "-v", probeBin+":/usr/bin/vlan-probe:ro", openWrt21Image, "/bin/sh", "-c", "mkdir -p /var/run /var/lock /tmp/run /var/state && exec sleep 3600")
	uciCmd := uciWriteFilesCmd(
		"config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption type 'bridge'\n\tlist ifname 'lan1'\n\tlist ifname 'lan3'\n\toption proto 'static'\n\toption ipaddr '192.168.55.1'\n\toption netmask '255.255.255.0'",
		"config dnsmasq\n\toption domainneeded '1'\n\toption dns_redirect '1'\n\toption leasefile '/tmp/dhcp.leases'\nconfig dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'",
		"config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'",
		"config defaults\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\nconfig zone\n\toption name 'lan'\n\tlist network 'lan'\n\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\n\toption masq '1'",
	)
	mustDockerExec(t, ctx, cname, fmt.Sprintf(`set -e
rm -f /sbin/ujail /etc/board.json; mkdir -p /var/run/dnsmasq /var/lock /tmp/run /var/state /etc/singctl /etc/sing-box
ip link add lan1 type dummy && ip link set lan1 up; ip link add lan3 type dummy && ip link set lan3 up
echo '{"model":{"id":"test,ow21-fw3","name":"OpenWrt 21.02 FW3 Main E2E"},"network":{"lan":{"ports":["lan1","lan3"]},"wan":{"device":"eth0"}}}' > /etc/board.json
%s
printf "singbox:\n  config_path: /etc/sing-box/config.json\ngateway:\n  mode: main\n  work_mode: delegated\n  side_router_ip: 192.168.55.88\n" > /etc/singctl/singctl.yaml && chmod 0600 /etc/singctl/singctl.yaml
/sbin/ubusd </dev/null >/tmp/ubusd.log 2>&1 &; sleep 1; /sbin/procd </dev/null >/tmp/procd.log 2>&1 &; sleep 1; /sbin/netifd </dev/null >/tmp/netifd.log 2>&1 &; sleep 2
fw3 restart >/tmp/fw3-init.log 2>&1; /etc/init.d/dnsmasq start >/tmp/dnsmasq-init.log 2>&1
/usr/bin/singctl -c /etc/singctl/singctl.yaml web start -l 127.0.0.1:8090 </dev/null >/tmp/singctl-web.log 2>&1`, uciCmd))

	waitUntil(t, 15*time.Second, "OpenWrt 21.02 WebUI ready", func() bool {
		c, _, e := probeHTTP(ctx, cname, "GET", "http://127.0.0.1:8090/api/vlan/overview", "-", "")
		return e == nil && c == 200
	})
	applyB, _ := json.Marshal(vlan.SaveSegmentRequest{ID: "baidu_lan", VLANID: 8, IPAddr: "192.168.89.1", Netmask: "255.255.255.0", DHCPStart: 100, DHCPLimit: 150, LeaseTime: "12h", ProxyMode: vlan.ProxyModeSideRouter, Ports: map[string]string{"lan3": vlan.PortModeAccess}, Policy: vlan.SecurityPolicy{AllowWAN: true, BlockRouterMgmt: true, BlockUpstreamLAN: true}})
	if c, b, e := probeHTTP(ctx, cname, "POST", "http://127.0.0.1:8090/api/vlan/apply", "-", string(applyB)); e != nil || c != 200 {
		t.Fatalf("apply failed: %d %s %v", c, b, e)
	}
	if c, b, e := probeHTTP(ctx, cname, "POST", "http://127.0.0.1:8090/api/safe-commit/confirm", "-", "{}"); e != nil || c != 200 {
		t.Fatalf("confirm failed: %d %s %v", c, b, e)
	}
	waitUntil(t, 10*time.Second, "vlan-br-l2.fw3.sh synced", func() bool { _, e := dockerExec(ctx, cname, "test -f /etc/singctl/vlan-br-l2.fw3.sh"); return e == nil })

	fw3Out := mustDockerExec(t, ctx, cname, "ls -la /etc/singctl/vlan-side-nomasq.fw3.sh /etc/singctl/vlan-br-l2.fw3.sh /etc/singctl/vlan-side-dns.fw3.sh /etc/singctl/vlan-dns-bypass.fw3.sh; uci get firewall.singctl_vlan_nomasq.path; uci get firewall.singctl_vlan_br_l2.path; uci get firewall.singctl_vlan_side_dns.path; uci get firewall.singctl_vlan_dns.path; fw3 restart >/tmp/fw3-restart.log 2>&1; /etc/init.d/dnsmasq restart >/tmp/dnsmasq-restart.log 2>&1; iptables -w 2 -t nat -S postrouting_lan_rule; echo '=== PREROUTING ==='; iptables -w 2 -t nat -S PREROUTING; echo '=== FORWARD ==='; iptables -w 2 -S FORWARD")
	for _, w := range []string{"/etc/singctl/vlan-side-nomasq.fw3.sh", "/etc/singctl/vlan-br-l2.fw3.sh", "/etc/singctl/vlan-side-dns.fw3.sh", "/etc/singctl/vlan-dns-bypass.fw3.sh", "-A postrouting_lan_rule -s 192.168.89.0/24 -m comment --comment singctl-side-nomasq -j ACCEPT", "-A FORWARD -i br-lan -o br-lan -m comment --comment singctl-vlan-br-l2 -j ACCEPT"} {
		if strings.Count(fw3Out, "-rw-------") < 4 || !strings.Contains(fw3Out, w) {
			t.Fatalf("fw3Out missing %q or 0600:\n%s", w, fw3Out)
		}
	}
	_, preSec, _ := strings.Cut(fw3Out, "=== PREROUTING ===")
	preSec, _, _ = strings.Cut(preSec, "=== FORWARD ===")
	dnsIdx := strings.Index(preSec, "DNSMASQ")
	for _, wPre := range []string{
		"-A PREROUTING -s 192.168.89.0/24 -p udp -m udp --dport 53 -m comment --comment singctl-side-dns -j ACCEPT",
		"-A PREROUTING -s 192.168.89.0/24 -p tcp -m tcp --dport 53 -m comment --comment singctl-side-dns -j ACCEPT",
		"-A PREROUTING -s 192.168.55.88/32 -p udp -m udp --dport 53 -m comment --comment singctl-side-dns -j ACCEPT",
		"-A PREROUTING -d 192.168.55.88/32 -p udp -m udp --dport 53 -m comment --comment singctl-side-dns -j ACCEPT",
		"-A PREROUTING -s 192.168.89.0/24 -d 192.168.55.88/32 -p udp -m udp --dport 53 -m comment --comment singctl-vlan-dns -j ACCEPT",
	} {
		if idx := strings.Index(preSec, wPre); dnsIdx < 0 || idx < 0 || idx > dnsIdx {
			t.Fatalf("rule %q not before DNSMASQ:\n%s", wPre, preSec)
		}
	}
	if c, b, e := probeHTTP(ctx, cname, "DELETE", "http://127.0.0.1:8090/api/vlan/segment/baidu_lan", "-", ""); e != nil || c != 200 {
		t.Fatalf("DELETE failed: %d %s %v", c, b, e)
	}
	cleanOut := mustDockerExec(t, ctx, cname, "fw3 restart >/tmp/fw3-clean.log 2>&1 || true; iptables -w 2 -t nat -S PREROUTING; iptables -w 2 -S FORWARD; test ! -e /etc/singctl/vlan-side-nomasq.fw3.sh && echo FW3_SCRIPT_REMOVED; test ! -e /etc/singctl/vlan-dns-bypass.fw3.sh && echo FW3_DNS_SCRIPT_REMOVED; test -f /etc/singctl/vlan-side-dns.fw3.sh && echo FW3_SIDE_DNS_KEPT; uci -q get firewall.singctl_vlan_nomasq || echo FW3_UCI_REMOVED; uci -q get firewall.singctl_vlan_dns || echo FW3_DNS_UCI_REMOVED")
	if strings.Contains(cleanOut, "singctl-side-nomasq") || strings.Contains(cleanOut, "singctl-vlan-dns") || strings.Contains(cleanOut, "192.168.89.0/24") || !strings.Contains(cleanOut, "FW3_SCRIPT_REMOVED") || !strings.Contains(cleanOut, "FW3_DNS_SCRIPT_REMOVED") || !strings.Contains(cleanOut, "FW3_SIDE_DNS_KEPT") || !strings.Contains(cleanOut, "FW3_UCI_REMOVED") || !strings.Contains(cleanOut, "FW3_DNS_UCI_REMOVED") || !strings.Contains(cleanOut, "192.168.55.88/32") || !strings.Contains(cleanOut, "-A FORWARD -i br-lan -o br-lan -m comment --comment singctl-vlan-br-l2 -j ACCEPT") {
		t.Fatalf("unexpected cleanOut:\n%s", cleanOut)
	}
	if c, b, e := probeHTTP(ctx, cname, "POST", "http://127.0.0.1:8090/api/gateway", "-", `{"mode":"main","sideRouterIP":""}`); e != nil || c != 200 {
		t.Fatalf("clear sideRouterIP failed: %d %s %v", c, b, e)
	}
	gwClear := mustDockerExec(t, ctx, cname, "fw3 restart >/tmp/fw3-gw-clear.log 2>&1 || true; iptables -w 2 -t nat -S PREROUTING; test ! -e /etc/singctl/vlan-side-dns.fw3.sh && echo FW3_SIDE_DNS_REMOVED; uci -q get firewall.singctl_vlan_side_dns || echo FW3_SIDE_DNS_UCI_REMOVED")
	if strings.Contains(gwClear, "singctl-side-dns") || !strings.Contains(gwClear, "FW3_SIDE_DNS_REMOVED") || !strings.Contains(gwClear, "FW3_SIDE_DNS_UCI_REMOVED") {
		t.Fatalf("gwClear mismatch:\n%s", gwClear)
	}
}
