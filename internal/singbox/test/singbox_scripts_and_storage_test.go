// 文件职责：覆盖 OpenWrt/Rocky 脚本 OCP 隔离、sh/bash 语法与运行时、Dataplane 回滚、Flash 优化、低内存、三路合并 0600 与 sing-box-lite 策略安装测试。
package singbox_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/rtnl"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/singbox/sboption"
	"singctl/internal/singbox/scripts"
)

func TestOpenWrtFirewallBackendAndScripts_OCPIsolationAndParity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		osRel, owRel string
		hasNFT       bool
		want         scripts.OpenWrtFirewallBackend
	}{
		{"NAME=\"OpenWrt\"\nVERSION=\"23.05.3\"\nID=\"openwrt\"\n", "", true, scripts.BackendNFTables}, {"NAME=\"OpenWrt\"\nVERSION=\"24.10.0\"\nID=\"openwrt\"\n", "", true, scripts.BackendNFTables},
		{"NAME=\"OpenWrt\"\nVERSION=\"SNAPSHOT\"\nID=\"openwrt\"\n", "", true, scripts.BackendNFTables}, {"NAME=\"OpenWrt\"\nVERSION=\"23.05.3\"\nID=\"openwrt\"\n", "", false, scripts.BackendIPTables},
		{"NAME=\"ImmortalWrt\"\nVERSION=\"21.02-SNAPSHOT\"\nID=\"immortalwrt\"\n", "", false, scripts.BackendIPTables}, {"NAME=\"OpenWrt\"\nVERSION=\"21.02.7\"\nID=\"openwrt\"\n", "", true, scripts.BackendIPTables},
		{"NAME=\"OpenWrt\"\nVERSION=\"22.03.5\"\nID=\"openwrt\"\n", "", true, scripts.BackendIPTables}, {"NAME=\"OpenWrt\"\nVERSION=\"22.03.5\"\nID=\"openwrt\"\n", "", false, scripts.BackendIPTables},
		{"NAME=\"OpenWrt\"\nVERSION=\"SNAPSHOT\"\n", "DISTRIB_RELEASE='21.02.7'\n", true, scripts.BackendIPTables}, {"", "DISTRIB_RELEASE='23.05.4'\n", true, scripts.BackendNFTables},
		{"ID=openwrt\nVERSION_ID=\"21.02.3\"\n", "", true, scripts.BackendIPTables}, {"", "", true, scripts.BackendNFTables}, {"", "", false, scripts.BackendIPTables},
		{"VERSION=\"$(rm -rf /)\"\nVERSION_ID=\"bad\"\n", "", true, scripts.BackendNFTables}, {"VERSION=\";echo bad\"\n", "", false, scripts.BackendIPTables},
	} {
		chk(t, scripts.ResolveOpenWrtFirewallBackend(tc.osRel, tc.owRel, tc.hasNFT) == tc.want, "backend(%q)", tc.osRel)
	}
	b := scripts.DetectOpenWrtFirewallBackend()
	chk(t, b == scripts.BackendNFTables || b == scripts.BackendIPTables, "backend=%q", b)
	nftStart, nftStop := scripts.GetOpenWrtStartScript(scripts.BackendNFTables), scripts.GetOpenWrtStopScript(scripts.BackendNFTables)
	iptStart, iptStop := scripts.GetOpenWrtStartScript(scripts.BackendIPTables), scripts.GetOpenWrtStopScript(scripts.BackendIPTables)
	for _, sc := range []struct {
		n, s string
		st   bool
	}{{"ow_nft_start.sh", nftStart, true}, {"ow_nft_stop.sh", nftStop, false}, {"ow_ipt_start.sh", iptStart, true}, {"ow_ipt_stop.sh", iptStop, false}} {
		chk(t, strings.HasPrefix(sc.s, "#!/bin/sh\n") && strings.Count(sc.s, "#!/bin/sh") == 1 && (!sc.st || strings.Contains(sc.s, "OpenWrt sing-box TProxy模式")), "%s", sc.n)
		noSub(t, sc.s, "#!/bin/bash", "sort -h", "grep -P", "[[ ", "<<<")
		runShSyntaxCheck(t, sc.n, sc.s)
	}
	for _, tc := range []struct{ s, want, b1, b2, b3 string }{
		{nftStart, "nft", "iptables", "ip6tables", ""}, {nftStop, "nft", "iptables", "ip6tables", ""},
		{iptStart, "iptables", "nft", "-F PREROUTING", "-F OUTPUT"}, {iptStop, "iptables", "nft", "-F PREROUTING", "-F OUTPUT"},
	} {
		hasAll(t, strings.ToLower(tc.s), tc.want)
		noSub(t, strings.ToLower(tc.s), tc.b1, tc.b2)
		chk(t, tc.b3 == "" || !strings.Contains(tc.s, tc.b3), "forbid %s", tc.b3)
	}
	for _, bad := range []scripts.OpenWrtFirewallBackend{"", "unknown", "foo;rm -rf /"} {
		chk(t, scripts.GetOpenWrtStartScript(bad) == nftStart && scripts.GetOpenWrtStopScript(bad) == nftStop, "bad %q", bad)
	}
	for _, leg := range []string{"start_singbox.sh", "stop_singbox.sh"} {
		_, err := os.Stat(filepath.Join("..", "scripts", leg))
		chk(t, os.IsNotExist(err), "legacy %s", leg)
	}
	for _, mod := range []string{"openwrt_common.sh", "openwrt_fw_nftables.sh", "openwrt_fw_iptables.sh", "openwrt_start_main.sh", "openwrt_stop_main.sh"} {
		_, err := os.Stat(filepath.Join("..", "scripts", mod))
		ok(t, err)
	}
	noSub(t, iptStart, "-i tailscale+ -j RETURN")
	hasAll(t, iptStart, "fw_check_deps", "fw_cleanup_pre", "fw_apply", "fw_stop_cleanup", "SING_BOX_OUTPUT", "-D PREROUTING -j SING_BOX", "-D OUTPUT -j SING_BOX_OUTPUT",
		"-m addrtype --dst-type LOCAL", "ip -4 addr show", "-m conntrack --ctstate DNAT -j RETURN", "-p udp --dport 67:68 -j RETURN", "100.64.0.0/10", "0x80000", "41641",
		"-o tailscale+ -j RETURN", "iptables -t mangle -A SING_BOX -p udp --sport 41641 -j RETURN", "iptables -t mangle -A SING_BOX -p udp --dport 41641 -j RETURN",
		"ip6tables -t mangle -A SING_BOX -p udp --sport 41641 -j RETURN", "ip6tables -t mangle -A SING_BOX -p udp --dport 41641 -j RETURN",
		"BYPASS_DNS_V4_IPS", "BYPASS_DNS_V6_IPS", "LAN_IPV6_PFXS", "fd7a:115c:a1e0::/48", "icmpv6", "fc00::/7", "fe80::/10", "ff00::/8",
		"detect_openwrt_major_version", "is_openwrt_ujail_safe", "FS#3943", "collect_bypass_dns_ips", "collect_lan_ipv6_prefixes", "stop_singbox_proc", "cleanup_sandbox_work", "sync_dnsmasq_ipv4_only",
		"iptables -t mangle -A SING_BOX -p udp --dport 123 -j RETURN", "iptables -t mangle -A SING_BOX_OUTPUT -p udp --dport 123 -j RETURN",
		"ip6tables -t mangle -A SING_BOX -p udp --dport 123 -j RETURN", "ip6tables -t mangle -A SING_BOX_OUTPUT -p udp --dport 123 -j RETURN",
		`run_with_timeout "${UJAIL_PROBE_TIMEOUT:-5}" ujail -n test-basic -w /tmp -- /bin/echo "test"`,
		`run_with_timeout "${UJAIL_PROBE_TIMEOUT:-5}" ujail -n test-env -w /tmp -e PATH -- /bin/echo "ok"`,
		`run_with_timeout "${UJAIL_PROBE_TIMEOUT:-5}" ujail -n test-envwrap -w /tmp -r /usr/bin/env -r /bin/echo`,
		`run_with_timeout "${UJAIL_PROBE_TIMEOUT:-5}" ujail -n test-proc -w /tmp -r /proc -- /bin/echo "ok"`,
		`run_with_timeout "${UJAIL_PROBE_TIMEOUT:-5}" ujail -n test-proc -w /tmp -p -- /bin/echo "ok"`,
		`/tmp/sing-box-work/config.json`)
	noSub(t, iptStart, "opkg install procd-ujail", "ensure_openwrt_ujail", "opkg update")
	noSub(t, iptStop, "opkg install procd-ujail", "ensure_openwrt_ujail", "opkg update")
	chk(t, strings.Index(iptStart, "--dport 53 -j TPROXY") < strings.Index(iptStart, "-d 192.168.0.0/16 -j RETURN"), "DNS 53 TPROXY order")
	hasAll(t, nftStart, "fw_check_deps", "fw_cleanup_pre", "fw_apply", "table inet sing-box", "LOCAL_IPV4_SET", "LOCAL_IPV6_SET", "fib daddr type local", "ct status dnat accept", "/etc/singctl/smartdns.conf", "/etc/AdGuardHome/AdGuardHome.yaml", "detect_openwrt_major_version", "is_openwrt_ujail_safe", "FS#3943", "sync_dnsmasq_ipv4_only", "udp dport 123 accept")
	noSub(t, nftStart, "opkg install procd-ujail", "ensure_openwrt_ujail", "opkg update")
	noSub(t, nftStop, "opkg install procd-ujail", "ensure_openwrt_ujail", "opkg update")
	chk(t, strings.Count(nftStart, "udp dport 123 accept") >= 2, "openwrt nftables must bypass udp dport 123 in both prerouting and output")
	hasAll(t, nftStop, "fw_stop_cleanup", "nft delete table inet sing-box")
}

func TestOpenWrtCommon_RuntimeShAndMockIPTablesExecution(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	libPath, aghPath, sdnsPath := filepath.Join(dir, "openwrt_lib.sh"), filepath.Join(dir, "AdGuardHome.yaml"), filepath.Join(dir, "smartdns.conf")
	wFile(t, libPath, stripMainInvocation(scripts.GetOpenWrtStartScript(scripts.BackendIPTables)), 0700)
	wFile(t, aghPath, "dns:\n  upstream_dns:\n    - https://223.5.5.5/dns-query\n    - https://198.51.100.11/dns-query\n    - tls://203.0.113.22:853\n    - quic://192.0.2.33:853\n    - https://[2001:db8::11]/dns-query\n    - tls://[2001:db8::22]:853\n    - https://dns.example.com/dns-query\n    - https://198.51.100.44.example.com/dns-query\n    - https://127.0.0.1/dns-query\n    - https://999.999.999.999/dns-query\n    # - https://198.51.100.99/dns-query\n", 0600)
	wFile(t, sdnsPath, "server-https https://198.51.100.11/dns-query\nserver-https https://198.51.100.55:443/dns-query\nserver-https https://[2001:db8::55]/dns-query\nserver-tls 203.0.113.66:853\nserver-tls [2001:db8::66]:853\nserver-quic 192.0.2.77:853\nserver-quic [2001:db8::77]:853\n# server-tls 198.51.100.88:853\n", 0600)
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; collect_bypass_dns_ips; printf 'V4=%s\nV6=%s\n' "$BYPASS_DNS_V4_IPS" "$BYPASS_DNS_V6_IPS"`, "_", libPath)
	cmd.Env = append(os.Environ(), "ADGUARD_CONFIG_FILE="+aghPath, "SMARTDNS_CONFIG_FILE="+sdnsPath)
	out, err := cmd.CombinedOutput()
	ok(t, err)
	v4Line, v6Line, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(string(out)), "V4="), "\nV6=")
	hasAll(t, " "+v4Line+" ", " 223.5.5.5 ", " 198.51.100.11 ", " 203.0.113.22 ", " 192.0.2.33 ", " 198.51.100.55 ", " 203.0.113.66 ", " 192.0.2.77 ")
	noSub(t, " "+v4Line+" ", " 198.51.100.99 ", " 198.51.100.88 ", " 198.51.100.44 ", " 127.0.0.1 ", " 999.999.999.999 ")
	chk(t, strings.Count(" "+v4Line+" ", " 198.51.100.11 ") == 1 && strings.Contains(" "+v6Line+" ", " 2001:db8::55 ") && !strings.Contains(" "+v6Line+" ", " ::1 "), "v4/v6")
	bypassFile := filepath.Join(dir, "vlan-bypass.list")
	wFile(t, bypassFile, "# c\n192.168.20.0/24\n192.168.20.0/24\n10.10.20.0/24\n192.168.30.0/24;rm -rf /\nbad\n127.0.0.0/8\n", 0600)
	cmdV := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; collect_vlan_proxy_bypass_cidrs; printf 'CIDRS=%s\n' "$BYPASS_VLAN_V4_CIDRS"`, "_", libPath)
	cmdV.Env = append(os.Environ(), "VLAN_PROXY_BYPASS_FILE="+bypassFile)
	vOut, err := cmdV.CombinedOutput()
	chk(t, err == nil && strings.TrimSpace(string(vOut)) == "CIDRS=192.168.20.0/24 10.10.20.0/24", "vlan=%q err=%v", vOut, err)
	for _, sc := range []struct {
		name, osRel, owRel string
		wantMajor          string
		wantSafe           bool
	}{
		{"ow_21_02", "NAME=\"OpenWrt\"\nVERSION=\"21.02.7\"\nID=\"openwrt\"\n", "", "21", false},
		{"ow_21_02_snapshot", "NAME=\"ImmortalWrt\"\nVERSION=\"21.02-SNAPSHOT\"\nID=\"immortalwrt\"\n", "DISTRIB_RELEASE='21.02-SNAPSHOT'\n", "21", false},
		{"ow_19_07", "NAME=\"OpenWrt\"\nVERSION=\"19.07.10\"\nID=\"openwrt\"\n", "", "19", false},
		{"ow_r21_02", "", "DISTRIB_RELEASE='R21.02.1'\n", "21", false},
		{"ow_os_snapshot_ow_21", "VERSION=\"SNAPSHOT\"\n", "DISTRIB_RELEASE='21.02.7'\n", "21", false},
		{"ow_version_id_21", "ID=openwrt\nVERSION_ID=\"21.02.3\"\n", "", "21", false},
		{"ow_22_03", "NAME=\"OpenWrt\"\nVERSION=\"22.03.5\"\nID=\"openwrt\"\n", "", "22", true},
		{"ow_23_05", "NAME=\"OpenWrt\"\nVERSION=\"23.05.4\"\nID=\"openwrt\"\n", "", "23", true},
		{"ow_24_10", "NAME=\"OpenWrt\"\nVERSION=\"24.10.0\"\nID=\"openwrt\"\n", "", "24", true},
		{"ow_25_12", "NAME=\"OpenWrt\"\nVERSION=\"25.12\"\nID=\"openwrt\"\n", "", "25", true},
		{"ow_snapshot", "NAME=\"OpenWrt\"\nVERSION=\"SNAPSHOT\"\n", "DISTRIB_RELEASE='SNAPSHOT'\n", "0", true},
		{"ow_missing", "", "", "0", true},
		{"ow_malformed", "VERSION=\"$(touch " + filepath.Join(dir, "pwn") + ")\"\nVERSION_ID=\";bad\"\n", "", "0", true},
	} {
		osRelF := filepath.Join(dir, "os_rel_"+sc.name)
		owRelF := filepath.Join(dir, "ow_rel_"+sc.name)
		if sc.osRel != "" {
			wFile(t, osRelF, sc.osRel, 0600)
		}
		if sc.owRel != "" {
			wFile(t, owRelF, sc.owRel, 0600)
		}
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; m=$(detect_openwrt_major_version); if is_openwrt_ujail_safe; then s=safe; else s=legacy; fi; printf 'MAJOR=%s SAFE=%s\n' "$m" "$s"`, "_", libPath)
		c.Env = []string{"PATH=/usr/bin:/bin", "OS_RELEASE_FILE=" + osRelF, "OPENWRT_RELEASE_FILE=" + owRelF}
		cOut, cErr := c.CombinedOutput()
		wantSafeStr := "legacy"
		if sc.wantSafe {
			wantSafeStr = "safe"
		}
		_, pwnErr := os.Stat(filepath.Join(dir, "pwn"))
		chk(t, cErr == nil && strings.TrimSpace(string(cOut)) == "MAJOR="+sc.wantMajor+" SAFE="+wantSafeStr && os.IsNotExist(pwnErr), "%s: err=%v out=%q", sc.name, cErr, string(cOut))
	}
	for _, sc := range []struct {
		name, osRel, ujailBody, extraEnv, wantOut, wantMode string
		withUjail, forbidUjail, expectTimeout               bool
	}{
		{
			name:        "legacy_21_02_skips_existing_ujail",
			osRel:       "NAME=\"ImmortalWrt\"\nVERSION=\"21.02-SNAPSHOT\"\nID=\"immortalwrt\"\n",
			ujailBody:   `printf '%s\n' "$*" >> "$UJAIL_LOG"; exit 0`,
			withUjail:   true,
			forbidUjail: true,
			wantOut:     "FS#3943",
			wantMode:    "PLAIN",
		},
		{
			name:        "modern_23_05_no_ujail_falls_back_plain",
			osRel:       "NAME=\"OpenWrt\"\nVERSION=\"23.05.4\"\nID=\"openwrt\"\n",
			withUjail:   false,
			forbidUjail: true,
			wantMode:    "PLAIN",
		},
		{
			name:          "modern_23_05_hung_ujail_times_out_to_plain",
			osRel:         "NAME=\"OpenWrt\"\nVERSION=\"23.05.4\"\nID=\"openwrt\"\n",
			ujailBody:     `printf '%s\n' "$*" >> "$UJAIL_LOG"; exec sleep 10`,
			extraEnv:      "UJAIL_PROBE_TIMEOUT=1",
			withUjail:     true,
			expectTimeout: true,
			wantOut:       "ujail 基础功能异常",
			wantMode:      "PLAIN",
		},
		{
			name:      "modern_23_05_working_ujail_starts_sandbox",
			osRel:     "NAME=\"OpenWrt\"\nVERSION=\"23.05.4\"\nID=\"openwrt\"\n",
			ujailBody: `printf '%s\n' "$*" >> "$UJAIL_LOG"; exit 0`,
			withUjail: true,
			wantOut:   "基础沙盒",
			wantMode:  "UJAIL",
		},
	} {
		bDir := filepath.Join(dir, "sb_bin_"+sc.name)
		wDir := filepath.Join(dir, "sb_work_"+sc.name)
		ok(t, os.MkdirAll(bDir, 0755))
		ok(t, os.MkdirAll(wDir, 0755))
		osRelF := filepath.Join(dir, "sb_os_"+sc.name)
		owRelF := filepath.Join(dir, "sb_ow_"+sc.name)
		cfgF := filepath.Join(dir, "sb_cfg_"+sc.name+".json")
		opkgLog := filepath.Join(dir, "sb_opkg_"+sc.name+".log")
		ujailLog := filepath.Join(dir, "sb_ujail_"+sc.name+".log")
		sbLog := filepath.Join(dir, "sb_exec_"+sc.name+".log")
		wFile(t, osRelF, sc.osRel, 0600)
		wFile(t, cfgF, `{"inbounds":[{"type":"tproxy","listen_port":7895}]}`, 0600)
		writeMockExec(t, bDir, "opkg", fmt.Sprintf(`printf '%%s\n' "$*" >> %q; exit 1`, opkgLog))
		writeMockExec(t, bDir, "sing-box", fmt.Sprintf(`printf '%%s\n' "$*" >> %q; exit 0`, sbLog))
		writeMockExec(t, bDir, "pgrep", `exit 0`)
		writeMockExec(t, bDir, "pkill", `exit 0`)
		writeMockExec(t, bDir, "netstat", `echo "tcp 0 0 0.0.0.0:7895 0.0.0.0:* LISTEN"`)
		if sc.wantMode == "UJAIL" {
			writeMockExec(t, bDir, "ps", `echo "12345 root 0:00 ujail -n sing-box -w /tmp -- /usr/bin/sing-box run -c /tmp/sing-box-work/config.json"`)
		} else {
			writeMockExec(t, bDir, "ps", `echo "12345 root 0:00 /usr/bin/sing-box run -c /etc/sing-box/config.json"`)
		}
		if sc.withUjail {
			writeMockExec(t, bDir, "ujail", sc.ujailBody)
		}
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; start_singbox`, "_", libPath)
		c.Env = slices.DeleteFunc([]string{
			"PATH=" + bDir + ":/usr/bin:/bin",
			"OS_RELEASE_FILE=" + osRelF,
			"OPENWRT_RELEASE_FILE=" + owRelF,
			"CONFIG_FILE=" + cfgF,
			"UJAIL_LOG=" + ujailLog,
			"SINGBOX_WORK_DIR=" + wDir,
			"SINGBOX_WORK_CONFIG=" + filepath.Join(wDir, "config.json"),
			"SINGBOX_UJAIL_TEST_LOG=" + filepath.Join(wDir, "ujail-test.log"),
			"SINGBOX_BASIC_LOG=" + filepath.Join(wDir, "basic.log"),
			"SINGBOX_SIMPLE_LOG=" + filepath.Join(wDir, "simple.log"),
			sc.extraEnv,
		}, func(s string) bool { return s == "" })
		start := time.Now()
		cOut, cErr := c.CombinedOutput()
		elapsed := time.Since(start)
		_, opkgErr := os.Stat(opkgLog)
		ujailBytes, ujailErr := os.ReadFile(ujailLog)
		sbBytes, _ := os.ReadFile(sbLog)
		chk(t, cErr == nil, "%s: err=%v out=%s", sc.name, cErr, cOut)
		chk(t, os.IsNotExist(opkgErr), "%s: opkg must never run", sc.name)
		chk(t, sc.wantOut == "" || strings.Contains(string(cOut), sc.wantOut), "%s: missing %q in out=%s", sc.name, sc.wantOut, cOut)
		chk(t, !sc.forbidUjail || os.IsNotExist(ujailErr), "%s: ujail must not run, got=%q", sc.name, string(ujailBytes))
		chk(t, !sc.expectTimeout || elapsed < 7*time.Second, "%s: hung ujail probe did not time out promptly (%v)", sc.name, elapsed)
		if sc.wantMode == "PLAIN" {
			chk(t, strings.Contains(string(cOut), "普通模式") && strings.Contains(string(sbBytes), "run -c "+cfgF), "%s: expected plain mode, out=%s sb=%s", sc.name, cOut, sbBytes)
		} else {
			chk(t, ujailErr == nil && strings.Contains(string(ujailBytes), "test-basic") && strings.Contains(string(ujailBytes), "-n sing-box"), "%s: expected ujail sandbox, log=%q", sc.name, string(ujailBytes))
		}
	}
	logFile := filepath.Join(dir, "sing-box-basic.log")
	ok(t, os.WriteFile(logFile, append(bytes.Repeat([]byte("A123456789012345678901234567890\n"), 10000), []byte("TAIL_MARKER\n")...), 0644))
	_, err = exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; SINGCTL_LOW_MEMORY=1; cap_singbox_log_256k "$2"`, "_", libPath, logFile).CombinedOutput()
	st, sErr := os.Stat(logFile)
	chk(t, err == nil && sErr == nil && st.Size() <= 262144 && st.Mode().Perm() == 0600, "log=%+v", st)
	for _, sc := range []struct {
		name, iptRule, ip6Rule, ipBody string
		wantTokens, forbidTokens       []string
	}{
		{"degraded", `*"-m addrtype"*) exit 1 ;; *"-j REJECT"*) exit 1 ;;`, `*"-j TPROXY"*) exit 1 ;;`, `[ "$1" = "-4" ] && { echo "    inet 192.168.1.1/24 scope global br-lan"; exit 0; }; exit 0`, []string{"iptables -t mangle -A SING_BOX -d 192.168.1.1 -p tcp --dport 7895 -j DROP", "iptables -t mangle -X SING_BOX_OUTPUT"}, []string{"-F PREROUTING", "ip6tables -t mangle -A PREROUTING -j SING_BOX"}},
		{"dual_stack", ``, ``, `[ "$1" = "link" ] && exit 0; [ "$1" = "-6" ] && [ "$2" = "route" ] && { echo "2001:db8:1234::/64 proto kernel"; exit 0; }; exit 1`, []string{"-m addrtype --dst-type LOCAL -p tcp --dport 7895 -j REJECT", "ip6tables -t mangle -A SING_BOX -d 2001:db8:1234::/64 -j RETURN", "ip6tables -t mangle -A SING_BOX_OUTPUT -p icmpv6 -j RETURN"}, nil},
	} {
		bDir, logF := filepath.Join(dir, "fw_"+sc.name), filepath.Join(dir, "fw_"+sc.name+".log")
		writeMockExec(t, bDir, "iptables", fmt.Sprintf("echo \"iptables $*\" >> %q\ncase \"$*\" in\n%s\n*\"-D PREROUTING\"*|*\"-D OUTPUT\"*) exit 1 ;;\nesac\nexit 0", logF, sc.iptRule))
		writeMockExec(t, bDir, "ip6tables", fmt.Sprintf("echo \"ip6tables $*\" >> %q\ncase \"$*\" in\n%s\n*\"-D PREROUTING\"*|*\"-D OUTPUT\"*) exit 1 ;;\nesac\nexit 0", logF, sc.ip6Rule))
		writeMockExec(t, bDir, "ip", sc.ipBody)
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; fw_apply && fw_stop_cleanup`, "_", libPath)
		c.Env = []string{"PATH=" + bDir + ":/usr/bin:/bin", "ADGUARD_CONFIG_FILE=" + filepath.Join(dir, "none.yaml"), "SMARTDNS_CONFIG_FILE=" + filepath.Join(dir, "none.conf")}
		_, e := c.CombinedOutput()
		ok(t, e)
		lBytes, _ := os.ReadFile(logF)
		hasAll(t, string(lBytes), sc.wantTokens...)
		noSub(t, string(lBytes), sc.forbidTokens...)
	}
	sDir := t.TempDir()
	chk(t, strings.Contains(scripts.GetStartScriptForTarget("darwin", false), "macOS") && strings.Contains(scripts.GetStartScriptForTarget("linux", true), "Debian sing-box TProxy模式") &&
		scripts.WriteStartScript(filepath.Join(sDir, "start.sh")) == nil && scripts.WriteStopScript(filepath.Join(sDir, "stop.sh")) == nil, "scripts/target")
	raceN(6, func() {
		_ = scripts.GetOpenWrtStartScript(scripts.BackendNFTables)
		_ = scripts.DetectOpenWrtFirewallBackend()
	})
}

func TestRockyDistro_Dataplane_GatewayRollback_And_Reload(t *testing.T) {
	for _, tc := range []struct {
		osRel         string
		ow, deb, rhel bool
		want          scripts.LinuxScriptDistro
	}{
		{"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", false, false, false, scripts.LinuxDistroRocky}, {"ID=\"almalinux\"\n", false, false, false, scripts.LinuxDistroRocky},
		{"ID=\"rhel\"\n", false, false, false, scripts.LinuxDistroRocky}, {"ID=\"centos\"\n", false, false, false, scripts.LinuxDistroRocky},
		{"ID=fedora\n", false, false, false, scripts.LinuxDistroRocky}, {"", false, false, true, scripts.LinuxDistroRocky},
		{"ID=debian\n", false, false, false, scripts.LinuxDistroDebian}, {"ID=ubuntu\n", false, false, false, scripts.LinuxDistroDebian},
		{"", false, true, false, scripts.LinuxDistroDebian}, {"ID=\"openwrt\"\n", true, false, false, scripts.LinuxDistroOpenWrt},
		{"ID=\"immortalwrt\"\n", false, false, false, scripts.LinuxDistroOpenWrt}, {"", false, false, false, scripts.LinuxDistroOpenWrt},
	} {
		chk(t, scripts.ResolveLinuxScriptDistro(tc.osRel, tc.ow, tc.deb, tc.rhel) == tc.want, "ResolveLinuxScriptDistro(%q)", tc.osRel)
	}
	rStart, rStop := scripts.GetStartScriptForDistro("linux", scripts.LinuxDistroRocky), scripts.GetStopScriptForDistro("linux", scripts.LinuxDistroRocky)
	chk(t, strings.Contains(rStart, "Rocky/RHEL sing-box TProxy模式") && !strings.Contains(rStart, `pkill -f "sing-box"`) && strings.Contains(rStop, "cleanup_firewall"), "Rocky script")
	chk(t, strings.Count(rStart, "udp dport 123 accept") >= 2 && strings.Count(rStart, "-p udp --dport 123 -j RETURN") >= 2, "linux start script must bypass udp 123 in nft and iptables")
	if bashPath, err := exec.LookPath("bash"); err == nil {
		for name, body := range map[string]string{"start.sh": rStart, "stop.sh": rStop} {
			p := filepath.Join(t.TempDir(), name)
			_ = os.WriteFile(p, []byte(body), 0600)
			out, bErr := exec.CommandContext(t.Context(), bashPath, "-n", p).CombinedOutput()
			chk(t, bErr == nil, "bash -n %s: %v\n%s", name, bErr, out)
		}
	}
	fwRunner := &mockFWTxRunner{fn: func(_, name string, args ...string) ([]byte, error) {
		if name+" "+strings.Join(args, " ") == "nft -a list chain inet firewalld filter_INPUT" {
			return []byte("table inet firewalld {\n\tchain filter_INPUT {\n\t\tmeta mark 0x1 accept comment \"singctl-tproxy\" # handle 42\n\t}\n}"), nil
		}
		return nil, nil
	}}
	singbox.SyncFirewalldTProxyPassThrough(t.Context(), fwRunner, true)
	chk(t, len(fwRunner.calls) >= 4, "firewalld add")
	fwRunner.calls = nil
	singbox.SyncFirewalldTProxyPassThrough(t.Context(), fwRunner, false)
	chk(t, len(fwRunner.calls) == 2, "firewalld cleanup")
	in := singbox.DataplaneInput{TProxyPort: 7895, EnableIPv6: true, LocalIPv4s: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.1")}, LANIPv6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1234::/64")}, BypassDNSV4: []netip.Addr{netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("198.51.100.53")}, BypassDNSV6: []netip.Addr{netip.MustParseAddr("2001:db8::53")}, BypassVLANCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.20.0/24")}}
	spec := singbox.BuildTProxyRouteSpec(in)
	nftBatch, err := singbox.RenderSingBoxNFTBatch(in)
	_, eZero := singbox.RenderSingBoxNFTBatch(singbox.DataplaneInput{})
	v4Deg, v6Deg, e1 := singbox.RenderSingBoxIPTablesRestore(in, singbox.IPTablesCaps{})
	v4Full, v6Full, e2 := singbox.RenderSingBoxIPTablesRestore(in, singbox.IPTablesCaps{HasAddrType: true, HasMangleReject: true, HasIPv6TProxy: true})
	chk(t, err == nil && eZero != nil && e1 == nil && e2 == nil && spec.ForwardFwMark == 0x1 && spec.LocalTable == 101 && slices.Contains(spec.ThrowV4Prefixes, netip.MustParsePrefix("100.64.0.0/10")) &&
		strings.Index(nftBatch, "th dport 53 tproxy") < strings.Index(nftBatch, "ip daddr @LOCAL_IPV4_SET accept") &&
		!strings.Contains(nftBatch[strings.Index(nftBatch, "chain prerouting {"):strings.Index(nftBatch, "chain output {")], "3478") &&
		strings.Contains(nftBatch, `udp sport 41641 accept`) && v6Deg == "" && !strings.Contains(v4Deg, "-m addrtype") && strings.Contains(v4Deg, "-d 192.168.1.1 -p tcp --dport 7895 -j DROP") &&
		strings.Contains(v4Full, "-m addrtype --dst-type LOCAL -p tcp --dport 7895 -j REJECT") && strings.Contains(v6Full, "-p icmpv6 -j RETURN"), "dataplane render")
	preNFT := nftBatch[strings.Index(nftBatch, "chain prerouting {"):strings.Index(nftBatch, "chain output {")]
	outNFT := nftBatch[strings.Index(nftBatch, "chain output {"):]
	chk(t, strings.Count(nftBatch, "udp dport 123 accept") == 2, "nft ntp count:\n%s", nftBatch)
	chk(t, strings.Index(preNFT, "udp dport 123 accept") >= 0 && strings.Index(preNFT, "udp dport 123 accept") < strings.LastIndex(preNFT, "meta l4proto { tcp, udp } tproxy to"), "nft prerouting ntp order:\n%s", preNFT)
	chk(t, strings.Index(outNFT, "udp dport 123 accept") >= 0 && strings.Index(outNFT, "udp dport 123 accept") < strings.LastIndex(outNFT, "meta l4proto { tcp, udp } meta mark set"), "nft output ntp order:\n%s", outNFT)
	chk(t, strings.Count(v4Full, "-p udp --dport 123 -j RETURN") == 2 && strings.Count(v6Full, "-p udp --dport 123 -j RETURN") == 2, "iptables ntp bypass v4=%d v6=%d", strings.Count(v4Full, "-p udp --dport 123 -j RETURN"), strings.Count(v6Full, "-p udp --dport 123 -j RETURN"))
	failNL := rtnl.NewMockClient()
	err = singbox.ApplyDataplane(t.Context(), in, singbox.IPTablesCaps{}, true, failNL, &mockFWTxRunner{fn: func(_, _ string, _ ...string) ([]byte, error) { return nil, errors.New("nft fail") }})
	chk(t, err != nil && len(failNL.CleanedTables()) == 1, "route rollback: %v", err)
	for _, nft := range []bool{true, false} {
		nl, runner := rtnl.NewMockClient(), &mockFWTxRunner{}
		chk(t, singbox.ApplyDataplane(t.Context(), in, singbox.IPTablesCaps{HasAddrType: true, HasMangleReject: true, HasIPv6TProxy: true}, nft, nl, runner) == nil && singbox.CleanupDataplane(t.Context(), nft, nl, runner) == nil, "Dataplane nft=%v", nft)
	}
	cDir := t.TempDir()
	aghF, sdnsF, vlanF, fw3Path := filepath.Join(cDir, "agh.yaml"), filepath.Join(cDir, "sdns.conf"), filepath.Join(cDir, "vlan.list"), filepath.Join(cDir, "singbox.fw3.sh")
	wFile(t, aghF, "dns:\n  upstream_dns:\n    - https://198.51.100.11/dns-query\n", 0600)
	wFile(t, sdnsF, "server-https https://203.0.113.22/dns-query\n", 0600)
	wFile(t, vlanF, "192.168.50.0/24\n127.0.0.0/8\nbad;inject\n", 0600)
	colNL := rtnl.NewMockClient()
	colNL.Addresses = []rtnl.InterfaceAddr{{IfIndex: 2, IfName: "br-lan", IsUp: true, Prefix: netip.MustParsePrefix("192.168.1.1/24")}}
	got := singbox.CollectDataplaneInput(&config.Config{Gateway: config.GatewayConfig{IPv6Mode: "cn_only"}}, colNL, aghF, sdnsF, vlanF)
	uciRunner := &mockFWTxRunner{}
	ok(t, singbox.SyncSingBoxFW3Include(t.Context(), fw3Path, "*mangle\n:SING_BOX - [0:0]\nCOMMIT\n", "*mangle\nCOMMIT\n", uciRunner))
	st, stErr := os.Stat(fw3Path)
	ok(t, singbox.SyncSingBoxFW3Include(t.Context(), fw3Path, "", "", uciRunner))
	_, rmErr := os.Stat(fw3Path)
	chk(t, slices.Contains(got.BypassDNSV4, netip.MustParseAddr("198.51.100.11")) && slices.Contains(got.BypassDNSV4, netip.MustParseAddr("203.0.113.22")) && stErr == nil && st.Mode().Perm() == 0600 && os.IsNotExist(rmErr), "collect/fw3")
	chkGW := func(linux bool, cfg config.GatewayConfig, sErr error, wa, wt int) {
		gw := &stubGatewayOrchestrator{}
		_ = singbox.StartWithGateway(t.Context(), linux, cfg, gw, func() error { return sErr })
		chk(t, gw.applyCalls == wa && gw.teardownCalls == wt, "StartWithGateway(%+v)", cfg)
	}
	chkGW(true, config.GatewayConfig{Mode: "side", MainRouterIP: "192.168.100.1"}, errors.New("fail"), 1, 1)
	chkGW(true, config.GatewayConfig{Mode: "side", MainRouterIP: "192.168.100.1"}, nil, 1, 0)
	chkGW(true, config.GatewayConfig{Mode: "main"}, errors.New("fail"), 1, 0)
	chkGW(false, config.GatewayConfig{Mode: "side"}, errors.New("fail"), 0, 0)
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "signal_sent")
	for _, nm := range []string{"pkill", "killall"} {
		writeMockExec(t, binDir, nm, fmt.Sprintf("echo x >> %q", marker))
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	singbox.ReloadSingBoxProcess()
	_, err = os.Stat(marker)
	chk(t, err != nil, "ReloadSingBoxProcess invoked pkill/killall")
}

func TestFlashOpt_And_LowMemory(t *testing.T) {
	const mib, n60Pro uint64 = 1024 * 1024, 491040 * 1024
	chk(t, singbox.TmpCacheFilePath == "/tmp/sing-box-cache.db", "TmpCacheFilePath")
	seedJSON := `{"log":{"level":"info"},"outbounds":[{"tag":"n1","type":"vless","server":"198.51.100.1","server_port":443},{"tag":"Proxy","type":"selector","outbounds":["n1"]},{"tag":"#DC","type":"direct"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"geosite-ad2","action":"reject"},{"type":"logical","mode":"or","rules":[{"rule_set":"geosite-ad2"}],"action":"reject"},{"rule_set":["geosite-cn"],"server":"dns_local"}]},"route":{"default_mark":1,"rules":[{"action":"sniff"},{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"geosite-ad2","action":"reject"},{"type":"logical","mode":"and","rules":[{"rule_set":["geosite-ad2"]}],"action":"reject"},{"rule_set":["geosite-cn"],"outbound":"#DC"}],"rule_set":[{"tag":"geosite-ad1","type":"remote","format":"binary","url":"https://example.com/ad1.srs"},{"tag":"geosite-ad2","type":"remote","format":"binary","url":"https://example.com/ad2.srs"},{"tag":"geosite-cn","type":"remote","format":"binary","url":"https://example.com/cn.srs"}]},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"},"cache_file":{"enabled":true,"path":"/etc/sing-box/cache.db","store_dns":true}}}`
	for _, tc := range []struct {
		ram             uint64
		ow, lowF        bool
		plat, wantCache string
		cfg             *config.Config
	}{
		{2048 * mib, true, false, "linux", singbox.TmpCacheFilePath, &config.Config{}}, {479 * mib, false, false, "linux", singbox.TmpCacheFilePath, &config.Config{}},
		{1024 * mib, false, true, "linux", singbox.TmpCacheFilePath, &config.Config{}}, {2048 * mib, false, false, "linux", "/etc/sing-box/cache.db", &config.Config{}},
		{256 * mib, true, true, singbox.PlatformIOS, "", &config.Config{LowMemory: config.LowMemoryOn}}, {256 * mib, true, true, "darwin", "/etc/sing-box/cache.db", &config.Config{LowMemory: config.LowMemoryOn}},
	} {
		g := singbox.NewOfflineConfigGenerator(tc.cfg)
		g.SetTotalRAMBytes(tc.ram)
		g.SetHostFlashProbes(func() bool { return tc.ow }, func() bool { return tc.lowF })
		out, err := g.RunCompilePipeline(seedJSON, tc.plat)
		ok(t, err)
		doc, _ := sboption.ParseDocument([]byte(out))
		chk(t, (tc.wantCache == "" && (doc.Experimental == nil || doc.Experimental.CacheFile == nil)) || (doc.Experimental != nil && doc.Experimental.CacheFile != nil && doc.Experimental.CacheFile.Path == tc.wantCache), "%s want %q", tc.plat, tc.wantCache)
	}
	chk(t, singbox.NewOfflineConfigGenerator(&config.Config{LowMemory: config.LowMemoryOn}).EffectiveLowMemory() && !singbox.NewOfflineConfigGenerator(&config.Config{LowMemory: config.LowMemoryOff}).EffectiveLowMemory() &&
		strings.Contains(singbox.RewriteSandboxWorkConfig(`{"experimental":{"cache_file":{"enabled":true,"path":"/tmp/sing-box-cache.db"}}}`, "/etc/sing-box", "/tmp/sing-box-work"), `"/tmp/sing-box-work/cache.db"`), "lowmem/sandbox")
	cDir := t.TempDir()
	cfgP, oldC := filepath.Join(cDir, "config.json"), filepath.Join(cDir, "cache.db")
	wFile(t, oldC, "old", 0600)
	chk(t, !singbox.CleanupLegacyFlashCacheDB(cfgP, `{"experimental":{"cache_file":{"enabled":true,"path":"/etc/sing-box/cache.db"}}}`), "keep /etc")
	origLP := singbox.LookPathFunc
	singbox.LookPathFunc = func(string) (string, error) { return "", os.ErrNotExist }
	t.Cleanup(func() { singbox.LookPathFunc = origLP })
	wFile(t, cfgP, `{"experimental":{"cache_file":{"enabled":true,"path":"/etc/sing-box/cache.db"}}}`, 0600)
	ok(t, singbox.ApplyLiveSingBoxConfig(t.Context(), cfgP, "", `{"experimental":{"cache_file":{"enabled":true,"path":"/tmp/sing-box-cache.db"}}}`, "flashopt"))
	_, err := os.Stat(oldC)
	chk(t, os.IsNotExist(err), "legacy cache.db")
	cacheDir := t.TempDir()
	wFile(t, filepath.Join(cacheDir, "geosite-ad1.srs"), "SRS\x02ad1", 0644)
	ok(t, os.WriteFile(filepath.Join(cacheDir, "geosite-ad2.srs"), append([]byte("SRS\x02"), make([]byte, 2048)...), 0644))
	wFile(t, filepath.Join(cacheDir, "README.txt"), "keep", 0644)
	for _, empty := range []map[string]struct{}{nil, {}, {"": {}}} {
		r, _ := singbox.PruneOrphanRuleSetFiles(cacheDir, empty)
		chk(t, r == 0, "empty activeTags")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(append([]byte("SRS\x02"), []byte(r.URL.Path)...))
	}))
	defer srv.Close()
	for _, rs := range [][2]string{{"geosite-ad1", "/ad1.srs"}, {"geosite-ad2", "/ad2.srs"}, {"geosite-cn", "/cn.srs"}} {
		singbox.RecordRuleSetManifest(cacheDir, rs[0], srv.URL+rs[1], "binary")
	}
	lmGen := singbox.NewOfflineConfigGenerator(&config.Config{})
	lmGen.SetTotalRAMBytes(479 * mib)
	compLM, _ := lmGen.RunCompilePipeline(strings.ReplaceAll(seedJSON, "https://example.com/", srv.URL+"/"), "linux")
	_, _, err = singbox.LocalizeRuleSets(compLM, singbox.LocalizeOptions{CacheDir: cacheDir, Client: srv.Client(), OfflineFirst: true})
	_, eAd2 := os.Stat(filepath.Join(cacheDir, "geosite-ad2.srs"))
	_, eRM := os.Stat(filepath.Join(cacheDir, "README.txt"))
	chk(t, !strings.Contains(compLM, "geosite-ad2") && err == nil && os.IsNotExist(eAd2) && eRM == nil, "orphan GC")
	for _, tc := range []struct {
		ram       uint64
		lim, gogc string
	}{
		{0, "", ""}, {128 * mib, "28MiB", "30"}, {288 * mib, "28MiB", "30"}, {288*mib + 1, "44MiB", "50"}, {n60Pro, "44MiB", "50"},
		{512 * mib, "44MiB", "50"}, {1024 * mib, "160MiB", ""}, {2048 * mib, "256MiB", ""}, {4096 * mib, "512MiB", ""}, {math.MaxUint64, "512MiB", ""},
	} {
		l, g := singbox.ComputeSingBoxMemoryEnv(tc.ram)
		chk(t, l == tc.lim && g == tc.gogc, "ComputeMemEnv(%d)", tc.ram)
	}
	l, g := singbox.ComputeSingBoxMemoryEnvForMode(224*mib, config.WorkModeAudit)
	spec := singbox.BuildSingBoxClientUnitSpec("/usr/bin/sing-box", "/etc/sing-box/config.json", n60Pro)
	procd, _ := servicemgr.RenderProcdBody(spec)
	sysd, _ := servicemgr.RenderSystemdBody(spec)
	env := strings.Join(singbox.BuildSingBoxCommandEnv(nil, &config.Config{}, 224*mib), "\n")
	env2G := strings.Join(singbox.BuildSingBoxCommandEnv(nil, &config.Config{Subs: []config.Subscription{{URL: "https://example.com"}}}, 2048*mib), "\n")
	envOff := strings.Join(singbox.BuildSingBoxCommandEnv(nil, &config.Config{LowMemory: config.LowMemoryOff}, 224*mib), "\n")
	logP := filepath.Join(t.TempDir(), "sing-box-basic.log")
	ok(t, os.WriteFile(logP, append(bytes.Repeat([]byte("NOISE_12345678901234567890123456\n"), 12000), []byte("TAIL_OK\n")...), 0644))
	ok(t, singbox.EnforceLowMemoryBasicLogCap(&config.Config{LowMemory: config.LowMemoryOff}, 224*mib, logP))
	ok(t, singbox.EnforceLowMemoryBasicLogCap(&config.Config{}, 224*mib, logP))
	st, sErr := os.Stat(logP)
	outP, chP, ePrune := singbox.PruneLowMemoryRuleSetsJSON(seedJSON)
	_, _, eBad := singbox.PruneLowMemoryRuleSetsJSON("{bad")
	chk(t, l == "20MiB" && g == "25" && strings.Contains(procd, "GOGC=50 GOMEMLIMIT=44MiB") && strings.Contains(sysd, `Environment="GOMEMLIMIT=44MiB"`) &&
		strings.Contains(env, "GOMEMLIMIT=20MiB") && strings.Contains(env, "SINGCTL_LOW_MEMORY=1") && strings.Contains(env2G, "GOMEMLIMIT=256MiB") &&
		!strings.Contains(env2G, "GOGC=") && !strings.Contains(envOff, "GOMEMLIMIT=") && sErr == nil && st.Size() <= singbox.LowMemoryBasicLogMaxBytes && st.Mode().Perm() == 0600 &&
		strings.Contains(scripts.GetStartScriptForTarget("linux", true), "20MiB") && ePrune == nil && chP && !strings.Contains(outP, "geosite-ad2") && eBad != nil, "mem/log/prune")
}

func TestManualMerge_PreserveMalformedLegacyAnd0600(t *testing.T) {
	base := `{"log":{"level":"warn"},"dns":{"servers":[{"tag":"dns_proxy","type":"https","server":"1.1.1.1"},{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns_local"}],"final":"dns_proxy"},"inbounds":[{"tag":"tproxy-in","type":"tproxy","listen":"::","listen_port":7893}],"outbounds":[{"tag":"Proxy","type":"selector","outbounds":["#Auto","HK-01","JP-01"]},{"tag":"#Auto","type":"urltest","outbounds":["HK-01","JP-01"],"interval":"3m"},{"tag":"HK-01","type":"vless","server":"198.51.100.10","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"},{"tag":"JP-01","type":"vless","server":"198.51.100.11","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"},{"tag":"#DC","type":"direct"}],"route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"#DC"}],"final":"Proxy"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"keep-secret"}}}`
	cur := `{"log":{"level":"info"},"dns":{"servers":[{"tag":"dns_proxy","type":"https","server":"1.1.1.1"},{"tag":"dns_local","type":"udp","server":"223.5.5.5"},{"tag":"dns_corp","type":"udp","server":"192.168.1.2"}],"rules":[{"clash_mode":"Direct","server":"dns_local"},{"domain_suffix":["corp.example.com"],"server":"dns_corp"}],"final":"dns_proxy"},"inbounds":[{"tag":"tproxy-in","type":"tproxy","listen":"::","listen_port":7893},{"tag":"mixed-lan","type":"mixed","listen":"0.0.0.0","listen_port":7890}],"outbounds":[{"tag":"Proxy","type":"selector","outbounds":["#Auto","HK-01","JP-01","home-socks"]},{"tag":"#Auto","type":"urltest","outbounds":["HK-01","JP-01"],"interval":"5m"},{"tag":"HK-01","type":"vless","server":"198.51.100.10","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"},{"tag":"JP-01","type":"vless","server":"198.51.100.11","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"},{"tag":"home-socks","type":"socks","server":"203.0.113.55","server_port":1080},{"tag":"#DC","type":"direct"}],"route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"domain_suffix":["corp.example.com"],"outbound":"#DC"},{"domain_suffix":["old-jp.example.com"],"outbound":"JP-01"},{"ip_is_private":true,"outbound":"#DC"}],"final":"Proxy"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"keep-secret"}}}`
	fresh := `{"log":{"level":"warn"},"dns":{"servers":[{"tag":"dns_proxy","type":"https","server":"1.1.1.1"},{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns_local"}],"final":"dns_proxy"},"inbounds":[{"tag":"tproxy-in","type":"tproxy","listen":"::","listen_port":7893}],"outbounds":[{"tag":"Proxy","type":"selector","outbounds":["#Auto","HK-01","SG-01"]},{"tag":"#Auto","type":"urltest","outbounds":["HK-01","SG-01"],"interval":"3m"},{"tag":"HK-01","type":"vless","server":"198.51.100.10","server_port":443,"uuid":"22222222-2222-2222-2222-222222222222"},{"tag":"SG-01","type":"vless","server":"198.51.100.99","server_port":443,"uuid":"22222222-2222-2222-2222-222222222222"},{"tag":"#DC","type":"direct"}],"route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"#DC"}],"final":"Proxy"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"new-secret"}}}`
	merged, changes, err := singbox.MergeManualConfig(base, cur, fresh)
	chk(t, err == nil && changes != 0, "MergeManualConfig=%v", err)
	hasAll(t, merged, `"keep-secret"`, `"mixed-lan"`, `"home-socks"`, `"corp.example.com"`, `"22222222-2222-2222-2222-222222222222"`)
	noSub(t, merged, `"JP-01"`, `"old-jp.example.com"`)
	m2, _, _ := singbox.MergeManualConfig(fresh, merged, fresh)
	h1, c1, _ := singbox.ProxyOutboundsFingerprint(merged)
	h2, c2, _ := singbox.ProxyOutboundsFingerprint(m2)
	sbPath := filepath.Join(t.TempDir(), "config.json")
	ok(t, singbox.SaveBaseSnapshot(sbPath, `{"log":{"level":"warn"},"dns":{"servers":[{"tag":"dns-local","type":"local"}]},"inbounds":[{"tag":"tun-in","type":"tun"}],"outbounds":[{"tag":"#DC","type":"direct"}],"route":{"default_domain_resolver":"dns-local","rules":[{"action":"sniff"}]}}`))
	st, sErr := os.Stat(singbox.BaseSnapshotPath(sbPath))
	wFile(t, sbPath, `{"log":{"level":"debug"},"dns":{"servers":[{"tag":"dns-local","type":"local"}]},"inbounds":[{"tag":"tun-in","type":"tun"},{"tag":"socks-in","type":"socks","listen_port":1080}],"outbounds":[{"tag":"#DC","type":"direct"}],"route":{"default_domain_resolver":"dns-local","rules":[{"action":"sniff"}]}}`, 0600)
	fresh2 := `{"log":{"level":"warn"},"dns":{"servers":[{"tag":"dns-local","type":"local"}]},"inbounds":[{"tag":"tun-in","type":"tun"}],"outbounds":[{"tag":"US-01","type":"vless","server":"198.51.100.20","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"},{"tag":"#DC","type":"direct"}],"route":{"default_domain_resolver":"dns-local","rules":[{"action":"sniff"}]}}`
	on, cntOn := singbox.PrepareRegeneratedConfig(t.Context(), sbPath, fresh2, true)
	off, cntOff := singbox.PrepareRegeneratedConfig(t.Context(), sbPath, fresh2, false)
	badBase := `{"dns":{"servers":[{"tag":"dns-local","address":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns-local"}]},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"tag":"rs-keep","type":"remote","url":"https://example.com/a.srs"}],"rules":[{"action":"sniff"}]}}`
	badCur := `{"dns":{"servers":[{"tag":"dns-local","address":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns-local"},"corrupt",{"rule_set":"rs-gone","server":"dns-local"},{"rule_set":"rs-keep","server":"dns-local"}]},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"tag":"rs-keep","type":"remote","url":"https://example.com/a.srs"}],"rules":[{"action":"sniff"},12345,null,{"domain_suffix":["example.com"],"outbound":"direct"}]}}`
	badM, chB, eB := singbox.MergeManualConfig(badBase, badCur, badBase)
	oldProto := `{"outbounds":[{"type":"direct","tag":"#DC"}],"route":{"rules":[{"action":"reject","port":443,"protocol":"udp"}]}}`
	legM, _, _ := singbox.MergeManualConfig(oldProto, oldProto, strings.ReplaceAll(oldProto, `"protocol"`, `"network"`))
	norm, _ := singbox.NormalizeClientLogLevel(oldProto)
	chk(t, h1 == h2 && c1 == c2 && sErr == nil && st.Mode().Perm() == 0600 && cntOn != 0 && strings.Contains(on, `"socks-in"`) && strings.Contains(on, `"US-01"`) &&
		cntOff == 0 && !strings.Contains(off, `"socks-in"`) && eB == nil && chB != 0 && !strings.Contains(badM, "corrupt") && !strings.Contains(badM, "rs-gone") && strings.Contains(badM, "rs-keep") &&
		!strings.Contains(legM, `"protocol"`) && strings.Contains(legM, `"network": "udp"`) && !strings.Contains(norm, `"protocol"`) && strings.Contains(norm, `"network":"udp"`), "merge/0600/legacy")
}

func TestSingBoxLite_PolicyAssetsInstallAnd404Fallback(t *testing.T) {
	t.Parallel()
	const mib uint64 = 1024 * 1024
	for _, tc := range []struct {
		goos, arch string
		isL, lowM  bool
		disk       uint64
		env        string
		want       bool
	}{
		{"linux", "arm64", true, true, 40 * mib, "", true}, {"linux", "amd64", true, false, 20 << 30, "", true}, {"linux", "arm64", false, true, 20 << 30, "", true},
		{"linux", "amd64", false, false, 120*mib - 1, "", true}, {"linux", "amd64", false, false, 120 * mib, "", false}, {"linux", "amd64", false, false, 0, "", false},
		{"linux", "arm64", false, false, math.MaxUint64, "", false}, {"linux", "amd64", false, false, 50 << 30, "1", true}, {"linux", "arm64", false, false, 50 << 30, " TRUE ", true},
		{"linux", "arm64", true, true, 40 * mib, "0", false}, {"linux", "amd64", true, true, 10 * mib, " False ", false}, {"linux", "arm64", false, false, 40 * mib, "auto", true},
		{"darwin", "arm64", true, true, 10 * mib, "1", false}, {"windows", "amd64", true, true, 10 * mib, "true", false}, {"linux", "386", true, true, 10 * mib, "1", false},
		{"linux", "mipsle", true, true, 10 * mib, "", false}, {"", "", false, false, 0, "", false},
	} {
		chk(t, singbox.ShouldUseSingBoxLite(tc.goos, tc.arch, tc.isL, tc.lowM, tc.disk, tc.env) == tc.want, "ShouldUseLite(%+v)", tc)
	}
	assets := []releasepkg.Asset{{Name: "checksums.txt"}, {Name: "sing-box-1.14.4-linux-amd64.tar.gz"}, {Name: "sing-box-1.14.4-linux-amd64-lite.tar.gz"}, {Name: "sing-box-1.14.4-linux-arm64-lite.tar.gz"}}
	chk(t, singbox.SelectSingBoxLiteAsset(assets, "amd64").Name == "sing-box-1.14.4-linux-amd64-lite.tar.gz" && singbox.SelectSingBoxLiteAsset(assets, "riscv64") == nil, "SelectLiteAsset")
	for nm, want := range map[string]string{"sing-box-1.14.4-linux-amd64-lite.tar.gz": "1.14.4", "sing-box-1.15.0-rc.1-linux-arm64-lite.tar.gz": "1.15.0-rc.1"} {
		got, err := singbox.ParseSingBoxLiteAssetVersion(nm)
		chk(t, err == nil && got == want, "ParseVersion(%s)", nm)
	}
	for _, bad := range []string{"", "checksums.txt", "sing-box-1.14.4-linux-amd64.tar.gz", "sing-box-../1.14.4-linux-amd64-lite.tar.gz", "sing-box-1.14.4;rm -rf /-linux-arm64-lite.tar.gz"} {
		_, err := singbox.ParseSingBoxLiteAssetVersion(bad)
		chk(t, err != nil, "bad %q", bad)
	}
	liteArc, liteSHA := buildSingBoxTarGz(t, "sing-box-1.14.4-linux-arm64-lite/sing-box", "#!/bin/sh\necho 'sing-box version 1.14.4'\n")
	upArc, upSHA := buildSingBoxTarGz(t, "sing-box-1.14.5-linux-arm64/sing-box", "upstream-1.14.5")
	l145Arc, l145SHA := buildSingBoxTarGz(t, "sing-box-1.14.5-linux-arm64-lite/sing-box", "lite-1.14.5")
	checksumsBody := fmt.Sprintf("%s  sing-box-1.14.4-linux-arm64-lite.tar.gz\n", liteSHA)
	var srvURL string
	var mirrorCorrupt, directCorrupt, omitDigest, omitChecksums, mirrorMeta atomic.Bool
	var chanMode, dlHits atomic.Int32
	chanMode.Store(1)
	corruptIf := func(raw []byte, flag bool) []byte {
		b := slices.Clone(raw)
		if flag {
			b[len(b)-1] ^= 0xff
		}
		return b
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/mirror/") {
			if strings.Contains(p, "/repos/") || strings.HasSuffix(p, "checksums.txt") {
				mirrorMeta.Store(true)
				http.Error(w, "no", 403)
				return
			}
			_, _ = w.Write(corruptIf(liteArc, mirrorCorrupt.Load()))
			return
		}
		encInfo := func(tag string, as ...releasepkg.Asset) {
			_ = json.NewEncoder(w).Encode(releasepkg.Info{TagName: tag, Assets: as})
		}
		switch p {
		case "/repos/" + constant.GitHubRepo + "/releases/tags/" + constant.SingBoxLiteReleaseTag:
			switch chanMode.Load() {
			case 0:
				http.NotFound(w, r)
			case 1:
				as := []releasepkg.Asset{{Name: "sing-box-1.14.4-linux-arm64-lite.tar.gz", Size: int64(len(liteArc)), Digest: map[bool]string{false: "sha256:" + liteSHA}[omitDigest.Load()], BrowserDownloadURL: srvURL + "/dl/lite144.tgz"}}
				if !omitChecksums.Load() {
					as = append(as, releasepkg.Asset{Name: "checksums.txt", Size: int64(len(checksumsBody)), BrowserDownloadURL: srvURL + "/dl/checksums.txt"})
				}
				encInfo(constant.SingBoxLiteReleaseTag, as...)
			case 2:
				encInfo(constant.SingBoxLiteReleaseTag, releasepkg.Asset{Name: "sing-box-1.14.5-linux-arm64-lite.tar.gz", Size: int64(len(l145Arc)), Digest: "sha256:" + l145SHA, BrowserDownloadURL: srvURL + "/dl/lite145.tgz"})
			}
		case "/repos/SagerNet/sing-box/releases/latest":
			encInfo("v1.14.5", releasepkg.Asset{Name: "sing-box-1.14.5-linux-arm64.tar.gz", Size: int64(len(upArc)), Digest: "sha256:" + upSHA, BrowserDownloadURL: srvURL + "/dl/up.tgz"})
		case "/dl/checksums.txt", "/dl/up.tgz":
			_, _ = w.Write(map[string][]byte{"/dl/checksums.txt": []byte(checksumsBody), "/dl/up.tgz": upArc}[p])
		case "/dl/lite144.tgz":
			_, _ = w.Write(corruptIf(liteArc, directCorrupt.Load()))
		case "/dl/lite145.tgz":
			dlHits.Add(1)
			_, _ = w.Write(l145Arc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	root := t.TempDir()
	fakeTmp, ovDir := filepath.Join(root, "tmp"), filepath.Join(root, "ov", "usr", "bin")
	ok(t, os.MkdirAll(fakeTmp, 0755))
	ramBin, targetBin := filepath.Join(fakeTmp, "old-ram"), filepath.Join(ovDir, "sing-box")
	wFile(t, ramBin, "ram-old", 0755)
	ok(t, os.MkdirAll(ovDir, 0755))
	ok(t, os.Symlink(ramBin, targetBin))
	isLite, directFirst, curVer := true, false, "1.14.4"
	cfg := &config.Config{GitHub: config.GitHubConfig{MirrorURL: srv.URL + "/mirror"}}
	mkSB := func() *singbox.SingBox {
		return singbox.NewWithDeps(cfg, singbox.InstallDeps{GOOS: "linux", GOARCH: "arm64", IsLiteBinary: &isLite, ReadTotalRAMBytes: func() uint64 { return 491040 * 1024 }, StatDiskSpace: func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 41 * mib}, nil }, Getenv: func(string) string { return "" }, TargetPath: targetBin, TempDir: fakeTmp, CurrentVersionFn: func() (string, error) { return curVer, nil }, APIBase: srv.URL, DLBase: srv.URL, HTTPClient: srv.Client(), DirectFirst: &directFirst})
	}
	mirrorCorrupt.Store(true)
	omitDigest.Store(true)
	err := mkSB().Install()
	fi, _ := os.Lstat(targetBin)
	ram, _ := os.ReadFile(ramBin)
	chk(t, err == nil && !mirrorMeta.Load() && fi.Mode()&os.ModeSymlink == 0 && string(ram) == "ram-old", "tamper/symlink")
	directCorrupt.Store(true)
	chk(t, mkSB().Install() != nil, "dual corrupt")
	mirrorCorrupt.Store(false)
	directCorrupt.Store(false)
	omitChecksums.Store(true)
	chk(t, mkSB().Install() != nil, "unverified")
	directFirst = true
	chanMode.Store(0)
	ok(t, mkSB().Install())
	b, _ := os.ReadFile(targetBin)
	chanMode.Store(1)
	eU1 := mkSB().Update()
	chanMode.Store(2)
	eU2 := mkSB().Update()
	curVer = "1.14.5"
	eU3 := mkSB().Update()
	chk(t, string(b) == "upstream-1.14.5" && eU1 == nil && eU2 == nil && eU3 == nil && dlHits.Load() == 1, "404 fallback/update")
}

func TestSingBoxLite_TarXzPreferenceAndStreamInstall(t *testing.T) {
	mixedAssets := []releasepkg.Asset{
		{Name: "checksums.txt"},
		{Name: "sing-box-1.14.6-linux-amd64-lite.tar.gz"},
		{Name: "sing-box-1.14.6-linux-amd64-lite.tar.xz"},
		{Name: "sing-box-1.14.6-linux-arm64-lite.tar.gz"},
		{Name: "sing-box-1.14.6-linux-arm64-lite.tar.xz"},
	}
	if got := singbox.SelectSingBoxLiteAsset(mixedAssets, "amd64"); got == nil || got.Name != "sing-box-1.14.6-linux-amd64-lite.tar.xz" {
		t.Fatalf("expected .tar.xz preferred for amd64, got %+v", got)
	}
	if got := singbox.SelectSingBoxLiteAsset(mixedAssets, "arm64"); got == nil || got.Name != "sing-box-1.14.6-linux-arm64-lite.tar.xz" {
		t.Fatalf("expected .tar.xz preferred for arm64, got %+v", got)
	}
	gzOnly := []releasepkg.Asset{{Name: "sing-box-1.14.6-linux-amd64-lite.tar.gz"}}
	if got := singbox.SelectSingBoxLiteAsset(gzOnly, "amd64"); got == nil || got.Name != "sing-box-1.14.6-linux-amd64-lite.tar.gz" {
		t.Fatalf("expected .tar.gz fallback, got %+v", got)
	}

	for nm, want := range map[string]string{
		"sing-box-1.14.6-linux-amd64-lite.tar.xz":     "1.14.6",
		"sing-box-1.15.0-rc.1-linux-arm64-lite.tar.xz": "1.15.0-rc.1",
	} {
		got, err := singbox.ParseSingBoxLiteAssetVersion(nm)
		chk(t, err == nil && got == want, "ParseVersion(%s)=%q,%v want %q", nm, got, err, want)
	}
	for _, bad := range []string{
		"sing-box-1.14.6-linux-amd64.tar.xz",
		"sing-box-../1.14.6-linux-amd64-lite.tar.xz",
		"sing-box-1.14.6;id-linux-arm64-lite.tar.xz",
	} {
		if _, err := singbox.ParseSingBoxLiteAssetVersion(bad); err == nil {
			t.Fatalf("expected ParseSingBoxLiteAssetVersion(%q) to fail", bad)
		}
	}

	xzArc, xzSHA := buildSingBoxTarXz(t, "sing-box-1.14.6-linux-arm64-lite/sing-box", "sing-box-xz-v1.14.6")
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + constant.GitHubRepo + "/releases/tags/" + constant.SingBoxLiteReleaseTag:
			_ = json.NewEncoder(w).Encode(releasepkg.Info{
				TagName: constant.SingBoxLiteReleaseTag,
				Assets: []releasepkg.Asset{
					{Name: "sing-box-1.14.6-linux-arm64-lite.tar.gz", Size: 9999, BrowserDownloadURL: srvURL + "/dl/old.tar.gz"},
					{Name: "sing-box-1.14.6-linux-arm64-lite.tar.xz", Size: int64(len(xzArc)), Digest: "sha256:" + xzSHA, BrowserDownloadURL: srvURL + "/dl/lite.tar.xz"},
				},
			})
		case "/dl/lite.tar.xz":
			_, _ = w.Write(xzArc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	root := t.TempDir()
	targetBin := filepath.Join(root, "usr", "bin", "sing-box")
	isLite, directFirst := true, true
	const mib = 1024 * 1024
	sb := singbox.NewWithDeps(&config.Config{}, singbox.InstallDeps{
		GOOS: "linux", GOARCH: "arm64", IsLiteBinary: &isLite,
		ReadTotalRAMBytes: func() uint64 { return 256 * mib },
		StatDiskSpace:     func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 40 * mib}, nil },
		Getenv:            func(string) string { return "" },
		TargetPath:        targetBin, TempDir: filepath.Join(root, "tmp"),
		CurrentVersionFn:  func() (string, error) { return "1.14.4", nil },
		APIBase: srv.URL, DLBase: srv.URL, HTTPClient: srv.Client(), DirectFirst: &directFirst,
	})
	ok(t, sb.Install())
	got, err := os.ReadFile(targetBin)
	chk(t, err == nil && string(got) == "sing-box-xz-v1.14.6", "xz stream install mismatch: got=%q err=%v", string(got), err)
}

func TestSingBox_NoFileLimit_OpenWrtAndLinuxScripts(t *testing.T) {
	t.Parallel()

	// 1. OpenWrt nftables & iptables start scripts must define and invoke setup_singbox_nofile_limit before ujail / sing-box.
	for _, backend := range []scripts.OpenWrtFirewallBackend{scripts.BackendNFTables, scripts.BackendIPTables} {
		startScript := scripts.GetOpenWrtStartScript(backend)
		runShSyntaxCheck(t, "nofile_"+string(backend)+"_start.sh", startScript)
		hasAll(t, startScript,
			"setup_singbox_nofile_limit()",
			"ulimit -n 65536 2>/dev/null || ulimit -n 32768 2>/dev/null || true",
		)
		idxPlainFn := strings.Index(startScript, "start_singbox_plain()")
		idxStartFn := strings.Index(startScript, "start_singbox()")
		chk(t, idxPlainFn > 0 && idxStartFn > idxPlainFn, "missing start_singbox functions (%s)", backend)

		plainBody := startScript[idxPlainFn:idxStartFn]
		startBody := startScript[idxStartFn:]
		chk(t, strings.Contains(plainBody, "setup_singbox_nofile_limit") &&
			strings.Index(plainBody, "setup_singbox_nofile_limit") < strings.Index(plainBody, "sing-box run"),
			"start_singbox_plain must raise nofile before sing-box run (%s)", backend)
		chk(t, strings.Contains(startBody, "setup_singbox_nofile_limit") &&
			strings.Index(startBody, "setup_singbox_nofile_limit") < strings.Index(startBody, "ujail "),
			"start_singbox must raise nofile before ujail (%s)", backend)
	}

	// 2. Linux (Debian & Rocky) start scripts must set LimitNOFILE=65536 in sing-box-temp.service and call setup_singbox_nofile_limit.
	for _, distro := range []scripts.LinuxScriptDistro{scripts.LinuxDistroDebian, scripts.LinuxDistroRocky} {
		linuxStart := scripts.GetStartScriptForDistro("linux", distro)
		runShSyntaxCheck(t, "nofile_"+string(distro)+"_start.sh", linuxStart)
		hasAll(t, linuxStart,
			"setup_singbox_nofile_limit()",
			"ulimit -n 65536 2>/dev/null || ulimit -n 32768 2>/dev/null || true",
			"LimitNOFILE=65536",
		)
		idxStart := strings.Index(linuxStart, "start_singbox()")
		chk(t, idxStart > 0 && strings.Contains(linuxStart[idxStart:], "setup_singbox_nofile_limit"),
			"linux start_singbox must invoke setup_singbox_nofile_limit (%s)", distro)
	}

	// 3. Generated sing-box client service unit specs must carry 65536 limits for both procd and systemd.
	unitSpec := singbox.BuildSingBoxClientUnitSpec("/usr/bin/sing-box", "/etc/sing-box/config.json", 512<<20)
	procdUnit, err := servicemgr.RenderProcdBody(unitSpec)
	ok(t, err)
	systemdUnit, err := servicemgr.RenderSystemdBody(unitSpec)
	ok(t, err)
	hasAll(t, procdUnit, `procd_set_param limits nofile="65536 65536"`)
	hasAll(t, systemdUnit, "LimitNOFILE=65536")

	// 4. Actual POSIX /bin/sh runtime execution of openwrt_common.sh setup_singbox_nofile_limit (real + mocked ulimit branches).
	dir := t.TempDir()
	owLib := filepath.Join(dir, "openwrt_lib.sh")
	wFile(t, owLib, stripMainInvocation(scripts.GetOpenWrtStartScript(scripts.BackendNFTables)), 0700)

	// 4a. Real /bin/sh execution without mocks must exit 0 cleanly on any host.
	realOut, realErr := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; setup_singbox_nofile_limit; echo "OK"`, "_", owLib).CombinedOutput()
	chk(t, realErr == nil && strings.Contains(string(realOut), "OK"), "real sh setup_singbox_nofile_limit: err=%v out=%s", realErr, realOut)

	// 4b. Deterministic POSIX sh branch matrix via ulimit shell wrapper.
	const mockUlimitHeader = `
ULIMIT_CALLS=""
ulimit() {
    case "$1" in
        -Sn)
            if [ $# -eq 1 ]; then echo "$MOCK_SOFT"; return 0; fi
            ULIMIT_CALLS="${ULIMIT_CALLS}Sn:$2;"
            if [ "${MOCK_FAIL_ALL:-0}" = "1" ]; then return 1; fi
            if [ "${MOCK_FAIL_MAX:-0}" -gt 0 ] && [ "$2" -gt "$MOCK_FAIL_MAX" ]; then return 1; fi
            MOCK_SOFT="$2"; return 0 ;;
        -Hn)
            echo "$MOCK_HARD"; return 0 ;;
        -n)
            if [ $# -eq 1 ]; then echo "$MOCK_SOFT"; return 0; fi
            ULIMIT_CALLS="${ULIMIT_CALLS}n:$2;"
            if [ "${MOCK_FAIL_MAX:-0}" -gt 0 ] && [ "$2" -gt "$MOCK_FAIL_MAX" ]; then return 1; fi
            if [ "${MOCK_FAIL_ALL:-0}" = "1" ]; then return 1; fi
            MOCK_SOFT="$2"; MOCK_HARD="$2"; return 0 ;;
    esac
    return 1
}
`
	for _, tc := range []struct {
		name, soft, hard, failMax, failAll string
		wantSoft, wantHard, wantCalls      string
	}{
		{"openwrt_root_1024_4096", "1024", "4096", "0", "0", "65536", "65536", "n:65536;"},
		{"go_child_4095_4096", "4095", "4096", "0", "0", "65536", "65536", "n:65536;"},
		{"high_hard_low_soft_preserves_hard", "1024", "1048576", "0", "0", "65536", "1048576", "Sn:65536;"},
		{"kernel_cap_32768_fallback", "1024", "4096", "32768", "0", "32768", "32768", "n:65536;n:32768;"},
		{"non_root_all_fail_nonfatal", "1024", "4096", "0", "1", "1024", "4096", "n:65536;n:32768;"},
		{"already_65536_noop", "65536", "65536", "0", "0", "65536", "65536", ""},
		{"already_1048576_never_lowers", "1048576", "1048576", "0", "0", "1048576", "1048576", ""},
		{"unlimited_preserved", "unlimited", "unlimited", "0", "0", "unlimited", "unlimited", ""},
	} {
		t.Run("sh_"+tc.name, func(t *testing.T) {
			shCmd := `. "$1"` + "\n" + mockUlimitHeader + "\n" + `setup_singbox_nofile_limit; printf 'SOFT=%s HARD=%s CALLS=%s\n' "$MOCK_SOFT" "$MOCK_HARD" "$ULIMIT_CALLS"`
			c := exec.CommandContext(t.Context(), "/bin/sh", "-c", shCmd, "_", owLib)
			c.Env = []string{
				"PATH=/usr/bin:/bin",
				"MOCK_SOFT=" + tc.soft,
				"MOCK_HARD=" + tc.hard,
				"MOCK_FAIL_MAX=" + tc.failMax,
				"MOCK_FAIL_ALL=" + tc.failAll,
			}
			out, cErr := c.CombinedOutput()
			want := fmt.Sprintf("SOFT=%s HARD=%s CALLS=%s", tc.wantSoft, tc.wantHard, tc.wantCalls)
			chk(t, cErr == nil && strings.TrimSpace(string(out)) == want, "got %q (err=%v), want %q", strings.TrimSpace(string(out)), cErr, want)
		})
	}

	// 4c. Verify start_singbox raises nofile BEFORE invoking ujail (and start_singbox_plain before sing-box), all writes inside t.TempDir().
	mockBin := filepath.Join(dir, "mockbin")
	workDir := filepath.Join(dir, "work")
	traceFile := filepath.Join(dir, "launch.trace")
	fakeCfg := filepath.Join(dir, "config.json")
	wFile(t, fakeCfg, `{"inbounds":[]}`, 0600)
	writeMockExec(t, mockBin, "ujail", `
if [ "$1" = "-n" ] && [ "$2" = "sing-box" ]; then
    echo "UJAIL_LAUNCH soft=${MOCK_NOFILE_EXPORT:-unset} args=$*" >> "$TRACE_FILE"
    exit 0
fi
exit 0
`)
	writeMockExec(t, mockBin, "sing-box", `echo "PLAIN_LAUNCH soft=${MOCK_NOFILE_EXPORT:-unset} args=$*" >> "$TRACE_FILE"; exit 0`)
	shUjail := `. "$1"
MOCK_SOFT=1024
MOCK_HARD=4096
ulimit() {
    case "$1" in
        -Sn) echo "$MOCK_SOFT"; return 0 ;;
        -Hn) echo "$MOCK_HARD"; return 0 ;;
        -n)
            [ $# -eq 1 ] && { echo "$MOCK_SOFT"; return 0; }
            MOCK_SOFT="$2"; MOCK_HARD="$2"
            export MOCK_NOFILE_EXPORT="$2"
            echo "ULIMIT_SET=$2" >> "$TRACE_FILE"
            return 0 ;;
    esac
    return 1
}
UJAIL_ENSURE_DONE=1
is_ujail_singbox_running() { return 0; }
wait_tproxy_ready() { return 0; }
start_singbox
wait
`
	cUjail := exec.CommandContext(t.Context(), "/bin/sh", "-c", shUjail, "_", owLib)
	cUjail.Env = []string{
		"PATH=" + mockBin + ":/usr/bin:/bin",
		"CONFIG_FILE=" + fakeCfg,
		"SINGBOX_WORK_DIR=" + workDir,
		"SINGBOX_WORK_CONFIG=" + filepath.Join(workDir, "config.json"),
		"SINGBOX_UJAIL_TEST_LOG=" + filepath.Join(dir, "ujail-test.log"),
		"SINGBOX_BASIC_LOG=" + filepath.Join(dir, "sing-box-basic.log"),
		"SINGBOX_SIMPLE_LOG=" + filepath.Join(dir, "sing-box-simple.log"),
		"TRACE_FILE=" + traceFile,
		"SINGCTL_LOW_MEMORY=0",
	}
	outU, errU := cUjail.CombinedOutput()
	traceBytes, _ := os.ReadFile(traceFile)
	trace := string(traceBytes)
	chk(t, errU == nil && strings.Contains(trace, "ULIMIT_SET=65536") && strings.Contains(trace, "UJAIL_LAUNCH soft=65536") &&
		strings.Index(trace, "ULIMIT_SET=65536") < strings.Index(trace, "UJAIL_LAUNCH soft=65536"),
		"ujail trace order failed: err=%v out=%s trace=%q", errU, outU, trace)

	// 4d. Also verify start_singbox_plain raises nofile before launching sing-box directly.
	plainTrace := filepath.Join(dir, "plain.trace")
	shPlain := `. "$1"
MOCK_SOFT=1024
MOCK_HARD=4096
ulimit() {
    case "$1" in
        -Sn) echo "$MOCK_SOFT"; return 0 ;;
        -Hn) echo "$MOCK_HARD"; return 0 ;;
        -n)
            [ $# -eq 1 ] && { echo "$MOCK_SOFT"; return 0; }
            MOCK_SOFT="$2"; MOCK_HARD="$2"
            export MOCK_NOFILE_EXPORT="$2"
            echo "ULIMIT_SET=$2" >> "$TRACE_FILE"
            return 0 ;;
    esac
    return 1
}
wait_tproxy_ready() { return 0; }
start_singbox_plain
wait
`
	cPlain := exec.CommandContext(t.Context(), "/bin/sh", "-c", shPlain, "_", owLib)
	cPlain.Env = []string{"PATH=" + mockBin + ":/usr/bin:/bin", "CONFIG_FILE=" + fakeCfg, "TRACE_FILE=" + plainTrace}
	outP, errP := cPlain.CombinedOutput()
	pTraceBytes, _ := os.ReadFile(plainTrace)
	pTrace := string(pTraceBytes)
	chk(t, errP == nil && strings.Contains(pTrace, "ULIMIT_SET=65536") && strings.Contains(pTrace, "PLAIN_LAUNCH soft=65536") &&
		strings.Index(pTrace, "ULIMIT_SET=65536") < strings.Index(pTrace, "PLAIN_LAUNCH soft=65536"),
		"plain trace order failed: err=%v out=%s trace=%q", errP, outP, pTrace)

	// 4e. Real /bin/sh runtime execution of linux_start_common.sh setup_singbox_nofile_limit (Debian & Rocky).
	linuxLib := filepath.Join(dir, "linux_lib.sh")
	debBody := scripts.GetStartScriptForDistro("linux", scripts.LinuxDistroDebian)
	debBody = strings.Replace(debBody, `linux_start_main "$@"`, "", 1)
	wFile(t, linuxLib, debBody, 0700)
	lCmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"`+"\n"+mockUlimitHeader+"\n"+`setup_singbox_nofile_limit; printf 'SOFT=%s HARD=%s CALLS=%s\n' "$MOCK_SOFT" "$MOCK_HARD" "$ULIMIT_CALLS"`, "_", linuxLib)
	lCmd.Env = []string{"PATH=/usr/bin:/bin", "MOCK_SOFT=1024", "MOCK_HARD=4096", "MOCK_FAIL_MAX=0", "MOCK_FAIL_ALL=0"}
	lOut, lErr := lCmd.CombinedOutput()
	chk(t, lErr == nil && strings.TrimSpace(string(lOut)) == "SOFT=65536 HARD=65536 CALLS=n:65536;", "linux setup_singbox_nofile_limit: err=%v out=%q", lErr, string(lOut))
}

func TestSingBoxVersionParseAndSemverCheckUpdate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in, want string
		wantErr  bool
	}{
		{"sing-box version 1.13.0-rc.1 (linux/arm64)", "1.13.0-rc.1", false},
		{"sing-box version 1.14.6\nEnvironment: go1.27", "1.14.6", false},
		{"127.0.0.1", "", true},
		{"listen 127.0.0.1:5353", "", true},
		{"garbage output", "", true},
		{"sing-box version dev", "", true},
		{"", "", true},
	} {
		got, err := singbox.ParseSingBoxVersionOutput(tc.in)
		chk(t, (err != nil) == tc.wantErr && got == tc.want, "ParseSingBoxVersionOutput(%q) = (%q, %v), want (%q, err=%v)", tc.in, got, err, tc.want, tc.wantErr)
	}

	upArc145, upSHA145 := buildSingBoxTarGz(t, "sing-box-1.14.5-linux-arm64/sing-box", "upstream-1.14.5")
	upArc140, upSHA140 := buildSingBoxTarGz(t, "sing-box-1.14.0-linux-arm64/sing-box", "upstream-1.14.0")
	var remoteVer atomic.Value
	remoteVer.Store("1.14.5")
	var dlHits atomic.Int32
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/SagerNet/sing-box/releases/latest":
			rv := remoteVer.Load().(string)
			arc, sha := upArc145, upSHA145
			if rv == "1.14.0" {
				arc, sha = upArc140, upSHA140
			}
			_ = json.NewEncoder(w).Encode(releasepkg.Info{
				TagName: "v" + rv,
				Assets: []releasepkg.Asset{{
					Name:               fmt.Sprintf("sing-box-%s-linux-arm64.tar.gz", rv),
					Size:               int64(len(arc)),
					Digest:             "sha256:" + sha,
					BrowserDownloadURL: srvURL + "/dl/" + rv + ".tgz",
				}},
			})
		case "/dl/1.14.5.tgz":
			dlHits.Add(1)
			_, _ = w.Write(upArc145)
		case "/dl/1.14.0.tgz":
			dlHits.Add(1)
			_, _ = w.Write(upArc140)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	root := t.TempDir()
	targetBin := filepath.Join(root, "sing-box")
	wFile(t, targetBin, "local-1.14.6", 0755)
	isLite, directFirst := false, true
	const gib uint64 = 1 << 30
	mkSB := func(cur string) *singbox.SingBox {
		return singbox.NewWithDeps(&config.Config{}, singbox.InstallDeps{
			GOOS: "linux", GOARCH: "arm64", IsLiteBinary: &isLite,
			ReadTotalRAMBytes: func() uint64 { return 2 * gib },
			StatDiskSpace:     func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: 4 * gib}, nil },
			Getenv:            func(string) string { return "" },
			TargetPath:        targetBin, TempDir: root,
			CurrentVersionFn: func() (string, error) { return cur, nil },
			APIBase: srv.URL, DLBase: srv.URL, HTTPClient: srv.Client(), DirectFirst: &directFirst,
		})
	}

	// Local 1.14.6 vs remote 1.14.5 -> upToDate=true and zero download (no downgrade)
	sbAhead := mkSB("1.14.6")
	cur, lat, up, err := sbAhead.CheckUpdate()
	chk(t, err == nil && cur == "1.14.6" && lat == "1.14.5" && up, "ahead CheckUpdate = (%q, %q, %v, %v)", cur, lat, up, err)
	ok(t, sbAhead.Update())
	gotBin, _ := os.ReadFile(targetBin)
	chk(t, dlHits.Load() == 0 && string(gotBin) == "local-1.14.6", "ahead Update must not downgrade: hits=%d bin=%q", dlHits.Load(), string(gotBin))

	// Local 1.14.0-rc.1 vs remote 1.14.0 -> upToDate=false and upgrades
	remoteVer.Store("1.14.0")
	sbRC := mkSB("1.14.0-rc.1")
	cur, lat, up, err = sbRC.CheckUpdate()
	chk(t, err == nil && cur == "1.14.0-rc.1" && lat == "1.14.0" && !up, "rc CheckUpdate = (%q, %q, %v, %v)", cur, lat, up, err)
	ok(t, sbRC.Update())
	gotBin, _ = os.ReadFile(targetBin)
	chk(t, dlHits.Load() == 1 && string(gotBin) == "upstream-1.14.0", "rc Update should upgrade: hits=%d bin=%q", dlHits.Load(), string(gotBin))
}
