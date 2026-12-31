// 文件职责：针对 8 个内置深度体检算子及端到端 Runner 的全场景表驱动测试。
package doctor_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/doctor"
	"singctl/internal/ntp"
)

const mib = 1024 * 1024

func runCheck(t *testing.T, id string, env *doctor.Env) doctor.CheckResult {
	t.Helper()
	for _, chk := range doctor.DefaultCheckers() {
		if chk.ID() == id {
			return doctor.NewRunner(chk).Run(t.Context(), env).Checks[0]
		}
	}
	t.Fatalf("checker %q not registered", id)
	return doctor.CheckResult{}
}

func makeProc(t *testing.T, root, pid, comm, cmdline, oomAdj string) {
	t.Helper()
	dir := filepath.Join(root, pid)
	_ = os.MkdirAll(dir, 0755)
	_ = os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0644)
	if cmdline != "" {
		_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0644)
	}
	if oomAdj != "" {
		_ = os.WriteFile(filepath.Join(dir, "oom_score_adj"), []byte(oomAdj), 0644)
	}
}

func TestCheckers_HostLifelineFirewallAndRouting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, sub string
		ow        bool
		ov, tmp   sysinfo.DiskSpace
		mem       sysinfo.MemInfo
		want      doctor.Status
	}{
		{"healthy_ow", "/overlay", true, sysinfo.DiskSpace{TotalBytes: 256 * mib, AvailBytes: 120 * mib, UsedPercent: 53}, sysinfo.DiskSpace{TotalBytes: 512 * mib, AvailBytes: 400 * mib, UsedPercent: 22}, sysinfo.MemInfo{TotalBytes: 1024 * mib, AvailableBytes: 512 * mib}, doctor.StatusPass},
		{"ov_warn", "低内存", true, sysinfo.DiskSpace{TotalBytes: 64 * mib, AvailBytes: 12 * mib, UsedPercent: 81}, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 100 * mib, UsedPercent: 20}, sysinfo.MemInfo{TotalBytes: 512 * mib, AvailableBytes: 180 * mib}, doctor.StatusWarn},
		{"ov_fail", "/overlay", true, sysinfo.DiskSpace{TotalBytes: 32 * mib, AvailBytes: 5 * mib, UsedPercent: 84}, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 100 * mib, UsedPercent: 20}, sysinfo.MemInfo{TotalBytes: 512 * mib, AvailableBytes: 180 * mib}, doctor.StatusFail},
		{"root_fail", "/", false, sysinfo.DiskSpace{TotalBytes: 1000 * mib, AvailBytes: 80 * mib, UsedPercent: 92}, sysinfo.DiskSpace{TotalBytes: 500 * mib, AvailBytes: 400 * mib, UsedPercent: 20}, sysinfo.MemInfo{TotalBytes: 2048 * mib, AvailableBytes: 1024 * mib}, doctor.StatusFail},
		{"mem_warn", "超低内存", true, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 80 * mib, UsedPercent: 38}, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 90 * mib, UsedPercent: 30}, sysinfo.MemInfo{TotalBytes: 256 * mib, AvailableBytes: 72 * mib}, doctor.StatusWarn},
		{"mem_fail", "MemAvailable", true, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 80 * mib, UsedPercent: 38}, sysinfo.DiskSpace{TotalBytes: 128 * mib, AvailBytes: 90 * mib, UsedPercent: 30}, sysinfo.MemInfo{TotalBytes: 256 * mib, AvailableBytes: 32 * mib}, doctor.StatusFail},
	} {
		res := runCheck(t, "hardware_resources", &doctor.Env{
			Config: &config.Config{}, IsOpenWrt: func() bool { return tc.ow },
			Statfs: func(p string) (sysinfo.DiskSpace, error) { if p == "/tmp" { return tc.tmp, nil }; return tc.ov, nil }, ReadMemInfo: func() (sysinfo.MemInfo, error) { return tc.mem, nil },
		})
		if res.Status != tc.want || !strings.Contains(res.Detail+res.Summary, tc.sub) {
			t.Fatalf("hw/%s: %+v", tc.name, res)
		}
	}

	pProt, pUnprot := t.TempDir(), t.TempDir()
	makeProc(t, pProt, "200", "tailscaled", "tailscaled\x00", "-1000\n")
	makeProc(t, pUnprot, "201", "tailscaled", "tailscaled\x00", "0\n")
	if r := runCheck(t, "remote_lifeline", &doctor.Env{ProcRoot: pProt}); r.Status != doctor.StatusPass || r.FixAction != "" {
		t.Fatalf("protected: %+v", r)
	}
	if r := runCheck(t, "remote_lifeline", &doctor.Env{ProcRoot: pUnprot}); r.Status != doctor.StatusWarn || r.FixAction != "protect-tailscale-oom" || r.FixLabel != "一键加 OOM 免疫" {
		t.Fatalf("unprotected: %+v", r)
	}
	if r := runCheck(t, "remote_lifeline", &doctor.Env{ProcRoot: t.TempDir(), Config: &config.Config{}}); r.Status != doctor.StatusSkip {
		t.Fatalf("unconfigured skip: %+v", r)
	}
	if r := runCheck(t, "remote_lifeline", &doctor.Env{ProcRoot: t.TempDir(), Config: &config.Config{Tailscale: config.TailscaleConfig{Subnets: "192.168.1.0/24"}}}); r.Status != doctor.StatusWarn {
		t.Fatalf("stopped warn: %+v", r)
	}

	nftLook := func(f string) (string, error) { if f == "nft" { return "/usr/sbin/nft", nil }; return "", errors.New("miss") }
	if r := runCheck(t, "firewall_backend", &doctor.Env{
		LookPath: nftLook,
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) {
			switch n + " " + strings.Join(a, " ") {
			case "nft list tables":
				return []byte("table inet fw4\ntable inet sing-box\ntable inet singctl_audit_throttle\n"), nil
			case "nft list table inet sing-box":
				return []byte("table inet sing-box {\n  chain prerouting {}\n  chain output {}\n}\n"), nil
			case "nft list chain inet fw4 singctl_ts_jit_guard":
				return []byte("chain singctl_ts_jit_guard {}\n"), nil
			}
			return nil, errors.New("unexpected")
		},
	}); r.Status != doctor.StatusPass || !strings.Contains(r.Detail, "Tailscale-P2P") || !strings.Contains(r.Detail, "Audit-Throttle") {
		t.Fatalf("nft healthy: %+v", r)
	}
	iptLook := func(f string) (string, error) { if f == "iptables" || f == "ip6tables" || f == "ipset" { return "/usr/sbin/" + f, nil }; return "", errors.New("miss") }
	if r := runCheck(t, "firewall_backend", &doctor.Env{
		Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6CNOnly}}, LookPath: iptLook,
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) {
			switch n + " " + strings.Join(a, " ") {
			case "iptables -t mangle -S", "ip6tables -t mangle -S":
				return []byte("-N SING_BOX\n-N SING_BOX_OUTPUT\n-A PREROUTING -j SING_BOX\n-A OUTPUT -j SING_BOX_OUTPUT\n"), nil
			case "iptables -S":
				return []byte("-N SINGCTL_TS_JIT\n-N SINGCTL_AUDIT_THROTTLE\n"), nil
			}
			return nil, errors.New("miss")
		},
	}); r.Status != doctor.StatusPass {
		t.Fatalf("iptables dual-stack: %+v", r)
	}
	if r := runCheck(t, "firewall_backend", &doctor.Env{
		Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6CNOnly}}, LookPath: iptLook,
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) {
			if n == "iptables" && len(a) >= 2 && a[1] == "mangle" {
				return []byte("-N SING_BOX\n-N SING_BOX_OUTPUT\n-A PREROUTING -j SING_BOX\n-A OUTPUT -j SING_BOX_OUTPUT\n"), nil
			}
			return []byte("-P PREROUTING ACCEPT\n"), nil
		},
	}); r.Status != doctor.StatusWarn {
		t.Fatalf("missing IPv6 chain: %+v", r)
	}
	if r := runCheck(t, "firewall_backend", &doctor.Env{LookPath: nftLook, RunCmd: func(context.Context, string, ...string) ([]byte, error) { return []byte("table inet fw4\n"), nil }}); r.Status != doctor.StatusFail {
		t.Fatalf("no sing-box table: %+v", r)
	}

	fullT100 := "local default dev lo scope host\nthrow 10.0.0.0/8\nthrow 100.64.0.0/10\nthrow 127.0.0.0/8\nthrow 172.16.0.0/12\nthrow 192.168.0.0/16\n"
	mkRouteEnv := func(ruleOut, t100Out string) *doctor.Env {
		return &doctor.Env{
			LookPath: func(string) (string, error) { return "/sbin/ip", nil },
			RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) {
				switch n + " " + strings.Join(a, " ") {
				case "ip rule show":
					return []byte(ruleOut), nil
				case "ip route show table 100":
					return []byte(t100Out), nil
				case "ip route show table 101":
					return []byte("local default dev lo scope host\n"), nil
				}
				return nil, errors.New("unexpected")
			},
		}
	}
	rulesOK := "0: from all lookup local\n32764: from all fwmark 0x2 lookup 101\n32765: from all fwmark 0x1 lookup 100\n"
	if r := runCheck(t, "policy_routing", mkRouteEnv(rulesOK, fullT100)); r.Status != doctor.StatusPass {
		t.Fatalf("healthy routing: %+v", r)
	}
	if r := runCheck(t, "policy_routing", mkRouteEnv(rulesOK, "local default dev lo scope host\n")); r.Status != doctor.StatusWarn || !strings.Contains(r.Detail, "192.168.0.0/16") {
		t.Fatalf("missing throw: %+v", r)
	}
	if r := runCheck(t, "policy_routing", mkRouteEnv("0: from all lookup local\n32766: from all lookup main\n", "")); r.Status != doctor.StatusFail {
		t.Fatalf("missing table 100: %+v", r)
	}
}

func TestCheckers_OffloadSandboxDNSAndDualStack(t *testing.T) {
	t.Parallel()
	mkOffloadProc := func(running bool, modules, fastpath, hook string) string {
		root := t.TempDir()
		if running {
			makeProc(t, root, "500", "sing-box", "/usr/bin/sing-box\x00run\x00", "0\n")
		}
		_ = os.WriteFile(filepath.Join(root, "modules"), []byte(modules), 0644)
		if fastpath != "" {
			_ = os.MkdirAll(filepath.Join(root, "etc/config"), 0755)
			_ = os.WriteFile(filepath.Join(root, "etc/config/turboacc"), []byte("config turboacc 'config'\n\toption fastpath '"+fastpath+"'\n"), 0644)
		}
		if hook != "" {
			hp := filepath.Join(root, "sys/kernel/debug/hnat/hook_toggle")
			_ = os.MkdirAll(filepath.Dir(hp), 0755)
			_ = os.WriteFile(hp, []byte(hook), 0644)
		}
		return root
	}
	uciOne := func(_ context.Context, n string, a ...string) ([]byte, error) {
		if n == "uci" && len(a) == 3 && strings.Contains(a[2], "flow_offloading") {
			return []byte("1\n"), nil
		}
		return nil, errors.New("unset")
	}
	sbinLook := func(f string) (string, error) { return "/sbin/" + f, nil }
	if r := runCheck(t, "hw_offload_conflict", &doctor.Env{ProcRoot: mkOffloadProc(true, "mtkhnat 81920 1\nxt_FLOWOFFLOAD 16384 0\n", "", ""), IsOpenWrt: func() bool { return true }, LookPath: sbinLook, RunCmd: uciOne}); r.Status != doctor.StatusWarn || r.FixAction != "disable-flow-offload" || !strings.Contains(r.Detail, "mtkhnat") || !strings.Contains(r.Detail, "flow_offloading") {
		t.Fatalf("uci+mtkhnat: %+v", r)
	}
	if r := runCheck(t, "hw_offload_conflict", &doctor.Env{ProcRoot: mkOffloadProc(true, "nf_tables 16384 1\n", "", ""), IsOpenWrt: func() bool { return true }, LookPath: sbinLook, RunCmd: uciOne}); r.Status != doctor.StatusWarn || r.FixAction != "disable-flow-offload" || strings.Contains(r.Advice, "mtkhnat") || !strings.Contains(r.Advice, "uci set firewall.@defaults[0].flow_offloading='0'") {
		t.Fatalf("uci-only: %+v", r)
	}
	if r := runCheck(t, "hw_offload_conflict", &doctor.Env{ProcRoot: mkOffloadProc(true, "mtkhnat 81920 1\n", "", ""), IsOpenWrt: func() bool { return true }, LookPath: sbinLook, RunCmd: func(context.Context, string, ...string) ([]byte, error) { return []byte("0\n"), nil }}); r.Status != doctor.StatusWarn || r.FixAction != "" || !strings.Contains(r.Advice, "mtkhnat") || strings.Contains(r.Advice, "uci set") {
		t.Fatalf("mtkhnat-only: %+v", r)
	}
	if r := runCheck(t, "hw_offload_conflict", &doctor.Env{ProcRoot: mkOffloadProc(false, "mtkhnat 81920 1\n", "", ""), IsOpenWrt: func() bool { return true }, LookPath: func(string) (string, error) { return "", errors.New("miss") }}); r.Status != doctor.StatusPass {
		t.Fatalf("stopped sing-box: %+v", r)
	}
	hnatProc := mkOffloadProc(true, "mtkhnat 102400 1 mt_wifi\nxt_FLOWOFFLOAD 16384 0\n", "mediatek_hnat", "enabled\n")
	hnatEnv := &doctor.Env{ProcRoot: hnatProc, IsOpenWrt: func() bool { return true }, LookPath: sbinLook, RunCmd: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("unset") }}
	if r := runCheck(t, "hw_offload_conflict", hnatEnv); r.Status != doctor.StatusWarn || r.FixAction != "disable-flow-offload" {
		t.Fatalf("turboacc HNAT: %+v", r)
	}
	_ = os.WriteFile(filepath.Join(hnatProc, "etc/config/turboacc"), []byte("config turboacc 'config'\n\toption fastpath 'none'\n"), 0644)
	_ = os.WriteFile(filepath.Join(hnatProc, "sys/kernel/debug/hnat/hook_toggle"), []byte("disabled\n"), 0644)
	if r := runCheck(t, "hw_offload_conflict", hnatEnv); r.Status != doctor.StatusPass {
		t.Fatalf("disabled HNAT: %+v", r)
	}
	if r := runCheck(t, "hw_offload_conflict", &doctor.Env{ProcRoot: mkOffloadProc(false, "mtkhnat 102400 1 mt_wifi\n", "mediatek_hnat", "enabled\n"), Config: &config.Config{Gateway: config.GatewayConfig{Mode: "main", SideRouterIP: "192.0.2.88"}}, IsOpenWrt: func() bool { return true }, LookPath: sbinLook, RunCmd: hnatEnv.RunCmd}); r.Status != doctor.StatusWarn || r.FixAction != "disable-flow-offload" {
		t.Fatalf("delegated main HNAT: %+v", r)
	}

	for _, tc := range []struct {
		name, comm, cmd1, cmd2, sbBody, checkErr, wantSub string
		want                                            doctor.Status
	}{
		{"ujail_ok", "ujail", "/sbin/ujail\x00-n\x00sing-box\x00--\x00/usr/bin/sing-box\x00run\x00", "/usr/bin/sing-box\x00run\x00", `{"dns":{"disable_cache":true,"optimistic":false}}`, "", "", doctor.StatusPass},
		{"ujail_prctl", "sing-box", "ujail\x00-n\x00sing-box\x00--\x00/usr/bin/sing-box\x00run\x00", "/usr/bin/sing-box\x00run\x00", `{"dns":{"disable_cache":true,"optimistic":false}}`, "", "ujail 最小权限沙盒", doctor.StatusPass},
		{"ujail_wrapper", "sing-box", "/sbin/ujail\x00-n\x00sing-box\x00", "", `{"dns":{"disable_cache":true,"optimistic":false}}`, "", "sing-box 当前未运行", doctor.StatusWarn},
		{"optimistic", "sing-box", "/usr/bin/sing-box\x00run\x00", "", `{"dns":{"disable_cache":false,"optimistic":true}}`, "", "optimistic", doctor.StatusWarn},
		{"syntax_err", "", "", "", `{"dns":{"disable_cache":true,"optimistic":false}}`, "FATAL", "", doctor.StatusFail},
	} {
		pr := t.TempDir()
		if tc.cmd1 != "" {
			makeProc(t, pr, "600", tc.comm, tc.cmd1, "0\n")
		}
		if tc.cmd2 != "" {
			makeProc(t, pr, "601", "sing-box", tc.cmd2, "0\n")
		}
		res := runCheck(t, "sandbox_and_config", &doctor.Env{
			ProcRoot: pr, SingBoxConfigPath: "/etc/sing-box/config.json", IsOpenWrt: func() bool { return true },
			ReadFile: func(string) ([]byte, error) { return []byte(tc.sbBody), nil },
			LookPath: func(f string) (string, error) { if f == "sing-box" && tc.checkErr != "skip" { return "/usr/bin/sing-box", nil }; return "", errors.New("miss") },
			RunCmd:   func(context.Context, string, ...string) ([]byte, error) { if tc.checkErr != "" { return []byte(tc.checkErr), errors.New("exit 1") }; return []byte("OK\n"), nil },
		})
		if (tc.name == "ujail_wrapper" && !strings.Contains(res.Detail, tc.wantSub)) || (tc.name != "ujail_wrapper" && (res.Status != tc.want || (tc.wantSub != "" && !strings.Contains(res.Detail, tc.wantSub)))) {
			t.Fatalf("sb/%s: %+v", tc.name, res)
		}
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpPort := pc.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 512)
		for {
			n, ra, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n >= 12 {
				_, _ = pc.WriteTo([]byte{buf[0], buf[1], 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}, ra)
			}
		}
	}()
	if r := runCheck(t, "dns_anti_hijack", &doctor.Env{
		Config:            &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6CNOnly}, DNS: config.ClientDNSConfig{Engine: "smartdns", DNSPort: udpPort}},
		SingBoxConfigPath: "/etc/sing-box/config.json", SmartDNSConfPath: "/etc/singctl/smartdns.conf",
		ReadFile: func(p string) ([]byte, error) {
			if p == "/etc/sing-box/config.json" {
				return fmt.Appendf(nil, `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":%d}]}}`, udpPort), nil
			}
			return fmt.Appendf(nil, "bind 127.0.0.1:%d\n", udpPort), nil
		},
	}); r.Status != doctor.StatusPass {
		t.Fatalf("UDP-only SmartDNS: %+v", r)
	}

	aghProc := t.TempDir()
	makeProc(t, aghProc, "777", "AdGuardHome", "/usr/bin/AdGuardHome\x00-c\x00/etc/AdGuardHome/AdGuardHome.yaml\x00", "0\n")
	for _, tc := range []struct {
		name, sb, sd, proc, ipv6, eng, fix, sub string
		dialErr                                 error
		want                                    doctor.Status
	}{
		{"smartdns_v6_off", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`, "bind 127.0.0.1:5353\nforce-AAAA-SOA yes\n", "", config.GatewayIPv6Off, "smartdns", "", "", nil, doctor.StatusPass},
		{"cn_only_stale_aaaa", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`, "bind 127.0.0.1:5353\nforce-AAAA-SOA yes\n", "", config.GatewayIPv6CNOnly, "smartdns", "sync-smartdns-ipv6", "", nil, doctor.StatusWarn},
		{"v6_off_missing_aaaa", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`, "bind 127.0.0.1:5353\n", "", config.GatewayIPv6Off, "smartdns", "sync-smartdns-ipv6", "", nil, doctor.StatusWarn},
		{"unsafe_priv53", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"192.168.1.1","server_port":53}]}}`, "", "", "", "", "sync-dns-local", "", errors.New("refused"), doctor.StatusFail},
		{"unsafe_loop53", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":53}]}}`, "", "", "", "", "sync-dns-local", "", errors.New("refused"), doctor.StatusFail},
		{"unsafe_local", `{"dns":{"servers":[{"tag":"dns_local","type":"local"}]}}`, "", "", "", "", "sync-dns-local", "", errors.New("refused"), doctor.StatusFail},
		{"legacy_priv53", `{"dns":{"servers":[{"tag":"dns_local","address":"udp://192.168.1.1:53"}]}}`, "", "", "", "", "sync-dns-local", "", errors.New("refused"), doctor.StatusFail},
		{"dead_loop5353", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`, "", "", "", "", "sync-dns-local", "", errors.New("refused"), doctor.StatusFail},
		{"public_wan_pass", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"114.114.114.114","server_port":53}]}}`, "", "", "", "", "", "", errors.New("not listening"), doctor.StatusPass},
		{"public_wan_warn", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"114.114.114.114","server_port":53}]}}`, "", "", "", "", "sync-dns-local", "", nil, doctor.StatusWarn},
		{"encrypted_doh", `{"dns":{"servers":[{"tag":"dns_local","type":"https","server":"223.5.5.5","server_port":443,"path":"/dns-query"}]}}`, "", "", "", "", "", "", errors.New("not listening"), doctor.StatusPass},
		{"auto_agh_skips_sd", `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`, "bind 127.0.0.1:5353\nforce-AAAA-SOA yes\n", aghProc, config.GatewayIPv6CNOnly, "auto", "", "AdGuardHome", nil, doctor.StatusPass},
	} {
		res := runCheck(t, "dns_anti_hijack", &doctor.Env{
			Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: tc.ipv6}, DNS: config.ClientDNSConfig{Engine: tc.eng, DNSPort: 5353}},
			ProcRoot: tc.proc, SingBoxConfigPath: "/etc/sing-box/config.json", SmartDNSConfPath: "/etc/singctl/smartdns.conf",
			DialTCP: func(context.Context, string) error { return tc.dialErr },
			ReadFile: func(p string) ([]byte, error) {
				if p == "/etc/sing-box/config.json" {
					return []byte(tc.sb), nil
				}
				if p == "/etc/singctl/smartdns.conf" && tc.sd != "" {
					return []byte(tc.sd), nil
				}
				return nil, os.ErrNotExist
			},
		})
		if res.Status != tc.want || (tc.fix != "" && res.FixAction != tc.fix) || (tc.sub != "" && !strings.Contains(res.Detail, tc.sub)) {
			t.Fatalf("dns/%s: %+v", tc.name, res)
		}
	}

	if doctor.ProbeURLDomesticIPv6 != "https://ipv6.baidu.com" || doctor.ProbeURLOverseasIPv6 != "https://www.gstatic.com/generate_204" {
		t.Fatal("probe URL mismatch")
	}
	ln4, _ := net.Listen("tcp4", "127.0.0.1:0")
	srv4 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	srv4.Listener = ln4
	srv4.Start()
	defer srv4.Close()
	if _, _, err := doctor.DefaultHTTPProbeIPv6(t.Context(), srv4.URL); err == nil {
		t.Fatal("DefaultHTTPProbeIPv6 must fail on v4 listener")
	}
	var v4C, v6C, v6Hit atomic.Int32
	if r := runCheck(t, "dual_stack_connectivity", &doctor.Env{Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6Full}}, HTTPProbe: func(context.Context, string) (int, int64, error) { v4C.Add(1); return 200, 12, nil }, HTTPProbeIPv6: func(context.Context, string) (int, int64, error) { v6C.Add(1); return 204, 25, nil }}); r.Status != doctor.StatusPass || v4C.Load() != 2 || v6C.Load() != 2 {
		t.Fatalf("v4/v6 override: %+v", r)
	}
	if r := runCheck(t, "dual_stack_connectivity", &doctor.Env{Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6Off}}, HTTPProbe: func(_ context.Context, u string) (int, int64, error) { if u != doctor.ProbeURLDomestic && u != doctor.ProbeURLOverseas { v6Hit.Add(1) }; return 204, 20, nil }}); r.Status != doctor.StatusPass || v6Hit.Load() != 0 {
		t.Fatalf("ipv6_off probed v6: %+v", r)
	}
	if r := runCheck(t, "dual_stack_connectivity", &doctor.Env{Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6CNOnly}}, HTTPProbe: func(_ context.Context, u string) (int, int64, error) { if u == doctor.ProbeURLDomesticIPv6 { return 0, 0, errors.New("no route") }; return 204, 20, nil }}); r.Status != doctor.StatusWarn {
		t.Fatalf("cn_only v6 fail: %+v", r)
	}
	if r := runCheck(t, "dual_stack_connectivity", &doctor.Env{Config: &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6Off}}, HTTPProbe: func(_ context.Context, u string) (int, int64, error) { if u == doctor.ProbeURLDomestic { return 200, 10, nil }; return 0, 0, errors.New("timeout") }}); r.Status != doctor.StatusFail {
		t.Fatalf("overseas fail: %+v", r)
	}
}

func TestDefaultRunner_EndToEndOfflineHealthy(t *testing.T) {
	t.Parallel()
	pr := t.TempDir()
	makeProc(t, pr, "101", "tailscaled", "tailscaled\x00", "-1000\n")
	makeProc(t, pr, "102", "ujail", "/sbin/ujail\x00-n\x00sing-box\x00--\x00/usr/bin/sing-box\x00run\x00", "0\n")
	makeProc(t, pr, "103", "sing-box", "/usr/bin/sing-box\x00run\x00", "0\n")
	_ = os.WriteFile(filepath.Join(pr, "modules"), []byte("nf_tables 12345 2 - Live 0x0\n"), 0644)

	rep := doctor.NewDefaultRunner().Run(t.Context(), &doctor.Env{
		Config:            &config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6Off}, DNS: config.ClientDNSConfig{Engine: "smartdns", DNSPort: 5353}},
		SingBoxConfigPath: "/etc/sing-box/config.json", SmartDNSConfPath: "/etc/singctl/smartdns.conf", ProcRoot: pr, IsOpenWrt: func() bool { return true },
		Statfs:      func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{TotalBytes: 256 * mib, AvailBytes: 180 * mib, UsedPercent: 30}, nil },
		ReadMemInfo: func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: 1024 * mib, AvailableBytes: 600 * mib}, nil },
		LookPath:    func(f string) (string, error) { return "/usr/bin/" + f, nil },
		RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) {
			switch n + " " + strings.Join(a, " ") {
			case "nft list tables":
				return []byte("table inet fw4\ntable inet sing-box\n"), nil
			case "nft list table inet sing-box":
				return []byte("table inet sing-box {\n chain prerouting {}\n chain output {}\n}\n"), nil
			case "nft list chain inet fw4 singctl_ts_jit_guard":
				return nil, errors.New("not configured")
			case "ip rule show":
				return []byte("32764: from all fwmark 0x2 lookup 101\n32765: from all fwmark 0x1 lookup 100\n"), nil
			case "ip route show table 100":
				return []byte("local default dev lo\nthrow 10.0.0.0/8\nthrow 100.64.0.0/10\nthrow 127.0.0.0/8\nthrow 172.16.0.0/12\nthrow 192.168.0.0/16\n"), nil
			case "ip route show table 101":
				return []byte("local default dev lo\n"), nil
			case "uci -q get firewall.@defaults[0].flow_offloading", "uci -q get firewall.@defaults[0].flow_offloading_hw":
				return []byte("0\n"), nil
			case "sing-box check -c /etc/sing-box/config.json":
				return []byte("OK\n"), nil
			}
			return nil, errors.New("unexpected")
		},
		ReadFile: func(p string) ([]byte, error) {
			if p == "/etc/sing-box/config.json" {
				return []byte(`{"dns":{"disable_cache":true,"optimistic":false,"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`), nil
			}
			if p == "/etc/singctl/smartdns.conf" {
				return []byte("bind 127.0.0.1:5353\nforce-AAAA-SOA yes\n"), nil
			}
			return os.ReadFile(p)
		},
		DialTCP:    func(context.Context, string) error { return nil },
		HTTPProbe:  func(context.Context, string) (int, int64, error) { return 204, 22, nil },
		ClockProbe: func(context.Context) (ntp.ClockProbeResult, error) {
			return ntp.ClockProbeResult{Server: "ntp.example.com", OffsetMs: 3.2, RTTMs: 9.5, Stratum: 2}, nil
		},
	})
	if rep.Score != 100 || rep.Overall != doctor.StatusPass || rep.Passed != 9 || !strings.Contains(doctor.FormatText(rep), "100") {
		t.Fatalf("e2e healthy: %+v", rep)
	}
}

func TestChecker_ClockSkew(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		offsetMs  float64
		probeErr  error
		want      doctor.Status
		wantSub   string
	}{
		{"synced", 120.4, nil, doctor.StatusPass, "ntp.example.com"},
		{"warn_skew", -12500, nil, doctor.StatusWarn, "12.5s"},
		{"fail_skew", 48200, nil, doctor.StatusFail, "48.2s"},
		{"offline_skip", 0, errors.New("timeout"), doctor.StatusSkip, "跳过"},
	} {
		res := runCheck(t, "clock_skew", &doctor.Env{
			ClockProbe: func(context.Context) (ntp.ClockProbeResult, error) {
				if tc.probeErr != nil {
					return ntp.ClockProbeResult{}, tc.probeErr
				}
				return ntp.ClockProbeResult{Server: "ntp.example.com", OffsetMs: tc.offsetMs, RTTMs: 12.0, Stratum: 2}, nil
			},
		})
		if res.Status != tc.want || !strings.Contains(res.Summary+res.Detail, tc.wantSub) {
			t.Fatalf("clock_skew/%s: got %+v, want status=%s sub=%q", tc.name, res, tc.want, tc.wantSub)
		}
	}
}

func TestChecker_SandboxOpenWrtVersionMatrix(t *testing.T) {
	t.Parallel()
	const validSB = `{"dns":{"disable_cache":true,"optimistic":false}}`
	for _, tc := range []struct {
		name      string
		isOpenWrt bool
		major     int
		inUjail   bool
		want      doctor.Status
		wantSub   string
	}{
		{"openwrt21_in_ujail_warns_fs3943", true, 21, true, doctor.StatusWarn, "FS#3943"},
		{"openwrt19_in_ujail_warns_fs3943", true, 19, true, doctor.StatusWarn, "FS#3943"},
		{"openwrt21_plain_passes_exempted", true, 21, false, doctor.StatusPass, "FS#3943"},
		{"openwrt23_plain_warns", true, 23, false, doctor.StatusWarn, "ujail"},
		{"openwrt23_in_ujail_passes", true, 23, true, doctor.StatusPass, "ujail 最小权限沙盒"},
		{"openwrt_unknown_plain_warns", true, 0, false, doctor.StatusWarn, "ujail"},
		{"openwrt_unknown_in_ujail_passes", true, 0, true, doctor.StatusPass, "ujail 最小权限沙盒"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr := t.TempDir()
			if tc.inUjail {
				makeProc(t, pr, "600", "ujail", "/sbin/ujail\x00-n\x00sing-box\x00--\x00/usr/bin/sing-box\x00run\x00", "0\n")
			}
			makeProc(t, pr, "601", "sing-box", "/usr/bin/sing-box\x00run\x00", "0\n")
			res := runCheck(t, "sandbox_and_config", &doctor.Env{
				ProcRoot:            pr,
				SingBoxConfigPath:   "/etc/sing-box/config.json",
				IsOpenWrt:           func() bool { return tc.isOpenWrt },
				OpenWrtMajorVersion: func() int { return tc.major },
				ReadFile:            func(string) ([]byte, error) { return []byte(validSB), nil },
				LookPath:            func(string) (string, error) { return "/usr/bin/sing-box", nil },
				RunCmd:              func(context.Context, string, ...string) ([]byte, error) { return []byte("OK\n"), nil },
			})
			if res.Status != tc.want || !strings.Contains(res.Detail+res.Advice+res.Summary, tc.wantSub) {
				t.Fatalf("%s: got %+v, want status=%s sub=%q", tc.name, res, tc.want, tc.wantSub)
			}
		})
	}
}

func TestChecker_FirewallBackend_TailscaleDownstreamV4Degradation(t *testing.T) {
	t.Parallel()
	nftLook := func(f string) (string, error) {
		if f == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", errors.New("miss")
	}

	cases := []struct {
		name             string
		p2pCfg           config.TailscaleP2PAssistConfig
		tailscaledAlive  bool
		lanDNAT4Present  bool
		wantStatus       doctor.Status
		wantDetailOrAdv  []string
	}{
		{
			name:            "downstream_true_local_tailscaled_running_no_dnat4_warns",
			p2pCfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)},
			tailscaledAlive: true,
			lanDNAT4Present: false,
			wantStatus:      doctor.StatusWarn,
			wantDetailOrAdv: []string{"41641", "IPv4", "41642"},
		},
		{
			name:            "downstream_true_local_tailscaled_stopped_passes",
			p2pCfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)},
			tailscaledAlive: false,
			lanDNAT4Present: true,
			wantStatus:      doctor.StatusPass,
		},
		{
			name:            "downstream_false_local_tailscaled_running_passes",
			p2pCfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(false)},
			tailscaledAlive: true,
			lanDNAT4Present: false,
			wantStatus:      doctor.StatusPass,
		},
		{
			name:            "p2p_disabled_local_tailscaled_running_passes",
			p2pCfg:          config.TailscaleP2PAssistConfig{Enabled: false, DownstreamAssist: new(true)},
			tailscaledAlive: true,
			lanDNAT4Present: false,
			wantStatus:      doctor.StatusPass,
		},
		{
			name:            "downstream_true_tailscaled_alive_but_dnat4_present_passes",
			p2pCfg:          config.TailscaleP2PAssistConfig{Enabled: true, DownstreamAssist: new(true)},
			tailscaledAlive: true,
			lanDNAT4Present: true,
			wantStatus:      doctor.StatusPass,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pr := t.TempDir()
			if tc.tailscaledAlive {
				makeProc(t, pr, "300", "tailscaled", "tailscaled\x00", "-1000\n")
			}
			res := runCheck(t, "firewall_backend", &doctor.Env{
				Config:   &config.Config{Tailscale: config.TailscaleConfig{P2PAssist: tc.p2pCfg}},
				ProcRoot: pr,
				LookPath: nftLook,
				RunCmd: func(_ context.Context, n string, a ...string) ([]byte, error) {
					switch n + " " + strings.Join(a, " ") {
					case "nft list tables":
						return []byte("table inet fw4\ntable inet sing-box\n"), nil
					case "nft list table inet sing-box":
						return []byte("table inet sing-box {\n  chain prerouting {}\n  chain output {}\n}\n"), nil
					case "nft list chain inet fw4 singctl_ts_jit_guard":
						return []byte("chain singctl_ts_jit_guard {}\n"), nil
					case "nft list chain inet fw4 singctl_ts_lan_dnat4":
						if tc.lanDNAT4Present {
							return []byte("chain singctl_ts_lan_dnat4 {}\n"), nil
						}
						return nil, errors.New("No such file or directory")
					}
					return nil, errors.New("unexpected")
				},
			})
			if res.Status != tc.wantStatus {
				t.Fatalf("status=%s want %s (res=%+v)", res.Status, tc.wantStatus, res)
			}
			combined := res.Summary + " " + res.Detail + " " + res.Advice
			for _, sub := range tc.wantDetailOrAdv {
				if !strings.Contains(combined, sub) {
					t.Fatalf("doctor output missing %q: %+v", sub, res)
				}
			}
		})
	}
}
