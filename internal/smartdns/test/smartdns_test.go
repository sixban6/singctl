// 文件职责：覆盖 SmartDNS 配置生成与上游校验、规则与去广告同步、审计日志解析增量追踪、硬件护栏、二进制缓存安装、服务托管与 /tmp 过滤器自愈测试。
package smartdns_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/smartdns"
	"singctl/internal/testkit"
)

const (
	sdMiB uint64 = 1024 * 1024
	sdGiB uint64 = 1024 * sdMiB
)

func memFn(totMB, avMB uint64) func() (sysinfo.MemInfo, error) {
	return func() (sysinfo.MemInfo, error) { return sysinfo.MemInfo{TotalBytes: totMB * sdMiB, AvailableBytes: avMB * sdMiB}, nil }
}
func diskFn(avMB uint64) func(string) (sysinfo.DiskSpace, error) {
	return func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: avMB * sdMiB}, nil }
}

func newSmartDNSFixture(t *testing.T, opts smartdns.ManagerOptions) (*smartdns.Manager, string, string, *servicemgr.MockManager) {
	t.Helper()
	root := t.TempDir()
	svc := opts.ServiceMgr
	if svc == nil {
		svc = servicemgr.NewMock()
	}
	if opts.BinaryPath == "" {
		opts.BinaryPath = filepath.Join(root, "bin", "smartdns")
	}
	if opts.ConfigDir == "" {
		opts.ConfigDir = filepath.Join(root, "etc")
	}
	if opts.AuditLogPath == "" {
		opts.AuditLogPath = filepath.Join(root, "audit.log")
	}
	if opts.LogFilePath == "" {
		opts.LogFilePath = filepath.Join(root, "smartdns.log")
	}
	if opts.PIDFilePath == "" {
		opts.PIDFilePath = filepath.Join(root, "smartdns.pid")
	}
	if opts.GOOS == "" {
		opts.GOOS = "linux"
	}
	if opts.GOARCH == "" {
		opts.GOARCH = "arm64"
	}
	opts.ServiceMgr = svc
	if opts.ProbeDNSFunc == nil {
		opts.ProbeDNSFunc = func(string, time.Duration) error { return nil }
	}
	return smartdns.NewManager(opts), root, opts.BinaryPath, svc.(*servicemgr.MockManager)
}

func TestConfigGen_UpstreamsModesLowMemAndPermissions(t *testing.T) {
	t.Parallel()
	if !slices.Equal(smartdns.DefaultUpstreams(), []string{"quic://223.5.5.5:853", "quic://223.6.6.6:853", "https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}) ||
		len(smartdns.DefaultUpstreamsForMemory(true)) != 2 || len(smartdns.DefaultUpstreamsForMemory(false)) != 4 {
		t.Fatal("unexpected DefaultUpstreams")
	}
	for _, tc := range [][2]string{{"", "fastest_ip"}, {"fastest_ip", "fastest_ip"}, {"FASTEST_ADDR", "fastest_ip"}, {"parallel", "parallel"}, {"load_balance", "load_balance"}, {"unknown-mode", "fastest_ip"}} {
		if got := smartdns.NormalizeUpstreamMode(tc[0]); got != tc[1] {
			t.Fatalf("NormalizeUpstreamMode(%q) = %q", tc[0], got)
		}
	}

	for _, tc := range [][2]string{
		{"https://223.5.5.5/dns-query", "server-https https://223.5.5.5/dns-query"}, {"https://1.12.12.12/dns-query", "server-https https://1.12.12.12/dns-query"},
		{"https://192.0.2.1", "server-https https://192.0.2.1/dns-query"}, {"https://192.0.2.1:8443/custom", "server-https https://192.0.2.1:8443/custom"},
		{"tls://223.6.6.6:853", "server-tls 223.6.6.6:853"}, {"tls://120.53.53.53:853", "server-tls 120.53.53.53:853"},
		{"tls://198.51.100.2", "server-tls 198.51.100.2:853"}, {"quic://198.51.100.3:853", "server-quic 198.51.100.3:853"},
		{"quic://198.51.100.4", "server-quic 198.51.100.4:853"}, {"h3://203.0.113.5/dns-query", "server-https https://203.0.113.5/dns-query"},
		{"tls://[2001:db8::1]:853", "server-tls [2001:db8::1]:853"}, {"tls://dot.onedns.net", "server-tls dot.onedns.net:853"},
		{"https://doh.onedns.net", "server-https https://doh.onedns.net/dns-query"}, {"quic://dns.example.com", "server-quic dns.example.com:853"},
		{"udp://192.168.1.1:53", "server 192.168.1.1:53 -set-mark 524288"}, {"udp://192.168.1.1", "server 192.168.1.1:53 -set-mark 524288"},
		{"udp://10.0.0.1:53", "server 10.0.0.1:53 -set-mark 524288"}, {"udp://172.16.1.1:53", "server 172.16.1.1:53 -set-mark 524288"},
	} {
		if got, err := smartdns.FormatUpstreamDirective(tc[0]); err != nil || got != tc[1] || strings.Contains(got, "0x") {
			t.Fatalf("FormatUpstreamDirective(%q) = (%q, %v)", tc[0], got, err)
		}
	}
	for _, bad := range []string{
		"", "   ", "# comment", "192.0.2.1", "udp://192.0.2.1:53", "tcp://192.0.2.1:53", "http://192.0.2.1/dns-query",
		"https://192.0.2.1:53/dns-query", "tls://127.0.0.1:853", "tls://0.0.0.0:853", "https://192.168.1.1/dns-query",
		"https://192.0.2.1/dns-query\nbind 0.0.0.0:53", "https://192.0.2.1/dns-query\r\nserver 198.51.100.1",
		"https://192.0.2.1/dns-query -group evil", "tls://192.0.2.1:853\t-proxy p", "https://192.0.2.1/dns-query;cat /etc/passwd",
		"https://192.0.2.1/dns-query\x00extra", "tls://192.0.2.1:99999", "https://", "tls://localhost", "tls://router.lan",
		"https://nas.local/dns-query", "tls://dns.home.arpa", "tls://999.999.999.999", "udp://127.0.0.1:53", "udp://0.0.0.0:53",
		"udp://169.254.1.1:53", "udp://8.8.8.8:53", "udp://223.5.5.5:53", "udp://192.168.1.1:5353", "udp://router.local:53", "udp://192.168.1.1:53;foo",
	} {
		if got, err := smartdns.FormatUpstreamDirective(bad); err == nil {
			t.Fatalf("FormatUpstreamDirective(%q) got %q", bad, got)
		}
	}
	if _, err := smartdns.FormatUpstreamDirective("dot.pub"); err == nil || !strings.Contains(err.Error(), "tls://dot.pub") || !strings.Contains(err.Error(), "https://dot.pub/dns-query") {
		t.Fatalf("missing-scheme guidance: %v", err)
	}

	rulesDir, auditLog, logFile := "/etc/singctl/smartdns-rules.d", "/tmp/singctl-smartdns-audit.log", "/tmp/singctl-smartdns.log"
	for _, tc := range []struct {
		name, rulesDir, auditLog string
		in                       smartdns.ConfigInput
		want, forbid             []string
		wantErr                  bool
	}{
		{"default_fastest_ip", rulesDir, auditLog, smartdns.ConfigInput{}, []string{
			"bind 127.0.0.1:5353", "server-quic 223.5.5.5:853", "server-quic 223.6.6.6:853", "server-https https://223.5.5.5/dns-query",
			"server-https https://1.12.12.12/dns-query", "speed-check-mode ping,tcp:80,tcp:443", "response-mode fastest-ip", "cache-size 8192",
			"cache-persist no", "serve-expired yes", "prefetch-domain yes", "log-level warn", "log-file " + logFile, "log-size 64k", "log-num 1",
			"audit-enable yes", "audit-SOA yes", "audit-file " + auditLog, "audit-size 128k", "audit-num 1", "address /localhost/127.0.0.1",
			"conf-file " + filepath.Join(rulesDir, "whitelist.conf"), "conf-file " + filepath.Join(rulesDir, "rewrites.conf"), "conf-file " + filepath.Join(rulesDir, "audit_block.conf"),
		}, []string{"0.0.0.0:53", "force-AAAA-SOA", "adblock.conf", "-bootstrap-dns"}, false},
		{"domain_bootstrap", rulesDir, auditLog, smartdns.ConfigInput{Upstreams: []string{"https://223.5.5.5/dns-query", "tls://dot.onedns.net"}},
			[]string{"server-https https://223.5.5.5/dns-query -bootstrap-dns", "server-tls 1.12.12.12:853 -bootstrap-dns", "server-tls dot.onedns.net:853"}, nil, false},
		{"parallel_lowmem_blockaaaa_adblock", rulesDir, auditLog, smartdns.ConfigInput{DNSPort: 5355, UpstreamMode: "parallel", IsLowMemory: true, BlockAAAA: true, EnabledFilters: []string{"https://example.com/list.conf"}},
			[]string{"bind 127.0.0.1:5355", "speed-check-mode ping,tcp:80,tcp:443", "response-mode first-ping", "cache-size 2048", "force-AAAA-SOA yes", "conf-file " + filepath.Join(rulesDir, "adblock.conf")}, nil, false},
		{"ultra_lowmem_defaults", rulesDir, auditLog, smartdns.ConfigInput{IsLowMemory: true, IsUltraLowMemory: true},
			[]string{"cache-size 1024", "prefetch-domain no", "log-size 32k", "audit-size 64k", "speed-check-mode none", "response-mode fastest-response"}, nil, false},
		{"ultra_lowmem_fastest_ip", rulesDir, auditLog, smartdns.ConfigInput{UpstreamMode: "fastest_ip", IsUltraLowMemory: true},
			[]string{"speed-check-mode tcp:443"}, []string{"ping,tcp:80,tcp:443"}, false},
		{"load_balance_paused", rulesDir, auditLog, smartdns.ConfigInput{UpstreamMode: "load_balance", EnabledFilters: []string{"https://example.com/list.conf"}, ProtectionPaused: true},
			[]string{"speed-check-mode none", "response-mode fastest-response"}, []string{"adblock.conf"}, false},
		{"gateway_upstream_decimal_mark", rulesDir, auditLog, smartdns.ConfigInput{DNSPort: 5354, Upstreams: []string{"udp://192.168.1.1:53"}},
			[]string{"server 192.168.1.1:53 -set-mark 524288"}, []string{"-set-mark 0x", "-bootstrap-dns"}, false},
		{"reject_port53", rulesDir, auditLog, smartdns.ConfigInput{DNSPort: 53}, nil, nil, true},
		{"reject_port70000", rulesDir, auditLog, smartdns.ConfigInput{DNSPort: 70000}, nil, nil, true},
		{"reject_rulesdir_nl", "/tmp/evil\nbind 0.0.0.0:53", auditLog, smartdns.ConfigInput{}, nil, nil, true},
		{"reject_audit_nl", rulesDir, "/tmp/audit\nevil", smartdns.ConfigInput{}, nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := smartdns.BuildConfig(tc.in, tc.rulesDir, tc.auditLog, logFile)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			testkit.AssertNoErr(t, err)
			for _, kw := range tc.want {
				if !strings.Contains(cfg, kw) {
					t.Fatalf("missing %q", kw)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(cfg, bad) {
					t.Fatalf("forbidden %q", bad)
				}
			}
		})
	}

	dir := filepath.Join(t.TempDir(), "confdir")
	cfgPath := filepath.Join(dir, "smartdns.conf")
	content, err := smartdns.BuildConfig(smartdns.ConfigInput{}, filepath.Join(dir, "rules.d"), filepath.Join(dir, "audit.log"), filepath.Join(dir, "smartdns.log"))
	testkit.AssertNoErr(t, err)
	testkit.AssertNoErr(t, smartdns.WriteConfig(cfgPath, content))
	if di, err := os.Stat(dir); err != nil || di.Mode().Perm() != 0700 {
		t.Fatalf("dir perm = %v err=%v", di.Mode().Perm(), err)
	}
	testkit.AssertPerm0600(t, cfgPath)
	if got, _ := os.ReadFile(cfgPath); string(got) != content {
		t.Fatal("written content mismatch")
	}
}

func TestRules_ValidationPresetsManagedAndAdblock(t *testing.T) {
	t.Parallel()
	for _, tc := range [][2]string{{"example.com", "example.com"}, {"SUB.Example.COM.", "sub.example.com"}, {"nas.lan", "nas.lan"}, {"_svc.home.example.com", "_svc.home.example.com"}} {
		if got, err := smartdns.ValidateDomain(tc[0]); err != nil || got != tc[1] {
			t.Fatalf("ValidateDomain(%q) = (%q, %v)", tc[0], got, err)
		}
	}
	for _, bad := range []string{"", "   ", ".example.com", "a..example.com", "example.com\naddress /evil.com/192.0.2.1", "example.com\rserver 192.0.2.1", "example.com /#", "example.com;rm -rf /", "*.example.com", "bad/slash.example.com", strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 130) + "com"} {
		if _, err := smartdns.ValidateDomain(bad); err == nil {
			t.Fatalf("ValidateDomain(%q) expected error", bad)
		}
	}
	for _, tc := range [][2]string{{"192.0.2.10", "192.0.2.10"}, {"192.168.1.10", "192.168.1.10"}, {"2001:db8::10", "2001:db8::10"}, {"#", "#"}} {
		if got, err := smartdns.ValidateRewriteAnswer(tc[0]); err != nil || got != tc[1] {
			t.Fatalf("ValidateRewriteAnswer(%q) = (%q, %v)", tc[0], got, err)
		}
	}
	for _, bad := range []string{"", "   ", "not-an-ip", "example.com", "192.0.2.10\nbind 0.0.0.0:53", "#\nserver 192.0.2.1", "192.0.2.10 # comment"} {
		if _, err := smartdns.ValidateRewriteAnswer(bad); err == nil {
			t.Fatalf("ValidateRewriteAnswer(%q) expected error", bad)
		}
	}

	presets := smartdns.CuratedFilterPresets()
	wantIDs := map[string]string{"anti-ad-smartdns": "https://anti-ad.net/anti-ad-for-smartdns.conf", "hagezi-light-smartdns": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"}
	for _, p := range presets {
		if exp, ok := wantIDs[p.ID]; ok {
			if p.URL != exp {
				t.Fatalf("preset %s = %q", p.ID, p.URL)
			}
			delete(wantIDs, p.ID)
		}
		if _, err := smartdns.ValidateFilterURL(p.URL); err != nil {
			t.Fatalf("preset %s invalid URL: %v", p.ID, err)
		}
	}
	if len(presets) < 2 || len(wantIDs) != 0 {
		t.Fatalf("presets mismatch: %d %v", len(presets), wantIDs)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "ftp://example.com/a.txt", "https://example.com/a\nb", "https:///nohost"} {
		if _, err := smartdns.ValidateFilterURL(bad); err == nil {
			t.Fatalf("ValidateFilterURL(%q) expected error", bad)
		}
	}

	rulesDir := filepath.Join(t.TempDir(), "smartdns-rules.d")
	testkit.AssertNoErr(t, smartdns.WriteManagedRules(rulesDir, smartdns.RuleSetInput{
		Whitelist:           []string{"api.example.com", "API.EXAMPLE.COM", "sub.example.com"},
		Rewrites:            []smartdns.RewriteEntry{{Domain: "nas.example.com", Answer: "192.0.2.10"}, {Domain: "v6.example.com", Answer: "2001:db8::10"}, {Domain: "block.example.com", Answer: "#"}},
		AuditBlockedDomains: []string{"tracker.example.com", "ads.example.com"},
	}))
	if di, err := os.Stat(rulesDir); err != nil || di.Mode().Perm() != 0700 {
		t.Fatalf("rulesDir perm = %v err=%v", di.Mode().Perm(), err)
	}
	for file, wants := range map[string][]string{
		"whitelist.conf":   {"domain-rules /api.example.com/ -address -", "domain-rules /sub.example.com/ -address -"},
		"rewrites.conf":    {"address /nas.example.com/192.0.2.10", "address /v6.example.com/2001:db8::10", "address /block.example.com/#"},
		"audit_block.conf": {"address /tracker.example.com/#", "address /ads.example.com/#"},
	} {
		p := filepath.Join(rulesDir, file)
		testkit.AssertPerm0600(t, p)
		raw, _ := os.ReadFile(p)
		for _, w := range wants {
			if !strings.Contains(string(raw), w) {
				t.Fatalf("%s missing %q", file, w)
			}
		}
	}
	testkit.AssertNoErr(t, smartdns.EnsureRulePlaceholders(rulesDir))
	testkit.AssertPerm0600(t, filepath.Join(rulesDir, "adblock.conf"))
	if smartdns.WriteManagedRules(rulesDir, smartdns.RuleSetInput{Whitelist: []string{"ok.example.com\nserver 192.0.2.1"}}) == nil {
		t.Fatal("expected injection rejected")
	}
	if wl, _ := os.ReadFile(filepath.Join(rulesDir, "whitelist.conf")); !strings.Contains(string(wl), "api.example.com") {
		t.Fatal("whitelist.conf clobbered")
	}

	for _, tc := range []struct {
		line, want string
		ok         bool
	}{
		{"", "", false}, {"# comment", "", false}, {"! adblock header", "", false}, {"address /ads.example.com/#", "address /ads.example.com/#", true},
		{"address /ADS.EXAMPLE.COM/#4", "address /ads.example.com/#", true}, {"address /track.example.com/0.0.0.0", "address /track.example.com/#", true},
		{"0.0.0.0 banner.example.com", "address /banner.example.com/#", true}, {"127.0.0.1 pop.example.com # inline", "address /pop.example.com/#", true},
		{"127.0.0.1 localhost", "", false}, {"||abp.example.com^", "address /abp.example.com/#", true}, {"plain.example.com", "address /plain.example.com/#", true},
		{"bind 0.0.0.0:53", "", false}, {"server 192.0.2.1", "", false}, {"conf-file /etc/shadow", "", false},
		{"address /evil.example.com/# -group bad", "", false}, {"address /evil.example.com/192.0.2.99", "", false}, {"singleword", "", false},
	} {
		if got, ok := smartdns.NormalizeAdblockLine(tc.line); ok != tc.ok || got != tc.want {
			t.Fatalf("NormalizeAdblockLine(%q) = (%q, %v)", tc.line, got, ok)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/smartdns.conf":
			_, _ = w.Write([]byte("# anti-ad\naddress /ad1.example.com/#\naddress /dup.example.com/#\nbind 0.0.0.0:53\nserver 192.0.2.1\n"))
		case "/domains.txt":
			_, _ = w.Write([]byte("dup.example.com\n0.0.0.0 ad2.example.com\n||ad3.example.com^\nconf-file /etc/passwd\n"))
		case "/oversized.txt":
			chunk := []byte(strings.Repeat("a.example.com\n", 1024))
			for range 400 {
				_, _ = w.Write(chunk)
			}
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	filterDir := filepath.Join(t.TempDir(), "filters")
	count, err := smartdns.SyncAdblockFilters(t.Context(), filterDir, []string{srv.URL + "/smartdns.conf", srv.URL + "/domains.txt"}, false)
	if err != nil || count != 4 {
		t.Fatalf("SyncAdblockFilters = (%d, %v)", count, err)
	}
	rawAd, _ := os.ReadFile(filepath.Join(filterDir, "adblock.conf"))
	for _, w := range []string{"address /ad1.example.com/#", "address /dup.example.com/#", "address /ad2.example.com/#", "address /ad3.example.com/#"} {
		if !strings.Contains(string(rawAd), w) {
			t.Fatalf("missing %q", w)
		}
	}
	for _, bad := range []string{"bind 0.0.0.0:53", "server 192.0.2.1", "conf-file /etc/passwd"} {
		if strings.Contains(string(rawAd), bad) {
			t.Fatalf("adblock.conf leaked %q", bad)
		}
	}
	if _, err := smartdns.SyncAdblockFilters(t.Context(), filterDir, []string{srv.URL + "/oversized.txt"}, false); err == nil {
		t.Fatal("expected oversized rejected")
	}
	if after, _ := os.ReadFile(filepath.Join(filterDir, "adblock.conf")); !strings.Contains(string(after), "ad1.example.com") {
		t.Fatal("adblock.conf clobbered")
	}
	if pc, err := smartdns.SyncAdblockFilters(t.Context(), filterDir, []string{srv.URL + "/smartdns.conf"}, true); err != nil || pc != 0 {
		t.Fatalf("paused = (%d, %v)", pc, err)
	}
	if pausedRaw, _ := os.ReadFile(filepath.Join(filterDir, "adblock.conf")); strings.Contains(string(pausedRaw), "address /") {
		t.Fatal("paused adblock.conf contains rules")
	}

	var hitPaths []string
	mirrorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPaths = append(hitPaths, r.URL.Path)
		_, _ = w.Write([]byte("||tracker.example.com^\n||ads.example.com^\n"))
	}))
	defer mirrorSrv.Close()
	mCount, err := smartdns.SyncAdblockFiltersWithMirror(t.Context(), mirrorSrv.Client(), filepath.Join(t.TempDir(), "m"),
		[]string{"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"}, false, mirrorSrv.URL)
	if err != nil || mCount != 2 || len(hitPaths) != 1 || !strings.Contains(hitPaths[0], "/https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt") {
		t.Fatalf("mirror sync = (%d, %v, %v)", mCount, err, hitPaths)
	}
}

func TestAuditParserAndTailer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, line, dom, qt string
		lat                 float64
		blk, ok             bool
	}{
		{"classic_v4", "[2026-11-23 00:00:01,123] 127.0.0.1 query example.com, type 1, time 12ms, speed: 10.1ms, result 192.0.2.1", "example.com", "A", 12, false, true},
		{"classic_group_v6", "[2026-11-23 00:00:02,456] 127.0.0.1 query api.example.com., type 28, time 4.5ms, speed: 3.2ms, group default, result 2001:db8::1, 2001:db8::2", "api.example.com", "AAAA", 4.5, false, true},
		{"blocked_soa", "[2026-11-23 00:00:03,000] 127.0.0.1 query ads.example.com, type 1, time 0ms, speed: 0.0ms, result SOA", "ads.example.com", "A", 0, true, true},
		{"blocked_nxdomain", "[2026-11-23 00:00:04,000] 127.0.0.1 query track.example.com, type 1, time 1ms, group default, result NXDOMAIN", "track.example.com", "A", 1, true, true},
		{"blocked_zero_v4", "[2026-11-23 00:00:05,000] 127.0.0.1 query zero.example.com, type 1, time 0ms, result 0.0.0.0", "zero.example.com", "A", 0, true, true},
		{"blocked_zero_v6", "[2026-11-23 00:00:06,000] 127.0.0.1 query v6block.example.com, type 28, time 0ms, result ::", "v6block.example.com", "AAAA", 0, true, true},
		{"blocked_empty", "[2026-11-23 00:00:07,000] 127.0.0.1 query empty.example.com, type 65, time 2ms, result ", "empty.example.com", "HTTPS", 2, true, true},
		{"colon_variant", "[2026-11-23 00:00:08,261][ INFO][ dns_server.c:2390] result: cdn.example.com, client: 127.0.0.1, qtype: 1, id: 4708, group: default, time: 7ms", "cdn.example.com", "A", 7, false, true},
		{"r48_a_soa_blocked", "[2026-11-22 17:51:58,602] 127.0.0.1 query ads.example.com, type 1, time 0ms, speed: -0.1ms, group default, result soa", "ads.example.com", "A", 0, true, true},
		{"r48_aaaa_soa_allowed", "[2026-11-22 17:50:51,123] 127.0.0.1 query www.example.com, type 28, time 0ms, speed: -0.1ms, group default, result soa", "www.example.com", "AAAA", 0, false, true},
		{"r48_aaaa_v4only_soa", "[2026-11-22 17:51:58,579] 127.0.0.1 query v4only.example.com, type 28, time 405ms, speed: -0.1ms, group default, result soa", "v4only.example.com", "AAAA", 405, false, true},
		{"r48_rewrite_aaaa_soa", "[2026-11-22 17:51:58,794] 127.0.0.1 query nas.example.com, type 28, time 0ms, speed: -0.1ms, group default, result soa", "nas.example.com", "AAAA", 0, false, true},
		{"r48_upstream_nodata", "[2026-11-22 17:51:58,790] 127.0.0.1 query ok.ads.example.com, type 1, time 187ms, speed: -0.1ms, group default, result soa", "ok.ads.example.com", "A", 187, false, true},
		{"r48_upstream_nxdomain", "[2026-11-22 17:51:59,024] 127.0.0.1 query missing.example.com, type 1, time 229ms, speed: -0.1ms, group default, result ", "missing.example.com", "A", 229, false, true},
		{"r48_servfail_timeout", "[2026-11-22 17:50:53,829] 127.0.0.1 query timeout.example.com, type 1, time 2707ms, speed: -0.1ms, group default, result ", "timeout.example.com", "A", 2707, false, true},
		{"r48_allowed_v4", "[2026-11-22 17:51:58,600] 127.0.0.1 query ok.example.com, type 1, time 429ms, speed: 19.8ms, group default, result 192.0.2.10", "ok.example.com", "A", 429, false, true},
		{"r48_allowed_rewrite", "[2026-11-22 17:51:58,793] 127.0.0.1 query nas.example.com, type 1, time 0ms, speed: -0.1ms, group default, result 192.168.1.50", "nas.example.com", "A", 0, false, true},
		{"r48_multi_v6", "[2026-11-22 17:51:59,334] 127.0.0.1 query dual.example.com, type 28, time 184ms, speed: -0.1ms, group default, result 2001:db8::1, 2001:db8::2", "dual.example.com", "AAAA", 184, false, true},
		{"malformed", "not a valid smartdns audit line", "", "", 0, false, false}, {"blank", "   ", "", "", 0, false, false},
	} {
		e, ok := smartdns.ParseAuditLine(tc.line)
		if ok != tc.ok || (ok && (e.Timestamp.IsZero() || e.Domain != tc.dom || e.QueryType != tc.qt || e.LatencyMs != tc.lat || e.Blocked != tc.blk)) {
			t.Fatalf("%s: ParseAuditLine=(%+v, %v)", tc.name, e, ok)
		}
	}

	logPath := filepath.Join(t.TempDir(), "singctl-smartdns-audit.log")
	tailer := smartdns.NewAuditLogTailer(logPath)
	if es, err := tailer.ReadNew(); err != nil || len(es) != 0 {
		t.Fatalf("missing ReadNew = (%v, %v)", es, err)
	}
	testkit.WriteFile0600(t, logPath, []byte(
		"[2026-11-23 00:00:01,100] 127.0.0.1 query a.example.com, type 1, time 5ms, result 192.0.2.1\n"+
			"[2026-11-23 00:00:02,200] 127.0.0.1 query ad.example.com, type 1, time 0ms, result SOA\n"+
			"[2026-11-23 00:00:03,300] 127.0.0.1 query half.example.com, "))
	if es, err := tailer.ReadNew(); err != nil || len(es) != 2 || tailer.Offset() == 0 || es[0].Domain != "a.example.com" || es[1].Domain != "ad.example.com" || !es[1].Blocked {
		t.Fatalf("first ReadNew = (%+v, %v)", es, err)
	}
	if es, err := tailer.ReadNew(); err != nil || len(es) != 0 {
		t.Fatalf("idle ReadNew = (%v, %v)", es, err)
	}
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0600)
	testkit.AssertNoErr(t, err)
	_, _ = f.WriteString("type 28, time 8ms, result 2001:db8::1\n")
	_ = f.Close()
	if es, err := tailer.ReadNew(); err != nil || len(es) != 1 || es[0].Domain != "half.example.com" || es[0].QueryType != "AAAA" {
		t.Fatalf("partial ReadNew = (%+v, %v)", es, err)
	}
	testkit.AssertNoErr(t, os.Rename(logPath, logPath+".1"))
	testkit.WriteFile0600(t, logPath, []byte(
		"[2026-11-23 00:01:00,000] 127.0.0.1 query rot1.example.com, type 1, time 3ms, result 192.0.2.2\n"+
			"[2026-11-23 00:01:01,000] 127.0.0.1 query rot2.example.com, type 1, time 4ms, result 192.0.2.3\n"+
			"[2026-11-23 00:01:02,000] 127.0.0.1 query rot3.example.com, type 1, time 5ms, result 192.0.2.4\n"+
			"[2026-11-23 00:01:03,000] 127.0.0.1 query rot4.example.com, type 1, time 6ms, result 192.0.2.5\n"))
	if es, err := tailer.ReadNew(); err != nil || len(es) != 4 || es[0].Domain != "rot1.example.com" {
		t.Fatalf("rotation ReadNew = (%+v, %v)", es, err)
	}
	testkit.WriteFile0600(t, logPath, []byte("[2026-11-23 00:02:00,000] 127.0.0.1 query trunc.example.com, type 1, time 2ms, result 192.0.2.9\n"))
	if es, err := tailer.ReadNew(); err != nil || len(es) != 1 || es[0].Domain != "trunc.example.com" {
		t.Fatalf("truncation ReadNew = (%+v, %v)", es, err)
	}
	tailer.Reset()
	if es, err := tailer.ReadNew(); err != nil || tailer.Offset() == 0 || len(es) != 1 {
		t.Fatalf("reset ReadNew = (%+v, %v)", es, err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { for range 10 { _, _ = tailer.ReadNew() } })
	}
	wg.Wait()
}

func TestInstaller_AssetsVersionCacheAndStreamingInstall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		goos, goarch, want string
		wantErr            bool
	}{
		{"linux", "arm64", "smartdns-aarch64", false}, {"linux", "amd64", "smartdns-x86_64", false},
		{"linux", "arm", "smartdns-arm", false}, {"linux", "386", "smartdns-x86", false},
		{"linux", "mips", "smartdns-mips", false}, {"linux", "mipsle", "smartdns-mipsel", false},
		{"linux", "riscv64", "", true}, {"linux", "", "", true}, {"darwin", "arm64", "", true},
		{"darwin", "amd64", "", true}, {"windows", "amd64", "", true}, {"", "arm64", "", true},
	} {
		if got, err := smartdns.SelectAssetName(tc.goos, tc.goarch); (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Fatalf("SelectAssetName(%q,%q) = (%q, %v)", tc.goos, tc.goarch, got, err)
		}
	}
	for _, tc := range [][2]string{{"", ""}, {"   \n\t ", ""}, {"smartdns 1.2026.01.01-1200\n", "smartdns 1.2026.01.01-1200"}, {"\n  smartdns Release48.5  \nextra line\n", "smartdns Release48.5"}} {
		if got := smartdns.ParseVersionOutput(tc[0]); got != tc[1] {
			t.Fatalf("ParseVersionOutput(%q) = %q", tc[0], got)
		}
	}

	dir := t.TempDir()
	binPath, cntFile := filepath.Join(dir, "smartdns"), filepath.Join(dir, "invocations.txt")
	writeFakeBin := func(ver string) { _ = os.WriteFile(binPath, []byte(fmt.Sprintf("#!/bin/sh\necho x >> %q\necho %q\n", cntFile, ver)), 0755) }
	if smartdns.CachedBinaryVersion(binPath) != "" || smartdns.CachedBinaryVersion(dir) != "" {
		t.Fatal("expected empty version")
	}
	writeFakeBin("smartdns Release48.5")
	if smartdns.CachedBinaryVersion(binPath) != "smartdns Release48.5" {
		t.Fatal("CachedBinaryVersion mismatch")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { if got := smartdns.CachedBinaryVersion(binPath); got != "smartdns Release48.5" { t.Errorf("got %q", got) } })
	}
	wg.Wait()
	if rawCnt, _ := os.ReadFile(cntFile); len(strings.Split(strings.TrimSpace(string(rawCnt)), "\n")) != 1 {
		t.Fatalf("expected single invocation, got %q", rawCnt)
	}
	writeFakeBin("smartdns Release49.0-extended")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(binPath, future, future)
	if got := smartdns.CachedBinaryVersion(binPath); got != "smartdns Release49.0-extended" {
		t.Fatalf("after upgrade = %q", got)
	}

	newReleaseSrv := func(payload []byte) *httptest.Server {
		sum := sha256.Sum256(payload)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/repos/pymumu/smartdns/releases/latest" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "Release48.5", "assets": []map[string]any{{"name": "smartdns-aarch64", "browser_download_url": srv.URL + "/download/smartdns-aarch64", "size": len(payload), "digest": digest}}})
				return
			}
			_, _ = w.Write(payload)
		}))
		return srv
	}
	okSrv := newReleaseSrv([]byte("#!/bin/sh\necho 'smartdns Release48.5'\n"))
	defer okSrv.Close()
	mgrOK, _, okBin, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{ReleaseAPIBase: okSrv.URL, HTTPClient: okSrv.Client(), ReadMemInfo: memFn(512, 205), ReadDiskSpace: diskFn(20)})
	st, err := mgrOK.Install(t.Context(), smartdns.InstallOptions{})
	if err != nil || !st.Installed || !st.Running || !st.DNSHealthy || !st.Supported || !st.HardwareEligible || st.Version != "smartdns Release48.5" {
		t.Fatalf("Install = (%+v, %v)", st, err)
	}
	if _, err := os.Stat(okBin + ".tmp"); !os.IsNotExist(err) {
		t.Fatal(".tmp not cleaned")
	}
	if info, err := os.Stat(okBin); err != nil || info.Mode().Perm()&0111 == 0 {
		t.Fatalf("binary not executable: %v %v", info, err)
	}

	badSrv := newReleaseSrv([]byte("#!/bin/sh\necho 'missing shared lib' >&2\nexit 127\n"))
	defer badSrv.Close()
	mgrBad, _, badBin, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{ReleaseAPIBase: badSrv.URL, HTTPClient: badSrv.Client(), ReadMemInfo: memFn(512, 205), ReadDiskSpace: diskFn(20)})
	if _, err := mgrBad.Install(t.Context(), smartdns.InstallOptions{}); err == nil {
		t.Fatal("expected Install failure")
	}
	for _, p := range []string{badBin + ".tmp", badBin} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s should not exist", p)
		}
	}
}

func TestManager_HardwareGuardsServiceLifecycleAndFilterCache(t *testing.T) {
	t.Parallel()
	for _, mem := range [][2]uint64{{96, 48}, {111, 64}, {224, 31}, {512, 31}} {
		mgr, _, _, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{ReadMemInfo: memFn(mem[0], mem[1]), ReadDiskSpace: diskFn(20)})
		if low, disk := mgr.HardwareGuardWarning(); low == "" || disk != "" || !strings.Contains(low, "ForceLowMemory") || strings.Contains(low, "singbox 引擎") {
			t.Fatalf("mem=%v: warn=(%q, %q)", mem, low, disk)
		}
		if _, err := mgr.Install(t.Context(), smartdns.InstallOptions{}); err == nil || mgr.Status().HardwareEligible {
			t.Fatalf("mem=%v: expected blocked", mem)
		}
	}
	for _, tc := range []struct {
		name              string
		totMB, avMB, disk uint64
		force             bool
	}{
		{"ax3000t", 224, 72, 25 * sdMiB, false}, {"n60pro", 479, 205, 19*sdMiB + 800*1024, false},
		{"exact_min", 112, 32, 10 * sdMiB, false}, {"force_110m", 110, 24, 12 * sdMiB, true},
	} {
		mgr, _, _, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{
			ReadMemInfo: memFn(tc.totMB, tc.avMB), ReadDiskSpace: func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: tc.disk}, nil },
			DownloadFunc: func(_ context.Context, _, tmp string) error { return os.WriteFile(tmp, []byte("fake"), 0755) }, ExecVerifyFunc: func(context.Context, string) (string, error) { return "smartdns Release48.5", nil },
		})
		if !tc.force {
			if low, disk := mgr.HardwareGuardWarning(); low != "" || disk != "" {
				t.Fatalf("%s should be eligible: (%q, %q)", tc.name, low, disk)
			}
		}
		testkit.AssertNoErr(t, func() error { _, err := mgr.Install(t.Context(), smartdns.InstallOptions{ForceLowMemory: tc.force}); return err }())
	}
	mgrDisk, _, binDisk, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{ReadMemInfo: memFn(512, 200), ReadDiskSpace: diskFn(8)})
	if _, dw := mgrDisk.HardwareGuardWarning(); dw == "" {
		t.Fatal("expected 8 MB fresh disk warning")
	}
	if _, err := mgrDisk.Install(t.Context(), smartdns.InstallOptions{}); err == nil {
		t.Fatal("expected 8 MB fresh blocked")
	}
	_ = os.MkdirAll(filepath.Dir(binDisk), 0755)
	_ = os.WriteFile(binDisk, []byte("existing"), 0755)
	if _, dw := mgrDisk.HardwareGuardWarning(); dw != "" {
		t.Fatalf("upgrade 8 MB should pass: %q", dw)
	}
	mgrLowDisk, _, _, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{BinaryPath: binDisk, ReadMemInfo: memFn(512, 200), ReadDiskSpace: diskFn(5)})
	if _, dw := mgrLowDisk.HardwareGuardWarning(); dw == "" {
		t.Fatal("expected 5 MB upgrade warning")
	}
	mgrDarwin := smartdns.NewManager(smartdns.ManagerOptions{BinaryPath: filepath.Join(t.TempDir(), "smartdns"), ConfigDir: t.TempDir(), GOOS: "darwin", GOARCH: "arm64"})
	if mgrDarwin.Status().Supported {
		t.Fatal("expected Supported=false on darwin")
	}
	if _, err := mgrDarwin.Install(t.Context(), smartdns.InstallOptions{}); err == nil {
		t.Fatal("expected Install rejected on darwin")
	}

	unit := smartdns.BuildSystemdUnit("/usr/bin/smartdns", "/etc/singctl/smartdns.conf", "/tmp/singctl-smartdns.pid")
	for _, kw := range []string{"Type=simple", "ExecStart=/usr/bin/smartdns -f -c /etc/singctl/smartdns.conf -p /tmp/singctl-smartdns.pid", "Restart=on-failure", "MemoryMax=64M"} {
		if !strings.Contains(unit, kw) {
			t.Fatalf("systemd missing %q", kw)
		}
	}
	procd := smartdns.BuildOpenWrtInitScript("/usr/bin/smartdns", "/etc/singctl/smartdns.conf", "/tmp/singctl-smartdns.pid")
	for _, kw := range []string{"#!/bin/sh /etc/rc.common", "USE_PROCD=1", `procd_open_instance "singctl-smartdns"`, `procd_set_param command "$PROG" -f -c "$CONF" -p "$PIDFILE"`, "procd_set_param respawn", `procd_set_param env "TZ=$TZ_VAL"`, smartdns.DefaultFilterCacheDir} {
		if !strings.Contains(procd, kw) {
			t.Fatalf("procd missing %q", kw)
		}
	}
	sp := filepath.Join(t.TempDir(), "singctl-smartdns")
	_ = os.WriteFile(sp, []byte(procd), 0700)
	if out, err := exec.CommandContext(t.Context(), "/bin/sh", "-n", sp).CombinedOutput(); err != nil {
		t.Fatalf("sh -n failed: %v\n%s", err, out)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	testkit.AssertNoErr(t, err)
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n >= 12 {
				r := slices.Clone(buf[:n]); r[2] |= 0x80; _, _ = pc.WriteTo(r, addr)
			}
		}
	}()
	testkit.AssertNoErr(t, smartdns.ProbeDNS(pc.LocalAddr().String(), 500*time.Millisecond))
	closedPC, _ := net.ListenPacket("udp", "127.0.0.1:0")
	closedAddr := closedPC.LocalAddr().String()
	_ = closedPC.Close()
	if smartdns.ProbeDNS(closedAddr, 150*time.Millisecond) == nil {
		t.Fatal("expected ProbeDNS failure")
	}

	var probeOK atomic.Bool
	probeOK.Store(true)
	mgrLife, rootLife, binLife, svcLife := newSmartDNSFixture(t, smartdns.ManagerOptions{
		GOARCH: "amd64", ReadMemInfo: memFn(512, 256), ReadDiskSpace: diskFn(50),
		DownloadFunc:   func(_ context.Context, asset, tmp string) error { if asset != "smartdns-x86_64" { return errors.New("wrong asset") }; return os.WriteFile(tmp, []byte("binary"), 0755) },
		ExecVerifyFunc: func(context.Context, string) (string, error) { return "smartdns Release48.5", nil },
		ProbeDNSFunc:   func(string, time.Duration) error { if probeOK.Load() { return nil }; return errors.New("conn refused") },
	})
	cfgDirLife := filepath.Join(rootLife, "etc")
	sentinel := filepath.Join(cfgDirLife, "singctl.yaml")
	testkit.WriteFile0600(t, sentinel, []byte("keep-me: true\n"))
	if p, err := mgrLife.EffectiveConfigPreview(); err != nil || !strings.Contains(p, "bind 127.0.0.1:5353") {
		t.Fatalf("pre-install preview = (%q, %v)", p, err)
	}
	st, err := mgrLife.Install(t.Context(), smartdns.InstallOptions{Config: smartdns.ConfigInput{DNSPort: 5353, Whitelist: []string{"safe.example.com"}, Rewrites: []smartdns.RewriteEntry{{Domain: "nas.example.com", Answer: "192.0.2.10"}}}})
	if err != nil || !st.Installed || !st.Running || !st.DNSHealthy {
		t.Fatalf("Install = (%+v, %v)", st, err)
	}
	testkit.AssertNoErr(t, mgrLife.Reload())
	testkit.AssertNoErr(t, mgrLife.ClearCache())
	testkit.AssertNoErr(t, mgrLife.Restart())
	testkit.AssertNoErr(t, mgrLife.Stop())
	testkit.AssertNoErr(t, mgrLife.Start())
	testkit.AssertNoErr(t, mgrLife.ApplyConfig(t.Context(), smartdns.ConfigInput{
		DNSPort: 5353, UpstreamMode: "parallel", BlockAAAA: true, Whitelist: []string{"safe.example.com"},
		Rewrites: []smartdns.RewriteEntry{{Domain: "nas.example.com", Answer: "192.0.2.20"}}, AuditBlockedDomains: []string{"bad.example.com"},
	}))
	prev, err := mgrLife.EffectiveConfigPreview()
	testkit.AssertNoErr(t, err)
	for _, kw := range []string{"force-AAAA-SOA yes", "nas.example.com", "bad.example.com", "safe.example.com"} {
		if !strings.Contains(prev, kw) {
			t.Fatalf("preview missing %q", kw)
		}
	}
	probeOK.Store(false)
	testkit.AssertNoErr(t, mgrLife.EnsureHealthy())
	for _, call := range []string{"enable singctl-smartdns", "start singctl-smartdns", "reload singctl-smartdns", "restart singctl-smartdns", "stop singctl-smartdns"} {
		if !slices.Contains(svcLife.Calls(), call) {
			t.Fatalf("missing call %q", call)
		}
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() { _ = mgrLife.Status() })
	}
	wg.Wait()
	testkit.AssertNoErr(t, mgrLife.Uninstall(t.Context()))
	if !slices.Contains(svcLife.Calls(), "remove-unit singctl-smartdns") {
		t.Fatal("missing remove-unit")
	}
	for _, gone := range []string{binLife, filepath.Join(cfgDirLife, "smartdns.conf"), filepath.Join(cfgDirLife, "smartdns-rules.d")} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s still exists", gone)
		}
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("Uninstall deleted sentinel: %v", err)
	}
	if err := mgrLife.Start(); err == nil {
		t.Fatal("expected Start error when binary missing")
	}
	if err := mgrLife.ClearCache(); err == nil {
		t.Fatal("expected ClearCache error when binary missing")
	}

	rDir, customCache := filepath.Join(t.TempDir(), "rules.d"), filepath.Join(t.TempDir(), "custom-tmp-filters")
	for _, tc := range []struct {
		name string
		opts smartdns.ManagerOptions
		want string
	}{
		{"explicit", smartdns.ManagerOptions{RulesDir: rDir, FilterCacheDir: customCache, IsOpenWrt: func() bool { return false }, IsLowFlashHost: func() bool { return false }, ReadMemInfo: memFn(4096, 3072)}, customCache},
		{"openwrt", smartdns.ManagerOptions{RulesDir: rDir, IsOpenWrt: func() bool { return true }, IsLowFlashHost: func() bool { return false }, ReadMemInfo: memFn(2048, 1024)}, smartdns.DefaultFilterCacheDir},
		{"lowflash", smartdns.ManagerOptions{RulesDir: rDir, IsOpenWrt: func() bool { return false }, IsLowFlashHost: func() bool { return true }, ReadMemInfo: memFn(2048, 1024)}, smartdns.DefaultFilterCacheDir},
		{"lowmem", smartdns.ManagerOptions{RulesDir: rDir, IsOpenWrt: func() bool { return false }, IsLowFlashHost: func() bool { return false }, ReadMemInfo: memFn(479, 205)}, smartdns.DefaultFilterCacheDir},
		{"cfg_lowmem", smartdns.ManagerOptions{RulesDir: rDir, IsOpenWrt: func() bool { return false }, IsLowFlashHost: func() bool { return false }, ReadMemInfo: memFn(4096, 3072), Config: smartdns.ConfigInput{IsLowMemory: true}}, smartdns.DefaultFilterCacheDir},
		{"big_host", smartdns.ManagerOptions{RulesDir: rDir, IsOpenWrt: func() bool { return false }, IsLowFlashHost: func() bool { return false }, ReadMemInfo: memFn(4096, 3072)}, rDir},
	} {
		if got := smartdns.NewManager(tc.opts).FilterCacheDir(); got != tc.want {
			t.Fatalf("%s: FilterCacheDir=%q", tc.name, got)
		}
	}

	tmpR := t.TempDir()
	rSub, fSub := filepath.Join(tmpR, "etc", "smartdns-rules.d"), filepath.Join(tmpR, "tmp", "filters")
	testkit.WriteFile0600(t, filepath.Join(fSub, "adblock.conf"), nil)
	testkit.WriteFile0600(t, filepath.Join(fSub, "filter-empty.conf"), []byte("# comment\n\n"))
	cfgMissing, err := smartdns.BuildConfigWithOptions(smartdns.ConfigInput{EnabledFilters: []string{"https://example.com/anti-ad.conf"}},
		smartdns.BuildConfigOptions{RulesDir: rSub, FilterCacheDir: fSub, AuditLogPath: filepath.Join(tmpR, "a.log"), LogFilePath: filepath.Join(tmpR, "s.log"), RequireExistingFilters: true})
	testkit.AssertNoErr(t, err)
	if strings.Contains(cfgMissing, "adblock.conf") || strings.Contains(cfgMissing, "filter-empty.conf") || !strings.Contains(cfgMissing, "conf-file "+filepath.Join(rSub, "whitelist.conf")) {
		t.Fatalf("RequireExistingFilters missing:\n%s", cfgMissing)
	}
	testkit.WriteFile0600(t, filepath.Join(fSub, "adblock.conf"), []byte("address /ad.example.com/#\n"))
	testkit.WriteFile0600(t, filepath.Join(fSub, "filter-extra.conf"), []byte("address /track.example.com/#\n"))
	cfgReady, err := smartdns.BuildConfigWithOptions(smartdns.ConfigInput{EnabledFilters: []string{"https://example.com/anti-ad.conf"}},
		smartdns.BuildConfigOptions{RulesDir: rSub, FilterCacheDir: fSub, AuditLogPath: filepath.Join(tmpR, "a.log"), LogFilePath: filepath.Join(tmpR, "s.log"), RequireExistingFilters: true})
	testkit.AssertNoErr(t, err)
	if !strings.Contains(cfgReady, "conf-file "+filepath.Join(fSub, "adblock.conf")) || !strings.Contains(cfgReady, "conf-file "+filepath.Join(fSub, "filter-extra.conf")) {
		t.Fatalf("missing populated filters:\n%s", cfgReady)
	}
	if _, err := smartdns.BuildConfigWithOptions(smartdns.ConfigInput{}, smartdns.BuildConfigOptions{RulesDir: rSub, FilterCacheDir: "/tmp/evil\nbind 0.0.0.0:53"}); err == nil {
		t.Fatal("expected FilterCacheDir injection rejected")
	}
	testkit.WriteFile0600(t, filepath.Join(rSub, "whitelist.conf"), []byte("domain-rules /ok.example.com/ -address -\n"))
	testkit.WriteFile0600(t, filepath.Join(rSub, "rewrites.conf"), []byte("address /nas.example.com/192.0.2.10\n"))
	testkit.WriteFile0600(t, filepath.Join(rSub, "audit_block.conf"), []byte("address /bad.example.com/#\n"))
	legA, legF := strings.Repeat("address /ad.example.com/#\n", 100), strings.Repeat("address /trk.example.com/#\n", 50)
	testkit.WriteFile0600(t, filepath.Join(rSub, "adblock.conf"), []byte(legA))
	testkit.WriteFile0600(t, filepath.Join(rSub, "filter-anti-ad.conf"), []byte(legF))
	if rem, freed := smartdns.CleanupLegacyFlashFilters(rSub); rem != 2 || freed != int64(len(legA)+len(legF)) {
		t.Fatalf("CleanupLegacyFlashFilters = (%d, %d)", rem, freed)
	}
	if r2, f2 := smartdns.CleanupLegacyFlashFilters(rSub); r2 != 0 || f2 != 0 {
		t.Fatalf("second cleanup = (%d, %d)", r2, f2)
	}
	for _, keep := range []string{"whitelist.conf", "rewrites.conf", "audit_block.conf"} {
		if _, err := os.Stat(filepath.Join(rSub, keep)); err != nil {
			t.Fatalf("user rule %s deleted", keep)
		}
	}

	gate := make(chan struct{})
	fSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow-filter.conf" {
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte("address /ad1.example.com/#\naddress /ad2.example.com/#\n"))
	}))
	defer fSrv.Close()

	_, rootFC, binFC, _ := newSmartDNSFixture(t, smartdns.ManagerOptions{})
	_ = os.MkdirAll(filepath.Dir(binFC), 0755)
	_ = os.WriteFile(binFC, []byte("#!/bin/sh\necho 'smartdns Release48.5'\n"), 0755)
	cfgDirFC := filepath.Join(rootFC, "etc")
	rulesFC, cacheFC := filepath.Join(cfgDirFC, "smartdns-rules.d"), filepath.Join(rootFC, "tmp-filters")
	mgrFC := smartdns.NewManager(smartdns.ManagerOptions{
		BinaryPath: binFC, ConfigDir: cfgDirFC, RulesDir: rulesFC, FilterCacheDir: cacheFC,
		AuditLogPath: filepath.Join(rootFC, "audit.log"), LogFilePath: filepath.Join(rootFC, "smartdns.log"), PIDFilePath: filepath.Join(rootFC, "smartdns.pid"),
		GOOS: "linux", GOARCH: "arm64", ServiceMgr: servicemgr.NewMock(), HTTPClient: fSrv.Client(),
		IsOpenWrt: func() bool { return true }, IsLowFlashHost: func() bool { return true }, ReadMemInfo: memFn(479, 205),
		ReadDiskSpace: func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{TotalBytes: 83 * sdMiB, AvailBytes: 40 * sdMiB}, nil },
		ProbeDNSFunc:  func(string, time.Duration) error { return nil },
	})
	testkit.WriteFile0600(t, filepath.Join(rulesFC, "adblock.conf"), []byte("address /legacy.example.com/#\n"))
	testkit.WriteFile0600(t, filepath.Join(rulesFC, "filter-legacy.conf"), []byte("address /legacy2.example.com/#\n"))
	testkit.AssertNoErr(t, mgrFC.ApplyConfig(t.Context(), smartdns.ConfigInput{
		DNSPort: 5353, Whitelist: []string{"keep.example.com"}, Rewrites: []smartdns.RewriteEntry{{Domain: "nas.example.com", Answer: "192.0.2.10"}}, EnabledFilters: []string{fSrv.URL + "/fast-filter.conf"},
	}))
	for _, legacy := range []string{"adblock.conf", "filter-legacy.conf"} {
		if _, err := os.Stat(filepath.Join(rulesFC, legacy)); !os.IsNotExist(err) {
			t.Fatalf("legacy %s not cleaned", legacy)
		}
	}
	if prev, err := mgrFC.EffectiveConfigPreview(); err != nil || !strings.Contains(prev, "address /ad1.example.com/#") {
		t.Fatalf("preview missing tmp filter: %v", err)
	}
	_ = os.RemoveAll(cacheFC)
	svc2 := servicemgr.NewMock()
	mgrReboot := smartdns.NewManager(smartdns.ManagerOptions{
		BinaryPath: binFC, ConfigDir: cfgDirFC, RulesDir: rulesFC, FilterCacheDir: cacheFC,
		AuditLogPath: filepath.Join(rootFC, "audit.log"), LogFilePath: filepath.Join(rootFC, "smartdns.log"), PIDFilePath: filepath.Join(rootFC, "smartdns.pid"),
		GOOS: "linux", GOARCH: "arm64", ServiceMgr: svc2, HTTPClient: fSrv.Client(), IsOpenWrt: func() bool { return true }, IsLowFlashHost: func() bool { return true },
		Config:       smartdns.ConfigInput{DNSPort: 5353, Whitelist: []string{"keep.example.com"}, EnabledFilters: []string{fSrv.URL + "/slow-filter.conf"}},
		ProbeDNSFunc: func(string, time.Duration) error { return nil },
	})
	done := make(chan error, 1)
	go func() { done <- mgrReboot.Start() }()
	select {
	case err := <-done:
		testkit.AssertNoErr(t, err)
	case <-time.After(2 * time.Second):
		close(gate)
		t.Fatal("Start() blocked on filter download")
	}
	if bc, _ := os.ReadFile(filepath.Join(cfgDirFC, "smartdns.conf")); strings.Contains(string(bc), "adblock.conf") {
		t.Fatal("boot smartdns.conf referenced missing tmp adblock.conf")
	}
	close(gate)
	mgrReboot.WaitBackgroundSync()
	if hc, _ := os.ReadFile(filepath.Join(cfgDirFC, "smartdns.conf")); !strings.Contains(string(hc), "conf-file "+filepath.Join(cacheFC, "adblock.conf")) {
		t.Fatalf("healed smartdns.conf missing tmp adblock.conf:\n%s", hc)
	}
	if !slices.Contains(svc2.Calls(), "start singctl-smartdns") || !slices.Contains(svc2.Calls(), "reload singctl-smartdns") {
		t.Fatalf("expected start + reload, got %v", svc2.Calls())
	}
	var wgFC sync.WaitGroup
	for range 6 {
		wgFC.Go(func() { _ = mgrReboot.EnsureHealthy(); _ = mgrReboot.Status() })
	}
	wgFC.Wait()
	mgrReboot.WaitBackgroundSync()
}
