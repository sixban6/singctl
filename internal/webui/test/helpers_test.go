// 文件职责：提供 webui_test 包共享夹具（断言/并发/请求表驱动、sing-box JSON、tar.gz、stub tailscale/singctl/SmartDNS/SafeCommit 选项及 DNS 同步钩子）。
package webui_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/gateway"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"singctl/internal/singbox"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func chk(t *testing.T, cond bool, args ...any) {
	t.Helper()
	if !cond {
		t.Fatal(args...)
	}
}
func ok(t *testing.T, err error)            { t.Helper(); testkit.AssertNoErr(t, err) }
func readStr(t *testing.T, p string) string { t.Helper(); b, _ := os.ReadFile(p); return string(b) }
func hasAll(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		chk(t, strings.Contains(s, sub), "missing "+sub)
	}
}
func noSub(t *testing.T, s string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		chk(t, !strings.Contains(s, b), "unexpected "+b)
	}
}
func loadCfg(t *testing.T, p string) *config.Config {
	t.Helper()
	c, err := config.Load(p)
	ok(t, err)
	return c
}
func raceN(n int, fn func(int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { fn(i) })
	}
	wg.Wait()
}
func newUI(t *testing.T, muts ...func(*webui.Options)) *webui.Server {
	t.Helper()
	s, _ := testkit.NewTestWebUI(t, muts...)
	return s
}
func mustCode(t *testing.T, s *webui.Server, m, p string, body any, code int, tok ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := testkit.DoWebUIReq(t, s, m, p, body, tok...)
	testkit.AssertStatus(t, r, code)
	return r
}
func mustResp(t *testing.T, s *webui.Server, m, p string, body any, code int, subs ...string) *httptest.ResponseRecorder {
	t.Helper()
	return testkit.CheckResp(t, testkit.DoWebUIReq(t, s, m, p, body), code, subs...)
}
func doJSON[T any](t *testing.T, s *webui.Server, m, p string, body any, tok ...string) T {
	t.Helper()
	return testkit.DecodeJSON[T](t, mustCode(t, s, m, p, body, http.StatusOK, tok...))
}
func doMap(t *testing.T, s *webui.Server, m, p string, body any, tok ...string) map[string]any {
	t.Helper()
	return doJSON[map[string]any](t, s, m, p, body, tok...)
}
func decBodyMap(r *http.Request) map[string]any {
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	return m
}
func doReqUA(t *testing.T, s *webui.Server, m, p string, body any, addr, tok string) *httptest.ResponseRecorder {
	t.Helper()
	return testkit.DoJSONReq(t, s.Mux, m, p, body, "RemoteAddr", addr, "Authorization", "Bearer "+tok, "User-Agent", "Mozilla/5.0")
}
func encJSON(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
func writeFiles0600(t *testing.T, m map[string][]byte) {
	t.Helper()
	for p, b := range m {
		testkit.WriteFile0600(t, p, b)
	}
}
func mkGZ(t *testing.T, p []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	_, _ = gw.Write(p)
	_ = gw.Close()
	return b.Bytes()
}
func gunzipBytes(t *testing.T, gz []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	ok(t, err)
	defer gr.Close()
	out, e := io.ReadAll(gr)
	ok(t, e)
	return out
}

type rc struct {
	m, p string
	b    any
	c    int
	subs []string
}

func runReqs(t *testing.T, s *webui.Server, tok string, cases []rc) {
	t.Helper()
	var tk []string
	if tok != "" {
		tk = []string{tok}
	}
	for _, x := range cases {
		rec := mustCode(t, s, x.m, x.p, x.b, x.c, tk...)
		if len(x.subs) > 0 {
			testkit.CheckResp(t, rec, x.c, x.subs...)
		}
	}
}
func memFixed(tot, av uint64) func() sysinfo.MemInfo {
	return func() sysinfo.MemInfo { return sysinfo.MemInfo{TotalBytes: tot, AvailableBytes: av} }
}
func diskFixed(av uint64) func(string) (sysinfo.DiskSpace, error) {
	return func(string) (sysinfo.DiskSpace, error) { return sysinfo.DiskSpace{AvailBytes: av}, nil }
}
func gwTopo(lan, cidr, gw, iface string) func() gateway.TopologyInfo {
	return func() gateway.TopologyInfo {
		return gateway.TopologyInfo{LANIP: lan, LANCIDR: cidr, LANIface: iface, CurrentGatewayIP: gw, SuggestedMainRouterIP: gw}
	}
}

type tarSpec struct {
	name, linkname string
	body           []byte
	typeflag       byte
}

func buildTestTarGz(t *testing.T, items []tarSpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: it.name, Mode: 0600, Typeflag: tf, Linkname: it.linkname}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(it.body))
		}
		ok(t, tw.WriteHeader(hdr))
		if tf == tar.TypeReg {
			_, err := tw.Write(it.body)
			ok(t, err)
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func buildValidTestSingBoxJSON(t *testing.T, cacheDir string) string {
	t.Helper()
	tags := []string{"geosite-ad1", "geosite-chat", "geosite-youtube", "geosite-netflix", "geoip-netflix", "geosite-disney", "geosite-hbo", "geosite-primevideo", "geosite-tiktok", "geosite-spotify", "geosite-porn", "geosite-steam", "geosite-epic", "geosite-playstation", "geosite-xbox", "geosite-hok", "geosite-google", "geoip-google", "geosite-telegram", "geoip-telegram", "geosite-x", "geosite-github", "geosite-sourcehut", "geosite-paypal", "geosite-cryptocurrency", "geosite-apple", "geoip-apple", "geosite-microsoft", "geosite-onedrive", "geosite-cn", "geosite-geolocation-!cn", "geoip-cn"}
	rs := make([]map[string]any, len(tags))
	for i, tag := range tags {
		rs[i] = map[string]any{"tag": tag, "type": "remote", "format": "binary", "url": "https://example.com/rules/" + tag + ".srs"}
	}
	rsRaw, _ := json.Marshal(rs)
	cacheJSON, _ := json.Marshal(filepath.Join(cacheDir, "cache.db"))
	return `{"log":{"disabled":false,"level":"warn"},"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"},{"tag":"dns_proxy","type":"udp","server":"8.8.8.8","detour":"#VPS"}],"rules":[{"clash_mode":"Direct","server":"dns_local"},{"clash_mode":"Global","server":"dns_proxy"},{"client_subnet":"203.0.113.0/24","rule_set":"geosite-hok","server":"dns_proxy"},{"rule_set":"geosite-cn","server":"dns_local"},{"rule_set":"geosite-geolocation-!cn","server":"dns_proxy"}],"final":"dns_proxy"},"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":7890}],"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["#VPS","#Auto","#Nodes","#DC"],"default":"#VPS"},{"type":"selector","tag":"AI","outbounds":["#VPS","Proxy"],"default":"#VPS"},{"type":"selector","tag":"#VPS","outbounds":["node-us"]},{"type":"urltest","tag":"#Auto","outbounds":["node-us"]},{"type":"selector","tag":"#Nodes","outbounds":["node-us"]},{"type":"direct","tag":"#DC"},{"type":"socks","tag":"node-us","server":"198.51.100.10","server_port":1080}],"route":{"default_domain_resolver":"dns_local","rule_set":` + string(rsRaw) + `,"final":"Proxy","rules":[{"action":"sniff"},{"action":"reject","rule_set":["geosite-ad1"]},{"action":"route","rule_set":"geosite-hok","outbound":"#Auto"},{"action":"route","rule_set":"geosite-chat","outbound":"AI"},{"action":"route","rule_set":["geosite-netflix","geosite-youtube","geosite-steam"],"outbound":"Proxy"},{"action":"route","rule_set":["geosite-apple","geosite-cn"],"outbound":"#DC"},{"action":"route","rule_set":"geosite-geolocation-!cn","outbound":"Proxy"},{"action":"route","rule_set":["geoip-cn"],"outbound":"#DC"}]},"experimental":{"cache_file":{"enabled":true,"path":` + string(cacheJSON) + `}}}`
}

func buildValidTestSingBoxWithAdGuardAndAd2(t *testing.T, cacheDir string, useLocalAdGuard, includeAd2 bool) string {
	t.Helper()
	var doc map[string]any
	_ = json.Unmarshal([]byte(buildValidTestSingBoxJSON(t, cacheDir)), &doc)
	doc["outbounds"] = append(doc["outbounds"].([]any), map[string]any{"type": "socks", "tag": "香港-01", "server": "198.51.100.41", "server_port": 1080})
	dnsObj := doc["dns"].(map[string]any)
	if useLocalAdGuard {
		dnsObj["servers"].([]any)[0] = map[string]any{"tag": "dns_local", "type": "udp", "server": "127.0.0.1", "server_port": 5353}
	}
	if includeAd2 {
		dnsObj["rules"] = append([]any{map[string]any{"rule_set": []string{"geosite-ad1", "geosite-ad2"}, "action": "reject"}, map[string]any{"rule_set": "geosite-ad2", "action": "reject"}}, dnsObj["rules"].([]any)...)
		routeObj := doc["route"].(map[string]any)
		routeObj["rule_set"] = append(routeObj["rule_set"].([]any), map[string]any{"tag": "geosite-ad2", "type": "remote", "format": "binary", "url": "https://example.com/rules/geosite-ad2.srs"})
		routeObj["rules"] = append(routeObj["rules"].([]any), map[string]any{"action": "reject", "rule_set": []string{"geosite-ad1", "geosite-ad2"}}, map[string]any{"action": "reject", "rule_set": "geosite-ad2"})
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func withMockSmartDNS(dir string, installBin bool, mgr servicemgr.Manager) func(*webui.Options) {
	return func(o *webui.Options) {
		sb := filepath.Join(dir, "smartdns")
		if installBin {
			_ = os.WriteFile(sb, []byte("#!/bin/sh\necho 'smartdns 1.2025.46'\n"), 0755)
		}
		if mgr == nil {
			mgr = servicemgr.NewMock()
		}
		o.AdGuardBinPath, o.AdGuardConfigPath, o.SmartDNSBinPath, o.SmartDNSConfigPath = filepath.Join(dir, "missing-agh"), filepath.Join(dir, "missing-agh.yaml"), sb, filepath.Join(dir, "smartdns.conf")
		o.SmartDNSRulesDir, o.SmartDNSAuditLogPath, o.LocalDNSServiceMgr, o.LocalDNSProbeDNSForTest = filepath.Join(dir, "smartdns-rules.d"), filepath.Join(dir, "smartdns-audit.log"), mgr, func(string, time.Duration) error { return nil }
	}
}
func syncDNSLocalStub(_ context.Context, p, _ string, useExt bool, port int) (bool, error) {
	raw, _ := os.ReadFile(p)
	out, ch, err := singbox.PatchDNSLocalJSON(string(raw), useExt, port)
	if err == nil && ch {
		_ = os.WriteFile(p, []byte(out), 0600)
	}
	return ch, err
}
func withMockSafeCommit(dir string, rbOps *safecommit.RollbackOps) func(*webui.Options) {
	return func(o *webui.Options) {
		if rbOps == nil {
			rbOps = &safecommit.RollbackOps{}
		}
		o.SafeCommitStateDir, o.SafeCommitProcRoot, o.SafeCommitRollbackOps = filepath.Join(dir, "sc-state"), filepath.Join(dir, "sc-proc"), rbOps
		o.SafeCommitSpawnWatcher, o.SafeCommitKillWatcher, o.SafeCommitBaselineForTest = func(string) (int, error) { return 7001, nil }, func(int) error { return nil }, func() (bool, bool) { return true, false }
	}
}

type stubTSLocalAPI struct {
	mu          sync.Mutex
	statusFn    func(call int) (*tailscale.StatusSnapshot, error)
	netMap      *tailscale.NetMapSnapshot
	statusCalls int
}

func (s *stubTSLocalAPI) Status(context.Context) (*tailscale.StatusSnapshot, error) {
	s.mu.Lock()
	s.statusCalls++
	c := s.statusCalls
	s.mu.Unlock()
	return s.statusFn(c)
}
func (s *stubTSLocalAPI) NetMap(context.Context) (*tailscale.NetMapSnapshot, error) {
	return s.netMap, nil
}
func (s *stubTSLocalAPI) PingDisco(_ context.Context, ip string) (*tailscale.PingResult, error) {
	return &tailscale.PingResult{IP: ip, DERPRegionCode: "sfo", LatencySeconds: 0.025}, nil
}
func newTestMeshFW4(t *testing.T, failFW4 *bool, onAddElem func()) *tailscale.FW4Manager {
	t.Helper()
	return &tailscale.FW4Manager{BaseDir: t.TempDir(), Runner: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
		if failFW4 != nil && *failFW4 && ((name == "fw4" && len(args) > 0 && args[0] == "check") || (name == "nft" && len(args) >= 2 && args[0] == "-a")) {
			return []byte("failed"), errors.New("exit 1")
		}
		if name == "nft" && len(args) >= 2 && args[0] == "add" && args[1] == "element" && onAddElem != nil {
			onAddElem()
		}
		if name == "nft" && len(args) >= 3 && args[0] == "-j" && args[1] == "list" && args[2] == "set" {
			return []byte(`{"nftables":[]}`), nil
		}
		return nil, nil
	}}
}
func newTestP2PCtrl(t *testing.T, api *stubTSLocalAPI, fw4 *tailscale.FW4Manager, now time.Time) *tailscale.P2PAssistController {
	t.Helper()
	return &tailscale.P2PAssistController{LocalAPI: api, FW4: fw4, Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil }, HostSelfIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.1")} }}
}
func newMockAuditClash(t *testing.T, authTok, connJSON string, hits *atomic.Int32, deletedIDs *[]string, deletedAll *bool, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authTok != "" && r.Header.Get("Authorization") != "Bearer "+authTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			if hits != nil {
				hits.Add(1)
			}
			_, _ = w.Write([]byte(connJSON))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			mu.Lock()
			*deletedIDs = append(*deletedIDs, strings.TrimPrefix(r.URL.Path, "/connections/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/connections" && deletedAll != nil:
			*deletedAll = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}
func writeFakeSingctlScript(t *testing.T, exitCode int, stdoutLine string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	p := filepath.Join(t.TempDir(), "fake-singctl.sh")
	_ = os.WriteFile(p, []byte("#!/bin/sh\necho '"+stdoutLine+"'\nexit "+string(rune('0'+exitCode))+"\n"), 0700)
	return p
}
func parseNDJSONEvents(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var events []map[string]any
	for sc := bufio.NewScanner(bytes.NewReader(raw)); sc.Scan(); {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			var ev map[string]any
			ok(t, json.Unmarshal([]byte(line), &ev))
			events = append(events, ev)
		}
	}
	return events
}
func createFakeProcWithTailscaled(t *testing.T, pid, initialScore string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "proc")
	writeFiles0600(t, map[string][]byte{filepath.Join(root, pid, "comm"): []byte("tailscaled\n"), filepath.Join(root, pid, "oom_score_adj"): []byte(initialScore + "\n")})
	return root
}
func installStubSingBox(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "sing-box"), []byte("#!/bin/sh\nif [ \"$1\" = \"check\" ]; then\n  for a in \"$@\"; do [ -f \"$a\" ] && grep -q 'nonexistent_proto_trigger_check_fail' \"$a\" && exit 1; done\nfi\nexit 0\n"), 0755)
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
}
