// 文件职责：合并验证客户端配置生成（去重/平台/游戏UDP/分流幂等）、规则集本地化缓存与熔断、SubHub SSRF/WAF/WARP 及 CLI 剪贴板/备份/Hy2 测速行为。
package test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"singctl/internal/adguard"
	"singctl/internal/cmd"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox"
	ruleset_snapshot "singctl/internal/singbox/ruleset_snapshot"
	"singctl/internal/singbox/sboption"
	"singctl/internal/subhub"
	"singctl/internal/testkit"
)

func genPlatform(t *testing.T, cfg *config.Config, plat string) string {
	t.Helper()
	g := singbox.NewConfigGenerator(cfg)
	g.SetCacheDir(t.TempDir())
	out, err := g.GenerateForPlatform(plat)
	ok(t, err)
	return out
}

func TestGenerator_SubsCacheGameUDPAndTrafficRouting(t *testing.T) {
	dedup, err := singbox.DeduplicateOutbounds(`{"outbounds":[{"tag":"proxy-1","type":"vless","server":"1.1.1.1"},{"tag":"proxy-1","type":"vless","server":"2.2.2.2"},{"tag":"proxy-1","type":"vless","server":"1.1.1.1"}]}`)
	chk(t, err == nil && !strings.Contains(dedup, "proxy-1_2"), "dedup")
	hasAll(t, dedup, `"proxy-1"`, `"proxy-1_1"`)
	_, err = singbox.DeduplicateOutbounds(`{"outbounds":[{"tag":"x"}]}`)
	ok(t, err)
	for _, tc := range []struct {
		in, want string
		err      bool
	}{{"", runtime.GOOS, false}, {"auto", runtime.GOOS, false}, {"darwin", "darwin", false}, {"windows", "windows", false}, {"linux", "linux", false}, {"ios", "ios", false}, {"android", "", true}, {"ios;rm -rf /", "", true}} {
		got, e := singbox.ResolvePlatform(tc.in)
		chk(t, (e != nil) == tc.err && (tc.err || got == tc.want), "ResolvePlatform(%q)", tc.in)
	}
	ts := startSubMockServer(t, encodeURISub("hysteria2://dummy-pass@los.example.com:443?sni=los.example.com#sec_los_hy2", "hysteria2://dummy-pass@hk1.example.com:443?sni=hk1.example.com#HK-01", "hysteria2://dummy-pass@hk5.example.com:443?sni=hk5.example.com#香港 001【5倍】"))
	t.Cleanup(func() { adguard.SetInstalledCheckForTest(nil) })
	adguard.SetInstalledCheckForTest(func() bool { return true })
	linOut := genPlatform(t, &config.Config{Subs: []config.Subscription{{Name: "main", URL: ts.URL}}, DNS: config.ClientDNSConfig{DNSPort: 5353}}, "linux")
	hasAll(t, linOut, `"127.0.0.1"`, `"disable_cache": true`, `"store_dns": false`)
	if sbBin, err := exec.LookPath("sing-box"); err == nil && sbBin != "" && runtime.GOOS == "linux" {
		f := filepath.Join(t.TempDir(), "c.json")
		testkit.WriteFile0600(t, f, []byte(linOut))
		ok(t, exec.CommandContext(t.Context(), sbBin, "check", "-c", f).Run())
	}
	cfg := &config.Config{Subs: []config.Subscription{{Name: "main", URL: ts.URL}}}
	for _, plat := range []string{"linux", singbox.PlatformIOS, "darwin"} {
		doc, err := sboption.ParseDocument([]byte(genPlatform(t, cfg, plat)))
		ok(t, err)
		byTag := map[string]sboption.Outbound{}
		for _, ob := range doc.Outbounds {
			byTag[ob.Tag] = ob
		}
		auto := byTag["#Auto"]
		idx := func(fn func(sboption.RouteRule) bool) int { return slices.IndexFunc(doc.Route.Rules, fn) }
		hokI := idx(func(r sboption.RouteRule) bool {
			return slices.Contains(r.RuleSet.Slice(), "geosite-hok") && r.Outbound == "#Auto"
		})
		adI := idx(func(r sboption.RouteRule) bool {
			return r.Action == "reject" && (slices.Contains(r.RuleSet.Slice(), "geosite-ad1") || slices.ContainsFunc(r.Rules, func(sub sboption.RouteRule) bool { return slices.Contains(sub.RuleSet.Slice(), "geosite-ad1") }))
		})
		cnI := idx(func(r sboption.RouteRule) bool {
			return r.Outbound == "#DC" && slices.Contains(r.RuleSet.Slice(), "geoip-cn")
		})
		tcpI := idx(func(r sboption.RouteRule) bool {
			return slices.Equal(r.Network.Slice(), []string{"tcp"}) && r.Outbound == "#Auto" && slices.Equal(r.PortRange.Slice(), []string{"1024:65535"})
		})
		udpI := idx(func(r sboption.RouteRule) bool {
			return slices.Equal(r.Network.Slice(), []string{"udp"}) && r.Outbound == "#DC" && slices.Equal(r.PortRange.Slice(), []string{"1024:65535"})
		})
		chk(t, auto.Interval == "3m" && auto.Tolerance == 80 && auto.InterruptExistConnections != nil && !*auto.InterruptExistConnections &&
			!slices.Contains(auto.Outbounds, "香港 001【5倍】") && len(byTag["#VPS"].Outbounds) > 0 && byTag["Proxy"].Outbounds[0] == "#VPS" && byTag["Proxy"].Outbounds[len(byTag["Proxy"].Outbounds)-1] == "#DC" &&
			byTag["AI"].Outbounds[0] == "#VPS" && doc.DNS.ClientSubnet == "" && hokI >= 0 && adI > hokI && cnI > adI && tcpI > cnI && udpI > tcpI, "[%s] order (%d,%d,%d,%d,%d)", plat, hokI, adI, cnI, tcpI, udpI)
	}
	tsHTML := startSubMockServer(t, "<html>Error</html>", "Content-Type", "text/html")
	tsValid := startSubMockServer(t, encodeURISub("hysteria2://dummy-pass@us1.example.com:443?sni=us1.example.com#US-Node Premium", "hysteria2://dummy-pass@192.0.2.10:443?sni=info.example.com#剩余流量 10GB"))
	hasAll(t, genPlatform(t, &config.Config{Subs: []config.Subscription{{Name: "bad_html", URL: tsHTML.URL}, {Name: "sub_valid", URL: tsValid.URL}}}, "linux"), "us1.example.com")
	fg := singbox.NewConfigGenerator(&config.Config{Subs: []config.Subscription{{Name: "bad_sub1", URL: tsHTML.URL}}})
	fg.SetCacheDir(t.TempDir())
	_, err = fg.GenerateForPlatform("linux")
	chk(t, err != nil && strings.Contains(err.Error(), "bad_sub1"), "want sub error")
	incOut := genPlatform(t, &config.Config{Subs: []config.Subscription{{Name: "main", URL: tsValid.URL, Include: "US", Exclude: "剩余", Rename: []config.RenameRule{{Match: ` Premium$`, Replace: ""}, {Match: `^US-`, Replace: "美国-"}}}}}, "darwin")
	hasAll(t, incOut, "美国-Node")
	noSub(t, incOut, "Premium", "剩余流量")
	cDir := t.TempDir()
	cg := singbox.NewConfigGenerator(&config.Config{Subs: []config.Subscription{{Name: "cached_main", URL: tsValid.URL}}})
	cg.SetCacheDir(cDir)
	_, err = cg.GenerateForPlatform("darwin")
	ok(t, err)
	ents, _ := os.ReadDir(cDir)
	testkit.AssertPerm0600(t, filepath.Join(cDir, ents[0].Name()))
	tsValid.Close()
	offOut, err := cg.GenerateForPlatform("darwin")
	chk(t, err == nil && strings.Contains(offOut, "us1.example.com"), "offline fallback")
	enT, enF := true, false
	trCfg := config.TrafficRoutingConfig{Presets: map[string]config.TrafficRuleOverride{"netflix": {Enabled: &enT, Outbound: "#Auto"}, "steam": {Enabled: &enF}}}
	trOut := genPlatform(t, &config.Config{Subs: []config.Subscription{{Name: "main", URL: startSubMockServer(t, encodeURISub("hysteria2://dummy-pass@us1.example.com:443?sni=us1.example.com#US-01")).URL}}, TrafficRouting: trCfg}, "darwin")
	trRe, trErr := singbox.ApplyTrafficRoutingToConfigJSON(trOut, trCfg, config.CustomRulesConfig{})
	chk(t, trErr == nil && strings.Contains(trOut, "geosite-netflix") && trRe == trOut, "traffic routing idempotency")
}

func TestRuleSetCache_LocalizeBreakerRevertSnapshotDemoteAndRepair(t *testing.T) {
	validSRS := func(s string) []byte { return append([]byte("SRS\x02"), []byte(s)...) }
	buildRSCfg := func(rs ...map[string]any) string {
		b, _ := json.Marshal(map[string]any{"route": map[string]any{"rule_set": rs, "final": "#VPS"}})
		return string(b)
	}
	remoteRS := func(tag, u string, fmtOpt ...string) map[string]any {
		f := append(fmtOpt, "binary")[0]
		return map[string]any{"tag": tag, "type": "remote", "format": f, "url": u, "download_detour": "direct", "http_client": map[string]any{"detour": "p"}}
	}
	parseRS := func(raw string) []map[string]any {
		var c struct {
			Route struct {
				RuleSet []map[string]any `json:"rule_set"`
			}
		}
		ok(t, json.Unmarshal([]byte(raw), &c))
		return c.Route.RuleSet
	}
	var hitA, hitB atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/a.srs":
			hitA.Add(1)
			_, _ = w.Write(validSRS(p))
		case p == "/b.srs":
			hitB.Add(1)
			_, _ = w.Write(validSRS(p))
		case strings.HasSuffix(p, ".json"):
			_, _ = w.Write([]byte(`{"version":1,"rules":[{"domain":["example.com"]}]}`))
		case strings.HasSuffix(p, "/html"):
			_, _ = w.Write([]byte("<html>404</html>"))
		case strings.HasSuffix(p, "/fail"):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write(validSRS("content:" + p))
		}
	}))
	defer srv.Close()
	opts := singbox.LocalizeOptions{CacheDir: t.TempDir(), Client: &http.Client{Timeout: 5 * time.Second}, Workers: 2}
	out, st, err := singbox.LocalizeRuleSets(buildRSCfg(remoteRS("geoip", srv.URL+"/geoip.srs"), remoteRS("src", srv.URL+"/rules.json", "source"), remoteRS("html", srv.URL+"/html", "source")), opts)
	rs := parseRS(out)
	chk(t, err == nil && st.Localized == 2 && st.Kept == 1 && rs[0]["type"] == "local" && rs[0]["download_detour"] == nil && rs[0]["http_client"] == nil && filepath.Ext(rs[1]["path"].(string)) == ".json" && rs[2]["type"] == "remote", "localize=%+v %v", st, err)
	outFB, stFB, err := singbox.LocalizeRuleSets(buildRSCfg(remoteRS("geoip", srv.URL+"/fail"), remoteRS("uncached", srv.URL+"/fail")), opts)
	outInv, _, eInv := singbox.LocalizeRuleSets("{bad", opts)
	outNo, _, eNo := singbox.LocalizeRuleSets(`{"log":{"level":"info"}}`, opts)
	chk(t, err == nil && stFB.Fallback == 1 && stFB.Kept == 1 && parseRS(outFB)[0]["type"] == "local" && parseRS(outFB)[1]["type"] == "remote" && eInv != nil && outInv == "{bad" && eNo == nil && outNo == `{"log":{"level":"info"}}`, "fallback/edge")
	failEntries := make([]map[string]any, 12)
	for i := range failEntries {
		failEntries[i] = remoteRS(fmt.Sprintf("rs-%02d", i), srv.URL+"/fail")
	}
	_, stBrk, err := singbox.LocalizeRuleSets(buildRSCfg(failEntries...), singbox.LocalizeOptions{CacheDir: t.TempDir(), Client: opts.Client, Workers: 2})
	chk(t, err == nil && stBrk.Aborted && stBrk.Localized == 0 && stBrk.Kept == 12, "breaker=%+v", stBrk)
	cfgFile, refCache := filepath.Join(t.TempDir(), "config.json"), t.TempDir()
	testkit.WriteFile0600(t, cfgFile, []byte(buildRSCfg(remoteRS("a", srv.URL+"/a.srs"), remoteRS("b", srv.URL+"/b.srs"))))
	refOpts := singbox.LocalizeOptions{CacheDir: refCache, Client: opts.Client, Workers: 2}
	chg, st1, e1 := singbox.LocalizeConfigFile(cfgFile, refOpts)
	chg2, st2, e2 := singbox.LocalizeConfigFile(cfgFile, refOpts)
	rawCfg, _ := os.ReadFile(cfgFile)
	mixed := filepath.Join(t.TempDir(), "mixed.json")
	testkit.WriteFile0600(t, mixed, []byte(buildRSCfg(parseRS(string(rawCfg))[0], remoteRS("b", srv.URL+"/b.srs"))))
	chgR, stR, err := singbox.RefreshConfigCache(mixed, refOpts)
	rev, errRev := singbox.RevertAndClearCache(cfgFile, singbox.LocalizeOptions{CacheDir: refCache})
	revCfg, _ := os.ReadFile(cfgFile)
	_, cacheStatErr := os.Stat(refCache)
	chk(t, e1 == nil && chg && st1.Localized == 2 && e2 == nil && !chg2 && st2.Remote == 0 && err == nil && chgR && stR.Localized == 1 && stR.Refreshed == 1 && hitA.Load() == 2 && hitB.Load() == 2 &&
		errRev == nil && rev == 2 && parseRS(string(revCfg))[0]["type"] == "remote" && parseRS(string(revCfg))[0]["path"] == nil && os.IsNotExist(cacheStatErr), "localize/refresh/revert")
	if snap := ruleset_snapshot.Load(); snap.Count() > 0 {
		chk(t, snap.GeneratedAt() != "", "snapshot generated_at")
		for _, tag := range snap.Tags() {
			data, e := snap.Extract(tag)
			chk(t, e == nil && (bytes.HasPrefix(data, []byte("SRS")) || bytes.HasPrefix(data, []byte("RULE"))), "snapshot %s", tag)
		}
		dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		dead.Close()
		outS, stS, e := singbox.LocalizeRuleSets(buildRSCfg(remoteRS("my-priv", dead.URL+"/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/private.srs")), singbox.LocalizeOptions{CacheDir: t.TempDir(), Client: &http.Client{Timeout: 2 * time.Second}})
		chk(t, e == nil && stS.Snapshot == 1 && parseRS(outS)[0]["type"] == "local", "snapshot fallback")
		cntSrv, cDir := startSubMockServer(t, string(validSRS("ok"))), t.TempDir()
		testkit.WriteFile0600(t, filepath.Join(cDir, "geoip-cn.srs"), validSRS("cached"))
		offOut, offSt, e := singbox.LocalizeRuleSets(buildRSCfg(remoteRS("geoip-cn", cntSrv.URL+"/geoip-cn.srs"), remoteRS("geosite-cn", cntSrv.URL+"/geosite-cn.srs")), singbox.LocalizeOptions{CacheDir: cDir, Client: cntSrv.Client(), CacheTTL: time.Hour, OfflineFirst: true})
		cfgP := filepath.Join(t.TempDir(), "off.json")
		testkit.WriteFile0600(t, cfgP, []byte(offOut))
		bgOpts := singbox.LocalizeOptions{CacheDir: cDir, Client: cntSrv.Client(), CacheTTL: time.Hour, Workers: 2, Silent: true}
		chk(t, e == nil && offSt.Cached == 1 && offSt.Snapshot == 1 && singbox.NeedsCacheRefresh(cfgP, bgOpts), "OfflineFirst")
		_, bgSt, e := singbox.RefreshConfigCache(cfgP, bgOpts)
		chk(t, e == nil && bgSt.Refreshed == 2 && !singbox.NeedsCacheRefresh(cfgP, bgOpts) && len(singbox.CacheStatus(bgOpts)) >= snap.Count(), "bg refresh")
	}
	var mirrorHits atomic.Int32
	badMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { mirrorHits.Add(1); w.WriteHeader(http.StatusBadGateway) }))
	defer badMirror.Close()
	goodDirect := startSubMockServer(t, string(validSRS("direct")))
	demote := make([]map[string]any, 10)
	for i := range demote {
		demote[i] = remoteRS(fmt.Sprintf("rs-%02d", i), fmt.Sprintf("%s/%s/rs-%02d.srs", badMirror.URL, goodDirect.URL, i))
	}
	_, stDem, err := singbox.LocalizeRuleSets(buildRSCfg(demote...), singbox.LocalizeOptions{MirrorURL: badMirror.URL, CacheDir: t.TempDir(), Client: goodDirect.Client(), Workers: 1})
	srvRep, repCache := startSubMockServer(t, string(validSRS("repaired"))), t.TempDir()
	singbox.RecordRuleSetManifest(repCache, "block-custom-test", srvRep.URL+"/custom.srs", "binary")
	missCustom := filepath.Join(repCache, "block-custom-test.srs")
	_, repSt, errRep := singbox.LocalizeRuleSets(buildRSCfg(map[string]any{"tag": "block-custom-test", "type": "local", "format": "binary", "path": missCustom}), singbox.LocalizeOptions{CacheDir: repCache, Client: srvRep.Client(), OfflineFirst: true})
	fi, sErr := os.Stat(missCustom)
	chk(t, err == nil && stDem.Localized == 10 && mirrorHits.Load() <= 3 && errRep == nil && repSt.Localized == 1 && sErr == nil && fi.Size() > 0, "demote/repair")
}

func TestSubHub_SSRFHTTPServerWAFWaterfallAndWARPFallback(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "sub-store.json")
	raw, _ := json.Marshal(map[string]any{"schemaVersion": "2.0", "subs": []any{map[string]any{"name": "auto_generated_hy2", "source": "local", "content": "hysteria2://testpass123@edge.example.com:443/?sni=edge.example.com&alpn=h3#Tokyo-Hy2"}, map[string]any{"name": "auto_generated_vless", "source": "local", "content": "vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=reality&sni=www.microsoft.com&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfE&sid=a1b2c3d4#Tokyo-VLESS"}}, "collections": []any{map[string]any{"name": "all", "subscriptions": []any{"auto_generated_hy2", "auto_generated_vless"}}}})
	testkit.WriteFile0600(t, fp, raw)
	testkit.WriteFile0600(t, filepath.Join(dir, "key"), []byte("a1b2c3d4e5f60718293a4b5c6d"))
	st := subhub.NewStore(dir, fp)
	for _, blocked := range []string{"http://127.0.0.1:8080/sub", "http://100.64.0.1/sub"} {
		_, err := st.UpsertSource(t.Context(), subhub.SourceUpsertInput{Name: "ssrf", Source: "remote", URL: blocked})
		chk(t, err != nil, "SSRF %s", blocked)
	}
	nk, err := st.RotateKey()
	chk(t, err == nil && len(nk) == 26 && nk != "a1b2c3d4e5f60718293a4b5c6d", "RotateKey")
	h := subhub.NewServer(subhub.Options{DataDir: dir, FilePath: fp, Version: "v1.14.31"}).Handler()
	req := func(u, xff, ua, ip, cc string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, u, nil)
		r.RemoteAddr = "127.0.0.1:54321"
		for k, v := range map[string]string{"X-Forwarded-For": xff, "User-Agent": ua, "X-Real-IP": ip, "X-Geo-Country": cc} {
			if v != "" {
				r.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	wHome, wCM := req("http://127.0.0.1:3001/", "", "", "", ""), req("https://sub.example.com/"+nk+"/download/collection/all?target=ClashMeta", "", "Clash.Meta/v1.18.8", "198.51.100.7", "JP")
	chk(t, wHome.Code == 200 && strings.Contains(wHome.Body.String(), `content="v1.14.31"`) && req("https://sub.example.com/", "203.0.113.99", "", "", "").Code == 404 && req("https://sub.example.com/badkey/download/collection/all", "", "", "", "").Code == 404 && wCM.Code == 200 && strings.Contains(wCM.Body.String(), "reality-opts:") && strings.Contains(wCM.Header().Get("Cache-Control"), "no-store"), "http server")
	var hits atomic.Int32
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch ua := strings.ToLower(r.Header.Get("User-Agent")); {
		case strings.Contains(ua, "v2rayng"):
			w.WriteHeader(403)
		case strings.Contains(ua, "shadowrocket"):
			_, _ = w.Write([]byte("<!DOCTYPE html>JS challenge</html>"))
		case strings.Contains(ua, "clash.meta"):
			_, _ = w.Write([]byte("proxies:\n  - { name: JP-AnyTLS-01, type: anytls, server: jp1.example.com, port: 443, password: pw, sni: jp1.example.com }\n"))
		default:
			w.WriteHeader(418)
		}
	}))
	defer waf.Close()
	wDir := t.TempDir()
	wSt := subhub.NewStore(wDir, filepath.Join(wDir, "sub-store.json"))
	wSt.AllowLoopbackRemote = true
	item, err := wSt.UpsertSource(t.Context(), subhub.SourceUpsertInput{Name: "waf", Source: "remote", URL: waf.URL + "/sub"})
	chk(t, err == nil && item.NodeCount == 1 && item.EffectiveUA == subhub.UAClashMeta && hits.Load() == 3, "UA waterfall")
	hits.Store(0)
	_, err = wSt.RefreshSources(t.Context(), "waf")
	chk(t, err == nil && hits.Load() == 1, "cached UA reuse")
	upSrv := startSubMockServer(t, base64.StdEncoding.EncodeToString([]byte("anytls://warp-pass@us1.example.com:443/?sni=us1.example.com#US-AnyTLS")))
	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }))
	defer blockSrv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func(tgt string) {
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			go func(c net.Conn) {
				defer c.Close()
				var b [256]byte
				if _, e := io.ReadFull(c, b[:3]); e != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				if _, e := io.ReadFull(c, b[:4]); e != nil {
					return
				}
				skip := map[byte]int{1: 6, 4: 18}[b[3]]
				if b[3] == 3 {
					_, _ = io.ReadFull(c, b[:1])
					skip = int(b[0]) + 2
				}
				_, _ = io.ReadFull(c, b[:skip])
				_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
				if u, e := net.Dial("tcp", tgt); e == nil {
					defer u.Close()
					go func() { _, _ = io.Copy(u, c) }()
					_, _ = io.Copy(c, u)
				}
			}(c)
		}
	}(strings.TrimPrefix(upSrv.URL, "http://"))
	wSt.WarpProxyAddr = ln.Addr().String()
	wi, err := wSt.UpsertSource(t.Context(), subhub.SourceUpsertInput{Name: "warp_rescued", Source: "remote", URL: blockSrv.URL + "/sub", ProxyMode: "auto"})
	chk(t, err == nil && wi.UsedProxy == "warp" && wi.NodeCount == 1, "WARP fallback=%+v %v", wi, err)
}

func TestCmd_BilingualBackupsIOSGuardAndHy2AutoMeasure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	for name, parent := range map[string]*cobra.Command{"tailscale": cmd.NewTailscaleCmd("/tmp/singctl.yaml"), "dns": cmd.NewDNSCmd("/tmp/singctl.yaml"), "daemon": cmd.NewDaemonCommand(), "firewall": cmd.NewFirewallCmd(), "util": cmd.NewUtilCmd()} {
		chk(t, strings.ContainsFunc(parent.Short, func(r rune) bool { return r >= 0x4E00 && r <= 0x9FFF }), "%s missing CJK: %q", name, parent.Short)
		for _, sub := range parent.Commands() {
			chk(t, sub.Short != "" && strings.Contains(sub.Short, "/"), "%s/%s Short=%q", name, sub.Use, sub.Short)
		}
	}
	dir := t.TempDir()
	cfgJSON, clipTxt := filepath.Join(dir, "config.json"), filepath.Join(dir, "clip.txt")
	testkit.WriteFile0600(t, cfgJSON, []byte(`{"outbounds":[{"type":"direct"}]}`))
	oldRun, oldOS, oldDef := cmd.CommandRunner, cmd.RuntimeGOOS, cmd.DefaultSingBoxConfigPath
	t.Cleanup(func() { cmd.CommandRunner, cmd.RuntimeGOOS, cmd.DefaultSingBoxConfigPath = oldRun, oldOS, oldDef })
	cmd.CommandRunner = func(string, ...string) *exec.Cmd { return exec.Command("/bin/sh", "-c", `cat > "$1"`, "--", clipTxt) }
	cmd.RuntimeGOOS, cmd.DefaultSingBoxConfigPath = "darwin", cfgJSON
	copied, err := cmd.CopyGeneratedConfigToClipboard(cfgJSON)
	b, _ := os.ReadFile(clipTxt)
	chk(t, err == nil && copied && string(b) == `{"outbounds":[{"type":"direct"}]}`, "clipboard darwin")
	bkBase := filepath.Join(dir, "bk", "config.json")
	for _, s := range []string{"1", "2", "3", "4", "5"} {
		testkit.WriteFile0600(t, bkBase+".backup.170000000"+s, []byte("{}"))
	}
	cmd.PruneConfigBackups(bkBase, 3)
	m, _ := filepath.Glob(bkBase + ".backup.*")
	wd, _ := os.Getwd()
	rel, rErr := filepath.Rel(wd, constant.SingBoxConfigFile)
	if rErr != nil {
		rel = strings.Repeat("../", 12) + strings.TrimPrefix(constant.SingBoxConfigFile, "/")
	}
	for _, rej := range []string{constant.SingBoxConfigFile, "/etc/sing-box/config.json", rel} {
		chk(t, cmd.GuardIOSOutputPath(rej) != nil, "GuardIOS %q", rej)
	}
	origST := netx.SpeedTestFn
	t.Cleanup(func() { netx.SpeedTestFn = origST })
	netx.SpeedTestFn = func() (float64, float64, time.Duration, string, error) {
		return 100.0, 500.0, 12 * time.Millisecond, "Mock", nil
	}
	hyCfg := filepath.Join(dir, "hy2_client.yaml")
	cmd.AutoMeasureAndSaveHy2Bandwidth(hyCfg)
	loaded, err := config.Load(hyCfg)
	raw, _ := os.ReadFile(hyCfg)
	chk(t, len(m) == 3 && cmd.GuardIOSOutputPath("") == nil && cmd.GuardIOSOutputPath(filepath.Join(dir, "ios.json")) == nil && strings.HasSuffix(cmd.DefaultIOSOutputPath(), "singctl-ios.json") && !strings.Contains(cmd.DefaultIOSOutputPath(), "config.json") &&
		err == nil && loaded.Hy2.Up == 80 && loaded.Hy2.Down == 450 && !strings.Contains(string(raw), "\nserver:"), "backups/iOS/hy2")
}
