// 文件职责：合并验证 SafeCommit/Notify/Doctor、系统配置与 Watchdog、服务生命周期与 IdleScavenger、统一 DNS/AdGuard、V2 加密备份恢复及浏览器 DoH 两阶段检测 API。
package webui_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/doctor"
	"singctl/internal/gateway"
	"singctl/internal/localdns"
	"singctl/internal/netdiag"
	"singctl/internal/ntp"
	"singctl/internal/notify"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/safecommit"
	"singctl/internal/singbox"
	"singctl/internal/singbox/sboption"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestWebUI_StatusSafeCommitNotifyAndDoctor(t *testing.T) {
	dir := t.TempDir()
	var statCalls atomic.Int32
	sampler := sysinfo.NewCPUSamplerWithReader(func() (string, error) {
		return map[bool]string{true: "cpu  100 0 100 800 0 0 0 0\n", false: "cpu  150 0 150 1100 0 0 0 0\n"}[statCalls.Add(1) == 1], nil
	})
	stSrv := newUI(t, withMockSafeCommit(dir, nil), func(o *webui.Options) {
		o.ConfigPath, o.CPUSampler, o.SafeCommitProcRoot = testkit.NewTempConfigYAML(t, "hy2:\n  up: 50\n  down: 200\n"), sampler, createFakeProcWithTailscaled(t, "4242", "-1000")
		o.TelemetryDeps = &sysinfo.TelemetryDeps{
			ReadUptimeSec: func() int64 { return 86400 }, ReadLoadAvg: func() [3]float64 { return [3]float64{0.25, 0.30, 0.28} },
			ReadMemInfo: func() (sysinfo.MemInfo, error) { return memFixed(512<<20, 256<<20)(), nil },
			Statfs: func(string) (sysinfo.DiskSpace, error) {
				return sysinfo.DiskSpace{TotalBytes: 100 << 20, UsedBytes: 40 << 20, AvailBytes: 60 << 20, UsedPercent: 40}, nil
			},
			IsOpenWrt: func() bool { return true }, NumCPU: func() int { return 4 }, Now: func() time.Time { return time.Unix(1700000000, 0) },
		}
	})
	stResp := doMap(t, stSrv, http.MethodGet, "/api/status", nil)
	telM, oomM := stResp["host"].(map[string]any)["telemetry"].(map[string]any), stResp["safeCommit"].(map[string]any)["tailscaleOom"].(map[string]any)
	chk(t, stResp["host"].(map[string]any)["os"] != "" && telM["cpuReady"] == true && telM["cpuPercent"] == float64(25) && telM["uptimeSec"] == float64(86400) && oomM["found"] == true && oomM["protected"] == true, stResp)
	sbPath, sdPath := filepath.Join(dir, "sing-box.json"), filepath.Join(dir, "smartdns.conf")
	writeFiles0600(t, map[string][]byte{sbPath: []byte(`{"dns":{"disable_cache":true}}`), sdPath: []byte("bind 127.0.0.1:5353\n")})
	var webhookHits atomic.Int32
	var lastEventType atomic.Value
	hookSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if m := decBodyMap(r); m["eventType"] != nil {
			lastEventType.Store(m["eventType"])
		}
		webhookHits.Add(1)
	}))
	defer hookSrv.Close()
	cfgPath := testkit.NewTempConfig(t, &config.Config{Notify: config.NotifyConfig{Enabled: true, Channels: config.NotifyChannelsConfig{Webhook: config.GenericWebhookConfig{Enabled: true, URL: hookSrv.URL}}}})
	notifier := notify.NewDispatcher(notify.OptionsFromConfig(loadCfg(t, cfgPath).Notify), notify.DispatcherDeps{HTTPClient: hookSrv.Client()})
	notifier.Start(t.Context())
	defer notifier.Close()
	var sbRel, fwDis, dnsRel atomic.Bool
	srv := newUI(t, withMockSafeCommit(dir, &safecommit.RollbackOps{
		StartOrReloadSingBox: func(context.Context) error { sbRel.Store(true); return nil }, DisableFirewall: func(context.Context) error { fwDis.Store(true); return nil }, ReloadDNS: func(context.Context, string) error { dnsRel.Store(true); return nil },
	}), func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.SmartDNSConfigPath, o.Password, o.NotifyDispatcher, o.SafeCommitProcRoot = cfgPath, sbPath, sdPath, "secret-pass", notifier, createFakeProcWithTailscaled(t, "5150", "0")
	})
	tok := srv.SessionToken()
	mustCode(t, srv, http.MethodGet, "/api/safe-commit/status", nil, http.StatusUnauthorized)
	initSC := doJSON[safecommit.StatusReport](t, srv, http.MethodGet, "/api/safe-commit/status", nil, tok)
	runReqs(t, srv, tok, []rc{
		{http.MethodPut, "/api/safe-commit/config", `{"defaultTtlSec":30,"protectTailscaleOOM":true}`, 400, nil}, {http.MethodPut, "/api/safe-commit/config", `{"defaultTtlSec":240,"protectTailscaleOOM":true}`, 200, []string{`"defaultTtlSec":240`, `"protected":true`}},
		{http.MethodPost, "/api/safe-commit/oom-protect", `{}`, 200, []string{`"ok":true`}}, {http.MethodPost, "/api/safe-commit/arm", `{"ttlSec":999}`, 400, nil},
		{http.MethodPost, "/api/safe-commit/arm", `{"reason":"测试"}`, 200, []string{`"active":true`, `"ttlSec":240`}}, {http.MethodPost, "/api/safe-commit/confirm", `{"token":"wrong"}`, 400, nil},
		{http.MethodPost, "/api/safe-commit/confirm", `{}`, 200, []string{`"confirmed":true`, `"active":false`}}, {http.MethodPost, "/api/safe-commit/arm", `{"ttlSec":120,"reason":"rollback"}`, 200, nil},
	})
	testkit.AssertPerm0600(t, cfgPath)
	testkit.WriteFile0600(t, sbPath, []byte(`{"broken":true}`))
	mustCode(t, srv, http.MethodPost, "/api/safe-commit/rollback", `{"trigger":"manual"}`, http.StatusOK, tok)
	for dl := time.Now().Add(2 * time.Second); webhookHits.Load() == 0 && time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
	}
	emptyProc := filepath.Join(t.TempDir(), "empty-proc")
	_ = os.MkdirAll(emptyProc, 0755)
	noTS := newUI(t, withMockSafeCommit(t.TempDir(), nil), func(o *webui.Options) { o.ConfigPath, o.SafeCommitProcRoot = cfgPath, emptyProc })
	mustResp(t, noTS, http.MethodPost, "/api/safe-commit/oom-protect", `{}`, http.StatusOK, `"ok":false`)
	chk(t, !initSC.TailscaleOOM.Protected && strings.Contains(readStr(t, sbPath), `"disable_cache":true`) && sbRel.Load() && fwDis.Load() && dnsRel.Load() && webhookHits.Load() > 0 && lastEventType.Load() == string(notify.EventSafeCommitRollback), "safecommit/webhook")
	d2 := t.TempDir()
	c2 := testkit.NewTempConfigYAML(t, "gateway:\n  ipv6_mode: off\ndns:\n  engine: smartdns\n  dns_port: 5353\nsubs:\n  - name: main\n    url: https://example.com/sub\n")
	sb2, proc2 := filepath.Join(d2, "sing-box.json"), createFakeProcWithTailscaled(t, "6060", "0")
	testkit.WriteFile0600(t, sb2, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5","server_port":53}],"disable_cache":false,"optimistic":true}}`))
	var fakeBin string
	if runtime.GOOS != "windows" {
		fakeBin = writeFakeSingctlScript(t, 0, "ok")
	}
	var recHdr atomic.Value
	nSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recHdr.Store(r.Header.Get("X-Test-Auth"))
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer nSrv.Close()
	var dnsSyncCalled atomic.Bool
	s2 := newUI(t, withMockSmartDNS(d2, true, nil), withMockSafeCommit(d2, nil), func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.ExecutablePath, o.SafeCommitProcRoot, o.NotifyHTTPClient = c2, sb2, fakeBin, proc2, nSrv.Client()
		o.AdGuardMemInfoForTest, o.DiskSpaceForTest, o.GatewayProberForTest = memFixed(1<<30, 512<<20), diskFixed(100<<20), gwTopo("192.168.100.2", "192.168.100.0/24", "192.168.100.1", "eth0")
		o.LocalDNSProbeResForTest = func(string, string, time.Duration) ([]string, time.Duration, error) {
			return []string{"192.0.2.1"}, 5 * time.Millisecond, nil
		}
		o.LocalDNSSyncSingBoxDNSLocalForTest = func(ctx context.Context, p, e string, u bool, pt int) (bool, error) {
			dnsSyncCalled.Store(true)
			return syncDNSLocalStub(ctx, p, e, u, pt)
		}
		o.DoctorEnvForTest = func(cfg *config.Config) *doctor.Env {
			return &doctor.Env{Config: cfg, ConfigPath: c2, SingBoxConfigPath: sb2, SmartDNSConfPath: filepath.Join(d2, "smartdns.conf"), ProcRoot: proc2, IsOpenWrt: func() bool { return false }, LookPath: func(string) (string, error) { return "", os.ErrNotExist }, DialTCP: func(context.Context, string) error { return nil }, HTTPProbe: func(context.Context, string) (int, int64, error) { return 204, 15, nil }, ClockProbe: func(context.Context) (ntp.ClockProbeResult, error) {
				return ntp.ClockProbeResult{Server: "ntp.example.com", OffsetMs: 2.0, RTTMs: 8.0, Stratum: 2}, nil
			}, Statfs: func(string) (sysinfo.DiskSpace, error) {
				return sysinfo.DiskSpace{TotalBytes: 200 << 20, AvailBytes: 150 << 20, UsedPercent: 25}, nil
			}, ReadMemInfo: func() (sysinfo.MemInfo, error) { return memFixed(512<<20, 300<<20)(), nil }}
		}
	})
	cases := [][3]string{{"/api/gateway", `"ttlSec":150`, `{"mode":"side","mainRouterIP":"192.168.100.1","safeCommit":true,"safeCommitTtlSec":150}`}, {"/api/dns/switch-engine", `"ttlSec":180`, `{"engine":"smartdns","safeCommit":true,"safeCommitTtlSec":180}`}}
	if runtime.GOOS != "windows" {
		cases = append(cases, [3]string{"/api/action", `"ttlSec":120`, `{"name":"sb-restart","safeCommit":true,"safeCommitTtlSec":120}`})
	}
	for _, tc := range cases {
		mustCode(t, s2, http.MethodPost, tc[0], tc[2], http.StatusOK)
		mustResp(t, s2, http.MethodGet, "/api/safe-commit/status", nil, http.StatusOK, `"active":true`, tc[1])
		_ = testkit.DoWebUIReq(t, s2, http.MethodPost, "/api/safe-commit/confirm", `{}`)
	}
	getN := doMap(t, s2, http.MethodGet, "/api/notify/config", nil)
	nCfg := getN["config"].(map[string]any)
	secretTok, hdrSecret := "123456789:ABCDEF_VERY_SECRET_TOKEN_XYZ", "super-secret-webhook-header-value"
	putN := mustCode(t, s2, http.MethodPut, "/api/notify/config", map[string]any{"config": map[string]any{"enabled": true, "cooldownMinutes": 10, "dailyLimit": 80, "quietHours": "23:00-07:00", "channels": map[string]any{"telegram": map[string]any{"enabled": true, "botToken": secretTok, "chatId": "10001"}, "webhook": map[string]any{"enabled": true, "url": nSrv.URL, "headerName": "X-Test-Auth", "headerValue": hdrSecret}}}}, http.StatusOK)
	runReqs(t, s2, "", []rc{
		{http.MethodPut, "/api/notify/config", map[string]any{"enabled": true, "cooldownMinutes": 20, "dailyLimit": 60, "quietHours": "22:30-06:30", "channels": map[string]any{"telegram": map[string]any{"enabled": true, "botToken": "********", "chatId": "10001"}, "webhook": map[string]any{"enabled": true, "url": nSrv.URL, "headerName": "X-Test-Auth", "headerValue": ""}}}, 200, nil},
		{http.MethodPut, "/api/notify/config", map[string]any{"quietHours": "bad-range"}, 400, nil}, {http.MethodPut, "/api/notify/config", map[string]any{"channels": map[string]any{"webhook": map[string]any{"enabled": true, "url": "file:///etc/shadow"}}}, 400, nil},
		{http.MethodPost, "/api/notify/test", map[string]any{"channel": "webhook", "config": map[string]any{"channels": map[string]any{"webhook": map[string]any{"enabled": true, "url": nSrv.URL, "headerName": "X-Test-Auth", "headerValue": "********"}}}}, 200, nil},
		{http.MethodPost, "/api/doctor/fix", `{"action":"rm-rf-root"}`, 400, nil}, {http.MethodPost, "/api/doctor/fix", `{"action":"protect-tailscale-oom"}`, 200, nil}, {http.MethodPost, "/api/doctor/fix", `{"action":"sync-dns-local"}`, 200, nil}, {http.MethodPost, "/api/doctor/fix", `{"action":"sync-smartdns-ipv6"}`, 200, nil},
	})
	tRes := testkit.DecodeJSONMap(t, mustResp(t, s2, http.MethodPost, "/api/notify/test", `{"channel":"webhook"}`, http.StatusOK, `"ok":true`))
	saved := loadCfg(t, c2)
	noSub(t, putN.Body.String(), secretTok, hdrSecret)
	chk(t, nCfg["cooldownMinutes"] == float64(15) && nCfg["dailyLimit"] == float64(50) && getN["recentHistory"] != nil &&
		saved.Notify.Channels.Telegram.BotToken == secretTok && saved.Notify.Channels.Webhook.HeaderValue == hdrSecret &&
		len(tRes["results"].([]any)) == 1 && recHdr.Load() == hdrSecret && len(tRes["recentHistory"].([]any)) > 0 &&
		len(doJSON[doctor.Report](t, s2, http.MethodGet, "/api/doctor/run", nil).Checks) == 9 && len(doJSON[doctor.Report](t, s2, http.MethodPost, "/api/doctor/run", `{}`).Checks) == 9 &&
		safecommit.InspectTailscaledOOM(proc2).Protected && dnsSyncCalled.Load() &&
		strings.Contains(readStr(t, sb2), `"disable_cache": true`) && strings.Contains(readStr(t, filepath.Join(d2, "smartdns.conf")), "force-AAAA-SOA yes"), "notify/doctor")
	raceN(6, func(int) { mustCode(t, s2, http.MethodGet, "/api/doctor/run", nil, http.StatusOK) })
}

func TestSystemConfigs_StoreTx_And_WatchdogGuards(t *testing.T) {
	seedYAML := "subs:\n  - name: \"main\"\n    url: \"https://example.com/sub1\"\n    skip_tls_verify: false\n    remove_emoji: true\n    include: \"HK|JP\"\nhy2:\n  up: 20\n  down: 200\ngithub:\n  mirror_url: \"https://gh-proxy.example.com\"\ntailscale:\n  auth_key: \"tskey-auth-testsecret-9876zyxw\"\n  use_build: false\n  subnets: \"192.168.180.0/24\"\n  p2p_assist:\n    enabled: true\n    jit_window_sec: 6\n    peers:\n      - name: \"peer-home\"\n        tailscale_ip: \"100.64.200.2\"\n        jit_enabled: true\n        access_mode: \"outbound_only\"\nserver:\n  sb_domain: \"node.example.com\"\n  cf_dns_key: \"cf-test-token\"\n  sni: \"swdist.apple.com\"\n"
	srv, cfgPath := testkit.NewTestWebUI(t, func(o *webui.Options) {
		o.Version, o.ExecutablePath, o.AutoStartServiceMgr = "v1.14.206", "/usr/bin/singctl", servicemgr.NewMock()
	})
	au := testkit.DecodeJSONMap(t, mustResp(t, srv, http.MethodGet, "/api/system/auto-update", nil, http.StatusOK, `"intervalHours":24`))
	runReqs(t, srv, "", []rc{
		{http.MethodPut, "/api/system/auto-update", `{"singbox":true}`, 200, nil}, {http.MethodPut, "/api/system/auto-update", `{"singctl":true,"adguardHome":true,"tailscale":true,"intervalHours":12}`, 200, nil},
		{http.MethodPut, "/api/system/auto-update", `{invalid`, 400, nil}, {http.MethodPut, "/api/system/auto-update", `{}`, 400, nil},
		{http.MethodPut, "/api/system/auto-update", `{"intervalHours":-1}`, 400, nil}, {http.MethodPut, "/api/system/auto-update", `{"intervalHours":3}`, 400, nil}, {http.MethodPut, "/api/system/auto-update", `{"intervalHours":169}`, 400, nil},
	})
	testkit.AssertPerm0600(t, cfgPath)
	auOK := loadCfg(t, cfgPath).Watchdog.AutoUpdate.IntervalHours == 12 && srv.ConfigStore().Get().Watchdog.AutoUpdate.SingCtl
	mustCode(t, srv, http.MethodPut, "/api/system/auto-update", `{"singctl":false,"singbox":false,"adguardHome":false,"tailscale":false,"intervalHours":0}`, http.StatusOK)
	st := doJSON[daemon.AutoStartStatus](t, srv, http.MethodGet, "/api/system/autostart", nil)
	for _, en := range []bool{true, false, true} {
		chk(t, doMap(t, srv, http.MethodPut, "/api/system/autostart", map[string]any{"enabled": en})["status"].(map[string]any)["enabled"] == en, en)
	}
	mustCode(t, srv, http.MethodPut, "/api/system/autostart", `{"enabled":false}`, http.StatusOK)
	asOff := !loadCfg(t, cfgPath).Watchdog.IsAutoStartEnabled() && !srv.ConfigStore().Get().Watchdog.IsAutoStartEnabled()
	runReqs(t, srv, "", []rc{{http.MethodPut, "/api/system/autostart", `{"enabled":true}`, 200, nil}, {http.MethodPut, "/api/system/autostart", `{}`, 400, nil}, {http.MethodPut, "/api/system/autostart", `{bad`, 400, nil}})
	chk(t, len(au["components"].([]any)) == 4 && au["singctl"] == false && auOK && loadCfg(t, cfgPath).Watchdog.AutoUpdate.IsEmpty() && st.Supported && st.ConfigEnabled && st.ServiceName == daemon.AutoStartServiceName && asOff && doMap(t, srv, http.MethodGet, "/api/status", nil)["autoStart"].(map[string]any)["enabled"] == true, "au/as")
	authSrv := newUI(t, func(o *webui.Options) {
		o.Password, o.ExecutablePath, o.AutoStartServiceMgr = "secret-pass", "/usr/bin/singctl", servicemgr.NewMock()
	})
	tok := authSrv.SessionToken()
	runReqs(t, authSrv, "", []rc{{http.MethodGet, "/api/system/auto-update", nil, 401, nil}, {http.MethodPut, "/api/system/auto-update", `{"singbox":true}`, 401, nil}, {http.MethodGet, "/api/system/autostart", nil, 401, nil}})
	raceN(8, func(i int) {
		if i%2 == 0 {
			mustCode(t, authSrv, http.MethodGet, "/api/system/auto-update", nil, http.StatusOK, tok)
			mustCode(t, authSrv, http.MethodGet, "/api/system/autostart", nil, http.StatusOK, tok)
		} else {
			mustCode(t, authSrv, http.MethodPut, "/api/system/auto-update", map[string]any{"singbox": i%4 == 1}, http.StatusOK, tok)
			mustCode(t, authSrv, http.MethodPut, "/api/system/autostart", map[string]any{"enabled": i == 1}, http.StatusOK, tok)
		}
	})
	cfgTS := testkit.NewTempConfigYAML(t, seedYAML)
	srvTS := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.Version, o.IOSGenerator = cfgTS, "v1.14.146-test", func(*config.Config) (string, error) {
			return "", errors.New("upstream: https://sub.example.com/sub?token=supersecret123")
		}
	})
	getTS := mustResp(t, srvTS, http.MethodGet, "/api/tailscale/config", nil, http.StatusOK, `"authKeySet":true`, `"subnets":"192.168.180.0/24"`)
	runReqs(t, srvTS, "", []rc{{http.MethodPut, "/api/tailscale/config", `{"subnets":"not-a-cidr"}`, 400, nil}, {http.MethodPut, "/api/tailscale/config", `{"authKey":"","subnets":"192.168.10.0/24, 192.168.20.0/24","useBuild":true}`, 200, nil}})
	tsKeep := loadCfg(t, cfgTS).Tailscale.AuthKey == "tskey-auth-testsecret-9876zyxw" && loadCfg(t, cfgTS).Tailscale.Subnets == "192.168.10.0/24,192.168.20.0/24"
	runReqs(t, srvTS, "", []rc{
		{http.MethodPut, "/api/tailscale/config", `{"clearAuthKey":true,"subnets":"192.168.10.0/24"}`, 200, nil}, {http.MethodPut, "/api/sb/subs", `{"subs":[{"name":"empty","url":""}],"hy2":{"up":10,"down":100}}`, 400, nil},
		{http.MethodPut, "/api/sb/subs", `{"subs":[{"name":"main","url":"https://example.com/sub2","skip_tls_verify":true,"remove_emoji":false}],"hy2":{"up":50,"down":500}}`, 200, nil},
		{http.MethodPut, "/api/system/mirror", `{"mirrorUrl":"ftp://example.com"}`, 400, nil}, {http.MethodPut, "/api/system/mirror", `{"mirrorUrl":"javascript:alert(1)"}`, 400, nil}, {http.MethodPut, "/api/system/mirror", `{"mirrorUrl":"https://bad host"}`, 400, nil}, {http.MethodPut, "/api/system/mirror", `{"mirrorUrl":"https://mirror.example.com/"}`, 200, nil},
	})
	cTS := loadCfg(t, cfgTS)
	snap1, _ := srvTS.LoadConfigSnapshot()
	rev1 := srvTS.ConfigStore().Revision()
	next := snap1.Clone()
	next.Hy2.Up = 66
	ok(t, srvTS.SaveConfig(next))
	origYAML := "subs: []\nhy2:\n  up: 50\n  down: 500\n"
	txCfg, txSB := testkit.NewTempConfigYAML(t, origYAML), filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, txSB, []byte("{not-valid-json"))
	txSrv := newUI(t, func(o *webui.Options) { o.ConfigPath, o.SingBoxConfigPath = txCfg, txSB })
	mustCode(t, txSrv, http.MethodPut, "/api/traffic-routing", `{"reset":true}`, http.StatusInternalServerError)
	chk(t, !strings.Contains(getTS.Body.String(), "tskey-auth-testsecret-9876zyxw") && tsKeep && cTS.Subs[0].URL == "https://example.com/sub2" && cTS.Subs[0].Include == "HK|JP" && cTS.Hy2.Up == 50 &&
		cTS.GitHub.MirrorURL == "https://mirror.example.com/" && cTS.Tailscale.AuthKey == "" &&
		slices.Equal(webui.TsStartArgs(map[string]any{"mode": "client", "acceptRoutes": false, "reconfigure": true}), []string{"ts", "start", "--mode", "client", "--accept-routes=false", "--reconfigure"}) &&
		slices.Equal(webui.TsStartArgs(map[string]any{"mode": "gateway", "acceptRoutes": true, "reconfigure": true}), []string{"ts", "start", "--mode", "gateway", "--accept-routes", "--reconfigure"}) &&
		srvTS.ConfigStore().Revision() > rev1 && srvTS.ReadConfigOrEmpty().Hy2.Up == 66 && !strings.Contains(mustCode(t, srvTS, http.MethodGet, "/api/gen/ios", nil, http.StatusInternalServerError).Body.String(), "supersecret123") && readStr(t, txCfg) == origYAML, "domain/tx")
	dto := webui.BuildWatchdogConfigDTO(&config.Config{})
	wCfg, wSB := testkit.NewTempConfigYAML(t, "gateway:\n  mode: main\n  side_router_ip: 192.168.1.2\nwatchdog:\n  interval: 180\n  sub_sync_interval: 1800\n"), filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, wSB, []byte(`{"log":{"level":"warn"},"outbounds":[{"tag":"#DC","type":"direct"}]}`))
	wSrv := newUI(t, func(o *webui.Options) { o.ConfigPath, o.SingBoxConfigPath, o.Password = wCfg, wSB, "test-pass-123" })
	wTok := wSrv.SessionToken()
	runReqs(t, wSrv, wTok, []rc{
		{http.MethodPut, "/api/watchdog/config", map[string]any{"failover": map[string]any{"enabled": true, "groups": []string{"#VPS", "Proxy"}, "has_groups": true, "patrol_interval": 15, "probe_timeout_ms": 2000, "confirm_retries": 3}}, 200, nil},
		{http.MethodGet, "/api/sbconfig", nil, 200, []string{`"preserveManualConfig":true`}}, {http.MethodPut, "/api/sbconfig/preserve", `{"preserve":false}`, 200, nil}, {http.MethodPut, "/api/watchdog/config", `{"guards":{"unknown_guard_xyz":false}}`, 400, nil},
		{http.MethodPut, "/api/watchdog/config", map[string]any{"guards": map[string]bool{config.GuardSingBoxDNS: false, config.GuardWebUIGuard: false, config.GuardSubSync: false, config.GuardFailover: false, config.GuardTailscaleOOM: false, config.GuardSideRouterFailover: false}}, 200, nil},
		{http.MethodPut, "/api/watchdog/config", map[string]any{"guards": map[string]bool{config.GuardSubSync: true}}, 200, nil}, {http.MethodGet, "/api/status?fresh=1", nil, 200, []string{`"totalGuards":10`, `"enabledGuards":5`}}, {http.MethodPut, "/api/watchdog/config", `{"all_guards":false}`, 200, nil},
	})
	en0, _, _ := loadCfg(t, wCfg).WatchdogGuardCounts()
	mustCode(t, wSrv, http.MethodPut, "/api/watchdog/config", `{"all_guards":true}`, http.StatusOK, wTok)
	en1, tot1, _ := loadCfg(t, wCfg).WatchdogGuardCounts()
	singbox.EnsureInitialBaseSnapshot(wSB)
	base, _ := singbox.LoadBaseSnapshot(wSB)
	chk(t, dto.Failover.PatrolInterval == 300 && dto.Failover.IsDefaultGroups && dto.Failover.ProbeTimeoutMs == 5000 && dto.Failover.ConfirmRetries == 2 &&
		!slices.Contains(dto.Failover.Groups, "Game") && !slices.Contains(dto.Failover.Groups, "#Nodes") && slices.Contains(dto.Failover.Groups, "#VPS") && slices.Contains(dto.Failover.Groups, "AI") &&
		len(doMap(t, wSrv, http.MethodGet, "/api/watchdog", nil, wTok)["guardItems"].([]any)) == 10 && loadCfg(t, wCfg).Watchdog.Failover.PatrolInterval == 15 &&
		!loadCfg(t, wCfg).Watchdog.ShouldPreserveManualConfig() && strings.Contains(base, `"#DC"`) && en0 == 0 && en1 == 10 && tot1 == 10 && loadCfg(t, wCfg).Watchdog.Guards.IsEmpty(), "watchdog")
}

type recordingServiceMgr struct {
	*servicemgr.MockManager
	kind   servicemgr.InitKind
	mu     sync.Mutex
	events *[]string
	specs  []servicemgr.UnitSpec
}

func (r *recordingServiceMgr) Kind() servicemgr.InitKind { return r.kind }
func (r *recordingServiceMgr) rec(ev string, sp *servicemgr.UnitSpec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.events = append(*r.events, ev)
	if sp != nil {
		r.specs = append(r.specs, *sp)
	}
}
func (r *recordingServiceMgr) InstallUnit(ctx context.Context, s servicemgr.UnitSpec) error {
	r.rec("install-unit:"+s.Name, &s)
	return r.MockManager.InstallUnit(ctx, s)
}
func (r *recordingServiceMgr) Stop(ctx context.Context, n string) error {
	r.rec("stop:"+n, nil)
	return r.MockManager.Stop(ctx, n)
}
func (r *recordingServiceMgr) Restart(ctx context.Context, n string) error {
	r.rec("restart:"+n, nil)
	return r.MockManager.Restart(ctx, n)
}

func TestWebService_IdleScavenger_Lifecycle_And_Handoff(t *testing.T) {
	spec, err := webui.BuildWebUnitSpec("/usr/bin/singctl", "/etc/singctl/singctl.yaml", "[::]:8090")
	chk(t, err == nil && spec.Name == webui.WebServiceName && !strings.Contains(spec.ProcdBody, "SINGCTL_WEB_PASSWORD") && !strings.Contains(spec.SystemdBody, "--password") && strings.Contains(spec.ProcdBody, "procd_open_instance \"singctl-web\"") && strings.Contains(spec.ProcdBody, `procd_set_param limits nofile="65536 65536"`) && strings.Contains(spec.SystemdBody, "OOMScoreAdjust=-500") && strings.Contains(spec.SystemdBody, "LimitNOFILE=65536"), err)
	for _, bad := range [][3]string{{"", "/etc/singctl/singctl.yaml", ":8090"}, {"/usr/bin/singctl;id", "/etc/singctl/singctl.yaml", ":8090"}, {"/usr/bin/singctl", "/etc/singctl/singctl.yaml\nExecStart=/bin/sh", ":8090"}, {"/usr/bin/singctl", "/etc/singctl/`id`.yaml", ":8090"}, {"/usr/bin/singctl", "/etc/singctl/singctl.yaml", ":8090;reboot"}, {"/usr/bin/singctl", "/etc/singctl/singctl.yaml", ":8090\nRestart=no"}, {"/usr/bin/singctl", "/etc/singctl/singctl.yaml", "$(id):8090"}, {"/usr/bin/singctl", "/etc/singctl/singctl.yaml", "not-a-host-port"}} {
		_, e := webui.BuildWebUnitSpec(bad[0], bad[1], bad[2])
		chk(t, e != nil, bad)
	}
	pwPath, secret := filepath.Join(t.TempDir(), "sub", webui.WebPasswordFileName), `p'a"s$(reboot)`+"`id`"+`;|& $HOME 123`
	ok(t, webui.WriteWebPasswordFile(pwPath, secret))
	if runtime.GOOS != "windows" {
		testkit.AssertPerm0600(t, pwPath)
	}
	gotPW, _ := webui.ReadWebPasswordFile(pwPath)
	t.Setenv("SINGCTL_WEB_PASSWORD", "")
	p1 := webui.ResolveWebPasswordWithFile("", "", pwPath)
	t.Setenv("SINGCTL_WEB_PASSWORD", "env-secret")
	p2 := webui.ResolveWebPasswordWithFile("", "", pwPath)
	ok(t, webui.WriteWebPasswordFile(pwPath, ""))
	_, stErr := os.Stat(pwPath)
	chk(t, gotPW == secret && p1 == secret && p2 == "env-secret" && webui.ResolveWebPasswordWithFile("flag-secret", "", pwPath) == "flag-secret" && os.IsNotExist(stErr), "pw")
	tmp := t.TempDir()
	prevState := webui.WebStatePathOverride
	webui.WebStatePathOverride = filepath.Join(tmp, "singctl-web.pid")
	t.Cleanup(func() { webui.WebStatePathOverride = prevState })
	var events, mgrEvents []string
	mgr := &recordingServiceMgr{MockManager: servicemgr.NewMock(), kind: servicemgr.InitProcd, events: &events}
	cfgPath, pwMig := filepath.Join(tmp, "singctl.yaml"), filepath.Join(tmp, webui.WebPasswordFileName)
	ok(t, webui.StartBackgroundWithDeps(webui.Options{ConfigPath: cfgPath, Listen: ":8090"}, webui.BackgroundDeps{
		EmbeddedStatus: func() (webui.WebState, bool) { return webui.WebState{}, false }, ServiceMgr: mgr, PasswordFilePath: pwMig, ExecutablePath: "/usr/bin/singctl",
		HasLegacyStandalone: func() (webui.WebState, bool) {
			return webui.WebState{Pid: 4242, Listen: ":8090", ConfigPath: cfgPath, Password: "legacy-secret"}, true
		},
		StopStandalone: func() (bool, error) { events = append(events, "stop-standalone"); return true, nil },
		WaitManagedReady: func(context.Context, servicemgr.Manager) (webui.WebState, bool) {
			return webui.WebState{Pid: 5353, Listen: ":8090", ConfigPath: cfgPath, ManagedBy: "procd"}, true
		},
	}))
	mp, _ := webui.ReadWebPasswordFile(pwMig)
	ev1 := slices.Clone(events)
	events, stAlone := nil, false
	ok(t, webui.StartBackgroundWithDeps(webui.Options{Listen: ":8090", NoService: true}, webui.BackgroundDeps{EmbeddedStatus: func() (webui.WebState, bool) { return webui.WebState{}, false }, ServiceMgr: mgr, StartStandalone: func(webui.Options) error { stAlone = true; return nil }}))
	sdMgr := &recordingServiceMgr{MockManager: servicemgr.NewMock(), kind: servicemgr.InitSystemd, events: &mgrEvents}
	_ = sdMgr.Start(t.Context(), webui.WebServiceName)
	sdDeps := webui.BackgroundDeps{EmbeddedStatus: func() (webui.WebState, bool) { return webui.WebState{}, false }, ServiceMgr: sdMgr, StopStandalone: func() (bool, error) { return false, nil }}
	st, running := webui.WebStatusWithDeps(sdDeps)
	ok(t, webui.RestartWebWithDeps("/etc/singctl/singctl.yaml", sdDeps))
	s1, e1 := webui.StopWebWithDeps(sdDeps)
	s2, e2 := webui.StopWebWithDeps(sdDeps)
	var embRestartCfg string
	var embCalls atomic.Int32
	embDeps := webui.BackgroundDeps{EmbeddedStatus: func() (webui.WebState, bool) {
		return webui.WebState{Pid: 4321, Listen: ":8090", ConfigPath: "/etc/singctl/singctl.yaml", Embedded: true}, true
	}, RestartDaemon: func(p string) error { embCalls.Add(1); embRestartCfg = p; return nil }}
	stEmb, rEmb := webui.WebStatusWithDeps(embDeps)
	ok(t, webui.StartBackgroundWithDeps(webui.Options{Listen: ":8090"}, embDeps))
	ok(t, webui.RestartWebWithDeps("/custom/singctl.yaml", embDeps))
	webLog := filepath.Join(tmp, "singctl-web.log")
	testkit.WriteFile0600(t, webLog, append(bytes.Repeat([]byte("2026/11/22 [INFO] webui line\n"), 12000), []byte("TAIL_KEEP_OK\n")...))
	trimmed, errTrim := webui.TrimWebLog(webLog, webui.MaxLowMemWebLogBytes)
	testkit.AssertPerm0600(t, webLog)
	fi, _ := os.Stat(webLog)
	chk(t, slices.Equal(ev1, []string{"stop-standalone", "install-unit:" + webui.WebServiceName}) && mp == "legacy-secret" && !strings.Contains(mgr.specs[0].ProcdBody, "legacy-secret") &&
		stAlone && len(events) == 0 && running && st.ManagedBy == "systemd" && slices.Contains(mgrEvents, "restart:"+webui.WebServiceName) && e1 == nil && s1 &&
		slices.Contains(mgrEvents, "stop:"+webui.WebServiceName) && e2 == nil && !s2 && rEmb && stEmb.Embedded && embCalls.Load() == 1 && embRestartCfg == "/custom/singctl.yaml" &&
		errTrim == nil && trimmed && fi.Size() <= webui.MaxLowMemWebLogBytes && strings.Contains(readStr(t, webLog), "TAIL_KEEP_OK"), "service/log")
	var clockMu sync.Mutex
	curNow := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	adv := func(d time.Duration) { clockMu.Lock(); curNow = curNow.Add(d); clockMu.Unlock() }
	var scCount atomic.Int32
	scSrv := newUI(t, func(o *webui.Options) {
		o.IdleThreshold, o.IdleCheckInterval, o.NowFunc, o.ScavengeFunc = 3*time.Minute, 15*time.Millisecond, func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curNow }, func() { scCount.Add(1) }
	})
	testkit.AssertStatus(t, testkit.DoJSONReq(t, scSrv.Handler(), http.MethodGet, "/api/auth/check", nil), http.StatusOK)
	for _, tc := range []struct {
		d    time.Duration
		want bool
		cnt  int32
	}{{2*time.Minute + 59*time.Second, false, 0}, {2 * time.Second, true, 1}, {5 * time.Minute, false, 1}, {30 * time.Minute, false, 1}} {
		adv(tc.d)
		chk(t, scSrv.MaybeScavengeIdle() == tc.want && scCount.Load() == tc.cnt, tc.d)
	}
	adv(10 * time.Second)
	testkit.AssertStatus(t, testkit.DoJSONReq(t, scSrv.Handler(), http.MethodGet, "/api/health", nil), http.StatusOK)
	adv(time.Minute)
	waitOK := !scSrv.MaybeScavengeIdle() && scCount.Load() == 1
	adv(2 * time.Minute)
	chk(t, waitOK && scSrv.MaybeScavengeIdle() && scCount.Load() == 2 && webui.ComputeDefaultIdleScavengeThreshold(224<<20) == 60*time.Second && webui.ComputeDefaultIdleScavengeThreshold(479<<20) == webui.DefaultIdleScavengeThreshold, "re-arm")
	serveAddr := func(s *webui.Server) (context.CancelFunc, <-chan error) {
		ctx, cancel := context.WithCancel(t.Context())
		ch := make(chan error, 1)
		go func() { ch <- s.ServeContext(ctx) }()
		return cancel, ch
	}
	readyCh, scavCh := make(chan string, 1), make(chan struct{}, 4)
	lcCfg := testkit.NewTempConfigYAML(t, "hy2:\n  up: 42\n  down: 300\n")
	sharedStore := config.NewStore(lcCfg)
	lcSrv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.ConfigStore, o.Listen, o.IdleThreshold, o.IdleCheckInterval = lcCfg, sharedStore, "127.0.0.1:0", 35*time.Millisecond, 10*time.Millisecond
		o.OnReady, o.ScavengeFunc = func(a string) { readyCh <- a }, func() {
			select {
			case scavCh <- struct{}{}:
			default:
			}
		}
	})
	cancel, doneErr := serveAddr(lcSrv)
	addr := <-readyCh
	raceN(4, func(int) {
		if r, e := http.Get("http://" + addr + "/api/auth/check"); e == nil {
			_ = r.Body.Close()
		}
	})
	select {
	case <-scavCh:
	case <-time.After(2 * time.Second):
		t.Fatal("scav timeout")
	}
	cancel()
	ok(t, <-doneErr)
	cctx, ccancel := context.WithCancel(t.Context())
	ccancel()
	chk(t, lcSrv.ConfigStore() == sharedStore && lcSrv.ReadConfigOrEmpty().Hy2.Up == 42 && newUI(t, func(o *webui.Options) { o.Listen = "127.0.0.1:0" }).ServeContext(cctx) != nil, "ServeContext")
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	for _, actName := range []string{"sb-start", "sb-restart", "dm-start", "dm-restart"} {
		td := t.TempDir()
		cp, sf := testkit.NewTempConfigYAML(t, "hy2:\n  up: 50\n  down: 200\n"), filepath.Join(td, "singctl-web.pid")
		webui.WebStatePathOverride = sf
		_ = webui.WriteWebStateAtomic(webui.WebState{Pid: os.Getpid(), Listen: "127.0.0.1:0", ConfigPath: cp})
		rcCh := make(chan string, 1)
		s := newUI(t, func(o *webui.Options) {
			o.ConfigPath, o.Listen, o.ExecutablePath, o.UnifiedHandoffCheck, o.HandoffShutdownDelay, o.OnReady = cp, "127.0.0.1:0", writeFakeSingctlScript(t, 0, "Watchdog daemon started"), func() bool { return true }, 50*time.Millisecond, func(a string) { rcCh <- a }
		})
		hcancel, se := serveAddr(s)
		resp, err := http.Post("http://"+(<-rcCh)+"/api/action", "application/json", strings.NewReader(`{"name":"`+actName+`"}`))
		ok(t, err)
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		evs := parseNDJSONEvents(t, raw)
		errSe := <-se
		_, stErr = os.Stat(sf)
		ln, lErr := net.Listen("tcp", resp.Request.URL.Host)
		ok(t, lErr)
		_ = ln.Close()
		chk(t, evs[len(evs)-1]["restarting"] == true && errSe == nil && os.IsNotExist(stErr), actName)
		hcancel()
	}
	okBin, failBin := writeFakeSingctlScript(t, 0, "ok"), writeFakeSingctlScript(t, 1, "boom")
	for _, tc := range []struct {
		action, bin     string
		emb, uni, wantR bool
		wantC           float64
	}{{"sb-start", okBin, false, true, true, 0}, {"sb-stop", okBin, false, true, false, 0}, {"sb-start", failBin, false, true, false, 1}, {"sb-start", okBin, true, true, false, 0}, {"dm-start", okBin, false, false, false, 0}} {
		s := newUI(t, func(o *webui.Options) {
			o.ExecutablePath, o.EmbeddedInDaemon, o.UnifiedHandoffCheck, o.HandoffShutdownDelay = tc.bin, tc.emb, func() bool { return tc.uni }, 15*time.Millisecond
		})
		evs := parseNDJSONEvents(t, testkit.DoWebUIReq(t, s, http.MethodPost, "/api/action", `{"name":"`+tc.action+`"}`).Body.Bytes())
		last := evs[len(evs)-1]
		time.Sleep(35 * time.Millisecond)
		chk(t, last["code"] == tc.wantC && last["restarting"] == tc.wantR && s.ShutdownRequested() == tc.wantR, tc.action, last)
	}
	t.Setenv(daemon.EnvDeferWebHandoff, "1")
	t.Setenv(daemon.EnvDaemonized, "1")
	for _, kv := range webui.BuildCleanSubprocessEnv("TERM=dumb") {
		chk(t, !strings.HasPrefix(kv, daemon.EnvDeferWebHandoff+"=") && !strings.HasPrefix(kv, daemon.EnvDaemonized+"="), kv)
	}
	rsSrv := newUI(t)
	raceN(8, func(int) { rsSrv.RequestShutdown(); _ = rsSrv.ShutdownRequested() })
	chk(t, rsSrv.ShutdownRequested(), "shutdown")
}

func TestDNSAndAdGuardUnifiedAPI_WhitelistBypassAndLowMem(t *testing.T) {
	const mib = 1024 * 1024
	tmpDir := t.TempDir()
	cfgPath, sbPath := testkit.NewTempConfig(t, &config.Config{DNS: config.ClientDNSConfig{Engine: "singbox"}}), filepath.Join(tmpDir, "config.json")
	testkit.WriteFile0600(t, sbPath, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"https","server":"223.5.5.5","server_port":443,"path":"/dns-query"}],"disable_cache":true,"optimistic":false},"experimental":{"cache_file":{"enabled":true,"store_dns":false}}}`))
	srv := newUI(t, withMockSmartDNS(tmpDir, false, nil), func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.LocalDNSSyncSingBoxDNSLocalForTest = cfgPath, sbPath, syncDNSLocalStub
		o.AdGuardMemInfoForTest, o.DiskSpaceForTest = memFixed(491040*1024, 210260*1024), diskFixed(50*mib)
		o.LocalDNSProbeResForTest = func(string, string, time.Duration) ([]string, time.Duration, error) {
			return []string{"192.0.2.1"}, 5 * time.Millisecond, nil
		}
		o.DNSProbeUpstreamForTest = func(_ context.Context, ups []string, _ string, _ time.Duration) []adguard.UpstreamProbeItem {
			out := make([]adguard.UpstreamProbeItem, len(ups))
			for i, u := range ups {
				out[i] = adguard.UpstreamProbeItem{Address: u, Name: u, Protocol: "DoH", Healthy: true, LatencyMs: int64(15 + i*5), Resolved: "192.0.2.1"}
			}
			return out
		}
	})
	for _, ep := range []string{"/api/dns/overview", "/api/adguard/overview", "/api/adguard"} {
		ov := doJSON[localdns.OverviewSnapshot](t, srv, http.MethodGet, ep, nil)
		chk(t, ov.ConfiguredEngine == constant.DNSEngineAuto && ov.ActiveEngine == constant.DNSEngineSmartDNS && ov.RecommendedEngine == constant.DNSEngineSmartDNS && !ov.Installed && ov.FallbackDoHActive && ov.StatsSource == "smartdns_audit" && len(ov.Engines) == 2 && !slices.ContainsFunc(ov.Engines, func(o localdns.EngineOption) bool { return o.ID == "singbox" }), ep, ov)
	}
	mustCode(t, srv, http.MethodPost, "/api/dns/engine", `{"engine":"singbox"}`, http.StatusBadRequest)
	_ = os.WriteFile(filepath.Join(tmpDir, "smartdns"), []byte("#!/bin/sh\necho 'smartdns 1.2025.46'\n"), 0755)
	swRes := doJSON[localdns.SwitchResult](t, srv, http.MethodPost, "/api/dns/engine", `{"engine":"smartdns"}`)
	chk(t, swRes.OK && swRes.ActiveEngine == constant.DNSEngineSmartDNS && !swRes.Overview.FallbackDoHActive && !swRes.Overview.Capabilities.HasBlockAAAA &&
		testkit.DoWebUIReq(t, srv, http.MethodPost, "/api/dns/block-aaaa", `{"enabled":true}`).Code != http.StatusOK &&
		strings.Join(webui.DnsSwitchArgs(map[string]any{"engine": "smartdns", "forceLowMemory": true}), " ") == "dns switch --engine smartdns --force-low-memory" &&
		strings.Join(webui.DnsSwitchArgs(map[string]any{"engine": "singbox"}), " ") == "dns switch --engine auto" &&
		strings.Contains(strings.Join(webui.DnsInstallArgs(map[string]any{"engine": "smartdns"}), " "), "--engine smartdns") &&
		!strings.Contains(strings.Join(webui.DnsInstallArgs(map[string]any{"engine": "singbox"}), " "), "singbox"), swRes)
	runReqs(t, srv, "", []rc{{http.MethodGet, "/api/dns/config-preview", nil, 200, []string{"force-AAAA-SOA yes"}}, {http.MethodGet, "/api/status", nil, 200, []string{`"dns"`, `"adguard"`}}})
	installStubSingBox(t)
	wDir := t.TempDir()
	wCfg := testkit.NewTempConfig(t, &config.Config{Gateway: config.GatewayConfig{WorkMode: config.WorkModeAudit}, DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5353}})
	wSB, wWork := filepath.Join(wDir, "config.json"), filepath.Join(wDir, "work-config.json")
	sbRaw := `{"outbounds":[{"type":"direct","tag":"direct"}],"dns":{"final":"dns_local","servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[{"type":"logical","mode":"and","rules":[{"rule_set":["geosite-ad1","geosite-ad2"]},{"invert":true,"domain_suffix":["sub-keep.example.com"]}],"action":"reject"}]},"route":{"final":"direct","rule_set":[{"tag":"geosite-ad1","type":"inline","rules":[{"domain_suffix":["ad1.invalid"]}]},{"tag":"geosite-ad2","type":"inline","rules":[{"domain_suffix":["ad2.invalid"]}]}],"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"direct"},{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"}]}}`
	writeFiles0600(t, map[string][]byte{wSB: []byte(sbRaw), wWork: []byte(sbRaw)})
	wSrv := newUI(t, withMockSmartDNS(wDir, true, nil), func(o *webui.Options) { o.ConfigPath, o.SingBoxConfigPath, o.SingBoxWorkConfigPath = wCfg, wSB, wWork })
	mustCode(t, wSrv, http.MethodPost, "/api/dns/whitelist", `{"domain":"sticker.example.com","action":"add"}`, http.StatusOK)
	chk(t, slices.Contains(loadCfg(t, wCfg).DNS.Whitelist, "sticker.example.com"), "wl cfg")
	hasAll(t, readStr(t, filepath.Join(wDir, "smartdns-rules.d", "whitelist.conf")), "sticker.example.com", "wxaintpcos.wxqcloud.qq.com.cn")
	hasAll(t, readStr(t, wSB), "sub-keep.example.com", "sticker.example.com")
	runReqs(t, wSrv, "", []rc{{http.MethodPost, "/api/dns/whitelist", `{"domain":"sticker.example.com","action":"remove"}`, 200, nil}, {http.MethodPost, "/api/audit/whitelist", `{"target":"audit-allow.example.com","action":"add"}`, 200, nil}})
	bgRec := mustResp(t, wSrv, http.MethodGet, "/api/dns/bypass-guard", nil, http.StatusOK, `"dot_doq"`, `"public_doh"`, `"sdk_httpdns"`, `"app_httpdns"`, `"bilibili"`, `"wechat"`, `"httpdnsmultiapivip.meituan.com"`, `"103.37.152.97/32"`)
	for _, rawL := range testkit.DecodeJSONMap(t, bgRec)["layers"].([]any) {
		l := rawL.(map[string]any)
		chk(t, (l["id"] == "app_httpdns") != (l["defaultEnabled"] == true || l["enabled"] == true), l)
	}
	runReqs(t, wSrv, "", []rc{
		{http.MethodPost, "/api/dns/bypass-guard", `{"enabled":true,"exemptSourceIps":["127.0.0.1"]}`, 400, nil}, {http.MethodPost, "/api/dns/bypass-guard", `{"enabled":true,"appGroups":{"nonexistent_evil":true}}`, 400, nil},
		{http.MethodPost, "/api/dns/bypass-guard", `{"enabled":true,"layers":{"dotDoq":true,"publicDoh":true,"sdkHttpdns":true,"appHttpdns":true},"appGroups":{"bilibili":true,"wechat":true},"exemptSourceIps":["192.0.2.151"]}`, 200, nil},
	})
	for _, p := range []string{wSB, wWork} {
		hasAll(t, readStr(t, p), "httpdns.bilivideo.com", "dns.weixin.qq.com.cn", "192.0.2.151/32")
	}
	mustCode(t, wSrv, http.MethodPost, "/api/dns/whitelist", `{"domain":"httpdns.bilivideo.com","action":"add"}`, http.StatusOK)
	hasAll(t, readStr(t, wSB), "sub-keep.example.com", "audit-allow.example.com")
	noSub(t, readStr(t, wSB), "sticker.example.com", "\"httpdns.bilivideo.com\",\n          \"httpdns.biliapi.net\"")
	prevSB, prevWork := constant.SingBoxConfigFile, constant.SingBoxWorkConfigFile
	constant.SingBoxConfigFile, constant.SingBoxWorkConfigFile = filepath.Join(wDir, "etc-sb", "config.json"), filepath.Join(wDir, "work-sb", "config.json")
	t.Cleanup(func() { constant.SingBoxConfigFile, constant.SingBoxWorkConfigFile = prevSB, prevWork })
	writeFiles0600(t, map[string][]byte{constant.SingBoxConfigFile: []byte(sbRaw), constant.SingBoxWorkConfigFile: []byte(sbRaw)})
	defSrv := newUI(t, withMockSmartDNS(filepath.Join(wDir, "sd2"), true, nil), func(o *webui.Options) { o.ConfigPath = wCfg })
	mustCode(t, defSrv, http.MethodPost, "/api/dns/whitelist", `{"domain":"work-sync.example.com","action":"add"}`, http.StatusOK)
	hasAll(t, readStr(t, constant.SingBoxWorkConfigFile), "work-sync.example.com")
	for _, tc := range []struct {
		mode, ip string
		want     bool
	}{{gateway.ModeMain, "", true}, {gateway.ModeSide, "192.168.1.1", false}} {
		s := newUI(t, withMockSmartDNS(t.TempDir(), true, nil), func(o *webui.Options) {
			o.ConfigPath, o.GatewayProberForTest = testkit.NewTempConfig(t, &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS}, Gateway: config.GatewayConfig{Mode: tc.mode, MainRouterIP: tc.ip}}), gwTopo("", "", "192.168.1.1", "")
		})
		chk(t, slices.ContainsFunc(doJSON[localdns.OverviewSnapshot](t, s, http.MethodGet, "/api/dns/overview", nil).UpstreamPresets, func(p adguard.UpstreamPreset) bool {
			return p.Address == "udp://192.168.1.1:53" && p.Protocol == "Gateway"
		}) == tc.want, tc.mode)
	}
	var mu sync.Mutex
	prot, durMs, cleared := true, int64(0), false
	rewrites, userRules, filters := []adguard.RewriteEntry{{Domain: "router.lan", Answer: "192.168.1.1"}}, []string{"@@||sub.example.com^$important", "! >>> singctl-audit-blocklist start >>>", "||tracker.example.com^$important", "! <<< singctl-audit-blocklist end <<<"}, []map[string]any{{"id": 1, "enabled": true, "name": "AdGuard DNS filter", "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", "rules_count": 61234}}
	mockAGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "root" || p != "TestSecretPass12" {
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		static := map[string]string{"/control/stats": `{"num_dns_queries":1000,"num_blocked_filtering":185,"avg_processing_time":0.0115,"top_blocked_domains":[{"ad.example.com":88}]}`, "/control/dns_info": `{"upstream_dns":["https://223.5.5.5/dns-query"],"upstream_mode":"parallel"}`}
		if body, ok := static[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		switch r.URL.Path {
		case "/control/status":
			encJSON(w, map[string]any{"version": "v0.107.59", "running": true, "protection_enabled": prot, "protection_disabled_duration": durMs})
		case "/control/filtering/status":
			encJSON(w, map[string]any{"enabled": true, "filters": filters, "user_rules": userRules})
		case "/control/filtering/set_rules":
			var b struct{ Rules []string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			userRules = b.Rules
		case "/control/filtering/add_url":
			m := decBodyMap(r)
			filters = append(filters, map[string]any{"id": 2, "enabled": true, "name": m["name"], "url": m["url"]})
		case "/control/protection":
			m := decBodyMap(r)
			prot, _ = m["enabled"].(bool)
			if d, ok := m["duration"].(float64); ok {
				durMs = int64(d)
			}
		case "/control/cache_clear":
			cleared = true
		case "/control/rewrite/list":
			encJSON(w, rewrites)
		case "/control/rewrite/add":
			var e adguard.RewriteEntry
			_ = json.NewDecoder(r.Body).Decode(&e)
			rewrites = append(rewrites, e)
		}
	}))
	defer mockAGH.Close()
	parsedURL, _ := url.Parse(mockAGH.URL)
	aDir := t.TempDir()
	fakeBin, aghCfg, sbCfg := filepath.Join(aDir, "AdGuardHome"), filepath.Join(aDir, "AdGuardHome.yaml"), filepath.Join(aDir, "singbox.json")
	_ = os.WriteFile(fakeBin, []byte("#!/bin/sh\necho 'AdGuard Home, version v0.107.59'\n"), 0755)
	hash, _ := config.HashPassword("TestSecretPass12")
	writeFiles0600(t, map[string][]byte{aghCfg: []byte("http:\n  address: " + parsedURL.Host + "\nusers:\n  - name: root\n    password: " + hash + "\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: 5353\n"), sbCfg: []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]}}`)})
	aCfgPath := testkit.NewTempConfig(t, &config.Config{Subs: []config.Subscription{{Name: "Main", URL: "https://sub.example.com/api/v1"}}, DNS: config.ClientDNSConfig{DNSPort: 5353, WebPort: 3000, Username: "root", Password: "TestSecretPass12"}})
	aSrv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.AdGuardBinPath, o.AdGuardConfigPath = aCfgPath, sbCfg, fakeBin, aghCfg
	})
	snap := doJSON[adguard.OverviewSnapshot](t, aSrv, http.MethodGet, "/api/adguard", nil)
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer sk-test-key" {
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"antigravity/gemini-3.8-flash"}]}`))
	}))
	defer mockLLM.Close()
	runReqs(t, aSrv, "", []rc{
		{http.MethodPost, "/api/adguard/protection", `{"enabled":false,"durationMinutes":5}`, 200, nil}, {http.MethodPost, "/api/adguard/whitelist", `{"domain":"ad.example.com","action":"add"}`, 200, nil},
		{http.MethodPost, "/api/adguard/rewrites", `{"action":"add","domain":"nas.lan","answer":"192.168.1.10"}`, 200, nil}, {http.MethodPost, "/api/adguard/filters", `{"action":"toggle","url":"https://anti-ad.net/easylist.txt","name":"Anti-AD","enabled":true}`, 200, nil},
		{http.MethodPost, "/api/adguard/cache/clear", `{}`, 200, nil}, {http.MethodPost, "/api/adguard/upstreams", `{"upstreams":["https://dns.alidns.com/dns-query","tls://1.12.12.12","tls://dot.pub","tls://dot.onedns.net"],"upstreamMode":"parallel"}`, 200, []string{"tls://dot.onedns.net", "OneDNS"}},
		{http.MethodPost, "/api/adguard/upstreams", `{"upstreams":["tls://dot.onedns.net"]}`, 400, nil}, {http.MethodPost, "/api/adguard/upstreams", `{"upstreams":["https://127.0.0.1/dns-query"]}`, 400, nil},
		{http.MethodPost, "/api/audit/ai-models", map[string]any{"baseUrl": mockLLM.URL, "apiKey": "sk-test-key"}, 200, []string{`"ok":true`, "antigravity/gemini-3.8-flash"}},
	})
	badAI := mustCode(t, aSrv, http.MethodPost, "/api/audit/ai-models", map[string]any{"baseUrl": mockLLM.URL, "apiKey": "wrong"}, http.StatusOK).Body.String()
	chk(t, snap.Installed && snap.SingBoxLinked && snap.Stats.NumDNSQueries == 1000 && snap.AuditManagedCount == 1 && !prot && durMs == 300000 &&
		slices.Contains(userRules, "@@||ad.example.com^$important") && slices.Contains(userRules, "||tracker.example.com^$important") && len(rewrites) == 2 && cleared && !strings.Contains(badAI, `"ok":true`), "ag/ai ops")
	for _, tc := range []struct {
		tot, av     uint64
		wantBlocked bool
		sub         string
	}{{224 * mib, 120 * mib, true, "sing-box 纯 IP DoH + geosite-ad1"}, {491040 * 1024, 210260 * 1024, true, "可用内存不足"}, {2048 * mib, 1500 * mib, false, ""}} {
		d := t.TempDir()
		fakeExe, argsOut := filepath.Join(d, "fake-singctl.sh"), filepath.Join(d, "invoked-args.txt")
		_ = os.WriteFile(fakeExe, []byte("#!/bin/sh\necho \"$@\" > "+argsOut+"\nexit 0\n"), 0755)
		lmSrv := newUI(t, withMockSmartDNS(d, false, nil), func(o *webui.Options) {
			o.SingBoxConfigPath, o.ExecutablePath, o.AdGuardMemInfoForTest = filepath.Join(d, "no-sb.json"), fakeExe, memFixed(tc.tot, tc.av)
		})
		gotB, _ := doMap(t, lmSrv, http.MethodGet, "/api/adguard", nil)["lowMemoryBlocked"].(bool)
		stB, _ := doMap(t, lmSrv, http.MethodGet, "/api/status", nil)["adguard"].(map[string]any)["lowMemoryBlocked"].(bool)
		act := testkit.DoWebUIReq(t, lmSrv, http.MethodPost, "/api/action", `{"name":"dns-install"}`)
		chk(t, gotB == tc.wantBlocked && stB == tc.wantBlocked, tc.tot)
		if tc.wantBlocked {
			testkit.CheckResp(t, act, http.StatusOK, tc.sub, `"code":1`)
			_, stErr := os.Stat(argsOut)
			mustCode(t, lmSrv, http.MethodPost, "/api/action", `{"name":"dns-install","params":{"forceLowMemory":true}}`, http.StatusOK)
			chk(t, os.IsNotExist(stErr) && strings.Contains(readStr(t, argsOut), "--force-low-memory"), "force")
		} else {
			testkit.CheckResp(t, act, http.StatusOK, `"code":0`)
		}
	}
}

func TestBackupCryptoExportCrossHardwareRollbackAndSmartDNS(t *testing.T) {
	encPayload := func(pass string, mut func(*webui.ClientBackupPayload)) string {
		pl := webui.ClientBackupPayload{Version: "1.15.0", ExportedAt: "2026-11-22T12:00:00Z", SingctlYAML: "subs:\n  - name: main\n    url: https://sub.example.com/sub\n", GroupsYAML: "version: 1\nmode: merge\ngroups:\n  - name: \"#HK\"\n    type: urltest\n    match: [\"@hk\"]\n"}
		mut(&pl)
		b, err := webui.EncryptClientBackupBundle(pass, pl)
		ok(t, err)
		return string(b)
	}
	rsTar := buildTestTarGz(t, []tarSpec{{name: "geosite-cn.srs", body: []byte("SRS\x02dummy-cn")}, {name: "manifest.json", body: []byte(`{"geosite-cn":{"url":"https://example.com/cn.srs"}}`)}})
	p := webui.ClientBackupPayload{Version: "1.14.200", ExportedAt: "2026-11-22T12:00:00Z", SingctlYAML: "subs:\n  - name: main\n    url: https://sub.example.com/api?token=testtoken\n", GroupsYAML: "version: 1\nmode: merge\ngroups:\n  - name: \"#HK\"\n    type: urltest\n    match: [\"@hk\"]\n", SingBoxBaseJSON: `{"log":{"level":"warn"}}`, RuleSetsTarGz: rsTar, RuleSetCount: 1}
	_, sErr := webui.EncryptClientBackupBundle("1234567", p)
	envBytes, err := webui.EncryptClientBackupBundle("GatewayPass#2026", p)
	var m map[string]any
	_ = json.Unmarshal(envBytes, &m)
	mkBadEnv := func(f, ct string) []byte {
		b, _ := json.Marshal(map[string]any{"format": f, "iterations": m["iterations"], "salt": m["salt"], "nonce": m["nonce"], "ciphertext": ct})
		return b
	}
	for _, tc := range []struct {
		pass string
		raw  []byte
	}{{"WrongPass#2026", envBytes}, {"GatewayPass#2026", mkBadEnv(m["format"].(string), "AAAA"+m["ciphertext"].(string)[4:])}, {"GatewayPass#2026", mkBadEnv("SINGCTL-CLIENT-BAK-V1", m["ciphertext"].(string))}, {"GatewayPass#2026", mkBadEnv("SINGCTL-BAK-V1", m["ciphertext"].(string))}} {
		_, e := webui.DecryptClientBackupBundle(tc.pass, tc.raw)
		chk(t, e != nil, "decrypt fail")
	}
	dec, decErr := webui.DecryptClientBackupBundle("GatewayPass#2026", envBytes)
	noSub(t, string(envBytes), "sub.example.com", "testtoken")
	chk(t, sErr != nil && err == nil && m["format"] == "SINGCTL-CLIENT-BAK-V2" && decErr == nil && dec.SingctlYAML == p.SingctlYAML && bytes.Equal(dec.RuleSetsTarGz, p.RuleSetsTarGz), err, decErr)
	srcDir := t.TempDir()
	srcCfg, srcGroups, srcAgh, srcSBDir := filepath.Join(srcDir, "singctl.yaml"), filepath.Join(srcDir, "groups.yaml"), filepath.Join(srcDir, "AdGuardHome.yaml"), filepath.Join(srcDir, "sb")
	srcSB := filepath.Join(srcSBDir, "config.json")
	srcBase, srcRSDir := singbox.BaseSnapshotPath(srcSB), filepath.Join(srcSBDir, "rule_sets")
	sbJSON := buildValidTestSingBoxWithAdGuardAndAd2(t, srcSBDir, true, true)
	writeFiles0600(t, map[string][]byte{
		srcCfg: []byte("subs:\n  - name: main\n    url: https://sub.example.com/client?token=testtoken123\n"), srcGroups: []byte("version: 1\nmode: merge\ngroups:\n  - name: \"#HK\"\n    type: urltest\n    match: [\"@hk\"]\n"),
		srcAgh: []byte("dns:\n  port: 5353\n"), srcSB: []byte(sbJSON), srcBase: []byte(sbJSON),
		filepath.Join(srcRSDir, "geosite-ad1.srs"): []byte("SRS\x02ad1"), filepath.Join(srcRSDir, "geosite-ad2.srs"): []byte("SRS\x02ad2"), filepath.Join(srcRSDir, "singctl-pcdn.srs"): []byte("SRS\x02pcdn"),
		filepath.Join(srcRSDir, "singctl-pcdn.srs.sha256"): []byte("abcdef1234567890\n"), filepath.Join(srcRSDir, "manifest.json"): []byte(`{"geosite-ad1":{"url":"https://example.com/ad1.srs"}}`), filepath.Join(srcRSDir, "ignored.txt"): []byte("no"),
	})
	_ = os.Symlink(filepath.Join(srcRSDir, "geosite-ad1.srs"), filepath.Join(srcRSDir, "symlink.srs"))
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.AdGuardConfigPath, o.Version, o.Listen = srcCfg, srcSB, srcAgh, "v1.15.0", "127.0.0.1:0"
	})
	expM := testkit.DecodeJSONMap(t, mustResp(t, srv, http.MethodPost, "/api/backup/export", `{"passphrase":"StrongGateway#2026"}`, http.StatusOK, `"ok":true`, `"hasSingctlCfg":true`, `"hasGroups":true`, `"hasAdGuard":true`, `"hasSingBox":true`, `"hasSingBoxBase":true`, `"ruleSetCount":3`))
	payload, err := webui.DecryptClientBackupBundle("StrongGateway#2026", []byte(expM["data"].(string)))
	ok(t, err)
	gzr, _ := gzip.NewReader(bytes.NewReader(payload.RuleSetsTarGz))
	tr := tar.NewReader(gzr)
	var archived []string
	for hdr, err := tr.Next(); err == nil; hdr, err = tr.Next() {
		archived = append(archived, hdr.Name)
	}
	_ = gzr.Close()
	slices.Sort(archived)
	noRS := testkit.DecodeJSONMap(t, mustResp(t, srv, http.MethodPost, "/api/backup/export", `{"passphrase":"StrongGateway#2026","includeRuleSets":false}`, http.StatusOK, `"hasSingBoxBase":true`, `"ruleSetCount":0`))
	pNoRS, _ := webui.DecryptClientBackupBundle("StrongGateway#2026", []byte(noRS["data"].(string)))
	chk(t, !strings.Contains(strings.ToUpper(expM["message"].(string)), "V2") && slices.Equal(archived, []string{"geosite-ad1.srs", "geosite-ad2.srs", "manifest.json", "singctl-pcdn.srs", "singctl-pcdn.srs.sha256"}) && len(pNoRS.RuleSetsTarGz) == 0, archived)
	tooMany := make([]tarSpec, 201)
	for i := range 201 {
		tooMany[i] = tarSpec{name: fmt.Sprintf("rs-%03d.srs", i), body: []byte("SRS\x02x")}
	}
	installStubSingBox(t)
	for _, tc := range [][]tarSpec{
		{{name: "../evil.srs", body: []byte("x")}}, {{name: "/etc/a.srs", body: []byte("x")}}, {{name: "sub/a.srs", body: []byte("x")}},
		{{name: "a.srs", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}}, {{name: "a.srs", typeflag: tar.TypeLink, linkname: "/etc/passwd"}},
		{{name: "evil.sh", body: []byte("rm")}}, {{name: "manifest.json", body: []byte("{bad")}}, tooMany, {{name: "bomb.srs", body: bytes.Repeat([]byte{0}, 33*1024*1024)}},
	} {
		d, origCfg := t.TempDir(), "subs:\n  - name: keep\n    url: https://keep.example.com/sub\n"
		cPath, sbP := testkit.NewTempConfigYAML(t, origCfg), filepath.Join(d, "sb", "config.json")
		envStr := encPayload("SecurityPass#2026", func(pl *webui.ClientBackupPayload) {
			pl.SingctlYAML, pl.RuleSetsTarGz, pl.RuleSetCount = "subs:\n  - name: atk\n    url: https://a.example.com/s\n", buildTestTarGz(t, tc), len(tc)
		})
		mustCode(t, newUI(t, func(o *webui.Options) { o.ConfigPath, o.SingBoxConfigPath, o.Listen = cPath, sbP, "127.0.0.1:0" }), http.MethodPost, "/api/backup/restore", map[string]any{"passphrase": "SecurityPass#2026", "data": envStr}, http.StatusBadRequest)
		_, rsErr := os.Stat(filepath.Join(filepath.Dir(sbP), "rule_sets"))
		chk(t, readStr(t, cPath) == origCfg && os.IsNotExist(rsErr), tc[0].name)
	}
	mkBakSrv := func(c, sb, agh, aghBin string, ram uint64, mut ...func(*webui.Options)) *webui.Server {
		return newUI(t, append([]func(*webui.Options){func(o *webui.Options) {
			o.ConfigPath, o.SingBoxConfigPath, o.AdGuardConfigPath, o.AdGuardBinPath, o.AdGuardMemInfoForTest = c, sb, agh, aghBin, memFixed(ram, 0)
		}}, mut...)...)
	}
	rsTar2 := buildTestTarGz(t, []tarSpec{{name: "geosite-ad1.srs", body: []byte("SRS\x02ad1")}, {name: "geosite-ad2.srs", body: []byte("SRS\x02ad2")}, {name: "geosite-cn.srs", body: []byte("SRS\x02cn")}, {name: "manifest.json", body: []byte(`{"geosite-cn":{"url":"https://example.com/cn.srs"}}`)}})
	envCross := encPayload("MigratePass#2026", func(pl *webui.ClientBackupPayload) {
		pl.SingctlYAML, pl.AdGuardYAML, pl.SingBoxConfigJSON, pl.SingBoxBaseJSON, pl.RuleSetsTarGz, pl.RuleSetCount = "low_memory: auto\nsubs:\n  - name: main\n    url: https://sub.example.com/sub\n", "dns:\n  port: 5353\n", sbJSON, sbJSON, rsTar2, 3
	})
	dLow, dHi := t.TempDir(), t.TempDir()
	cLow, aLow, sbLow := filepath.Join(dLow, "singctl.yaml"), filepath.Join(dLow, "agh/AdGuardHome.yaml"), filepath.Join(dLow, "sb/config.json")
	rLow := testkit.DecodeJSONMap(t, mustResp(t, mkBakSrv(cLow, sbLow, aLow, filepath.Join(dLow, "missing-agh"), 256<<20), http.MethodPost, "/api/backup/restore", map[string]any{"passphrase": "MigratePass#2026", "data": envCross}, http.StatusOK, `"ok":true`, `"ruleSetCount":2`))
	testkit.AssertPerm0600(t, cLow, config.GroupsPathForConfig(cLow), aLow, sbLow, singbox.BaseSnapshotPath(sbLow))
	_, ad2Err := os.Stat(filepath.Join(dLow, "sb/rule_sets/geosite-ad2.srs"))
	chk(t, len(rLow["adaptations"].([]any)) >= 2 && os.IsNotExist(ad2Err), rLow)
	for _, p := range []string{sbLow, singbox.BaseSnapshotPath(sbLow)} {
		raw := readStr(t, p)
		linked, _ := singbox.InspectSingBoxDNSLocal(p)
		doc, _ := sboption.ParseDocument([]byte(raw))
		chk(t, !linked && !strings.Contains(raw, "geosite-ad2") && strings.Contains(raw, "geosite-ad1") && slices.ContainsFunc(doc.DNS.Servers, func(s sboption.DNSServer) bool {
			return s.Tag == "dns_local" && s.Type == "udp" && s.ServerPort == 53 && s.Server != "127.0.0.1"
		}), p)
	}
	aghBin, sbHi := filepath.Join(dHi, "AdGuardHome"), filepath.Join(dHi, "sb/config.json")
	_ = os.WriteFile(aghBin, []byte("#!/bin/sh\nexit 0\n"), 0755)
	rHi := testkit.DecodeJSONMap(t, mustResp(t, mkBakSrv(filepath.Join(dHi, "singctl.yaml"), sbHi, filepath.Join(dHi, "agh/AdGuardHome.yaml"), aghBin, 2048<<20), http.MethodPost, "/api/backup/restore", map[string]any{"passphrase": "MigratePass#2026", "data": envCross}, http.StatusOK, `"ok":true`, `"ruleSetCount":3`))
	ads, _ := rHi["adaptations"].([]any)
	linked, port := singbox.InspectSingBoxDNSLocal(sbHi)
	chk(t, len(ads) == 0 && linked && port == 5353, rHi, linked, port)
	dLive := t.TempDir()
	liveSB := filepath.Join(dLive, "config.json")
	var liveDoc map[string]any
	_ = json.Unmarshal([]byte(buildValidTestSingBoxWithAdGuardAndAd2(t, dLive, false, false)), &liveDoc)
	liveDoc["experimental"] = map[string]any{"clash_api": map[string]any{"external_controller": "127.0.0.1:9090", "secret": "live-secret-keep"}, "cache_file": map[string]any{"enabled": true, "path": filepath.Join(dLive, "cache.db")}}
	lb, _ := json.Marshal(liveDoc)
	testkit.WriteFile0600(t, liveSB, lb)
	envLive := encPayload("LivePass#2026", func(pl *webui.ClientBackupPayload) {
		pl.SingBoxConfigJSON = buildValidTestSingBoxWithAdGuardAndAd2(t, dLive, false, false)
	})
	mustCode(t, mkBakSrv(testkit.NewTempConfigYAML(t, "subs:\n  - name: old\n    url: https://old.example.com/sub\n"), liveSB, filepath.Join(dLive, "AdGuardHome.yaml"), "", 2048<<20), http.MethodPost, "/api/backup/restore", map[string]any{"passphrase": "LivePass#2026", "data": envLive}, http.StatusOK)
	groups, _ := singbox.InspectClientRoutingOutbounds(readStr(t, liveSB))
	chk(t, strings.Contains(readStr(t, liveSB), "live-secret-keep") && slices.ContainsFunc(groups, func(g singbox.ClientRoutingGroupInfo) bool { return g.Tag == "#HK" }), "live")
	dRB := t.TempDir()
	cRB, aRB, sbDirRB := filepath.Join(dRB, "singctl.yaml"), filepath.Join(dRB, "AdGuardHome.yaml"), filepath.Join(dRB, "sb")
	sbRB, rsDirRB := filepath.Join(sbDirRB, "config.json"), filepath.Join(sbDirRB, "rule_sets")
	writeFiles0600(t, map[string][]byte{cRB: []byte("subs:\n  - name: orig\n    url: https://orig.example.com/sub\n"), aRB: []byte("http:\n  address: 127.0.0.1:3000\n"), sbRB: []byte(`{"log":{"level":"info"}}`), filepath.Join(rsDirRB, "keep.srs"): []byte("SRS\x02orig")})
	badRS := buildTestTarGz(t, []tarSpec{{name: "geosite-cn.srs", body: []byte("SRS\x02new")}, {name: "manifest.json", body: []byte(`{"geosite-cn":{"url":"https://example.com/cn.srs"}}`)}})
	envRB := encPayload("RollbackPass#2026", func(pl *webui.ClientBackupPayload) {
		pl.SingctlYAML, pl.AdGuardYAML, pl.SingBoxConfigJSON, pl.RuleSetsTarGz, pl.RuleSetCount = "subs:\n  - name: bad\n    url: https://bad.example.com/sub\n", "http:\n  address: 127.0.0.1:9999\n", `{"outbounds":[{"type":"nonexistent_proto_trigger_check_fail","tag":"bad"}]}`, badRS, 1
	})
	mustCode(t, mkBakSrv(cRB, sbRB, aRB, "", 2048<<20), http.MethodPost, "/api/backup/restore", map[string]any{"passphrase": "RollbackPass#2026", "data": envRB}, http.StatusBadRequest)
	_, newRSErr := os.Stat(filepath.Join(rsDirRB, "geosite-cn.srs"))
	chk(t, strings.Contains(readStr(t, cRB), "orig") && strings.Contains(readStr(t, aRB), "3000") && readStr(t, sbRB) == `{"log":{"level":"info"}}` && readStr(t, filepath.Join(rsDirRB, "keep.srs")) == "SRS\x02orig" && os.IsNotExist(newRSErr), "rollback")
	sdDir := t.TempDir()
	sdC, sdSB, sdConf := filepath.Join(sdDir, "src-singctl.yaml"), filepath.Join(sdDir, "src-sb.json"), filepath.Join(sdDir, "src-smartdns.conf")
	writeFiles0600(t, map[string][]byte{sdC: []byte("dns:\n  engine: smartdns\n  dns_port: 5353\n"), sdSB: []byte(buildValidTestSingBoxWithAdGuardAndAd2(t, sdDir, true, false)), sdConf: []byte("bind 127.0.0.1:5353\nserver-https https://223.5.5.5/dns-query\n")})
	sdSrv := newUI(t, withMockSmartDNS(sdDir, false, nil), func(o *webui.Options) { o.ConfigPath, o.SingBoxConfigPath, o.SmartDNSConfigPath = sdC, sdSB, sdConf })
	sdData, _ := testkit.DecodeJSONMap(t, mustResp(t, sdSrv, http.MethodPost, "/api/backup/export", `{"passphrase":"BackupPass2026!","includeRuleSets":false}`, http.StatusOK, `"hasSmartDNS":true`))["data"].(string)
	dstDir, noneDir := filepath.Join(sdDir, "dst-smartdns"), filepath.Join(sdDir, "dst-none")
	_ = os.MkdirAll(dstDir, 0755)
	dstSB, dstConf, noneSB := filepath.Join(dstDir, "config.json"), filepath.Join(dstDir, "smartdns.conf"), filepath.Join(noneDir, "config.json")
	dstSrv := newUI(t, withMockSmartDNS(dstDir, true, nil), func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.AdGuardMemInfoForTest = filepath.Join(dstDir, "singctl.yaml"), dstSB, memFixed(480<<20, 205<<20)
	})
	noneSrv := newUI(t, withMockSmartDNS(noneDir, false, nil), func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath = filepath.Join(noneDir, "singctl.yaml"), noneSB
	})
	for _, s := range []*webui.Server{dstSrv, noneSrv} {
		mustCode(t, s, http.MethodPost, "/api/backup/restore", map[string]any{"passphrase": "BackupPass2026!", "data": sdData}, http.StatusOK)
	}
	lSD, pSD := singbox.InspectSingBoxDNSLocal(dstSB)
	noneDoc, _ := sboption.ParseDocument([]byte(readStr(t, noneSB)))
	chk(t, strings.Contains(readStr(t, dstConf), "server-https https://223.5.5.5/dns-query") && lSD && pSD == 5353 && noneDoc.DNS.Optimistic != nil && !*noneDoc.DNS.Optimistic && noneDoc.DNS.DisableCache != nil && *noneDoc.DNS.DisableCache, lSD, pSD)
}

func TestBrowserDoHCheck_ScenariosAndTwoPhase(t *testing.T) {
	edns := func(cc, isp string) func(context.Context) (*netdiag.DNSResolverProfile, error) {
		return func(context.Context) (*netdiag.DNSResolverProfile, error) {
			return &netdiag.DNSResolverProfile{IP: "198.51.100.1", CountryCode: cc, ISP: isp}, nil
		}
	}
	clash := func(list ...webui.BrowserDoHClashConn) func(context.Context) ([]webui.BrowserDoHClashConn, error) {
		return func(context.Context) ([]webui.BrowserDoHClashConn, error) { return list, nil }
	}
	post := func(h *webui.BrowserDoHTestHooks, payload string) webui.BrowserDoHCheckResponse {
		return doJSON[webui.BrowserDoHCheckResponse](t, newUI(t, func(o *webui.Options) { o.BrowserDoHForTest = h }), http.MethodPost, "/api/dns/browser-doh", payload)
	}
	ednsG, ednsCF := edns("US", "Google LLC"), edns("SG", "Cloudflare, Inc.")
	cf1, cf2 := webui.BrowserDoHClashConn{SourceIP: "192.168.1.99", DestIP: "1.1.1.1", DestPort: "443", Host: "cloudflare-dns.com", Network: "tcp"}, webui.BrowserDoHClashConn{SourceIP: "fd00:1::50", DestIP: "1.1.1.1", DestPort: "443", Network: "tcp"}
	r1 := post(&webui.BrowserDoHTestHooks{ClientIP: "100.64.0.10"}, `{}`)
	r2 := post(&webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", GatewayEDNSProber: ednsG, ClashConnections: clash(webui.BrowserDoHClashConn{SourceIP: "192.168.1.50", DestIP: "8.8.8.8", DestPort: "443", Host: "dns.google", Network: "tcp", Rule: "RuleSet"})}, `{"browserSamples":[{"dnsIp":"203.0.113.8","countryCode":"US","isp":"Google LLC"}],"browserProbeAttempted":2,"browserProbeFailed":0}`)
	r3 := post(&webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", PeerIPsForMAC: func(string) []string { return []string{"fd00:1::50"} }, ClashConnections: clash(cf1, cf2), GatewayEDNSProber: ednsCF}, `{"browserProbeAttempted":2,"browserProbeFailed":0}`)
	chk(t, r1.Status == "skipped_remote" && r1.ViaTailscale && !r1.IsLANClient &&
		post(&webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", GatewayEDNSProber: ednsG, ClashConnections: clash(webui.BrowserDoHClashConn{SourceIP: "192.168.1.50", DestIP: "198.51.100.20", DestPort: "443", Host: "api.example.com", Network: "tcp", Rule: "Match", Chains: []string{"#VPS"}})}, `{"browserSamples":[{"dnsIp":"203.0.113.8","country":"US","countryCode":"US","isp":"Google Public DNS"}],"browserProbeAttempted":2,"browserProbeFailed":0}`).Status == "clean" &&
		r2.Status == "detected" && r2.Confidence == "high" && r2.DetectedProvider == "Google Public DoH" && len(r2.MatchedEndpoints) == 1 &&
		r3.Status == "detected" && r3.DetectedProvider == "Cloudflare DoH" && r3.MatchedEndpoints[0].SourceIP == "fd00:1::50" &&
		post(&webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", GatewayEDNSProber: ednsCF, ClashConnections: clash(cf1)}, `{"browserProbeAttempted":2,"browserProbeFailed":0}`).Status == "clean" &&
		post(&webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", ClashConnections: clash(), GatewayEDNSProber: edns("JP", "Cloudflare, Inc.")}, `{"browserSamples":[],"browserProbeAttempted":2,"browserProbeFailed":2}`).Status == "detected" &&
		post(&webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", ClashConnections: clash(), GatewayEDNSProber: ednsG}, `{"browserSamples":[{"dnsIp":"203.0.113.9","countryCode":"CH","isp":"Quad9"}],"browserProbeAttempted":2,"browserProbeFailed":0}`).Status == "suspected", "scenarios")
	conns := []webui.BrowserDoHClashConn{{ID: "c1", Upload: 2652, Download: 3296, SourceIP: "192.168.1.50", DestIP: "8.8.4.4", DestPort: "443", Host: "dns.google", Network: "tcp"}, {ID: "c2", Upload: 4992, Download: 10171, SourceIP: "192.168.1.50", DestIP: "8.8.4.4", DestPort: "443", Host: "dns.google", Network: "tcp"}}
	mk2P := func(fn func() []webui.BrowserDoHClashConn) *webui.Server {
		return newUI(t, func(o *webui.Options) {
			o.BrowserDoHForTest = &webui.BrowserDoHTestHooks{ClientIP: "192.168.1.50", GatewayEDNSProber: ednsG, ClashConnections: func(context.Context) ([]webui.BrowserDoHClashConn, error) { return fn(), nil }}
		})
	}
	srv2P := mk2P(func() []webui.BrowserDoHClashConn { return conns })
	for _, tc := range []struct {
		up, down int64
		st, conf string
	}{{0, 0, "clean", ""}, {12, 12, "clean", ""}, {548, 804, "detected", "high"}} {
		b := doJSON[webui.BrowserDoHCheckResponse](t, srv2P, http.MethodPost, "/api/dns/browser-doh", `{"phase":"begin"}`)
		conns[0].Upload, conns[0].Download = conns[0].Upload+tc.up, conns[0].Download+tc.down
		f := doJSON[webui.BrowserDoHCheckResponse](t, srv2P, http.MethodPost, "/api/dns/browser-doh", `{"phase":"finish","probeId":"`+b.ProbeID+`","browserSamples":[{"dnsIp":"203.0.113.8","countryCode":"US","isp":"Google LLC"}],"browserProbeAttempted":3,"browserProbeFailed":0}`)
		chk(t, f.Status == tc.st && (tc.conf == "" || f.DetectedProvider == "Google Public DoH") && (tc.st != "clean" || f.IdleLeftoverCount == 2), tc, f)
	}
	var newConns []webui.BrowserDoHClashConn
	srvNew := mk2P(func() []webui.BrowserDoHClashConn { return newConns })
	b4 := doJSON[webui.BrowserDoHCheckResponse](t, srvNew, http.MethodPost, "/api/dns/browser-doh", `{"phase":"begin"}`)
	newConns = append(newConns, webui.BrowserDoHClashConn{ID: "c-cf", Upload: 320, Download: 410, SourceIP: "192.168.1.50", DestIP: "1.1.1.1", DestPort: "443", Host: "cloudflare-dns.com", Network: "tcp"})
	f4 := doJSON[webui.BrowserDoHCheckResponse](t, srvNew, http.MethodPost, "/api/dns/browser-doh", `{"phase":"finish","probeId":"`+b4.ProbeID+`","browserProbeAttempted":3,"browserProbeFailed":0}`)
	chk(t, f4.Status == "detected" && f4.Confidence == "high" && f4.DetectedProvider == "Cloudflare DoH", f4)
}
