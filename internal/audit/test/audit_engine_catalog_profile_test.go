// 文件职责：合并覆盖非线性评分引擎、应用识别词典（内置基线/热重载/并发）、设备画像（降噪/会话/7天持久化/脱敏AI摘要）测试。
package audit_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

type (
	customPortDetector    struct{}
	customPrivacyDetector struct{}
)

func (customPortDetector) Name() string { return "custom_port_probe" }
func (customPortDetector) Evaluate(f *audit.FlowRecord) (float64, string) {
	if f.DestPort == 4444 {
		return 6.5, "自定义算子: 命中高危端口 4444"
	}
	return 0, ""
}
func (customPrivacyDetector) Name() string { return "custom_privacy_probe" }
func (customPrivacyDetector) ProjectAxes(*audit.FlowRecord) audit.AxisWeights {
	return audit.AxisWeights{Privacy: 1.0}
}
func (customPrivacyDetector) Evaluate(f *audit.FlowRecord) (float64, string) {
	if f != nil && f.Target == "tracker.example.com" {
		return 28.0, "自定义算子: 隐私行为上报"
	}
	return 0, ""
}

func TestNonlinearEngine_DetectorsAxesClustersAndCIDR(t *testing.T) {
	t.Parallel()
	var parsed audit.DecompiledSRS
	chk(t, json.Unmarshal([]byte(`{"version":2,"rules":[{"domain":"yt3.googleusercontent.com","domain_suffix":["googlevideo.com","youtube.com"],"domain_keyword":"youtube","ip_cidr":"203.0.113.0/24"}]}`), &parsed) == nil && len(parsed.Rules[0].DomainSuffix) == 2 && len(parsed.Rules[0].IPCIDR) == 1, "DecompiledSRS")
	eng := audit.NewNonlinearEngine(&config.Config{})
	eng.RegisterDetector(customPortDetector{})
	eng.RegisterDetector(customPrivacyDetector{})
	portF, privF := &audit.FlowRecord{Target: "probe.example.com", DestPort: 4444}, &audit.FlowRecord{Target: "tracker.example.com", DestPort: 443}
	eng.EvaluateFlow(portF)
	eng.EvaluateFlow(privF)
	builtin := audit.NewNonlinearEngine(&config.Config{})
	pcdnF := &audit.FlowRecord{Target: "pcdn.example.com", DestPort: 443, UploadBytes: 512 * 1024, DownloadBytes: 64 * 1024}
	trackerF := &audit.FlowRecord{Target: "telemetry.example.com", DestPort: 443, UploadBytes: 16 * 1024, DownloadBytes: 64 * 1024}
	beaconF := &audit.FlowRecord{Target: "heartbeat.example.com", DestPort: 443, ConnCount: 20, IntervalCV: 0.05, UploadBytes: 16 * 1024}
	slow := audit.FlowRecord{DeviceIP: "192.168.1.60", DeviceRole: "iot", Target: "erv-cloud.example.com", DestPort: 443, Network: "tcp", UploadBytes: 306 * 1024 * 1024, DownloadBytes: 96 * 1024 * 1024, ConnCount: 55, ActiveConns: 1, ActiveSpanSec: 10 * 24 * 3600, NightHits: 5}
	burst := slow
	burst.ActiveSpanSec = 600
	for _, f := range []*audit.FlowRecord{pcdnF, trackerF, beaconF, nil, &slow, &burst} {
		builtin.EvaluateFlow(f)
	}
	chk(t, portF.NonlinearFactors["custom_port_probe"] == 6.5 && slices.Contains(portF.Reasons, "自定义算子: 命中高危端口 4444") && privF.PrivacyScore > 0 && privF.DominantAxis == "privacy" &&
		pcdnF.PCDNKind != "" && pcdnF.SecurityScore > 0 && trackerF.PrivacyScore > 0 && beaconF.SecurityScore > 0 && beaconF.PrivacyScore > 0 &&
		slow.AvgUploadBps > 300 && slow.AvgUploadBps < 500 && slow.SecurityScore < 45 && strings.Contains(strings.Join(slow.Reasons, "|"), "均速") && burst.RiskScore >= 80 && burst.Threat == audit.ThreatHighRisk, "axes/slow")
	evalD := func(doms []string, port int, up, dn int64, ratio float64, conns, night int, fn func(string, *audit.FlowRecord)) {
		for _, d := range doms {
			f := &audit.FlowRecord{DeviceIP: "192.168.1.50", Target: d, DestPort: port, Network: "tcp", UploadBytes: up, DownloadBytes: dn, UploadRatio: ratio, ConnCount: conns, NightHits: night}
			builtin.EvaluateFlow(f)
			fn(d, f)
		}
	}
	evalD([]string{"sgminorshort.wechat.com", "sgshort.wechat.com", "sglong.wechat.com", "c2c.cdn.wechat.com", "szminorshort.weixin.qq.com", "wyw-pics.wxqcloud.qq.com.cn", "emoji.qpic.cn"}, 80, 512*1024, 64*1024, 8.0, 150, 12, func(d string, f *audit.FlowRecord) {
		chk(t, builtin.IsTrusted(d) && f.Threat != audit.ThreatHighRisk && f.Threat != audit.ThreatSuspicious, d, f)
	})
	evalD([]string{"wetelemetry.weixin.qq.com", "report.trade.weixin.qq.com", "report-online.sh.wxgateway.com"}, 443, 64*1024, 8*1024, 8.0, 30, 0, func(d string, f *audit.FlowRecord) { chk(t, !builtin.IsTrusted(d) && f.PrivacyScore > 0, d, f) })
	evalD([]string{"ipcdn.apple.com", "pcdn.brave.com", "static1.dmcdn.net"}, 443, 30*1024, 6*1024*1024, 0, 0, 0, func(b string, f *audit.FlowRecord) { chk(t, f.PCDNKind == "" && f.RiskScore < 20, b, f) })
	dl := &audit.FlowRecord{DeviceIP: "192.168.1.51", Target: "xy115x238x200x208xy.mcdn.bilivideo.cn", DestPort: 8000, Network: "tcp", UploadBytes: 400 * 1024, DownloadBytes: 300 * 1024 * 1024}
	builtin.EvaluateFlow(dl)
	offCfg := &config.Config{}
	offCfg.Audit.SetPCDNBlock(false)
	engOff := audit.NewNonlinearEngine(offCfg)
	up := &audit.FlowRecord{DeviceIP: "192.168.1.52", Target: "node99.xycdn.com", DestPort: 8800, Network: "udp", UploadBytes: 12 * 1024 * 1024, DownloadBytes: 256 * 1024}
	mijia := &audit.FlowRecord{DeviceIP: "192.168.1.53", Target: "203.0.113.10", IsDirectIP: true, DestPort: 8053, Network: "udp", UploadBytes: 2 * 1024 * 1024, DownloadBytes: 2 * 1024 * 1024}
	engOff.EvaluateFlow(up)
	engOff.EvaluateFlow(mijia)
	chk(t, dl.PCDNKind == "download" && dl.State == audit.EnforcementBlocked && up.PCDNKind == "upload" && up.RiskScore >= 75 && !strings.Contains(strings.Join(mijia.Reasons, "|"), "疑似PCDN") && mijia.RiskScore < 60, up, mijia)
	var swarmFlows []audit.FlowRecord
	for i := 1; i <= 10; i++ {
		swarmFlows = append(swarmFlows, audit.FlowRecord{Key: fmt.Sprintf("sw-%d", i), DeviceIP: "192.168.1.60", Target: fmt.Sprintf("198.%d.10.20", i), IsDirectIP: true, Network: "udp", DestPort: 22000 + i, UploadBytes: 900 * 1024, DownloadBytes: 120 * 1024})
	}
	for i, p := range []int{8053, 8053, 32100, 32100, 3478, 3478, 5010, 5010} {
		swarmFlows = append(swarmFlows, audit.FlowRecord{Key: fmt.Sprintf("lg-%d", i), DeviceIP: "192.168.1.61", Target: fmt.Sprintf("203.%d.1.5", i+1), IsDirectIP: true, Network: "udp", DestPort: p, UploadBytes: 900 * 1024, DownloadBytes: 100 * 1024})
	}
	eng.AnnotatePCDNSwarmBehaviors(swarmFlows)
	for i := range swarmFlows {
		eng.EvaluateFlow(&swarmFlows[i])
		chk(t, (i < 10) == (swarmFlows[i].PCDNSwarm != nil && swarmFlows[i].PCDNSwarm.Suspicious && swarmFlows[i].PCDNKind == "swarm"), i, swarmFlows[i])
	}
	mkF := func(k, dev, tgt string, p int, net, app string, up, dn int64) audit.FlowRecord {
		return audit.FlowRecord{Key: k, DeviceIP: dev, Target: tgt, IsDirectIP: true, DestPort: p, Network: net, AppName: app, UploadBytes: up, DownloadBytes: dn}
	}
	clusterFlows := []audit.FlowRecord{
		mkF("a1", "192.168.1.20", "203.0.113.10", 30001, "udp", "", 400*1024, 0), mkF("a2", "192.168.1.20", "203.0.113.11", 30002, "udp", "", 300*1024, 0),
		mkF("a3", "192.168.1.20", "203.0.113.12", 30003, "tcp", "", 250*1024, 0), mkF("a4", "192.168.1.20", "203.0.113.13", 30004, "udp", "", 200*1024, 0),
		mkF("b1", "192.168.1.21", "192.0.2.10", 443, "", "Cloudflare", 120*1024, 2<<20), mkF("b2", "192.168.1.21", "192.0.2.11", 443, "", "Cloudflare", 100*1024, 2<<20),
		mkF("b3", "192.168.1.21", "192.0.2.12", 443, "", "Apple", 90*1024, 1500*1024), mkF("b4", "192.168.1.21", "192.0.2.13", 443, "", "Apple", 80*1024, 1200*1024),
		mkF("c1", "192.168.1.22", "10.0.0.5", 9000, "", "", 512*1024, 0), mkF("c2", "192.168.1.22", "100.64.0.5", 9000, "", "", 512*1024, 0), mkF("c3", "192.168.1.22", "198.18.0.5", 9000, "", "", 512*1024, 0),
	}
	eng.AnnotateDirectIPSubnetClusters(clusterFlows)
	for i := range clusterFlows {
		eng.EvaluateFlow(&clusterFlows[i])
		sc := clusterFlows[i].SubnetCluster
		chk(t, (i < 4 && sc != nil && sc.Suspicious && sc.CIDR == "203.0.113.0/24" && clusterFlows[i].NonlinearFactors["direct_ip_subnet_cluster"] > 0) || (i >= 4 && (sc == nil || !sc.Suspicious)), i)
	}
	cfg := &config.Config{Server: config.ServerConfig{ServerIP: "198.51.100.42"}, Subs: []config.Subscription{{Name: "demo", URL: "https://203.0.113.250/sub.yaml"}}, CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "203.0.113.0/24", SourceIP: "192.168.1.50"}, {Target: "192.0.2.0/24"}}}}
	for _, bad := range []string{"203.0.0.0/8", "2001:db8::/24", "223.5.5.0/24", "1.1.1.0/24", "192.168.0.0/16", "100.64.0.0/16", "198.18.0.0/16", "198.51.100.0/24", "203.0.113.0/24"} {
		_, _, e := audit.ValidateTargetSafety(cfg, bad)
		chk(t, e != nil, bad)
	}
	for _, ok := range [][2]string{{"203.0.113.11/24", "203.0.113.0/24"}, {"2001:db8:1::1/48", "2001:db8:1::/48"}} {
		n, ip, err := audit.ValidateTargetSafety(&config.Config{}, ok[0])
		chk(t, err == nil && ip && n == ok[1], ok, n, err)
	}
	se := audit.NewNonlinearEngine(cfg)
	chk(t, se.IsBlocked("192.168.1.50", "203.0.113.77") && !se.IsBlocked("192.168.1.51", "203.0.113.77") && !se.IsBlocked("192.168.1.50", "198.51.100.77") && se.IsBlocked("192.168.1.99", "192.0.2.15"), "IsBlocked")
}

func TestAppCatalog_ClassifyValidateHotReloadAndDevices(t *testing.T) {
	t.Parallel()
	testkit.AssertNoErr(t, audit.ValidateAppCatalogYAML(configs.DefaultAppCatalogYAML))
	store := audit.NewAppCatalogStore("")
	chk(t, store.Stats().LastErr == nil && !store.Stats().HasOverride && store.Stats().AppCount >= 50 && store.Stats().SuffixCount >= 140, store.Stats())
	for _, c := range []struct {
		t, ip, r, name string
		cat            audit.AppCategory
		inf            bool
	}{
		{"szshort.weixin.qq.com", "", "", "微信", audit.AppCategorySocial, false}, {"v.qq.com", "", "", "腾讯视频", audit.AppCategoryVideo, false}, {"y.qq.com", "", "", "QQ音乐", audit.AppCategoryMusic, false},
		{"game.qq.com", "", "", "腾讯游戏", audit.AppCategoryGaming, false}, {"api.qq.com", "", "", "QQ", audit.AppCategorySocial, false}, {"v26-dy.douyinvod.com", "", "", "抖音", audit.AppCategoryVideo, false},
		{"4b19a02d-9.sjxydc.com", "", "", "抖音", audit.AppCategoryVideo, false}, {"open.feishu.cn", "", "", "飞书", audit.AppCategoryAIDev, false}, {"rr3---sn-test.googlevideo.com", "", "", "YouTube", audit.AppCategoryVideo, false},
		{"upos-sz-mirrorcos.bilivideo.com", "", "", "哔哩哔哩 Bilibili", audit.AppCategoryVideo, false}, {"sns-webpic-qc.xhscdn.com", "", "", "小红书", audit.AppCategorySocial, false}, {"chat.openai.com", "", "", "OpenAI / ChatGPT", audit.AppCategoryAIDev, false},
		{"api.anthropic.com", "", "", "Claude / Anthropic", audit.AppCategoryAIDev, false}, {"api.github.com", "", "", "GitHub", audit.AppCategoryAIDev, false}, {"gemini.google.com", "", "", "Gemini", audit.AppCategoryAIDev, false},
		{"clients4.google.com", "", "", "Google", audit.AppCategorySystem, true}, {"store.steampowered.com", "", "", "Steam", audit.AppCategoryGaming, false}, {"music.apple.com", "", "", "Apple Music", audit.AppCategoryMusic, false},
		{"push.apple.com", "17.57.145.153", "", "Apple", audit.AppCategorySystem, true}, {"gateway.icloud.com", "", "", "iCloud", audit.AppCategorySystem, true}, {"", "172.67.10.20", "final", "Cloudflare", audit.AppCategorySystem, true},
		{"usemagpie.ai", "104.21.10.5", "final", "Magpie AI", audit.AppCategoryAIDev, false}, {"obsidian.md", "104.21.10.5", "final", "Obsidian", audit.AppCategoryAIDev, false}, {"alerts.home-assistant.io", "104.21.10.5", "final", "Home Assistant", audit.AppCategoryAIDev, false},
		{"unknown-site-behind-cf.example", "104.21.10.5", "final", "", audit.AppCategoryOther, false}, {"100.98.200.100", "100.98.200.100", "", "Tailscale 组网", audit.AppCategorySystem, true}, {"dns.alidns.com", "223.5.5.5", "", "阿里公共 DNS", audit.AppCategorySystem, true},
		{"1.1.1.1", "1.1.1.1", "", "Cloudflare DNS", audit.AppCategorySystem, true}, {"ot.io.mi.com", "", "", "小米 / 米家", audit.AppCategorySystem, true}, {"unknown.example.com", "", "rule_set=geosite-chat => route(AI)", "OpenAI / ChatGPT", audit.AppCategoryAIDev, false},
		{"unknown.example.com", "", "rule_set=geosite-hok => route(#Nodes)", "王者荣耀国际服", audit.AppCategoryGaming, false}, {"unknown.example.com", "", "rule_set=geosite-ctm_cn => route(#DC)", "自定义直连", audit.AppCategorySystem, true}, {"s2-12769.kwimgs.com", "", "", "快手", audit.AppCategoryVideo, false},
		{"camp.honorofkings.com", "", "", "王者荣耀国际服", audit.AppCategoryGaming, false}, {"id.supercell.com", "", "", "Supercell", audit.AppCategoryGaming, false}, {"api.futunn.com", "", "", "富途牛牛", audit.AppCategoryShopping, false},
		{"app.nio.com", "", "", "蔚来 NIO", audit.AppCategoryShopping, false}, {"img.bosszhipin.com", "", "", "BOSS 直聘", audit.AppCategoryShopping, false}, {"api.docker.com", "", "", "Docker", audit.AppCategoryAIDev, false},
		{"mcp.exa.ai", "", "", "Exa AI", audit.AppCategoryAIDev, false}, {"models.dev", "", "", "Models.dev", audit.AppCategoryAIDev, false}, {"ghfast.top", "", "", "GitHub 镜像", audit.AppCategorySystem, true},
		{"mirrors.tuna.tsinghua.edu.cn", "", "", "开源镜像站", audit.AppCategorySystem, true}, {"rdelivery.tdos.vip", "", "", "腾讯热更新 SDK", audit.AppCategorySystem, true}, {"unknown-blog.example.com", "203.0.113.55", "", "", audit.AppCategoryOther, false},
	} {
		g1, g2 := store.ClassifyApp(c.t, c.ip, c.r), audit.ClassifyApp(c.t, c.ip, c.r)
		chk(t, g1 == g2 && g1.Name == c.name && g1.Category == c.cat && g1.IsInfra == c.inf, c.t, g1)
	}
	for _, tc := range [][2]string{
		{"version: 1\napps:\n  - name: [unclosed\n", ""}, {"version: 99\napps: []\n", "version"}, {"version: 1\nmode: bogus\napps: []\n", "mode"},
		{"version: 1\napps:\n  - name: \"   \"\n    category: video\n", "name"}, {"version: 1\napps:\n  - name: D\n    category: bogus_cat\n    suffixes: [a.example]\n", "category"},
		{"version: 1\napps:\n  - name: D\n    category: video\n    suffixes: [d.example, .D.example.]\n", "duplicate"}, {"version: 1\napps:\n  - name: A\n    category: video\n    suffixes: [s.example]\n  - name: B\n    category: social\n    suffixes: [S.EXAMPLE]\n", "duplicate"},
		{"version: 1\napps:\n  - name: BadIP\n    category: system\n    suffixes: [192.0.2.1]\n", "suffix"}, {"version: 1\napps:\n  - name: BadSpace\n    category: system\n    suffixes: [\"bad domain.example\"]\n", "suffix"}, {"version: 1\napps:\n  - name: Empty\n    category: system\n    suffixes: [\"\"]\n", "suffix"},
	} {
		err := audit.ValidateAppCatalogYAML([]byte(tc[0]))
		chk(t, err != nil && (tc[1] == "" || strings.Contains(strings.ToLower(err.Error()), tc[1])), tc[1], err)
	}
	overridePath := filepath.Join(t.TempDir(), "app-catalog.yaml")
	nowFn, _, advance := newTestClock(time.Date(2026, 11, 28, 21, 30, 0, 0, time.UTC))
	hStore := audit.NewAppCatalogStore(overridePath, audit.WithBaseYAML(configs.DefaultAppCatalogYAML), audit.WithCatalogNowFunc(nowFn), audit.WithCatalogCheckTTL(5*time.Second))
	writeOver := func(body string, off time.Duration) {
		testkit.WriteFile0600(t, overridePath, []byte(body))
		ts := nowFn().Add(off)
		_ = os.Chtimes(overridePath, ts, ts)
	}
	writeOver("version: 1\nmode: merge\napps:\n  - name: 家庭 NAS\n    category: system\n    infra: true\n    aliases: [Home NAS]\n    suffixes: [nas.private.example.com]\n  - name: Apple\n    suffixes: [extra-apple.example.com]\n  - name: 自建加速\n    category: ai_dev\n    infra: false\n    suffixes: [ghfast.top]\n", 2*time.Second)
	advance(time.Second)
	ttlHold := hStore.ClassifyApp("nas.private.example.com", "", "").Name == ""
	advance(6 * time.Second)
	chk(t, ttlHold && hStore.ClassifyApp("sub.nas.private.example.com", "", "").Name == "家庭 NAS" && hStore.ClassifyApp("extra-apple.example.com", "", "").IsInfra &&
		hStore.ClassifyApp("dl.ghfast.top", "", "").Name == "自建加速" && hStore.ClassifyApp("v26.douyin.com", "", "").Name == "抖音" && hStore.Stats().HasOverride, "hot merge")
	for _, bad := range []string{"version: 1\napps:\n  - name: [broken\n", strings.Repeat("# padding comment\n", 140000)} {
		writeOver(bad, 2*time.Second)
		advance(6 * time.Second)
		chk(t, hStore.ClassifyApp("nas.private.example.com", "", "").Name == "家庭 NAS" && hStore.Stats().LastErr != nil, "bad fallback")
	}
	writeOver("version: 1\nmode: replace\napps:\n  - name: 仅测试应用\n    category: shopping\n    suffixes: [only.example.com]\n", 2*time.Second)
	ch, err := hStore.ReloadIfChanged(false)
	repOK := err == nil && ch && hStore.ClassifyApp("only.example.com", "", "").Name == "仅测试应用" && hStore.ClassifyApp("camp.honorofkings.com", "", "").Name == ""
	_ = os.Remove(overridePath)
	advance(6 * time.Second)
	chk(t, repOK && hStore.ClassifyApp("camp.honorofkings.com", "", "").Name == "王者荣耀国际服" && !hStore.Stats().HasOverride, "replace/revert")
	raceStore := audit.NewAppCatalogStore(filepath.Join(t.TempDir(), "race.yaml"), audit.WithCatalogCheckTTL(time.Millisecond))
	var stop atomic.Bool
	go func() {
		defer stop.Store(true)
		for i := range 18 {
			p := raceStore.Stats().OverridePath
			switch i % 3 {
			case 0:
				_ = os.WriteFile(p, fmt.Appendf(nil, "version: 1\napps:\n  - name: R%d\n    category: ai_dev\n    suffixes: [race.private.example.com]\n", i), 0600)
			case 1:
				_ = os.WriteFile(p, []byte("invalid: [yaml\n"), 0600)
			default:
				_ = os.Remove(p)
			}
			_, _ = raceStore.ReloadIfChanged(false)
			time.Sleep(time.Millisecond)
		}
	}()
	raceN(8, func(g int) {
		if g < 4 {
			for i := 0; !stop.Load(); i++ {
				_ = raceStore.ClassifyApp("v26.douyin.com", "", "")
				_ = raceStore.ClassifyApp("race.private.example.com", "", "")
				if i%10 == 0 {
					_ = raceStore.Stats()
				}
			}
			return
		}
		for i := range 100 {
			_ = audit.IdentifyApp(fmt.Sprintf("edge-%03d.cdn.example.com", i), "198.51.100.10", "")
		}
		chk(t, audit.IdentifyApp("www.youtube.com", "", "") == "YouTube" && audit.IdentifyApp("unknown.example.com", "", "rule_set=geosite-github") == "GitHub", "IdentifyApp")
	})
	chk(t, audit.IdentifyApp("shared.example.com", "", "rule_set=geosite-github") == "GitHub" && audit.IdentifyApp("shared.example.com", "", "rule_set=geosite-netflix") == "Netflix", "memo")
	hdCfg := &config.Config{HomeDomain: config.HomeDomainConfig{Suffix: "home", Devices: []config.HomeDomainDevice{{Alias: "nas", DisplayName: "家庭NAS", IP: "192.0.2.10", MAC: "aa:bb:cc:dd:ee:01"}, {Alias: "ax3000t", IP: "100.64.0.22"}}}}
	for _, tc := range [][4]string{
		{"192.0.2.10", "aa:bb:cc:dd:ee:01", "OpenWrt", "家庭NAS (nas.home)"}, {"2001:db8::99", "AA:BB:CC:DD:EE:01", "", "家庭NAS (nas.home)"},
		{"100.64.0.22", "", "100.64.0.22", "ax3000t.home"}, {"192.0.2.55", "11:22:33:44:55:66", "iPhone", "iPhone"},
	} {
		chk(t, audit.FormatFriendlyDeviceName(hdCfg, tc[0], tc[1], tc[2]) == tc[3], tc)
	}
}

func TestDeviceProfile_Denoising7dCapRaceAndAdvisor(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	base := time.Date(2026, 11, 28, 20, 0, 10, 0, tz)
	nowFn, setNow, _ := newTestClock(base)
	srv, setConns, _ := newMockClashServer(t, "")
	c, tmp := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(tmp, "profile-history.json"), 128<<10)
	c.SetNowFuncForTest(nowFn)
	sampleAt := func(col *audit.Collector, setFn func(time.Time), ts time.Time, conns ...mockConn) {
		setFn(ts)
		setConns(conns)
		_ = col.SampleActiveConnections(t.Context())
	}
	sampleAt(c, setNow, base, sMC("b1", "192.168.1.50", "203.0.113.10", "api.bilibili.com", 2048, 30*1024, base), sMC("ap1", "192.168.1.50", "17.57.145.10", "updates.cdn-apple.com", 10*1024, 5*1024*1024, base), sMC("wx", "192.168.1.50", "203.0.113.20", "szlong.weixin.qq.com", 1024, 1024, base))
	m1 := base.Add(time.Minute)
	sampleAt(c, setNow, m1, sMC("b1", "192.168.1.50", "203.0.113.10", "api.bilibili.com", 4096, 100*1024, base), sMC("b2", "192.168.1.50", "203.0.113.11", "upos-sz-mirrorcos.bilivideo.com", 4096, 90*1024, m1), sMC("b3", "192.168.1.50", "203.0.113.12", "i0.hdslb.com", 4096, 70*1024, m1), sMC("wx", "192.168.1.50", "203.0.113.20", "szlong.weixin.qq.com", 1500, 2500, base))
	for m := 2; m <= 6; m++ {
		ts := time.Date(2026, 11, 28, 20, m, 10, 0, tz)
		sampleAt(c, setNow, ts, sMC(fmt.Sprintf("hb-%d", m), "192.168.1.50", "203.0.113.30", "m.jd.com", 2048, 4096, ts))
	}
	prof := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.50", audit.ProfileRange24h)
	chk(t, prof != nil && prof.TotalForegroundMinutes == 1 && len(prof.TopApps) == 1 && prof.TopApps[0].AppName == "哔哩哔哩 Bilibili" && prof.TopApps[0].BackgroundMinutes >= 1 && prof.SystemApps[0].IsInfra, prof)
	base2 := time.Date(2026, 11, 28, 10, 0, 5, 0, tz)
	c2, tmp2 := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c2.SetProfileHistoryPathForTest(filepath.Join(tmp2, "profile-history.json"), 128<<10)
	now2, setNow2, _ := newTestClock(base2)
	c2.SetNowFuncForTest(now2)
	emitProxyYT := func(minOff, seq int) {
		ts := base2.Add(time.Duration(minOff) * time.Minute)
		cYT := sMC(fmt.Sprintf("yt-%d", seq), "192.168.1.60", "203.0.113.88", "www.youtube.com", 8192, 300*1024, ts)
		cYT.Chains = []string{"node1", "Proxy"}
		sampleAt(c2, setNow2, ts, cYT)
	}
	for i, off := range []int{0, 1, 3, 4, 15, 16, 17} {
		emitProxyYT(off, i+1)
	}
	pYT := c2.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.60", audit.ProfileRange24h)
	emitProxyYT(25*60, 100)
	chk(t, pYT.TopApps[0].ForegroundMinutes == 7 && pYT.TopApps[0].Sessions == 2 && pYT.TopApps[0].LongestSessionMin >= 4 && strings.Contains(pYT.TopApps[0].PeakPeriod, "上午") && pYT.ProxySharePct >= 99 && c2.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.60", audit.ProfileRange24h).TotalForegroundMinutes == 1, pYT)
	histPath, seedDays, baseDay := filepath.Join(tmp, "audit-profile-history.json"), map[string]any{}, time.Date(2026, 11, 28, 0, 0, 0, 0, tz)
	for off := 9; off >= 1; off-- {
		d := baseDay.AddDate(0, 0, -off).Format("2006-01-02")
		seedDays[d] = map[string]any{"date": d, "devices": map[string]any{"192.168.1.77": map[string]any{"ip": "192.168.1.77", "fg": 15, "up": 100 * 1024, "dn": 2000 * 1024, "apps": map[string]any{"YouTube": map[string]any{"n": "YouTube", "c": "video", "fg": 15, "sc": 2, "lm": 10, "up": 100 * 1024, "dn": 2000 * 1024, "pp": "晚间 18-24"}}}}}
	}
	rawSeed, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": baseDay.Unix(), "days": seedDays})
	testkit.WriteFile0600(t, histPath, rawSeed)
	now3, setNow3, _ := newTestClock(time.Date(2026, 11, 28, 21, 0, 5, 0, tz))
	runSample := func(stateName string, startMin, cnt int) *audit.Collector {
		col, _ := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
		col.SetEndpointsForTest([]string{srv.URL}, "", filepath.Join(tmp, stateName))
		col.SetProfileHistoryPathForTest(histPath, 128<<10)
		col.SetNowFuncForTest(now3)
		for m := startMin; m < startMin+cnt; m++ {
			ts := time.Date(2026, 11, 28, 21, m, 5+startMin*15, 0, tz)
			sampleAt(col, setNow3, ts, sMC(fmt.Sprintf("gh-%d-%d", startMin, m), "192.168.1.77", "203.0.113.99", "api.github.com", 12*1024, 32*1024, ts))
		}
		col.FlushProfileHistory()
		return col
	}
	_ = runSample("s1.json", 0, 2)
	colSample := runSample("s2.json", 1, 2)
	p7d := colSample.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.77", audit.ProfileRange7d)
	p14d := colSample.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.77", audit.ProfileRange14d)
	capPath := filepath.Join(tmp, "capped.json")
	colCap, _ := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	colCap.SetProfileHistoryPathForTest(capPath, 2048)
	colCap.SetNowFuncForTest(func() time.Time { return time.Date(2026, 11, 28, 22, 0, 5, 0, tz) })
	many := make([]mockConn, 40)
	for i := range many {
		many[i] = sMC(fmt.Sprintf("a-%d", i), fmt.Sprintf("192.168.2.%d", i+10), "203.0.113.50", "api.github.com", 5000, 30000, time.Date(2026, 11, 28, 22, 0, 1, 0, tz))
	}
	setConns(many)
	_ = colCap.SampleActiveConnections(t.Context())
	colCap.FlushProfileHistory()
	testkit.AssertPerm0600(t, capPath)
	fi, err := os.Stat(capPath)
	chk(t, p7d.Storage.RetentionDays >= 14 && p7d.Storage.HotDays <= 14 && p7d.Storage.HistoryDays <= p7d.Storage.RetentionDays && p7d.TotalForegroundMinutes == 93 && p14d.TotalForegroundMinutes == 138 && err == nil && fi.Size() <= 2048, p7d, p14d, err)
	setConns([]mockConn{sMC("c1", "192.168.1.88", "203.0.113.10", "www.youtube.com", 10000, 250000, time.Now())})
	colRace, tmpR := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	colRace.SetProfileHistoryPathForTest(filepath.Join(tmpR, "race.json"), 64<<10)
	raceN(6, func(g int) {
		for i := range 5 {
			_ = colRace.SampleActiveConnections(t.Context())
			_ = colRace.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.88", map[bool]audit.DeviceProfileRange{true: audit.ProfileRange7d, false: audit.ProfileRange24h}[(g+i)%2 == 1])
		}
	})
	colRace.FlushProfileHistory()
	repProf := &audit.DeviceProfileReport{DeviceIP: "192.168.88.123", DeviceName: "workstation.home", DeviceMAC: "aa:bb:cc:dd:ee:ff", DeviceRole: "desktop", Range: audit.ProfileRange7d, TotalForegroundMinutes: 185, TopApps: []audit.DeviceAppStat{{AppName: "GitHub", ForegroundMinutes: 110}}, Categories: []audit.DeviceCategoryStat{{Category: audit.AppCategoryAIDev, Minutes: 110, SharePct: 59.5}}}
	var captured string
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		captured = string(raw)
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "test-model", "choices": []map[string]any{{"message": map[string]any{"content": "这台桌面设备过去 7 天以编程开发为主。"}}}})
	}))
	defer llmSrv.Close()
	rOff := audit.NewAdvisor(config.AuditAIConfig{}).SummarizeDeviceProfile(t.Context(), repProf, "")
	rRem := audit.NewAdvisor(config.AuditAIConfig{Enabled: true, Endpoint: llmSrv.URL + "/v1/chat/completions", Model: "test-model"}).SummarizeDeviceProfile(t.Context(), repProf, "")
	chk(t, rOff.OK && rOff.Summary != "" && rRem.OK && strings.Contains(rRem.Summary, "桌面设备") && !strings.Contains(captured, "192.168.88.123") && !strings.Contains(strings.ToLower(captured), "aa:bb:cc:dd:ee:ff") && !strings.Contains(captured, "workstation"), captured)
}
