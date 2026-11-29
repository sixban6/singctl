// 文件职责：覆盖编译流水线、审计零订阅直连、广告白名单、策略组与分流、iOS/PCDN、规则集 URL、DNS 四层防线/PTR 与 IPv6/本地域名/指定设备直连测试。
package singbox_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/adguard"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/singbox"
	rssnapshot "singctl/internal/singbox/ruleset_snapshot"
	"singctl/internal/singbox/sboption"
)

const (
	baseBypassJSON = `{"dns":{"final":"dns_local","strategy":"ipv4_only","servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[]},"route":{"final":"direct","rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"direct"},{"action":"reject","port":853,"source_ip_cidr":["192.0.2.99/32"]},{"action":"route","domain_suffix":["example.com"],"outbound":"direct"}]}}`
	dualDNSBase    = `{"log":{"level":"warn"},"dns":{"servers":[{"tag":"dns_proxy","type":"udp","server":"8.8.8.8"},{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns_local"},{"rule_set":"geosite-cn","server":"dns_local"}],"final":"dns_proxy"},"outbounds":[{"tag":"Proxy","type":"direct"},{"tag":"#DC","type":"direct"}],"route":{"default_domain_resolver":"dns_local","rule_set":[{"tag":"geosite-cn","type":"inline","rules":[{"domain_suffix":["cn.example.com"]}]}],"rules":[{"action":"sniff"},{"action":"hijack-dns","port":53},{"ip_is_private":true,"outbound":"#DC"},{"rule_set":"geosite-cn","outbound":"#DC"}],"final":"Proxy"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"top-secret"},"cache_file":{"enabled":true,"store_dns":true,"store_fakeip":true}}}`
)

func TestCompilePipeline_AuditMode_And_AdBlockWhitelist(t *testing.T) {
	t.Parallel()
	baseJSON := `{"log":{"level":"info"},"outbounds":[{"tag":"node-a","type":"vless","server":"198.51.100.10"},{"tag":"node-a","type":"vless","server":"198.51.100.10"},{"tag":"Proxy","type":"selector","outbounds":["node-a"]},{"tag":"#DC","type":"direct"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[]},"route":{"default_mark":255,"rules":[{"action":"sniff"},{"protocol":"udp","port":443,"action":"reject"}]},"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090","external_ui":"ui"}}}`
	g := singbox.NewOfflineConfigGenerator(&config.Config{})
	customRan := false
	out, err := g.RunCompilePipeline(baseJSON, "linux", singbox.CompileStage{
		Name: "custom_marker", AppliesTo: func(_ *singbox.ConfigGenerator, doc *singbox.CompileDoc) bool { return !doc.IsIOS() },
		Apply: func(_ *singbox.ConfigGenerator, doc *singbox.CompileDoc) error {
			customRan = true
			d, e := doc.EnsureDoc()
			if e == nil {
				if d.Extra == nil {
					d.Extra = map[string]json.RawMessage{}
				}
				d.Extra["_ocp"] = json.RawMessage(`true`)
				doc.MarkDirty()
			}
			return e
		},
	})
	chk(t, err == nil && customRan, "pipeline=%v", err)
	hasAll(t, out, `"127.0.0.1:9090"`, `"level": "warn"`, `"network": "udp"`, `"_ocp": true`)
	noSub(t, out, `"protocol": "udp"`)
	var nilGen *singbox.ConfigGenerator
	iosOut, eIOS := nilGen.RunCompilePipeline(baseJSON, singbox.PlatformIOS)
	_, eBadJSON := g.RunCompilePipeline("{broken", "linux")
	_, eBadPlat := g.RunCompilePipeline(baseJSON, "freebsd")
	fullDoc := singbox.NewCompileDoc(baseJSON, "linux")
	fullGen := singbox.NewOfflineConfigGenerator(&config.Config{Gateway: config.GatewayConfig{IPv6Mode: config.GatewayIPv6CNOnly}, CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "bad.example.com"}}}})
	clashRaw := `{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090","external_ui":"ui"}}}`
	iosC, e1 := singbox.HardenClientClashAPI(clashRaw, singbox.PlatformIOS)
	linC, e2 := singbox.HardenClientClashAPI(clashRaw, "linux")
	grouped, e3 := g.InjectGroupsForPlatform(baseJSON, "linux")
	routed, e4 := g.InjectTrafficRoutingForPlatform(grouped, "linux")
	chk(t, eIOS == nil && !strings.Contains(iosOut, `"default_mark"`) && !strings.Contains(iosOut, `"external_ui"`) && eBadJSON != nil && eBadPlat != nil &&
		singbox.RunCompileStages(fullGen, fullDoc, singbox.DefaultCompileStages()) == nil && fullDoc.UnmarshalCount() == 1 && fullDoc.MarshalCount() == 0 &&
		e1 == nil && iosC == clashRaw && e2 == nil && strings.Contains(linC, "127.0.0.1:9090") && !strings.Contains(linC, `"external_ui"`) &&
		e3 == nil && strings.Contains(grouped, `"Proxy"`) && e4 == nil && strings.Contains(routed, `"route"`), "stages/harden")
	raceN(6, func() {
		if r, e := g.RunCompilePipeline(baseJSON, "linux"); e != nil || !strings.Contains(r, `"network": "udp"`) {
			t.Errorf("pipeline: %v", e)
		}
	})
	auditCfg := &config.Config{Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeAudit, IPv6Mode: config.GatewayIPv6Off}, DNS: config.ClientDNSConfig{Engine: "smartdns", DNSPort: 5353}, CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "tracker.example.com"}, {Target: "203.0.113.99", SourceIP: "192.168.1.50"}}}}
	ag := singbox.NewOfflineConfigGenerator(auditCfg)
	ag.SetLocalDNSProbe(func(string, int) bool { return true })
	aOut, err := ag.GenerateForPlatform("linux")
	var aDoc map[string]any
	_, eAudIOS := ag.GenerateForPlatform(singbox.PlatformIOS)
	gProxy := singbox.NewOfflineConfigGenerator(&config.Config{Gateway: config.GatewayConfig{WorkMode: config.WorkModeProxy}})
	gProxy.SetLocalDNSProbe(func(string, int) bool { return false })
	fbOut, eFB := gProxy.GenerateForPlatform("linux")
	_, eDel := singbox.NewOfflineConfigGenerator(&config.Config{Gateway: config.GatewayConfig{Mode: "main", SideRouterIP: "192.168.55.88"}}).GenerateForPlatform("linux")
	chk(t, err == nil && json.Unmarshal([]byte(aOut), &aDoc) == nil && len(aDoc["outbounds"].([]any)) == 1 && eAudIOS != nil && eFB == nil && strings.Contains(fbOut, `"tproxy"`) && eDel != nil, "audit/fallback")
	hasAll(t, aOut, `"listen_port": 7895`, `"tracker.example.com"`, `"203.0.113.99/32"`)
	wlBase := `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"geosite-cn","server":"dns_local"}]},"route":{"rule_set":[{"tag":"geosite-ad1"},{"tag":"geosite-ad2"},{"tag":"geosite-cn"}],"rules":[{"action":"sniff"},{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"geosite-cn","outbound":"#DC"}]}}`
	managed := []string{"wxaintpcos.wxqcloud.qq.com.cn", "dl.weshineapp.com"}
	wrapped, ch, err := singbox.SyncAdBlockWhitelistInConfigJSON(wlBase, nil, managed)
	_, ch2, _ := singbox.SyncAdBlockWhitelistInConfigJSON(wrapped, managed, managed)
	unmanIn := `{"dns":{"rules":[{"type":"logical","mode":"and","rules":[{"rule_set":["geosite-ad1"]},{"invert":true,"domain_suffix":["unmanaged.example.com"]}],"action":"reject"}]},"route":{"rules":[{"type":"logical","mode":"and","rules":[{"rule_set":["geosite-ad1"]},{"invert":true,"domain_suffix":["unmanaged.example.com"]}],"action":"reject"}]}}`
	step1, _, _ := singbox.SyncAdBlockWhitelistInConfigJSON(unmanIn, nil, append(slices.Clone(managed[:1]), "custom-allow.example.com"))
	step2, _, _ := singbox.SyncAdBlockWhitelistInConfigJSON(step1, append(slices.Clone(managed[:1]), "custom-allow.example.com"), managed[:1])
	unwrapped, chU, _ := singbox.SyncAdBlockWhitelistInConfigJSON(wrapped, managed, nil)
	effWL := singbox.EffectiveAdBlockWhitelist(&config.Config{DNS: config.ClientDNSConfig{Whitelist: []string{"Allow.Example.COM.", "bad domain", "192.0.2.1"}}, Audit: config.AuditConfig{Whitelist: []string{"audit.example.com", "198.51.100.1/24"}}, CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "dl.weshineapp.com"}, {Target: "scoped.example.com", SourceIP: "192.168.1.50"}}}, Subs: []config.Subscription{{URL: "https://sub.example.com/feed"}}})
	lmOut, eLM := singbox.NewOfflineConfigGenerator(&config.Config{LowMemory: config.LowMemoryOn, DNS: config.ClientDNSConfig{Whitelist: []string{"extra.example.com"}}}).RunCompilePipeline(`{"outbounds":[{"tag":"node-a","type":"vless","server":"198.51.100.10"},{"tag":"Proxy","type":"selector","outbounds":["node-a"]},{"tag":"#DC","type":"direct"}],`+wlBase[1:], "linux")
	chk(t, err == nil && ch && strings.Contains(wrapped, `"invert": true`) && !ch2 && strings.Contains(step2, "unmanaged.example.com") && !strings.Contains(step2, "custom-allow.example.com") &&
		chU && !strings.Contains(unwrapped, `"invert"`) && !slices.Contains(effWL, "dl.weshineapp.com") && !slices.Contains(effWL, "192.0.2.1") && slices.Contains(effWL, "allow.example.com") && slices.Contains(effWL, "sub.example.com") &&
		eLM == nil && !strings.Contains(lmOut, "geosite-ad2") && strings.Contains(lmOut, "extra.example.com"), "adblock whitelist")
}

func TestGroupsCompiler_And_TrafficRouting(t *testing.T) {
	t.Parallel()
	seedJSON := `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"},{"tag":"dns_proxy","type":"https","server":"8.8.8.8","detour":"#VPS"}],"rules":[],"final":"dns_proxy"},"outbounds":[{"tag":"Proxy","type":"selector","outbounds":["#VPS","#Auto","#Nodes","#DC"],"interrupt_exist_connections":true},{"tag":"AI","type":"selector","outbounds":["#VPS","#Nodes","#Auto"]},{"tag":"#VPS","type":"selector","outbounds":["sec_los_hy2","sec_sg_vless"]},{"tag":"#Auto","type":"urltest","outbounds":["sec_los_hy2","sec_sg_vless","香港-IEPL-01","日本-家宽-01"],"url":"` + singbox.DefaultURLTestURL + `","interval":"3m","tolerance":80},{"tag":"#Nodes","type":"selector","outbounds":["sec_los_hy2","sec_sg_vless","香港-IEPL-01","日本-家宽-01","香港-3x倍率"]},{"tag":"sec_los_hy2","type":"hysteria2","server":"198.51.100.10","server_port":443},{"tag":"sec_sg_vless","type":"vless","server":"198.51.100.20","server_port":443},{"tag":"香港-IEPL-01","type":"shadowsocks","server":"203.0.113.10","server_port":8388},{"tag":"日本-家宽-01","type":"trojan","server":"203.0.113.20","server_port":443},{"tag":"香港-3x倍率","type":"vmess","server":"203.0.113.30","server_port":443},{"tag":"#DC","type":"direct"}],"route":{"final":"Proxy","rules":[{"action":"reject","network":"udp","port":443},{"action":"route","rule_set":"geosite-chat","outbound":"AI"}]}}`
	gc, err := config.ParseGroupsYAML([]byte("version: 1\nmode: merge\ngroups:\n  - name: \"Streaming\"\n    type: selector\n    use: [\"#JP\",\"#HK\",\"#VPS\"]\n    default: \"#JP\"\n    attach_to: []\n    failover: true\n  - name: \"#HK\"\n    type: urltest\n    match: \"@hk\"\n    exclude: [\"@high_rate\"]\n  - name: \"#JP\"\n    type: selector\n    match: [\"@jp\",\"@home\"]\n  - name: \"#Self-Hy2\"\n    type: selector\n    from_sub: [\"self\"]\n    protocol: [\"hy2\"]\n  - name: \"#KR\"\n    type: urltest\n    match: [\"@kr\"]\n"))
	ok(t, err)
	subOrig := map[string][]string{"sec_los_hy2": {"self"}, "sec_sg_vless": {"self"}, "香港-IEPL-01": {"airport"}, "日本-家宽-01": {"airport"}, "香港-3x倍率": {"airport"}}
	compiled, rep, err := singbox.CompileGroupsIntoConfigJSON(seedJSON, gc, subOrig, []string{"self", "airport"})
	ok(t, err)
	findG := func(r *singbox.GroupsPreviewReport, name string) *singbox.CompiledGroupPreview {
		if idx := slices.IndexFunc(r.Groups, func(g singbox.CompiledGroupPreview) bool { return g.Name == name }); idx >= 0 {
			return &r.Groups[idx]
		}
		return nil
	}
	hk, sh, kr, px := findG(rep, "#HK"), findG(rep, "#Self-Hy2"), findG(rep, "#KR"), findG(rep, "Proxy")
	smGC, _ := config.ParseGroupsYAML([]byte("version: 1\nmode: merge\ngroups:\n  - name: \"#JP\"\n    match: \"@jp\"\n"))
	rec, rep2, eRec := singbox.RecompileLiveConfigWithGroups(compiled, &config.Config{}, smGC, "")
	cycGC, _ := config.ParseGroupsYAML([]byte("version: 1\nmode: merge\ngroups:\n  - name: A\n    use: [B]\n  - name: B\n    use: [A]\n"))
	_, _, eCyc := singbox.CompileGroupsIntoConfigJSON(seedJSON, cycGC, nil, nil)
	repGC, _ := config.ParseGroupsYAML([]byte("version: 1\nmode: replace\ngroups:\n  - name: MainPool\n    type: urltest\n    match: [\"@self\",\"@hk\",\"@jp\"]\n"))
	repJSON, rRep, eRep := singbox.CompileGroupsIntoConfigJSON(seedJSON, repGC, nil, nil)
	healed, hRep, eHeal := singbox.CompileGroupsIntoConfigJSON(strings.Replace(seedJSON, `"final":"Proxy"`, `"final":"MissingGroup"`, 1), nil, nil, nil)
	chk(t, hk != nil && slices.Equal(hk.Members, []string{"香港-IEPL-01"}) && sh != nil && slices.Equal(sh.Members, []string{"sec_los_hy2"}) &&
		kr != nil && kr.FallbackUsed && kr.FallbackTag == "#Auto" && px != nil && !slices.Contains(px.Members, "Streaming") && slices.Contains(px.Members, "#HK") &&
		slices.Equal(singbox.ResolveSubNodeOrigins(&config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://example.com/s"}}}, t.TempDir())["*"], []string{"main"}) &&
		len(singbox.ResolveSubNodeOrigins(&config.Config{Subs: []config.Subscription{{Name: "a", URL: "https://example.com/1"}, {Name: "b", URL: "https://example.com/2"}}}, t.TempDir())) == 0 &&
		eRec == nil && findG(rep2, "#HK") == nil && !strings.Contains(rec, `"#HK"`) && eCyc != nil && strings.Contains(eCyc.Error(), "循环依赖") &&
		eRep == nil && len(rRep.Groups) == 1 && rRep.DefaultOutbound == "MainPool" && strings.Contains(repJSON, `"MainPool"`) &&
		eHeal == nil && hRep.DefaultOutbound == "Proxy" && strings.Contains(healed, `"final": "Proxy"`), "groups compiler")
	edgeGC, _ := config.ParseGroupsYAML([]byte("version: 1\nmode: merge\ngroups:\n  - name: AllW\n    use: [\"{all}\",\"Nope\"]\n    default: BadDef\n"))
	raceN(6, func() {
		if o, r, e := singbox.CompileGroupsIntoConfigJSON(seedJSON, edgeGC, nil, nil); e != nil || !strings.Contains(o, `"AllW"`) || len(r.Warnings) < 2 {
			t.Errorf("edge compile: %v", e)
		}
	})
	cfgFile := filepath.Join(t.TempDir(), "singctl.yaml")
	wFile(t, cfgFile, "subs:\n  - name: m\n    url: https://example.com/s\n", 0600)
	cLoaded, _ := config.Load(cfgFile)
	_, err = config.SaveGroupsFile(cLoaded.GroupsPath(), []byte("version: 1\ngroups:\n  - name: \"Streaming\"\n    type: selector\n    match: \"@jp\"\n    failover: true\n"))
	st, sErr := os.Stat(cLoaded.GroupsPath())
	usRe, _ := config.CompileGroupMatcher([]string{"@us"})
	sgRe, _ := config.CompileGroupMatcher([]string{"@sg"})
	chk(t, err == nil && sErr == nil && st.Mode().Perm() == 0600 && slices.Contains(cLoaded.EffectiveFailoverConfig().Groups, "Streaming") && usRe.MatchString("sec_los_hy2") && !usRe.MatchString("HK-Plus") && sgRe.MatchString("sec_sg1_hy2"), "groups file/macro")
	rawNoVPS := `{"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["#Auto","#Nodes","#DC"]},{"type":"selector","tag":"AI","outbounds":["#Nodes","#Auto"]},{"type":"urltest","tag":"#Auto","outbounds":["node-1"]},{"type":"selector","tag":"#Nodes","outbounds":["node-1"]},{"type":"direct","tag":"#DC"}],"route":{"rule_set":[{"tag":"geosite-chat","type":"remote","url":"https://example.com/chat.srs"}],"rules":[]}}`
	trAI := config.TrafficRoutingConfig{Presets: map[string]config.TrafficRuleOverride{"openai": {Enabled: new(true), Outbound: "#VPS"}}}
	repNoVPS := singbox.BuildClientRoutingReport(&config.Config{TrafficRouting: trAI}, rawNoVPS)
	compAI, eAI := singbox.ApplyTrafficRoutingToConfigJSON(rawNoVPS, trAI, config.CustomRulesConfig{})
	trFixture := `{"dns":{"final":"dns_proxy","servers":[{"tag":"dns_proxy","address":"https://dns.google/dns-query"},{"tag":"dns_local","address":"https://dns.alidns.com/dns-query"}],"rules":[{"clash_mode":"direct","server":"dns_local"},{"rule_set":"geosite-cn","server":"dns_local"}]},"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["#Auto","#VPS","#DC"]},{"type":"selector","tag":"#VPS","outbounds":["v1"]},{"type":"urltest","tag":"#Auto","outbounds":["n1"]},{"type":"direct","tag":"#DC"}],"route":{"rule_set":[{"tag":"geosite-ad1"},{"tag":"geosite-youtube"},{"tag":"geosite-cn"}],"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"#DC"},{"rule_set":"geosite-ad1","action":"reject"},{"rule_set":"geosite-youtube","outbound":"Proxy"},{"rule_set":"geosite-cn","outbound":"#DC"}]}}`
	trCustom := config.TrafficRoutingConfig{Rules: []config.TrafficCustomRule{{Target: "youtube.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: config.TrafficOutboundDirect}, {Target: "api.example.com", MatchType: config.TrafficMatchDomain, Outbound: "#VPS", SourceIP: "192.168.1.50"}, {Target: "198.51.100.20/32", MatchType: config.TrafficMatchIPCIDR, Outbound: "Proxy"}, {Target: "missing.example.com", MatchType: config.TrafficMatchDomain, Outbound: "NonExistent"}}}
	c1, eC1 := singbox.ApplyTrafficRoutingWithPrevRules(trFixture, nil, trCustom, config.CustomRulesConfig{})
	c2, _ := singbox.ApplyTrafficRoutingWithPrevRules(c1, trCustom.Rules, config.TrafficRoutingConfig{Rules: []config.TrafficCustomRule{{Target: "youtube.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS"}}}, config.CustomRulesConfig{})
	iosTR, _ := singbox.ApplyTrafficRoutingForPlatform(trFixture, trCustom, config.CustomRulesConfig{}, singbox.PlatformIOS)
	p, pOK := singbox.LookupClientRoutingPreset("ai_dev")
	chk(t, eAI == nil && !strings.Contains(compAI, `"#VPS"`) && strings.Contains(compAI, `"outbound": "AI"`) && len(repNoVPS.Items) > 0 && repNoVPS.Items[0].EffectiveDest == "AI" &&
		eC1 == nil && !strings.Contains(c2, "api.example.com") && !strings.Contains(c2, "198.51.100.20/32") && strings.Contains(c2, `"#VPS"`) && !strings.Contains(iosTR, `"source_ip_cidr"`) &&
		len(singbox.BuildClientRoutingReport(&config.Config{TrafficRouting: trCustom}, trFixture).CustomRules) == len(trCustom.Rules) &&
		pOK && slices.Contains(p.DomainSuffixes, "usemagpie.ai") && slices.Contains(p.DomainSuffixes, "exa.ai") && slices.Contains(p.DomainSuffixes, "models.dev"), "traffic routing")
}

func TestIOSAdapter_PCDN_And_RuleSetURLs(t *testing.T) {
	iosIn := `{"services":[{"type":"api","listen":"127.0.0.1"}],"http_clients":[{"detour":"Proxy"}],"dns":{"final":"dns_proxy","disable_cache":true,"optimistic":true,"independent_cache":true,"rules":[{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"geosite-ad2","action":"reject"},{"rule_set":"geosite-cn","server":"dns_local"}]},"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["#Auto"]},{"type":"urltest","tag":"#Auto","outbounds":["node-1"]},{"type":"direct","tag":"#DC"}],"route":{"default_domain_resolver":"dns_local","default_mark":255,"rules":[{"action":"sniff"},{"rule_set":"geosite-ad2","action":"reject"},{"rule_set":["geosite-ad1","geosite-ad2"],"action":"reject"},{"rule_set":"geosite-cn","outbound":"#DC"}],"rule_set":[{"tag":"geosite-ad1","type":"remote","format":"binary","url":"https://mirror.example.com/https://raw.githubusercontent.com/org/repo/main/ad1.srs","download_detour":"#DC"},{"tag":"geosite-ad2","type":"remote","format":"binary","url":"https://mirror.example.com/https://raw.githubusercontent.com/org/repo/main/ad2.srs","download_detour":"#DC"},{"tag":"geosite-cn","type":"remote","format":"binary","url":"https://proxy.example.net/prefix/https://raw.githubusercontent.com/org/repo/main/cn.srs","download_detour":"#DC"},{"tag":"geosite-unused","type":"remote","format":"binary","url":"https://mirror.example.com/https://raw.githubusercontent.com/org/repo/main/unused.srs","download_detour":"#DC"}]},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9095","external_ui":"/etc/sing-box/ui"},"cache_file":{"enabled":true,"path":"/etc/sing-box/cache.db","store_dns":true}}}`
	adapted, err := singbox.AdaptIOSConfig(iosIn, "https://mirror.example.com")
	ok(t, err)
	chk(t, singbox.CheckIOSCompatibility(adapted) == nil && strings.Contains(adapted, `"hc-proxy"`), "AdaptIOSConfig")
	noSub(t, adapted, "geosite-ad2", "geosite-unused", "mirror.example.com", `"services"`)
	baseFallback := `{"outbounds":[{"type":"urltest","tag":"#Auto"},{"type":"direct","tag":"#DC"}],"route":{"rules":[{"rule_set":"geosite-cn","outbound":"#DC"}],"rule_set":[{"tag":"geosite-cn","type":"remote","url":"https://example.com/cn.srs","download_detour":"#DC"}]}}`
	outAuto, _ := singbox.AdaptIOSConfig(baseFallback, "")
	outDirect, _ := singbox.AdaptIOSConfig(`{"outbounds":[{"type":"direct","tag":"#DC"}],"route":{"rules":[{"rule_set":"geosite-cn","outbound":"#DC"}],"rule_set":[{"tag":"geosite-cn","type":"remote","url":"https://example.com/cn.srs","download_detour":"#DC"}]}}`, "")
	outLeg, _ := singbox.AdaptIOSConfigForVersion(baseFallback, "", "v1.12")
	cacheDir := t.TempDir()
	t.Setenv("SINGCTL_RULESET_CACHE_DIR", cacheDir)
	ok(t, os.WriteFile(filepath.Join(cacheDir, "block-ads.srs"), make([]byte, 32), 0600))
	custOut, eCust := singbox.NewOfflineConfigGenerator(&config.Config{CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "lan.example.com", SourceIP: "192.0.2.10"}, {Target: "ruleset:block-ads", RuleSetURL: "https://example.com/block-ads.srs"}, {Target: "bad.example.com"}}}}).InjectCustomRulesForPlatform(`{"dns":{"rules":[],"servers":[{"tag":"dns_local","type":"udp"}]},"route":{"rules":[],"rule_set":[]}}`, singbox.PlatformIOS)
	chk(t, strings.Contains(outAuto, `"detour":"#Auto"`) && strings.Contains(outDirect, `"default_http_client":"hc-direct"`) && !strings.Contains(outDirect, `"detour"`) &&
		strings.Contains(outLeg, `"download_detour":"#Auto"`) && !strings.Contains(outLeg, `"http_clients"`) && eCust == nil && !strings.Contains(custOut, "192.0.2.10") && !strings.Contains(custOut, `"type":"local"`) && strings.Contains(custOut, "bad.example.com"), "iOS adapter/custom")
	for _, bad := range []string{`{"route":{"default_mark":1}}`, `{"experimental":{"clash_api":{"external_ui":"/ui"}}}`, `{"experimental":{"cache_file":{"path":"/etc/sing-box/cache.db"}}}`, `{"services":[{"type":"api"}]}`, `{"route":{"rule_set":[{"tag":"c","path":"/c.srs"}]}}`} {
		chk(t, singbox.CheckIOSCompatibility(bad) != nil, "compat err %s", bad)
	}
	if sbBin, err := exec.LookPath("sing-box"); err == nil && sbBin != "" {
		if pretty, err := singbox.PrettyJSON(adapted); err == nil {
			wFile(t, filepath.Join(cacheDir, "ios.json"), pretty, 0600)
			_, _ = exec.CommandContext(t.Context(), sbBin, "check", "-c", filepath.Join(cacheDir, "ios.json")).CombinedOutput()
		}
	}
	for h, want := range map[string]bool{"xy1.mcdn.bilivideo.cn": true, "v1d.szbdyd.com": true, "txl3.nexitech.cn": true, "p2p.huya.com": true, "ipcdn.apple.com": false, "pcdn.brave.com": false, "api.github.com": false, "sub.example.com": false} {
		got, _ := singbox.MatchBuiltinPCDNDomain(h)
		chk(t, got == want, "PCDN %s", h)
	}
	cfgPCDN := &config.Config{CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: singbox.BuiltinPCDNRuleSetTarget}, {Target: "tracker.example.com"}}}}
	chk(t, len(singbox.EffectiveBlockRules(cfgPCDN)) == 2, "PCDN default")
	cfgPCDN.Audit.SetPCDNBlock(false)
	effOff := singbox.EffectiveBlockRules(cfgPCDN)
	pcdnIOS, _ := singbox.NewOfflineConfigGenerator(&config.Config{}).InjectCustomRulesForPlatform(`{"dns":{"rules":[{"rule_set":"geosite-cn","server":"dns_local"}]},"route":{"rules":[{"action":"sniff"},{"ip_is_private":true,"outbound":"#DC"}],"rule_set":[]}}`, singbox.PlatformIOS)
	withPCDN := singbox.EffectiveBlockRules(&config.Config{})
	rm, _ := singbox.SyncBlockRulesInConfigJSON(pcdnIOS, withPCDN, nil)
	r1, _ := singbox.SyncBlockRulesInConfigJSON(rm, nil, withPCDN)
	pcdnDir := t.TempDir()
	srs1, ok1, eP := singbox.EnsureBuiltinPCDNRuleSetFile(t.Context(), pcdnDir)
	_, _, _ = singbox.EnsureBuiltinPCDNRuleSetFile(t.Context(), pcdnDir)
	chk(t, len(effOff) == 1 && effOff[0].Target == "tracker.example.com" && strings.Contains(pcdnIOS, singbox.BuiltinPCDNRuleSetTag) && singbox.CheckIOSCompatibility(pcdnIOS) == nil &&
		!strings.Contains(rm, singbox.BuiltinPCDNRuleSetTag) && strings.Contains(r1, singbox.BuiltinPCDNRuleSetTag) && eP == nil && (!ok1 || singbox.IsBuiltinPCDNRuleSetFileCurrent(srs1)), "PCDN ops")
	for _, tc := range [][2]string{
		{"https://github.com/sixban6/rulesets/raw/refs/heads/main/rule/direct_cn.srs", constant.RuleSetReleaseBaseURL + "/direct_cn.srs"}, {"https://raw.githubusercontent.com/sixban6/rulesets/main/rule/hok.srs", constant.RuleSetReleaseBaseURL + "/hok.srs"},
		{"https://raw.githubusercontent.com/sixban6/rulesets/main/rule/wx_shortvideo.srs", constant.RuleSetReleaseBaseURL + "/wx_video.srs"}, {"https://raw.githubusercontent.com/sixban6/rulesets/main/rule/douyin.srs", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/douyin.srs"},
		{"https://gh-proxy.com/https://github.com/sixban6/rulesets/raw/refs/heads/main/rule/direct_cn.srs", "https://gh-proxy.com/" + constant.RuleSetReleaseBaseURL + "/direct_cn.srs"},
		{constant.RuleSetReleaseBaseURL + "/hok.srs", constant.RuleSetReleaseBaseURL + "/hok.srs"}, {"https://example.com/custom.srs", "https://example.com/custom.srs"}, {"", ""},
	} {
		got, _ := singbox.CanonicalizeRuleSetURL(tc[0])
		chk(t, got == tc[1], "Canonicalize(%q)=%q", tc[0], got)
	}
	rsCache := filepath.Join(t.TempDir(), "rs")
	srsP, legURL := filepath.Join(rsCache, "geosite-ctm_cn.srs"), "https://github.com/sixban6/rulesets/raw/refs/heads/main/rule/direct_cn.srs"
	wFile(t, srsP, "SRS\x02old", 0644)
	wFile(t, filepath.Join(rsCache, "manifest.json"), `{"geosite-ctm_cn":{"url":"`+legURL+`","format":"binary","updated_at":"`+time.Now().UTC().Format(time.RFC3339)+`","original":{"tag":"geosite-ctm_cn","type":"remote","format":"binary","url":"`+legURL+`"}}}`, 0644)
	rsCfg := filepath.Join(rsCache, "cfg.json")
	wFile(t, rsCfg, `{"route":{"rule_set":[{"tag":"geosite-ctm_cn","type":"local","format":"binary","path":"`+filepath.ToSlash(srsP)+`"}]}}`, 0644)
	var reqURLs []string
	_, stats, err := singbox.RefreshConfigCache(rsCfg, singbox.LocalizeOptions{CacheDir: rsCache, CacheTTL: 24 * time.Hour, Silent: true, Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		reqURLs = append(reqURLs, r.URL.String())
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader([]byte("SRS\x02fresh"))), Header: make(http.Header)}, nil
	})}})
	chk(t, err == nil && stats.Refreshed == 1 && slices.Contains(reqURLs, constant.RuleSetReleaseBaseURL+"/direct_cn.srs"), "Refresh=%+v %v", stats, err)
	repoRoot, _ := filepath.Abs(filepath.Join("..", "..", ".."))
	loadRS := func(name string) (string, []map[string]any) {
		raw, e := os.ReadFile(filepath.Join(repoRoot, "rules", name))
		var doc struct {
			Version int              `json:"version"`
			Rules   []map[string]any `json:"rules"`
		}
		chk(t, e == nil && json.Unmarshal(raw, &doc) == nil && doc.Version == 2 && len(doc.Rules) > 0, "invalid %s", name)
		return string(raw), doc.Rules
	}
	dirRaw, dirRules := loadRS("direct_cn.json")
	_, hokR := loadRS("hok.json")
	wxRaw, wxR := loadRS("wx_video.json")
	re := regexp.MustCompile(`^derp.*\.tailscale\.com$`)
	chk(t, len(dirRules) == 2 && !strings.Contains(dirRaw, `"tailscale.com"`) && re.MatchString("derp2.tailscale.com") && !re.MatchString("controlplane.tailscale.com") &&
		len(hokR[0]["domain_suffix"].([]any)) == 22 && !strings.Contains(wxRaw, "wxapp.tc.qq.com") && wxR[0]["ip_cidr"] == nil, "rules json")
	if !rssnapshot.IsLite {
		_, u, _, okLU := rssnapshot.Load().Lookup("geosite-ctm_cn", "")
		chk(t, okLU && u == constant.RuleSetReleaseBaseURL+"/direct_cn.srs", "snapshot ctmn")
	}
}

func TestDNSBypassGuard_FourLayersWeChatWhitelistAndRace(t *testing.T) {
	t.Parallel()
	cfgDef := &config.Config{Gateway: config.GatewayConfig{WorkMode: config.WorkModeAudit, IPv6Mode: config.GatewayIPv6Off}}
	out, changed, err := singbox.ApplyDNSBypassGuardToConfigJSON(baseBypassJSON, cfgDef)
	chk(t, err == nil && changed, "default apply failed: %v", err)
	doc, _ := sboption.ParseDocument([]byte(out))
	hasRule := func(fn func(sboption.RouteRule) bool) bool { return slices.ContainsFunc(doc.Route.Rules, fn) }
	isStdRej := func(r sboption.RouteRule, ports ...uint16) bool {
		return r.Action == "reject" && r.Type == "" && r.SourceIPCIDR.IsEmpty() && slices.Equal(r.Port.Slice(), ports)
	}
	_, ch2, e2 := singbox.ApplyDNSBypassGuardToConfigJSON(out, cfgDef)
	chk(t, hasRule(func(r sboption.RouteRule) bool {
		return r.Action == "reject" && slices.Equal(r.Port.Slice(), []uint16{853}) && slices.Equal(r.SourceIPCIDR.Slice(), []string{"192.0.2.99/32"})
	}) &&
		hasRule(func(r sboption.RouteRule) bool { return isStdRej(r, 853) && r.IPCIDR.IsEmpty() && r.Domain.IsEmpty() }) &&
		hasRule(func(r sboption.RouteRule) bool {
			return isStdRej(r, 443, 853) && slices.Contains(r.IPCIDR.Slice(), "223.5.5.5/32") && slices.Contains(r.IPCIDR.Slice(), "8.8.8.8/32")
		}) &&
		hasRule(func(r sboption.RouteRule) bool {
			return isStdRej(r, 443, 853) && slices.Contains(r.Domain.Slice(), "dns.alidns.com") && slices.Contains(r.Domain.Slice(), "dns.google")
		}) &&
		hasRule(func(r sboption.RouteRule) bool {
			return isStdRej(r, 80, 443) && slices.Contains(r.IPCIDR.Slice(), "203.107.1.0/24")
		}) &&
		hasRule(func(r sboption.RouteRule) bool {
			return isStdRej(r, 80, 443) && slices.Contains(r.Domain.Slice(), "httpdns.alicdn.com") && slices.Contains(r.Domain.Slice(), "dig.bdurl.net")
		}) &&
		!hasRule(func(r sboption.RouteRule) bool {
			return isStdRej(r, 80, 443) && (slices.Contains(r.Domain.Slice(), "httpdns.bilivideo.com") || slices.Contains(r.IPCIDR.Slice(), "103.37.155.60/32"))
		}) &&
		e2 == nil && !ch2, "layers/idempotent")
	for _, l := range singbox.InspectDNSBypassGuardStatus(cfgDef).Layers {
		chk(t, (l.ID == "app_httpdns") != l.Enabled, "layer %s", l.ID)
	}
	on, off := true, false
	outOpt, _, err := singbox.ApplyDNSBypassGuardToConfigJSON(baseBypassJSON, &config.Config{Gateway: cfgDef.Gateway, DNS: config.ClientDNSConfig{BypassGuard: config.DNSBypassGuardConfig{Layers: config.DNSBypassGuardLayers{AppHTTPDNS: &on}}}})
	ok(t, err)
	hasAll(t, outOpt, "httpdns.bilivideo.com", "103.37.155.60/32")
	noSub(t, outOpt, "101.236.69.43/32", "dns.weixin.qq.com")
	cfgGran := &config.Config{DNS: config.ClientDNSConfig{Whitelist: []string{"httpdns.n.netease.com"}, BypassGuard: config.DNSBypassGuardConfig{Enabled: &on, Layers: config.DNSBypassGuardLayers{DoTDoQ: &on, PublicDoH: &off, SDKHTTPDNS: &on, AppHTTPDNS: &on}, AppGroups: map[string]bool{"bilibili": false, "meituan": false, "wechat": true}, ExemptSourceIPs: []string{"192.0.2.151"}}}}
	outGran, _, err := singbox.ApplyDNSBypassGuardToConfigJSON(baseBypassJSON, cfgGran)
	ok(t, err)
	noSub(t, outGran, "httpdns.bilivideo.com", "103.37.152.97/32", "httpdns.n.netease.com")
	hasAll(t, outGran, "192.0.2.151/32", "dns.weixin.qq.com.cn")
	wl := singbox.EffectiveAdBlockWhitelist(cfgGran)
	cfgDis := cfgGran.Clone()
	cfgDis.DNS.BypassGuard.Enabled = &off
	stripped, _, err := singbox.ApplyDNSBypassGuardToConfigJSON(outGran, cfgDis)
	ok(t, err)
	docS, _ := sboption.ParseDocument([]byte(stripped))
	cfgSide := &config.Config{Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeAudit, SideRouterIP: "192.168.55.88"}}
	outSide, _, eSide := singbox.ApplyDNSBypassGuardToConfigJSON(baseBypassJSON, cfgSide)
	chk(t, !slices.Contains(wl, "dns.weixin.qq.com") && slices.Contains(wl, "wxaintpcos.wxqcloud.qq.com.cn") && len(docS.Route.Rules) == 5 &&
		eSide == nil && strings.Contains(outSide, "192.168.55.88/32") && slices.Contains(singbox.CollectDataplaneInput(cfgSide, nil, "", "", "").BypassVLANCIDRs, netip.MustParsePrefix("192.168.55.88/32")), "wechat/side")
	legacy := `{"dns":{"final":"dns_local","servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}]},"route":{"final":"direct","rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"ip_is_private":true,"outbound":"direct"},{"action":"reject","port":853},{"action":"reject","ip_cidr":["223.5.5.5/32"],"port":[443,853]},{"action":"reject","domain":["dns.alidns.com"],"port":[443,853]}]}}`
	raceN(8, func() {
		o, _, e := singbox.ApplyDNSBypassGuardToConfigJSON(legacy, &config.Config{})
		d, _ := sboption.ParseDocument([]byte(o))
		cnt := 0
		for _, r := range d.Route.Rules {
			if r.Action == "reject" && slices.Equal(r.Port.Slice(), []uint16{853}) {
				cnt++
			}
		}
		if e != nil || cnt != 1 {
			t.Errorf("legacy dedup e=%v cnt=%d", e, cnt)
		}
	})
}

func TestLocalDNS_DualEnginePTR_And_FallbackMatrix(t *testing.T) {
	t.Cleanup(func() { adguard.SetInstalledCheckForTest(nil) })
	for _, tc := range []struct {
		d, a string
		err  bool
	}{
		{"nas.example.com", "192.0.2.10", false}, {"*.lab.example.com", "2001:db8::10", false}, {"NAS.Example.COM.", "198.51.100.20", false},
		{"", "192.0.2.10", true}, {"nas.example.com", "", true}, {"nas.example.com", "not-ip", true}, {"nas.example.com", "fe80::1%eth0", true},
		{"nas.example.com\n60 IN A 192.0.2.9", "192.0.2.10", true}, {"nas.example.com", "192.0.2.10; rm -rf /", true}, {"*.*.example.com", "192.0.2.10", true}, {"*", "192.0.2.10", true},
	} {
		chk(t, tc.err == (singbox.ValidateDNSRewriteRule(config.DNSRewriteRule{Domain: tc.d, Answer: tc.a}) != nil), "rewrite %q", tc.d)
	}
	chk(t, len(singbox.ExtractSubscriptionDomains(nil)) == 0 && slices.Equal(singbox.ExtractSubscriptionDomains(&config.Config{Subs: []config.Subscription{{URL: "https://sub1.example.com/a"}, {URL: "https://SUB1.example.com/b"}, {URL: "https://192.0.2.1/ip"}, {URL: "http://localhost:8080"}, {URL: "https://sub2.example.com:8443/f"}, {URL: "  "}}}), []string{"sub1.example.com", "sub2.example.com"}), "ExtractSubDomains")
	adguard.SetInstalledCheckForTest(func() bool { return false })
	tmpDir := t.TempDir()
	ispResolv, lanResolv := filepath.Join(tmpDir, "resolv.auto"), filepath.Join(tmpDir, "resolv.lan")
	wFile(t, ispResolv, "nameserver 192.168.1.1\nnameserver 203.0.113.53\n", 0600)
	wFile(t, lanResolv, "nameserver 127.0.0.1\nnameserver 192.168.1.1\n", 0600)
	checkLocalSrv := func(rawJSON, wantSrv string, wantPort int) {
		t.Helper()
		doc, e := sboption.ParseDocument([]byte(rawJSON))
		ok(t, e)
		idx := slices.IndexFunc(doc.DNS.Servers, func(s sboption.DNSServer) bool { return s.Tag == "dns_local" })
		chk(t, idx >= 0 && doc.DNS.Servers[idx].Type == "udp" && doc.DNS.Servers[idx].Server == wantSrv && doc.DNS.Servers[idx].ServerPort == wantPort && *doc.DNS.DisableCache && !*doc.DNS.Optimistic && !*doc.Experimental.CacheFile.StoreDNS, "local DNS")
	}
	gAuto := singbox.NewOfflineConfigGenerator(&config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAuto}})
	gAuto.SetLocalDNSProbe(func(string, int) bool { return false })
	gAuto.SetFallbackDNSResolvForTest([]string{ispResolv}, nil)
	outISP, err := gAuto.RunCompilePipeline(dualDNSBase, "linux")
	ok(t, err)
	checkLocalSrv(outISP, "203.0.113.53", 53)
	gAuto.SetFallbackDNSResolvForTest([]string{lanResolv}, nil)
	outLAN, _ := gAuto.RunCompilePipeline(dualDNSBase, "linux")
	checkLocalSrv(outLAN, singbox.DefaultFallbackPlainUDPDNS, 53)
	gSmart := singbox.NewOfflineConfigGenerator(&config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, DNSPort: 5354}})
	gSmart.SetLocalDNSProbe(func(eng string, p int) bool { return eng == constant.DNSEngineSmartDNS && p == 5354 })
	outSmart, _ := gSmart.InjectLocalDNS(dualDNSBase, "linux")
	checkLocalSrv(outSmart, "127.0.0.1", 5354)
	adguard.SetInstalledCheckForTest(func() bool { return true })
	gLegacy := singbox.NewOfflineConfigGenerator(&config.Config{DNS: config.ClientDNSConfig{Engine: "singbox"}})
	gLegacy.SetLocalDNSProbe(func(eng string, p int) bool { return eng == constant.DNSEngineAdGuard && p == 5353 })
	outLeg, _ := gLegacy.InjectLocalDNS(dualDNSBase, "linux")
	checkLocalSrv(outLeg, "127.0.0.1", 5353)
	outIOS, _ := gLegacy.InjectLocalDNS(dualDNSBase, singbox.PlatformIOS)
	chk(t, outIOS == dualDNSBase, "iOS InjectLocalDNS")
	baseLocal := `{"dns":{"servers":[{"tag":"dns_proxy","type":"udp","server":"8.8.8.8"},{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"final":"dns_proxy"},"experimental":{"cache_file":{"enabled":true,"store_dns":true,"store_fakeip":true}}}`
	toAGH, ch1, _ := singbox.PatchDNSLocalJSON(baseLocal, true, 5353)
	cfgF := filepath.Join(tmpDir, "config.json")
	wFile(t, cfgF, toAGH, 0600)
	linked, port := singbox.InspectSingBoxDNSLocal(cfgF)
	toFB, _, _ := singbox.PatchDNSLocalJSON(toAGH, false, 5353)
	docFB, _ := sboption.ParseDocument([]byte(toFB))
	privRej, _, _ := singbox.PatchDNSLocalJSONWithFallback(toAGH, false, 5353, "192.168.1.1")
	dPriv, _ := sboption.ParseDocument([]byte(privRej))
	healed, chH, _ := singbox.PatchDNSLocalJSON(`{"dns":{"servers":[{"tag":"dns_local","type":"https","server":"223.5.5.5"}],"disable_cache":false,"optimistic":true},"experimental":{"cache_file":{"enabled":true,"store_dns":true}}}`, false, 5353)
	ptrOut, ePTR := singbox.InjectPrivatePTRBlockRules(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[{"clash_mode":"Direct","server":"dns_local"}],"final":"dns_local"}}`)
	againPTR, _ := singbox.InjectPrivatePTRBlockRules(ptrOut)
	chk(t, ch1 && linked && port == 5353 && docFB.DNS.Servers[1].Type == "udp" && singbox.IsPublicISPUnicastIPv4(net.ParseIP(docFB.DNS.Servers[1].Server), nil) &&
		dPriv.DNS.Servers[1].Server != "192.168.1.1" && chH && !strings.Contains(healed, `"optimistic": true`) &&
		ePTR == nil && !strings.Contains(ptrOut, `"in-addr.arpa"`) && !strings.Contains(ptrOut, `"ip6.arpa"`) && againPTR == ptrOut &&
		singbox.ProbeSafeWANFallbackDNS([]string{lanResolv, ispResolv}, []string{"203.0.113.53"}) == singbox.DefaultFallbackPlainUDPDNS &&
		singbox.ProbeSafeWANFallbackDNS([]string{ispResolv}, nil) == "203.0.113.53", "patch/ptr/fallback")
	for _, ip := range []string{"127.0.0.1", "192.168.1.1", "10.0.0.1", "172.16.0.1", "100.100.100.100", "100.64.0.1", "198.18.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "240.0.0.1", "255.255.255.255", "::1", "fe80::1"} {
		chk(t, !singbox.IsPublicISPUnicastIPv4(net.ParseIP(ip), nil), "non-public %s", ip)
	}
	selfSet := map[string]struct{}{"198.51.100.10": {}}
	chk(t, !singbox.IsPublicISPUnicastIPv4(net.ParseIP("198.51.100.10"), selfSet) && singbox.IsPublicISPUnicastIPv4(net.ParseIP("203.0.113.53"), selfSet) && singbox.IsPublicISPUnicastIPv4(net.ParseIP("114.114.114.114"), nil), "IsPublic self/true")
	if sbBin, err := exec.LookPath("sing-box"); err == nil && sbBin != "" {
		checkF := filepath.Join(tmpDir, "sb-check.json")
		wFile(t, checkF, toFB, 0600)
		o, cErr := exec.CommandContext(t.Context(), sbBin, "check", "-c", checkF).CombinedOutput()
		chk(t, cErr == nil, "sing-box check: %v\n%s", cErr, o)
	}
}

func TestIPv6Mode_HomeDomain_And_DirectDevices(t *testing.T) {
	t.Parallel()
	baseV6 := `{"dns":{"final":"dns_proxy","strategy":"ipv4_only","servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353},{"tag":"dns_proxy","type":"https","server":"8.8.8.8","detour":"#VPS"}],"rules":[{"clash_mode":"Direct","client_subnet":"203.0.113.0/24","server":"dns_local"},{"clash_mode":"Global","server":"dns_proxy"},{"domain_suffix":["openai.com"],"server":"dns_proxy"},{"rule_set":["geosite-apple"],"server":"dns_local"},{"rule_set":"geosite-cn","client_subnet":"203.0.113.0/24","server":"dns_local"},{"rule_set":"geosite-geolocation-!cn","server":"dns_proxy"}]},"route":{"final":"Proxy","rules":[{"action":"sniff"},{"action":"hijack-dns","port":53},{"ip_is_private":true,"outbound":"#DC"},{"action":"route","clash_mode":"global","outbound":"Proxy"},{"action":"route","domain_suffix":["openai.com"],"outbound":"#VPS"},{"action":"route","rule_set":["geosite-cn"],"outbound":"#DC"},{"action":"route","rule_set":"geosite-geolocation-!cn","outbound":"Proxy"},{"action":"route","rule_set":["geoip-cn","geoip-private"],"outbound":"#DC"},{"action":"route","network":"udp","port_range":["1024:65535"],"outbound":"#DC"}],"rule_set":[{"tag":"geosite-cn"},{"tag":"geosite-private"},{"tag":"geosite-bili"},{"tag":"geosite-tencent"},{"tag":"geosite-geolocation-!cn"},{"tag":"geosite-apple"}]}}`
	cnOnly, err := singbox.ApplyIPv6ModeToConfigJSON(baseV6, "cn_only")
	ok(t, err)
	docCN, _ := sboption.ParseDocument([]byte(cnOnly))
	againCN, _ := singbox.ApplyIPv6ModeToConfigJSON(cnOnly, "cn_only")
	legacyFlat := `{"dns":{"final":"dns_proxy","strategy":"prefer_ipv4","servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353},{"tag":"dns_proxy","type":"https","server":"8.8.8.8","detour":"#VPS"}],"rules":[{"clash_mode":"Direct","client_subnet":"203.0.113.0/24","server":"dns_local"},{"clash_mode":"Global","query_type":["AAAA"],"action":"predefined","rcode":"NOERROR"},{"clash_mode":"Global","server":"dns_proxy"},{"domain_suffix":["openai.com"],"query_type":["AAAA"],"action":"predefined","rcode":"NOERROR"},{"domain_suffix":["openai.com"],"server":"dns_proxy"},{"rule_set":["geosite-apple"],"server":"dns_local"},{"rule_set":"geosite-cn","client_subnet":"203.0.113.0/24","server":"dns_local"},{"rule_set":"geosite-geolocation-!cn","query_type":["AAAA"],"action":"predefined","rcode":"NOERROR"},{"rule_set":"geosite-geolocation-!cn","server":"dns_proxy"},{"query_type":["AAAA"],"action":"predefined","rcode":"NOERROR"}]},"route":{"final":"Proxy","rules":[{"action":"sniff"},{"action":"hijack-dns","port":53},{"ip_is_private":true,"outbound":"#DC"},{"action":"route","clash_mode":"global","outbound":"Proxy"},{"action":"reject","domain_suffix":["openai.com"],"ip_cidr":["::/0"]},{"action":"route","domain_suffix":["openai.com"],"outbound":"#VPS"},{"action":"route","rule_set":["geosite-cn"],"outbound":"#DC"},{"action":"route","rule_set":"geosite-geolocation-!cn","outbound":"Proxy"},{"action":"route","rule_set":["geoip-cn","geoip-private"],"outbound":"#DC"},{"action":"route","network":"udp","port_range":["1024:65535"],"outbound":"#DC"},{"action":"reject","ip_cidr":["::/0"]}],"rule_set":[{"tag":"geosite-cn"},{"tag":"geosite-private"},{"tag":"geosite-bili"},{"tag":"geosite-tencent"},{"tag":"geosite-geolocation-!cn"},{"tag":"geosite-apple"}]}}`
	upg, eUpg := singbox.ApplyIPv6ModeToConfigJSON(legacyFlat, "cn_only")
	fullJSON, _ := singbox.ApplyIPv6ModeToConfigJSON(cnOnly, "full")
	docFull, _ := sboption.ParseDocument([]byte(fullJSON))
	stunCnt := 0
	for _, r := range docFull.Route.Rules {
		chk(t, !sboption.IsManagedIPv6RejectRouteRule(r), "full strip ::/0")
		if sboption.IsManagedSTUNRejectRouteRule(r) {
			stunCnt++
		}
	}
	offJSON, _ := singbox.ApplyIPv6ModeToConfigJSON(fullJSON, "off")
	docOff, _ := sboption.ParseDocument([]byte(offJSON))
	chk(t, docCN.DNS.Strategy == "prefer_ipv4" && strings.Contains(cnOnly, "geosite-bili") && sboption.IsManagedAAAASuppressDNSRule(docCN.DNS.Rules[len(docCN.DNS.Rules)-1]) &&
		sboption.IsManagedIPv6RejectRouteRule(docCN.Route.Rules[len(docCN.Route.Rules)-1]) && againCN == cnOnly && eUpg == nil && upg == cnOnly &&
		stunCnt == 3 && docOff.DNS.Strategy == "ipv4_only" && len(docOff.DNS.Rules) == 6 && len(docOff.Route.Rules) == 9, "ipv6 3-modes")
	homeBase := `{"outbounds":[{"type":"selector","tag":"#VPS","outbounds":["#DC"]},{"type":"direct","tag":"#DC"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[{"domain_suffix":["openai.com"],"server":"dns_proxy"}],"final":"dns_proxy"},"route":{"rules":[{"domain_suffix":["home"],"outbound":"direct"},{"protocol":"dns","action":"hijack-dns"}],"final":"#VPS"}}`
	h1, ch, _ := singbox.PatchHomeDomainDNSJSON(homeBase, "home", "")
	h2, ch2, _ := singbox.PatchHomeDomainDNSJSON(h1, "home", "")
	h3, ch3, _ := singbox.PatchHomeDomainDNSJSON(h1, "home.arpa", "home")
	procRoot := t.TempDir()
	for pid, cmd := range map[string]string{"20289": "ujail\x00-n\x00sing-box\x00--\x00/usr/bin/sing-box\x00run\x00", "20290": "/usr/bin/env\x00GOMEMLIMIT=20MiB\x00/usr/bin/sing-box\x00run\x00", "20291": "/usr/bin/sing-box\x00run\x00-c\x00/tmp/config.json\x00", "20292": "/usr/bin/sing-box\x00check\x00-c\x00/etc/sing-box/config.json\x00"} {
		wFile(t, filepath.Join(procRoot, pid, "cmdline"), cmd, 0644)
	}
	ddBase := `{"outbounds":[{"tag":"Proxy","type":"selector","outbounds":["node-a"]},{"tag":"#DC","type":"direct"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns_local"},{"rule_set":["geosite-cn"],"server":"dns_local"}]},"route":{"rules":[{"action":"sniff"},{"rule_set":["geosite-ad1"],"action":"reject"},{"rule_set":["geosite-cn"],"outbound":"#DC"}]}}`
	dd1, _ := singbox.SyncDirectDevicesInConfigJSON(ddBase, []string{"192.168.1.50", "192.168.1.60", "192.168.1.50/32"})
	docDD, _ := sboption.ParseDocument([]byte(dd1))
	dd2, _ := singbox.SyncDirectDevicesInConfigJSON(dd1, []string{"192.168.1.60"})
	dd3, _ := singbox.SyncDirectDevicesInConfigJSON(dd2, nil)
	ddFallback, _ := singbox.SyncDirectDevicesInConfigJSON(`{"outbounds":[{"tag":"direct","type":"direct"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[]},"route":{"rules":[{"action":"sniff"}]}}`, []string{"192.168.1.77"})
	gDD := singbox.NewOfflineConfigGenerator(&config.Config{Subs: []config.Subscription{{Name: "m", URL: "https://sub.example.com/1"}}, Audit: config.AuditConfig{DirectDevices: []string{"192.168.1.50"}}})
	lin, _ := gDD.RunCompilePipeline(ddBase, "linux")
	ios, _ := gDD.RunCompilePipeline(ddBase, singbox.PlatformIOS)
	chk(t, ch && !strings.Contains(h1, `"outbound":"direct"`) && strings.Contains(h1, `#DC`) && !ch2 && h2 == h1 && ch3 && !strings.Contains(h3, `"home"`) && strings.Contains(h3, `"home.arpa"`) &&
		slices.Equal(singbox.FindSingBoxRunPIDs(procRoot), []int{20291}) && slices.IndexFunc(docDD.Route.Rules, func(r sboption.RouteRule) bool { return r.Outbound == "#DC" && len(r.SourceIPCIDR.Slice()) == 2 }) >= 0 &&
		strings.Contains(dd2, "192.168.1.60/32") && !strings.Contains(dd3, "192.168.1.") && (strings.Contains(ddFallback, `"outbound":"direct"`) || strings.Contains(ddFallback, `"outbound": "direct"`)) &&
		strings.Contains(lin, "192.168.1.50/32") && !strings.Contains(ios, "192.168.1.50"), "homedomain/direct")
}
