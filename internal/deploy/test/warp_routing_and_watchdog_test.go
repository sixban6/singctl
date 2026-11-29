// 文件职责：覆盖服务端 WARP 场景路由编译、自护域名/DNS 硬豁免、热加载失败回滚、warp-ctl CLI 编排及三阶段自愈看门狗测试。
package deploy_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/testkit"
)

type parsedRouteRule struct {
	Action       string   `json:"action"`
	IPIsPrivate  bool     `json:"ip_is_private"`
	Outbound     string   `json:"outbound"`
	RuleSet      []string `json:"rule_set"`
	DomainSuffix []string `json:"domain_suffix"`
	Domain       []string `json:"domain"`
	IPCIDR       []string `json:"ip_cidr"`
	Port         []int    `json:"port"`
}

type parsedRouteDoc struct {
	HTTPClients []map[string]any `json:"http_clients"`
	Route       struct {
		DefaultHTTPClient string `json:"default_http_client"`
		Final             string `json:"final"`
		RuleSet           []struct {
			Tag            string `json:"tag"`
			DownloadDetour string `json:"download_detour"`
		} `json:"rule_set"`
		Rules []parsedRouteRule `json:"rules"`
	} `json:"route"`
}

func TestWarpRouting_CompilePresetsProtectedDCAndLiveRollback(t *testing.T) {
	t.Parallel()
	if c, err := config.CleanWarpDomainRule("https://missav.ws/dm13/cn/test?foo=1#bar"); err != nil || c != "missav.ws" {
		t.Fatalf("CleanWarpDomainRule=(%q,%v)", c, err)
	}
	if c, err := config.CleanWarpDomainRule("*.Sub.Example.COM:443"); err != nil || c != "sub.example.com" {
		t.Fatalf("wildcard clean=(%q,%v)", c, err)
	}
	if _, err := config.CleanWarpDomainRule("example.com; rm -rf /"); err == nil {
		t.Fatal("injection must fail")
	}
	if cidr, err := config.CleanWarpCIDRRule("198.51.100.10"); err != nil || cidr != "198.51.100.10/32" {
		t.Fatalf("CleanWarpCIDRRule=(%q,%v)", cidr, err)
	}

	tpl, err := deploy.TemplateFiles.ReadFile("templates/server_config.json")
	if err != nil {
		t.Fatal(err)
	}
	parseDoc := func(raw []byte, wr config.WarpRoutingConfig) parsedRouteDoc {
		out, err := deploy.ApplyWarpRoutingToServerConfigJSON(raw, wr)
		if err != nil {
			t.Fatal(err)
		}
		var p parsedRouteDoc
		if err := json.Unmarshal(out, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := deploy.ApplyWarpRoutingToServerConfigJSON([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[],"final":"direct"}}`), config.WarpRoutingConfig{Mode: "invalid"}); err == nil {
		t.Fatal("invalid mode must fail")
	}
	pDef := parseDoc(tpl, config.WarpRoutingConfig{})
	if pDef.Route.Final != "DC" || pDef.Route.DefaultHTTPClient != "hc-direct" || len(pDef.HTTPClients) == 0 || pDef.HTTPClients[0]["tag"] != "hc-direct" {
		t.Fatalf("default route: %+v", pDef)
	}
	if _, hasDetour := pDef.HTTPClients[0]["detour"]; hasDetour {
		t.Fatal("hc-direct must not set detour")
	}
	for _, rs := range pDef.Route.RuleSet {
		if rs.DownloadDetour != "" {
			t.Fatalf("unexpected download_detour on %s", rs.Tag)
		}
	}

	pMiss := parseDoc(tpl, config.WarpRoutingConfig{Presets: map[string]bool{"missav": true}})
	var warpSuf []string
	for _, r := range pMiss.Route.Rules {
		if r.Outbound == "WARP" {
			warpSuf = append(warpSuf, r.DomainSuffix...)
		}
	}
	for _, w := range []string{"missav.ws", "missav.ai", "missav.com", "missav.live", "surrit.com", "nineyu.com"} {
		if !slices.Contains(warpSuf, w) {
			t.Fatalf("missav missing %q", w)
		}
	}

	pNoRed := parseDoc(tpl, config.WarpRoutingConfig{Presets: map[string]bool{"reddit": false}})
	redditDC := false
	for _, r := range pNoRed.Route.Rules {
		if r.Outbound == "WARP" && slices.Contains(r.RuleSet, "rule-reddit") {
			t.Fatal("disabled reddit routed to WARP")
		}
		if r.Outbound == "DC" && slices.Contains(r.RuleSet, "rule-reddit") {
			redditDC = true
		}
	}
	if !redditDC {
		t.Fatal("reddit fallback DC missing")
	}
	pNF := parseDoc(tpl, config.WarpRoutingConfig{Presets: map[string]bool{"netflix": true}})
	if !slices.ContainsFunc(pNF.Route.RuleSet, func(r struct {
		Tag            string `json:"tag"`
		DownloadDetour string `json:"download_detour"`
	}) bool { return r.Tag == "rule-netflix" && r.DownloadDetour == "" }) {
		t.Fatal("rule-netflix missing or has detour")
	}
	pMig := parseDoc([]byte(`{"outbounds":[{"type":"direct","tag":"DC"}],"route":{"final":"DC","rule_set":[{"tag":"rule-reddit","type":"remote","format":"binary","download_detour":"DC","url":"https://example.com/reddit.srs"}],"rules":[]}}`), config.WarpRoutingConfig{})
	if pMig.Route.DefaultHTTPClient != "hc-direct" || pMig.Route.RuleSet[0].DownloadDetour != "" {
		t.Fatalf("legacy migration failed: %+v", pMig)
	}
	if pGlob := parseDoc(tpl, config.WarpRoutingConfig{Mode: config.WarpModeGlobalWarp, DirectDomains: []string{"direct.example.com", "full:exact.example.com"}, DirectCIDRs: []string{"198.51.100.0/24"}}); pGlob.Route.Final != "WARP" {
		t.Fatal("global_warp final!=WARP")
	}
	pByp := parseDoc(tpl, config.WarpRoutingConfig{Mode: config.WarpModeBypass, Presets: map[string]bool{"missav": true}, WarpDomains: []string{"example.com"}})
	if pByp.Route.Final != "DC" || slices.ContainsFunc(pByp.Route.Rules, func(r parsedRouteRule) bool { return r.Outbound == "WARP" }) {
		t.Fatal("bypass mode leaked WARP rules")
	}

	protOut, err := deploy.ApplyWarpRoutingWithProtectedDomains(tpl, config.WarpRoutingConfig{Mode: config.WarpModeGlobalWarp, Presets: map[string]bool{"google": true}}, []string{"node.example.com", "sub.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var pProt parsedRouteDoc
	_ = json.Unmarshal(protOut, &pProt)
	dnsIdx, selfIdx, warpIdx := -1, -1, -1
	for idx, r := range pProt.Route.Rules {
		if r.Outbound == "DC" && slices.Contains(r.IPCIDR, "8.8.8.8/32") && slices.Equal(r.Port, []int{53, 443, 853}) {
			dnsIdx = idx
		}
		if r.Outbound == "DC" && slices.Contains(r.DomainSuffix, "node.example.com") && slices.Contains(r.DomainSuffix, "sub.example.com") {
			selfIdx = idx
		}
		if r.Outbound == "WARP" && warpIdx < 0 {
			warpIdx = idx
		}
	}
	if dnsIdx < 0 || selfIdx < 0 || warpIdx < 0 || dnsIdx >= warpIdx || selfIdx >= warpIdx {
		t.Fatalf("protected rules order: dns=%d self=%d warp=%d", dnsIdx, selfIdx, warpIdx)
	}
	globalWR := config.WarpRoutingConfig{Mode: config.WarpModeGlobalWarp}
	if deploy.ExpectedTargetOutbound(globalWR, "", "8.8.8.8", "") != "Direct" || deploy.ExpectedTargetOutbound(globalWR, "panel.sub.example.com", "203.0.113.10", "", "sub.example.com") != "Direct" || len(deploy.BuildPresetStateList(config.WarpRoutingConfig{Mode: "split", Presets: map[string]bool{"openai": true}})) == 0 {
		t.Fatal("ExpectedTargetOutbound/BuildPresetStateList mismatch")
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, cfgPath, tpl)
	if _, err := deploy.ApplyLiveWarpRouting(cfgPath, config.WarpRoutingConfig{Presets: map[string]bool{"missav": true}}, &deploy.LiveWarpApplyDeps{CheckWarpPort: func() bool { return false }}); !errors.Is(err, deploy.ErrWarpTunnelUnavailable) {
		t.Fatalf("expected ErrWarpTunnelUnavailable: %v", err)
	}
	restoreCalled := false
	if _, err := deploy.ApplyLiveWarpRouting(cfgPath, config.WarpRoutingConfig{Presets: map[string]bool{"missav": true}}, &deploy.LiveWarpApplyDeps{
		CheckWarpPort: func() bool { return true }, ValidateConfig: func(string) error { return nil }, IsServiceActive: func() bool { return true },
		ReloadService: func(bool) error { return errors.New("sighup fail") }, RestoreService: func(w bool) error { restoreCalled = w; return nil },
	}); err == nil || !restoreCalled {
		t.Fatal("rollback/RestoreService failed")
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != string(tpl) {
		t.Fatal("config.json not rolled back")
	}
	testkit.AssertPerm0600(t, cfgPath)
}

func TestWarpCtlAndWatchdog_ThreeStageSelfHeal(t *testing.T) {
	t.Parallel()
	if _, _, _, _, err := deploy.ComputeQuickSwitchRouting(config.WarpRoutingConfig{Mode: config.WarpModeBypass}, "openai.com", "WARP"); !errors.Is(err, deploy.ErrWarpQuickSwitchInBypass) {
		t.Fatalf("bypass quick-switch: %v", err)
	}
	if _, _, _, _, err := deploy.ComputeQuickSwitchRouting(config.WarpRoutingConfig{}, "", "WARP"); err == nil {
		t.Fatal("empty target must fail")
	}
	if _, _, _, _, err := deploy.ComputeQuickSwitchRouting(config.WarpRoutingConfig{}, "openai.com", "INVALID"); err == nil {
		t.Fatal("invalid outbound must fail")
	}
	if nextWR, clean, out, preset, err := deploy.ComputeQuickSwitchRouting(config.WarpRoutingConfig{Mode: config.WarpModeSplit}, "https://missav.ws/en", "WARP"); err != nil || clean != "missav.ws" || out != "WARP" || preset == "" || !nextWR.IsPresetEnabled("missav", false) {
		t.Fatalf("quick-switch failed: %v", err)
	}

	tmp := t.TempDir()
	cfgPath, sbPath := filepath.Join(tmp, "singctl.yaml"), filepath.Join(tmp, "config.json")
	tpl, _ := deploy.TemplateFiles.ReadFile("templates/server_config.json")
	testkit.WriteFile0600(t, cfgPath, []byte("server:\n  node_domain: \"node.example.com\"\n"))
	testkit.WriteFile0600(t, sbPath, tpl)
	applyDeps := &deploy.LiveWarpApplyDeps{CheckWarpPort: func() bool { return true }, ValidateConfig: func(string) error { return nil }, IsServiceActive: func() bool { return false }, ReloadService: func(bool) error { return nil }}
	cliOpts := deploy.LocalWarpCLIOptions{
		ConfigPath: cfgPath, SingBoxConfigPath: sbPath, ApplyDeps: applyDeps,
		DaemonProbe:  func(bool) deploy.WarpDaemonStatus { return deploy.WarpDaemonStatus{Installed: true, Running: true, TunnelHealthy: true, SocksPort: 40000, WarpIP: "198.51.100.10", WarpLoc: "LAX"} },
		RotateWarpFn: func(string) (string, string, error) { return "198.51.100.99", "SJC", nil }, EnsureWarpFn: func(*config.Config) error { return nil },
	}
	for _, tc := range []struct{ sub, payload, want string }{
		{"status", `{"refresh":true}`, "198.51.100.10"}, {"quick-switch", `{"target":"missav.ws","outbound":"WARP"}`, "missav.ws"}, {"action", `{"action":"rekey"}`, "198.51.100.99"},
	} {
		if raw, err := deploy.ExecuteLocalWarpCLI(t.Context(), tc.sub, []byte(tc.payload), cliOpts); err != nil || !strings.Contains(string(raw), tc.want) {
			t.Fatalf("warp-ctl %s=(%s,%v)", tc.sub, string(raw), err)
		}
	}
	if _, err := deploy.ExecuteLocalWarpCLI(t.Context(), "unknown-cmd", nil, cliOpts); err == nil {
		t.Fatal("unknown subcommand must fail")
	}

	var actionMu sync.Mutex
	var probeHealthy atomic.Bool
	var switchCalls, rotateCalls atomic.Int32
	wdCfg := &config.Config{Server: config.ServerConfig{NodeDomain: "node.example.com", WarpRouting: config.WarpRoutingConfig{Mode: config.WarpModeSplit, Presets: map[string]bool{"x": true}}}}
	wd := deploy.NewWarpWatchdog(deploy.WarpWatchdogRuntime{
		ActionMu: &actionMu, SingBoxConfigPath: sbPath,
		LoadConfig:        func(time.Duration) (*config.Config, error) { return wdCfg.Clone(), nil },
		LiveDepsForConfig: func(*config.Config) *deploy.LiveWarpApplyDeps { return applyDeps },
		EvictAllWarpConns: func(context.Context) int { return 1 },
	})
	wd.SetDeps(&deploy.WarpWatchdogDeps{
		HasLegacyFscarmen: func() bool { return false },
		ProbeRealTargets:  func(time.Duration) (string, string, error) { if probeHealthy.Load() { return "198.51.100.55", "LAX", nil }; return "", "", os.ErrDeadlineExceeded },
		SwitchEndpoint:    func() (string, string, string, error) { switchCalls.Add(1); return "", "", "", os.ErrDeadlineExceeded },
		RotateIdentity:    func() (string, string, error) { rotateCalls.Add(1); return "", "", os.ErrDeadlineExceeded },
	})
	wd.RunTick(t.Context())
	var st1, st2, st3 deploy.WarpDaemonStatus
	wd.DecorateDaemonStatus(&st1)
	if st1.DegradedFallback || switchCalls.Load() != 0 {
		t.Fatalf("tick 1 debounce: %+v", st1)
	}
	wd.RunTick(t.Context())
	wd.DecorateDaemonStatus(&st2)
	if !st2.DegradedFallback || switchCalls.Load() != 1 || rotateCalls.Load() != 1 {
		t.Fatalf("tick 2 fallback: %+v sw=%d rot=%d", st2, switchCalls.Load(), rotateCalls.Load())
	}
	probeHealthy.Store(true)
	wd.RunTick(t.Context())
	wd.DecorateDaemonStatus(&st3)
	if st3.DegradedFallback {
		t.Fatal("DegradedFallback not cleared")
	}
}
