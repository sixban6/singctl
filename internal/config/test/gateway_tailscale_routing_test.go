// 文件职责：覆盖网关模式、Tailscale P2P 直连辅助与本地子网规则、及 TrafficCustomRule 校验与幂等管理测试。
package config_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/config"
)

func TestGateway_ModeWorkModeDelegatedAndSingBoxEnabled(t *testing.T) {
	t.Parallel()
	defCfg, _ := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://example.com/sub\"\n")
	if defCfg.Gateway.EffectiveMode() != "main" || defCfg.Gateway.IsSideRouter() || !defCfg.Gateway.IsEmpty() {
		t.Fatalf("default gateway: %+v", defCfg.Gateway)
	}
	sideCfg, dir := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://example.com/sub\"\ngateway:\n  mode:\"side\"\n  main_router_ip:\"192.168.100.1\"\n  modem_ip:\"192.168.3.1\"\n  lan_iface:\"eth0\"\n")
	if sideCfg.Gateway.EffectiveMode() != "side" || !sideCfg.Gateway.IsSideRouter() || sideCfg.Gateway.MainRouterIP != "192.168.100.1" || sideCfg.Gateway.ModemIP != "192.168.3.1" || sideCfg.Gateway.LANIface != "eth0" {
		t.Fatalf("side gateway: %+v", sideCfg.Gateway)
	}
	if rel := saveAndReload0600(t, filepath.Join(filepath.Dir(dir), "saved.yaml"), sideCfg); !rel.Gateway.IsSideRouter() || rel.Gateway.MainRouterIP != "192.168.100.1" {
		t.Fatalf("reloaded side gateway: %+v", rel.Gateway)
	}
	if err := config.MigrateConfig(dir, configs.DefaultConfigYAML); err != nil || strings.Contains(readFileStr(t, dir), "\nserver:") {
		t.Fatal("client migrate failed or leaked server")
	}

	for _, tc := range []struct {
		raw, want string
		ok        bool
	}{
		{"", config.WorkModeAuto, true}, {"auto", config.WorkModeAuto, true}, {"basic", config.WorkModeAudit, true},
		{"dns_only", config.WorkModeAudit, true}, {"lite", config.WorkModeAudit, true}, {"audit", config.WorkModeAudit, true},
		{"direct_audit", config.WorkModeAudit, true}, {"proxy", config.WorkModeProxy, true}, {"delegated", config.WorkModeDelegated, true},
		{"side_delegated", config.WorkModeDelegated, true}, {"passthrough", config.WorkModeDelegated, true}, {"invalid_mode", "", false},
	} {
		if got, ok := config.NormalizeWorkMode(tc.raw); ok != tc.ok || got != tc.want {
			t.Fatalf("NormalizeWorkMode(%q)=(%q,%v)", tc.raw, got, ok)
		}
	}

	sub := []config.Subscription{{Name: "s1", URL: "https://example.com/s1"}}
	for _, tc := range []struct {
		name              string
		cfg               *config.Config
		mode              string
		sb, audit, del    bool
	}{
		{"empty_auto", &config.Config{}, config.WorkModeAudit, true, true, false},
		{"legacy_basic", &config.Config{Gateway: config.GatewayConfig{WorkMode: "basic"}}, config.WorkModeAudit, true, true, false},
		{"with_subs", &config.Config{Subs: sub}, config.WorkModeProxy, true, false, false},
		{"audit_with_subs", &config.Config{Subs: sub, Gateway: config.GatewayConfig{WorkMode: config.WorkModeAudit}}, config.WorkModeProxy, true, false, false},
		{"proxy_no_subs", &config.Config{Gateway: config.GatewayConfig{WorkMode: config.WorkModeProxy}}, config.WorkModeAudit, true, true, false},
		{"main_delegated", &config.Config{Subs: sub, Gateway: config.GatewayConfig{Mode: "main", WorkMode: "delegated", SideRouterIP: "192.168.55.88"}}, config.WorkModeDelegated, false, false, true},
		{"main_side_auto", &config.Config{Subs: sub, Gateway: config.GatewayConfig{Mode: "main", SideRouterIP: "192.168.55.88"}}, config.WorkModeDelegated, false, false, true},
		{"side_delegated", &config.Config{Subs: sub, Gateway: config.GatewayConfig{Mode: "side", WorkMode: config.WorkModeDelegated}}, config.WorkModeProxy, true, false, false},
	} {
		if tc.cfg.EffectiveWorkMode() != tc.mode || tc.cfg.NeedsSingBox() != tc.sb || tc.cfg.IsDirectAuditMode() != tc.audit || tc.cfg.IsDelegatedMode() != tc.del {
			t.Fatalf("%s: mode=%q sb=%v audit=%v del=%v", tc.name, tc.cfg.EffectiveWorkMode(), tc.cfg.NeedsSingBox(), tc.cfg.IsDirectAuditMode(), tc.cfg.IsDelegatedMode())
		}
	}

	delCfg, delPath := loadFromYAML(t, "subs: []\ngateway:\n  mode: \"main\"\n  work_mode: \"delegated\"\n  side_router_ip:\"192.168.55.88\"\n  side_router_failover:false\n  singbox_enabled:false\n")
	if delCfg.Gateway.SideRouterIP != "192.168.55.88" || delCfg.Gateway.IsSideRouterFailoverEnabled() || delCfg.Gateway.IsSingBoxEnabled() || delCfg.NeedsSingBox() {
		t.Fatalf("delegated load: %+v", delCfg.Gateway)
	}
	cl := delCfg.Clone()
	*cl.Gateway.SideRouterFailover = true
	cl.Gateway.SetSingBoxEnabled(true)
	if delCfg.Gateway.IsSideRouterFailoverEnabled() || delCfg.Gateway.IsSingBoxEnabled() || !cl.Gateway.IsSingBoxEnabled() {
		t.Fatal("Clone leaked Gateway")
	}
	_ = config.MigrateConfig(delPath, configs.DefaultConfigYAML)
	if mig, err := config.Load(delPath); err != nil || mig.Gateway.WorkMode != config.WorkModeDelegated || mig.Gateway.SideRouterIP != "192.168.55.88" || mig.Gateway.IsSideRouterFailoverEnabled() {
		t.Fatalf("migrated gateway: %+v err=%v", mig.Gateway, err)
	} else {
		mig.Gateway.SetSingBoxEnabled(true)
		if !mig.Gateway.IsSingBoxEnabled() {
			t.Fatal("SetSingBoxEnabled failed")
		}
	}
}

func TestTailscaleP2PAssist_And_TrafficRoutingRules(t *testing.T) {
	t.Parallel()
	var def config.TailscaleP2PAssistConfig
	if def.EffectiveJITWindowSec() != 5 || def.EffectiveCooldownSec() != 300 || !def.EffectivePayloadFilter() || def.EffectiveListenPort() != 41641 || !def.EffectiveDownstreamAssist() || !def.EffectiveSandboxUjail() {
		t.Fatal("TailscaleP2PAssist defaults mismatch")
	}
	low, high := config.TailscaleP2PAssistConfig{JITWindowSec: 1, CooldownSec: 5}, config.TailscaleP2PAssistConfig{JITWindowSec: 99, CooldownSec: 9999, ListenPort: 51820, PayloadFilter: boolPtr(false)}
	if low.EffectiveJITWindowSec() != 3 || low.EffectiveCooldownSec() != 30 || high.EffectiveJITWindowSec() != 10 || high.EffectiveCooldownSec() != 3600 || high.EffectiveListenPort() != 51820 || high.EffectivePayloadFilter() {
		t.Fatal("clamping mismatch")
	}
	for _, tc := range []struct {
		raw, want string
		ok        bool
	}{{"outbound_only", config.TailscaleAccessOutboundOnly, true}, {"BIDIRECTIONAL_TIMED", config.TailscaleAccessBidirectionalTimed, true}, {"bidirectional", config.TailscaleAccessBidirectional, true}, {"", config.TailscaleAccessOutboundOnly, true}, {"invalid", "", false}} {
		if g, ok := config.NormalizeTailscaleAccessMode(tc.raw); ok != tc.ok || g != tc.want {
			t.Fatalf("NormalizeTailscaleAccessMode(%q)", tc.raw)
		}
	}
	for _, tc := range []struct {
		raw, want string
		ok        bool
	}{{"", config.TailscaleScopeAll, true}, {"ALLOWLIST", config.TailscaleScopeAllowlist, true}, {"denylist", config.TailscaleScopeDenylist, true}, {"bogus", "", false}} {
		if g, ok := config.NormalizeTailscaleSubnetScope(tc.raw); ok != tc.ok || g != tc.want {
			t.Fatalf("NormalizeTailscaleSubnetScope(%q)", tc.raw)
		}
	}

	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	act := config.TailscaleP2PPeerConfig{AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: now.Add(48 * time.Hour).Format(time.RFC3339)}
	exp := config.TailscaleP2PPeerConfig{AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: now.Add(-time.Second).Format(time.RFC3339)}
	bad := config.TailscaleP2PPeerConfig{AccessMode: config.TailscaleAccessBidirectionalTimed, BidirectionalUntil: "bad-ts"}
	perm := config.TailscaleP2PPeerConfig{AccessMode: config.TailscaleAccessBidirectional}
	if act.EffectiveAccessMode(now) != config.TailscaleAccessBidirectionalTimed || act.RemainingBidirectional(now) != 48*time.Hour ||
		exp.EffectiveAccessMode(now) != config.TailscaleAccessOutboundOnly || exp.RemainingBidirectional(now) != 0 ||
		bad.EffectiveAccessMode(now) != config.TailscaleAccessOutboundOnly || perm.EffectiveAccessMode(now) != config.TailscaleAccessBidirectional {
		t.Fatal("peer access mode mismatch")
	}

	cfg, path := loadFromYAML(t, "subs:\n  - name: \"main\"\n    url: \"https://example.com/sub\"\ntailscale:\n  subnets: \"192.168.31.0/24\"\n  p2p_assist:\n    enabled:true\n    jit_window_sec:6\n    cooldown_sec:180\n    payload_filter:false\n    sandbox_ujail:true\n    listen_port:41641\n    role_mode:\"gateway\"\n    downstream_assist:false\n    local_rules:\n      - cidr:\"192.168.31.0/24\"\n        scope:\"allowlist\"\n        devices: [\"192.168.31.88\"]\n    peers:\n      - id:\"nPeer111CNTRL\"\n        name:\"router-remote\"\n        tailscale_ip:\"100.64.200.2\"\n        jit_enabled:true\n        access_mode:\"bidirectional_timed\"\n        bidirectional_until:\"2026-11-30T00:00:00Z\"\n        allowed_lan_targets: [\"192.168.180.10:8445\"]\n")
	p2p := cfg.Tailscale.P2PAssist
	if !p2p.Enabled || p2p.EffectiveJITWindowSec() != 6 || p2p.EffectiveCooldownSec() != 180 || p2p.EffectivePayloadFilter() || !p2p.EffectiveSandboxUjail() || p2p.RoleMode != "gateway" || p2p.EffectiveDownstreamAssist() || len(p2p.LocalRules) != 1 || len(p2p.Peers) != 1 || p2p.Peers[0].ID != "nPeer111CNTRL" {
		t.Fatalf("loaded P2PAssist: %+v", p2p)
	}
	cl := cfg.Clone()
	cl.Tailscale.P2PAssist.LocalRules[0].Devices[0] = "192.168.31.99"
	*cl.Tailscale.P2PAssist.DownstreamAssist = true
	if cfg.Tailscale.P2PAssist.LocalRules[0].Devices[0] != "192.168.31.88" || cfg.Tailscale.P2PAssist.EffectiveDownstreamAssist() {
		t.Fatal("Clone leaked LocalRules")
	}
	_ = config.MigrateConfig(path, configs.DefaultConfigYAML)
	if mig, err := config.Load(path); err != nil || !mig.Tailscale.P2PAssist.Enabled || len(mig.Tailscale.P2PAssist.Peers) != 1 || !strings.Contains(readFileStr(t, path), "p2p_assist") {
		t.Fatalf("MigrateConfig p2p_assist: err=%v", err)
	}
	cfg.Tailscale.P2PAssist.Enabled, cfg.Tailscale.P2PAssist.Peers = false, nil
	if cleared := saveAndReload0600(t, path, cfg); cleared.Tailscale.P2PAssist.Enabled || len(cleared.Tailscale.P2PAssist.Peers) != 0 {
		t.Fatal("cleared peers survived")
	}

	for _, tc := range []struct {
		name     string
		in, want config.TrafficCustomRule
		err      bool
	}{
		{"suffix", config.TrafficCustomRule{Target: "https://*.Api.Example.com:443/v1/test.", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS"}, config.TrafficCustomRule{Target: "api.example.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS"}, false},
		{"exact", config.TrafficCustomRule{Target: "API.Example.com.", MatchType: config.TrafficMatchDomain, Outbound: "Proxy"}, config.TrafficCustomRule{Target: "api.example.com", MatchType: config.TrafficMatchDomain, Outbound: "Proxy"}, false},
		{"ipv4", config.TrafficCustomRule{Target: "198.51.100.20", Outbound: "DIRECT"}, config.TrafficCustomRule{Target: "198.51.100.20/32", MatchType: config.TrafficMatchIPCIDR, Outbound: config.TrafficOutboundDirect}, false},
		{"cidr", config.TrafficCustomRule{Target: "198.51.100.5/24", MatchType: config.TrafficMatchIPCIDR, Outbound: "🇭🇰 香港"}, config.TrafficCustomRule{Target: "198.51.100.0/24", MatchType: config.TrafficMatchIPCIDR, Outbound: "🇭🇰 香港"}, false},
		{"ipv6", config.TrafficCustomRule{Target: "2001:db8::1", Outbound: "direct"}, config.TrafficCustomRule{Target: "2001:db8::1/128", MatchType: config.TrafficMatchIPCIDR, Outbound: config.TrafficOutboundDirect}, false},
		{"src_ip", config.TrafficCustomRule{Target: "example.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS", SourceIP: "192.168.1.50/32"}, config.TrafficCustomRule{Target: "example.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS", SourceIP: "192.168.1.50"}, false},
		{"empty_t", config.TrafficCustomRule{Outbound: "#VPS"}, config.TrafficCustomRule{}, true},
		{"empty_o", config.TrafficCustomRule{Target: "example.com", Outbound: "   "}, config.TrafficCustomRule{}, true},
		{"inject", config.TrafficCustomRule{Target: "example.com;rm -rf /", Outbound: "#VPS"}, config.TrafficCustomRule{}, true},
		{"cidr_dom", config.TrafficCustomRule{Target: "example.com", MatchType: config.TrafficMatchIPCIDR, Outbound: "#VPS"}, config.TrafficCustomRule{}, true},
		{"dom_ip", config.TrafficCustomRule{Target: "198.51.100.20", MatchType: config.TrafficMatchDomain, Outbound: "#VPS"}, config.TrafficCustomRule{}, true},
		{"bad_src", config.TrafficCustomRule{Target: "example.com", Outbound: "#VPS", SourceIP: "not-an-ip"}, config.TrafficCustomRule{}, true},
		{"ctrl_out", config.TrafficCustomRule{Target: "example.com", Outbound: "bad\noutbound"}, config.TrafficCustomRule{}, true},
	} {
		got, err := config.NormalizeTrafficCustomRule(tc.in)
		if (err != nil) != tc.err || (!tc.err && (got.Target != tc.want.Target || got.MatchType != tc.want.MatchType || got.Outbound != tc.want.Outbound || got.SourceIP != tc.want.SourceIP)) {
			t.Fatalf("%s: got=(%+v,%v)", tc.name, got, err)
		}
	}

	var tr config.TrafficRoutingConfig
	r1, err := tr.UpsertRule(config.TrafficCustomRule{Target: "api.example.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS"})
	if err != nil || r1.CreatedAt == "" || tr.IsEmpty() {
		t.Fatalf("UpsertRule: %+v %v", r1, err)
	}
	_, _ = tr.UpsertRule(config.TrafficCustomRule{Target: "API.Example.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "DIRECT"})
	_, _ = tr.UpsertRule(config.TrafficCustomRule{Target: "api.example.com", MatchType: config.TrafficMatchDomainSuffix, Outbound: "#VPS", SourceIP: "192.168.1.50"})
	clTR := tr.Clone()
	clTR.Rules[0].Outbound = "Mutated"
	if len(tr.Rules) != 2 || tr.Rules[0].Outbound != config.TrafficOutboundDirect || tr.RemoveRule("missing.example.com", config.TrafficMatchDomainSuffix, "") ||
		!tr.RemoveRule("api.example.com", config.TrafficMatchDomainSuffix, "") || len(tr.Rules) != 1 ||
		!tr.RemoveRule("api.example.com", config.TrafficMatchDomainSuffix, "192.168.1.50") || !tr.IsEmpty() {
		t.Fatal("TrafficRoutingConfig upsert/clone/remove failed")
	}
}
