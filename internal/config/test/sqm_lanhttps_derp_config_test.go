// 文件职责：覆盖 SQMConfig、LANHTTPSConfig 与 ServerDerpConfig 的默认值、深拷贝、AST 保存清理及配置迁移契约测试。
package config_test

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singctl/configs"
	"singctl/internal/config"
)

func TestSQMAndLANHTTPSAndDerpConfig_DefaultsCloneAndAST(t *testing.T) {
	t.Parallel()

	// 1. SQMConfig defaults, normalization, Clone, IsEmpty
	var emptySQM config.SQMConfig
	if !emptySQM.IsEmpty() || emptySQM.EffectiveQdisc() != "cake" || emptySQM.EffectiveDiffServ() != "diffserv4" ||
		emptySQM.EffectiveLinkLayer() != "ethernet" || !emptySQM.EffectiveNAT() || !emptySQM.EffectiveAckFilter() {
		t.Fatalf("unexpected empty SQM defaults: %+v", emptySQM)
	}
	f := false
	sqmCfg := config.SQMConfig{
		Enabled:      true,
		Interface:    "pppoe-wan",
		UploadKbps:   80000,
		DownloadKbps: 0,
		Qdisc:        "CAKE",
		DiffServ:     "diffserv3",
		LinkLayer:    "pppoe",
		Overhead:     44,
		NAT:          &f,
		AckFilter:    &f,
	}
	if sqmCfg.IsEmpty() || sqmCfg.EffectiveDiffServ() != "diffserv3" || sqmCfg.EffectiveOverhead() != 44 || sqmCfg.EffectiveNAT() || sqmCfg.EffectiveAckFilter() {
		t.Fatalf("unexpected explicit SQM values: %+v", sqmCfg)
	}
	sqmClone := sqmCfg.Clone()
	sqmClone.SetNAT(true)
	if sqmCfg.EffectiveNAT() {
		t.Fatal("SQM Clone must deep-copy NAT bool ptr")
	}

	// 2. LANHTTPSConfig defaults, Clone, IsEmpty
	var emptyHTTPS config.LANHTTPSConfig
	if !emptyHTTPS.IsEmpty() || emptyHTTPS.EffectiveListenPort() != 443 || emptyHTTPS.EffectiveCertMode() != config.LANHTTPSCertModeLocalCA || !emptyHTTPS.EffectiveAutoHomeDomain() {
		t.Fatalf("unexpected empty LANHTTPS defaults: %+v", emptyHTTPS)
	}
	lhCfg := config.LANHTTPSConfig{
		Enabled:        true,
		ListenPort:     8443,
		CertMode:       config.LANHTTPSCertModeACMECF,
		Domain:         "home.example.com",
		CFDNSKey:       "cf-test-token",
		AutoHomeDomain: &f,
		Routes: []config.LANHTTPSRoute{
			{Host: "nas.example.com", Target: "http://192.168.1.20:5000", InsecureSkipVerify: true},
		},
		ExcludedHosts: []string{"luci.home", "adguard.home"},
	}
	if lhCfg.IsEmpty() || lhCfg.EffectiveListenPort() != 8443 || lhCfg.EffectiveCertMode() != config.LANHTTPSCertModeACMECF || lhCfg.EffectiveAutoHomeDomain() {
		t.Fatalf("unexpected explicit LANHTTPS values: %+v", lhCfg)
	}
	onlyExcluded := config.LANHTTPSConfig{ExcludedHosts: []string{"luci.home"}}
	if onlyExcluded.IsEmpty() {
		t.Fatal("LANHTTPSConfig with only ExcludedHosts must not be empty")
	}
	normExcluded := config.NormalizeExcludedHosts([]string{" Luci.Home. ", "adguard.home", "LUCI.HOME", "", "  "})
	if !slices.Equal(normExcluded, []string{"adguard.home", "luci.home"}) {
		t.Fatalf("NormalizeExcludedHosts mismatch: got %v", normExcluded)
	}
	lhClone := lhCfg.Clone()
	lhClone.Routes[0].Host = "mutated.example.com"
	lhClone.ExcludedHosts[0] = "mutated.home"
	lhClone.SetAutoHomeDomain(true)
	if lhCfg.Routes[0].Host == "mutated.example.com" || lhCfg.ExcludedHosts[0] == "mutated.home" || lhCfg.EffectiveAutoHomeDomain() {
		t.Fatal("LANHTTPS Clone must deep-copy routes, excluded_hosts slices and bool ptr")
	}

	// 3. ServerDerpConfig defaults, Clone, IsEmpty
	var emptyDerp config.ServerDerpConfig
	if !emptyDerp.IsEmpty() || emptyDerp.EffectiveDerpPort() != 3443 || emptyDerp.EffectiveStunPort() != 3478 ||
		!emptyDerp.EffectiveStunEnabled() || !emptyDerp.EffectiveVerifyClients() || !emptyDerp.EffectiveUseCaddyL4() ||
		emptyDerp.EffectiveRegionID() != 901 || emptyDerp.EffectiveRegionCode() != "custom" {
		t.Fatalf("unexpected empty Derp defaults: %+v", emptyDerp)
	}
	derpCfg := config.ServerDerpConfig{
		Enabled:       true,
		Domain:        "derp.example.com",
		DerpPort:      3443,
		StunEnabled:   &f,
		StunPort:      3478,
		VerifyClients: &f,
		UseCaddyL4:    &f,
		RegionID:      910,
		RegionCode:    "tyo",
		RegionName:    "Tokyo Home DERP",
	}
	derpClone := derpCfg.Clone()
	derpClone.SetStunEnabled(true)
	if derpCfg.EffectiveStunEnabled() {
		t.Fatal("ServerDerpConfig Clone must deep-copy bool ptrs")
	}

	// 4. AST Save preserves non-empty sections and prunes empty ones
	cfg := &config.Config{
		Subs:     []config.Subscription{{Name: "main", URL: "https://sub.example.com/s"}},
		SQM:      sqmCfg,
		LANHTTPS: lhCfg,
	}
	cloned := cfg.Clone()
	cloned.SQM.SetNAT(true)
	cloned.LANHTTPS.Routes[0].Host = "changed.example.com"
	if cfg.SQM.EffectiveNAT() || cfg.LANHTTPS.Routes[0].Host != "nas.example.com" {
		t.Fatal("Config.Clone must deep-copy SQM and LANHTTPS")
	}

	savedBytes, err := config.SaveConfigBytesAST(configs.ClientConfigYAML, cfg)
	if err != nil {
		t.Fatalf("SaveConfigBytesAST(enabled): %v", err)
	}
	if !strings.Contains(string(savedBytes), "sqm:") || !strings.Contains(string(savedBytes), "lan_https:") {
		t.Fatalf("expected sqm and lan_https in saved YAML:\n%s", string(savedBytes))
	}
	var roundTrip config.Config
	if err := yaml.Unmarshal(savedBytes, &roundTrip); err != nil {
		t.Fatalf("yaml.Unmarshal saved: %v", err)
	}
	if !roundTrip.SQM.Enabled || roundTrip.SQM.UploadKbps != 80000 || !roundTrip.LANHTTPS.Enabled || len(roundTrip.LANHTTPS.Routes) != 1 || !slices.Equal(roundTrip.LANHTTPS.ExcludedHosts, []string{"luci.home", "adguard.home"}) {
		t.Fatalf("roundTrip mismatch: sqm=%+v lan_https=%+v", roundTrip.SQM, roundTrip.LANHTTPS)
	}

	cfgCleared := cfg.Clone()
	cfgCleared.SQM = config.SQMConfig{}
	cfgCleared.LANHTTPS = config.LANHTTPSConfig{}
	clearedBytes, err := config.SaveConfigBytesAST(savedBytes, cfgCleared)
	if err != nil {
		t.Fatalf("SaveConfigBytesAST(cleared): %v", err)
	}
	if strings.Contains(string(clearedBytes), "\nsqm:") || strings.Contains(string(clearedBytes), "\nlan_https:") {
		t.Fatalf("empty sqm/lan_https should be pruned cleanly:\n%s", string(clearedBytes))
	}

	// 5. Server AST round-trip for server.derp
	srvCfg := &config.Config{
		Server: config.ServerConfig{
			NodeDomain: "node.example.com",
			CFDNSKey:   "cf-test-token",
			Derp:       derpCfg,
		},
	}
	srvSaved, err := config.SaveConfigBytesAST(configs.ServerConfigYAML, srvCfg)
	if err != nil {
		t.Fatalf("SaveConfigBytesAST(server): %v", err)
	}
	var srvRound config.Config
	if err := yaml.Unmarshal(srvSaved, &srvRound); err != nil || !srvRound.Server.Derp.Enabled || srvRound.Server.Derp.Domain != "derp.example.com" || srvRound.Server.Derp.RegionID != 910 {
		t.Fatalf("server derp roundTrip failed: err=%v derp=%+v", err, srvRound.Server.Derp)
	}
	if !slices.Contains([]int{910}, srvRound.Server.Derp.EffectiveRegionID()) {
		t.Fatal("unexpected region ID")
	}
}
