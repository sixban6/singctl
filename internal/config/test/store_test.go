// 文件职责：验证 Config 零反射深拷贝（Clone）全字段隔离与 config.Store 原子快照仓库的指纹重载、坏配置兜底及高并发读写安全。
package config_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestConfigClone_DeepIsolation(t *testing.T) {
	t.Parallel()
	orig := &config.Config{
		Subs:    []config.Subscription{{Name: "sub-a", URL: "https://sub.example.com/a", Include: "US", Rename: []config.RenameRule{{Match: "a", Replace: "b"}}}},
		GitHub:  config.GitHubConfig{MirrorURL: "https://gh-proxy.com"},
		Hy2:     config.Hy2Config{Up: 50, Down: 300},
		DNS:     config.ClientDNSConfig{Enabled: boolPtr(true), DNSPort: 5353, WebPort: 3000, Username: "root", Password: "secret"},
		Gateway: config.GatewayConfig{Mode: "side", MainRouterIP: "192.168.1.1"},
		Tailscale: config.TailscaleConfig{AuthKey: "ts-test-key", Subnets: "192.168.1.0/24", P2PAssist: config.TailscaleP2PAssistConfig{
			Enabled: true, PayloadFilter: boolPtr(true), Peers: []config.TailscaleP2PPeerConfig{{ID: "peer-1", Name: "macbook", AllowedLANTargets: []string{"192.168.1.10/32"}}},
		}},
		Server: config.ServerConfig{NodeDomain: "node.example.com", WarpRouting: config.WarpRoutingConfig{
			Mode: config.WarpModeSplit, Presets: map[string]bool{"openai": true},
			WarpDomains: []string{"openai.com"}, WarpCIDRs: []string{"198.51.100.0/24"}, DirectDomains: []string{"example.com"}, DirectCIDRs: []string{"203.0.113.0/24"},
		}},
		Watchdog: config.WatchdogConfig{Interval: 180, PreserveManualConfig: boolPtr(true), Failover: config.WatchdogFailoverConfig{Enabled: boolPtr(true), Groups: []string{"Proxy", "AI"}, ProbeURLs: []string{"https://www.gstatic.com/generate_204"}}},
		Firewall: config.FirewallConfig{Mode: "standard", Whitelist: []string{"192.168.1.0/24"}, ExtraForeverBan: []string{"198.51.100.99"}, ProtectedPorts: []int{22, 443}},
		Audit:    config.AuditConfig{Whitelist: []string{"example.com"}, PCDNBlock: boolPtr(false), Throttles: []config.AuditThrottleRule{{Target: "192.168.1.50", RateKBps: 512}}},
		CustomRules: config.CustomRulesConfig{
			Block: []config.BlockRule{{Target: "bad.example.com", Reason: "test"}}, Outbounds: []config.OutboundRule{{Tag: "Custom", Outbounds: []string{"US-1"}, InterruptExistConnections: boolPtr(false)}},
			Route: []map[string]any{{"domain": []string{"a.example.com"}, "outbound": "direct"}}, DNS: []map[string]any{{"server": "local", "domain": []any{"b.example.com"}}},
		},
		TrafficRouting: config.TrafficRoutingConfig{Presets: map[string]config.TrafficRuleOverride{"ai": {Enabled: boolPtr(true), Outbound: "AI"}}},
	}
	orig.SetSourcePath("/etc/singctl/singctl.yaml")

	cloned := orig.Clone()
	if cloned == nil || cloned == orig || cloned.SourcePath() != orig.SourcePath() {
		t.Fatalf("Clone: %v", cloned)
	}
	cloned.Subs[0].Name, cloned.Subs[0].Rename[0].Replace, *cloned.DNS.Enabled = "mutated", "z", false
	*cloned.Tailscale.P2PAssist.PayloadFilter = false
	cloned.Tailscale.P2PAssist.Peers[0].AllowedLANTargets[0] = "10.0.0.1/32"
	cloned.Server.WarpRouting.Presets["openai"] = false
	cloned.Server.WarpRouting.WarpDomains[0], cloned.Server.WarpRouting.WarpCIDRs[0] = "m.example.com", "192.0.2.0/24"
	cloned.Server.WarpRouting.DirectDomains[0], cloned.Server.WarpRouting.DirectCIDRs[0] = "m2.example.com", "192.0.2.1/32"
	*cloned.Watchdog.PreserveManualConfig, *cloned.Watchdog.Failover.Enabled = false, false
	cloned.Watchdog.Failover.Groups[0], cloned.Watchdog.Failover.ProbeURLs[0] = "Direct", "https://example.com"
	cloned.Firewall.Whitelist[0], cloned.Firewall.ExtraForeverBan[0], cloned.Firewall.ProtectedPorts[0] = "10.0.0.0/8", "203.0.113.5", 8080
	cloned.Audit.Whitelist[0], *cloned.Audit.PCDNBlock, cloned.Audit.Throttles[0].RateKBps = "changed.example.com", true, 9999
	cloned.CustomRules.Block[0].Target = "changed.example.com"
	cloned.CustomRules.Outbounds[0].Outbounds[0], *cloned.CustomRules.Outbounds[0].InterruptExistConnections = "JP-1", true
	cloned.CustomRules.Route[0]["outbound"] = "block"
	cloned.CustomRules.Route[0]["domain"].([]string)[0] = "mutated.example.com"
	cloned.CustomRules.DNS[0]["domain"].([]any)[0] = "mutated-dns.example.com"
	*cloned.TrafficRouting.Presets["ai"].Enabled = false

	if orig.Subs[0].Name != "sub-a" || orig.Subs[0].Rename[0].Replace != "b" || !*orig.DNS.Enabled ||
		!*orig.Tailscale.P2PAssist.PayloadFilter || orig.Tailscale.P2PAssist.Peers[0].AllowedLANTargets[0] != "192.168.1.10/32" ||
		!orig.Server.WarpRouting.Presets["openai"] || orig.Server.WarpRouting.WarpDomains[0] != "openai.com" || orig.Server.WarpRouting.DirectCIDRs[0] != "203.0.113.0/24" ||
		!*orig.Watchdog.PreserveManualConfig || !*orig.Watchdog.Failover.Enabled || orig.Watchdog.Failover.Groups[0] != "Proxy" ||
		orig.Firewall.Whitelist[0] != "192.168.1.0/24" || orig.Firewall.ProtectedPorts[0] != 22 ||
		orig.Audit.Whitelist[0] != "example.com" || *orig.Audit.PCDNBlock || orig.Audit.Throttles[0].RateKBps != 512 ||
		orig.CustomRules.Block[0].Target != "bad.example.com" || orig.CustomRules.Outbounds[0].Outbounds[0] != "US-1" || *orig.CustomRules.Outbounds[0].InterruptExistConnections ||
		orig.CustomRules.Route[0]["outbound"] != "direct" || orig.CustomRules.Route[0]["domain"].([]string)[0] != "a.example.com" ||
		orig.CustomRules.DNS[0]["domain"].([]any)[0] != "b.example.com" || !*orig.TrafficRouting.Presets["ai"].Enabled ||
		(*config.Config)(nil).Clone() != nil {
		t.Fatal("Clone leaked mutation")
	}
}

func TestStore_LifecycleReloadUpdateOptionsAndRace(t *testing.T) {
	t.Parallel()
	cfgPath := filepath.Join(t.TempDir(), "singctl.yaml")
	writeYAML := func(up int, extra string) { testkit.WriteFile0600(t, cfgPath, fmt.Appendf(nil, "hy2:\n  up: %d\n  down: 200\n%s", up, extra)) }
	writeYAML(21, "")

	s := config.NewStore(cfgPath)
	first := s.Get()
	if s.Path() != cfgPath || s.Revision() != 1 || first.Hy2.Up != 21 {
		t.Fatalf("init store: path=%q rev=%d up=%d", s.Path(), s.Revision(), first.Hy2.Up)
	}
	if ch, same := s.ReloadIfChanged(false); ch || same != first || s.Revision() != 1 {
		t.Fatal("unchanged ReloadIfChanged should skip")
	}
	writeYAML(45, "# updated\n")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(cfgPath, future, future)
	if ch, up := s.ReloadIfChanged(false); !ch || up.Hy2.Up != 45 || s.Revision() != 2 {
		t.Fatalf("disk reload: ch=%v up=%d rev=%d", ch, up.Hy2.Up, s.Revision())
	}
	testkit.WriteFile0600(t, cfgPath, []byte("subs: [unclosed\n"))
	future2 := future.Add(2 * time.Second)
	_ = os.Chtimes(cfgPath, future2, future2)
	if ch, fb := s.ReloadIfChanged(true); ch || fb.Hy2.Up != 45 || s.Get().Hy2.Up != 45 || s.Revision() != 2 {
		t.Fatal("last-known-good not preserved")
	}
	if _, err := s.LoadLatest(); err == nil {
		t.Fatal("LoadLatest must surface parse error")
	}

	writeYAML(21, "")
	s2 := config.NewStore(cfgPath)
	revBefore := s2.Revision()
	if err := s2.Update(func(c *config.Config) error { c.Hy2.Up = 88; return nil }); err != nil {
		t.Fatal(err)
	}
	testkit.AssertPerm0600(t, cfgPath)
	if disk, err := config.Load(cfgPath); err != nil || disk.Hy2.Up != 88 || s2.Get().Hy2.Up != 88 || s2.Revision() != revBefore+1 {
		t.Fatalf("Update mismatch: %+v %v", disk, err)
	}
	sentinel := errors.New("validation failed")
	if err := s2.Update(func(c *config.Config) error { c.Hy2.Up = 999; return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel, got %v", err)
	}
	if diskAfter, _ := config.Load(cfgPath); diskAfter.Hy2.Up != 88 || s2.Get().Hy2.Up != 88 || s2.Revision() != revBefore+1 {
		t.Fatal("mutator error leaked mutation")
	}

	var loadCalls, saveCalls atomic.Int32
	s3 := config.NewStore(filepath.Join(t.TempDir(), "s3.yaml"),
		config.WithInitialConfig(&config.Config{Hy2: config.Hy2Config{Up: 33, Down: 300}}),
		config.WithLoader(func(string) (*config.Config, error) { loadCalls.Add(1); return &config.Config{Hy2: config.Hy2Config{Up: 77, Down: 700}}, nil }),
		config.WithSaver(func(p string, _ *config.Config) error { saveCalls.Add(1); return os.WriteFile(p, []byte("hy2:\n  up: 77\n  down: 700\n"), 0600) }),
	)
	cl := s3.GetClone()
	cl.Hy2.Up = 111
	if s3.Revision() != 1 || s3.Get().Hy2.Up != 33 {
		t.Fatal("GetClone mutated Store")
	}
	s3.Set(&config.Config{Hy2: config.Hy2Config{Up: 55, Down: 500}})
	if s3.Get().Hy2.Up != 55 || s3.Revision() != 2 || s3.Update(func(c *config.Config) error { c.Hy2.Up = 77; return nil }) != nil || saveCalls.Load() != 1 {
		t.Fatal("Set/Update failed")
	}
	s3.Invalidate()
	if loaded, err := s3.LoadLatest(); err != nil || loaded.Hy2.Up != 77 || loadCalls.Load() != 1 {
		t.Fatalf("LoadLatest after Invalidate: %+v %v %d", loaded, err, loadCalls.Load())
	}

	racePath := filepath.Join(t.TempDir(), "race.yaml")
	testkit.WriteFile0600(t, racePath, []byte("hy2:\n  up: 20\n  down: 200\n"))
	sr := config.NewStore(racePath)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 200 {
				c := sr.Get()
				if c == nil {
					t.Error("Get() nil")
					return
				}
				_ = c.Hy2.Up
				_ = sr.GetClone().Hy2.Down
				_ = sr.Revision()
				_, _ = sr.ReloadIfChanged(false)
				_, _ = sr.LoadLatest()
			}
		})
	}
	for w := range 4 {
		wg.Go(func() {
			for i := range 50 {
				if err := sr.Update(func(c *config.Config) error { c.Hy2.Up = 30 + w*10 + i%5; return nil }); err != nil {
					t.Errorf("Update: %v", err)
					return
				}
				if i%10 == 0 {
					c := sr.GetClone()
					c.Hy2.Down = 250 + w
					sr.Set(c)
				}
			}
		})
	}
	wg.Wait()
	if sr.Revision() == 0 || sr.Get() == nil {
		t.Fatal("final store state invalid")
	}
}
