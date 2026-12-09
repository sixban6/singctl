// 文件职责：覆盖客户端 SQM/CAKE 与纯内网 HTTPS 子命令树注册校验及 enable/disable/status 自动 DNS 同步测试（兼容 -tags lite）。
package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/cmd"
	"singctl/internal/config"
	"singctl/internal/homedomain"
	"singctl/internal/lanhttps"
	"singctl/internal/localdns"
)

func TestRootCmd_MountsSQMAndLANHTTPSCommands(t *testing.T) {
	t.Parallel()
	root := cmd.NewRootCmd("/tmp/test-singctl.yaml", "/tmp/test-singctl.yaml", cmd.BuildInfo{Version: "test"})
	for _, sub := range []string{"status", "probe", "enable", "disable"} {
		c, _, err := root.Find([]string{"sqm", sub})
		if err != nil || c == nil || c.Name() != sub {
			t.Fatalf("sqm %q lookup failed: %v %v", sub, c, err)
		}
		if sub == "probe" {
			if c.Flags().Lookup("plan-up") == nil || c.Flags().Lookup("plan-down") == nil {
				t.Fatal("sqm probe missing --plan-up / --plan-down flags")
			}
		}
	}
	for _, sub := range []string{"status", "enable", "disable", "renew", "ca-cert"} {
		c, _, err := root.Find([]string{"https", sub})
		if err != nil || c == nil || c.Name() != sub {
			t.Fatalf("https %q lookup failed: %v %v", sub, c, err)
		}
	}
	if aliasCmd, _, err := root.Find([]string{"lan-https", "status"}); err != nil || aliasCmd == nil || aliasCmd.Name() != "status" {
		t.Fatalf("lan-https alias lookup failed: %v %v", aliasCmd, err)
	}
}

type cliMockDNSEngine struct {
	localdns.Engine
	mu      sync.Mutex
	added   []config.DNSRewriteRule
	deleted []config.DNSRewriteRule
}

func (m *cliMockDNSEngine) ID() string                { return "adguard" }
func (m *cliMockDNSEngine) Meta() localdns.EngineMeta { return localdns.EngineMeta{ID: "adguard", Name: "AdGuard Home"} }
func (m *cliMockDNSEngine) IsInstalled() bool         { return true }
func (m *cliMockDNSEngine) AddRewrite(_ context.Context, d, a string) error {
	m.mu.Lock()
	m.added = append(m.added, config.DNSRewriteRule{Domain: d, Answer: a})
	m.mu.Unlock()
	return nil
}
func (m *cliMockDNSEngine) DeleteRewrite(_ context.Context, d, a string) error {
	m.mu.Lock()
	m.deleted = append(m.deleted, config.DNSRewriteRule{Domain: d, Answer: a})
	m.mu.Unlock()
	return nil
}

func TestLANHTTPSCmd_EnableDisableSyncsDNSAndStatus(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "singctl.yaml")
	sbPath := filepath.Join(dir, "config.json")
	initCfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "nas", IP: "192.168.1.20"}},
		},
		DNS: config.ClientDNSConfig{
			Engine:   "adguard",
			WebPort:  3000,
			Rewrites: []config.DNSRewriteRule{{Domain: "nas.home", Answer: "192.168.1.20"}},
		},
	}
	if err := config.Save(cfgPath, initCfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sbPath, []byte(`{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"127.0.0.1","server_port":5353}],"rules":[]},"route":{"rules":[{"protocol":"dns","action":"hijack-dns"}],"final":"#VPS"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	eng := &cliMockDNSEngine{}
	lists := map[string][]string{}
	dmDeps := homedomain.DnsmasqDeps{
		IsOpenWrt: func() bool { return true },
		RunUCI: func(_ context.Context, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "-q" && args[1] == "get" {
				return strings.Join(lists[args[2]], " "), nil
			}
			if len(args) >= 2 && (args[0] == "add_list" || args[0] == "del_list") {
				k, v, _ := strings.Cut(args[1], "=")
				if args[0] == "add_list" {
					lists[k] = append(lists[k], v)
				} else {
					lists[k] = slices.DeleteFunc(lists[k], func(x string) bool { return x == v })
				}
			}
			return "", nil
		},
		ReloadDnsmasq: func(context.Context) error { return nil },
	}
	svc := lanhttps.NewService(lanhttps.Deps{
		StateDir:      filepath.Join(dir, "lan-https"),
		WebUIUpstream: "http://127.0.0.1:8090",
		LANIPFunc:     func() string { return "192.168.1.1" },
		BindAddrsFn:   func() []string { return []string{"127.0.0.1"} },
	})
	var notified int
	deps := cmd.LANHTTPSCmdDeps{
		StatusService: svc,
		ApplyService:  svc,
		DNSEngineFn:   func(*config.Config) localdns.Engine { return eng },
		DnsmasqDeps:   dmDeps,
		SingBoxPath:   sbPath,
		SkipRestart:   true,
		NotifyReload:  func() bool { notified++; return true },
	}

	// 1. enable syncs DNS rewrites, patches sing-box, reconciles dnsmasq, saves 0600 config.
	c1 := cmd.NewLANHTTPSCmdWithDeps(cfgPath, deps)
	var out1 bytes.Buffer
	c1.SetOut(&out1)
	c1.SetErr(&out1)
	c1.SetArgs([]string{"enable"})
	if err := c1.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("https enable failed: %v (out=%s)", err, out1.String())
	}
	if !slices.Contains(eng.added, config.DNSRewriteRule{Domain: "singctl.home", Answer: "192.168.1.1"}) ||
		!slices.Contains(eng.added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.1"}) ||
		!slices.Contains(eng.deleted, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}) {
		t.Fatalf("CLI enable DNS sync mismatch: added=%+v deleted=%+v", eng.added, eng.deleted)
	}
	if !slices.Contains(lists["dhcp.@dnsmasq[0].rebind_domain"], "home") || notified != 1 {
		t.Fatalf("expected dnsmasq rebind & daemon notify: lists=%+v notified=%d", lists, notified)
	}

	// 2. status reports lanIp, dnsSynced=true, dnsEngine="AdGuard Home".
	c2 := cmd.NewLANHTTPSCmdWithDeps(cfgPath, deps)
	var out2 bytes.Buffer
	c2.SetOut(&out2)
	c2.SetArgs([]string{"status"})
	if err := c2.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("https status failed: %v", err)
	}
	var st lanhttps.StatusReport
	if err := json.Unmarshal(out2.Bytes(), &st); err != nil {
		t.Fatalf("decode status JSON: %v; body=%s", err, out2.String())
	}
	if st.LANIP != "192.168.1.1" || !st.DNSSynced || st.DNSEngine != "AdGuard Home" {
		t.Fatalf("unexpected CLI status: %+v", st)
	}

	// 3. disable removes LAN HTTPS rewrites and restores nas.home -> 192.168.1.20.
	eng.added, eng.deleted = nil, nil
	c3 := cmd.NewLANHTTPSCmdWithDeps(cfgPath, deps)
	var out3 bytes.Buffer
	c3.SetOut(&out3)
	c3.SetErr(&out3)
	c3.SetArgs([]string{"disable"})
	if err := c3.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("https disable failed: %v (out=%s)", err, out3.String())
	}
	if !slices.Contains(eng.deleted, config.DNSRewriteRule{Domain: "singctl.home", Answer: "192.168.1.1"}) ||
		!slices.Contains(eng.added, config.DNSRewriteRule{Domain: "nas.home", Answer: "192.168.1.20"}) {
		t.Fatalf("CLI disable DNS cleanup mismatch: added=%+v deleted=%+v", eng.added, eng.deleted)
	}
}
