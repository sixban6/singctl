// 文件职责：TDD 回归测试守护进程跨 IP 漂移策略自动跟随（0600 落盘、Tailscale P2P 重载、DirectDevices 热同步、并发冲突自动撤销及 -race 竞态安全）。
package daemon_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/daemon"
	"singctl/internal/testkit"
)

func seedDaemonDriftCollector(t *testing.T, cfg *config.Config, dir string) (*audit.Collector, func([]map[string]any), func(time.Time)) {
	t.Helper()
	var mu sync.Mutex
	var conns []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		snap := slices.Clone(conns)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"connections": snap})
	}))
	t.Cleanup(srv.Close)

	nowVal := time.Date(2026, 11, 30, 7, 0, 0, 0, time.FixedZone("CST", 8*3600))
	var nowMu sync.Mutex
	col := audit.NewCollectorWithOptions(cfg, audit.CollectorOptions{LowMemory: new(false), MemTotalBytes: 2 << 30})
	col.SetEndpointsForTest([]string{srv.URL}, "", filepath.Join(dir, "audit-state.json"))
	col.SetProfileHistoryPathForTest(filepath.Join(dir, "audit-history.json"), 128<<10)
	col.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	col.SetNowFuncForTest(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return nowVal
	})
	setConns := func(rows []map[string]any) {
		mu.Lock()
		conns = rows
		mu.Unlock()
	}
	setNow := func(tm time.Time) {
		nowMu.Lock()
		nowVal = tm
		nowMu.Unlock()
	}

	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, time.FixedZone("CST", 8*3600))
	sampleSpan := func(startMin, durMin int, ip string, hosts []string) {
		for m := range durMin {
			ts := dayBase.Add(time.Duration(startMin+m)*time.Minute + 7*time.Second)
			var batch []map[string]any
			for i, h := range hosts {
				batch = append(batch, map[string]any{
					"id":       ip + "-" + h + "-" + string(rune('a'+m)) + string(rune('0'+i)),
					"upload":   16 * 1024,
					"download": 240 * 1024,
					"start":    ts.Format(time.RFC3339),
					"chains":   []string{"DIRECT"},
					"rule":     "final",
					"metadata": map[string]any{"network": "tcp", "sourceIP": ip, "destinationIP": "203.0.113.50", "destinationPort": "443", "host": h},
				})
			}
			setNow(ts)
			setConns(batch)
			chk(t, col.SampleActiveConnections(t.Context()), "seed sample")
		}
	}

	sampleSpan(6*60, 15, "192.168.27.99", []string{"api.bilibili.com"})
	hostsOld := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "szshort.weixin.qq.com", "music.163.com", "sf1-cdn-tos.bytegoofy.com", "mesu.apple.com",
		"update01.rarecdn.example.net", "sub1.uniquepool.example.org",
	}
	hostsNew := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "szshort.weixin.qq.com", "music.163.com", "sf1-cdn-tos.bytegoofy.com", "mesu.apple.com",
		"update01.rarecdn.example.net", "sub2.uniquepool.example.org",
	}
	sampleSpan(7*60+10, 30, "192.168.27.143", hostsOld)
	sampleSpan(10*60, 40, "192.168.27.220", hostsNew)
	setNow(dayBase.Add(10*time.Hour + 41*time.Minute))
	return col, setConns, setNow
}

func TestDaemon_DriftPolicySyncAutoFollowAndSplitRevoke(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "phone-ios", IP: "192.168.27.143"}},
		},
		Audit: config.AuditConfig{DirectDevices: []string{"192.168.27.143"}},
		Tailscale: config.TailscaleConfig{
			P2PAssist: config.TailscaleP2PAssistConfig{
				Enabled:    true,
				RoleMode:   "gateway",
				LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.27.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.27.143"}}},
			},
		},
	}
	cfgPath := filepath.Join(dir, "singctl.yaml")
	testkit.AssertNoErr(t, config.Save(cfgPath, cfg))

	col, _, _ := seedDaemonDriftCollector(t, cfg, dir)
	var p2pCalls, directCalls atomic.Int32
	var lastDirectIPs []string
	var hookMu sync.Mutex

	d := daemon.NewDaemonWithOptions(cfg, daemon.DaemonOptions{
		ConfigPath:      cfgPath,
		Paths:           testDaemonPaths(dir),
		SkipSignalSetup: true,
		AuditCollector:  col,
		DriftPolicyDeps: &daemon.DriftPolicyDeps{
			ReconcileP2P: func(_ context.Context, p2pCfg config.TailscaleP2PAssistConfig) error {
				callIdx := p2pCalls.Add(1)
				if callIdx == 1 {
					chk(t, slices.Contains(p2pCfg.LocalRules[0].Devices, "192.168.27.220"), "first reconcile must receive .220")
				} else {
					chk(t, !slices.Contains(p2pCfg.LocalRules[0].Devices, "192.168.27.220") && slices.Contains(p2pCfg.LocalRules[0].Devices, "192.168.27.143"), "revoke reconcile must remove .220 and keep .143")
				}
				return nil
			},
			SyncDirectDevices: func(_ context.Context, c *config.Config, changedIPs []string) error {
				callIdx := directCalls.Add(1)
				hookMu.Lock()
				lastDirectIPs = slices.Clone(changedIPs)
				hookMu.Unlock()
				if callIdx == 1 {
					chk(t, c.Audit.IsDeviceDirect("192.168.27.220"), "first sync direct must see .220")
				} else {
					chk(t, !c.Audit.IsDeviceDirect("192.168.27.220") && c.Audit.IsDeviceDirect("192.168.27.143"), "revoke sync direct must remove .220 and keep .143")
				}
				return nil
			},
		},
	})

	res1 := d.SyncDriftPoliciesOnce(t.Context())
	chk(t, res1.Synced && res1.P2PReconciled && res1.DirectSynced, "expected first sync to follow both policies", res1)
	chk(t, p2pCalls.Load() == 1 && directCalls.Load() == 1, "reconcile hooks must run once each")
	testkit.AssertPerm0600(t, cfgPath)

	reloaded, err := config.Load(cfgPath)
	testkit.AssertNoErr(t, err)
	chk(t, slices.Contains(reloaded.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.27.220"), "saved config must contain .220 allowlist")
	chk(t, reloaded.Audit.IsDeviceDirect("192.168.27.220"), "saved config must contain .220 direct_devices")

	// 第二次调用必须是干净 no-op
	res2 := d.SyncDriftPoliciesOnce(t.Context())
	chk(t, !res2.Synced && p2pCalls.Load() == 1 && directCalls.Load() == 1, "second sync must be idempotent no-op", res2)

	// 手动或冲突拆分后，下一次 SyncDriftPoliciesOnce 自动撤销 .220，并保留 .143
	chk(t, col.SplitDeviceIdentities("192.168.27.220", "192.168.27.143"), "split identities")
	res3 := d.SyncDriftPoliciesOnce(t.Context())
	chk(t, res3.Synced && res3.P2PReconciled && res3.DirectSynced, "split must trigger revocation sync", res3)
	testkit.AssertPerm0600(t, cfgPath)

	reloadedAfterSplit, err := config.Load(cfgPath)
	testkit.AssertNoErr(t, err)
	chk(t, !slices.Contains(reloadedAfterSplit.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.27.220") && slices.Contains(reloadedAfterSplit.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.27.143"), "allowlist after revocation", reloadedAfterSplit.Tailscale.P2PAssist.LocalRules[0].Devices)
	chk(t, !reloadedAfterSplit.Audit.IsDeviceDirect("192.168.27.220") && reloadedAfterSplit.Audit.IsDeviceDirect("192.168.27.143"), "direct_devices after revocation", reloadedAfterSplit.Audit.DirectDevices)
	hookMu.Lock()
	chk(t, slices.Contains(lastDirectIPs, "192.168.27.220"), "direct changed IPs must include revoked .220", lastDirectIPs)
	hookMu.Unlock()

	// 高并发调用 -race 安全验证
	raceN(8, func() { _ = d.SyncDriftPoliciesOnce(t.Context()) })
}
