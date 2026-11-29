// 文件职责：合并覆盖审计采集器（采样防抖/低内存 256 环/PTR/RTNL）、阻断执行器（批量/CIDR/PCDN/直连/DNS同步/规则集导入）及限速器双后端测试。
package audit_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/platform/rtnl"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"
	"singctl/internal/testkit"
)

func TestCollector_DebounceRatesCloseLowMemPTRAndRTNL(t *testing.T) {
	t.Parallel()
	srv, setConns, _ := newMockClashServer(t, "")
	nowFn, _, advance := newTestClock(time.Date(2026, 11, 21, 14, 0, 0, 0, time.UTC))
	cfg := &config.Config{}
	c, tmp := newTestCollector(t, cfg, []string{srv.URL}, "")
	c.SetNowFuncForTest(nowFn)
	statePath := filepath.Join(tmp, "audit-state.json")
	idle := func(dn int64) []mockConn {
		return []mockConn{{ID: "idle-1", Upload: 512, Download: dn, Start: "2026-11-21T12:00:00Z", Chains: []string{"Proxy"}, Rule: "final", SrcIP: "192.168.100.20", DstIP: "203.0.113.10", Host: "cdn.example.com"}}
	}
	setConns(idle(4096))
	ok1 := c.SampleActiveConnections(t.Context())
	info1, _ := os.Stat(statePath)
	ok2 := c.SampleActiveConnections(t.Context())
	info2, _ := os.Stat(statePath)
	setConns(idle(8192))
	advance(2 * time.Second)
	rep := c.Collect(t.Context(), audit.CollectOptions{Limit: -1})
	infoDeb, _ := os.Stat(statePath)
	advance(35 * time.Second)
	setConns(idle(1048576))
	_ = c.Collect(t.Context(), audit.CollectOptions{Limit: -1})
	info3, _ := os.Stat(statePath)
	c2 := audit.NewCollector(cfg)
	c2.SetLeaseFilesForTest(nil, filepath.Join(tmp, "no-arp"), filepath.Join(tmp, "no-hosts"))
	c2.SetEndpointsForTest([]string{srv.URL}, "", statePath)
	c2.SetNowFuncForTest(nowFn)
	reloaded := c2.Collect(t.Context(), audit.CollectOptions{Limit: -1}).Flows[0].DownloadBytes
	c.UpdateConfig(&config.Config{CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "cdn.example.com"}}}})
	purged := c.SampleActiveConnections(t.Context()) && len(c.Collect(t.Context(), audit.CollectOptions{Limit: -1}).Flows) == 0
	rawState, _ := os.ReadFile(statePath)
	chk(t, ok1 && ok2 && os.SameFile(info1, info2) && info1.ModTime().Equal(info2.ModTime()) && rep.Flows[0].DownloadBytes == 8192 &&
		os.SameFile(info2, infoDeb) && !os.SameFile(info2, info3) && reloaded == 1048576 && purged && !strings.Contains(string(rawState), "cdn.example.com"), "debounce/reload/purge")
	base := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	nowR, setNowR, _ := newTestClock(base)
	rSrv, setR, _ := newMockClashServer(t, "")
	rCol, _ := newTestCollector(t, nil, []string{rSrv.URL}, "")
	rCol.SetNowFuncForTest(nowR)
	oldStart := base.Add(-time.Hour).Format(time.RFC3339Nano)
	setR([]mockConn{{ID: "conn-1", Upload: 10485760, Download: 2097152, Start: oldStart, SrcIP: "192.168.1.50", DstIP: "203.0.113.10", Host: "cloud.example.com"}, {ID: "conn-dn", Upload: 512, Download: 4096, Start: oldStart, SrcIP: "192.168.1.60", DstIP: "203.0.113.20", Host: "video.example.com", Network: "udp"}})
	_ = rCol.Collect(t.Context(), audit.CollectOptions{Limit: -1})
	t2 := base.Add(5 * time.Second)
	setNowR(t2)
	setR([]mockConn{
		{ID: "conn-1", Upload: 10485760 + 500*1024, Download: 2097152 + 1000*1024, Start: oldStart, SrcIP: "192.168.1.50", SrcPort: "54321", DstIP: "203.0.113.10", Host: "cloud.example.com", InboundType: "tproxy-in"},
		{ID: "conn-2", Upload: 100 * 1024, Download: 200 * 1024, Start: t2.Add(-2 * time.Second).Format(time.RFC3339Nano), SrcIP: "192.168.1.50", SrcPort: "54322", DstIP: "203.0.113.11", Host: "cloud.example.com", InboundType: "tproxy-in"},
		{ID: "conn-dn", Upload: 1512, Download: 4096 + 4_000_000, Start: oldStart, SrcIP: "192.168.1.60", SrcPort: "60001", DstIP: "203.0.113.20", Host: "video.example.com", Network: "udp"},
	})
	r2 := rCol.Collect(t.Context(), audit.CollectOptions{Limit: -1, SortBy: "live_up"})
	r2Down := rCol.Collect(t.Context(), audit.CollectOptions{SortBy: "live_down"}).Flows[0].Target
	setNowR(t2.Add(5 * time.Second))
	idleUp := rCol.Collect(t.Context(), audit.CollectOptions{Limit: -1}).Flows[0].CurrentUploadBps
	setR(nil)
	closedCnt := rCol.Collect(t.Context(), audit.CollectOptions{Limit: -1}).Flows[0].ActiveConns
	chk(t, len(r2.Flows) == 2 && r2.Flows[0].Target == "cloud.example.com" && math.Abs(r2.Flows[0].CurrentUploadBps-150.0*1024) <= 512 &&
		r2.Flows[0].ActiveConnDetails[0].InboundType == "tproxy-in" && r2Down == "video.example.com" && idleUp == 0 && closedCnt == 0, r2.Flows)
	var tick, curSec atomic.Int64
	curSec.Store(base.Unix())
	raceCol, _ := newTestCollector(t, nil, []string{rSrv.URL}, "")
	raceCol.SetNowFuncForTest(func() time.Time { return time.Unix(curSec.Add(1), 0).UTC() })
	raceN(6, func(int) {
		for range 4 {
			n := tick.Add(1)
			setR([]mockConn{{ID: "r1", Upload: n * 4096, Download: n * 8192, Start: "2026-11-23T11:59:00Z", SrcIP: "192.168.1.66", DstIP: "203.0.113.66", Host: "race.example.com"}})
			_ = raceCol.SampleActiveConnections(t.Context())
			_ = raceCol.Collect(t.Context(), audit.CollectOptions{Limit: -1})
		}
	})
	sample := []audit.FlowRecord{{Key: "low-active", ActiveConns: 2, RiskScore: 10, DownloadBytes: 5000, LastSeenUnix: 1000}, {Key: "high-idle", RiskScore: 90, UploadBytes: 9000, UploadRatio: 90.0, LastSeenUnix: 3000}, {Key: "mid-active", ActiveConns: 1, RiskScore: 65, UploadBytes: 4000, DownloadBytes: 500, UploadRatio: 8.0, LastSeenUnix: 2000}}
	for _, tc := range []struct {
		sortBy, want string
		asc          bool
	}{{"active", "mid-active", false}, {"risk", "high-idle", false}, {"risk", "low-active", true}, {"upload", "high-idle", false}, {"download", "low-active", false}, {"ratio", "high-idle", false}, {"latest", "high-idle", false}, {"latest", "low-active", true}} {
		cl := slices.Clone(sample)
		audit.SortFlows(cl, tc.sortBy, tc.asc)
		chk(t, cl[0].Key == tc.want, tc)
	}
	cSrv, _, popDel := newMockClashServer(t, "test-sec",
		mockConn{ID: "c-root", Upload: 10485760, Download: 65536, DstPort: "19999", SrcIP: "192.168.1.50", DstIP: "203.0.113.10", Host: "example.com"},
		mockConn{ID: "c-sub", Upload: 1024, Download: 2097152, SrcIP: "192.168.1.50", DstIP: "203.0.113.11", Host: "api.example.com"},
		mockConn{ID: "c-cidr", Upload: 512, Download: 512, Network: "udp", SrcIP: "192.168.1.60", DstIP: "198.51.100.20"},
		mockConn{ID: "c-yt", Upload: 1024, Download: 4194304, SrcIP: "192.168.1.21", DstIP: "203.0.113.20", Host: "www.youtube.com"},
	)
	deadSrv, _, _ := newMockClashServer(t, "other-sec")
	cf, _ := newTestCollector(t, &config.Config{}, []string{deadSrv.URL, cSrv.URL}, "test-sec")
	for _, tc := range []struct {
		req  audit.CloseConnectionsRequest
		want int
		all  bool
	}{
		{audit.CloseConnectionsRequest{Target: "example.com"}, 1, false}, {audit.CloseConnectionsRequest{ConnIDs: []string{"seed-0", "seed-0"}, Target: "example.com.", MatchSuffix: true, DeviceIP: "192.168.1.50", Network: "TCP"}, 3, false},
		{audit.CloseConnectionsRequest{Target: "198.51.100.0/24"}, 1, false}, {audit.CloseConnectionsRequest{All: true}, 1, true},
	} {
		got, err := cf.CloseConnections(t.Context(), tc.req)
		del := popDel()
		chk(t, err == nil && len(del) == tc.want && (tc.all && got.All || !tc.all && got.Closed == tc.want), tc, got, del, err)
	}
	badC, _ := newTestCollector(t, nil, []string{deadSrv.URL}, "wrong")
	_, badErr := badC.CloseConnections(t.Context(), audit.CloseConnectionsRequest{All: true})
	chk(t, len(cf.Collect(t.Context(), audit.CollectOptions{OnlySuspect: true}).Flows) == 1 && strings.Contains(cf.Collect(t.Context(), audit.CollectOptions{DeviceFilter: "youtube"}).Flows[0].Target, "youtube") &&
		cf.Collect(t.Context(), audit.CollectOptions{Limit: 1, SortBy: "download"}).Flows[0].DeviceIP == "192.168.1.21" && badErr != nil, "CloseConnections filters")
	const mib = 1024 * 1024
	off := false
	cUltra := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{MemTotalBytes: 224 * mib, MemAvailableBytes: 80 * mib})
	cOff := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{LowMemory: &off, MemTotalBytes: 224 * mib})
	chk(t, audit.IsLowMemoryAuditMemInfo(sysinfo.MemInfo{TotalBytes: 491040 * 1024, AvailableBytes: 210260 * 1024}) && audit.IsLowMemoryAuditMemInfo(sysinfo.MemInfo{TotalBytes: 224 * mib, AvailableBytes: 90 * mib}) &&
		!audit.IsLowMemoryAuditMemInfo(sysinfo.MemInfo{TotalBytes: 1024 * mib, AvailableBytes: 600 * mib}) && !audit.IsLowMemoryAuditMemInfo(sysinfo.MemInfo{}) &&
		cUltra.IsLowMemoryMode() && cUltra.MaxTrackedFlows() == audit.UltraLowMemMaxTrackedFlows && !cOff.IsLowMemoryMode() && cOff.MaxTrackedFlows() == audit.DefaultMaxTrackedFlows, "low-mem bounds")
	lmSrv, setLM, _ := newMockClashServer(t, "")
	lmCfg := &config.Config{}
	lmCfg.Audit.SetPCDNBlock(false)
	cLM, _ := newTestCollector(t, lmCfg, []string{lmSrv.URL}, "", audit.CollectorOptions{MemTotalBytes: 491040 * 1024, MemAvailableBytes: 210260 * 1024})
	lmNow, _, lmAdv := newTestClock(time.Date(2026, 11, 22, 14, 0, 0, 0, time.UTC))
	cLM.SetNowFuncForTest(lmNow)
	batch1 := []mockConn{{ID: "pcdn-1", Upload: 16 << 20, Download: 131072, Start: "2026-11-22T14:00:00Z", Network: "udp", DstPort: "8800", SrcIP: "192.168.1.50", DstIP: "203.0.113.200", Host: "node01.xycdn.com"}}
	for i := range 50 {
		batch1 = append(batch1, mockConn{ID: fmt.Sprintf("eb-%d", i), Upload: 1024, Download: 131072, Start: "2026-11-22T14:00:00Z", Chains: []string{"Proxy"}, SrcIP: "192.168.1.20", DstIP: fmt.Sprintf("203.0.113.%d", (i%200)+1), Host: fmt.Sprintf("earliest-%d.example.com", i)})
	}
	setLM(batch1)
	_ = cLM.SampleActiveConnections(t.Context())
	lmAdv(5 * time.Minute)
	flood := make([]mockConn, 320)
	for i := range flood {
		flood[i] = mockConn{ID: fmt.Sprintf("bt-%d", i), Upload: 4096, Download: 4 << 20, Start: "2026-11-22T14:10:00Z", SrcIP: "192.168.1.30", DstIP: fmt.Sprintf("203.0.113.%d", (i%250)+1), Host: fmt.Sprintf("bt-mirror-%d.example.com", i)}
	}
	setLM(flood)
	_ = cLM.SampleActiveConnections(t.Context())
	repLM := cLM.Collect(t.Context(), audit.CollectOptions{Limit: -1, SortBy: "risk"})
	chk(t, repLM.TotalFlows <= audit.LowMemMaxTrackedFlows && slices.ContainsFunc(repLM.Flows, func(f audit.FlowRecord) bool { return f.Target == "node01.xycdn.com" }) &&
		!slices.ContainsFunc(repLM.Flows, func(f audit.FlowRecord) bool { return strings.HasPrefix(f.Target, "earliest-") }), repLM.TotalFlows)
	runtime.KeepAlive(lmSrv)
	mockRTNL := rtnl.NewMockClient()
	mockRTNL.Neighbors[6] = []rtnl.NeighborEntry{{IP: netip.MustParseAddr("2001:db8:10::42"), MAC: "aa:bb:cc:11:22:33", IfIndex: 2, State: 0x02}}
	setLM([]mockConn{{ID: "v4", Upload: 1024, Download: 4096, SrcIP: "192.168.1.42", Host: "v4.example.com"}, {ID: "v6", Upload: 2048, Download: 8192, SrcIP: "2001:db8:10::42", Host: "v6.example.com"}})
	cR, tmpR := newTestCollector(t, &config.Config{}, []string{lmSrv.URL}, "", audit.CollectorOptions{RTNLClient: mockRTNL})
	leasesR := filepath.Join(tmpR, "dhcp.leases")
	testkit.WriteFile0600(t, leasesR, []byte("1999999999 aa:bb:cc:11:22:33 192.168.1.42 livingroom-tv *\n"))
	cR.SetLeaseFilesForTest([]string{leasesR}, filepath.Join(tmpR, "no-arp"), filepath.Join(tmpR, "no-hosts"))
	chk(t, audit.ParseIPv6Neighbors("2001:db8:1::1234 dev br-lan lladdr AA:BB:CC:DD:EE:01 REACHABLE\n2001:db8:1::9999 dev br-lan FAILED\n")["2001:db8:1::1234"] == "aa:bb:cc:dd:ee:01" &&
		cR.Collect(t.Context(), audit.CollectOptions{}).Devices[0].FlowCount == 2, "RTNL merge")
	for _, tc := range [][2]string{{"yunzhonnhedeMBP.lan.", "yunzhonnhedeMBP"}, {"LivingRoom-AppleTV.home", "LivingRoom-AppleTV"}, {"iphone.local.", "iphone"}, {"*", ""}, {"localhost.", ""}, {"192.168.89.137", ""}, {"bad;host", ""}} {
		chk(t, audit.NormalizePTRHostname(tc[0]) == tc[1], tc)
	}
	pSrv, _, _ := newMockClashServer(t, "", mockConn{ID: "c1", Upload: 1024, Download: 4096, Chains: []string{"Proxy"}, SrcIP: "192.168.89.137", Host: "api.example.com"}, mockConn{ID: "c2", Upload: 512, Download: 2048, Chains: []string{"#DC"}, SrcIP: "192.168.89.146", Host: "cdn.example.com"})
	pCfg := &config.Config{Gateway: config.GatewayConfig{Mode: "side", MainRouterIP: "192.168.55.1"}}
	pNow, _, pAdv := newTestClock(time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC))
	var c137, c146 atomic.Int32
	pCol, _ := newTestCollector(t, pCfg, []string{pSrv.URL}, "")
	pCol.SetNowFuncForTest(pNow)
	pCol.SetPTRLookupFuncForTest(func(_ context.Context, ip string) (string, error) {
		if ip == "192.168.89.137" {
			c137.Add(1)
			return "yunzhonnhedeMBP.lan.", nil
		}
		c146.Add(1)
		return "", errors.New("NXDOMAIN")
	})
	_ = pCol.CollectWithConfig(t.Context(), pCfg, audit.CollectOptions{})
	pAdv(3 * time.Minute)
	_ = pCol.CollectWithConfig(t.Context(), pCfg, audit.CollectOptions{})
	c137Mid, c146Mid := c137.Load(), c146.Load()
	pAdv(11 * time.Minute)
	_ = pCol.CollectWithConfig(t.Context(), pCfg, audit.CollectOptions{})
	chk(t, c137Mid == 1 && c146Mid == 2 && c137.Load() == 2, c137Mid, c146Mid, c137.Load())
}

func TestEnforcer_BlockCIDRPCDNDevicesDNSSyncAndRuleSets(t *testing.T) {
	t.Parallel()
	ctx, tmp := t.Context(), t.TempDir()
	baseSB := `{"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"clash_mode":"Direct","server":"dns_local"}]},"inbounds":[{"type":"tproxy","tag":"tproxy-in","listen":"::","listen_port":7895}],"outbounds":[{"type":"direct","tag":"direct"},{"tag":"#DC","type":"direct"}],"route":{"rules":[{"action":"sniff"},{"ip_is_private":true,"outbound":"#DC"}]}}`
	srv, setConns, popDeleted := newMockClashServer(t, "", mockConn{ID: "kill-1", SrcIP: "192.168.1.50", Host: "bad1.example.com"}, mockConn{ID: "kill-2", SrcIP: "192.168.1.60", Host: "bad2.example.com"}, mockConn{ID: "keep-other", SrcIP: "192.168.1.99", Host: "bad1.example.com"})
	enf, _, _ := newTestEnforcer(t, tmp, "", baseSB, srv.URL, nil)
	enf.SetDeps(srv.Client(), func() string { return "" })
	_, eEmpty := enf.BlockBatch(ctx, nil)
	res, err := enf.BlockBatch(ctx, []audit.BlockBatchItem{{Target: "bad1.example.com", SourceIP: "192.168.1.50", Reason: "t"}, {Target: "bad1.example.com", SourceIP: "192.168.1.50"}, {Target: "bad2.example.com"}, {Target: "127.0.0.1"}})
	_, eBad := enf.BlockBatch(ctx, []audit.BlockBatchItem{{Target: "127.0.0.1"}})
	delB := popDeleted()
	setConns([]mockConn{{ID: "d1", SrcIP: "192.168.1.60", DstIP: "203.0.113.15"}, {ID: "d2", SrcIP: "192.168.1.60", DstIP: "203.0.113.88"}, {ID: "other-dev", SrcIP: "192.168.1.61", DstIP: "203.0.113.15"}})
	cRes, cErr := enf.Block(ctx, "203.0.113.99/24", "192.168.1.60", "cidr")
	killed := popDeleted()
	slices.Sort(killed)
	chk(t, eEmpty != nil && err == nil && res.Added == 2 && res.Failed == 1 && res.KilledConnections == 2 && len(delB) == 2 && eBad != nil &&
		cErr == nil && cRes.Target == "203.0.113.0/24" && slices.Equal(killed, []string{"d1", "d2"}), res, cRes)
	pEnf, _, _ := newTestEnforcer(t, tmp, "p-", baseSB, srv.URL, nil)
	setConns([]mockConn{{ID: "conn-bili-mcdn", Network: "tcp", SrcIP: "192.168.1.90", DstIP: "203.0.113.50", DstPort: "8000", Host: "xy1.mcdn.bilivideo.cn"}})
	ap1, _ := pEnf.EnsureDefaultPCDNBlock(ctx)
	dP1 := popDeleted()
	ap2, _ := pEnf.EnsureDefaultPCDNBlock(ctx)
	un, _ := pEnf.Unblock(ctx, singbox.BuiltinPCDNRuleSetTarget, "")
	on, _ := pEnf.SetPCDNBlock(ctx, true)
	_ = popDeleted()
	chk(t, ap1 && !ap2 && slices.Equal(dP1, []string{"conn-bili-mcdn"}) && un.SingBoxSynced && on.SingBoxSynced, "PCDN toggle")
	dEnf, dCfgPath, dSbPath := newTestEnforcer(t, tmp, "d-", `{"outbounds":[{"tag":"Proxy","type":"direct"},{"tag":"#DC","type":"direct"}],"dns":{"servers":[{"tag":"dns_local","type":"udp","server":"223.5.5.5"}],"rules":[{"domain_suffix":["cn"],"server":"dns_local"}]},"route":{"rules":[{"action":"sniff"},{"domain_suffix":["cn"],"outbound":"#DC"}]}}`, srv.URL, &config.Config{Subs: []config.Subscription{{Name: "main", URL: "https://sub.example.com/1"}}})
	for _, bad := range []string{"", "not-an-ip", "127.0.0.1", "::1", "0.0.0.0", "8.8.8.8", "1.1.1.1"} {
		_, e := dEnf.SetDeviceOverseasAccess(ctx, bad, false)
		chk(t, e != nil, bad)
	}
	setConns([]mockConn{{ID: "c-tv-1", SrcIP: "192.168.1.50", DstIP: "203.0.113.10", Host: "video.example.com"}})
	dOff, err := dEnf.SetDeviceOverseasAccess(ctx, "192.168.1.50", false)
	dDel := popDeleted()
	testkit.AssertPerm0600(t, dCfgPath)
	sbRaw1, _ := os.ReadFile(dSbPath)
	dOn, _ := dEnf.SetDeviceOverseasAccess(ctx, "192.168.1.50", true)
	_ = popDeleted()
	sbRaw2, _ := os.ReadFile(dSbPath)
	delEnf := audit.NewEnforcer(&config.Config{Gateway: config.GatewayConfig{Mode: "main", WorkMode: config.WorkModeDelegated, SideRouterIP: "192.168.55.88"}}, filepath.Join(tmp, "del.yaml"))
	delEnf.SetPathsForTest("", "", nil, "")
	dr, _ := delEnf.SetDeviceOverseasAccess(ctx, "192.168.89.137", false)
	chk(t, err == nil && !dOff.AllowOverseas && slices.Equal(dDel, []string{"c-tv-1"}) && strings.Contains(string(sbRaw1), "192.168.1.50/32") &&
		dOn.AllowOverseas && !strings.Contains(string(sbRaw2), "192.168.1.50") && strings.Contains(dr.Message, "192.168.55.88"), dOff, dr)
	sdBin, sdConf, sdRules, aghCfg := filepath.Join(tmp, "smartdns"), filepath.Join(tmp, "smartdns.conf"), filepath.Join(tmp, "smartdns-rules.d"), filepath.Join(tmp, "agh-sync.yaml")
	_ = os.WriteFile(sdBin, []byte("#!/bin/sh\necho smartdns\n"), 0755)
	mockSvc := servicemgr.NewMock()
	_ = mockSvc.Start(ctx, constant.SmartDNSServiceName)
	sdCfg := &config.Config{Subs: []config.Subscription{{Name: "S", URL: "https://sub.example.com/feed"}}, DNS: config.ClientDNSConfig{Engine: constant.DNSEngineSmartDNS, Whitelist: []string{"good.example.com"}, Rewrites: []config.DNSRewriteRule{{Domain: "nas.example.com", Answer: "192.0.2.20"}}}}
	apSD, modeSD, eSD := audit.SyncDNSBlockRulesForEngine(ctx, sdCfg, audit.DNSBlockSyncOptions{SmartDNSBinPath: sdBin, SmartDNSConfigFile: sdConf, SmartDNSRulesDir: sdRules, ServiceMgr: mockSvc}, []config.BlockRule{{Target: "pcdn-evil.example.com"}, {Target: "ruleset:block-builtin-pcdn"}, {Target: "198.51.100.77"}})
	testkit.WriteFile0600(t, aghCfg, []byte("dns:\n  port: 5353\nuser_rules:\n  - '@@||keep.example.com^$important'\n"))
	apAG, modeAG, eAG := audit.SyncDNSBlockRulesForEngine(ctx, &config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAdGuard}}, audit.DNSBlockSyncOptions{AdGuardConfigPath: aghCfg}, []config.BlockRule{{Target: "bad.example.com"}})
	blk, _ := os.ReadFile(filepath.Join(sdRules, "audit_block.conf"))
	agRaw, _ := os.ReadFile(aghCfg)
	rsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail.srs" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"version":2,"rules":[{"domain_suffix":["telemetry.bad.example.org"]}]}`))
	}))
	defer rsSrv.Close()
	setConns([]mockConn{{ID: "conn-bad-1", SrcIP: "192.0.2.15", DstIP: "198.51.100.99", Host: "app.telemetry.bad.example.org"}})
	rsRes, rsErr := enf.ImportAndBlockRuleSet(ctx, rsSrv.URL+"/telemetry-block.json", "", "192.0.2.15", "PCDN")
	baseCfg := &config.Config{Subs: []config.Subscription{{Name: "m", URL: "https://sub.example.com/api/v1?token=sub-test"}}, Gateway: config.GatewayConfig{MainRouterIP: "192.168.1.1"}}
	for _, bad := range []audit.DecompiledSRS{{Rules: []audit.DecompiledSRSRule{{DomainSuffix: audit.SRSStringList{"sub.example.com"}}}}, {Rules: []audit.DecompiledSRSRule{{IPCIDR: audit.SRSStringList{"1.1.1.1/32"}}}}, {Rules: []audit.DecompiledSRSRule{{IPCIDR: audit.SRSStringList{"192.168.1.1/32"}}}}} {
		_, _, e := audit.ValidateDecompiledRuleSetSafety(baseCfg, "block-evil", &bad)
		chk(t, e != nil, bad)
	}
	cachedPath, cachedBody := filepath.Join(tmp, "block-cached.srs"), []byte("SRS\x02cached-binary-payload-more-than-16-bytes")
	testkit.WriteFile0600(t, cachedPath, cachedBody)
	enfFail := audit.NewEnforcer(nil, "")
	enfFail.SetDeps(rsSrv.Client(), nil)
	gotCache, errC := enfFail.FetchRuleSetPayload(ctx, audit.RuleSetImportSpec{Tag: "block-cached", SourceURL: rsSrv.URL + "/fail.srs"}, cachedPath)
	_, errMiss := enfFail.FetchRuleSetPayload(ctx, audit.RuleSetImportSpec{Tag: "block-cached", SourceURL: rsSrv.URL + "/fail.srs"}, filepath.Join(tmp, "missing.srs"))
	chk(t, eSD == nil && apSD && modeSD == "smartdns_rules" && strings.Contains(string(blk), "address /pcdn-evil.example.com/#") &&
		eAG == nil && apAG && modeAG == "yaml_file" && strings.Contains(string(agRaw), "||bad.example.com^$important") &&
		rsErr == nil && rsRes.Target == "ruleset:block-telemetry-block" && slices.Equal(popDeleted(), []string{"conn-bad-1"}) &&
		errC == nil && string(gotCache) == string(cachedBody) && errMiss != nil, "DNS/RuleSet sync")
}

func TestThrottler_NFTIPTablesAndSplitDNS(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, tc := range [][3]int{{1, 1, 5}, {5, 3, 5}, {10, 7, 7}, {100, 73, 73}, {102400, 10000, 10000}} {
		pps, burst := audit.CalcThrottlePPS(tc[0])
		chk(t, pps == tc[1] && burst == tc[2], tc)
	}
	cfg := &config.Config{Server: config.ServerConfig{ServerIP: "198.51.100.250"}, Audit: config.AuditConfig{Throttles: []config.AuditThrottleRule{{Target: "iot-cloud.example.com", Port: 443, RateKBps: 5}}}}
	for _, bad := range []string{"8.8.8.8", "192.168.1.1", "198.51.100.250", "ruleset:block-builtin-pcdn", "*.example.com"} {
		_, _, e := audit.NormalizeThrottleTarget(cfg, bad, 443)
		chk(t, e != nil, bad)
	}
	var appliedScript string
	var deleted bool
	look := func(want ...string) func(string) (string, error) {
		return func(f string) (string, error) {
			if slices.Contains(want, f) {
				return "/usr/sbin/" + f, nil
			}
			return "", &exec.Error{Name: f, Err: exec.ErrNotFound}
		}
	}
	fixIPs := func(ips ...string) func(context.Context, string) ([]netip.Addr, error) {
		out := make([]netip.Addr, len(ips))
		for i, s := range ips {
			out[i] = netip.MustParseAddr(s)
		}
		return func(context.Context, string) ([]netip.Addr, error) { return out, nil }
	}
	thNFT := audit.NewThrottlerWithDeps(audit.ThrottlerDeps{LookupIPs: fixIPs("192.168.1.50", "198.51.100.250", "203.0.113.69"), RunNFT: func(_ context.Context, s string) error { appliedScript = s; return nil }, DeleteNFT: func(context.Context) error { deleted = true; return nil }})
	resNFT := thNFT.Apply(ctx, cfg)
	chk(t, resNFT.Applied && resNFT.ActiveRules == 1 && resNFT.ActiveIPs == 1 && strings.Contains(appliedScript, "203.0.113.69") &&
		!strings.Contains(appliedScript, "192.168.1.50") && audit.RemoveThrottleRule(cfg, "iot-cloud.example.com", 443) && thNFT.Apply(ctx, cfg).Applied && deleted, resNFT)
	cfgIPT := &config.Config{Server: config.ServerConfig{ServerIP: "198.51.100.250"}, Audit: config.AuditConfig{Throttles: []config.AuditThrottleRule{{Target: "iot-cloud.example.com", Port: 443, RateKBps: 10}, {Target: "203.0.113.80", RateKBps: 1}, {Target: "2001:db8::80", Port: 8443, RateKBps: 100}}}}
	var mu sync.Mutex
	var cmds []string
	attached := map[string]bool{}
	thIPT := audit.NewThrottlerWithDeps(audit.ThrottlerDeps{
		GOOS: "linux", LookPath: look("iptables", "ip6tables"), LookupIPs: fixIPs("192.168.1.10", "203.0.113.69"),
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if len(args) >= 4 && args[3] == audit.ThrottleIPTablesChain {
				if args[0] == "-C" && !attached[name+":"+args[1]] {
					return nil, errors.New("exit 1")
				}
				if args[0] == "-D" {
					delete(attached, name+":"+args[1])
				}
			} else if len(args) >= 5 && args[0] == "-I" && args[4] == audit.ThrottleIPTablesChain {
				attached[name+":"+args[1]] = true
			}
			return nil, nil
		},
	})
	resIPT := thIPT.Apply(ctx, cfgIPT)
	joined := strings.Join(cmds, "\n")
	cfgIPT.Audit.Throttles = nil
	tdIPT := thIPT.Apply(ctx, cfgIPT).Applied
	chk(t, resIPT.Applied && resIPT.ActiveRules == 3 && resIPT.ActiveIPs == 3 && strings.Contains(joined, "iptables -A SINGCTL_AUDIT_THROTTLE -d 203.0.113.69 -p tcp --dport 443 -m limit") &&
		!strings.Contains(joined, "192.168.1.10") && tdIPT && strings.Contains(strings.Join(cmds, "\n"), "ip6tables -X SINGCTL_AUDIT_THROTTLE"), resIPT)
	cfgDNS := &config.Config{Audit: config.AuditConfig{Throttles: []config.AuditThrottleRule{{Target: "telemetry.example.com", Port: 443, RateKBps: 5}}}}
	nowFn, _, adv := newTestClock(time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC))
	var ip4Att atomic.Int32
	var forceFail atomic.Bool
	thDNS := audit.NewThrottlerWithDeps(audit.ThrottlerDeps{
		GOOS: "linux", Now: nowFn, LookPath: look("nft"), RunNFT: func(context.Context, string) error { return nil },
		LookupNetIP: func(_ context.Context, netw, _ string) ([]netip.Addr, error) {
			if forceFail.Load() || netw == "ip6" || ip4Att.Add(1) == 1 {
				return nil, errors.New("SERVFAIL")
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.77")}, nil
		},
	})
	okRetry := thDNS.Apply(ctx, cfgDNS).Applied
	forceFail.Store(true)
	adv(10 * time.Minute)
	okCache := thDNS.Apply(ctx, cfgDNS).Applied
	adv(25 * time.Minute)
	chk(t, okRetry && ip4Att.Load() == 2 && okCache && !thDNS.Apply(ctx, cfgDNS).Applied, "split DNS cache/expiry")
}
