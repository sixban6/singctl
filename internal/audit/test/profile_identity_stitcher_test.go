// 文件职责：TDD 回归测试跨 IP 漂移 6 维高置信度可逆自动识别合并引擎、防误合并护栏、并查集聚类、并发冲突自动拆分、手动合并/拆分及下级 NAT 路由精准判定。
package audit_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func emitProfileSequence(t *testing.T, setNow func(time.Time), setConns func([]mockConn), c *audit.Collector, base time.Time, startMin, durMin int, ip string, hosts []string, up, dn int64) {
	t.Helper()
	if len(hosts) == 0 {
		t.Fatal("hosts must be non-empty")
	}
	for i := range durMin {
		ts := base.Add(time.Duration(startMin+i)*time.Minute + 7*time.Second)
		conns := make([]mockConn, 0, len(hosts))
		for hi, h := range hosts {
			conns = append(conns, sMC(fmt.Sprintf("%s-%d-%d-%d", ip, startMin, i, hi), ip, "203.0.113.50", h, up, dn, ts))
		}
		setNow(ts)
		setConns(conns)
		chk(t, c.SampleActiveConnections(t.Context()), "sample sequence", ip, startMin+i)
	}
}

func assertNoJSONNullsInValue(t *testing.T, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	chk(t, err == nil, "marshal json", err)
	chk(t, !strings.Contains(string(raw), ":null"), "unexpected JSON null in payload", string(raw))
}

func newStitcherTestCollector(t *testing.T, cfg *config.Config, start time.Time) (*audit.Collector, string, func([]mockConn), func(time.Time)) {
	t.Helper()
	nowFn, setNow, _ := newTestClock(start)
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, cfg, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 256<<10)
	c.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	c.SetNowFuncForTest(nowFn)
	return c, dir, setConns, setNow
}

func TestIdentityStitcher_AutoMergeHighConfidenceAndBidirectionalQuery(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "kid-ios", IP: "192.168.1.146"}},
		},
	}
	c, _, setConns, setNow := newStitcherTestCollector(t, cfg, dayBase.Add(7*time.Hour))

	// 另设两台噪声设备，确保稀有域名只出现在 .146 和 .147（house DF == 2）
	emitProfileSequence(t, setNow, setConns, c, dayBase, 6*60, 15, "192.168.1.135", []string{"api.bilibili.com"}, 8*1024, 150*1024)

	// Device A (.146, kid-ios.home): 07:10-08:30 在线 30m 跨 6 款 App + 稀有长尾域名
	hostsA := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "szshort.weixin.qq.com", "sf1-cdn-tos.bytegoofy.com",
		"mesu.apple.com", "update01.rarecdn.example.net", "sub1.uniquepool.example.org",
	}
	emitProfileSequence(t, setNow, setConns, c, dayBase, 7*60+10, 30, "192.168.1.146", hostsA, 16*1024, 240*1024)

	// Device B (.147, 新随机 MAC IP，无域名别名): 17:30-18:10 接力活跃 40m，命中相同 5 款 App + 相同稀有域/根域 + Apple/iOS 底座
	hostsB := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "sf1-cdn-tos.bytegoofy.com",
		"mesu.apple.com", "update01.rarecdn.example.net", "sub2.uniquepool.example.org",
	}
	emitProfileSequence(t, setNow, setConns, c, dayBase, 17*60+30, 40, "192.168.1.147", hostsB, 16*1024, 240*1024)
	setNow(dayBase.Add(18*time.Hour + 11*time.Minute))

	ov := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
	assertNoJSONNullsInValue(t, ov)
	chk(t, ov.MergeConfig.Enabled && ov.MergeConfig.AutoThreshold == 88, "default merge config", ov.MergeConfig)

	var found *audit.HouseDeviceProfileCard
	matchedCards := 0
	for i := range ov.Devices {
		d := &ov.Devices[i]
		if d.DeviceIP == "192.168.1.147" || d.DeviceIP == "192.168.1.146" {
			matchedCards++
			found = d
		}
	}
	chk(t, matchedCards == 1 && found != nil, "expected .146 and .147 auto-merged into 1 card", matchedCards, ov.Devices)
	chk(t, found.DeviceIP == "192.168.1.147", "latest active IP must be canonical", found.DeviceIP)
	chk(t, found.DeviceName == "kid-ios.home", "must inherit friendly home_domain name from old IP", found.DeviceName)
	chk(t, slices.Contains(found.AssociatedIPs, "192.168.1.147") && slices.Contains(found.AssociatedIPs, "192.168.1.146"), "associated IPs missing", found.AssociatedIPs)
	chk(t, len(found.MergedPeers) == 1 && found.MergedPeers[0].IP == "192.168.1.146" && found.MergedPeers[0].Source == "auto" && found.MergedPeers[0].Confidence >= 88 && len(found.MergedPeers[0].Reasons) >= 2, "merged peer metadata", found.MergedPeers)
	chk(t, found.ForegroundMinutes >= 68, "merged foreground minutes should sum cleanly", found.ForegroundMinutes)

	// 从旧 IP 与新 IP 任意一个进入单设备详情（today / 24h / 7d / 14d），均应返回同一合并视图且零 null
	for _, qIP := range []string{"192.168.1.146", "192.168.1.147"} {
		for _, rng := range []audit.DeviceProfileRange{audit.ProfileRangeToday, audit.ProfileRange24h, audit.ProfileRange7d, audit.ProfileRange14d} {
			p := c.BuildDeviceProfile(t.Context(), cfg, qIP, rng)
			assertNoJSONNullsInValue(t, p)
			chk(t, p.DeviceIP == "192.168.1.147" && p.DeviceName == "kid-ios.home" && p.TotalForegroundMinutes >= 68 && len(p.MergedPeers) == 1, qIP, rng, p.DeviceIP, p.DeviceName, p.TotalForegroundMinutes)
		}
	}
}

func TestIdentityStitcher_AntiFalsePositiveGuards(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)

	// Subcase A: 两台 Apple 设备错峰但仅共享大众 App（抖音+微信+小红书），无稀有域与相同主机名 -> 不可在 88% 自动合并
	cA, _, setConnsA, setNowA := newStitcherTestCollector(t, &config.Config{}, dayBase.Add(8*time.Hour))
	commonHosts := []string{"v26-dy.douyinvod.com", "szshort.weixin.qq.com", "www.xiaohongshu.com", "mesu.apple.com"}
	emitProfileSequence(t, setNowA, setConnsA, cA, dayBase, 8*60, 25, "192.168.1.20", commonHosts, 12*1024, 180*1024)
	emitProfileSequence(t, setNowA, setConnsA, cA, dayBase, 20*60, 25, "192.168.1.45", commonHosts, 12*1024, 180*1024)
	setNowA(dayBase.Add(21 * time.Hour))
	ovA := cA.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ovA.ActiveDeviceCount == 2, "commodity apps without rare fingerprint must NOT auto-merge", ovA.ActiveDeviceCount, ovA.Devices)

	// Subcase B: 冷启动不足样本（新 IP 仅活跃 6m）-> 不可自动合并
	cB, _, setConnsB, setNowB := newStitcherTestCollector(t, &config.Config{}, dayBase.Add(8*time.Hour))
	richHosts := []string{"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com", "api.qq.com", "mesu.apple.com"}
	emitProfileSequence(t, setNowB, setConnsB, cB, dayBase, 8*60, 30, "192.168.1.30", richHosts, 12*1024, 180*1024)
	emitProfileSequence(t, setNowB, setConnsB, cB, dayBase, 19*60, 6, "192.168.1.31", richHosts, 12*1024, 180*1024)
	setNowB(dayBase.Add(20 * time.Hour))
	ovB := cB.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ovB.ActiveDeviceCount == 2, "cold-start 6m device must NOT auto-merge", ovB.ActiveDeviceCount)
}

func TestIdentityStitcher_HardVetoes(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	strongHosts := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "sf1-cdn-tos.bytegoofy.com", "update01.rarecdn.example.net",
	}

	assertSeparated := func(name string, leaseText string, cfg *config.Config, setup func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector)) {
		t.Helper()
		c, dir, setConns, setNow := newStitcherTestCollector(t, cfg, dayBase.Add(8*time.Hour))
		if leaseText != "" {
			lp := filepath.Join(dir, "dhcp.leases")
			testkit.WriteFile0600(t, lp, []byte(leaseText))
			c.SetLeaseFilesForTest([]string{lp}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
		}
		setup(setNow, setConns, c)
		ov := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
		chk(t, ov.ActiveDeviceCount == 2 && len(ov.DriftSuggestions) == 0, name+": veto must block both auto-merge and suggestion", ov.ActiveDeviceCount, ov.DriftSuggestions)
	}

	// 1. 并发活跃重叠 >= 2 分钟
	assertSeparated("concurrent-overlap", "", &config.Config{}, func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector) {
		for i := range 20 {
			ts := dayBase.Add(10*time.Hour + time.Duration(i)*time.Minute)
			var conns []mockConn
			for hi, h := range strongHosts {
				conns = append(conns, sMC(fmt.Sprintf("a-%d-%d", i, hi), "192.168.1.51", "203.0.113.50", h, 16*1024, 200*1024, ts))
				conns = append(conns, sMC(fmt.Sprintf("b-%d-%d", i, hi), "192.168.1.52", "203.0.113.50", h, 16*1024, 200*1024, ts))
			}
			setNow(ts)
			setConns(conns)
			chk(t, c.SampleActiveConnections(t.Context()), "overlap sample")
		}
	})

	// 2. 零重叠但交错上线 (A 08:00-08:25 -> B 09:00-09:25 -> A 10:00-10:25)
	assertSeparated("interleaved-schedule", "", &config.Config{}, func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector) {
		emitProfileSequence(t, setNow, setConns, c, dayBase, 8*60, 25, "192.168.1.61", strongHosts, 16*1024, 200*1024)
		emitProfileSequence(t, setNow, setConns, c, dayBase, 9*60, 25, "192.168.1.62", strongHosts, 16*1024, 200*1024)
		emitProfileSequence(t, setNow, setConns, c, dayBase, 10*60, 25, "192.168.1.61", strongHosts, 16*1024, 200*1024)
	})

	// 3. 跨 /24 子网
	assertSeparated("cross-subnet", "", &config.Config{}, func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector) {
		emitProfileSequence(t, setNow, setConns, c, dayBase, 8*60, 25, "192.168.1.71", strongHosts, 16*1024, 200*1024)
		emitProfileSequence(t, setNow, setConns, c, dayBase, 12*60, 25, "192.168.2.72", strongHosts, 16*1024, 200*1024)
	})

	// 4. OS 冲突 (Apple/iOS vs Microsoft/Windows)
	assertSeparated("os-conflict", "", &config.Config{}, func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector) {
		emitProfileSequence(t, setNow, setConns, c, dayBase, 8*60, 25, "192.168.1.81", append(slices.Clone(strongHosts), "mesu.apple.com"), 16*1024, 200*1024)
		emitProfileSequence(t, setNow, setConns, c, dayBase, 12*60, 25, "192.168.1.82", append(slices.Clone(strongHosts), "settings-win.data.microsoft.com"), 16*1024, 200*1024)
	})

	// 5. 不同真实硬件 MAC (LAA=0)
	assertSeparated("real-hw-mac",
		"1890000000 00:03:93:11:22:01 192.168.1.91 * *\n1890000000 00:03:93:11:22:02 192.168.1.92 * *\n",
		&config.Config{},
		func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector) {
			emitProfileSequence(t, setNow, setConns, c, dayBase, 8*60, 25, "192.168.1.91", strongHosts, 16*1024, 200*1024)
			emitProfileSequence(t, setNow, setConns, c, dayBase, 12*60, 25, "192.168.1.92", strongHosts, 16*1024, 200*1024)
		},
	)

	// 6. 两个不同的显式 home_domain 别名
	aliasCfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "mom", IP: "192.168.1.101"}, {Alias: "dad", IP: "192.168.1.102"}},
		},
	}
	assertSeparated("explicit-home-aliases", "", aliasCfg, func(setNow func(time.Time), setConns func([]mockConn), c *audit.Collector) {
		emitProfileSequence(t, setNow, setConns, c, dayBase, 8*60, 25, "192.168.1.101", strongHosts, 16*1024, 200*1024)
		emitProfileSequence(t, setNow, setConns, c, dayBase, 12*60, 25, "192.168.1.102", strongHosts, 16*1024, 200*1024)
	})

	// 验证 LAA=1 随机 MAC（如 02: / 06:）不会被当成“真实硬件 MAC 冲突”否决
	cLAA, dirLAA, setConnsLAA, setNowLAA := newStitcherTestCollector(t, &config.Config{}, dayBase.Add(8*time.Hour))
	lpLAA := filepath.Join(dirLAA, "dhcp.leases")
	testkit.WriteFile0600(t, lpLAA, []byte("1890000000 02:aa:bb:cc:dd:01 192.168.1.111 * *\n1890000000 06:ee:ff:11:22:02 192.168.1.112 * *\n"))
	cLAA.SetLeaseFilesForTest([]string{lpLAA}, filepath.Join(dirLAA, "no-arp"), filepath.Join(dirLAA, "no-hosts"))
	laaHosts := append(slices.Clone(strongHosts), "mesu.apple.com")
	emitProfileSequence(t, setNowLAA, setConnsLAA, cLAA, dayBase, 8*60, 25, "192.168.1.111", laaHosts, 16*1024, 200*1024)
	emitProfileSequence(t, setNowLAA, setConnsLAA, cLAA, dayBase, 11*60, 25, "192.168.1.112", laaHosts, 16*1024, 200*1024)
	setNowLAA(dayBase.Add(12 * time.Hour))
	ovLAA := cLAA.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ovLAA.ActiveDeviceCount == 1, "randomized LAA MACs must be allowed to auto-merge", ovLAA.ActiveDeviceCount)
}

func TestIdentityStitcher_SuggestionsManualMergeSplitAndConcurrentAutoSplit(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)

	// 1) 中等置信度（70..87）进入 DriftSuggestions；手动合并 -> 手动拆分 -> 进入永久排除表
	cSug, _, setConnsSug, setNowSug := newStitcherTestCollector(t, &config.Config{}, dayBase.Add(8*time.Hour))
	medHosts := []string{"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com", "api.qq.com", "mesu.apple.com"}
	emitProfileSequence(t, setNowSug, setConnsSug, cSug, dayBase, 8*60, 25, "192.168.1.121", medHosts, 12*1024, 180*1024)
	emitProfileSequence(t, setNowSug, setConnsSug, cSug, dayBase, 10*60+30, 25, "192.168.1.122", medHosts, 12*1024, 180*1024)
	setNowSug(dayBase.Add(11 * time.Hour))
	ovSug := cSug.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ovSug.ActiveDeviceCount == 2 && len(ovSug.DriftSuggestions) == 1, "moderate score should land in suggestions", ovSug.ActiveDeviceCount, ovSug.DriftSuggestions)
	chk(t, ovSug.DriftSuggestions[0].Confidence >= 70 && ovSug.DriftSuggestions[0].Confidence < 88, "suggestion confidence range", ovSug.DriftSuggestions[0])

	chk(t, cSug.MergeDeviceIdentities("192.168.1.122", "192.168.1.121") == nil, "manual merge")
	ovManual := cSug.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ovManual.ActiveDeviceCount == 1 && len(ovManual.Devices[0].MergedPeers) == 1 && ovManual.Devices[0].MergedPeers[0].Source == "manual", "manual merge active", ovManual.Devices)

	chk(t, cSug.SplitDeviceIdentities("192.168.1.122", "192.168.1.121"), "manual split")
	ovSplit := cSug.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ovSplit.ActiveDeviceCount == 2 && len(ovSplit.DriftSuggestions) == 0, "manual split must separate and record permanent exclusion", ovSplit.ActiveDeviceCount, ovSplit.DriftSuggestions)

	// 2) 自动合并后，若两 IP 在随后时刻再次同时在线活跃 >= 2 分钟 -> 自动触发冲突解绑并永久互斥
	cfg := &config.Config{}
	cAuto, _, setConnsAuto, setNowAuto := newStitcherTestCollector(t, cfg, dayBase.Add(8*time.Hour))
	strongHosts := []string{
		"v26-dy.douyinvod.com", "www.xiaohongshu.com", "www.toutiao.com",
		"api.qq.com", "sf1-cdn-tos.bytegoofy.com", "update01.rarecdn.example.net", "mesu.apple.com",
	}
	emitProfileSequence(t, setNowAuto, setConnsAuto, cAuto, dayBase, 8*60, 25, "192.168.1.131", strongHosts, 16*1024, 200*1024)
	emitProfileSequence(t, setNowAuto, setConnsAuto, cAuto, dayBase, 11*60, 25, "192.168.1.132", strongHosts, 16*1024, 200*1024)
	setNowAuto(dayBase.Add(11*time.Hour + 30*time.Minute))
	ovAuto := cAuto.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
	chk(t, ovAuto.ActiveDeviceCount == 1, "auto-merge must succeed initially", ovAuto.ActiveDeviceCount)

	for i := range 3 {
		ts := dayBase.Add(12*time.Hour + time.Duration(i)*time.Minute)
		setNowAuto(ts)
		setConnsAuto([]mockConn{
			sMC(fmt.Sprintf("co-a-%d", i), "192.168.1.131", "203.0.113.50", "v26-dy.douyinvod.com", 16*1024, 200*1024, ts),
			sMC(fmt.Sprintf("co-b-%d", i), "192.168.1.132", "203.0.113.50", "v26-dy.douyinvod.com", 16*1024, 200*1024, ts),
		})
		chk(t, cAuto.SampleActiveConnections(t.Context()), "sample simultaneous activity")
	}
	ovAutoSplit := cAuto.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
	chk(t, ovAutoSplit.ActiveDeviceCount == 2 && len(ovAutoSplit.DriftSuggestions) == 0, "concurrent activity must trigger auto-split + permanent exclusion", ovAutoSplit.ActiveDeviceCount, ovAutoSplit.DriftSuggestions)

	// 3) 关闭开关或提高阈值时控制生效；三端链式传递合并 A -> B -> C
	cfgOff := &config.Config{}
	cfgOff.Audit.ProfileMerge.SetEnabled(false)
	ovOff := cAuto.BuildHouseProfileOverview(t.Context(), cfgOff, audit.ProfileRange24h)
	chk(t, !ovOff.MergeConfig.Enabled, "mergeConfig.enabled=false must reflect in overview", ovOff.MergeConfig)

	cChain, _, setConnsChain, setNowChain := newStitcherTestCollector(t, cfg, dayBase.Add(8*time.Hour))
	emitProfileSequence(t, setNowChain, setConnsChain, cChain, dayBase, 8*60, 20, "192.168.1.141", strongHosts, 16*1024, 200*1024)
	emitProfileSequence(t, setNowChain, setConnsChain, cChain, dayBase, 10*60, 20, "192.168.1.142", strongHosts, 16*1024, 200*1024)
	emitProfileSequence(t, setNowChain, setConnsChain, cChain, dayBase, 12*60, 20, "192.168.1.143", strongHosts, 16*1024, 200*1024)
	setNowChain(dayBase.Add(13 * time.Hour))
	chk(t, cChain.MergeDeviceIdentities("192.168.1.142", "192.168.1.141") == nil, "link 1-2")
	chk(t, cChain.MergeDeviceIdentities("192.168.1.143", "192.168.1.142") == nil, "link 2-3")
	ovChain := cChain.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
	chk(t, ovChain.ActiveDeviceCount == 1 && len(ovChain.Devices[0].AssociatedIPs) == 3, "transitive union-find cluster must collapse 3 IPs", ovChain.Devices[0].AssociatedIPs)
}

func TestIdentityStitcher_NatSubRouterPrecisionFix(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 30, 0, 0, 0, 0, tz)
	cfg := &config.Config{
		HomeDomain: config.HomeDomainConfig{
			Suffix:  "home",
			Devices: []config.HomeDomainDevice{{Alias: "kid-ios", IP: "192.168.1.146"}},
		},
	}
	c, _, setConns, setNow := newStitcherTestCollector(t, cfg, dayBase.Add(8*time.Hour))

	// 小家庭仅 3 台设备，其中 .146 刷了 25 条流（>80% 总流数），全部属于单一移动设备习惯，不应被误判为 NAT 下级路由
	conns := make([]mockConn, 0, 30)
	for i := range 25 {
		conns = append(conns, sMC(fmt.Sprintf("heavy-%d", i), "192.168.1.146", "203.0.113.50", fmt.Sprintf("v%d-dy.douyinvod.com", i), 8*1024, 180*1024, dayBase.Add(9*time.Hour+time.Duration(i)*time.Minute)))
	}
	conns = append(conns, sMC("other-1", "192.168.1.135", "203.0.113.51", "api.bilibili.com", 4*1024, 60*1024, dayBase.Add(9*time.Hour)))
	conns = append(conns, sMC("other-2", "192.168.1.137", "203.0.113.52", "api.github.com", 4*1024, 60*1024, dayBase.Add(9*time.Hour)))
	setNow(dayBase.Add(9*time.Hour + 30*time.Minute))
	setConns(conns)
	chk(t, c.SampleActiveConnections(t.Context()), "sample heavy single phone")

	pSingle := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.146", audit.ProfileRange24h)
	chk(t, !pSingle.IsNatSubRouter && pSingle.DeepPersona.DataQuality != "multi_user", "single heavy human phone must NOT be misclassified as NAT sub-router", pSingle.IsNatSubRouter, pSingle.DeepPersona.DataQuality)
	chk(t, pSingle.Fingerprint.Vendor == "Apple" && strings.Contains(pSingle.Fingerprint.OSFamily, "iOS"), "ios alias token should enrich Apple fingerprint", pSingle.Fingerprint)

	// 真正的多用户下级 NAT 路由器：>=120 条流且占比 >=85%，同时混有 Apple + Microsoft + Xiaomi 多系统特征
	cGW, _, setConnsGW, setNowGW := newStitcherTestCollector(t, &config.Config{}, dayBase.Add(8*time.Hour))
	gwConns := make([]mockConn, 0, 140)
	tsGW := dayBase.Add(10 * time.Hour)
	for i := range 125 {
		host := fmt.Sprintf("cdn%d.example.com", i)
		switch i % 3 {
		case 0:
			host = fmt.Sprintf("init-%d.push.apple.com", i)
		case 1:
			host = fmt.Sprintf("v%d.events.data.microsoft.com", i)
		case 2:
			host = fmt.Sprintf("api%d.io.mi.com", i)
		}
		gwConns = append(gwConns, sMC(fmt.Sprintf("gw-%d", i), "192.168.1.200", "203.0.113.60", host, 8*1024, 90*1024, tsGW))
	}
	gwConns = append(gwConns, sMC("peer-1", "192.168.1.201", "203.0.113.61", "api.bilibili.com", 4*1024, 40*1024, tsGW))
	gwConns = append(gwConns, sMC("peer-2", "192.168.1.202", "203.0.113.62", "api.github.com", 4*1024, 40*1024, tsGW))
	setNowGW(tsGW.Add(5 * time.Minute))
	setConnsGW(gwConns)
	chk(t, cGW.SampleActiveConnections(t.Context()), "sample real multi-OS NAT router")

	pGW := cGW.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.200", audit.ProfileRange24h)
	chk(t, pGW.IsNatSubRouter && pGW.DeepPersona.DataQuality == "multi_user", "true multi-OS high-flow gateway must still be detected as NAT sub-router", pGW.IsNatSubRouter, pGW.DeepPersona.DataQuality)
}
