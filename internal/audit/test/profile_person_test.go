// 文件职责：测试同人多端归属分组在审计画像层的聚合计算、漂移规范化查找、同频确认标注、缓存失效及 IP 漂移防误合并。
package audit_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestProfilePerson_DeviceBindingAndOverviewAggregation(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	day1 := time.Date(2026, 12, 2, 0, 0, 0, 0, tz)
	day2 := time.Date(2026, 12, 3, 0, 0, 0, 0, tz)

	cfg := &config.Config{
		Audit: config.AuditConfig{
			Persons: []config.AuditPersonGroup{
				{
					ID:        "p_member_a",
					Name:      "成员A",
					DeviceIPs: []string{"192.168.1.31", "192.168.1.32"},
				},
			},
		},
	}

	nowFn, setNow, _ := newTestClock(day1.Add(10 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, cfg, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 256<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte(
		"1890000000 00:03:93:11:31:01 192.168.1.31 MacBook-Work *\n"+
			"1890000000 00:03:93:11:32:02 192.168.1.32 user-ios *\n",
	))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// Day 1：制造重叠时段以验证分钟级并集（而非简单相加）
	// MacBook: 10:00–10:29 (30m GitHub) + 22:00–22:29 (30m GitHub)
	// iPhone:  10:15–10:44 (30m Bilibili) + 23:30–23:54 (25m Douyin)
	// 原始相加 = 115m，真实并集 = 45m (10:00–10:44) + 30m (22:00–22:29) + 25m (23:30–23:54) = 100m
	emitProfileMinutes(t, setNow, setConns, c, day1, 10*60, 15, "192.168.1.31", "api.github.com", true, 24*1024, 120*1024)
	for i := range 15 {
		ts := day1.Add(time.Duration(10*60+15+i)*time.Minute + 15*time.Second)
		setNow(ts)
		setConns([]mockConn{
			sMC("mb-ov-"+string(rune('a'+i)), "192.168.1.31", "203.0.113.10", "api.github.com", 24*1024, 120*1024, ts),
			sMC("ph-ov-"+string(rune('a'+i)), "192.168.1.32", "203.0.113.11", "www.bilibili.com", 16*1024, 240*1024, ts),
		})
		chk(t, c.SampleActiveConnections(t.Context()), "overlap sample")
	}
	emitProfileMinutes(t, setNow, setConns, c, day1, 10*60+30, 15, "192.168.1.32", "www.bilibili.com", false, 16*1024, 240*1024)
	emitProfileMinutes(t, setNow, setConns, c, day1, 22*60, 30, "192.168.1.31", "api.github.com", true, 24*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, day1, 23*60+30, 25, "192.168.1.32", "v1-dy.douyinvod.com", false, 16*1024, 260*1024)

	setNow(day1.Add(23*time.Hour + 56*time.Minute))

	// 1. 单设备画像应携带 person 绑定及对端 peer 信息
	pMB := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.31", audit.ProfileRangeToday)
	chk(t, pMB.Person != nil && pMB.Person.PersonID == "p_member_a" && pMB.Person.PersonName == "成员A", "macbook person binding", pMB.Person)
	chk(t, len(pMB.Person.Peers) == 1 && pMB.Person.Peers[0].DeviceIP == "192.168.1.32" && pMB.Person.Peers[0].DeviceRole == "mobile", "macbook peer is ios mobile", pMB.Person.Peers)

	// 2. 全屋概览（today / 24h）：验证并集活跃分钟 == 100（非 115）、小时火花条 hour 10 == 45、设备卡片归属标签、TopApps 聚合
	ovDay1 := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRangeToday)
	chk(t, len(ovDay1.Persons) == 1, "overview must contain 1 person", ovDay1.Persons)
	per := ovDay1.Persons[0]
	chk(t, per.PersonID == "p_member_a" && per.PersonName == "成员A", "person identity", per)
	chk(t, len(per.Devices) == 2 && len(per.DeviceIPs) == 2, "person devices count", per.Devices, per.DeviceIPs)
	chk(t, per.TotalForegroundMinutes == 100, "person foreground minutes must be exact union (100, not 115)", per.TotalForegroundMinutes)
	chk(t, per.HourlySparkline[10] == 45 && per.HourlySparkline[22] == 30 && per.HourlySparkline[23] == 25, "person hourly sparkline union", per.HourlySparkline)
	chk(t, per.UploadBytes > 0 && per.DownloadBytes > 0 && len(per.TopApps) >= 3, "person bytes & top apps aggregated", per.UploadBytes, per.DownloadBytes, per.TopApps)
	chk(t, slices.ContainsFunc(ovDay1.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return d.DeviceIP == "192.168.1.31" && d.PersonID == "p_member_a" && d.PersonName == "成员A"
	}), "device card must include personId/personName", ovDay1.Devices)

	// 3. 推进到 Day 2 早上：iPhone 更早亮屏 (07:15)，MacBook 更晚亮屏 (09:00) -> 校验跨设备最早醒来/最晚睡前边界与在场合并
	emitProfileMinutes(t, setNow, setConns, c, day2, 7*60+15, 20, "192.168.1.32", "v2-dy.douyinvod.com", false, 16*1024, 260*1024)
	emitProfileMinutes(t, setNow, setConns, c, day2, 9*60, 20, "192.168.1.31", "api.github.com", true, 24*1024, 120*1024)
	setNow(day2.Add(10*time.Hour + 5*time.Minute))

	ovDay2 := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange7d)
	chk(t, len(ovDay2.Persons) == 1, "7d overview has person", ovDay2.Persons)
	per7d := ovDay2.Persons[0]
	chk(t, per7d.WakeTime != "" && per7d.WakeTime <= "07:30", "person wake time must pick earliest wake (ios ~07:15)", per7d.WakeTime)
	chk(t, per7d.SleepTime != "" && per7d.SleepTime >= "23:30", "person sleep time must pick latest sleep (ios ~23:55)", per7d.SleepTime)
	chk(t, per7d.PresenceStatus != "", "person presence status merged", per7d.PresenceStatus)
	chk(t, ovDay2.Presence != nil && slices.ContainsFunc(ovDay2.Presence.PortableDevices, func(p audit.HouseDevicePresence) bool {
		return p.PersonName == "成员A"
	}), "house presence portable device carries personName", ovDay2.Presence)

	// 4. 同频关联命中同人分组时必须标注 confirmedPersonId / confirmedPersonName
	// 制造同一时段强同频（10:15–10:49 两台设备同步刷微信，使 cosine*0.7 + jaccard*0.3 >= 0.55）
	for i := range 35 {
		ts := day2.Add(time.Duration(10*60+15+i)*time.Minute + 20*time.Second)
		setNow(ts)
		setConns([]mockConn{
			sMC("co-mb-"+string(rune('0'+i)), "192.168.1.31", "203.0.113.10", "szextshort.weixin.qq.com", 16*1024, 96*1024, ts),
			sMC("co-ph-"+string(rune('0'+i)), "192.168.1.32", "203.0.113.11", "szextshort.weixin.qq.com", 16*1024, 96*1024, ts),
		})
		chk(t, c.SampleActiveConnections(t.Context()), "co-occurrence sample")
	}
	setNow(day2.Add(10*time.Hour + 55*time.Minute))
	ovCo := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRangeToday)
	chk(t, slices.ContainsFunc(ovCo.CoOccurrences, func(co audit.DeviceCoOccurrence) bool {
		return co.ConfirmedPersonID == "p_member_a" && co.ConfirmedPersonName == "成员A"
	}), "co-occurrence between same-person devices must carry confirmedPersonId/Name", ovCo.CoOccurrences)

	// 5. 配置变更立即失效缓存 + 空分组时 persons 序列化为 [] 而非 null
	emptyCfg := &config.Config{}
	ovEmpty := c.BuildHouseProfileOverview(t.Context(), emptyCfg, audit.ProfileRangeToday)
	chk(t, ovEmpty.Persons != nil && len(ovEmpty.Persons) == 0, "empty persons config must invalidate cache and yield non-nil empty slice", ovEmpty.Persons)
	rawEmpty, err := json.Marshal(ovEmpty)
	chk(t, err == nil, err)
	chk(t, strings.Contains(string(rawEmpty), `"persons":[]`), "empty persons must serialize as []", string(rawEmpty))
	pMBUnbound := c.BuildDeviceProfile(t.Context(), emptyCfg, "192.168.1.31", audit.ProfileRangeToday)
	chk(t, pMBUnbound.Person == nil, "unbound config must invalidate cached device profile person", pMBUnbound.Person)
}

func TestProfilePerson_DriftCanonicalizedLookupAndStitcherExclusion(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 12, 3, 0, 0, 0, 0, tz)

	// 场景 A：已手动/自动漂移合并的设备（.41 -> .42），配置里仍写旧 IP .41，读取 .42 时必须规范化匹配到同人分组
	t.Run("drift_canonicalized_lookup", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "p_drift", Name: "漂移成员", DeviceIPs: []string{"192.168.1.41", "192.168.1.43"}},
				},
			},
		}
		c, _, setConns, setNow := newStitcherTestCollector(t, cfg, dayBase.Add(8*time.Hour))
		emitProfileMinutes(t, setNow, setConns, c, dayBase, 8*60, 15, "192.168.1.41", "www.bilibili.com", false, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60, 15, "192.168.1.42", "www.bilibili.com", false, 16*1024, 240*1024)
		emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60, 15, "192.168.1.43", "api.github.com", true, 24*1024, 120*1024)
		setNow(dayBase.Add(11 * time.Hour))
		chk(t, c.MergeDeviceIdentities("192.168.1.42", "192.168.1.41") == nil, "merge drifted ip .41 -> .42")

		rep := c.BuildDeviceProfile(t.Context(), cfg, "192.168.1.42", audit.ProfileRange24h)
		chk(t, rep.Person != nil && rep.Person.PersonID == "p_drift" && rep.Person.PersonName == "漂移成员", "drifted canonical IP .42 must resolve person bound via old IP .41", rep.Person)
		chk(t, len(rep.Person.Peers) == 1 && rep.Person.Peers[0].DeviceIP == "192.168.1.43", "drifted peer must resolve .43", rep.Person.Peers)

		ov := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
		chk(t, len(ov.Persons) == 1 && len(ov.Persons[0].Devices) == 2, "overview person resolves canonical drifted cluster", ov.Persons)
		chk(t, slices.ContainsFunc(ov.Persons[0].Devices, func(d audit.DevicePersonPeer) bool {
			return d.DeviceIP == "192.168.1.42"
		}), "person devices must expose canonical IP .42", ov.Persons[0].Devices)
	})

	// 场景 B：同一人在 cfg.Audit.Persons 中绑定的两台独立设备，即使非重叠且共享长尾稀有域名，也不得被 IP 漂移引擎自动合并
	t.Run("same_person_devices_excluded_from_auto_drift_merge", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			Audit: config.AuditConfig{
				Persons: []config.AuditPersonGroup{
					{ID: "p_no_drift", Name: "同人双机", DeviceIPs: []string{"192.168.1.51", "192.168.1.52"}},
				},
			},
		}
		c, _, setConns, setNow := newStitcherTestCollector(t, cfg, dayBase.Add(8*time.Hour))
		strongHosts := []string{
			"rare-dev-alpha.example.com", "rare-dev-beta.example.com",
			"api.github.com", "www.bilibili.com", "claude.ai", "api2.cursor.sh",
		}
		emitProfileSequence(t, setNow, setConns, c, dayBase, 8*60, 20, "192.168.1.51", strongHosts, 16*1024, 200*1024)
		emitProfileSequence(t, setNow, setConns, c, dayBase, 10*60, 20, "192.168.1.52", strongHosts, 16*1024, 200*1024)
		setNow(dayBase.Add(11 * time.Hour))

		ov := c.BuildHouseProfileOverview(t.Context(), cfg, audit.ProfileRange24h)
		chk(t, ov.ActiveDeviceCount == 2, "same-person distinct devices must NOT be auto-merged as IP drift", ov.ActiveDeviceCount, ov.Devices)
		chk(t, len(ov.DriftSuggestions) == 0, "same-person devices must NOT appear in drift suggestions", ov.DriftSuggestions)
		for _, d := range ov.Devices {
			chk(t, len(d.MergedPeers) == 0, "same-person devices must have zero mergedPeers", d.DeviceIP, d.MergedPeers)
		}
	})
}
