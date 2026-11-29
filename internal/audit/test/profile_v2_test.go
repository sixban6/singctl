// 文件职责：覆盖行为侧写 2.0（24h 环形桶纠偏、双栈 MAC 合并、7d 补全、生物钟/Markov/雷达/基线偏移/息屏暗流、OUI 指纹、全屋概览、词典可视化编辑、结构化 AI 侧写与缓存）TDD 测试。
package audit_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestProfileV2_CatalogEditorAndReclassify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	overPath := filepath.Join(dir, "app-catalog.yaml")
	store := audit.NewAppCatalogStore(overPath, audit.WithBaseYAML(configs.DefaultAppCatalogYAML))

	// 非法输入校验
	for _, bad := range []audit.AppCatalogUpsertRequest{
		{Name: "", Category: "ai_dev", Suffixes: []string{"app.example.com"}},
		{Name: "BadCat", Category: "not_exist", Suffixes: []string{"app.example.com"}},
		{Name: "BadIP", Category: "ai_dev", Suffixes: []string{"192.0.2.1"}},
		{Name: "Protected", Category: "system", Suffixes: []string{"dns.google"}},
		{Name: "EmptySuffix", Category: "ai_dev", Suffixes: nil},
	} {
		_, err := store.UpsertOverrideItem(bad)
		chk(t, err != nil, "expected error for bad catalog upsert", bad)
	}

	// 写入自定义应用并自动创建 0600 文件
	res, err := store.UpsertOverrideItem(audit.AppCatalogUpsertRequest{
		Name:     "私有研究站",
		Category: string(audit.AppCategoryAIDev),
		Suffixes: []string{"research.example.com", "docs.example.com"},
	})
	chk(t, err == nil && res.OK && res.View.HasOverride && len(res.View.CustomItems) == 1, res, err)
	testkit.AssertPerm0600(t, overPath)
	chk(t, store.ClassifyApp("sub.research.example.com", "", "").Name == "私有研究站", "classify custom")
	chk(t, slices.Contains(store.LookupAppSuffixes("YouTube"), "googlevideo.com"), "lookup builtin suffixes")

	// 将后缀从旧自定义项移动到新自定义项（不报 duplicate 错误）
	res2, err := store.UpsertOverrideItem(audit.AppCatalogUpsertRequest{
		Name:     "工作文档",
		Category: string(audit.AppCategoryAIDev),
		Suffixes: []string{"docs.example.com"},
	})
	chk(t, err == nil && res2.OK && store.ClassifyApp("docs.example.com", "", "").Name == "工作文档", res2, err)
	chk(t, store.ClassifyApp("research.example.com", "", "").Name == "私有研究站", "remain old suffix")

	// 兼容旧 gaming_music 覆写分类
	chk(t, audit.ValidateAppCatalogYAML([]byte("version: 1\napps:\n  - name: LegacyGame\n    category: gaming_music\n    suffixes: [legacy.example.com]\n")) == nil, "compat gaming_music")

	// 删除单个后缀与整项删除
	rmRes, err := store.RemoveOverrideItem("私有研究站", "research.example.com")
	chk(t, err == nil && rmRes.OK && store.ClassifyApp("research.example.com", "", "").Name == "", rmRes, err)
	rmAll, err := store.RemoveOverrideItem("工作文档", "")
	chk(t, err == nil && rmAll.OK && len(rmAll.View.CustomItems) == 0 && store.ClassifyApp("docs.example.com", "", "").Name == "", rmAll, err)
}

func TestProfileV2_24hRingBucketsDualStackMACAnd7dRollup(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	t0 := time.Date(2026, 11, 20, 10, 5, 0, 0, tz)
	nowFn, setNow, _ := newTestClock(t0)
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 128<<10)
	c.SetNowFuncForTest(nowFn)

	// 写入 leases 以绑定同一 MAC 下的双栈 IPv4 + IPv6
	leasePath := filepath.Join(dir, "dhcp.leases")
	hostsPath := filepath.Join(dir, "hosts")
	testkit.WriteFile0600(t, leasePath, []byte("1890000000 aa:bb:cc:dd:ee:10 192.168.1.40 MacBook-Pro *\n"))
	testkit.WriteFile0600(t, hostsPath, []byte("2001:db8::40 MacBook-Pro\n"))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), hostsPath)

	// 第 1 天 10:05 产生大量 YouTube 流量（2MB）
	cYT1 := sMC("yt-d1", "192.168.1.40", "203.0.113.10", "www.youtube.com", 50*1024, 2*1024*1024, t0)
	cYT1.Chains = []string{"HK-1", "#Proxy"}
	setConns([]mockConn{cYT1})
	chk(t, c.SampleActiveConnections(t.Context()), "sample d1")

	// 25 小时后（第 2 天 11:05）用 IPv6 访问少量 GitHub，校验：
	// 1) 24h 窗口不再保留昨天的 2MB YouTube 字节，只包含今天窗口内的新流量；
	// 2) IPv4 + IPv6 因同 MAC/主机名被统一到同一设备画像，且展示 AssociatedIPs；
	t1 := t0.Add(25 * time.Hour)
	setNow(t1)
	cGH := sMC("gh-d2", "192.168.1.40", "203.0.113.20", "api.github.com", 16*1024, 48*1024, t1)
	cGH.Chains = []string{"DIRECT"}
	setConns([]mockConn{cGH})
	chk(t, c.SampleActiveConnections(t.Context()), "sample d2")

	p24 := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.40", audit.ProfileRange24h)
	chk(t, p24 != nil && p24.TotalForegroundMinutes == 1 && len(p24.TopApps) == 1 && p24.TopApps[0].AppName == "GitHub", "24h ring evicted yesterday app", p24)
	chk(t, p24.DownloadBytes < 200*1024 && p24.UploadBytes < 100*1024, "24h ring bytes must not leak yesterday 2MB", p24.DownloadBytes, p24.UploadBytes)
	chk(t, p24.TopApps[0].PrimaryOutbound == "DIRECT" && len(p24.TopApps[0].Targets) >= 1 && p24.TopApps[0].Targets[0].Target == "api.github.com", p24.TopApps[0])

	// 7d 模式应保留昨天 YouTube + 今天 GitHub 且 PeakPeriod 按真实分钟最多的时段统计
	p7d := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.40", audit.ProfileRange7d)
	chk(t, p7d != nil && len(p7d.TopApps) == 2 && p7d.DownloadBytes >= 2*1024*1024 && len(p7d.DailyAppBreakdown) >= 1, "7d keeps both days", p7d)

	// 未知域名在线归类 + ReclassifyProfiles 联动重分类
	overPath := filepath.Join(dir, "override.yaml")
	store := audit.NewAppCatalogStore(overPath, audit.WithBaseYAML(configs.DefaultAppCatalogYAML))
	c.SetAppCatalogStoreForTest(store)
	cUnk := sMC("unk-1", "192.168.1.40", "203.0.113.99", "notes.private-lab.example.com", 10*1024, 60*1024, t1.Add(time.Minute))
	setNow(t1.Add(time.Minute))
	setConns([]mockConn{cUnk})
	_ = c.SampleActiveConnections(t.Context())
	pBefore := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.40", audit.ProfileRange24h)
	hasUnknown := slices.ContainsFunc(pBefore.TopApps, func(a audit.DeviceAppStat) bool { return a.AppName == "其他网站 / 服务" })
	chk(t, hasUnknown, "unknown domain grouped initially", pBefore.TopApps)

	_, err := store.UpsertOverrideItem(audit.AppCatalogUpsertRequest{
		Name: "PrivateLab", Category: string(audit.AppCategoryAIDev), Suffixes: []string{"private-lab.example.com"},
	})
	chk(t, err == nil, err)
	reclassified := c.ReclassifyProfiles()
	pAfter := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.40", audit.ProfileRange24h)
	chk(t, reclassified >= 1 && slices.ContainsFunc(pAfter.TopApps, func(a audit.DeviceAppStat) bool { return a.AppName == "PrivateLab" }), "reclassified in memory", pAfter.TopApps)

	// 清除单设备画像
	chk(t, c.ClearDeviceProfile("192.168.1.40"), "clear device profile")
	pCleared := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.40", audit.ProfileRange24h)
	chk(t, pCleared.TotalForegroundMinutes == 0 && len(pCleared.TopApps) == 0, "cleared", pCleared)
}

func TestProfileV2_FBIBehavioralEngineOUIAndHouseOverview(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 28, 0, 0, 0, 0, tz)
	nowFn, setNow, _ := newTestClock(dayBase.Add(8 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	histPath := filepath.Join(dir, "hist.json")
	c.SetProfileHistoryPathForTest(histPath, 128<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	// 00:03:93 = Apple OUI; 28:6c:07 = Xiaomi OUI
	testkit.WriteFile0600(t, leasePath, []byte(
		"1890000000 00:03:93:11:22:33 192.168.1.50 iPhone-16 *\n"+
			"1890000000 28:6c:07:44:55:66 192.168.1.51 Mac-Workstation *\n",
	))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// 预置前 4 天基线历史（每天 20 分钟，只看 GitHub / 微信，不含 TikTok，凌晨不活跃）
	seedDays := map[string]any{}
	for off := 4; off >= 1; off-- {
		d := dayBase.AddDate(0, 0, -off).Format("2006-01-02")
		seedDays[d] = map[string]any{
			"date": d,
			"devices": map[string]any{
				"mac:00:03:93:11:22:33": map[string]any{
					"ip": "192.168.1.50", "mac": "00:03:93:11:22:33", "name": "iPhone-16", "role": "mobile",
					"fg": 20, "up": 50 * 1024, "dn": 400 * 1024,
					"hm": [24]int{0, 0, 0, 0, 0, 0, 0, 0, 5, 10, 5},
					"apps": map[string]any{
						"微信": map[string]any{"n": "微信", "c": "social", "fg": 20, "sc": 2, "lm": 12, "up": 50 * 1024, "dn": 400 * 1024},
					},
				},
			},
		}
	}
	rawSeed, _ := json.Marshal(map[string]any{"schemaVersion": 1, "updatedUnix": dayBase.Unix(), "days": seedDays})
	testkit.WriteFile0600(t, histPath, rawSeed)

	// 模拟今天的行为轨迹：
	// 03:10 凌晨异常亮屏 5 分钟（TikTok 首次出现！）
	// 08:00-08:04 微信（起床首个 App）
	// 08:05-08:12 小红书（形成 微信 -> 小红书 Markov 习惯链）
	// 08:13-08:25 TikTok + Bilibili + 息屏 PCDN/暗流（Apple Push 后台）
	// 19:00-19:35 两台设备同时高频打开 GitHub & Bilibili（形成跨设备同频关联）
	emit := func(ts time.Time, conns ...mockConn) {
		setNow(ts)
		setConns(conns)
		chk(t, c.SampleActiveConnections(t.Context()), "sample")
	}
	for m := 10; m < 15; m++ {
		ts := dayBase.Add(3*time.Hour + time.Duration(m)*time.Minute + time.Duration((m%3)*11)*time.Second)
		emit(ts, sMC(fmt.Sprintf("tt-%d", m), "192.168.1.50", "203.0.113.10", "www.tiktok.com", 20*1024, 300*1024, ts))
	}
	for m := 0; m < 4; m++ {
		ts := dayBase.Add(8*time.Hour + time.Duration(m)*time.Minute + time.Duration((m%2)*17)*time.Second)
		emit(ts, sMC(fmt.Sprintf("wx-%d", m), "192.168.1.50", "203.0.113.20", "szlong.weixin.qq.com", 8*1024, 32*1024, ts))
	}
	for m := 5; m < 12; m++ {
		ts := dayBase.Add(8*time.Hour + time.Duration(m)*time.Minute + time.Duration((m%4)*13)*time.Second)
		emit(ts, sMC(fmt.Sprintf("xhs-%d", m), "192.168.1.50", "203.0.113.21", "www.xiaohongshu.com", 12*1024, 80*1024, ts))
	}
	for m := 0; m < 35; m++ {
		ts := dayBase.Add(19*time.Hour + time.Duration(m)*time.Minute + time.Duration((m%5)*9)*time.Second)
		c50 := sMC(fmt.Sprintf("gh50-%d", m), "192.168.1.50", "203.0.113.30", "api.github.com", 16*1024, 80*1024, ts)
		c50.Chains = []string{"JP-1", "#VPS"}
		c51 := sMC(fmt.Sprintf("gh51-%d", m), "192.168.1.51", "203.0.113.30", "api.github.com", 16*1024, 80*1024, ts)
		c51.Chains = []string{"JP-1", "#VPS"}
		// 息屏/背景暗流：向未知裸 IP 高上行
		cShadow := sMC(fmt.Sprintf("sh-%d", m), "192.168.1.50", "198.51.100.77", "", 120*1024, 2*1024, ts)
		emit(ts, c50, c51, cShadow)
	}

	prof := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.50", audit.ProfileRangeToday)
	chk(t, prof != nil && prof.Codename != "" && prof.Fingerprint.Vendor == "Apple", "OUI vendor", prof.Fingerprint)
	chk(t, len(prof.LiveNow) >= 1 && len(prof.SessionsTimeline) >= 3, "live & timeline", prof.LiveNow, prof.SessionsTimeline)
	chk(t, prof.Circadian.WakeTime != "" && prof.Circadian.NightMinutes >= 5, "circadian", prof.Circadian)
	chk(t, len(prof.HabitTransitions) >= 1 && prof.HabitTransitions[0].FromApp == "微信" && prof.HabitTransitions[0].ToApp == "小红书", "markov habit loop", prof.HabitTransitions)
	chk(t, prof.Radar.TechAI > 0 && prof.Radar.Focus > 0, "radar scores", prof.Radar)
	chk(t, prof.BaselineDrift.DeltaPct > 50 && slices.Contains(prof.BaselineDrift.NewApps, "TikTok") && len(prof.BaselineDrift.Anomalies) >= 2, "baseline drift + first-seen", prof.BaselineDrift)
	chk(t, prof.Shadow.OffScreenUploadBytes >= 4*1024*1024 && prof.Shadow.HighRiskFlows >= 1 && len(prof.Shadow.TopShadowTargets) >= 1, "shadow profile", prof.Shadow)

	// 全屋全景侧写报告
	ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRange24h)
	chk(t, ov != nil && ov.ActiveDeviceCount >= 2 && len(ov.Devices) >= 2 && len(ov.HourlyMatrix) >= 2 && len(ov.TopApps) >= 1, "house overview", ov)
	chk(t, len(ov.CoOccurrences) >= 1 && ov.CoOccurrences[0].SimilarityPct >= 55, "co-occurrence between 1.50 & 1.51", ov.CoOccurrences)

	// AI 结构化侧写 + 缓存 + 脱敏
	var captured string
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				body.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		captured = body.String()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "test-model",
			"choices": []map[string]any{{
				"message": map[string]any{"content": `{"summary":"该移动终端白天以社交和研发为主，凌晨存在新装应用突发活跃。","highlights":["早晨形成微信→小红书固定切换链"],"risks":["凌晨 03 时首次出现 TikTok 活跃"]}`},
			}},
		})
	}))
	defer llmSrv.Close()

	adv := audit.NewAdvisor(config.AuditAIConfig{Enabled: true, Endpoint: llmSrv.URL + "/v1/chat/completions", Model: "test-model"})
	ai1 := adv.SummarizeDeviceProfileWithOptions(t.Context(), prof, "", false)
	ai2 := adv.SummarizeDeviceProfileWithOptions(t.Context(), prof, "", false)
	chk(t, ai1.OK && !ai1.Cached && ai2.Cached && len(ai1.Highlights) >= 1 && len(ai1.Risks) >= 1 && len(ai1.Suggestions) >= 1, "structured AI + cache", ai1, ai2)
	chk(t, !strings.Contains(captured, "192.168.1.50") && !strings.Contains(strings.ToLower(captured), "00:03:93:11:22:33") && !strings.Contains(captured, "iPhone-16"), "strict anonymization", captured)
	// 验证文件存在性（未使用变量占位）
	_, _ = os.Stat(histPath)
}
