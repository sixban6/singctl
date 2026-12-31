// 文件职责：覆盖行为侧写 2.0 WebUI API（today/24h/7d 单设备档案、全屋侧写概览缓存、应用词典可视化增删与重分类、单设备清理、结构化 AI 侧写）。
package webui_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestProfileV2_APIsOverviewCatalogAndClear(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := testkit.NewTempConfigYAML(t, string(configs.ClientConfigYAML))
	overPath := filepath.Join(dir, "app-catalog.yaml")
	store := audit.NewAppCatalogStore(overPath, audit.WithBaseYAML(configs.DefaultAppCatalogYAML))

	tz := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 11, 28, 21, 15, 10, 0, tz)
	sTS := now.Format(time.RFC3339)

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{"id": "c-yt", "upload": 12288, "download": 524288, "start": sTS, "chains": []string{"HK-1", "Proxy"}, "rule": "rule_set=geosite-youtube", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.50", "destinationIP": "203.0.113.88", "destinationPort": "443", "host": "www.youtube.com"}},
				{"id": "c-unk", "upload": 8192, "download": 163840, "start": sTS, "chains": []string{"DIRECT"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.50", "destinationIP": "203.0.113.99", "destinationPort": "443", "host": "portal.mycloud.example.com"}},
				{"id": "c-gh", "upload": 16384, "download": 98304, "start": sTS, "chains": []string{"JP-1", "#VPS"}, "rule": "rule_set=geosite-github", "metadata": map[string]any{"network": "tcp", "sourceIP": "192.168.1.51", "destinationIP": "203.0.113.30", "destinationPort": "443", "host": "api.github.com"}},
			},
		})
	}))
	t.Cleanup(clashSrv.Close)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte("1890000000 00:03:93:aa:bb:cc 192.168.1.50 iPhone-Test *\n1890000000 28:6c:07:dd:ee:ff 192.168.1.51 Workstation *\n"))

	col := audit.NewCollector(&config.Config{})
	col.SetAppCatalogStoreForTest(store)
	col.SetEndpointsForTest([]string{clashSrv.URL}, "", filepath.Join(dir, "audit-state.json"))
	col.SetProfileHistoryPathForTest(filepath.Join(dir, "profile-history.json"), 64<<10)
	col.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	col.SetNowFuncForTest(func() time.Time { return now })
	chk(t, col.SampleActiveConnections(t.Context()), "seed connections")

	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "profile-v2-secret"
		o.AuditCollector = col
		o.AppCatalogStoreForTest = store
	})
	tk := srv.SessionToken()

	// 1. 单设备 today/24h/7d/14d/30d/90d 档案含 FBI 侧写、荣格分析心理学（MBTI & 八维认知功能）、睡眠状态、分层存储字段及精简人口学字段
	for _, rng := range []string{"today", "24h", "7d", "14d", "30d", "90d"} {
		prof := doJSON[audit.DeviceProfileReport](t, srv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range="+rng, nil, tk)
		psy := prof.DeepPersona.Psychodynamics
		chk(t, string(prof.Range) == rng && prof.Storage.RetentionDays >= 14 && prof.Storage.TierMode != "", rng, prof.Range, prof.Storage)
		chk(t, prof.Codename != "" && prof.Fingerprint.Vendor == "Apple" && len(prof.LiveNow) >= 1 && len(prof.SessionsTimeline) >= 1, rng, prof)
		chk(t, prof.Circadian.SleepStatus != "" && prof.Circadian.AwayStatus != "", rng, prof.Circadian)
		chk(t, prof.FactualMetrics != nil && prof.FactualMetrics.UploadRatioStatus != "" && len(prof.FactualMetrics.OutboundBreakdown) >= 1 && prof.FactualMetrics.Ecosystem != "", rng, prof.FactualMetrics)
		chk(t, psy.CoreTemperament != "" && len(psy.Jungian.FunctionScores) == 8 && psy.SynthesisSummary != "", rng, psy)
		chk(t, prof.DeepPersona.ConfidenceOverall > 0 && len(prof.DeepPersona.KeyTakeaways) >= 1, rng, prof.DeepPersona)
		chk(t, !strings.Contains(prof.DeepPersona.Occupation.Label, "/"), rng, prof.DeepPersona.Occupation)
		rawProf, mErr := json.Marshal(prof)
		chk(t, mErr == nil, mErr)
		for _, forbidden := range []string{`"familyRole"`, `"bigFive"`, `"psychoanalysis"`, `"adlerian"`} {
			chk(t, !strings.Contains(string(rawProf), forbidden), "forbidden legacy JSON field present", rng, forbidden)
		}
	}
	// 1a. 单设备 yesterday 周期 API 路由与响应字段
	profYest := doJSON[audit.DeviceProfileReport](t, srv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range=yesterday", nil, tk)
	chk(t, profYest.Range == audit.ProfileRangeYesterday && profYest.Storage.RetentionDays >= 14 && len(profYest.HourlyTimeline) == 24, "yesterday API", profYest.Range, profYest.Storage)

	// 1b. 默认采集器 14 天历史存储上限为 512KB
	defCol := audit.NewCollectorWithOptions(&config.Config{}, audit.CollectorOptions{LowMemory: new(false), MemTotalBytes: 2 << 30})
	defCol.SetEndpointsForTest([]string{clashSrv.URL}, "", filepath.Join(dir, "def-state.json"))
	defCol.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	defCol.SetNowFuncForTest(func() time.Time { return now })
	defSrv := newUI(t, func(o *webui.Options) {
		o.ConfigPath = cfgPath
		o.Password = "profile-def-secret"
		o.AuditCollector = defCol
		o.AppCatalogStoreForTest = store
	})
	defProf := doJSON[audit.DeviceProfileReport](t, defSrv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range=24h", nil, defSrv.SessionToken())
	chk(t, defProf.Storage.MaxHistoryBytes == 512<<10, "default API maxHistoryBytes must be 512KB", defProf.Storage)

	// 2. 结构化 AI 侧写（含 force）
	ai1 := doJSON[audit.DeviceProfileAISummary](t, srv, http.MethodPost, "/api/audit/device-profile/ai", `{"deviceIp":"192.168.1.50","range":"24h"}`, tk)
	ai2 := doJSON[audit.DeviceProfileAISummary](t, srv, http.MethodPost, "/api/audit/device-profile/ai", `{"deviceIp":"192.168.1.50","range":"24h","force":false}`, tk)
	aiForce := doJSON[audit.DeviceProfileAISummary](t, srv, http.MethodPost, "/api/audit/device-profile/ai", `{"deviceIp":"192.168.1.50","range":"24h","force":true}`, tk)
	chk(t, ai1.OK && !ai1.Cached && ai2.Cached && !aiForce.Cached && len(ai1.Highlights) >= 1 && len(ai1.Suggestions) >= 1, ai1, ai2, aiForce)

	// 3. 全屋全景概览（today / 24h / 7d / 14d / 30d / 90d 缓存与数据一致性 + yesterday）
	for _, ovRng := range []string{"today", "24h", "7d", "14d", "30d", "90d"} {
		ov := doJSON[audit.HouseProfileOverview](t, srv, http.MethodGet, "/api/audit/profiles/overview?range="+ovRng, nil, tk)
		chk(t, string(ov.Range) == ovRng && ov.ActiveDeviceCount >= 2 && ov.OnlineDeviceCount >= 2 && len(ov.Devices) >= 2 && len(ov.HourlyMatrix) >= 2 && len(ov.UnknownDomains) >= 1, ovRng, ov)
		chk(t, slices.ContainsFunc(ov.UnknownDomains, func(d audit.HouseUnknownDomain) bool { return d.Domain == "portal.mycloud.example.com" }), ovRng, ov.UnknownDomains)
	}
	ovYest := doJSON[audit.HouseProfileOverview](t, srv, http.MethodGet, "/api/audit/profiles/overview?range=yesterday", nil, tk)
	chk(t, ovYest.Range == audit.ProfileRangeYesterday, "yesterday overview range", ovYest.Range)

	// 4. 应用词典可视化查询、校验拦截、热写入重分类与删除
	catView := doJSON[audit.AppCatalogView](t, srv, http.MethodGet, "/api/audit/app-catalog", nil, tk)
	chk(t, catView.AppCount >= 50 && !catView.HasOverride, catView)

	mustCode(t, srv, http.MethodPost, "/api/audit/app-catalog", `{"name":"Bad","category":"ai_dev","suffixes":["dns.google"]}`, http.StatusBadRequest, tk)
	mustCode(t, srv, http.MethodPost, "/api/audit/app-catalog", `{"name":"Bad","category":"invalid_cat","suffixes":["x.example.com"]}`, http.StatusBadRequest, tk)

	mutRes := doJSON[audit.AppCatalogMutationResult](t, srv, http.MethodPost, "/api/audit/app-catalog", `{"name":"自建云盘","category":"ai_dev","suffixes":["mycloud.example.com"]}`, tk)
	chk(t, mutRes.OK && mutRes.View.HasOverride && len(mutRes.View.CustomItems) == 1, mutRes)
	testkit.AssertPerm0600(t, overPath)

	profAfterCat := doJSON[audit.DeviceProfileReport](t, srv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range=24h", nil, tk)
	chk(t, slices.ContainsFunc(profAfterCat.TopApps, func(a audit.DeviceAppStat) bool { return a.AppName == "自建云盘" }), profAfterCat.TopApps)

	delRes := doJSON[audit.AppCatalogMutationResult](t, srv, http.MethodDelete, "/api/audit/app-catalog", `{"name":"自建云盘"}`, tk)
	chk(t, delRes.OK && len(delRes.View.CustomItems) == 0, delRes)

	// 5. 单设备画像清除
	mustCode(t, srv, http.MethodDelete, "/api/audit/device-profile", `{"deviceIp":"not-an-ip"}`, http.StatusBadRequest, tk)
	clr := doMap(t, srv, http.MethodDelete, "/api/audit/device-profile", `{"deviceIp":"192.168.1.50"}`, tk)
	chk(t, clr["ok"] == true && strings.Contains(clr["message"].(string), "历史"), clr)
	profCleared := doJSON[audit.DeviceProfileReport](t, srv, http.MethodGet, "/api/audit/device-profile?ip=192.168.1.50&range=24h", nil, tk)
	chk(t, profCleared.TotalForegroundMinutes == 0 && len(profCleared.TopApps) == 0, profCleared)

	// 6. 跨 IP 漂移合并配置、手动合并与拆分接口契约（含策略自动跟随与可逆自动撤销）
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge-config", `{"enabled":true,"autoThreshold":50}`, http.StatusBadRequest, tk)
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge-config", `{"enabled":true,"autoThreshold":100}`, http.StatusBadRequest, tk)
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge-config", `{"enabled":true,"autoThreshold":93,"policyThreshold":50}`, http.StatusBadRequest, tk)
	mcRes := doMap(t, srv, http.MethodPost, "/api/audit/profiles/merge-config", `{"enabled":true,"autoThreshold":93,"policyFollow":false}`, tk)
	chk(t, mcRes["ok"] == true && mcRes["policyFollow"] == false, mcRes)
	testkit.AssertPerm0600(t, cfgPath)
	ovMC := doJSON[audit.HouseProfileOverview](t, srv, http.MethodGet, "/api/audit/profiles/overview?range=24h", nil, tk)
	chk(t, ovMC.MergeConfig.Enabled && ovMC.MergeConfig.AutoThreshold == 93 && !ovMC.MergeConfig.PolicyFollow, ovMC.MergeConfig)

	// 重新开启 policyFollow=true，配置中已有 .1.51 的 allowlist 与 direct_devices，手动合并 .50 <-> .51 应立即继承 .50 并热重载
	mcOn := doMap(t, srv, http.MethodPost, "/api/audit/profiles/merge-config", `{"enabled":true,"autoThreshold":93,"policyFollow":true}`, tk)
	chk(t, mcOn["ok"] == true && mcOn["policyFollow"] == true, mcOn)
	preCfg := loadCfg(t, cfgPath)
	preCfg.Audit.DirectDevices = []string{"192.168.1.51"}
	preCfg.Tailscale.P2PAssist = config.TailscaleP2PAssistConfig{
		Enabled: true, RoleMode: "gateway",
		LocalRules: []config.TailscaleLocalSubnetRule{{CIDR: "192.168.1.0/24", Scope: config.TailscaleScopeAllowlist, Devices: []string{"192.168.1.51"}}},
	}
	testkit.AssertNoErr(t, config.Save(cfgPath, preCfg))

	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge", `{"primaryIp":"bad-ip","aliasIp":"192.168.1.51"}`, http.StatusBadRequest, tk)
	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/merge", `{"primaryIp":"192.168.1.51","aliasIp":"192.168.1.51"}`, http.StatusBadRequest, tk)
	mgRes := doMap(t, srv, http.MethodPost, "/api/audit/profiles/merge", `{"primaryIp":"192.168.1.51","aliasIp":"192.168.1.50"}`, tk)
	chk(t, mgRes["ok"] == true && mgRes["policySummary"] != "", mgRes)
	afterMergeCfg := loadCfg(t, cfgPath)
	chk(t, slices.Contains(afterMergeCfg.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.1.50") && afterMergeCfg.Audit.IsDeviceDirect("192.168.1.50"), "manual merge must inherit allowlist & direct_devices", afterMergeCfg.Tailscale.P2PAssist.LocalRules, afterMergeCfg.Audit.DirectDevices)

	mustCode(t, srv, http.MethodPost, "/api/audit/profiles/split", `{"ipA":"bad"}`, http.StatusBadRequest, tk)
	spRes := doMap(t, srv, http.MethodPost, "/api/audit/profiles/split", `{"ipA":"192.168.1.51","ipB":"192.168.1.50"}`, tk)
	chk(t, spRes["ok"] == true && spRes["policySummary"] != "", spRes)
	afterSplitCfg := loadCfg(t, cfgPath)
	chk(t, !slices.Contains(afterSplitCfg.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.1.50") && slices.Contains(afterSplitCfg.Tailscale.P2PAssist.LocalRules[0].Devices, "192.168.1.51"), "split must revoke .50 while keeping .51", afterSplitCfg.Tailscale.P2PAssist.LocalRules)
	chk(t, !afterSplitCfg.Audit.IsDeviceDirect("192.168.1.50") && afterSplitCfg.Audit.IsDeviceDirect("192.168.1.51"), "split must revoke .50 from direct_devices while keeping .51", afterSplitCfg.Audit.DirectDevices)
}
