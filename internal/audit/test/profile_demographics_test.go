// 文件职责：覆盖世界顶级全方位侧写引擎 3.0（性别、年龄代际、职业、大五人格、MBTI 倾向、消费层级、兴趣图谱、IoT/NAT/零样本边界、全屋概览透传及 AI 脱敏）。
package audit_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func emitProfileMinutes(t *testing.T, setNow func(time.Time), setConns func([]mockConn), c *audit.Collector, base time.Time, startMin, durMin int, ip, host string, proxy bool, up, dn int64) {
	t.Helper()
	for i := range durMin {
		ts := base.Add(time.Duration(startMin+i)*time.Minute + time.Duration((i%4)*11)*time.Second)
		mc := sMC(fmt.Sprintf("%s-%d-%d", ip, startMin, i), ip, "203.0.113.50", host, up, dn, ts)
		if proxy {
			mc.Chains = []string{"JP-1", "#Proxy"}
		}
		setNow(ts)
		setConns([]mockConn{mc})
		chk(t, c.SampleActiveConnections(t.Context()), "sample", ip, host)
	}
}

func TestProfileDemographics_ArchetypesAndBoundaries(t *testing.T) {
	t.Parallel()
	tz := time.FixedZone("CST", 8*3600)
	dayBase := time.Date(2026, 11, 29, 0, 0, 0, 0, tz)
	nowFn, setNow, _ := newTestClock(dayBase.Add(9 * time.Hour))
	srv, setConns, _ := newMockClashServer(t, "")
	c, dir := newTestCollector(t, &config.Config{}, []string{srv.URL}, "")
	c.SetProfileHistoryPathForTest(filepath.Join(dir, "hist.json"), 128<<10)
	c.SetNowFuncForTest(nowFn)

	leasePath := filepath.Join(dir, "dhcp.leases")
	testkit.WriteFile0600(t, leasePath, []byte(
		"1890000000 00:03:93:11:22:31 192.168.1.61 MacBook-Pro-Dev *\n"+
			"1890000000 00:03:93:11:22:32 192.168.1.62 iPhone-Lisa *\n"+
			"1890000000 28:6c:07:11:22:33 192.168.1.63 Senior-Pad *\n"+
			"1890000000 28:6c:07:11:22:34 192.168.1.64 Mi-AirPurifier *\n"+
			"1890000000 aa:bb:cc:11:22:35 192.168.1.65 Downstairs-Router *\n"+
			"1890000000 aa:bb:cc:11:22:36 192.168.1.66 Guest-Phone *\n",
	))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// 按严格时间先后顺序注入全天行为事件：
	// 1) 05:30–07:15 早起银发/长辈早段 (今日头条 + 拼多多 + 阿里健康)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 5*60+30, 35, "192.168.1.63", "www.toutiao.com", false, 10*1024, 140*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 6*60+10, 25, "192.168.1.63", "mobile.yangkeduo.com", false, 8*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 7*60, 15, "192.168.1.63", "www.alihealth.cn", false, 6*1024, 60*1024)

	// 2) 09:00–11:30 软件工程师 / AI 极客 (白天 140m 连续深度工作: GitHub + Claude + Cursor + Docker，高出海占比)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60, 45, "192.168.1.61", "api.github.com", true, 32*1024, 128*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+46, 40, "192.168.1.61", "claude.ai", true, 24*1024, 96*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60+30, 35, "192.168.1.61", "api2.cursor.sh", true, 20*1024, 80*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+10, 20, "192.168.1.61", "hub.docker.com", true, 12*1024, 160*1024)

	// 3) 12:00 非自然人 IoT 设备 (只连小米云后台域名，无前台交互)
	tsIoT := dayBase.Add(12 * time.Hour)
	setNow(tsIoT)
	setConns([]mockConn{sMC("iot-1", "192.168.1.64", "203.0.113.80", "api.io.mi.com", 1024, 2048, tsIoT)})
	chk(t, c.SampleActiveConnections(t.Context()), "sample iot")

	// 4) 14:00 下级路由 NAT 汇聚
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 14*60, 20, "192.168.1.65", "www.bilibili.com", false, 16*1024, 250*1024)

	// 5) 15:00 零/极少样本设备 (仅 1 条 1KB 连接，无足够时长)
	tsGuest := dayBase.Add(15 * time.Hour)
	setNow(tsGuest)
	setConns([]mockConn{sMC("guest-1", "192.168.1.66", "203.0.113.90", "www.baidu.com", 512, 1024, tsGuest)})
	chk(t, c.SampleActiveConnections(t.Context()), "sample guest")

	// 6) 19:00–21:35 偏女性消费/社交/剧综画像 + 长辈晚间快手
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 19*60, 40, "192.168.1.62", "www.xiaohongshu.com", false, 20*1024, 240*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 19*60+45, 35, "192.168.1.62", "h5.m.taobao.com", false, 16*1024, 180*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 20*60, 35, "192.168.1.63", "www.kuaishou.com", false, 12*1024, 300*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 20*60+40, 45, "192.168.1.62", "www.iqiyi.com", false, 16*1024, 600*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 21*60+30, 20, "192.168.1.62", "weibo.com", false, 10*1024, 90*1024)
	setNow(dayBase.Add(22 * time.Hour))

	// 校验 1: 工程师/AI极客
	pDev := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.61", audit.ProfileRangeToday)
	dpDev := pDev.DeepPersona
	chk(t, dpDev.DataQuality == "high" || dpDev.DataQuality == "medium", "dev data quality", dpDev)
	chk(t, strings.Contains(dpDev.Occupation.Label, "工程") || strings.Contains(dpDev.Occupation.Label, "研发") || strings.Contains(dpDev.Occupation.Label, "AI"), "dev occupation", dpDev.Occupation)
	chk(t, strings.Contains(dpDev.AgeBracket.Label, "25") || strings.Contains(dpDev.AgeBracket.Label, "18"), "dev age bracket", dpDev.AgeBracket)
	chk(t, dpDev.Socioeconomic.TechSavviness >= 70 && dpDev.Personality.BigFive.Openness >= 65 && dpDev.Personality.MBTITendency != "", "dev tech & big five", dpDev)
	chk(t, len(dpDev.Interests) >= 2 && dpDev.BehaviorDossier != "", "dev interests & dossier", dpDev)

	// 校验 2: 偏女性消费/社交画像
	pFem := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.62", audit.ProfileRangeToday)
	dpFem := pFem.DeepPersona
	chk(t, dpFem.Gender.Label == "偏女性倾向" && dpFem.Gender.Confidence >= 50 && len(dpFem.Gender.Candidates) >= 2, "female gender", dpFem.Gender)
	sumGenderPct := 0.0
	for _, cand := range dpFem.Gender.Candidates {
		sumGenderPct += cand.ProbabilityPct
	}
	chk(t, sumGenderPct >= 98 && sumGenderPct <= 102, "gender probability sum ~100", dpFem.Gender.Candidates)

	// 校验 3: 早起银发/长辈画像
	pSenior := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.63", audit.ProfileRangeToday)
	dpSenior := pSenior.DeepPersona
	chk(t, strings.Contains(dpSenior.AgeBracket.Label, "45") || strings.Contains(dpSenior.AgeBracket.Label, "55"), "senior age", dpSenior.AgeBracket)
	chk(t, dpSenior.FamilyRole != "", "senior family role", dpSenior)

	// 校验 4: IoT 绝不硬猜人类性别年龄
	pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.64", audit.ProfileRangeToday)
	dpIoT := pIoT.DeepPersona
	chk(t, dpIoT.DataQuality == "non_human" && dpIoT.Gender.Label == "非自然人终端" && dpIoT.AgeBracket.Label == "自动化设备", "iot boundary", dpIoT)

	// 校验 5: NAT 下级路由
	pRouter := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.65", audit.ProfileRangeToday)
	chk(t, pRouter.IsNatSubRouter && pRouter.DeepPersona.DataQuality == "multi_user", "nat router boundary", pRouter.DeepPersona)

	// 校验 6: 极少样本人类终端不强行下高置信度结论
	pGuest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.66", audit.ProfileRangeToday)
	chk(t, (pGuest.DeepPersona.DataQuality == "insufficient" || pGuest.DeepPersona.DataQuality == "low") && pGuest.DeepPersona.Gender.Confidence <= 45, "low sample boundary", pGuest.DeepPersona)

	// 校验 7: 全屋总览透传深度标签
	ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	chk(t, slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return d.DeviceIP == "192.168.1.61" && d.Occupation != "" && d.AgeBracket != "" && d.TechSavviness >= 70
	}), "house overview deep persona fields", ov.Devices)

	// 校验 8: AI payload 含 deep_persona 且严格脱敏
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
			"model":   "test-model",
			"choices": []map[string]any{{"message": map[string]any{"content": `{"summary":"侧写完成","highlights":["技术深度高"],"risks":[]}`}}},
		})
	}))
	defer llmSrv.Close()
	adv := audit.NewAdvisor(config.AuditAIConfig{Enabled: true, Endpoint: llmSrv.URL + "/v1/chat/completions", Model: "test-model"})
	_ = adv.SummarizeDeviceProfileWithOptions(t.Context(), pDev, "", true)
	chk(t, strings.Contains(captured, "deep_persona") && !strings.Contains(captured, "192.168.1.61") && !strings.Contains(captured, "MacBook-Pro-Dev") && !strings.Contains(captured, "00:03:93:11:22:31"), "ai deep_persona anonymized", captured)
}
