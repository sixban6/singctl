// 文件职责：覆盖精简人格侧写引擎（直出男/女、具体整数年龄与 estimatedAge、唯一无斜杠职业、移除家庭角色与大五人格 OCEAN、IoT/NAT/零样本边界、全屋概览透传及 AI 脱敏）。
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

	// 1) 05:30–07:15 早起银发/长辈早段 (今日头条 + 拼多多 + 阿里健康)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 5*60+30, 35, "192.168.1.63", "www.toutiao.com", false, 10*1024, 140*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 6*60+10, 25, "192.168.1.63", "mobile.yangkeduo.com", false, 8*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 7*60, 15, "192.168.1.63", "www.alihealth.cn", false, 6*1024, 60*1024)

	// 2) 09:00–11:30 工程师 / AI 研发 (GitHub + Claude + Cursor + Docker，高出海占比)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60, 45, "192.168.1.61", "api.github.com", true, 32*1024, 128*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+46, 40, "192.168.1.61", "claude.ai", true, 24*1024, 96*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60+30, 35, "192.168.1.61", "api2.cursor.sh", true, 20*1024, 80*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+10, 20, "192.168.1.61", "hub.docker.com", true, 12*1024, 160*1024)

	// 3) 12:00 非自然人 IoT 设备
	tsIoT := dayBase.Add(12 * time.Hour)
	setNow(tsIoT)
	setConns([]mockConn{sMC("iot-1", "192.168.1.64", "203.0.113.80", "api.io.mi.com", 1024, 2048, tsIoT)})
	chk(t, c.SampleActiveConnections(t.Context()), "sample iot")

	// 4) 14:00 下级路由 NAT 汇聚
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 14*60, 20, "192.168.1.65", "www.bilibili.com", false, 16*1024, 250*1024)

	// 5) 15:00 零样本访客终端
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

	// 校验 1: 工程师/AI极客（直出 "男"、具体整数年龄、唯一无斜杠职业、无 familyRole/bigFive）
	pDev := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.61", audit.ProfileRangeToday)
	dpDev := pDev.DeepPersona
	chk(t, dpDev.DataQuality == "high" || dpDev.DataQuality == "medium", "dev data quality", dpDev)
	chk(t, dpDev.Gender.Label == "男" && dpDev.Gender.SubLabel == "" && len(dpDev.Gender.Candidates) == 0 && len(dpDev.Gender.Evidence) == 0, "dev gender clean 男", dpDev.Gender)
	chk(t, dpDev.AgeBracket.EstimatedAge >= 22 && dpDev.AgeBracket.EstimatedAge <= 36 && dpDev.AgeBracket.Label == fmt.Sprintf("%d 岁", dpDev.AgeBracket.EstimatedAge), "dev exact integer age", dpDev.AgeBracket)
	chk(t, dpDev.AgeBracket.SubLabel == "" && len(dpDev.AgeBracket.Candidates) == 0, "dev age clean no brackets/candidates", dpDev.AgeBracket)
	chk(t, (strings.Contains(dpDev.Occupation.Label, "工程") || strings.Contains(dpDev.Occupation.Label, "研发")) && !strings.Contains(dpDev.Occupation.Label, "/"), "dev unique occupation without slash", dpDev.Occupation)
	chk(t, dpDev.Occupation.SubLabel == "" && len(dpDev.Occupation.Candidates) == 0, "dev occupation clean no candidates", dpDev.Occupation)
	chk(t, dpDev.Socioeconomic.TechSavviness >= 70 && dpDev.Personality.MBTITendency != "", "dev tech & mbti", dpDev)
	chk(t, len(dpDev.Interests) >= 2 && dpDev.BehaviorDossier != "", "dev interests & dossier", dpDev)

	// 校验 JSON 契约中已彻底移除 familyRole 与 bigFive
	rawDevJSON, err := json.Marshal(pDev)
	chk(t, err == nil, err)
	sDevJSON := string(rawDevJSON)
	chk(t, !strings.Contains(sDevJSON, `"familyRole"`) && !strings.Contains(sDevJSON, `"bigFive"`), "no familyRole or bigFive in device JSON", sDevJSON)
	chk(t, strings.Contains(sDevJSON, `"estimatedAge"`), "estimatedAge serialized", sDevJSON)

	// 校验 2: 女性消费/社交画像 -> 直接输出 "女"，无 candidates / evidence / subLabel
	pFem := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.62", audit.ProfileRangeToday)
	dpFem := pFem.DeepPersona
	chk(t, dpFem.Gender.Label == "女" && dpFem.Gender.SubLabel == "" && len(dpFem.Gender.Candidates) == 0 && len(dpFem.Gender.Evidence) == 0, "female direct 女", dpFem.Gender)
	chk(t, dpFem.AgeBracket.EstimatedAge >= 18 && dpFem.AgeBracket.EstimatedAge <= 45 && dpFem.AgeBracket.Label == fmt.Sprintf("%d 岁", dpFem.AgeBracket.EstimatedAge), "female integer age", dpFem.AgeBracket)
	chk(t, dpFem.Occupation.Label != "" && !strings.Contains(dpFem.Occupation.Label, "/") && len(dpFem.Occupation.Candidates) == 0, "female unique occupation", dpFem.Occupation)

	// 校验 3: 早起银发/长辈画像 -> 具体整数年龄 >= 48，唯一职业不含斜杠
	pSenior := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.63", audit.ProfileRangeToday)
	dpSenior := pSenior.DeepPersona
	chk(t, dpSenior.AgeBracket.EstimatedAge >= 48 && dpSenior.AgeBracket.EstimatedAge <= 72 && dpSenior.AgeBracket.Label == fmt.Sprintf("%d 岁", dpSenior.AgeBracket.EstimatedAge), "senior integer age >=48", dpSenior.AgeBracket)
	chk(t, dpSenior.Gender.Label == "男" || dpSenior.Gender.Label == "女", "senior direct gender", dpSenior.Gender)
	chk(t, dpSenior.Occupation.Label != "" && !strings.Contains(dpSenior.Occupation.Label, "/"), "senior unique occupation", dpSenior.Occupation)

	// 校验 4: IoT 非自然人 -> 性别/年龄/职业均为 "不适用"，EstimatedAge == 0
	pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.64", audit.ProfileRangeToday)
	dpIoT := pIoT.DeepPersona
	chk(t, dpIoT.DataQuality == "non_human" && dpIoT.Gender.Label == "不适用" && dpIoT.AgeBracket.Label == "不适用" && dpIoT.AgeBracket.EstimatedAge == 0 && dpIoT.Occupation.Label == "不适用", "iot 不适用 boundary", dpIoT)

	// 校验 5: NAT 下级路由
	pRouter := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.65", audit.ProfileRangeToday)
	chk(t, pRouter.IsNatSubRouter && pRouter.DeepPersona.DataQuality == "multi_user", "nat router boundary", pRouter.DeepPersona)
	chk(t, !strings.Contains(pRouter.DeepPersona.Occupation.Label, "/"), "router occupation no slash", pRouter.DeepPersona.Occupation)

	// 校验 6: 零样本访客终端 -> 性别/年龄为 "待判定"
	pGuest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.66", audit.ProfileRangeToday)
	chk(t, pGuest.DeepPersona.DataQuality == "insufficient" && pGuest.DeepPersona.Gender.Label == "待判定" && pGuest.DeepPersona.AgeBracket.Label == "待判定" && pGuest.DeepPersona.AgeBracket.EstimatedAge == 0, "zero-signal 待判定 boundary", pGuest.DeepPersona)

	// 校验 7: 全屋总览透传清洁字段（无 familyRole / adlerLifestyle；非自然人与零样本性别/年龄留空）
	ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	chk(t, slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return d.DeviceIP == "192.168.1.61" && d.GenderLabel == "男" && strings.HasSuffix(d.AgeBracket, " 岁") && d.Occupation != "" && !strings.Contains(d.Occupation, "/") && d.TechSavviness >= 70
	}), "house overview clean dev fields", ov.Devices)
	chk(t, slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return d.DeviceIP == "192.168.1.62" && d.GenderLabel == "女" && strings.HasSuffix(d.AgeBracket, " 岁")
	}), "house overview clean female fields", ov.Devices)
	chk(t, !slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return (d.DeviceIP == "192.168.1.64" || d.DeviceIP == "192.168.1.66") && (d.GenderLabel != "" || d.AgeBracket != "")
	}), "house overview empty gender/age for iot & insufficient", ov.Devices)
	rawOvJSON, err := json.Marshal(ov)
	chk(t, err == nil, err)
	chk(t, !strings.Contains(string(rawOvJSON), `"familyRole"`) && !strings.Contains(string(rawOvJSON), `"adlerLifestyle"`), "overview JSON lacks familyRole & adlerLifestyle", string(rawOvJSON))

	// 校验 8: AI payload 含 deep_persona，严格脱敏且无 family_role / big_five
	var captured string
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body strings.Builder
		buf := make([]byte, 4096)
		for {
			n, rErr := r.Body.Read(buf)
			if n > 0 {
				body.Write(buf[:n])
			}
			if rErr != nil {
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
	chk(t, !strings.Contains(captured, "family_role") && !strings.Contains(captured, "big_five") && !strings.Contains(captured, "大五人格"), "ai payload excludes family_role & big_five", captured)
}
