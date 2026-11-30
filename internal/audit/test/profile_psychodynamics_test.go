// 文件职责：覆盖精神分析（弗洛伊德与客体关系）、荣格分析心理学（八维认知功能与原型阴影）及阿德勒个体心理学（目的论、生活风格与三大人生课题）三维性格侧写与边界条件。
package audit_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func TestProfilePsychodynamics_ThreeSchoolsAndBoundaries(t *testing.T) {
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
		"1890000000 00:03:93:21:22:31 192.168.1.71 MacBook-Architect *\n"+
			"1890000000 00:03:93:21:22:32 192.168.1.72 iPhone-NightOwl *\n"+
			"1890000000 28:6c:07:21:22:33 192.168.1.73 Home-Caregiver *\n"+
			"1890000000 28:6c:07:21:22:34 192.168.1.74 Mi-SensorHub *\n"+
			"1890000000 aa:bb:cc:21:22:35 192.168.1.75 Sub-Router *\n"+
			"1890000000 aa:bb:cc:21:22:36 192.168.1.76 Guest-LowSample *\n",
	))
	c.SetLeaseFilesForTest([]string{leasePath}, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))

	// 1) 01:10–02:15 夜间冲动释放（报复性熬夜对象：深夜抖音 + Steam）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 1*60+10, 35, "192.168.1.72", "www.douyin.com", false, 14*1024, 380*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 1*60+46, 28, "192.168.1.72", "store.steampowered.com", true, 18*1024, 320*1024)

	// 2) 08:30–10:15 家庭温情守护者（微信 + 淘宝 + 小红书 + 阿里健康）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 8*60+30, 35, "192.168.1.73", "wx.qq.com", false, 16*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+6, 30, "192.168.1.73", "h5.m.taobao.com", false, 14*1024, 180*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+37, 25, "192.168.1.73", "www.xiaohongshu.com", false, 12*1024, 210*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60+3, 18, "192.168.1.73", "www.alihealth.cn", false, 6*1024, 70*1024)

	// 3) 10:30–12:55 深度研发/AI 架构师（GitHub + Claude + Cursor + Docker，高专注、高出海）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60+30, 45, "192.168.1.71", "api.github.com", true, 36*1024, 160*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+16, 40, "192.168.1.71", "claude.ai", true, 24*1024, 110*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+57, 35, "192.168.1.71", "api2.cursor.sh", true, 22*1024, 96*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 12*60+33, 22, "192.168.1.71", "hub.docker.com", true, 16*1024, 190*1024)

	// 4) 13:00–14:40 日间办公（与凌晨抖音/Steam形成典型“日间自我自律 · 夜间本我代偿”昼夜反差）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 13*60, 45, "192.168.1.72", "www.feishu.cn", false, 20*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 13*60+46, 35, "192.168.1.72", "www.notion.so", true, 18*1024, 100*1024)

	// 5) 15:00 非自然人 IoT 节点
	tsIoT := dayBase.Add(15 * time.Hour)
	setNow(tsIoT)
	setConns([]mockConn{sMC("psy-iot-1", "192.168.1.74", "203.0.113.80", "api.io.mi.com", 1024, 2048, tsIoT)})
	chk(t, c.SampleActiveConnections(t.Context()), "sample iot")

	// 6) 15:30 下级路由 NAT 汇聚
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 15*60+30, 20, "192.168.1.75", "www.bilibili.com", false, 16*1024, 220*1024)

	// 7) 16:00 极少样本访客终端
	tsGuest := dayBase.Add(16 * time.Hour)
	setNow(tsGuest)
	setConns([]mockConn{sMC("psy-guest-1", "192.168.1.76", "203.0.113.90", "www.baidu.com", 512, 1024, tsGuest)})
	chk(t, c.SampleActiveConnections(t.Context()), "sample guest")

	setNow(dayBase.Add(21 * time.Hour))

	// 校验 1: 研发/AI 架构师三大流派完整结构与准确归类
	pDev := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.71", audit.ProfileRangeToday)
	psyDev := pDev.DeepPersona.Psychodynamics
	chk(t, psyDev.CoreTemperament != "" && strings.Contains(psyDev.SynthesisSummary, "非临床"), "dev synthesis", psyDev)
	chk(t, psyDev.Psychoanalysis.EgoStrength >= 65 && (strings.Contains(psyDev.Psychoanalysis.DefenseMechanism, "升华") || strings.Contains(psyDev.Psychoanalysis.DefenseMechanism, "理智化")), "dev psychoanalysis", psyDev.Psychoanalysis)
	chk(t, len(psyDev.Jungian.FunctionStack) == 4 && len(psyDev.Jungian.FunctionScores) == 8, "dev jungian stack/scores", psyDev.Jungian)
	chk(t, strings.HasPrefix(psyDev.Jungian.DominantFunction, "Ti") || strings.HasPrefix(psyDev.Jungian.DominantFunction, "Ni") || strings.HasPrefix(psyDev.Jungian.DominantFunction, "Te"), "dev jungian dominant", psyDev.Jungian)
	chk(t, strings.Contains(psyDev.Jungian.PrimaryArchetype, "创造者") || strings.Contains(psyDev.Jungian.PrimaryArchetype, "智者") || strings.Contains(psyDev.Jungian.PrimaryArchetype, "魔术师"), "dev jungian archetype", psyDev.Jungian)
	chk(t, psyDev.Adlerian.MasteryStriving >= 65 && psyDev.Adlerian.LifeTasks.WorkTaskPct >= 45, "dev adlerian mastery", psyDev.Adlerian)
	chk(t, psyDev.Adlerian.LifeTasks.WorkTaskPct+psyDev.Adlerian.LifeTasks.SocialTaskPct+psyDev.Adlerian.LifeTasks.LifeTaskPct == 100, "dev adlerian life tasks sum 100", psyDev.Adlerian.LifeTasks)

	// 校验 2: 日间办公 + 凌晨短视频/游戏（昼夜反差：本我代偿 + 荣格面具/阴影反差）
	pNight := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.72", audit.ProfileRangeToday)
	psyNight := pNight.DeepPersona.Psychodynamics
	chk(t, psyNight.Psychoanalysis.IdDrive >= 55 && (strings.Contains(psyNight.Psychoanalysis.StructuralType, "拉锯") || strings.Contains(psyNight.Psychoanalysis.DefenseMechanism, "代偿")), "night contrast psychoanalysis", psyNight.Psychoanalysis)
	chk(t, psyNight.Jungian.PersonaMask != "" && psyNight.Jungian.ShadowAspect != "" && (strings.Contains(psyNight.Jungian.ShadowAspect, "夜") || strings.Contains(psyNight.Jungian.ShadowAspect, "补偿") || strings.Contains(psyNight.Jungian.ShadowAspect, "释放")), "night contrast jungian shadow", psyNight.Jungian)
	chk(t, psyNight.Adlerian.LifeTasks.WorkTaskPct+psyNight.Adlerian.LifeTasks.SocialTaskPct+psyNight.Adlerian.LifeTasks.LifeTaskPct == 100, "night adlerian sum 100", psyNight.Adlerian.LifeTasks)

	// 校验 3: 温情家庭/社交守护者
	pCare := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.73", audit.ProfileRangeToday)
	psyCare := pCare.DeepPersona.Psychodynamics
	chk(t, psyCare.Adlerian.SocialInterest >= 55 && psyCare.Adlerian.LifestyleType != "", "caregiver adlerian social interest", psyCare.Adlerian)
	chk(t, strings.Contains(psyCare.Jungian.PrimaryArchetype, "守护者") || strings.Contains(psyCare.Jungian.PrimaryArchetype, "生活") || strings.Contains(psyCare.Jungian.PrimaryArchetype, "归属"), "caregiver jungian archetype", psyCare.Jungian)

	// 校验 4: 非自然人 IoT 边界（严禁臆造人类神经症或人格）
	pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.74", audit.ProfileRangeToday)
	psyIoT := pIoT.DeepPersona.Psychodynamics
	chk(t, pIoT.DeepPersona.DataQuality == "non_human" && (strings.Contains(psyIoT.CoreTemperament, "自动化") || strings.Contains(psyIoT.CoreTemperament, "非自然人")), "iot core temperament", psyIoT)
	chk(t, psyIoT.Psychoanalysis.DefenseLevel == "硬件静默态", "iot defense level", psyIoT.Psychoanalysis)

	// 校验 5: NAT 下级路由与极少样本置信度封顶
	pRouter := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.75", audit.ProfileRangeToday)
	chk(t, pRouter.DeepPersona.Psychodynamics.Psychoanalysis.Confidence <= 45 && pRouter.DeepPersona.Psychodynamics.Jungian.Confidence <= 45 && pRouter.DeepPersona.Psychodynamics.Adlerian.Confidence <= 45, "nat router confidence cap", pRouter.DeepPersona.Psychodynamics)

	pGuest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.76", audit.ProfileRangeToday)
	chk(t, pGuest.DeepPersona.Psychodynamics.Psychoanalysis.Confidence <= 30 && pGuest.DeepPersona.Psychodynamics.Jungian.Confidence <= 30 && pGuest.DeepPersona.Psychodynamics.Adlerian.Confidence <= 30, "low sample confidence cap", pGuest.DeepPersona.Psychodynamics)
	chk(t, pGuest.DeepPersona.Psychodynamics.Adlerian.LifeTasks.WorkTaskPct+pGuest.DeepPersona.Psychodynamics.Adlerian.LifeTasks.SocialTaskPct+pGuest.DeepPersona.Psychodynamics.Adlerian.LifeTasks.LifeTaskPct == 100, "low sample tasks sum 100", pGuest.DeepPersona.Psychodynamics.Adlerian.LifeTasks)

	// 校验 6: 全屋总览透传荣格原型/阿德勒生活风格 + 并发安全 + AI 脱敏透传
	ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	chk(t, slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return d.DeviceIP == "192.168.1.71" && d.JungArchetype != "" && d.AdlerLifestyle != "" && d.CoreTemperament != ""
	}), "house overview psychodynamics fields", ov.Devices)

	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			p := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.71", audit.ProfileRangeToday)
			if len(p.DeepPersona.Psychodynamics.Jungian.FunctionScores) != 8 {
				t.Errorf("concurrent FunctionScores len=%d", len(p.DeepPersona.Psychodynamics.Jungian.FunctionScores))
			}
		})
	}
	wg.Wait()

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
			"choices": []map[string]any{{"message": map[string]any{"content": `{"summary":"侧写完成","highlights":["三维人格印证"],"risks":[]}`}}},
		})
	}))
	defer llmSrv.Close()
	adv := audit.NewAdvisor(config.AuditAIConfig{Enabled: true, Endpoint: llmSrv.URL + "/v1/chat/completions", Model: "test-model"})
	_ = adv.SummarizeDeviceProfileWithOptions(t.Context(), pDev, "", true)
	chk(t, strings.Contains(captured, "psychodynamics") && !strings.Contains(captured, "192.168.1.71") && !strings.Contains(captured, "MacBook-Architect") && !strings.Contains(captured, "00:03:93:21:22:31"), "ai psychodynamics anonymized", captured)
}
