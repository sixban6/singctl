// 文件职责：覆盖单一国际主流流派——荣格分析心理学（MBTI 与八维认知功能、原型与面具/阴影、一句话速览摘要）及边界条件，并验证精神分析与阿德勒已彻底移除。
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

func TestProfilePsychodynamics_JungianSingleSchoolAndBoundaries(t *testing.T) {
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

	// 1) 01:10–02:15 深夜娱乐（抖音 + Steam）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 1*60+10, 35, "192.168.1.72", "www.douyin.com", false, 14*1024, 380*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 1*60+46, 28, "192.168.1.72", "store.steampowered.com", true, 18*1024, 320*1024)

	// 2) 08:30–10:15 居家生活与社交守护者（微信 + 淘宝 + 小红书 + 阿里健康）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 8*60+30, 35, "192.168.1.73", "wx.qq.com", false, 16*1024, 120*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+6, 30, "192.168.1.73", "h5.m.taobao.com", false, 14*1024, 180*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 9*60+37, 25, "192.168.1.73", "www.xiaohongshu.com", false, 12*1024, 210*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60+3, 18, "192.168.1.73", "www.alihealth.cn", false, 6*1024, 70*1024)

	// 3) 10:30–12:55 深度研发/AI 架构师（GitHub + Claude + Cursor + Docker）
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 10*60+30, 45, "192.168.1.71", "api.github.com", true, 36*1024, 160*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+16, 40, "192.168.1.71", "claude.ai", true, 24*1024, 110*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 11*60+57, 35, "192.168.1.71", "api2.cursor.sh", true, 22*1024, 96*1024)
	emitProfileMinutes(t, setNow, setConns, c, dayBase, 12*60+33, 22, "192.168.1.71", "hub.docker.com", true, 16*1024, 190*1024)

	// 4) 13:00–14:40 日间办公（飞书 + Notion）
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

	// 校验 1: 研发/AI 架构师荣格分析与一句话速览
	pDev := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.71", audit.ProfileRangeToday)
	psyDev := pDev.DeepPersona.Psychodynamics
	chk(t, psyDev.CoreTemperament != "", "dev core temperament", psyDev)
	chk(t, psyDev.SynthesisSummary != "" && strings.Count(psyDev.SynthesisSummary, "。") == 1, "synthesisSummary must be ONE crisp sentence", psyDev.SynthesisSummary)
	chk(t, !strings.Contains(psyDev.SynthesisSummary, "精神分析") && !strings.Contains(psyDev.SynthesisSummary, "阿德勒") && !strings.Contains(psyDev.SynthesisSummary, "三流派") && !strings.Contains(psyDev.SynthesisSummary, "三大"), "no Freud/Adler/triad mentions", psyDev.SynthesisSummary)
	chk(t, len(psyDev.Jungian.FunctionStack) == 4 && len(psyDev.Jungian.FunctionScores) == 8, "dev jungian stack/scores", psyDev.Jungian)
	chk(t, strings.HasPrefix(psyDev.Jungian.DominantFunction, "Ti") || strings.HasPrefix(psyDev.Jungian.DominantFunction, "Ni") || strings.HasPrefix(psyDev.Jungian.DominantFunction, "Te"), "dev jungian dominant", psyDev.Jungian)
	chk(t, strings.Contains(psyDev.Jungian.PrimaryArchetype, "创造者") || strings.Contains(psyDev.Jungian.PrimaryArchetype, "智者") || strings.Contains(psyDev.Jungian.PrimaryArchetype, "魔术师"), "dev jungian archetype", psyDev.Jungian)
	// 验证 care_open_psyche 文案已更新为荣格剖析而非三流派
	for _, cs := range pDev.DeepPersona.CareSuggestions {
		if cs.ID == "care_open_psyche" {
			chk(t, strings.Contains(cs.Title, "荣格") && !strings.Contains(cs.Title, "三流派") && !strings.Contains(cs.Detail, "精神分析") && !strings.Contains(cs.Detail, "阿德勒"), "care_open_psyche text", cs)
		}
	}
	// 验证 JSON 中无 psychoanalysis / adlerian
	rawDev, err := json.Marshal(pDev)
	chk(t, err == nil, err)
	chk(t, !strings.Contains(string(rawDev), `"psychoanalysis"`) && !strings.Contains(string(rawDev), `"adlerian"`), "no freud/adler in JSON", string(rawDev))

	// 校验 2: 日间办公 + 凌晨短视频/游戏（荣格面具/阴影昼夜反差）
	pNight := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.72", audit.ProfileRangeToday)
	psyNight := pNight.DeepPersona.Psychodynamics
	chk(t, psyNight.Jungian.PersonaMask != "" && psyNight.Jungian.ShadowAspect != "" && (strings.Contains(psyNight.Jungian.ShadowAspect, "夜") || strings.Contains(psyNight.Jungian.ShadowAspect, "补偿") || strings.Contains(psyNight.Jungian.ShadowAspect, "释放")), "night contrast jungian shadow", psyNight.Jungian)
	chk(t, strings.Count(psyNight.SynthesisSummary, "。") == 1, "night synthesis 1 sentence", psyNight.SynthesisSummary)

	// 校验 3: 居家生活与社交守护者
	pCare := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.73", audit.ProfileRangeToday)
	psyCare := pCare.DeepPersona.Psychodynamics
	chk(t, strings.Contains(psyCare.Jungian.PrimaryArchetype, "守护者") || strings.Contains(psyCare.Jungian.PrimaryArchetype, "生活") || strings.Contains(psyCare.Jungian.PrimaryArchetype, "归属"), "caregiver jungian archetype", psyCare.Jungian)

	// 校验 4: 非自然人 IoT 边界
	pIoT := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.74", audit.ProfileRangeToday)
	psyIoT := pIoT.DeepPersona.Psychodynamics
	chk(t, pIoT.DeepPersona.DataQuality == "non_human" && (strings.Contains(psyIoT.CoreTemperament, "自动化") || strings.Contains(psyIoT.CoreTemperament, "非自然人")), "iot core temperament", psyIoT)
	chk(t, !strings.Contains(psyIoT.SynthesisSummary, "精神分析") && !strings.Contains(psyIoT.SynthesisSummary, "阿德勒"), "iot summary no freud/adler", psyIoT.SynthesisSummary)

	// 校验 5: NAT 下级路由与极少样本置信度封顶
	pRouter := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.75", audit.ProfileRangeToday)
	chk(t, pRouter.DeepPersona.Psychodynamics.Jungian.Confidence <= 45, "nat router confidence cap", pRouter.DeepPersona.Psychodynamics)

	pGuest := c.BuildDeviceProfile(t.Context(), &config.Config{}, "192.168.1.76", audit.ProfileRangeToday)
	chk(t, pGuest.DeepPersona.Psychodynamics.Jungian.Confidence <= 30, "low sample confidence cap", pGuest.DeepPersona.Psychodynamics)

	// 校验 6: 全屋总览透传荣格原型 + 并发安全 + AI 脱敏且不含 Freud/Adler
	ov := c.BuildHouseProfileOverview(t.Context(), &config.Config{}, audit.ProfileRangeToday)
	chk(t, slices.ContainsFunc(ov.Devices, func(d audit.HouseDeviceProfileCard) bool {
		return d.DeviceIP == "192.168.1.71" && d.JungArchetype != "" && d.CoreTemperament != ""
	}), "house overview jungian fields", ov.Devices)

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
			"choices": []map[string]any{{"message": map[string]any{"content": `{"summary":"侧写完成","highlights":["荣格认知特征显著"],"risks":[]}`}}},
		})
	}))
	defer llmSrv.Close()
	adv := audit.NewAdvisor(config.AuditAIConfig{Enabled: true, Endpoint: llmSrv.URL + "/v1/chat/completions", Model: "test-model"})
	_ = adv.SummarizeDeviceProfileWithOptions(t.Context(), pDev, "", true)
	chk(t, strings.Contains(captured, "jung_dominant") && !strings.Contains(captured, "psychoanalysis") && !strings.Contains(captured, "adler_") && !strings.Contains(captured, "精神分析") && !strings.Contains(captured, "阿德勒"), "ai psychodynamics jungian only", captured)
	chk(t, !strings.Contains(captured, "192.168.1.71") && !strings.Contains(captured, "MacBook-Architect") && !strings.Contains(captured, "00:03:93:21:22:31"), "ai psychodynamics anonymized", captured)

	// 离线摘要也不含三流派/精神分析/阿德勒
	offAdv := audit.NewAdvisor(config.AuditAIConfig{})
	offSum := offAdv.SummarizeDeviceProfileWithOptions(t.Context(), pDev, "", true)
	joinedOff := offSum.Summary + " " + strings.Join(offSum.Highlights, " ")
	chk(t, !strings.Contains(joinedOff, "三流派") && !strings.Contains(joinedOff, "精神分析") && !strings.Contains(joinedOff, "阿德勒"), "offline summary jungian only", joinedOff)
}
