// 文件职责：提供结构化 FBI 风格设备行为侧写 AI 总结、确定性离线侧写专家引擎与按指纹短缓存。
package audit

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	profileAICacheTTL        = 10 * time.Minute
	maxProfileAICacheEntries = 128
)

// DeviceProfileSuggestion 描述面向侧写档案的可一键采纳治理建议。
type DeviceProfileSuggestion struct {
	ID      string `json:"id"`
	Action  string `json:"action"` // route_app | block_app | classify_domain | limit_device | inspect_shadow
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	Target  string `json:"target,omitempty"`
	AppName string `json:"appName,omitempty"`
	Tone    string `json:"tone,omitempty"` // accent | warn | ok | neutral
}

// DeviceProfileAISummary 描述单设备行为侧写研判结果（完全向后兼容原有 summary 字段）。
type DeviceProfileAISummary struct {
	OK          bool                      `json:"ok"`
	Source      string                    `json:"source"`
	Codename    string                    `json:"codename,omitempty"`
	Summary     string                    `json:"summary"`
	Highlights  []string                  `json:"highlights,omitempty"`
	Risks       []string                  `json:"risks,omitempty"`
	Suggestions []DeviceProfileSuggestion `json:"suggestions,omitempty"`
	Cached      bool                      `json:"cached,omitempty"`
	GeneratedAt string                    `json:"generatedAt"`
}

type profileAICacheEntry struct {
	summary   DeviceProfileAISummary
	expiresAt time.Time
}

var (
	profileAICacheMu sync.Mutex
	profileAICache   = make(map[string]profileAICacheEntry)
)

func formatMinutesBrief(mins int) string {
	if mins < 60 {
		return fmt.Sprintf("%d 分钟", mins)
	}
	if h, m := mins/60, mins%60; m == 0 {
		return fmt.Sprintf("%d 小时", h)
	} else {
		return fmt.Sprintf("%d 小时 %d 分钟", h, m)
	}
}

func buildProfileAIFingerprint(prof *DeviceProfileReport) string {
	if prof == nil {
		return "nil"
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%d|%d|%d|%d|%.1f|%s|%s|%s",
		profileDeviceKey(prof.DeviceIP, prof.DeviceMAC),
		prof.Range,
		prof.TotalForegroundMinutes,
		prof.TotalBackgroundMinutes,
		prof.UploadBytes,
		prof.DownloadBytes,
		prof.ProxySharePct,
		prof.Codename,
		prof.DeepPersona.Occupation.Label,
		prof.DeepPersona.AgeBracket.Label,
	)
	for i := 0; i < min(5, len(prof.TopApps)); i++ {
		a := prof.TopApps[i]
		_, _ = fmt.Fprintf(h, "|%s:%d:%d", a.AppName, a.ForegroundMinutes, a.UploadBytes+a.DownloadBytes)
	}
	for _, an := range prof.BaselineDrift.Anomalies {
		_, _ = fmt.Fprintf(h, "|%s:%s", an.ID, an.Metric)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func buildOfflineDeviceProfileInsights(prof *DeviceProfileReport) (summary string, highlights, risks []string, suggestions []DeviceProfileSuggestion) {
	if prof == nil || (prof.TotalForegroundMinutes == 0 && len(prof.TopApps) == 0 && prof.TotalBackgroundMinutes == 0) {
		return "当前统计周期内暂无足够的前景交互样本（仅有少量底层系统心跳或暂未产生主动上网行为）。", nil, nil, nil
	}
	windowLabel := map[DeviceProfileRange]string{
		ProfileRangeToday:     "今日",
		ProfileRangeYesterday: "昨日",
		ProfileRange24h:       "过去 24 小时",
		ProfileRange7d:        "过去 7 天",
		ProfileRange14d:       "过去 14 天",
		ProfileRange30d:       "过去 30 天",
		ProfileRange90d:       "过去 90 天",
	}[normalizeProfileRange(prof.Range)]
	roleLabel := cmp.Or(map[string]string{"desktop": "桌面主机", "mobile": "移动设备", "iot": "智能家居终端", "router": "下级路由器"}[prof.DeviceRole], "局域网终端")

	var parts []string
	if prof.IsNatSubRouter {
		parts = append(parts, fmt.Sprintf("该节点为下级路由 NAT 汇总出口，%s累计前台活跃 %s。", windowLabel, formatMinutesBrief(prof.TotalForegroundMinutes)))
	} else if prof.TotalForegroundMinutes > 0 {
		parts = append(parts, fmt.Sprintf("这台%s%s累计估算前台使用 %s。", roleLabel, windowLabel, formatMinutesBrief(prof.TotalForegroundMinutes)))
	} else {
		parts = append(parts, fmt.Sprintf("这台%s%s暂无主动交互，仅记录到 %s 后台静默保活。", roleLabel, windowLabel, formatMinutesBrief(prof.TotalBackgroundMinutes)))
	}

	if len(prof.TopApps) > 0 {
		names := make([]string, 0, min(3, len(prof.TopApps)))
		for _, a := range prof.TopApps[:min(3, len(prof.TopApps))] {
			names = append(names, fmt.Sprintf("%s（%s）", a.AppName, formatMinutesBrief(a.ForegroundMinutes)))
		}
		parts = append(parts, "高频停留应用为 "+strings.Join(names, "、")+"。")
		highlights = append(highlights, fmt.Sprintf("核心偏好：%s（主导使用时长）", strings.Join(names, "、")))
	}
	if prof.PeakHourLabel != "" {
		parts = append(parts, "活跃高峰集中在 "+prof.PeakHourLabel+"。")
	}
	if prof.Circadian.SleepStatus == "completed" && prof.Circadian.EstSleepHours > 0 {
		bedPrefix := ""
		if prof.Circadian.BedtimeNextDay {
			bedPrefix = "次日 "
		}
		highlights = append(highlights, fmt.Sprintf("作息睡眠：%s%s 睡 → %s 醒（约 %.1fh，规律度 %d/100）",
			bedPrefix, prof.Circadian.SleepTime, prof.Circadian.WakeTime, prof.Circadian.EstSleepHours, prof.Circadian.RegularityScore))
	} else if prof.Circadian.WakeTime != "" && prof.Circadian.SleepTime != "" {
		highlights = append(highlights, fmt.Sprintf("作息节律：%s 首次亮屏（%s）→ %s 末次活跃（规律度 %d/100）",
			prof.Circadian.WakeTime, cmp.Or(prof.Circadian.WakeApp, "未知"), prof.Circadian.SleepTime, prof.Circadian.RegularityScore))
	}
	if dp := prof.DeepPersona; dp.BehaviorDossier != "" && (dp.DataQuality == "medium" || dp.DataQuality == "high") {
		highlights = append(highlights, fmt.Sprintf("人格侧写：%s · %s · %s（%s）", dp.Gender.Label, dp.AgeBracket.Label, dp.Occupation.Label, dp.Personality.MBTITendency))
		if psy := dp.Psychodynamics; psy.CoreTemperament != "" {
			topStack := strings.Join(psy.Jungian.FunctionStack[:min(2, len(psy.Jungian.FunctionStack))], "→")
			highlights = append(highlights, fmt.Sprintf("荣格性格：%s（主导原型：%s · 功能轴：%s）",
				psy.CoreTemperament,
				strings.Split(psy.Jungian.PrimaryArchetype, " (")[0],
				topStack,
			))
		}
	}
	if len(prof.HabitTransitions) > 0 {
		ht := prof.HabitTransitions[0]
		highlights = append(highlights, fmt.Sprintf("高频习惯链：%s → %s（切换概率 %.0f%%）", ht.FromApp, ht.ToApp, ht.ProbabilityPct))
	}
	if prof.ProxySharePct >= 30 {
		parts = append(parts, fmt.Sprintf("出海代理分流占比约 %.0f%%。", prof.ProxySharePct))
	}

	for _, an := range prof.BaselineDrift.Anomalies {
		if an.Severity == "high" || an.Severity == "warn" {
			risks = append(risks, an.Title+"："+an.Detail)
		} else {
			highlights = append(highlights, an.Title)
		}
	}
	if prof.Shadow.HighRiskFlows > 0 || prof.Shadow.PCDNFlows > 0 {
		risks = append(risks, fmt.Sprintf("存在 %d 条高危连接与 %d 条 PCDN 特征流，建议核查暗流明细", prof.Shadow.HighRiskFlows, prof.Shadow.PCDNFlows))
		suggestions = append(suggestions, DeviceProfileSuggestion{
			ID:     "inspect_shadow",
			Action: "inspect_shadow",
			Title:  "核查暗流与高危连接",
			Detail: "当前设备存在高危/PCDN 风险流，建议打开「暗流与新现」页签逐条阻断",
			Tone:   "warn",
		})
	}
	if prof.Shadow.OffScreenUploadBytes >= 10*1024*1024 {
		risks = append(risks, fmt.Sprintf("息屏静默时段产生较多上行外发（%.1f MB）", float64(prof.Shadow.OffScreenUploadBytes)/(1024*1024)))
	}

	// 可一键采纳的治理建议
	for _, a := range prof.TopApps {
		if a.AppName == defaultUnclassifiedWebsiteApp && len(a.Targets) > 0 && (a.UploadBytes+a.DownloadBytes >= 64*1024 || a.ForegroundMinutes >= 1) {
			suggestions = append(suggestions, DeviceProfileSuggestion{
				ID:      "classify_unknown",
				Action:  "classify_domain",
				Title:   "归类高频未知域名 " + a.Targets[0].Target,
				Detail:  "消除「其他网站 / 服务」黑洞，让全屋画像与出口分流更精确",
				Target:  a.Targets[0].Target,
				AppName: a.AppName,
				Tone:    "accent",
			})
			break
		}
	}
	for _, a := range prof.TopApps {
		if a.AppName != defaultUnclassifiedWebsiteApp && a.ProxySharePct >= 50 && a.ForegroundMinutes >= 15 && len(a.CatalogSuffixes) > 0 {
			suggestions = append(suggestions, DeviceProfileSuggestion{
				ID:      "route_top_proxy_app",
				Action:  "route_app",
				Title:   fmt.Sprintf("为「%s」固定专属高速策略组", a.AppName),
				Detail:  fmt.Sprintf("该应用占出海流量且停留达 %s，固定策略组可减少切节点卡顿", formatMinutesBrief(a.ForegroundMinutes)),
				AppName: a.AppName,
				Tone:    "ok",
			})
			break
		}
	}
	if prof.Circadian.NightMinutes >= 15 && len(prof.TopApps) > 0 && prof.TopApps[0].AppName != defaultUnclassifiedWebsiteApp {
		suggestions = append(suggestions, DeviceProfileSuggestion{
			ID:      "night_guard_app",
			Action:  "block_app",
			Title:   fmt.Sprintf("核查或限制「%s」夜间访问", prof.TopApps[0].AppName),
			Detail:  fmt.Sprintf("凌晨 01:00–05:59 累计活跃 %d 分钟，可在「应用与治理」中按设备一键管控", prof.Circadian.NightMinutes),
			AppName: prof.TopApps[0].AppName,
			Tone:    "warn",
		})
	}
	summary = strings.Join(parts, "")
	return summary, highlights, risks, suggestions
}

func (a *Advisor) SummarizeDeviceProfile(ctx context.Context, prof *DeviceProfileReport, callerIP string) *DeviceProfileAISummary {
	return a.SummarizeDeviceProfileWithOptions(ctx, prof, callerIP, false)
}

func (a *Advisor) SummarizeDeviceProfileWithOptions(ctx context.Context, prof *DeviceProfileReport, callerIP string, force bool) *DeviceProfileAISummary {
	now := time.Now()
	nowStr := now.Format("15:04:05")
	if prof == nil {
		sum, _, _, _ := buildOfflineDeviceProfileInsights(nil)
		return &DeviceProfileAISummary{OK: true, Source: "builtin_profiler", Summary: sum, GeneratedAt: nowStr}
	}

	cacheKey := buildProfileAIFingerprint(prof)
	if a.IsRemoteLLMConfigured() {
		cacheKey += "|llm:" + strings.TrimSpace(a.cfg.Endpoint) + ":" + strings.TrimSpace(a.cfg.Model)
	} else {
		cacheKey += "|offline"
	}
	if !force {
		profileAICacheMu.Lock()
		if cached, ok := profileAICache[cacheKey]; ok && now.Before(cached.expiresAt) {
			cp := cached.summary
			cp.Cached = true
			profileAICacheMu.Unlock()
			return &cp
		}
		profileAICacheMu.Unlock()
	}

	offSummary, offHighlights, offRisks, suggestions := buildOfflineDeviceProfileInsights(prof)
	cats := make([]map[string]any, 0, min(5, len(prof.Categories)))
	for _, c := range prof.Categories[:min(5, len(prof.Categories))] {
		cats = append(cats, map[string]any{"label": c.Label, "minutes": c.Minutes, "share_pct": c.SharePct})
	}
	apps := make([]map[string]any, 0, min(6, len(prof.TopApps)))
	for _, app := range prof.TopApps[:min(6, len(prof.TopApps))] {
		apps = append(apps, map[string]any{"name": app.AppName, "category": app.CategoryLabel, "minutes": app.ForegroundMinutes, "sessions": app.Sessions, "longest_min": app.LongestSessionMin, "peak_period": app.PeakPeriod, "first_seen": app.IsFirstSeen})
	}
	tags := make([]string, 0, len(prof.PersonaTags))
	for _, t := range prof.PersonaTags {
		tags = append(tags, t.Label)
	}
	habits := make([]string, 0, min(3, len(prof.HabitTransitions)))
	for _, h := range prof.HabitTransitions[:min(3, len(prof.HabitTransitions))] {
		habits = append(habits, fmt.Sprintf("%s->%s(%.0f%%)", h.FromApp, h.ToApp, h.ProbabilityPct))
	}

	// 严禁包含任何 IP、MAC 或真实设备主机名
	payloadJSON, _ := json.Marshal(map[string]any{
		"device_role":       cmp.Or(prof.DeviceRole, "unknown"),
		"os_family":         prof.Fingerprint.OSFamily,
		"range":             string(prof.Range),
		"codename":          prof.Codename,
		"total_fg_minutes":  prof.TotalForegroundMinutes,
		"total_bg_minutes":  prof.TotalBackgroundMinutes,
		"proxy_share_pct":   prof.ProxySharePct,
		"is_nat_sub_router": prof.IsNatSubRouter,
		"peak_hour":         prof.PeakHourLabel,
		"wake_time":         prof.Circadian.WakeTime,
		"sleep_time":        prof.Circadian.SleepTime,
		"sleep_status":      prof.Circadian.SleepStatus,
		"est_sleep_hours":   prof.Circadian.EstSleepHours,
		"bedtime_next_day":  prof.Circadian.BedtimeNextDay,
		"avg_sleep_hours":   prof.Circadian.AvgSleepHours,
		"regularity_score":  prof.Circadian.RegularityScore,
		"night_minutes":     prof.Circadian.NightMinutes,
		"focus_score":       prof.Attention.FocusScore,
		"baseline_delta":    prof.BaselineDrift.DeltaPct,
		"new_apps":          prof.BaselineDrift.NewApps,
		"habit_loops":       habits,
		"categories":        cats,
		"top_apps":          apps,
		"persona_tags":      tags,
		"deep_persona": map[string]any{
			"data_quality":   prof.DeepPersona.DataQuality,
			"gender":         prof.DeepPersona.Gender.Label,
			"age_bracket":    prof.DeepPersona.AgeBracket.Label,
			"estimated_age":  prof.DeepPersona.AgeBracket.EstimatedAge,
			"occupation":     prof.DeepPersona.Occupation.Label,
			"mbti_tendency":  prof.DeepPersona.Personality.MBTITendency,
			"tier":           prof.DeepPersona.Socioeconomic.Tier,
			"tech_savviness": prof.DeepPersona.Socioeconomic.TechSavviness,
			"interests":      prof.DeepPersona.Interests,
			"psychodynamics": map[string]any{
				"core_temperament": prof.DeepPersona.Psychodynamics.CoreTemperament,
				"jung_dominant":    prof.DeepPersona.Psychodynamics.Jungian.DominantFunction,
				"jung_auxiliary":   prof.DeepPersona.Psychodynamics.Jungian.AuxiliaryFunction,
				"jung_stack":       prof.DeepPersona.Psychodynamics.Jungian.FunctionStack,
				"jung_archetype":   prof.DeepPersona.Psychodynamics.Jungian.PrimaryArchetype,
			},
		},
	})

	sysPrompt := `你是一名行为侧写与家庭智能网关分析专家。请根据以下【已彻底脱敏、无任何 IP/MAC/真实主机名】的终端行为摘要与多维侧写指标（含人口学特征、职业倾向、跨零点作息睡眠、荣格分析心理学 MBTI 与八维认知功能及兴趣图谱），交叉印证后输出一段严谨、克制、信息密度极高的中文 JSON 侧写结论（严格只返回 JSON 对象，不要输出 Markdown 代码块）：
{"summary":"2句客观行为侧写总览(不超过120字，融合生物钟、荣格认知特征与职业偏好研判)","highlights":["关键行为发现1","关键行为发现2"],"risks":["异常偏移或风险提示(无异常可返回空数组)"]}`

	var result *DeviceProfileAISummary
	a.callFirstReachableEndpoint(ctx, callerIP, 25*time.Second, func(llmCtx context.Context, ep string) bool {
		if content, usedModel, err := a.callWithModelFallback(llmCtx, ep, sysPrompt, string(payloadJSON)); err == nil && strings.TrimSpace(content) != "" {
			raw := strings.TrimSpace(content)
			if s, e := strings.IndexByte(raw, '{'), strings.LastIndexByte(raw, '}'); s >= 0 && e > s {
				var parsed struct {
					Summary    string   `json:"summary"`
					Highlights []string `json:"highlights"`
					Risks      []string `json:"risks"`
				}
				if json.Unmarshal([]byte(raw[s:e+1]), &parsed) == nil && strings.TrimSpace(parsed.Summary) != "" {
					hl := parsed.Highlights
					if len(hl) == 0 {
						hl = offHighlights
					}
					rk := parsed.Risks
					if len(rk) == 0 {
						rk = offRisks
					}
					result = &DeviceProfileAISummary{
						OK:          true,
						Source:      "Magpie · " + shortModelLabel(usedModel),
						Codename:    prof.Codename,
						Summary:     strings.TrimSpace(parsed.Summary),
						Highlights:  hl,
						Risks:       rk,
						Suggestions: suggestions,
						GeneratedAt: nowStr,
					}
					return true
				}
			}
			result = &DeviceProfileAISummary{
				OK:          true,
				Source:      "Magpie · " + shortModelLabel(usedModel),
				Codename:    prof.Codename,
				Summary:     raw,
				Highlights:  offHighlights,
				Risks:       offRisks,
				Suggestions: suggestions,
				GeneratedAt: nowStr,
			}
			return true
		}
		return false
	})

	if result == nil {
		result = &DeviceProfileAISummary{
			OK:          true,
			Source:      "builtin_profiler",
			Codename:    prof.Codename,
			Summary:     offSummary,
			Highlights:  offHighlights,
			Risks:       offRisks,
			Suggestions: suggestions,
			GeneratedAt: nowStr,
		}
	}

	profileAICacheMu.Lock()
	if len(profileAICache) >= maxProfileAICacheEntries {
		for k, v := range profileAICache {
			if !now.Before(v.expiresAt) {
				delete(profileAICache, k)
			}
		}
		if len(profileAICache) >= maxProfileAICacheEntries {
			clear(profileAICache)
		}
	}
	profileAICache[cacheKey] = profileAICacheEntry{summary: *result, expiresAt: now.Add(profileAICacheTTL)}
	profileAICacheMu.Unlock()

	return result
}
