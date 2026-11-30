package netdiag

import (
	"fmt"
	"singctl/internal/config"
	"time"
)

func GenerateAdvice(localISP *ISPInfo, ping *PingResult, trace *TraceResult, isPeakHour bool) *AdviceResult {
	adv := &AdviceResult{QualityLevel: ping.QualityLevel, CanAutoApply: true}
	if ping.LossRate < 2.0 && ping.Jitter < 25*time.Millisecond {
		adv.RecommendedProtocol = ProtocolVLESSReality
		adv.ProtocolReason = "链路极度通畅且几乎 0 丢包。VLESS-Reality (TCP) 相比 UDP 更省电、发热小、延迟抖动更低，且 100% 免疫任何运营商 UDP QoS 降速风险。"
	} else {
		adv.RecommendedProtocol = ProtocolHysteria2
		if ping.LossRate >= 15.0 {
			adv.ProtocolReason = fmt.Sprintf("线路实测综合丢包率高达 %.1f%%（中重度拥堵），TCP 协议会因丢包频繁触发拥塞退避而严重降速或断流；必须使用 Hysteria 2 凭借 Brutal 拥塞控制暴力抗丢包保活。", ping.LossRate)
		} else {
			adv.ProtocolReason = fmt.Sprintf("检测到丢包 (%.1f%%) 或延迟抖动波动 (%v)；Hysteria 2 能更好抹平网络波动带来的卡顿感。", ping.LossRate, ping.Jitter.Round(time.Millisecond))
		}
		if ping.UDP != nil {
			if ping.UDP.Received == 0 && ((ping.TCP != nil && len(ping.TCP.RTTs) > 0) || (ping.ICMP != nil && ping.ICMP.Received > 0)) {
				adv.ProtocolReason += fmt.Sprintf(" ⚠️ 注意：实测 UDP %d 端口未响应 QUIC 握手，若启用 Hysteria 2 请确认服务端已放行 UDP 端口且未被运营商完全阻断 UDP。", ping.Port)
			} else if ping.UDP.Received > 0 && ping.TCP != nil && !ping.TCP.LocalProxied && ping.UDP.LossRate >= ping.TCP.LossRate+20.0 {
				adv.ProtocolReason += fmt.Sprintf(" (检测到 UDP 1200B 大包丢包率 %.1f%% 显著高于 TCP 小包，存在国际出口队列尾丢弃或运营商 UDP QoS 限流，务必限制 hy2 带宽参数以防链路被打死)", ping.UDP.LossRate)
			} else if ping.UDP.Received > 0 && ping.UDP.LossRate >= 15.0 {
				adv.ProtocolReason += fmt.Sprintf(" (实测 UDP/QUIC 1200B 真实载荷丢包率达 %.1f%%，建议采用保守 hy2 带宽设置以防触发运营商 UDP QoS)", ping.UDP.LossRate)
			}
		}
	}
	switch {
	case ping.LossRate <= 1.0 && ping.Jitter < 50*time.Millisecond:
		adv.SuggestedHy2Down, adv.SuggestedHy2Up = 200, 30
	case ping.LossRate <= 10.0 && ping.Jitter < 150*time.Millisecond:
		adv.SuggestedHy2Down, adv.SuggestedHy2Up = 120, 20
	default:
		adv.SuggestedHy2Down, adv.SuggestedHy2Up = 80, 15
	}
	localType := ISPTelecom
	if localISP != nil {
		localType = localISP.Type
	}
	routeType := "UNKNOWN"
	if trace != nil {
		routeType = trace.RouteType
	}
	adv.CarrierMatchScore, adv.CarrierAdvice = evaluateCarrierMatch(localType, routeType, isPeakHour)
	return adv
}

type carrierScoreMsg struct {
	score int
	msg   string
}

var carrierMatchTable = map[ISPType]map[string]carrierScoreMsg{
	ISPTelecom: {
		"CN2_GIA": {98, "💯 完美契合！电信晚高峰 163 骨干极易拥堵，该 VPS 全程走 CN2 GIA 精品出口，晚高峰稳定秒开 4K，是电信宽带的最佳搭档机型。%s"},
		"CN2_GT":  {75, "⚠️ 半程优化。该线路国内省级节点仍走 163 骨干，国际出海口切入 CN2。晚高峰省级节点排队时可能会有轻度抖动，建议备好 Hysteria 2 兜底。%s"},
		"163":     {45, "❌ 严重警告！该节点走传统 163 骨干，电信晚高峰国际出口拥堵严重（丢包常达 20%%~40%%）。TCP 协议（VLESS）极易断流，务必强制启用 Hysteria 2 抗丢包，或考虑升级更换为 CN2 GIA / 联通 9929 线路。%s"},
		"CU9929":  {92, "✨ 联通 9929 反向优化！联通精品网出口对电信互联非常友好，晚高峰表现极其稳定，媲美 CN2 GIA。%s"},
		"CMIN2":   {90, "✨ 移动 CMIN2 高端网！三网互联表现优异，晚高峰丢包极低，对电信网络有极好的兼容性。%s"},
		"":        {60, "走普通国际互联链路。电信直连普通海外机房受出海口总带宽限制，晚高峰波动较大，强烈建议配置 Hysteria 2 使用。%s"},
	},
	ISPUnicom: {"CU9929": {99, "💯 极品专线！联通 A 网 (9929/10099) 属于政企精品网品质，晚高峰极度平稳，延迟与丢包表现登峰造极。%s"}, "CU4837": {92, "🎉 性价比之王！联通 169 (4837) 骨干网容量充沛，美西/欧洲直连速度极快且价格亲民，日常及晚高峰使用均非常舒心。%s"}, "CN2_GIA": {88, "优质线路。电信 CN2 GIA 对联通直连同样稳定，唯独性价比不如纯 4837/9929 机型。%s"}, "": {70, "联通国际出口带宽相对充裕，即使普通直连线路晚高峰表现也优于电信，若有波动建议开启 Hysteria 2。%s"}},
	ISPMobile: {
		"CMIN2":   {99, "💯 移动官方王牌！CMIN2 是中国移动对标 CN2 GIA 的高端精品网，晚高峰 0 丢包极速体验。%s"},
		"CMI":     {88, "🚀 亚太特优！移动 CMI 国际出口连接香港、新加坡、日本机房延迟极低（通常 30~50ms）；若是美西机房，晚高峰建议注意丢包并配合 Hy2。%s"},
		"CN2_GIA": {85, "高端优化机房。移动借道优质出口，晚高峰稳定性有坚实保障。%s"},
		"CU9929":  {85, "高端优化机房。移动借道优质出口，晚高峰稳定性有坚实保障。%s"},
		"":        {55, "普通国际线路。移动走欧美普通 Cogent/HE 互联晚高峰丢包波动大，建议首选亚太 CMI 节点或开启 Hysteria 2。%s"},
	},
}

func evaluateCarrierMatch(local ISPType, routeType string, isPeakHour bool) (int, string) {
	peakTag := ""
	if isPeakHour {
		peakTag = " [当前正值晚高峰 20:00-24:00 黄金观察期]"
	}
	if byRoute, ok := carrierMatchTable[local]; ok {
		entry, found := byRoute[routeType]
		if !found {
			entry = byRoute[""]
		}
		return entry.score, fmt.Sprintf(entry.msg, peakTag)
	}
	return 80, fmt.Sprintf("本地网络为教育网/广电/海外或混合接入。建议以实测丢包为准，若丢包较高优先选用 Hysteria 2。%s", peakTag)
}
func ApplyHy2Config(configPath string, up, down int) error {
	return config.UpdateHy2Bandwidth(configPath, up, down)
}
