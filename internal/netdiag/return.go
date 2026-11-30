//go:build !lite

// 文件职责：提供 VPS 服务端三网回程路由探测与运营商适配评估（标准完整版专属）。
package netdiag

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

var DefaultReturnTargets = []ReturnTarget{
	{Carrier: ISPTelecom, Name: "上海电信 (163 骨干)", TargetIP: "202.96.209.133", City: "上海", Expected: "AS4134 (163)"},
	{Carrier: ISPTelecom, Name: "上海电信 (CN2 节点)", TargetIP: "59.43.247.1", City: "上海", Expected: "AS4809 (CN2)"},
	{Carrier: ISPUnicom, Name: "北京联通 (4837 骨干)", TargetIP: "219.158.113.1", City: "北京", Expected: "AS4837 (CU169)"},
	{Carrier: ISPUnicom, Name: "北京联通 (9929 精品)", TargetIP: "218.105.10.1", City: "北京", Expected: "AS9929 (A网)"},
	{Carrier: ISPMobile, Name: "广州移动 (CMI 出口)", TargetIP: "221.183.55.1", City: "广州", Expected: "AS9808 (CMI)"},
	{Carrier: ISPMobile, Name: "广州移动 (CMIN2 精品)", TargetIP: "223.120.22.1", City: "广州", Expected: "AS58807 (CMIN2)"},
}

func RunReturnRoute(ctx context.Context, count int) (*ReturnSummary, error) {
	if count <= 0 {
		count = 5
	}
	summary := &ReturnSummary{ScanTime: time.Now()}
	if isp, err := GetPublicISP(ctx); err == nil && isp != nil {
		summary.ServerIP = isp.IP
	}
	results := make([]ReturnHopResult, len(DefaultReturnTargets))
	var wg sync.WaitGroup
	for i, target := range DefaultReturnTargets {
		wg.Go(func() {
			hopRes := ReturnHopResult{Carrier: target.Carrier, Name: target.Name, TargetIP: target.TargetIP, City: target.City}
			if pingRes, err := RunPing(ctx, PingOptions{Host: target.TargetIP, Port: 80, Count: count, Timeout: 1200 * time.Millisecond, ForceICMP: true}); err == nil && pingRes != nil {
				hopRes.AvgRTT, hopRes.LossRate = pingRes.AvgRTT, pingRes.LossRate
			}
			if traceRes, err := RunTrace(ctx, TraceOptions{Target: target.TargetIP, MaxHops: 15, Timeout: 800 * time.Millisecond}); err == nil && traceRes != nil {
				hopRes.RouteName, hopRes.RouteType = traceRes.Identified, traceRes.RouteType
				for _, h := range traceRes.Hops {
					if h.Tag != "" {
						hopRes.KeyHops = append(hopRes.KeyHops, fmt.Sprintf("%s (%s)", h.IP, h.Tag))
					}
				}
			} else {
				hopRes.RouteName, hopRes.RouteType = "普通公网回程", "UNKNOWN"
			}
			results[i] = hopRes
		})
	}
	wg.Wait()
	summary.Results = results
	summary.BestForISP = EvaluateBestISPs(results)
	summary.Summary = BuildReturnSummaryText(results, summary.BestForISP)
	return summary, nil
}
func EvaluateBestISPs(results []ReturnHopResult) []ISPType {
	scores := map[ISPType]int{}
	for _, r := range results {
		switch r.Carrier {
		case ISPTelecom:
			if strings.Contains(r.RouteName, "CN2") || (r.LossRate < 5.0 && r.AvgRTT < 180*time.Millisecond) {
				scores[ISPTelecom] += 2
			} else if r.LossRate < 10.0 {
				scores[ISPTelecom]++
			}
		case ISPUnicom:
			if strings.Contains(r.RouteName, "9929") || strings.Contains(r.RouteName, "4837") || r.LossRate < 5.0 {
				scores[ISPUnicom] += 2
			}
		case ISPMobile:
			if strings.Contains(r.RouteName, "CMIN2") || strings.Contains(r.RouteName, "CMI") || r.LossRate < 5.0 {
				scores[ISPMobile] += 2
			}
		}
	}
	var best []ISPType
	for _, isp := range []ISPType{ISPTelecom, ISPUnicom, ISPMobile} {
		if scores[isp] >= 2 {
			best = append(best, isp)
		}
	}
	return best
}
func BuildReturnSummaryText(_ []ReturnHopResult, best []ISPType) string {
	if len(best) == 3 {
		return "三网回程均非常均衡优秀（全网优化线路）"
	}
	if len(best) == 0 {
		return "三网回程多走普通国际 BGP 转接，晚高峰可能存在丢包，建议搭配 Hysteria 2 协议使用"
	}
	labels := map[ISPType]string{ISPTelecom: "电信", ISPUnicom: "联通", ISPMobile: "移动"}
	var names []string
	for _, b := range best {
		if name := labels[b]; name != "" {
			names = append(names, name)
		}
	}
	return fmt.Sprintf("该 VPS 回程更适合: %s 用户直连", strings.Join(names, " / "))
}
