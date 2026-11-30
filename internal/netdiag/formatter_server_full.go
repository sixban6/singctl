//go:build !lite

// 文件职责：格式化输出 VPS 服务端三网回程探测报告（标准完整版专属）。
package netdiag

import (
	"fmt"
	"io"
	"strings"
	"time"
)

func PrintReturnSummary(w io.Writer, s *ReturnSummary) {
	divider := strings.Repeat("=", 64)
	fmt.Fprintf(w, "\n%s\n🌏 VPS 服务端回程三网探测报告 (Return Route)\n", divider)
	if s.ServerIP != "" {
		fmt.Fprintf(w, "🖥️  本机公网: %s\n", s.ServerIP)
	}
	fmt.Fprintf(w, "⏱️  探测时间: %s\n%s\n", s.ScanTime.Format("2006-01-02 15:04:05"), divider)
	for i, r := range s.Results {
		status := "🟢"
		if r.LossRate > 10 {
			status = "🔴"
		} else if r.LossRate > 2 {
			status = "🟡"
		}
		fmt.Fprintf(w, "\n[%d/%d] %s (%s)\n      ├─ 回程线路 : %s\n      ├─ 延迟丢包 : 平均 %v | 丢包 %.1f%% %s\n",
			i+1, len(s.Results), r.Name, r.TargetIP, r.RouteName, r.AvgRTT.Round(time.Millisecond), r.LossRate, status)
		if len(r.KeyHops) > 0 {
			fmt.Fprintf(w, "      └─ 核心跳点 : %s\n", strings.Join(r.KeyHops, " -> "))
		}
	}
	fmt.Fprintf(w, "\n%s\n💡 综合回程结论: %s\n%s\n", divider, s.Summary, divider)
}
