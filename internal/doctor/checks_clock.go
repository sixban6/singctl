// 文件职责：实现宿主机系统时钟与公网 SNTP 时钟偏移深度体检算子（clock_skew）。
package doctor

import (
	"context"
	"fmt"
	"math"
	"singctl/internal/ntp"
	"time"
)

const (
	clockWarnSkewMs = 5000.0
	clockFailSkewMs = 30000.0
)

type clockSkewChecker struct{}

func (clockSkewChecker) ID() string { return "clock_skew" }

func (clockSkewChecker) Run(ctx context.Context, env *Env) CheckResult {
	res := CheckResult{ID: "clock_skew", Category: "host", Title: "宿主机系统时钟与 NTP 同步"}
	probeFn := env.ClockProbe
	if probeFn == nil {
		probeFn = ntp.ProbeDefaultClockOffset
	}
	pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	probe, err := probeFn(pCtx)
	if err != nil {
		res.Status = StatusSkip
		res.Summary = "公网 SNTP 时钟探测超时或离线，已跳过偏差校验"
		res.Detail = err.Error()
		res.Advice = "可在网络恢复后重新体检，或在「网络与组网 -> 高精度授时」开启 Chrony 自动对时"
		return res
	}
	absMs := math.Abs(probe.OffsetMs)
	res.Detail = fmt.Sprintf("探测源: %s (Stratum %d) | 偏移: %+.1f ms | RTT: %.1f ms", probe.Server, probe.Stratum, probe.OffsetMs, probe.RTTMs)
	switch {
	case absMs > clockFailSkewMs:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("宿主机时钟偏差过大（%.1fs > 30s），将导致 TLS/Reality/SS-2022 握手失败", absMs/1000.0)
		res.Advice = "请立即开启 Chrony 多源滤波授时或检查路由器 UDP 123 出站与系统时间"
	case absMs > clockWarnSkewMs:
		res.Status = StatusWarn
		res.Summary = fmt.Sprintf("宿主机时钟存在较大偏移（%.1fs > 5s）", absMs/1000.0)
		res.Advice = "建议在「网络与组网 -> 高精度授时」开启 Chrony 多源滤波校时"
	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("系统时钟校准精准（与 %s 偏差 %+.1f ms）", probe.Server, probe.OffsetMs)
	}
	return res
}
