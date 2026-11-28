// 文件职责：通过统一 clashapi 客户端探测 sing-box 进程存活与内部 DNS 解析延迟健康度。
package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"

	"singctl/internal/config"
	"singctl/internal/singbox"
	"singctl/internal/singbox/clashapi"
)

var defaultClashClient = clashapi.NewClient(clashapi.Options{
	RequestTimeout: 5 * time.Second,
})

// MonitorOptions 允许显式注入 Monitor 探测依赖（进程存活检查函数与 Clash API 端点，便于离线单测）。
type MonitorOptions struct {
	ProcessRunningFn func() bool
	ClashEndpoints   []string
	ClashSecret      string
}

// MonitorCheckOptions 控制单次健康检查执行的细分项目开关。
type MonitorCheckOptions struct {
	CheckProcess bool
	CheckDNS     bool
}

// Monitor 监控器
type Monitor struct {
	config           *config.Config
	clash            *clashapi.Client
	processRunningFn func() bool
	clashEndpoints   []string
	clashSecret      string
}

// NewMonitor 创建监控器
func NewMonitor(cfg *config.Config) *Monitor {
	return NewMonitorWithOptions(cfg, MonitorOptions{})
}

// NewMonitorWithOptions 创建带显式探测选项的监控器。
func NewMonitorWithOptions(cfg *config.Config, opts MonitorOptions) *Monitor {
	return &Monitor{
		config:           cfg,
		clash:            defaultClashClient,
		processRunningFn: opts.ProcessRunningFn,
		clashEndpoints:   opts.ClashEndpoints,
		clashSecret:      opts.ClashSecret,
	}
}

// HealthCheckResult 综合健康检测结果
type HealthCheckResult struct {
	Healthy      bool      // 综合健康状态
	CheckTime    time.Time // 检测时间
	FailedReason string    // 失败原因（空=健康）
	DNSOK        bool      // DNS 解析是否正常
	LatencyMs    int       // Clash API 内部 DNS 查询耗时(毫秒)
	Details      string    // 详细信息
}

func (m *Monitor) isProcessRunning() bool {
	if m != nil && m.processRunningFn != nil {
		return m.processRunningFn()
	}
	return IsSingBoxRunning()
}

// CheckHealth 综合健康检测（进程存活 + Clash API 内部 DNS 解析探活；旁路由托管模式免运行 sing-box）。
func (m *Monitor) CheckHealth() HealthCheckResult {
	return m.CheckHealthWithOptions(MonitorCheckOptions{
		CheckProcess: true,
		CheckDNS:     true,
	})
}

// CheckHealthWithOptions 按细粒度守护开关执行 sing-box 进程存活与内部 DNS 解析探测。
func (m *Monitor) CheckHealthWithOptions(opts MonitorCheckOptions) HealthCheckResult {
	result := HealthCheckResult{
		Healthy:   true,
		CheckTime: time.Now(),
	}

	if m != nil && m.config != nil && !m.config.NeedsSingBox() {
		result.DNSOK = true
		if !m.config.Gateway.IsSingBoxEnabled() {
			result.Details = "sing-box 已手动停用（守护进程与 WebUI 保持在线）"
		} else if m.config.IsDelegatedMode() {
			result.Details = "旁路由托管模式运行中（本机免运行 sing-box）"
		} else {
			result.Details = "当前模式无需运行 sing-box"
		}
		return result
	}

	if !opts.CheckProcess && !opts.CheckDNS {
		result.DNSOK = true
		result.Details = "sing-box 进程与内部 DNS 自动守护已关闭"
		return result
	}

	procRunning := m.isProcessRunning()
	if opts.CheckProcess && !procRunning {
		result.Healthy = false
		result.FailedReason = "sing-box process not running"
		result.Details = "sing-box 进程未运行"
		return result
	}

	if !opts.CheckDNS {
		result.DNSOK = true
		result.Details = "sing-box 进程运行正常（内部 DNS 假死自愈已关闭）"
		return result
	}

	if !opts.CheckProcess && !procRunning {
		result.DNSOK = true
		result.Details = "sing-box 未运行（进程崩溃拉起已关闭，跳过内部 DNS 探测）"
		return result
	}

	dnsOK, latencyMs, dnsDetail := m.CheckDNSHealthWithLatency()
	result.DNSOK = dnsOK
	result.LatencyMs = latencyMs
	if !dnsOK {
		result.Healthy = false
		result.FailedReason = "dns_stuck"
		result.Details = dnsDetail
		return result
	}

	result.Details = dnsDetail
	return result
}

// CheckDNSHealthWithLatency 通过 sing-box 的 Clash API 检测 DNS 是否正常并返回耗时毫秒。
func (m *Monitor) CheckDNSHealthWithLatency() (ok bool, latencyMs int, detail string) {
	cli := defaultClashClient
	endpoints := singbox.ClashAPIEndpoints()
	secret := singbox.ClashAPISecret()
	if m != nil {
		if m.clash != nil {
			cli = m.clash
		}
		if len(m.clashEndpoints) > 0 {
			endpoints = m.clashEndpoints
		}
		if m.clashSecret != "" {
			secret = m.clashSecret
		}
	}
	return cli.QueryDNSAcross(context.Background(), endpoints, secret, nil)
}

// CheckDNSHealthAgainstEndpoints 对给定 Clash API 地址池与可选 Bearer Secret 执行内部 DNS 查询探测。
func CheckDNSHealthAgainstEndpoints(endpoints []string, secret string) (ok bool, latencyMs int, detail string) {
	return defaultClashClient.QueryDNSAcross(context.Background(), endpoints, secret, nil)
}

// MonitorStatus 监控状态
type MonitorStatus struct {
	ProcessRunning bool      // SingBox进程是否运行
	DaemonRunning  bool      // 守护进程是否运行
	CheckTime      time.Time // 看门狗最近一次真实巡检时间
}

// GetStatus 获取状态信息（CheckTime 读取看门狗真实持久化巡检时间）。
func (m *Monitor) GetStatus() MonitorStatus {
	var lastCheck time.Time
	snap := LoadRuntimeSnapshot()
	if snap.LastHealthAt != "" {
		if t, err := time.ParseInLocation(time.DateTime, snap.LastHealthAt, time.Local); err == nil {
			lastCheck = t
		}
	}
	return MonitorStatus{
		ProcessRunning: IsSingBoxRunning(),
		DaemonRunning:  IsDaemonRunning(),
		CheckTime:      lastCheck,
	}
}

// String 返回状态的字符串表示。
func (ms MonitorStatus) String() string {
	var status []string
	if ms.DaemonRunning {
		status = append(status, "Daemon: Running ✓")
	} else {
		status = append(status, "Daemon: Stopped ✗")
	}
	if ms.ProcessRunning {
		status = append(status, "SingBox: Running ✓")
	} else {
		status = append(status, "SingBox: Stopped ✗")
	}
	if !ms.CheckTime.IsZero() {
		status = append(status, fmt.Sprintf("Last check: %s", ms.CheckTime.Format("15:04:05")))
	}
	return strings.Join(status, "\n├─ ")
}
