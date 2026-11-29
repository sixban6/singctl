package cmd

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"singctl/internal/config"
	"singctl/internal/gfw"
	"singctl/internal/logger"
	"singctl/internal/netdiag"

	"github.com/spf13/cobra"
)

// NewNetCmd 创建网络诊断与选型综合命令集
func NewNetCmd(configPath string) *cobra.Command {
	cmd := &cobra.Command{
		Use: "net", Aliases: []string{"n"},
		Short: "网络  : 网络线路画像、丢包抖动诊断与选型建议(简写:singctl n)",
		Long:  "综合网络诊断与骨干线路识别工具集。支持 TCP/ICMP 丢包与抖动分析、三网骨干线路特征识别、VPS 回程测试及选型建议。",
	}
	cmd.AddCommand(newNetDiagCmd(configPath), newNetPingCmd(), newNetTraceCmd(), newNetReturnCmd(), newNetAdviceCmd())
	return cmd
}

func newNetDiagCmd(configPath string) *cobra.Command {
	var port, count int
	var apply, verbose, jsonOutput bool
	cmd := newCmd("diag [ip/domain]", []string{"test", "check"}, "一键综合体检: 延迟、丢包、骨干线路识别与选型优化建议", cobra.MaximumNArgs(1), func(_ *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		target := ""
		if len(args) > 0 {
			target = args[0]
		} else if cfg, err := config.Load(configPath); err == nil && cfg != nil {
			if cfg.Server.ServerIP != "" {
				target = cfg.Server.ServerIP
			} else if cfg.Server.NodeDomain != "" {
				target = cfg.Server.NodeDomain
			}
		}
		if target == "" {
			return fmt.Errorf("未指定探测目标，请传入 IP/域名或在 singctl.yaml 中配置 server_ip: singctl net diag <ip/domain>")
		}
		if !jsonOutput {
			logger.Info("正在启动综合网络链路体检: %s (端口: %d)...", target, port)
		}
		localISP, _ := netdiag.GetPublicISP(ctx)
		targetIP := netdiag.ResolveTargetIP(ctx, target)
		pingRes, err := netdiag.RunPing(ctx, netdiag.PingOptions{Host: targetIP, Port: port, Count: count})
		if err != nil {
			return fmt.Errorf("ping test failed: %w", err)
		}
		traceRes, _ := netdiag.RunTrace(ctx, netdiag.TraceOptions{Target: targetIP, MaxHops: 25})
		nowHour := time.Now().In(time.FixedZone("CST", 8*3600)).Hour()
		isPeak := nowHour >= 20 && nowHour <= 23
		adv := netdiag.GenerateAdvice(localISP, pingRes, traceRes, isPeak)
		report := &netdiag.DiagReport{
			Target: target, TargetIP: targetIP, TargetPort: port, ScanTime: time.Now(),
			IsPeakHour: isPeak, LocalISP: localISP, Ping: pingRes, Trace: traceRes, Advice: adv,
		}
		if jsonOutput {
			return netdiag.PrintJSON(os.Stdout, report)
		}
		if err := netdiag.PrintDiagReport(os.Stdout, report, verbose); err != nil {
			return err
		}
		if apply {
			logger.Info("正在将建议参数应用至 %s (hy2.up=%d, hy2.down=%d)...", configPath, adv.SuggestedHy2Up, adv.SuggestedHy2Down)
			if err := netdiag.ApplyHy2Config(configPath, adv.SuggestedHy2Up, adv.SuggestedHy2Down); err != nil {
				logger.Error("更新配置失败: %v", err)
				return err
			}
			logger.Info("✅ 配置已成功更新！您可以使用 'singctl sb gen' 重新生成客户端配置生效。")
		} else {
			fmt.Printf("💡 提示: 您可以添加 --apply 参数自动将建议的上下行带宽写入 singctl.yaml:\n   singctl net diag %s --apply\n\n", target)
		}
		return nil
	})
	cmd.Flags().IntVarP(&port, "port", "p", 443, "测试目标端口 (默认 443)")
	cmd.Flags().IntVarP(&count, "count", "n", 10, "测试发包轮数 (默认 10)")
	cmd.Flags().BoolVar(&apply, "apply", false, "自动将建议的 hy2 带宽参数回写至 singctl.yaml")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "显示详细跳点与 RTT 分布明细")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "以 JSON 格式输出结果")
	return cmd
}

func newNetPingCmd() *cobra.Command {
	var port, count, timeoutMs int
	var useTCP, useUDP, useICMP, jsonOutput bool
	cmd := newCmd("ping <ip/domain>", nil, "高精度丢包率与网络抖动测试 (支持 TCP + UDP/QUIC + ICMP 多维并发探测)", cobra.ExactArgs(1), func(_ *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := netdiag.RunPing(ctx, netdiag.PingOptions{
			Host: netdiag.ResolveTargetIP(ctx, args[0]), Port: port, Count: count,
			Timeout: time.Duration(timeoutMs) * time.Millisecond, ForceTCP: useTCP, ForceUDP: useUDP, ForceICMP: useICMP,
		})
		if err != nil {
			return err
		}
		if jsonOutput {
			return netdiag.PrintJSON(os.Stdout, res)
		}
		netdiag.PrintPingResult(os.Stdout, res)
		return nil
	})
	cmd.Flags().IntVarP(&port, "port", "p", 443, "测试端口 (TCP / UDP-QUIC Ping 时使用)")
	cmd.Flags().IntVarP(&count, "count", "n", 10, "发包次数")
	cmd.Flags().IntVarP(&timeoutMs, "timeout", "t", 1200, "单次超时时间 (毫秒)")
	cmd.Flags().BoolVar(&useTCP, "tcp", false, "仅执行 TCP 握手探测 (含内核 SYN 重传识别)")
	cmd.Flags().BoolVar(&useUDP, "udp", false, "仅执行 UDP/QUIC 1200B 大包探测 (测试 Hysteria 2 端口与 UDP QoS)")
	cmd.Flags().BoolVar(&useICMP, "icmp", false, "仅执行系统 ICMP Ping 探测")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "以 JSON 格式输出结果")
	return cmd
}

func newNetTraceCmd() *cobra.Command {
	var maxHops, timeoutSec int
	var jsonOutput bool
	cmd := newCmd("trace <ip/domain>", nil, "路由追踪并分析沿途骨干网特征 (CN2/163/4837/9929/CMI 等)", cobra.ExactArgs(1), func(_ *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		res, err := netdiag.RunTrace(ctx, netdiag.TraceOptions{Target: args[0], MaxHops: maxHops, Timeout: time.Duration(timeoutSec) * time.Second})
		if err != nil {
			return err
		}
		if jsonOutput {
			return netdiag.PrintJSON(os.Stdout, res)
		}
		netdiag.PrintTraceResult(os.Stdout, res)
		return nil
	})
	cmd.Flags().IntVarP(&maxHops, "max-hops", "m", 25, "最大跳数")
	cmd.Flags().IntVarP(&timeoutSec, "timeout", "t", 1, "单跳超时时间 (秒)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "以 JSON 格式输出结果")
	return cmd
}

func newNetReturnCmd() *cobra.Command {
	var count int
	var jsonOutput bool
	cmd := newCmd("return", nil, "VPS 服务端三网回程测试 (探测回程到国内电信/联通/移动的真实线路与丢包)", cobra.NoArgs, func(_ *cobra.Command, _ []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		logger.Info("正在执行 VPS 服务端回程三网探测 (国内电信/联通/移动骨干节点)...")
		summary, err := netdiag.RunReturnRoute(ctx, count)
		if err != nil {
			return err
		}
		if jsonOutput {
			return netdiag.PrintJSON(os.Stdout, summary)
		}
		netdiag.PrintReturnSummary(os.Stdout, summary)
		return nil
	})
	cmd.Flags().IntVarP(&count, "count", "n", 5, "回程节点 Ping 探测轮数")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "以 JSON 格式输出结果")
	return cmd
}

func newNetAdviceCmd() *cobra.Command {
	var showAll bool
	var carrier string
	cmd := newCmd("advice", nil, "自动检测本地宽带并输出专属适配的 VPS 选型与配置指南", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		if showAll {
			fmt.Fprint(cmd.OutOrStdout(), netdiag.GetCarrierBuyingGuide())
			return nil
		}
		if carrier != "" {
			c := strings.ToLower(carrier)
			targetType := netdiag.ISPTelecom
			if strings.Contains(c, "cu") || strings.Contains(c, "unicom") || strings.Contains(c, "联通") {
				targetType = netdiag.ISPUnicom
			} else if strings.Contains(c, "cm") || strings.Contains(c, "mobile") || strings.Contains(c, "移动") {
				targetType = netdiag.ISPMobile
			}
			fmt.Fprint(cmd.OutOrStdout(), netdiag.GetTailoredCarrierAdvice(&netdiag.ISPInfo{
				IP: "手动指定", Country: "中国", Region: "-", City: "-", Type: targetType,
			}))
			return nil
		}
		logger.Info("正在自动探测本地物理宽带网络环境...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		isp, err := netdiag.GetPublicISP(ctx)
		if err != nil {
			logger.Warn("未能自动探测到本地宽带信息 (%v)，将展示三网全量选型指南", err)
			fmt.Fprint(cmd.OutOrStdout(), netdiag.GetCarrierBuyingGuide())
			return nil
		}
		fmt.Fprint(cmd.OutOrStdout(), netdiag.GetTailoredCarrierAdvice(isp))
		return nil
	})
	cmd.Flags().BoolVarP(&showAll, "all", "a", false, "查看三大运营商全量选型对比百科")
	cmd.Flags().StringVarP(&carrier, "carrier", "o", "", "手动指定运营商类型 (ct: 电信, cu: 联通, cm: 移动)")
	return cmd
}

// NewGFWCmd 创建 GFW 模拟主动探测与打分命令
func NewGFWCmd() *cobra.Command {
	var ports []int
	var sni, domain string
	var timeoutSec int
	var verbose, jsonOutput bool
	cmd := newCmd("gfw <ip>", []string{"probe", "detect"}, "探测  : 模拟 广域网主动探测并对节点是否为代理进行打分 (0-100分)", cobra.ExactArgs(1), func(_ *cobra.Command, args []string) error {
		targetIP := args[0]
		if net.ParseIP(targetIP) == nil {
			ips, err := net.LookupIP(targetIP)
			if err != nil || len(ips) == 0 {
				return fmt.Errorf("invalid IP address or domain: %s", targetIP)
			}
			logger.Info("域名 %s 已解析至 IP: %s", targetIP, ips[0].String())
			if domain == "" {
				domain = targetIP
			}
			targetIP = ips[0].String()
		}
		if !jsonOutput {
			logger.Info("正在启动 广域网主动探测模拟器...")
			logger.Info("目标 IP: %s | 超时: %ds | 详细模式: %v", targetIP, timeoutSec, verbose)
			if len(ports) > 0 {
				logger.Info("指定端口: %v", ports)
			}
			if sni != "" {
				logger.Info("伪装 SNI: %s", sni)
			}
			if domain != "" {
				logger.Info("节点域名: %s", domain)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec*5)*time.Second)
		defer cancel()
		report, err := gfw.NewDetector(gfw.ProbeOptions{
			IP: targetIP, Ports: ports, SNI: sni, Domain: domain,
			Timeout: time.Duration(timeoutSec) * time.Second, Verbose: verbose, JSONOutput: jsonOutput,
		}).Run(ctx)
		if err != nil {
			return fmt.Errorf("probe failed: %w", err)
		}
		if jsonOutput {
			return gfw.PrintJSONReport(os.Stdout, report)
		}
		return gfw.PrintReport(os.Stdout, report, verbose)
	})
	cmd.Long = "模拟防火墙 (GFW) 经典主动探测 (Active Probing) 手段，对指定 IP 进行多维度探测与特征画像分析，给出 0~100 分风险评分。"
	cmd.Flags().IntSliceVarP(&ports, "ports", "p", nil, "自定义探测端口列表 (默认: 80,443，例如: -p 80,443 或 -p 8443)")
	cmd.Flags().StringVar(&sni, "sni", "", "Reality / 伪装 SNI 域名 (例如 swdist.apple.com)")
	cmd.Flags().StringVar(&domain, "domain", "", "节点所属域名 (例如 cdn.l1.example.com)")
	cmd.Flags().IntVarP(&timeoutSec, "timeout", "t", 4, "单项探测超时时间 (秒)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "显示详细的探测过程与调试信息")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "以 JSON 格式输出检测报告")
	return cmd
}
