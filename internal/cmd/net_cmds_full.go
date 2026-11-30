//go:build !lite

// 文件职责：在标准完整版中挂载 VPS 服务端三网回程测试与选型百科子命令 (singctl net return / advice)。
package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"singctl/internal/logger"
	"singctl/internal/netdiag"

	"github.com/spf13/cobra"
)

func netEditionSubcommands() []*cobra.Command {
	return []*cobra.Command{newNetReturnCmd(), newNetAdviceCmd()}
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
