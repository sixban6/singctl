// 文件职责：提供 SQM/CAKE 智能流控与 Bufferbloat 实测 CLI 子命令（singctl sqm status/probe/enable/disable）。
package cmd

import (
	"fmt"
	"singctl/internal/config"
	"singctl/internal/sqm"

	"github.com/spf13/cobra"
)

func NewSQMCmd(defaultConfigPath string) *cobra.Command {
	svc := sqm.NewService(sqm.Deps{})
	statusCmd := newCmd("status", []string{"st"}, "查看 SQM/CAKE 队列运行状态与内核模块支持情况", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		return writeJSONStdout(cmd.OutOrStdout(), svc.Status(cmd.Context(), cfg.SQM))
	})

	var wanIface string
	var planUp, planDown int
	probeCmd := newCmd("probe", nil, "执行 Bufferbloat 并发测速并自动判断建议模式与带宽阈值", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		if planUp < 0 || planUp > 10000 || planDown < 0 || planDown > 10000 {
			return fmt.Errorf("签约宽带带宽范围应为 0 ~ 10000 Mbps")
		}
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath).SQM.Clone()
		if wanIface != "" {
			cfg.Interface = wanIface
		}
		rep, err := svc.Probe(cmd.Context(), cfg, sqm.ProbeOptions{
			WANInterface:     cfg.Interface,
			PlanUploadMbps:   planUp,
			PlanDownloadMbps: planDown,
		})
		if err != nil {
			return err
		}
		return writeJSONStdout(cmd.OutOrStdout(), rep)
	})
	probeCmd.Flags().StringVar(&wanIface, "iface", "", "指定待测速 WAN 接口名（默认自动探测）")
	probeCmd.Flags().IntVar(&planUp, "plan-up", 0, "宽带签约上行带宽 (Mbps，可选，用于避免测速偏低)")
	probeCmd.Flags().IntVar(&planDown, "plan-down", 0, "宽带签约下行带宽 (Mbps，可选，用于下行整形参考)")

	var upKbps, downKbps, overhead int
	var ifaceFlag, diffserv, linkLayer string
	var natFlag, ackFilterFlag bool
	enableCmd := newCmd("enable", []string{"on"}, "按需安装 kmod-sched-cake 并启用 CAKE 智能流控", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		next := cfg.SQM.Clone()
		next.Enabled = true
		if ifaceFlag != "" {
			next.Interface = ifaceFlag
		}
		if cmd.Flags().Changed("upload") {
			next.UploadKbps = upKbps
		}
		if cmd.Flags().Changed("download") {
			next.DownloadKbps = downKbps
		}
		if diffserv != "" {
			next.DiffServ = diffserv
		}
		if linkLayer != "" {
			next.LinkLayer = linkLayer
		}
		if cmd.Flags().Changed("overhead") {
			next.Overhead = overhead
		}
		if cmd.Flags().Changed("nat") {
			next.SetNAT(natFlag)
		}
		if cmd.Flags().Changed("ack-filter") {
			next.SetAckFilter(ackFilterFlag)
		}
		res, err := svc.Apply(cmd.Context(), next)
		if err != nil {
			return err
		}
		cfg.SQM = res.Status.Config
		if sErr := config.Save(cfgPath, cfg); sErr != nil {
			return sErr
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), res.Message)
		return nil
	})
	enableCmd.Flags().StringVar(&ifaceFlag, "iface", "", "WAN 出口接口名称（例如 pppoe-wan）")
	enableCmd.Flags().IntVar(&upKbps, "upload", 0, "上行带宽上限 (kbps)")
	enableCmd.Flags().IntVar(&downKbps, "download", 0, "下行带宽上限 (kbps, 0 表示仅限上行)")
	enableCmd.Flags().StringVar(&diffserv, "diffserv", "", "差分服务模式 (diffserv4 | diffserv3 | besteffort)")
	enableCmd.Flags().StringVar(&linkLayer, "link-layer", "", "链路封装类型 (none | ethernet | atm)")
	enableCmd.Flags().IntVar(&overhead, "overhead", 0, "链路封装字节开销")
	enableCmd.Flags().BoolVar(&natFlag, "nat", true, "开启 CAKE NAT 感知")
	enableCmd.Flags().BoolVar(&ackFilterFlag, "ack-filter", false, "开启上行 ACK 过滤")

	disableCmd := newCmd("disable", []string{"off"}, "关闭 SQM/CAKE 并清理队列调度规则", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		res, err := svc.Disable(cmd.Context(), cfg.SQM.Interface)
		if err != nil {
			return err
		}
		cfg.SQM = config.SQMConfig{}
		if sErr := config.Save(cfgPath, cfg); sErr != nil {
			return sErr
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), res.Message)
		return nil
	})

	return parentCmd("sqm", nil, "SQM / CAKE 智能队列管理", "执行 Bufferbloat 实测判定并按需启用/清理基于 CAKE 的防卡顿智能队列", statusCmd, probeCmd, enableCmd, disableCmd)
}
