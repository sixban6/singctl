// 文件职责：提供高精度 NTP 授时控制 CLI 子命令（singctl ntp status/probe/enable/disable）。
package cmd

import (
	"fmt"
	"singctl/internal/config"
	"singctl/internal/ntp"

	"github.com/spf13/cobra"
)

func NewNTPCmd(defaultConfigPath string) *cobra.Command {
	svc := ntp.NewService(ntp.Deps{})
	statusCmd := newCmd("status", []string{"st"}, "查看 Chrony 高精度授时运行状态与各源精度", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		return writeJSONStdout(cmd.OutOrStdout(), svc.Status(cmd.Context(), cfg.NTP))
	})
	probeCmd := newCmd("probe", nil, "使用纯 Go SNTP 探测当前系统时钟与公网时间偏差", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		res, err := svc.ProbeClock(cmd.Context(), cfg.NTP)
		if err != nil {
			return err
		}
		return writeJSONStdout(cmd.OutOrStdout(), res)
	})

	var profile string
	var dhcp42, interceptLAN, enableNTS bool
	enableCmd := newCmd("enable", []string{"on"}, "启用并自动安装配置 Chrony 多源滤波授时", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		next := cfg.NTP.Clone()
		next.Enabled = true
		if profile != "" {
			next.Profile = profile
		}
		if cmd.Flags().Changed("dhcp42") {
			next.DHCPOption42 = dhcp42
		}
		if cmd.Flags().Changed("intercept-lan") {
			next.InterceptLAN = interceptLAN
		}
		if cmd.Flags().Changed("nts") {
			next.EnableNTS = enableNTS
		}
		res, err := svc.Apply(cmd.Context(), next)
		if err != nil {
			return err
		}
		cfg.NTP = next
		if sErr := config.Save(cfgPath, cfg); sErr != nil {
			return sErr
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), res.Message)
		return nil
	})
	enableCmd.Flags().StringVar(&profile, "profile", "", "滤波档位: balanced | strict")
	enableCmd.Flags().BoolVar(&dhcp42, "dhcp42", false, "在 OpenWrt dnsmasq 中下发 DHCP Option 42")
	enableCmd.Flags().BoolVar(&interceptLAN, "intercept-lan", false, "将局域网出站 UDP 123 透明重定向至本机 Chrony")
	enableCmd.Flags().BoolVar(&enableNTS, "nts", false, "追加加密 NTS 校验源 (需 chrony-nts)")

	disableCmd := newCmd("disable", []string{"off"}, "停用 Chrony 授时并自动恢复原系统时钟服务", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		res, err := svc.Disable(cmd.Context())
		if err != nil {
			return err
		}
		cfg.NTP = config.NTPConfig{}
		if sErr := config.Save(cfgPath, cfg); sErr != nil {
			return sErr
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), res.Message)
		return nil
	})

	return parentCmd("ntp", nil, "高精度局域网授时 (Chrony)", "按需安装配置 Chrony 多源滤波授时服务与 SNTP 时钟偏差探测", statusCmd, probeCmd, enableCmd, disableCmd)
}
