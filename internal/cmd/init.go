//go:build !lite

package cmd

import (
	"os"

	"singctl/internal/config"
	"singctl/internal/deploy"

	"github.com/spf13/cobra"
)

func newInitServerCmd(configPath string) *cobra.Command {
	var flags ServerInitFlags

	cmd := &cobra.Command{
		Use:     "init",
		Aliases: []string{"setup", "wizard"},
		Short:   "服务端向导式初始化配置 / Interactive or flag-based server setup wizard",
		Long: `向导式或命令行参数初始化服务端配置文件 (/etc/singctl/singctl.yaml)。
支持仅提供 cf-token 后自动识别根域名并分配灰云 DNS 解析，同时保留完整手动与非交互式参数支持。`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolvedPath := resolveConfigFlag(cmd, configPath)
			return RunServerInitWizard(cmd.Context(), resolvedPath, flags, ServerInitDeps{
				DeployFunc: func() error {
					return runFullServerInstallWithOptions(resolvedPath, flags.Verbose || os.Getenv("SINGCTL_VERBOSE") == "1", true)
				},
			})
		},
	}

	f := cmd.Flags()
	f.StringVarP(&flags.Domain, "domain", "d", "", "节点主域名 / Node domain (留空可基于 cf-token 自动分配)")
	f.StringVarP(&flags.CFToken, "cf-token", "t", "", "Cloudflare API Token")
	f.StringVar(&flags.Tag, "tag", "", "节点地区代号标识 (e.g. los, sg, hk)")
	f.StringVar(&flags.SNI, "sni", "", "Reality 伪装 SNI 域名 (默认 swdist.apple.com)")
	f.StringVar(&flags.SubstoreDomain, "substore-domain", "", "Sub-Store 独立域名 (可选)")
	f.StringVar(&flags.AdminUser, "admin-user", "", "服务端 Web 管理员用户名 (拒绝默认 admin)")
	f.BoolVarP(&flags.AutoYes, "yes", "y", false, "自动使用默认值，跳过可选询问")
	f.BoolVar(&flags.Deploy, "deploy", false, "初始化完成后自动衔接执行四核组件全量部署 (singctl sr install)")
	f.BoolVarP(&flags.Verbose, "verbose", "v", false, "安装部署时实时打印完整原始命令日志")
	return cmd
}

func newPreflightServerCmd(configPath string) *cobra.Command {
	return cfgLeaf("preflight", []string{"check", "verify"}, "执行服务端部署前环境与网络预检 / Run preflight checks", configPath, nil, func(_ *cobra.Command, cfg *config.Config, _ string, _ []string) error {
		_, err := deploy.RunPreflight(cfg, true)
		return err
	})
}
