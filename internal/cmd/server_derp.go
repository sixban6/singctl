//go:build !lite

// 文件职责：提供服务端 Tailscale DERP 中继控制 CLI 子命令（singctl server derp status/enable/disable/renew/map）。
package cmd

import (
	"fmt"
	"singctl/internal/config"
	"singctl/internal/deploy"

	"github.com/spf13/cobra"
)

func newServerDerpCmd(defaultConfigPath string) *cobra.Command {
	mgr := deploy.NewDerpManager(deploy.DerpDeps{})

	statusCmd := newCmd("status", []string{"st"}, "查看服务端 Tailscale DERP 中继状态、证书与端口信息", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		return writeJSONStdout(cmd.OutOrStdout(), mgr.Status(cmd.Context(), cfg))
	})

	var domain string
	var derpPort, stunPort int
	var verifyClients, useCaddyL4, stunEnabled bool
	enableCmd := newCmd("enable", []string{"on"}, "按需安装配置 Tailscale DERP 中继并同步 Caddy L4 分流", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		next := cfg.Server.Derp.Clone()
		next.Enabled = true
		if domain != "" {
			next.Domain = domain
		}
		if cmd.Flags().Changed("port") {
			next.DerpPort = derpPort
		}
		if cmd.Flags().Changed("stun") {
			next.StunEnabled = &stunEnabled
		}
		if cmd.Flags().Changed("stun-port") {
			next.StunPort = stunPort
		}
		if cmd.Flags().Changed("verify-clients") {
			next.VerifyClients = &verifyClients
		}
		if cmd.Flags().Changed("caddy-l4") {
			next.UseCaddyL4 = &useCaddyL4
		}
		cfg.Server.Derp = next
		res, err := mgr.Apply(cmd.Context(), cfg)
		if err != nil {
			return err
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), res.Message)
		return nil
	})
	enableCmd.Flags().StringVar(&domain, "domain", "", "独立 DERP 子域名（例如 derp.example.com）")
	enableCmd.Flags().IntVar(&derpPort, "port", 3443, "derper 本机 TLS 内部端口")
	enableCmd.Flags().BoolVar(&stunEnabled, "stun", true, "同时开启 UDP STUN 打洞辅助")
	enableCmd.Flags().IntVar(&stunPort, "stun-port", 3478, "UDP STUN 端口")
	enableCmd.Flags().BoolVar(&verifyClients, "verify-clients", true, "启用 Tailscale 客户端防盗连校验")
	enableCmd.Flags().BoolVar(&useCaddyL4, "caddy-l4", true, "通过 Caddy L4 复用 443 端口（SNI 透传）")

	disableCmd := newCmd("disable", []string{"off"}, "关闭 Tailscale DERP 中继并回收 Caddy L4 分流规则", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		cfg.Server.Derp.Enabled = false
		res, err := mgr.Disable(cmd.Context(), cfg)
		if err != nil {
			return err
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), res.Message)
		return nil
	})

	renewCmd := newCmd("renew", nil, "续签 DERP 域名证书并重载 derper 服务", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		st, err := mgr.RenewCert(cmd.Context(), cfg)
		if err != nil {
			return err
		}
		return writeJSONStdout(cmd.OutOrStdout(), st)
	})

	mapCmd := newCmd("map", nil, "导出 Tailscale ACL derpMap JSON 配置片段", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		raw, err := deploy.BuildTailscaleDerpMapJSON(cfg)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), raw)
		return nil
	})

	return parentCmd("derp", nil, "Tailscale DERP 私有中继", "按需部署与管理服务端 DERP 中继节点（复用 443 或独立端口）", statusCmd, enableCmd, disableCmd, renewCmd, mapCmd)
}
