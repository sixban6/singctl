//go:build !lite

package cmd

import (
	"fmt"
	"strings"

	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/doctor"
	"singctl/internal/logger"
	"singctl/internal/terminal"

	"github.com/spf13/cobra"
)

func newInstallServerCmd(configPath, version string) *cobra.Command {
	_ = version
	cmd := &cobra.Command{
		Use:   "install",
		Short: "安装服务端组件 / Install server components (common|caddy|singbox|substore)",
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPath := resolveConfigPath(cmd, configPath)
			if len(args) == 0 {
				return runFullServerInstall(resolvedPath)
			}

			cfg, err := config.Load(resolvedPath)
			if err != nil || cfg == nil {
				return fmt.Errorf("加载配置文件失败: %w", err)
			}

			nd := strings.TrimSpace(cfg.Server.GetNodeDomain())
			cf := strings.TrimSpace(cfg.Server.CFDNSKey)
			if nd == "" || nd == "node.example.com" || cf == "" || cf == "your_cloudflare_api_token" {
				return fmt.Errorf("缺少有效的服务端域名或 Cloudflare API Token（server.node_domain / server.cf_dns_key）：请先运行「singctl sr init」完成向导初始化（或运行「singctl sr cf-token <token>」设置 Token）")
			}

			if args[0] == "common" {
				return deploy.DeployCommonWithConfig(cfg)
			}
			comp, resErr := deploy.ServerRegistry().Resolve(args[0])
			if resErr != nil {
				return fmt.Errorf("unknown target: %s (must be common, caddy, singbox, or warp)", args[0])
			}
			life, ok := comp.(component.ServerLifecycle)
			if !ok {
				return fmt.Errorf("unknown target: %s (must be common, caddy, singbox, or warp)", args[0])
			}
			return life.DeployServer(cfg)
		},
	}

	return cmd
}

func runFullServerInstall(resolvedPath string) error {
	cfg, err := config.Load(resolvedPath)
	if err != nil || cfg == nil {
		return fmt.Errorf("加载配置文件失败: %w", err)
	}

	nd := strings.TrimSpace(cfg.Server.GetNodeDomain())
	cf := strings.TrimSpace(cfg.Server.CFDNSKey)
	if nd == "" || nd == "node.example.com" || cf == "" || cf == "your_cloudflare_api_token" {
		return fmt.Errorf("缺少有效的服务端域名或 Cloudflare API Token（server.node_domain / server.cf_dns_key）：请先运行「singctl sr init」完成向导初始化（或运行「singctl sr cf-token <token>」设置 Token）")
	}

	if cfg.Server.EnsureWebAdminCredentials() {
		_ = config.Save(resolvedPath, cfg)
	}

	if _, err := deploy.RunPreflight(cfg, true); err != nil {
		logger.Warn("预检发现警告: %v", err)
	}
	if err := deploy.DeployCommonWithConfig(cfg); err != nil {
		return err
	}
	if err := deploy.DeployWarp(); err != nil {
		return err
	}
	if cfg.Server.WebTerminal.Enabled {
		logger.Info("检测到配置已启用 Web 终端，正在前置准备 mTLS 证书与终端服务...")
		if _, tErr := terminal.Install(cfg, resolvedPath, terminal.InstallOptions{SkipCaddyDeploy: true}); tErr != nil {
			logger.Warn("前置恢复 Web 终端警告 (Caddy 将自动安全降级保护网关): %v", tErr)
		} else if refreshed, lErr := config.Load(resolvedPath); lErr == nil && refreshed != nil {
			cfg = refreshed
		}
	}
	if err := deploy.DeployCaddy(cfg); err != nil {
		return err
	}
	sbs, err := deploy.NewSingBoxServer(cfg)
	if err != nil {
		return err
	}
	_ = sbs.LoadExistingCredentials()
	if err := sbs.DeploySingbox(); err != nil {
		return err
	}

	sbt := deploy.NewSubstore(cfg, "")
	sbt.ConfigPath = resolvedPath
	if err := sbt.DeploySubstore(); err != nil {
		return err
	}

	if err := sbt.UpdateSubstoreConfig(sbs); err != nil {
		logger.Warn("SubHub config update failed!")
		return err
	}

	if err := installServerUIService(resolvedPath); err != nil {
		logger.Warn("安装服务端管理面板服务警告: %v", err)
	}
	showUnifiedInstallSummary(cfg, sbs, sbt)
	return nil
}

func newUninstallServerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "卸载服务端组件 / Uninstall server components (caddy|singbox|warp)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				logger.Info("Uninstalling all server components...")
				_ = uninstallServerUIService()

				if err := deploy.UninstallCaddy(); err != nil {
					logger.Warn("Failed to uninstall Caddy: %v", err)
				}
				if err := deploy.UninstallSingbox(); err != nil {
					logger.Warn("Failed to uninstall sing-box: %v", err)
				}
				if err := deploy.UninstallSubstore(); err != nil {
					logger.Warn("Failed to uninstall SubHub: %v", err)
				}
				if err := deploy.UninstallWarp(); err != nil {
					logger.Warn("Failed to uninstall WARP: %v", err)
				}
				logger.Success("All specified server components have been uninstalled.")
				return nil
			}

			target := args[0]
			comp, resErr := deploy.ServerRegistry().Resolve(target)
			if resErr != nil {
				return fmt.Errorf("unknown target: %s (must be caddy, singbox, or warp)", target)
			}
			life, ok := comp.(component.ServerLifecycle)
			if !ok {
				return fmt.Errorf("unknown target: %s (must be caddy, singbox, or warp)", target)
			}
			return life.UninstallServer()
		},
	}
	return cmd
}

func NewServerCmd(configPath string, version ...string) *cobra.Command {
	ver := "dev"
	if len(version) > 0 && strings.TrimSpace(version[0]) != "" {
		ver = strings.TrimSpace(version[0])
	}
	cmd := &cobra.Command{
		Use:     "server",
		Aliases: []string{"sr"},
		Short:   "服务端: singbox服务端部署命令(简写singctl sr)",
	}

	cmd.AddCommand(newInitServerCmd(configPath))
	cmd.AddCommand(newPreflightServerCmd(configPath))
	cmd.AddCommand(newInstallServerCmd(configPath, ver))
	cmd.AddCommand(NewReinstallServerCmd(configPath))
	cmd.AddCommand(newUninstallServerCmd())
	cmd.AddCommand(newSniCmd(configPath))
	cmd.AddCommand(NewCfTokenCmd(configPath))
	cmd.AddCommand(newResetServerCmd(configPath))
	cmd.AddCommand(NewSyncServerCmd(configPath))
	cmd.AddCommand(NewInfoServerCmd(configPath))
	cmd.AddCommand(NewTerminalCmd(configPath))
	cmd.AddCommand(NewServerWebCmd(configPath, ver))
	cmd.AddCommand(newServerSubCmd(configPath, ver))
	cmd.AddCommand(newServerTopCmd())
	cmd.AddCommand(NewFleetCmd(configPath))
	cmd.AddCommand(NewNetCmd(configPath))
	cmd.AddCommand(newServerDoctorCmd(configPath))
	cmd.AddCommand(newServerHealCmd(configPath, ver))
	cmd.AddCommand(newMaskSiteCmd(configPath))
	cmd.AddCommand(newServerUpdateCmd(configPath))
	cmd.AddCommand(newServerCheckCmd(configPath))
	cmd.AddCommand(newServerWarpCtlCmd(configPath))
	return cmd
}

func newServerCheckCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:     "check-update [component]",
		Aliases: []string{"checkver", "cu"},
		Short:   "检查外部核心组件远端是否有新版本 / Check latest remote versions (singbox|caddy|warp)",
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "singbox"
			if len(args) > 0 {
				target = args[0]
			}
			resolvedPath := resolveConfigPath(cmd, configPath)
			cfg, err := config.Load(resolvedPath)
			if err != nil {
				return fmt.Errorf("无法加载配置文件: %w", err)
			}

			res, err := deploy.CheckComponentUpdate(target, cfg)
			if err != nil {
				return err
			}
			if res.HasUpdate {
				logger.Warn("[%s] 发现新版本: v%s (当前本地: v%s)，可运行 'singctl sr update %s' 进行升级", res.DisplayName, res.LatestVersion, res.CurrentVersion, res.Component)
			} else {
				logger.Success("[%s] %s", res.DisplayName, res.Message)
			}
			return nil
		},
	}
}

func newServerUpdateCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:     "update [component]",
		Aliases: []string{"upgrade", "up"},
		Short:   "平滑升级外部核心组件 / Smooth upgrade server components (singbox|caddy|warp|all)",
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) > 0 {
				target = args[0]
			}
			resolvedPath := resolveConfigPath(cmd, configPath)
			cfg, err := config.Load(resolvedPath)
			if err != nil {
				return fmt.Errorf("无法加载配置文件: %w", err)
			}

			logger.Info("开始执行核心组件平滑升级: %s ...", target)
			results, err := deploy.UpgradeComponent(target, cfg)
			if err != nil {
				return err
			}

			for _, r := range results {
				if r.OldVersion != "" && r.OldVersion != r.NewVersion {
					logger.Success("[%s] 已成功从 %s 升级至 %s", r.DisplayName, r.OldVersion, r.NewVersion)
				} else {
					logger.Success("[%s] %s", r.DisplayName, r.Message)
				}
			}
			return nil
		},
	}
}

func newServerDoctorCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:     "doctor",
		Aliases: []string{"doc", "check"},
		Short:   "全链路健康体检与故障自检 / Full-stack health check and diagnostics",
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPath := resolveConfigPath(cmd, configPath)
			cfg, err := config.Load(resolvedPath)
			if err != nil {
				return fmt.Errorf("无法加载配置文件: %w", err)
			}
			report := doctor.RunServerDoctor(cfg)
			doctor.PrintDoctorReport(report)
			return nil
		},
	}
}

func resolveConfigPath(cmd *cobra.Command, fallback string) string {
	if f := cmd.Flag("config"); f != nil && f.Value.String() != "" {
		return f.Value.String()
	}
	if f := cmd.InheritedFlags().Lookup("config"); f != nil && f.Value.String() != "" {
		return f.Value.String()
	}
	return fallback
}
