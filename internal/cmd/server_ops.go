//go:build !lite

package cmd

import (
	"fmt"
	"os"
	"strings"

	"singctl/internal/common/tui"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/deploy/masksite"
	"singctl/internal/logger"

	"github.com/spf13/cobra"
)

func newMaskSiteCmd(configPath string) *cobra.Command {
	var regen bool
	cmd := &cobra.Command{
		Use:     "mask-site",
		Aliases: []string{"mask", "camouflage"},
		Short:   "管理或重新生成 Caddy 伪装回落博客 / Manage or regenerate camouflage mask blog",
		RunE: func(cmd *cobra.Command, args []string) error {
			if regen || (len(args) > 0 && args[0] == "regen") {
				meta, err := deploy.RegenerateMaskSite()
				if err != nil {
					return err
				}
				logger.Success("Camouflage site regenerated successfully:")
				logger.Info("  Title:    %s", meta.BlogTitle)
				logger.Info("  Author:   %s (%s)", meta.AuthorName, meta.AuthorRole)
				logger.Info("  Category: %s", meta.Category)
				logger.Info("  Articles: %d posts generated", meta.ArticleCount)
				return nil
			}

			metaJson := masksite.ReadExistingMeta(constant.MaskSiteDir)
			if metaJson != "" {
				logger.Info("Current camouflage site metadata:\n%s", metaJson)
			} else {
				logger.Info("Camouflage site directory: %s", constant.MaskSiteDir)
			}
			logger.Info("To regenerate a brand new randomized persona and articles, run: singctl sr mask-site --regen")
			return nil
		},
	}
	cmd.Flags().BoolVarP(&regen, "regen", "r", false, "随机重新生成高熵伪装站点 (Randomly regenerate high-entropy camouflage blog)")
	return cmd
}

// NewCfTokenCmd creates the cf-token command for rotating Cloudflare API token
func NewCfTokenCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:     "cf-token <token>",
		Aliases: []string{"cf", "token", "cftoken"},
		Short:   "轮换 Cloudflare API Token 并重启 Caddy / Rotate Cloudflare API token and restart Caddy",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			newToken := strings.TrimSpace(args[0])
			if newToken == "" {
				return fmt.Errorf("cloudflare api token cannot be empty")
			}

			resolvedPath := resolveConfigPath(cmd, configPath)
			cfg, err := config.Load(resolvedPath)
			if err != nil {
				return fmt.Errorf("failed to load config: %w", err)
			}

			cfg.Server.CFDNSKey = newToken
			if err := config.Save(resolvedPath, cfg); err != nil {
				return fmt.Errorf("failed to save config: %w", err)
			}
			logger.Info("Cloudflare API token updated in config (%s)", resolvedPath)

			if err := deploy.RotateCloudflareToken(cfg); err != nil {
				return fmt.Errorf("failed to rotate cloudflare token: %w", err)
			}

			logger.Success("Cloudflare API token rotated successfully.")
			return nil
		},
	}
}

func newResetServerCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:   "reset [target]",
		Short: "重置服务端凭证并更新订阅 / Reset server credentials and update SubHub (sb|singbox)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "sb"
			if len(args) > 0 {
				target = args[0]
			}

			switch target {
			case "sb", "singbox":
				resolvedPath := resolveConfigPath(cmd, configPath)
				return resetSingboxCredentials(resolvedPath)
			default:
				return fmt.Errorf("unknown target: %s (must be sb or singbox)", target)
			}
		},
	}
}

func resetSingboxCredentials(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	if cfg.Server.GetNodeDomain() == "" {
		return fmt.Errorf("server.node_domain (or sb_domain) is required in config (%s)", configPath)
	}

	if deploy.UpgradeLegacyMtlsConfig(cfg) {
		if sErr := config.Save(configPath, cfg); sErr == nil {
			logger.Info("已将 singctl.yaml 中的 web_terminal.mtls_ca 平滑收敛至 %s", cfg.Server.WebTerminal.MtlsCA)
		}
	}

	logger.Info("Resetting sing-box server credentials for domain: %s...", cfg.Server.GetNodeDomain())

	sbs, err := deploy.NewSingBoxServer(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize sing-box server: %w", err)
	}

	if err := sbs.ResetCredentials(); err != nil {
		return fmt.Errorf("failed to reset sing-box credentials: %w", err)
	}

	sbt := deploy.NewSubstore(cfg, "")
	if err := sbt.UpdateSubstoreConfig(sbs); err != nil {
		logger.Warn("SubHub config update failed: %v", err)
		return fmt.Errorf("failed to update substore config: %w", err)
	}

	logger.Success("Sing-box credentials reset and SubHub subscriptions updated successfully.")
	return nil
}

func newSniCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:   "sni <domain>",
		Short: "更新 Reality SNI 域名 / Update Reality SNI domain and reload services",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			newSni := args[0]

			resolvedPath := resolveConfigPath(cmd, configPath)
			cfg, err := config.Load(resolvedPath)
			if err != nil {
				return fmt.Errorf("failed to load config: %w", err)
			}
			cfg.Server.Sni = newSni
			if err := config.Save(resolvedPath, cfg); err != nil {
				return fmt.Errorf("failed to save config: %w", err)
			}
			logger.Info("SNI updated to %s in config", newSni)

			if err := deploy.DeployCaddy(cfg); err != nil {
				return fmt.Errorf("caddy update failed: %w", err)
			}

			sbs, err := deploy.NewSingBoxServer(cfg)
			if err != nil {
				return err
			}
			if err := sbs.LoadExistingCredentials(); err != nil {
				logger.Warn("Could not load existing credentials, new ones will be generated: %v", err)
			}
			if err := sbs.DeploySingbox(); err != nil {
				return fmt.Errorf("sing-box update failed: %w", err)
			}

			sbt := deploy.NewSubstore(cfg, "")
			if err := sbt.UpdateSubstoreConfig(sbs); err != nil {
				logger.Warn("SubHub config update failed (non-fatal): %v", err)
			}

			logger.Success("SNI updated successfully to: %s", newSni)
			return nil
		},
	}
}

// NewSyncServerCmd creates the command to sync latest server config to sing-box, Caddyfile, and SubHub.
func NewSyncServerCmd(configPath string) *cobra.Command {
	var restart bool
	var tag string

	cmd := &cobra.Command{
		Use:     "sync",
		Aliases: []string{"ss"},
		Short:   "同步最新配置到本机节点、Caddy与SubHub / Sync latest server config to sing-box, Caddy, and SubHub",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolvedPath := resolveConfigPath(cmd, configPath)
			return syncNodeToSubstore(resolvedPath, restart, tag)
		},
	}

	cmd.Flags().BoolVarP(&restart, "restart", "r", true, "同步后自动重启 SubHub 服务保证缓存刷新 / Restart SubHub service after sync")
	cmd.Flags().StringVarP(&tag, "tag", "t", "", "节点名称/地区代号 (例如: los, sg)，若指定则同步更新并持久化到配置文件")
	return cmd
}

func syncNodeToSubstore(configPath string, restart bool, tag string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	if tag != "" {
		cfg.Server.NodeTag = tag
		if curData, rErr := os.ReadFile(configPath); rErr == nil {
			_ = config.MigrateConfig(configPath, curData)
		}
	}

	if cfg.Server.GetNodeDomain() == "" {
		return fmt.Errorf("server.node_domain (or sb_domain) is required in config (%s)", configPath)
	}

	if deploy.UpgradeLegacyMtlsConfig(cfg) {
		if sErr := config.Save(configPath, cfg); sErr == nil {
			logger.Info("已将 singctl.yaml 中的 web_terminal.mtls_ca 平滑收敛至 %s", cfg.Server.WebTerminal.MtlsCA)
		}
	}

	logger.Info("正在从本地 sing-box 配置文件读取实际节点凭证与参数...")

	sbs, err := deploy.NewSingBoxServer(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize sing-box server: %w", err)
	}

	if err := sbs.LoadExistingCredentials(); err != nil {
		return fmt.Errorf("failed to load existing sing-box credentials: %w", err)
	}

	_ = deploy.SyncCaddyfile(cfg)

	sbt := deploy.NewSubstore(cfg, "")
	sbt.SkipRestart = !restart
	if err := sbt.UpdateSubstoreConfig(sbs); err != nil {
		return fmt.Errorf("failed to update substore config: %w", err)
	}

	logger.Success("最新节点信息已成功同步至 SubHub！")
	fmt.Println("\n========================================================")
	fmt.Println("📡 已同步至 SubHub 的节点配置:")
	fmt.Printf("• Hysteria 2:    %s\n", sbs.ShareLinkHy2)
	fmt.Printf("• VLESS Reality: %s\n", sbs.ShareLinkVless)
	fmt.Println("========================================================")
	return nil
}

// NewInfoServerCmd creates the command to display server configuration, web admin panel, and node share links.
func NewInfoServerCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:     "info",
		Aliases: []string{"show", "status-info", "i"},
		Short:   "查看服务端核心配置、专属管理面板与节点订阅信息 / View server status, web admin panel and subscription info",
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPath := resolveConfigPath(cmd, configPath)
			return showServerInfo(resolvedPath)
		},
	}
}

func showServerInfo(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	if cfg.Server.GetNodeDomain() == "" {
		return fmt.Errorf("server.node_domain (or sb_domain) is required in config (%s)", configPath)
	}

	if deploy.UpgradeLegacyMtlsConfig(cfg) {
		if sErr := config.Save(configPath, cfg); sErr == nil {
			logger.Info("已将 singctl.yaml 中的 web_terminal.mtls_ca 平滑收敛至 %s", cfg.Server.WebTerminal.MtlsCA)
		}
	}

	if cfg.Server.EnsureWebAdminCredentials() {
		_ = config.Save(configPath, cfg)
	}

	sbs, err := deploy.NewSingBoxServer(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize sing-box server: %w", err)
	}

	if err := sbs.LoadExistingCredentials(); err != nil {
		logger.Warn("未能从现有 sing-box 配置文件加载凭证: %v", err)
	}

	sbt := deploy.NewSubstore(cfg, "")
	ShowUnifiedServerPanel(cfg, sbs, sbt, "📌 SingCtl 服务端核心配置与连接信息")
	return nil
}

func showUnifiedInstallSummary(cfg *config.Config, sbs *deploy.SingBoxServer, sbt *deploy.Substore) {
	ShowUnifiedServerPanelInRail(cfg, sbs, sbt, "🎉 SingCtl 服务端全组件部署成功！", true)
}

func ShowUnifiedServerPanel(cfg *config.Config, sbs *deploy.SingBoxServer, sbt *deploy.Substore, title string) {
	ShowUnifiedServerPanelInRail(cfg, sbs, sbt, title, false)
}

// ShowUnifiedServerPanelInRail 使用统一 Clack 导轨展示服务端运行状态与连接凭证；
// inRail=true 时承接前置向导/进度导轨，避免重复起笔 ╭─。
func ShowUnifiedServerPanelInRail(cfg *config.Config, sbs *deploy.SingBoxServer, sbt *deploy.Substore, title string, inRail bool) {
	domain := cfg.Server.GetSubstoreDomain()
	if domain == "" {
		domain = cfg.Server.GetNodeDomain()
	}
	adminPath := cfg.Server.GetWebAdminPath()
	adminURL := ""
	if domain != "" && adminPath != "" {
		adminURL = fmt.Sprintf("https://%s%s/", domain, adminPath)
	}

	subURL := ""
	if sbt != nil {
		subURL = sbt.GetSubscriptionURL()
	} else if domain != "" {
		subURL = fmt.Sprintf("https://%s/api/substore/download/singctl", domain)
	}

	versions := deploy.GetCoreServiceVersions()
	caddyVer := versions["caddy"]
	if caddyVer != "" {
		caddyVer = "v" + caddyVer
	} else {
		caddyVer = "已就绪"
	}

	sbVer := versions["singbox"]
	if sbVer != "" {
		sbVer = "v" + sbVer
	} else {
		sbVer = "已就绪"
	}

	ssVer := versions["subhub"]
	if ssVer != "" {
		ssVer = "v" + ssVer
	} else {
		ssVer = "已就绪"
	}

	warpVer := versions["warp"]
	if warpVer != "" {
		warpVer = "v" + warpVer
	} else {
		warpVer = "已就绪"
	}

	ui := tui.New(nil, os.Stdout)
	if inRail {
		ui.Done(title, "四核服务端与专属 Web 控制台已就绪")
	} else {
		ui.Banner(title, "四核服务端与专属 Web 控制台已就绪")
	}

	ui.SummaryCard("核心组件运行状态", [][2]string{
		{"Caddy " + caddyVer, "TLS 证书申请成功，443 端口反代已就绪"},
		{"sing-box " + sbVer, "VLESS Reality & Hysteria 2 双协议已启动"},
		{"SubHub " + ssVer, "Go 原生多协议订阅聚合转换已就绪 (端口 3001)"},
		{"WARP " + warpVer, "本地分流出口已就绪 (端口 40000)"},
	})

	adminRows := make([][2]string, 0, 5)
	if adminURL != "" {
		adminRows = append(adminRows, [2]string{"访问链接", ui.Link(adminURL, adminURL)})
	} else {
		adminRows = append(adminRows, [2]string{"访问链接", "[未配置后台路径]"})
	}
	adminRows = append(adminRows, [2]string{"管理账号", cfg.Server.GetWebAdminUsername()})
	if config.IsHashedPassword(cfg.Server.GetWebAdminPassword()) {
		adminRows = append(adminRows, [2]string{"登录密码", "[已加密保护] (已确认保存并完成 bcrypt 单向加密)"})
	} else {
		adminRows = append(adminRows, [2]string{"登录密码", ui.Highlight(cfg.Server.GetWebAdminPassword()) + " (登录后可修改)"})
		adminRows = append(adminRows, [2]string{"安全提示", ui.Danger("请立即把密码写入密码管理器，终端记录会保留该明文")})
	}
	adminRows = append(adminRows, [2]string{"安全机制", "Cookie 认证 · 公网端口关闭 · 防爆破 3 次错封 IP"})
	ui.SummaryCard("专属管理控制台 (核心 Web 后台入口)", adminRows)

	resolvedSubURL := subURL
	if resolvedSubURL == "" {
		resolvedSubURL = fmt.Sprintf("https://%s/api/substore/download/singctl", domain)
	}
	ui.SummaryCard("客户端全平台聚合订阅", [][2]string{
		{"订阅地址", ui.Link(resolvedSubURL, resolvedSubURL)},
		{"快速导入", "登录上述后台即可一键导入 Shadowrocket / Clash Verge / sing-box"},
	})

	if sbs != nil && (sbs.ShareLinkHy2 != "" || sbs.ShareLinkVless != "") {
		ui.CopyableBlock("服务端节点直连分享链接 (三击整行完整复制)", [][2]string{
			{"Hysteria 2", sbs.ShareLinkHy2},
			{"VLESS Reality", sbs.ShareLinkVless},
		})
	}

	fallbackRows := make([][2]string, 0, 3)
	if serverIP := cfg.Server.GetServerIP(); serverIP != "" {
		ipURL := fmt.Sprintf("https://%s", deploy.FormatIPForCaddy(serverIP))
		fallbackRows = append(fallbackRows, [2]string{"公网 IP 直连", ui.Link(ipURL, ipURL) + " (原生 IP 证书)"})
	}
	if nodeDomain := cfg.Server.GetNodeDomain(); nodeDomain != "" {
		ndURL := fmt.Sprintf("https://%s", nodeDomain)
		fallbackRows = append(fallbackRows, [2]string{"节点域名伪装", ui.Link(ndURL, ndURL)})
	}
	if cfg.Server.WebTerminal.Enabled && cfg.Server.WebTerminal.Path != "" {
		terminalDomain := cfg.Server.GetNodeDomain()
		if terminalDomain == "" {
			terminalDomain = cfg.Server.GetSubstoreDomain()
		}
		if terminalDomain != "" {
			termURL := fmt.Sprintf("https://%s%s/", terminalDomain, cfg.Server.WebTerminal.Path)
			fallbackRows = append(fallbackRows, [2]string{"Web 运维终端", ui.Link(termURL, termURL) + " (mTLS 双向认证)"})
		}
	}
	if len(fallbackRows) > 0 {
		ui.SummaryCard("伪装回落与辅助入口", fallbackRows)
	}

	ui.SummaryCard("核心运维常用命令", [][2]string{
		{"singctl sr top", "实时流量与分流雷达"},
		{"singctl doctor", "全链路健康体检"},
		{"singctl sr info", "查看控制台与订阅信息"},
		{"singctl fleet", "多节点全球舰队管控 (list|sync|doctor|reset|update)"},
		{"singctl sr update", "一键平滑升级组件 ([component|all])"},
		{"singctl sr web unban", "一键解封受限 IP ([IP|all])"},
	})
	ui.Outro("全部操作已完成，祝使用愉快！")
}
