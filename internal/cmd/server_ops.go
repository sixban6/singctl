//go:build !lite

package cmd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"singctl/internal/common/tui"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/deploy/masksite"
	"singctl/internal/heal"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/telemetry"

	"github.com/spf13/cobra"
)

func newMaskSiteCmd(_ string) *cobra.Command {
	var regen bool
	cmd := newCmd("mask-site", []string{"mask", "camouflage"}, "管理或重新生成 Caddy 伪装回落博客 / Manage or regenerate camouflage mask blog", nil, func(_ *cobra.Command, args []string) error {
		if regen || (len(args) > 0 && args[0] == "regen") {
			meta, err := deploy.RegenerateMaskSite()
			if err != nil {
				return err
			}
			logger.Success("Camouflage site regenerated successfully:")
			logger.Info("  Title:    %s\n  Author:   %s (%s)\n  Category: %s\n  Articles: %d posts generated", meta.BlogTitle, meta.AuthorName, meta.AuthorRole, meta.Category, meta.ArticleCount)
			return nil
		}
		if metaJson := masksite.ReadExistingMeta(constant.MaskSiteDir); metaJson != "" {
			logger.Info("Current camouflage site metadata:\n%s", metaJson)
		} else {
			logger.Info("Camouflage site directory: %s", constant.MaskSiteDir)
		}
		logger.Info("To regenerate a brand new randomized persona and articles, run: singctl sr mask-site --regen")
		return nil
	})
	cmd.Flags().BoolVarP(&regen, "regen", "r", false, "随机重新生成高熵伪装站点 (Randomly regenerate high-entropy camouflage blog)")
	return cmd
}

// NewCfTokenCmd creates the cf-token command for rotating Cloudflare API token.
func NewCfTokenCmd(configPath string) *cobra.Command {
	return cfgLeaf("cf-token <token>", []string{"cf", "token", "cftoken"}, "轮换 Cloudflare API Token 并重启 Caddy / Rotate Cloudflare API token and restart Caddy", configPath, cobra.ExactArgs(1), func(_ *cobra.Command, cfg *config.Config, resolvedPath string, args []string) error {
		newToken := strings.TrimSpace(args[0])
		if newToken == "" {
			return fmt.Errorf("cloudflare api token cannot be empty")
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
	})
}

func loadValidatedServerNodeCfg(configPath string) (*config.Config, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}
	if cfg.Server.GetNodeDomain() == "" {
		return nil, fmt.Errorf("server.node_domain (or sb_domain) is required in config (%s)", configPath)
	}
	if deploy.UpgradeLegacyMtlsConfig(cfg) {
		if sErr := config.Save(configPath, cfg); sErr == nil {
			logger.Info("已将 singctl.yaml 中的 web_terminal.mtls_ca 平滑收敛至 %s", cfg.Server.WebTerminal.MtlsCA)
		}
	}
	return cfg, nil
}

func newResetServerCmd(configPath string) *cobra.Command {
	return newCmd("reset [target]", nil, "重置服务端凭证并更新订阅 / Reset server credentials and update SubHub (sb|singbox)", cobra.MaximumNArgs(1), func(cmd *cobra.Command, args []string) error {
		target := "sb"
		if len(args) > 0 {
			target = args[0]
		}
		if target != "sb" && target != "singbox" {
			return fmt.Errorf("unknown target: %s (must be sb or singbox)", target)
		}
		cfg, err := loadValidatedServerNodeCfg(resolveConfigFlag(cmd, configPath))
		if err != nil {
			return err
		}
		logger.Info("Resetting sing-box server credentials for domain: %s...", cfg.Server.GetNodeDomain())
		sbs, err := deploy.NewSingBoxServer(cfg)
		if err != nil {
			return fmt.Errorf("failed to initialize sing-box server: %w", err)
		}
		if err := sbs.ResetCredentials(); err != nil {
			return fmt.Errorf("failed to reset sing-box credentials: %w", err)
		}
		if err := deploy.NewSubstore(cfg, "").UpdateSubstoreConfig(sbs); err != nil {
			logger.Warn("SubHub config update failed: %v", err)
			return fmt.Errorf("failed to update substore config: %w", err)
		}
		logger.Success("Sing-box credentials reset and SubHub subscriptions updated successfully.")
		return nil
	})
}

func newSniCmd(configPath string) *cobra.Command {
	return cfgLeaf("sni <domain>", nil, "更新 Reality SNI 域名 / Update Reality SNI domain and reload services", configPath, cobra.ExactArgs(1), func(_ *cobra.Command, cfg *config.Config, resolvedPath string, args []string) error {
		newSni := args[0]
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
		if err := deploy.NewSubstore(cfg, "").UpdateSubstoreConfig(sbs); err != nil {
			logger.Warn("SubHub config update failed (non-fatal): %v", err)
		}
		logger.Success("SNI updated successfully to: %s", newSni)
		return nil
	})
}

// NewSyncServerCmd creates the command to sync latest server config to sing-box, Caddyfile, and SubHub.
func NewSyncServerCmd(configPath string) *cobra.Command {
	var restart bool
	var tag string
	cmd := newCmd("sync", []string{"ss"}, "同步最新配置到本机节点、Caddy与SubHub / Sync latest server config to sing-box, Caddy, and SubHub", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		resolvedPath := resolveConfigFlag(cmd, configPath)
		if tag != "" {
			if cfg, err := config.Load(resolvedPath); err == nil && cfg != nil {
				cfg.Server.NodeTag = tag
				if curData, rErr := os.ReadFile(resolvedPath); rErr == nil {
					_ = config.MigrateConfig(resolvedPath, curData)
				}
			}
		}
		cfg, err := loadValidatedServerNodeCfg(resolvedPath)
		if err != nil {
			return err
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
		fmt.Printf("\n========================================================\n📡 已同步至 SubHub 的节点配置:\n• Hysteria 2:    %s\n• VLESS Reality: %s\n========================================================\n", sbs.ShareLinkHy2, sbs.ShareLinkVless)
		return nil
	})
	cmd.Flags().BoolVarP(&restart, "restart", "r", true, "同步后自动重启 SubHub 服务保证缓存刷新 / Restart SubHub service after sync")
	cmd.Flags().StringVarP(&tag, "tag", "t", "", "节点名称/地区代号 (例如: los, sg)，若指定则同步更新并持久化到配置文件")
	return cmd
}

// NewInfoServerCmd creates the command to display server configuration, web admin panel, and node share links.
func NewInfoServerCmd(configPath string) *cobra.Command {
	return newCmd("info", []string{"show", "status-info", "i"}, "查看服务端核心配置、专属管理面板与节点订阅信息 / View server status, web admin panel and subscription info", nil, func(cmd *cobra.Command, _ []string) error {
		resolvedPath := resolveConfigFlag(cmd, configPath)
		cfg, err := loadValidatedServerNodeCfg(resolvedPath)
		if err != nil {
			return err
		}
		if cfg.Server.EnsureWebAdminCredentials() {
			_ = config.Save(resolvedPath, cfg)
		}
		sbs, err := deploy.NewSingBoxServer(cfg)
		if err != nil {
			return fmt.Errorf("failed to initialize sing-box server: %w", err)
		}
		if err := sbs.LoadExistingCredentials(); err != nil {
			logger.Warn("未能从现有 sing-box 配置文件加载凭证: %v", err)
		}
		ShowUnifiedServerPanel(cfg, sbs, deploy.NewSubstore(cfg, ""), "📌 SingCtl 服务端核心配置与连接信息")
		return nil
	})
}

func showUnifiedInstallSummary(cfg *config.Config, sbs *deploy.SingBoxServer, sbt *deploy.Substore) {
	ShowUnifiedServerPanelInRail(cfg, sbs, sbt, "🎉 SingCtl 服务端全组件部署成功！", true)
}

func ShowUnifiedServerPanel(cfg *config.Config, sbs *deploy.SingBoxServer, sbt *deploy.Substore, title string) {
	ShowUnifiedServerPanelInRail(cfg, sbs, sbt, title, false)
}

// ShowUnifiedServerPanelInRail 使用统一 Clack 导轨展示服务端运行状态与连接凭证。
func ShowUnifiedServerPanelInRail(cfg *config.Config, sbs *deploy.SingBoxServer, sbt *deploy.Substore, title string, inRail bool) {
	domain := cmp.Or(cfg.Server.GetSubstoreDomain(), cfg.Server.GetNodeDomain())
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
	verLabel := func(k string) string {
		if v := versions[k]; v != "" {
			return "v" + v
		}
		return "已就绪"
	}

	ui := tui.New(nil, os.Stdout)
	if inRail {
		ui.Done(title, "四核服务端与专属 Web 控制台已就绪")
	} else {
		ui.Banner(title, "四核服务端与专属 Web 控制台已就绪")
	}
	ui.SummaryCard("核心组件运行状态", [][2]string{
		{"Caddy " + verLabel("caddy"), "TLS 证书申请成功，443 端口反代已就绪"},
		{"sing-box " + verLabel("singbox"), "VLESS Reality & Hysteria 2 双协议已启动"},
		{"SubHub " + verLabel("subhub"), "Go 原生多协议订阅聚合转换已就绪 (端口 3001)"},
		{"WARP " + verLabel("warp"), "本地分流出口已就绪 (端口 40000)"},
	})
	adminRows := make([][2]string, 0, 5)
	if adminURL != "" {
		adminRows = append(adminRows, [2]string{"访问链接", ui.Link(adminURL, adminURL)})
	} else {
		adminRows = append(adminRows, [2]string{"访问链接", "[未配置后台路径]"})
	}
	adminRows = append(adminRows, [2]string{"管理账号", cfg.Server.GetWebAdminUsername()})
	if pw := cfg.Server.GetWebAdminPassword(); config.IsHashedPassword(pw) {
		adminRows = append(adminRows, [2]string{"登录密码", "[已加密保护] (已确认保存并完成 bcrypt 单向加密)"})
	} else {
		adminRows = append(adminRows,
			[2]string{"登录密码", ui.Highlight(pw) + " (登录后可修改)"},
			[2]string{"安全提示", ui.Danger("请立即把密码写入密码管理器，终端记录会保留该明文")},
		)
	}
	adminRows = append(adminRows, [2]string{"安全机制", "Cookie 认证 · 公网端口关闭 · 防爆破 3 次错封 IP"})
	ui.SummaryCard("专属管理控制台 (核心 Web 后台入口)", adminRows)

	resolvedSubURL := cmp.Or(subURL, fmt.Sprintf("https://%s/api/substore/download/singctl", domain))
	ui.SummaryCard("客户端全平台聚合订阅", [][2]string{
		{"订阅地址", ui.Link(resolvedSubURL, resolvedSubURL)},
		{"快速导入", "登录上述后台即可一键导入 Shadowrocket / Clash Verge / sing-box"},
	})
	if sbs != nil && (sbs.ShareLinkHy2 != "" || sbs.ShareLinkVless != "") {
		ui.CopyableBlock("服务端节点直连分享链接 (三击整行完整复制)", [][2]string{
			{"Hysteria 2", sbs.ShareLinkHy2}, {"VLESS Reality", sbs.ShareLinkVless},
		})
	}
	var fallbackRows [][2]string
	if serverIP := cfg.Server.GetServerIP(); serverIP != "" {
		ipURL := fmt.Sprintf("https://%s", deploy.FormatIPForCaddy(serverIP))
		fallbackRows = append(fallbackRows, [2]string{"公网 IP 直连", ui.Link(ipURL, ipURL) + " (原生 IP 证书)"})
	}
	if nodeDomain := cfg.Server.GetNodeDomain(); nodeDomain != "" {
		ndURL := fmt.Sprintf("https://%s", nodeDomain)
		fallbackRows = append(fallbackRows, [2]string{"节点域名伪装", ui.Link(ndURL, ndURL)})
	}
	if cfg.Server.WebTerminal.Enabled && cfg.Server.WebTerminal.Path != "" {
		if td := cmp.Or(cfg.Server.GetNodeDomain(), cfg.Server.GetSubstoreDomain()); td != "" {
			termURL := fmt.Sprintf("https://%s%s/", td, cfg.Server.WebTerminal.Path)
			fallbackRows = append(fallbackRows, [2]string{"Web 运维终端", ui.Link(termURL, termURL) + " (mTLS 双向认证)"})
		}
	}
	if len(fallbackRows) > 0 {
		ui.SummaryCard("伪装回落与辅助入口", fallbackRows)
	}
	ui.SummaryCard("核心运维常用命令", [][2]string{
		{"singctl sr top", "实时流量与分流雷达"}, {"singctl doctor", "全链路健康体检"},
		{"singctl sr info", "查看控制台与订阅信息"}, {"singctl fleet", "多节点全球舰队管控 (list|sync|doctor|reset|update)"},
		{"singctl sr update", "一键平滑升级组件 ([component|all])"}, {"singctl sr web unban", "一键解封受限 IP ([IP|all])"},
	})
	ui.Outro("全部操作已完成，祝使用愉快！")
}

func newServerHealCmd(configPath, version string) *cobra.Command {
	var checkOnly, enableTimer, disableTimer, rebootIfNeeded, outputJSON bool
	var schedule, triggerSource string
	cmd := newCmd("heal", []string{"auto-heal", "patch", "sec-heal"}, "自愈  : 三层自动化安全漏洞检测与无感热修复 (核心组件 + 系统安全补丁 + 内核状态)", nil, func(c *cobra.Command, _ []string) error {
		resolvedCfg := resolveConfigFlag(c, configPath)
		if enableTimer || disableTimer || c.Flags().Changed("schedule") {
			cur := heal.Scan(c.Context(), resolvedCfg, version).Policy
			if enableTimer {
				cur.AutoHealEnabled = true
			}
			if disableTimer {
				cur.AutoHealEnabled = false
			}
			if strings.TrimSpace(schedule) != "" {
				cur.Schedule = strings.TrimSpace(schedule)
			}
			if c.Flags().Changed("reboot-if-needed") {
				cur.AutoReboot = rebootIfNeeded
			}
			ts, err := heal.ApplyPolicy(resolvedCfg, cur)
			if err != nil {
				return err
			}
			if !outputJSON {
				if cur.AutoHealEnabled {
					logger.Success("已开启每日自动安全自愈定时守护 (调度周期: %s, systemd active=%v)", ts.Schedule, ts.Active)
				} else {
					logger.Info("已关闭自动安全自愈定时任务。")
				}
			}
			if disableTimer && !checkOnly {
				if outputJSON {
					b, _ := json.Marshal(heal.RunResult{Status: heal.Scan(c.Context(), resolvedCfg, version)})
					fmt.Println(string(b))
				}
				return nil
			}
		}
		if !outputJSON {
			if checkOnly {
				logger.Info("正在扫描三层安全态势（核心服务 / 系统安全补丁 / 内核热状态）...")
			} else {
				logger.Info("正在执行三层自动化安全检测与无感自愈（升级前自动备份校验，异常秒级回滚）...")
			}
		}
		res, err := heal.Run(c.Context(), heal.RunOptions{
			ConfigPath: resolvedCfg, CurrentSingctlVer: version, CheckOnly: checkOnly,
			AllowReboot: rebootIfNeeded, Trigger: cmp.Or(triggerSource, "manual"),
		})
		if err != nil {
			return err
		}
		if outputJSON {
			b, jErr := json.Marshal(res)
			if jErr != nil {
				return jErr
			}
			fmt.Println(string(b))
			return nil
		}
		printHealReport(res, checkOnly)
		if !checkOnly && triggerSource == "timer" && !res.Execution.Success {
			return fmt.Errorf("scheduled heal completed with failures: %s", res.Execution.Summary)
		}
		return nil
	})
	cmd.Flags().BoolVar(&checkOnly, "check", false, "仅扫描三层安全态势，不执行任何写入或升级")
	cmd.Flags().BoolVar(&enableTimer, "enable-timer", false, "安装并启用 systemd 每日凌晨自动安全自愈定时器")
	cmd.Flags().BoolVar(&disableTimer, "disable-timer", false, "停用并移除自动安全自愈定时器")
	cmd.Flags().StringVar(&schedule, "schedule", "", "自定义 systemd OnCalendar 调度时间 (默认 '*-*-* 04:00:00')")
	cmd.Flags().BoolVar(&rebootIfNeeded, "reboot-if-needed", false, "若检测到新内核安全补丁待生效，在修复完成后平滑重启")
	cmd.Flags().BoolVar(&outputJSON, "json", false, "以结构化 JSON 输出报告")
	cmd.Flags().StringVar(&triggerSource, "trigger", "manual", "触发来源标识 (manual|timer|fleet)")
	_ = cmd.Flags().MarkHidden("trigger")
	return cmd
}

func printHealReport(res heal.RunResult, checkOnly bool) {
	st := res.Status
	bar, sep := strings.Repeat("═", 78), strings.Repeat("─", 78)
	fmt.Printf("\n%s\n 🛡️  SingCtl 三层安全自愈中心  |  当前态势: %s\n%s\n [第一层 · 核心代理栈]\n", bar, st.PostureLabel, sep)
	for _, c := range st.Core.Components {
		if !c.Installed {
			continue
		}
		mark := "✓ 最新"
		if c.HasUpdate {
			mark = "↑ 待更新 -> v" + c.LatestVersion
		}
		fmt.Printf("   • %-22s : v%-12s (%s)\n", c.DisplayName, c.CurrentVersion, mark)
	}
	fmt.Println("\n [第二层 · 系统安全补丁与内存动态库]")
	if st.OS.OpenWrtProtected {
		fmt.Printf("   • 发行版环境             : %s (OpenWrt 闪存保护生效)\n", st.OS.Distro)
	} else {
		secDesc := "0 个待装安全补丁 ✓"
		if st.OS.SecurityCount > 0 {
			secDesc = fmt.Sprintf("%d 个待装安全更新 (%s)", st.OS.SecurityCount, strings.Join(st.OS.SecurityUpdates[:min(5, len(st.OS.SecurityUpdates))], ", "))
		}
		staleDesc := "无残留旧版 .so ✓"
		if len(st.OS.StaleServices) > 0 {
			staleDesc = "需热重载: " + strings.Join(st.OS.StaleServices, ", ")
		}
		fmt.Printf("   • 系统安全源 (%-4s)      : %s\n   • 内存动态库 (.so)       : %s\n", cmp.Or(st.OS.PackageManager, "os"), secDesc, staleDesc)
	}
	kernDesc := fmt.Sprintf("运行内核 %s (无需重启 ✓)", cmp.Or(st.Kernel.RunningKernel, "unknown"))
	if st.Kernel.RebootRequired {
		kernDesc = cmp.Or(st.Kernel.RebootReason, "存在待重启生效的内核更新")
	}
	fmt.Printf("\n [第三层 · 系统内核安全状态]\n   • 内核热状态             : %s\n", kernDesc)
	if st.Timer.Supported {
		tState := "未开启 (可执行 'singctl sr heal --enable-timer' 开启凌晨自动巡检)"
		if st.Timer.Enabled {
			tState = fmt.Sprintf("已开启 ✓ (周期: %s | 下次运行: %s)", st.Timer.Schedule, cmp.Or(st.Timer.NextRun, "待调度"))
		}
		fmt.Printf("   • 自动定时守护           : %s\n", tState)
	}
	if !checkOnly && len(res.Execution.Actions) > 0 {
		fmt.Println(sep + "\n [本次自愈执行记录]")
		for _, a := range res.Execution.Actions {
			icon := "✓"
			if !a.Success {
				icon = "✗"
			}
			fmt.Printf("   %s [%s/%s] %s\n", icon, a.Layer, a.Target, a.Message)
		}
	}
	fmt.Println(bar)
	if !checkOnly {
		if res.Execution.Success {
			logger.Success("总结: %s", res.Execution.Summary)
		} else {
			logger.Warn("总结: %s", res.Execution.Summary)
		}
	}
}

func newServerTopCmd() *cobra.Command {
	var once, enable bool
	var interval time.Duration
	var sbConfigPath string
	cmd := newCmd("top", []string{"radar", "stats"}, "实时监控服务端吞吐速率、协议负载与分流去向 / Live server traffic & routing radar", nil, func(cmd *cobra.Command, _ []string) error {
		sbConfigPath = cmp.Or(sbConfigPath, constant.SingBoxConfigFile)
		if enable {
			changed, addr, _, err := telemetry.EnsureConfigTelemetry(sbConfigPath)
			if err != nil {
				return err
			}
			if changed {
				logger.Info("已写入本地流量遥测配置 (%s)，正在重启 sing-box 生效...", addr)
				if err := servicemgr.Detect(nil).Restart(cmd.Context(), "sing-box"); err != nil {
					return fmt.Errorf("重启 sing-box 失败: %w", err)
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
		if fi, err := os.Stdout.Stat(); err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			once = true
		}
		interval = max(interval, 500*time.Millisecond)
		collector := telemetry.NewCollector(sbConfigPath)
		if once {
			first := collector.Collect(cmd.Context())
			if !first.Enabled || !first.Reachable {
				renderTopSnapshot(first, true)
				return nil
			}
			time.Sleep(350 * time.Millisecond)
			renderTopSnapshot(collector.Collect(cmd.Context()), true)
			return nil
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			snap := collector.Collect(ctx)
			fmt.Print("\033[H\033[2J")
			renderTopSnapshot(snap, false)
			if !snap.Enabled {
				return nil
			}
			select {
			case <-ctx.Done():
				fmt.Println("\n已退出实时流量雷达。")
				return nil
			case <-ticker.C:
			}
		}
	})
	cmd.Flags().BoolVarP(&once, "once", "1", false, "输出单帧快照后立即退出 (非交互终端默认开启)")
	cmd.Flags().BoolVar(&enable, "enable", false, "若尚未开启本地遥测则自动无损写入 sing-box 配置并重启生效")
	cmd.Flags().DurationVarP(&interval, "interval", "i", 1500*time.Millisecond, "刷新周期 (例如 1s, 1500ms)")
	cmd.Flags().StringVar(&sbConfigPath, "singbox-config", "", "指定 sing-box 配置文件路径")
	return cmd
}

func renderTopSnapshot(snap telemetry.Snapshot, once bool) {
	bar, sep := strings.Repeat("═", 74), strings.Repeat("─", 74)
	fmt.Printf("%s\n 🚀 SINGCTL 实时流量与分流雷达   [%s]\n%s\n", bar, time.Now().Format("15:04:05"), bar)
	if !snap.Enabled {
		fmt.Printf(" [!] %s\n 💡 运行 'singctl sr top --enable' 或在 Web 面板一键无损开启（不会重置任何节点密码）。\n%s\n", snap.Message, bar)
		return
	}
	if !snap.Reachable {
		fmt.Printf(" [!] %s\n%s\n", snap.Message, bar)
		return
	}
	calcShare := func(a, b int) (int, int) {
		if a+b <= 0 {
			return 0, 0
		}
		pa := (a * 100) / (a + b)
		return pa, 100 - pa
	}
	asciiBar := func(pct, width int) string {
		f := min(max((pct*width)/100, 0), width)
		return strings.Repeat("█", f) + strings.Repeat("░", width-f)
	}
	hy2Pct, realPct := calcShare(snap.Protocols.Hy2Connections, snap.Protocols.RealityConnections)
	dcPct, warpPct := calcShare(snap.Outbounds.DirectConnections, snap.Outbounds.WarpConnections)
	fmt.Printf(" 实时吞吐 : ↑ %-14s   ↓ %-14s   活跃连接: %d 个\n 累计流量 : ↑ %-14s   ↓ %-14s   核心内存: %s\n%s\n 协议分布 : Hysteria2 [%s %3d%%] (%d)  |  Reality [%s %3d%%] (%d)\n 出口分流 : 原生直出  [%s %3d%%] (%d)  |  WARP    [%s %3d%%] (%d)\n%s\n 活跃目标域名 Top 8:\n",
		telemetry.FormatRate(snap.UpBps), telemetry.FormatRate(snap.DownBps), snap.ActiveConnections,
		telemetry.FormatBytes(snap.UploadTotal), telemetry.FormatBytes(snap.DownloadTotal), telemetry.FormatBytes(snap.MemoryBytes), sep,
		asciiBar(hy2Pct, 10), hy2Pct, snap.Protocols.Hy2Connections, asciiBar(realPct, 10), realPct, snap.Protocols.RealityConnections,
		asciiBar(dcPct, 10), dcPct, snap.Outbounds.DirectConnections, asciiBar(warpPct, 10), warpPct, snap.Outbounds.WarpConnections, sep)
	if len(snap.TopDomains) == 0 {
		fmt.Println("   (当前暂无活跃代理连接)")
	} else {
		fmt.Printf("   %-32s %-11s %-8s %5s %10s\n", "TARGET HOST", "PROTOCOL", "OUTBOUND", "CONNS", "TRAFFIC")
		for _, d := range snap.TopDomains {
			fmt.Printf("   %-32s %-11s %-8s %5d %10s\n", truncateRuneText(d.Domain, 30, "..."), d.Protocol, d.Outbound, d.Connections, telemetry.FormatBytes(d.Bytes))
		}
	}
	fmt.Println(bar)
	if !once {
		fmt.Println(" 按 Ctrl+C 退出实时监控")
	}
}
