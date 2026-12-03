// 文件职责：提供客户端双引擎防劫持 DNS (`singctl dns` / `singctl agh`) 与 Tailscale (`singctl tailscale` / `singctl ts`) 子命令。
package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"singctl/internal/adguard"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/singbox"
	"singctl/internal/tailscale"

	"github.com/spf13/cobra"
)

func NewDNSCmd(defaultConfigPath string) *cobra.Command {
	return parentCmd("dns", []string{"agh"},
		"DNS   : 管理客户端双引擎防劫持 DNS (SmartDNS / AdGuard Home) / Manage local anti-hijack DNS",
		"统一管理客户端双引擎防劫持本地 DNS（SmartDNS 极速版 / AdGuard Home 可视版），支持按宿主机内存与闪存自动选型、两阶段零断网原子切换及安全公网运营商 DNS 静默兜底。",
		newDNSInstallCmd(defaultConfigPath), newDNSSwitchCmd(defaultConfigPath),
		newDNSStartCmd(defaultConfigPath), newDNSStopCmd(defaultConfigPath),
		newDNSRestartCmd(defaultConfigPath), newDNSStatusCmd(defaultConfigPath),
		newDNSResetPasswordCmd(defaultConfigPath), newDNSUninstallCmd(defaultConfigPath),
	)
}

func newLocalDNSRegistry(cfg *config.Config, cfgPath string) *localdns.Registry {
	return localdns.NewRegistry(cfg, localdns.EngineDeps{ConfigPath: cfgPath})
}

func syncSingBoxLocalDNSLink(ctx context.Context, cfg *config.Config, useExternal bool) {
	if runtime.GOOS != "linux" {
		return
	}
	dnsPort := 5353
	if cfg != nil {
		dnsPort = cfg.DNS.GetDNSPort()
	}
	fallbackIP := ""
	if !useExternal {
		fallbackIP = singbox.ProbeSafeWANFallbackDNS(nil, nil)
	}
	if _, err := singbox.SyncLiveSingBoxDNSLocalWithFallback(ctx, "", "", useExternal, dnsPort, fallbackIP); err != nil {
		logger.Warn("同步更新 sing-box dns_local 失败: %v", err)
	}
}

func resolveTargetDNSEngine(reg *localdns.Registry, flagEngine string, preferRecommended bool) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(flagEngine))
	if norm == "" || norm == constant.DNSEngineAuto {
		sel := reg.ResolveSelection()
		if preferRecommended {
			return sel.RecommendedEngine, nil
		}
		return sel.ActiveEngine, nil
	}
	if !config.IsValidDNSEngine(norm) {
		return "", fmt.Errorf("不支持的 DNS 引擎 %q（可选: auto / smartdns / adguard）", flagEngine)
	}
	return norm, nil
}

func resolveDNSEngineForCmd(cmd *cobra.Command, defaultCfg, flagEngine string, allowMissingCfg bool) (*config.Config, string, *localdns.Registry, localdns.Engine, string, error) {
	cfg, resolvedPath, err := loadCfgChecked(cmd, defaultCfg)
	if err != nil {
		if !allowMissingCfg {
			return nil, "", nil, nil, "", err
		}
		cfg, resolvedPath = loadCfgOrEmpty(cmd, defaultCfg), resolveConfigFlag(cmd, defaultCfg)
	}
	reg := newLocalDNSRegistry(cfg, resolvedPath)
	target, err := resolveTargetDNSEngine(reg, flagEngine, false)
	if err != nil {
		return nil, "", nil, nil, "", err
	}
	eng, ok := reg.Get(target)
	if !ok {
		return nil, "", nil, nil, "", fmt.Errorf("未找到 DNS 引擎: %s", target)
	}
	return cfg, resolvedPath, reg, eng, target, nil
}

func newDNSInstallCmd(defaultConfigPath string) *cobra.Command {
	var engineFlag, username string
	var nonInteractive, forceDownload, forceLowMemory bool
	cmd := cfgLeaf("install", nil, "按硬件自动选型或指定引擎安装并启用防劫持 DNS / Install and enable anti-hijack DNS", defaultConfigPath, nil, func(cmd *cobra.Command, cfg *config.Config, resolvedPath string, _ []string) error {
		reg := newLocalDNSRegistry(cfg, resolvedPath)
		target, err := resolveTargetDNSEngine(reg, engineFlag, true)
		if err != nil {
			return err
		}
		if eng, ok := reg.Get(target); ok && ((target == constant.DNSEngineAdGuard && (forceDownload || username != "" || !nonInteractive)) || (target == constant.DNSEngineSmartDNS && forceDownload)) {
			if err := eng.Install(cmd.Context(), localdns.InstallOptions{
				Username: username, NonInteractive: nonInteractive || target == constant.DNSEngineSmartDNS,
				ForceDownload: forceDownload, ForceLowMemory: forceLowMemory, SkipWaitReady: target == constant.DNSEngineSmartDNS,
			}); err != nil {
				return err
			}
		}
		res, err := reg.SwitchEngine(cmd.Context(), localdns.SwitchRequest{
			TargetEngine: target, ForceLowMemory: forceLowMemory, NonInteractive: nonInteractive,
		})
		if err != nil {
			return err
		}
		logger.Success("🛡️ 已完成防劫持 DNS 引擎安装与零断网接管: %s", res.ActiveEngine)
		if len(res.MigratedItems) > 0 {
			logger.Info("   • 已同步策略 : %s", strings.Join(res.MigratedItems, "、"))
		}
		return nil
	})
	cmd.Flags().StringVar(&engineFlag, "engine", constant.DNSEngineAuto, "目标 DNS 引擎: auto / smartdns / adguard")
	cmd.Flags().StringVarP(&username, "username", "u", "", "AdGuard Home 管理员账号 (留空交互式询问，直接回车默认 root)")
	cmd.Flags().BoolVar(&nonInteractive, "non-interactive", false, "非交互模式，直接使用配置账号或默认 root")
	cmd.Flags().BoolVarP(&forceDownload, "force", "f", false, "强制重新下载最新引擎二进制")
	cmd.Flags().BoolVar(&forceLowMemory, "force-low-memory", false, "忽略低内存防 OOM 保护护栏强制安装（不可绕过闪存不足护栏）")
	return cmd
}

func newDNSSwitchCmd(defaultConfigPath string) *cobra.Command {
	var engineFlag string
	var forceLowMemory bool
	cmd := cfgLeaf("switch", nil, "零断网两阶段原子切换本地防劫持 DNS 引擎 / Zero-disconnect atomic DNS engine switch", defaultConfigPath, nil, func(cmd *cobra.Command, cfg *config.Config, resolvedPath string, _ []string) error {
		res, err := newLocalDNSRegistry(cfg, resolvedPath).SwitchEngine(cmd.Context(), localdns.SwitchRequest{
			TargetEngine: engineFlag, ForceLowMemory: forceLowMemory, NonInteractive: true,
		})
		if err != nil {
			return err
		}
		logger.Success("🛡️ 已零断网切换防劫持 DNS 引擎: configured=%s -> active=%s", res.ConfiguredEngine, res.ActiveEngine)
		if len(res.MigratedItems) > 0 {
			logger.Info("   • 已自动迁移 : %s", strings.Join(res.MigratedItems, "、"))
		}
		for _, w := range res.Warnings {
			logger.Warn("   • 提示 : %s", w)
		}
		return nil
	})
	cmd.Flags().StringVar(&engineFlag, "engine", constant.DNSEngineAuto, "目标 DNS 引擎: auto / smartdns / adguard")
	cmd.Flags().BoolVar(&forceLowMemory, "force-low-memory", false, "忽略低内存防 OOM 护栏强制切换（不可绕过闪存不足护栏）")
	return cmd
}

func newDNSStartCmd(defaultConfigPath string) *cobra.Command {
	var engineFlag string
	cmd := newCmd("start", nil, "启动本地防劫持 DNS 引擎并接管 sing-box dns_local / Start local DNS engine", nil, func(cmd *cobra.Command, _ []string) error {
		cfg, resolvedPath, _, eng, target, err := resolveDNSEngineForCmd(cmd, defaultConfigPath, engineFlag, false)
		if err != nil {
			return err
		}
		if !cfg.DNS.IsEnabled() {
			cfg.DNS.SetEnabled(true)
			if resolvedPath != "" {
				_ = config.Save(resolvedPath, cfg)
			}
		}
		if err := eng.Start(cmd.Context()); err != nil {
			return err
		}
		syncSingBoxLocalDNSLink(cmd.Context(), cfg, true)
		if target == constant.DNSEngineAdGuard {
			mgr := adguard.NewManager(cfg, resolvedPath)
			mgr.PrintAccessSummary(mgr.Status())
		} else {
			logger.Success("🛡️ %s 已启动并完成 sing-box 联动", eng.Meta().Name)
		}
		return nil
	})
	cmd.Flags().StringVar(&engineFlag, "engine", "", "指定要启动的 DNS 引擎: auto / smartdns / adguard")
	return cmd
}

func newDNSStopCmd(defaultConfigPath string) *cobra.Command {
	var engineFlag string
	cmd := newCmd("stop", nil, "零断网切回安全公网运营商 DNS 并停止外部本地 DNS / Safely fallback and stop external DNS", nil, func(cmd *cobra.Command, _ []string) error {
		resolvedPath, cfg := resolveConfigFlag(cmd, defaultConfigPath), loadCfgOrEmpty(cmd, defaultConfigPath)
		reg := newLocalDNSRegistry(cfg, resolvedPath)
		target, err := resolveTargetDNSEngine(reg, engineFlag, false)
		if err != nil {
			return err
		}
		cfg.DNS.SetEnabled(false)
		if resolvedPath != "" {
			_ = config.Save(resolvedPath, cfg)
		}
		syncSingBoxLocalDNSLink(cmd.Context(), cfg, false)
		if eng, ok := reg.Get(target); ok {
			if err := eng.Stop(cmd.Context()); err != nil {
				return err
			}
			logger.Success("已安全回退 sing-box dns_local 至运营商/基础公网 DNS 并停止 %s（全程零断网）", eng.Meta().Name)
			return nil
		}
		logger.Success("当前已使用运营商/基础公网 DNS 兜底 (%s)", singbox.InspectSingBoxDNSLocalTarget(""))
		return nil
	})
	cmd.Flags().StringVar(&engineFlag, "engine", "", "指定要停用的 DNS 引擎: auto / smartdns / adguard")
	return cmd
}

func newDNSRestartCmd(defaultConfigPath string) *cobra.Command {
	var engineFlag string
	cmd := newCmd("restart", []string{"r"}, "重启本地防劫持 DNS 服务 / Restart local DNS engine", nil, func(cmd *cobra.Command, _ []string) error {
		cfg, _, _, eng, _, err := resolveDNSEngineForCmd(cmd, defaultConfigPath, engineFlag, false)
		if err != nil {
			return err
		}
		if err := eng.Restart(cmd.Context()); err != nil {
			return err
		}
		if cfg.DNS.IsEnabled() {
			syncSingBoxLocalDNSLink(cmd.Context(), cfg, true)
		}
		logger.Success("已重启 %s", eng.Meta().Name)
		return nil
	})
	cmd.Flags().StringVar(&engineFlag, "engine", "", "指定要重启的 DNS 引擎: auto / smartdns / adguard")
	return cmd
}

func newDNSStatusCmd(defaultConfigPath string) *cobra.Command {
	return newCmd("status", []string{"s"}, "查看双引擎防劫持 DNS 状态、硬件推荐与面板凭据 / Show local DNS status", nil, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		ov := newLocalDNSRegistry(cfg, resolveConfigFlag(cmd, defaultConfigPath)).Overview(cmd.Context())
		linked, linkedPort := singbox.InspectSingBoxDNSLocal("")
		bar, sep := "═══════════════════════════════════════════════════════════", "───────────────────────────────────────────────────────────"
		logger.Info("%s", bar)
		logger.Success("           🛡️  双引擎防劫持 DNS 状态面板")
		logger.Info("%s\n配置偏好        : %s", bar, ov.ConfiguredEngine)
		logger.Success("当前活跃引擎    : %s (%s)", ov.ActiveEngineLabel, ov.ActiveEngine)
		logger.Info("硬件推荐引擎    : %s — %s", ov.RecommendedEngine, ov.RecommendedReason)
		if ov.Version != "" {
			logger.Info("核心版本        : %s", ov.Version)
		}
		switch {
		case ov.DNSHealthy:
			logger.Success("DNS 引擎状态    : 运行正常 (%s) ✓", ov.DNSAddr)
		case ov.Running:
			logger.Warn("DNS 引擎状态    : 进程运行中但 %s 未响应 ✗", ov.DNSAddr)
		case !ov.Installed:
			logger.Warn("DNS 引擎状态    : 未安装 ✗")
		default:
			logger.Warn("DNS 引擎状态    : 未运行 ✗")
		}
		if linked {
			logger.Success("sing-box 联动   : 已接管 dns_local (127.0.0.1:%d) ✓", linkedPort)
		} else if target := singbox.InspectSingBoxDNSLocalTarget(""); target != "" {
			logger.Info("sing-box 联动   : 未接管，当前运营商/基础公网 DNS 兜底中 (%s) ✓", target)
		} else {
			logger.Info("sing-box 联动   : 运营商/基础公网 DNS 兜底中 ✓")
		}
		logger.Info("%s", sep)
		for _, opt := range ov.Engines {
			mark, state := pickStr(opt.Active, "▶ ", "  "), pickStr(opt.Installed, "已安装", "未安装")
			if opt.Recommended {
				state += " · 硬件推荐"
			}
			if !opt.Eligible && opt.BlockedReason != "" {
				state += " · 受限(" + opt.BlockedReason + ")"
			}
			logger.Info("%s%-14s [%s | %s / %s]", mark, opt.Name, state, opt.DiskHint, opt.RAMHint)
		}
		if ov.ActiveEngine == constant.DNSEngineAdGuard {
			logger.Info("%s", sep)
			if ov.WebHealthy {
				logger.Success("Web 管理面板    : %s (仅限局域网访问) ✓", ov.WebURL)
			} else {
				logger.Warn("Web 管理面板    : %s (未监听) ✗", ov.WebURL)
			}
			logger.Info("管理员账号      : %s", ov.Username)
			if cfg.DNS.GetPassword() != "" {
				logger.Info("管理员密码      : %s", cfg.DNS.GetPassword())
			}
		}
		logger.Info("%s", bar)
		return nil
	})
}

func newDNSResetPasswordCmd(defaultConfigPath string) *cobra.Command {
	var username string
	cmd := cfgLeaf("reset-password", nil, "重置 AdGuard Home 管理员密码 / Reset AdGuard Home admin password", defaultConfigPath, nil, func(_ *cobra.Command, cfg *config.Config, resolvedPath string, _ []string) error {
		mgr := adguard.NewManager(cfg, resolvedPath)
		user, pass, err := mgr.ResetCredentials(username)
		if err != nil {
			return err
		}
		logger.Success("已重置 AdGuard Home 登录凭据:")
		fmt.Printf("   • Web 面板 : %s\n   • 管理账号 : %s\n   • 新 密 码 : %s\n", mgr.Status().WebURL, user, pass)
		return nil
	})
	cmd.Flags().StringVarP(&username, "username", "u", "", "同时指定新的管理员账号 (留空保持现有账号)")
	return cmd
}

func newDNSUninstallCmd(defaultConfigPath string) *cobra.Command {
	var engineFlag string
	var purge bool
	cmd := newCmd("uninstall", nil, "零断网切回 sing-box 纯 IP 加密 DoH 并卸载外部本地 DNS / Safely fallback and uninstall external DNS", nil, func(cmd *cobra.Command, _ []string) error {
		cfg, resolvedPath, _, eng, target, err := resolveDNSEngineForCmd(cmd, defaultConfigPath, engineFlag, true)
		if err != nil {
			return err
		}
		syncSingBoxLocalDNSLink(cmd.Context(), cfg, false)
		if err := eng.Uninstall(cmd.Context(), purge); err != nil {
			return err
		}
		if cfg.DNS.GetEngine() == target {
			cfg.DNS.SetEngine(constant.DNSEngineAuto)
			if resolvedPath != "" {
				_ = config.Save(resolvedPath, cfg)
			}
		}
		logger.Success("已安全回退 sing-box 纯 IP 加密 DoH 并完成 %s 卸载（全程零断网）", eng.Meta().Name)
		return nil
	})
	cmd.Flags().StringVar(&engineFlag, "engine", "", "指定要卸载的外部 DNS 引擎: smartdns / adguard")
	cmd.Flags().BoolVar(&purge, "purge", false, "同时清理配置与数据目录")
	return cmd
}

func NewTailscaleCmd(configPath string) *cobra.Command {
	startCmd := cfgLeaf("start", nil, "启动 Tailscale / Start tailscale", configPath, nil, func(cmd *cobra.Command, cfg *config.Config, _ string, _ []string) error {
		exitNode, _ := cmd.Flags().GetBool(constant.ExitNode)
		mainRouter, _ := cmd.Flags().GetBool(constant.MainRouter)
		acceptRoutes, _ := cmd.Flags().GetBool(constant.AcceptRoutes)
		acceptRoutesChanged := cmd.Flags().Changed(constant.AcceptRoutes)
		reconfigure, _ := cmd.Flags().GetBool("reconfigure")
		mode, _ := cmd.Flags().GetString(constant.TailscaleMode)
		if mode = strings.ToLower(strings.TrimSpace(mode)); mode != "" {
			if cmd.Flags().Changed(constant.MainRouter) || cmd.Flags().Changed(constant.ExitNode) {
				return fmt.Errorf("--%s cannot be used with --%s/--%s", constant.TailscaleMode, constant.MainRouter, constant.ExitNode)
			}
			switch mode {
			case "client":
				mainRouter, exitNode = false, false
			case "router":
				mainRouter, exitNode = true, false
			case "exit":
				mainRouter, exitNode = false, true
			case "gateway":
				mainRouter, exitNode = true, true
				if !acceptRoutesChanged && cfg.Tailscale.AcceptRoutes == nil {
					acceptRoutes = true
					acceptRoutesChanged = true
				}
			default:
				return fmt.Errorf("invalid --%s: %q (supported: client, router, exit, gateway)", constant.TailscaleMode, mode)
			}
		}
		var acceptOverride *bool
		if acceptRoutesChanged || cfg.Tailscale.AcceptRoutes == nil {
			acceptOverride = &acceptRoutes
		}
		return tailscale.New(cfg.GitHub.MirrorURL, &cfg.Tailscale).StartWithOptions(tailscale.StartOptions{
			AdvertiseExitNode: exitNode, IsMainRouter: mainRouter, AcceptRoutesOverride: acceptOverride,
			Reconfigure: reconfigure, GatewayMode: cfg.Gateway.EffectiveMode(),
		})
	})
	startCmd.Example = "  singctl ts start\n  singctl ts start --router --exit-node\n  singctl ts start --mode gateway"
	startCmd.Flags().BoolP(constant.ExitNode, "e", false, "将本机设为出口节点 / Advertise this device as a Tailscale exit node")
	startCmd.Flags().BoolP(constant.MainRouter, "r", false, "广播本机 LAN 子网路由（适合部署在路由器上） / Advertise LAN subnet routes (for router devices)")
	startCmd.Flags().BoolP(constant.AcceptRoutes, "a", false, "接收其他节点广播路由 / Accept routes advertised by other nodes")
	startCmd.Flags().Bool("reconfigure", false, "在线重新应用启动模式与路由参数（运行中热切换，无需先停止） / Re-apply mode & route flags while running")
	startCmd.Flags().StringP(constant.TailscaleMode, "m", "", "快速模式: client|router|exit|gateway")

	var force, dryRun, noWait bool
	var timeoutSec int
	updateCmd := newCmd("update", nil, "零失联安全更新 Tailscale / Zero-lockout Tailscale update", nil, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, configPath)
		return tailscale.New(cfg.GitHub.MirrorURL, &cfg.Tailscale).SafeUpdate(cmd.Context(), tailscale.UpgradeOptions{
			Force: force, DryRun: dryRun, HealthTimeoutSec: timeoutSec, Wait: !noWait && os.Getenv("SINGCTL_FROM_WEBUI") != "1",
		})
	})
	updateCmd.Flags().BoolVarP(&force, "force", "f", false, "强制重刷当前版本 / Force reinstall even if up-to-date")
	updateCmd.Flags().BoolVar(&dryRun, "dry-run", false, "仅执行升级前体检，不做任何修改 / Run preflight checks only")
	updateCmd.Flags().IntVar(&timeoutSec, "timeout", 25, "后台切换健康门禁超时秒数 (5~60) / Health verification timeout seconds")
	updateCmd.Flags().BoolVar(&noWait, "no-wait", false, "移交后台脱离进程后立即返回 / Return immediately after swap handoff")

	return parentCmd("tailscale", []string{"ts"}, "组网  : 管理tailscale的命令(简写singctl ts)", "",
		startCmd,
		newCmd("stop", nil, "停止 Tailscale / Stop tailscale", nil, func(cmd *cobra.Command, _ []string) error {
			cfg := loadCfgOrEmpty(cmd, configPath)
			return tailscale.New(cfg.GitHub.MirrorURL, &cfg.Tailscale).Stop()
		}),
		newCmd("install", nil, "安装 Tailscale / Install tailscale", nil, func(cmd *cobra.Command, _ []string) error {
			cfg := loadCfgOrEmpty(cmd, configPath)
			return tailscale.New(cfg.GitHub.MirrorURL, &cfg.Tailscale).Install()
		}),
		updateCmd,
		newCmd("fix-tun", nil, "一键修复内核 TUN 模式 / Fix kernel TUN mode for Tailscale", nil, func(cmd *cobra.Command, _ []string) error {
			_, err := tailscale.RepairTunMode(cmd.Context(), tailscale.TunProbeDeps{})
			return err
		}),
	)
}
