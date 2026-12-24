package cmd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/firewall"
	"singctl/internal/logger"
	"singctl/internal/singbox"

	"github.com/spf13/cobra"
)

func NewFirewallCmd() *cobra.Command {
	var statusJSON bool
	statusCmd := newCmd("status", []string{"st"}, "查看主机安全防火墙状态与模板版本 / Inspect host firewall status", nil, func(c *cobra.Command, _ []string) error {
		st := firewall.InspectQuickStatusWith(c.Context(), nil)
		if statusJSON {
			b, err := json.Marshal(st)
			if err != nil {
				return err
			}
			fmt.Println(string(b))
			return nil
		}
		logger.Info("防火墙后端: %s | 启用=%v | 内核激活=%v | 规则文件=%s (exists=%v) | 模板 v%d/v%d | 漂移=%v | SSH限速=%v",
			cmp.Or(st.Backend, "none"), st.Enabled, st.KernelActive, cmp.Or(st.RuleFilePath, "-"), st.RuleFileExists,
			st.TemplateVersion, st.ExpectedTemplateVersion, st.Drifted, st.SSHRateLimitActive)
		return nil
	})
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "以 JSON 输出防火墙状态")

	var onlyIfManaged, persistCallerIP bool
	var whitelistAdd, reconcilePeerIPs []string
	reconcileCmd := newCmd("reconcile", []string{"sync"}, "调谐并重建安全防火墙 Template v3 与开机自启 / Reconcile sec_block.nft", nil, func(c *cobra.Command, _ []string) error {
		resolvedCfg := resolveConfigFlag(c, firewall.DefaultConfigPath)
		caller := ""
		if fields := strings.Fields(strings.TrimSpace(os.Getenv("SSH_CONNECTION"))); len(fields) >= 1 {
			caller = fields[0]
		}
		extra := append(append([]string(nil), whitelistAdd...), reconcilePeerIPs...)
		res, err := firewall.Reconcile(c.Context(), firewall.ReconcileOptions{
			OnlyIfManaged:    onlyIfManaged,
			PersistWhitelist: persistCallerIP,
			CallerIP:         caller,
			ExtraWhitelist:   extra,
			ConfigPath:       resolvedCfg,
		})
		if err != nil {
			return err
		}
		if res.Skipped {
			logger.Info("安全防火墙未纳管，已跳过调谐")
			return nil
		}
		logger.Success("安全防火墙已完成调谐 (path=%s, v%d, recovered=%v, legacyCleaned=%v)", res.RuleFilePath, res.TemplateVersion, res.RecoveredMissingOrFailed, res.LegacyCleaned)
		return nil
	})
	reconcileCmd.Flags().BoolVar(&onlyIfManaged, "if-managed", false, "仅在防火墙已纳管时执行调谐")
	reconcileCmd.Flags().BoolVar(&persistCallerIP, "persist-caller-ip", false, "将当前 SSH 来源/主控 IP 持久化至防火墙白名单")
	reconcileCmd.Flags().StringSliceVar(&whitelistAdd, "whitelist-add", nil, "额外持久化加入白名单的 IP 或 CIDR")
	reconcileCmd.Flags().StringSliceVar(&reconcilePeerIPs, "peer-ip", nil, "舰队对端节点 IP（可重复传入，同步加入白名单防互锁）")

	var syncF2BPeerIPs []string
	syncF2BCmd := newCmd("sync-f2b", []string{"f2b"}, "同步 fail2ban sshd 监狱端口、加固策略与内核规则校验 / Sync fail2ban sshd jail", nil, func(c *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(c, "")
		res, err := firewall.SyncFail2banWithPeers(c.Context(), cfg, syncF2BPeerIPs)
		if err != nil {
			return err
		}
		if res.Skipped {
			logger.Info("宿主机未安装 fail2ban 或为 OpenWrt 环境，已跳过")
			return nil
		}
		for _, w := range res.Warnings {
			logger.Warn("%s", w)
		}
		logger.Success("Fail2ban sshd 监狱已同步 (backend=%s, ports=%v, updated=%v, recidive=%v, canaryVerified=%v)", res.Backend, res.Ports, res.Updated, res.RecidiveEnabled, res.CanaryVerified)
		return nil
	})
	syncF2BCmd.Flags().StringSliceVar(&syncF2BPeerIPs, "peer-ip", nil, "舰队对端节点 IP（可重复传入，同步写入 fail2ban ignoreip 防互锁）")

	return parentCmd("firewall", []string{"fw"}, "规则  : 管理透明代理防火墙规则", "",
		newCmd("enable", []string{"e"}, "启用透明代理防火墙规则 / Enable TProxy firewall rules", nil, func(c *cobra.Command, _ []string) error {
			return firewall.EnableWithOptions(firewall.OptionsFromConfig(loadCfgOrEmpty(c, ""), ""), true)
		}),
		newCmd("disable", []string{"d"}, "停用透明代理防火墙规则 / Disable TProxy firewall rules", nil, func(*cobra.Command, []string) error {
			return firewall.Disable()
		}),
		statusCmd,
		reconcileCmd,
		syncF2BCmd,
	)
}

func newGroupsCmd(defaultConfigPath string) *cobra.Command {
	var customFile, previewFile string
	var forceInit bool
	cmd := newCmd("groups", nil, "管理与预览声明式策略组配置 (groups.yaml) / Manage declarative outbound groups", nil, func(c *cobra.Command, _ []string) error {
		return runGroupsPreview(c, defaultConfigPath, customFile)
	})
	cmd.Flags().StringVarP(&customFile, "file", "f", "", "指定预览的 groups.yaml 文件路径（默认读取 singctl.yaml 同目录下的 groups.yaml）")

	previewCmd := newCmd("preview", nil, "干跑预览 groups.yaml 在当前节点池下的分组命中结果 / Dry-run preview group node matches", nil, func(c *cobra.Command, _ []string) error {
		return runGroupsPreview(c, defaultConfigPath, previewFile)
	})
	previewCmd.Flags().StringVarP(&previewFile, "file", "f", "", "指定预览的 groups.yaml 文件路径")

	initCmd := newCmd("init", nil, "生成带注释示例的默认 groups.yaml 模板 / Initialize starter groups.yaml", nil, func(c *cobra.Command, _ []string) error {
		gPath := config.GroupsPathForConfig(resolveConfigFlag(c, defaultConfigPath))
		if !forceInit {
			if _, err := os.Stat(gPath); err == nil {
				logger.Info("groups.yaml 已存在: %s（如需覆盖重置请添加 --force）", gPath)
				return nil
			}
		}
		if _, err := config.SaveGroupsFile(gPath, configs.DefaultGroupsYAML); err != nil {
			return err
		}
		logger.Success("已初始化声明式分组配置模板 (0600): %s", gPath)
		return nil
	})
	initCmd.Flags().BoolVar(&forceInit, "force", false, "强制覆盖已存在的 groups.yaml")

	applyCmd := cfgLeaf("apply", nil, "校验 groups.yaml 并无损热更新至运行中的 sing-box / Validate and hot-apply groups.yaml", defaultConfigPath, nil, func(c *cobra.Command, cfg *config.Config, resolvedCfgPath string, _ []string) error {
		gPath := config.GroupsPathForConfig(resolvedCfgPath)
		gc, exists, err := config.LoadGroupsFile(gPath)
		if err != nil {
			return err
		}
		if !exists {
			logger.Warn("未找到 %s，可执行 `singctl sb groups init` 创建模板", gPath)
			return nil
		}
		rawSB, sbErr := os.ReadFile(constant.SingBoxConfigFile)
		if sbErr != nil || strings.TrimSpace(string(rawSB)) == "" {
			return fmt.Errorf("未读取到现有 %s，请先执行 `singctl sb gen` 或 `singctl sb start`", constant.SingBoxConfigFile)
		}
		updatedJSON, report, err := singbox.RecompileLiveConfigWithGroups(string(rawSB), cfg, gc, "")
		if err != nil {
			return err
		}
		if err := singbox.ApplyLiveSingBoxConfig(c.Context(), constant.SingBoxConfigFile, constant.SingBoxWorkConfigFile, updatedJSON, "groups"); err != nil {
			return err
		}
		if baseRaw, bErr := singbox.LoadBaseSnapshot(constant.SingBoxConfigFile); bErr == nil && strings.TrimSpace(baseRaw) != "" {
			if updatedBase, _, uErr := singbox.RecompileLiveConfigWithGroups(baseRaw, cfg, gc, ""); uErr == nil {
				_ = singbox.SaveBaseSnapshot(constant.SingBoxConfigFile, updatedBase)
			}
		}
		_ = daemon.NotifyReload()
		printGroupsPreviewReport(gPath, true, report)
		logger.Success("groups.yaml 已通过 sing-box check 并无损热重载生效")
		return nil
	})
	cmd.AddCommand(previewCmd, initCmd, applyCmd)
	return cmd
}

func runGroupsPreview(cmd *cobra.Command, defaultConfigPath, overrideGroupFile string) error {
	cfg, resolvedCfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
	if err != nil {
		cfg = &config.Config{}
	}
	gPath := cmp.Or(strings.TrimSpace(overrideGroupFile), config.GroupsPathForConfig(resolvedCfgPath))
	gc, exists, err := config.LoadGroupsFile(gPath)
	if err != nil {
		return err
	}
	rawSBBytes, sbErr := os.ReadFile(constant.SingBoxConfigFile)
	rawSB := string(rawSBBytes)
	if sbErr != nil || strings.TrimSpace(rawSB) == "" {
		if cfg == nil || len(cfg.Subs) == 0 {
			return fmt.Errorf("本地尚无 %s 且未配置订阅，无法预览节点命中", constant.SingBoxConfigFile)
		}
		gen := singbox.NewConfigGenerator(cfg)
		gen.SetSilent(true)
		if rawSB, err = gen.Generate(); err != nil {
			return fmt.Errorf("拉取订阅生成预览基线失败: %w", err)
		}
	}
	_, report, err := singbox.RecompileLiveConfigWithGroups(rawSB, cfg, gc, "")
	if err != nil {
		return err
	}
	printGroupsPreviewReport(gPath, exists, report)
	return nil
}

func printGroupsPreviewReport(gPath string, exists bool, report *singbox.GroupsPreviewReport) {
	logger.Info("配置文件: %s [%s] | 模式: %s | 默认兜底: %s | 海外 DNS: %s | 底层代理节点总数: %d",
		gPath, pickStr(exists, "已启用", "未创建 (当前展示默认内置分组)"), report.Mode, cmp.Or(report.DefaultOutbound, "Proxy"), cmp.Or(report.DNSDetour, "#VPS"), report.TotalLeafNodes)
	for _, g := range report.Groups {
		role, fbMark := "自定义", ""
		if g.Builtin {
			role = pickStr(g.Customized, "内置·已定制", "内置")
		}
		if g.FallbackUsed {
			fbMark = fmt.Sprintf(" [⚠️ 0节点兜底->%s]", g.FallbackTag)
		}
		logger.Info("  • %-12s (%-8s | %s | 共 %2d 项)%s => [%s]",
			g.Name, g.Type, role, g.TotalCount, fbMark, truncateRuneText(strings.Join(g.Members, ", "), 52, "..."))
	}
	for _, w := range report.Warnings {
		logger.Warn("  ⚠️ %s", w)
	}
}

func newAuditCmd(defaultConfigPath string) *cobra.Command {
	var deviceFilter string
	var onlySuspect, enableAI, jsonOut, csvOut bool
	var limit int
	cmd := newCmd("audit", []string{"ad"}, "审计局域网设备网络行为与可疑上传 / Audit LAN device behaviors & suspicious uploads", nil, func(cmd *cobra.Command, _ []string) error {
		audit.WarmupAppIndex("")
		effLimit := limit
		if (jsonOut || csvOut) && !cmd.Flags().Changed("limit") {
			effLimit = 0
		}
		rep := audit.NewCollector(loadCfgOrEmpty(cmd, defaultConfigPath)).Collect(cmd.Context(), audit.CollectOptions{
			DeviceFilter: deviceFilter, OnlySuspect: onlySuspect, EnableAI: enableAI, Limit: effLimit,
		})
		if csvOut {
			return rep.WriteCSV(os.Stdout)
		}
		if jsonOut {
			return writeJSONStdout(os.Stdout, rep)
		}
		renderAuditReport(rep, enableAI)
		return nil
	})
	cmd.Long = "基于多维非线性风险引擎实时审计局域网各设备的上传行为，并支持 --ai 调用 L2 智能顾问评估拉黑影响。"
	cmd.Flags().StringVarP(&deviceFilter, "device", "d", "", "按内网设备 IP 或主机名过滤 (例如 192.168.1.55 或 TV)")
	cmd.Flags().BoolVarP(&onlySuspect, "suspicious", "s", false, "仅显示关注/可疑/高危上传记录")
	cmd.Flags().BoolVar(&enableAI, "ai", false, "启用 L2 AI/专家顾问研判每个可疑目标的用途与拉黑影响")
	cmd.Flags().IntVarP(&limit, "limit", "n", 30, "最多显示的流量记录条数")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "以纯 UTF-8 (无 BOM) JSON 格式输出完整审计报告")
	cmd.Flags().BoolVar(&csvOut, "csv", false, "以纯 UTF-8 (无 BOM) CSV 格式输出完整审计明细")
	return cmd
}

func newBlockCmd(defaultConfigPath string) *cobra.Command {
	var sourceIP, reason string
	cmd := newCmd("block <target-domain-or-ip | list>", nil, "一键将可疑域名或IP拉黑至 sing-box 与自建 AdGuard DNS 黑名单 / One-click dual-layer block", cobra.ExactArgs(1), func(cmd *cobra.Command, args []string) error {
		target, resolvedPath, cfg := strings.TrimSpace(args[0]), resolveConfigFlag(cmd, defaultConfigPath), loadCfgOrEmpty(cmd, defaultConfigPath)
		if strings.EqualFold(target, "list") || strings.EqualFold(target, "ls") {
			renderBlockList(cfg.CustomRules.Block)
			return nil
		}
		res, err := audit.NewEnforcer(cfg, resolvedPath).Block(cmd.Context(), target, sourceIP, reason)
		if err != nil {
			return err
		}
		logger.Success("🛡️  %s", res.Message)
		scope := pickStr(res.SourceIP != "", "仅限局域网设备 "+res.SourceIP, "全局所有局域网设备")
		logger.Info("   • 生效范围 : %s\n   • 路由阻断 : sing-box route/dns reject 已同步 (%v)\n   • DNS 拦截 : AdGuard Home user_rules 已同步 (%v, 模式: %s)\n   • 实时断流 : 已斩断 %d 条存量活跃连接",
			scope, res.SingBoxSynced, res.DNSBlocked, cmp.Or(res.DNSMode, "none"), res.KilledConnections)
		return nil
	})
	cmd.Flags().StringVarP(&sourceIP, "device", "d", "", "可选：仅针对指定内网设备 IP 拉黑 (例如 192.168.1.55)")
	cmd.Flags().StringVarP(&reason, "reason", "r", "", "拉黑原因备注")
	return cmd
}

func newUnblockCmd(defaultConfigPath string) *cobra.Command {
	var sourceIP string
	cmd := newCmd("unblock <target-domain-or-ip>", []string{"unban"}, "从 sing-box 与自建 AdGuard DNS 黑名单中一键解封 / Unblock target from Sing-Box and DNS", cobra.ExactArgs(1), func(cmd *cobra.Command, args []string) error {
		res, err := audit.NewEnforcer(loadCfgOrEmpty(cmd, defaultConfigPath), resolveConfigFlag(cmd, defaultConfigPath)).Unblock(cmd.Context(), strings.TrimSpace(args[0]), sourceIP)
		if err != nil {
			return err
		}
		logger.Success("✅ %s", res.Message)
		return nil
	})
	cmd.Flags().StringVarP(&sourceIP, "device", "d", "", "可选：仅解封特定内网设备 IP 的规则")
	return cmd
}

func newWhitelistCmd(defaultConfigPath string) *cobra.Command {
	var removeFlag bool
	cmd := newCmd("whitelist <target-domain-or-ip | list>", []string{"wl"}, "管理设备流量审计信任白名单 (一键放行误报域名或 IP) / Manage audit trust whitelist", cobra.ExactArgs(1), func(cmd *cobra.Command, args []string) error {
		target, resolvedPath, cfg := strings.TrimSpace(args[0]), resolveConfigFlag(cmd, defaultConfigPath), loadCfgOrEmpty(cmd, defaultConfigPath)
		if strings.EqualFold(target, "list") || strings.EqualFold(target, "ls") {
			if len(cfg.Audit.Whitelist) == 0 {
				logger.Info("当前自定义审计白名单为空（可通过 'singctl sb whitelist <域名或IP>' 添加）")
				return nil
			}
			fmt.Printf(" ✅ 当前自定义审计信任白名单 (%d 条):\n", len(cfg.Audit.Whitelist))
			for _, w := range cfg.Audit.Whitelist {
				fmt.Printf("   • %s\n", w)
			}
			return nil
		}
		enforcer := audit.NewEnforcer(cfg, resolvedPath)
		if removeFlag {
			removed, err := enforcer.WhitelistRemove(target)
			if err != nil {
				return err
			}
			logger.Success("✅ 已将 %s 移出审计信任白名单", removed)
			return nil
		}
		added, err := enforcer.WhitelistAdd(target)
		if err != nil {
			return err
		}
		logger.Success("✅ 已将 %s 加入审计信任白名单 (后续流量自动降权豁免)", added)
		return nil
	})
	cmd.Flags().BoolVarP(&removeFlag, "remove", "r", false, "从信任白名单中移除该目标")
	return cmd
}

func renderAuditReport(rep *audit.Report, showAI bool) {
	line, sep := strings.Repeat("═", 94), strings.Repeat("─", 94)
	fmt.Printf("%s\n 🛡️  SINGCTL 局域网设备行为审计报告 (多维非线性风险引擎)   [%s]\n%s\n", line, rep.GeneratedAt, line)
	if rep.Message != "" {
		fmt.Printf(" [!] %s\n", rep.Message)
	}
	fmt.Printf(" 采样总流数: %d 条  |  可疑/高危流: %d 条 (高危 %d)  |  生效黑名单: %d 条\n",
		rep.TotalFlows, rep.SuspiciousFlows, rep.HighRiskFlows, rep.BlockedCount)
	if len(rep.Devices) > 0 {
		fmt.Printf("%s\n 📊 局域网设备上传排行 (双轴正交评分: 🛡️安全 × 👁️隐私):\n   %-24s %-8s %10s %10s %7s %6s %15s\n",
			sep, "DEVICE (NAME / IP)", "ROLE", "UPLOAD ↑", "DOWNLOAD ↓", "U/D比", "可疑数", "总分(🛡️安/👁️隐)")
		for i, d := range rep.Devices {
			if i >= 10 {
				break
			}
			devLabel := d.DeviceIP
			if d.DeviceName != "" && d.DeviceName != d.DeviceIP {
				devLabel = fmt.Sprintf("%s (%s)", truncateRuneText(d.DeviceName, 10, "..."), d.DeviceIP)
			}
			fmt.Printf("   %-24s %-8s %10s %10s %6.1fx %6d %15s\n",
				truncateRuneText(devLabel, 24, "..."), cmp.Or(d.DeviceRole, "unknown"),
				formatAuditBytes(d.UploadBytes), formatAuditBytes(d.DownloadBytes),
				d.UploadRatio, d.SuspiciousCount+d.HighRiskCount, fmt.Sprintf("%2d分(%2d/%2d)", d.MaxRiskScore, d.MaxSecurityScore, d.MaxPrivacyScore))
		}
	}
	fmt.Println(sep + "\n 🔍 连接行为与可疑上传明细:")
	if len(rep.Flows) == 0 {
		fmt.Println("   (暂无匹配条件的连接流量记录)")
	} else {
		fmt.Printf("   %-6s %-11s %-15s %-26s %-4s %9s %9s %6s  %s\n", "等级", "总(安/隐)", "源设备IP", "目标地址 (HOST/IP)", "协议", "上传 ↑", "下载 ↓", "比值", "双轴非线性诊断原因")
		for _, f := range rep.Flows {
			badge := "[" + f.ThreatLabel + "]"
			if f.State == audit.EnforcementBlocked {
				badge = "[已封]"
			} else if f.State == audit.EnforcementWhitelisted {
				badge = "[放行]"
			}
			target := f.Target
			if f.DestPort > 0 && f.IsDirectIP {
				target = fmt.Sprintf("%s:%d", f.Target, f.DestPort)
			}
			if f.AppName != "" {
				target = fmt.Sprintf("[%s] %s", f.AppName, target)
			}
			fmt.Printf("   %-6s %-11s %-15s %-26s %-4s %9s %9s %5.1fx  %s\n",
				badge, fmt.Sprintf("%2d(%2d/%2d)", f.RiskScore, f.SecurityScore, f.PrivacyScore),
				truncateRuneText(f.DeviceIP, 15, "..."), truncateRuneText(target, 26, "..."),
				strings.ToUpper(f.Network), formatAuditBytes(f.UploadBytes), formatAuditBytes(f.DownloadBytes),
				f.UploadRatio, truncateRuneText(strings.Join(f.Reasons, "; "), 42, "..."))
			if showAI && f.AIReview != nil {
				fmt.Printf("          └─ 🤖 AI研判 [%s · %s]: %s | 影响: %s\n",
					cmp.Or(f.AIReview.Source, "expert"), f.AIReview.VerdictText, f.AIReview.Category, f.AIReview.Impact)
			}
		}
	}
	fmt.Println(line + "\n 💡 一键双层拉黑: singctl sb block <目标域名或IP> [--device <内网设备IP>]\n 💡 深度AI研判  : singctl sb audit --suspicious --ai")
}

func renderBlockList(blocks []config.BlockRule) {
	if len(blocks) == 0 {
		logger.Info("当前双层黑名单为空（可通过 'singctl sb block <域名或IP>' 添加）")
		return
	}
	bar := strings.Repeat("═", 78)
	fmt.Printf("%s\n 🛡️  当前生效的双层黑名单 (Sing-Box + AdGuard DNS) 共 %d 条:\n%s\n %-30s %-18s %-20s\n",
		bar, len(blocks), strings.Repeat("─", 78), "TARGET (域名/IP)", "DEVICE (限定设备)", "REASON (原因)")
	for _, b := range blocks {
		fmt.Printf(" %-30s %-18s %s\n", b.Target, cmp.Or(b.SourceIP, "全局 (All)"), b.Reason)
	}
	fmt.Println(bar)
}

func formatAuditBytes(b int64) string {
	b = max(b, 0)
	const kb, mb, gb = 1024, 1024 * 1024, 1024 * 1024 * 1024
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.2f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
