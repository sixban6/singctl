//go:build !lite

// 文件职责：提供 CLI 多节点舰队管理 (`singctl fleet`) 列表、纳管、下线、批量运维、安全自愈及新裸机零配置开荒子命令。
package cmd

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"singctl/internal/constant"
	"singctl/internal/firewall"
	"singctl/internal/fleet"
	"singctl/internal/heal"
	"singctl/internal/logger"
	"singctl/internal/subhub"

	"github.com/spf13/cobra"
)

type fleetCmdContext struct {
	defaultConfigPath, fleetFile, subhubDir string
}

func (fc *fleetCmdContext) buildManager(c *cobra.Command) *fleet.Manager {
	resolvedCfg := resolveConfigFlag(c, fc.defaultConfigPath)
	fPath := cmp.Or(fc.fleetFile, fleet.ResolveFleetFilePath(resolvedCfg))
	var subStore *subhub.Store
	if strings.TrimSpace(fc.subhubDir) != "" {
		subStore = subhub.NewStore(strings.TrimSpace(fc.subhubDir), "")
	} else if st, err := os.Stat(constant.SubStoreDir); err == nil && st.IsDir() {
		subStore = subhub.NewStore("", "")
	}
	mgr := fleet.NewManager(fleet.NewStore(fPath), subStore)
	if resolvedCfg != "" {
		mgr.ConfigPath = resolvedCfg
	}
	return mgr
}

// NewFleetCmd 创建多节点舰队编排命令 (`singctl fleet` / `singctl fl`)。
func NewFleetCmd(configPath string) *cobra.Command {
	fc := &fleetCmdContext{defaultConfigPath: configPath}
	cmd := &cobra.Command{
		Use: "fleet", Aliases: []string{"fl", "cluster"},
		Short: "舰队  : 多节点全球服务器编排与订阅自动汇总 (简写 singctl fl)",
		Long:  "无 Agent 轻量级多节点集群管控：支持一键纳管多台 VPS、并发健康体检、全网一键轮换密码并自动汇总至主控 SubHub 总订阅。",
	}
	cmd.PersistentFlags().StringVar(&fc.fleetFile, "fleet-file", "", "指定舰队配置文件路径 (默认与 singctl.yaml 同目录 fleet.yaml)")
	cmd.PersistentFlags().StringVar(&fc.subhubDir, "subhub-dir", "", "指定本地 SubHub 数据目录 (服务端默认自动关联 /etc/sub-store)")
	cmd.AddCommand(
		newFleetListCmd(fc), newFleetAddCmd(fc), newFleetRemoveCmd(fc),
		newFleetBatchCmd(fc, "sync", nil, "并发拉取所有子节点最新 HY2/Reality 链接并汇总至本机 SubHub", "sync", false),
		newFleetBatchCmd(fc, "probe", []string{"ping"}, "零 SSH 日志毫秒级 HTTPS :443 网关探活与证书余期巡检", "probe", false),
		newFleetDoctorCmd(fc),
		newFleetBatchCmd(fc, "reset", nil, "全网一键轮换所有子节点代理密码/Reality密钥并自动同步至总订阅", "reset", false),
		newFleetBatchCmd(fc, "update", []string{"up", "upgrade"}, "全网并发升级所有子节点的 SingCtl 至官方最新版", "update", false),
		newFleetFirewallSyncCmd(fc),
		newFleetBootstrapCmd(fc), newFleetHealCmd(fc),
	)
	return cmd
}

func newFleetListCmd(fc *fleetCmdContext) *cobra.Command {
	var listProbe bool
	cmd := newCmd("list", []string{"ls", "status"}, "查看已纳管的全部舰队子节点与状态汇总 (支持 --probe 秒级 HTTPS 探活)", nil, func(c *cobra.Command, _ []string) error {
		mgr := fc.buildManager(c)
		if listProbe {
			_, _ = mgr.ProbeNodes(c.Context(), nil)
		}
		nodes, err := mgr.Store.ListPublic()
		if err != nil {
			return err
		}
		if len(nodes) == 0 {
			logger.Info("当前尚未纳管任何子节点。可使用 'singctl fleet add <id> --alias <ssh别名>' 或在 Web 面板添加。")
			return nil
		}
		bar := strings.Repeat("═", 86)
		fmt.Println("\n" + bar)
		fmt.Printf(" %-12s %-14s %-20s %-8s %-7s %-8s %-10s %-6s\n", "ID", "名称", "地址/SSH别名", "状态", "延迟", "健康分", "版本", "节点数")
		fmt.Println(strings.Repeat("─", 86))
		for _, n := range nodes {
			state, score, rtt := "离线", "-", "-"
			if n.Online {
				state = "在线 ✓"
			}
			if n.DoctorScore > 0 {
				score = fmt.Sprintf("%d/100", n.DoctorScore)
			}
			if n.LatencyMs > 0 {
				rtt = fmt.Sprintf("%dms", n.LatencyMs)
			}
			fmt.Printf(" %-12s %-14s %-20s %-8s %-7s %-8s %-10s %-6d\n",
				n.ID, truncateRuneText(n.Name, 12, "…"), truncateRuneText(cmp.Or(n.SSHAlias, n.Host), 18, "..."),
				state, rtt, score, cmp.Or(n.SingctlVersion, "-"), n.SyncedNodes)
		}
		fmt.Println(bar)
		return nil
	})
	cmd.Flags().BoolVar(&listProbe, "probe", false, "展示前并发执行一次零 SSH 日志的 HTTPS :443 毫秒级探活")
	return cmd
}

func newFleetAddCmd(fc *fleetCmdContext) *cobra.Command {
	var addName, addHost, addAlias, addUser, addKey, addPassword string
	var addPort int
	var addSync bool
	cmd := newCmd("add <id>", nil, "纳管一台已部署 SingCtl 的远端服务器并自动汇总订阅", cobra.ExactArgs(1), func(c *cobra.Command, args []string) error {
		mgr := fc.buildManager(c)
		node, err := mgr.Store.Upsert(fleet.UpsertInput{
			ID: args[0], Name: addName, Host: addHost, Port: addPort,
			User: addUser, SSHAlias: addAlias, KeyPath: addKey, Password: addPassword,
		})
		if err != nil {
			return err
		}
		logger.Success("已保存舰队子节点 [%s (%s)]", node.Name, node.ID)
		if addSync {
			logger.Info("正在通过 SSH 探测并同步远端代理节点...")
			if res := mgr.SyncNode(c.Context(), node.ID); res.Success {
				logger.Success("[%s] %s", res.Name, res.Message)
			} else {
				logger.Warn("[%s] 首次同步未成功: %s", node.Name, res.Message)
			}
		}
		return nil
	})
	cmd.Flags().StringVar(&addName, "name", "", "子节点显示名称 (例如: 美西洛杉矶)")
	cmd.Flags().StringVar(&addHost, "host", "", "服务器公网 IP 或域名")
	cmd.Flags().StringVar(&addAlias, "alias", "", "使用本地 ~/.ssh/config 中已配置的 SSH 别名 (例如: vps_us)")
	cmd.Flags().IntVar(&addPort, "port", 22, "SSH 端口")
	cmd.Flags().StringVar(&addUser, "user", "root", "SSH 用户名")
	cmd.Flags().StringVar(&addKey, "key", "", "本地 SSH 私钥路径 (例如 ~/.ssh/id_ed25519)")
	cmd.Flags().StringVar(&addPassword, "password", "", "SSH 密码 (推荐使用密钥或 --alias)")
	cmd.Flags().BoolVar(&addSync, "sync", true, "添加后立即拉取该机器节点并写入主订阅")
	return cmd
}

func newFleetRemoveCmd(fc *fleetCmdContext) *cobra.Command {
	var keepDNS bool
	cmd := newCmd("remove <id>", []string{"rm", "del", "delete"}, "移除指定子节点并自动清理总订阅源及关联 DNS 解析", cobra.ExactArgs(1), func(c *cobra.Command, args []string) error {
		dnsDeleted, err := fc.buildManager(c).RemoveNodeWithOptions(c.Context(), args[0], keepDNS)
		if err != nil {
			return err
		}
		if dnsDeleted {
			logger.Success("已移除子节点 [%s]，并同步清理聚合订阅源与自动创建的 Cloudflare DNS 记录。", args[0])
		} else {
			logger.Success("已移除子节点 [%s] 并清理关联聚合订阅源。", args[0])
		}
		return nil
	})
	cmd.Flags().BoolVar(&keepDNS, "keep-dns", false, "保留该节点在 Cloudflare 自动创建的 DNS 解析记录")
	return cmd
}

func newFleetBatchCmd(fc *fleetCmdContext, use string, aliases []string, short, action string, showDetail bool) *cobra.Command {
	return newCmd(use+" [id...]", aliases, short, nil, func(c *cobra.Command, args []string) error {
		return runFleetBatchAction(c, fc, action, args, showDetail)
	})
}

func runFleetBatchAction(c *cobra.Command, fc *fleetCmdContext, action string, args []string, showDetail bool) error {
	logger.Info("正在并发执行舰队指令 [%s] ...", action)
	results, err := fc.buildManager(c).RunAcross(c.Context(), action, args)
	if err != nil {
		return err
	}
	if len(results) == 0 {
		logger.Warn("未匹配到任何已纳管的子节点。")
		return nil
	}
	for _, r := range results {
		if r.Success {
			logger.Success("✓ [%s (%s)] %s", r.Name, r.ID, r.Message)
		} else {
			logger.Error("✗ [%s (%s)] %s", r.Name, r.ID, r.Message)
		}
		if showDetail && strings.TrimSpace(r.Output) != "" {
			fmt.Println(r.Output + "\n")
		}
	}
	if action == "update" && len(args) == 0 {
		if res, rErr := firewall.Reconcile(c.Context(), firewall.ReconcileOptions{
			OnlyIfManaged: true,
			ConfigPath:    resolveConfigFlag(c, fc.defaultConfigPath),
		}); rErr != nil {
			logger.Warn("主控本机防火墙调谐提示: %v", rErr)
		} else if res.Applied {
			logger.Success("✓ [主控本机] 安全防火墙已同步至 Template v%d", res.TemplateVersion)
		}
		_, _ = firewall.SyncFail2banIfNeeded(c.Context(), nil)
	}
	return nil
}

func newFleetFirewallSyncCmd(fc *fleetCmdContext) *cobra.Command {
	return newCmd("fw-sync [id...]", []string{"firewall-sync"}, "金丝雀优先滚动同步全舰队 sec_block.nft v2 与 fail2ban（含 30s 回滚熔断）", nil, func(c *cobra.Command, args []string) error {
		logger.Info("正在执行舰队安全防火墙与 fail2ban 金丝雀优先同步...")
		rep, err := fc.buildManager(c).SyncFirewallFleet(c.Context(), args)
		if err != nil {
			return err
		}
		for _, r := range rep.Results {
			if r.Success {
				logger.Success("✓ [%s (%s)] %s", r.Name, r.ID, r.Message)
			} else {
				logger.Error("✗ [%s (%s)] %s", r.Name, r.ID, r.Message)
			}
		}
		if rep.CircuitBreakerHit {
			return fmt.Errorf("%s", rep.CircuitBreakerNote)
		}
		return nil
	})
}

func newFleetDoctorCmd(fc *fleetCmdContext) *cobra.Command {
	var verboseDoctor bool
	cmd := newCmd("doctor [id...]", []string{"doc", "check"}, "并发对所有子节点执行全链路健康体检与流媒体解锁对比", nil, func(c *cobra.Command, args []string) error {
		return runFleetBatchAction(c, fc, "doctor", args, verboseDoctor)
	})
	cmd.Flags().BoolVarP(&verboseDoctor, "verbose", "v", false, "输出每台子节点的完整体检报告明细")
	return cmd
}

func newFleetHealCmd(fc *fleetCmdContext) *cobra.Command {
	var checkOnly, noReboot, enableTimers, includeLocal bool
	var schedule string
	cmd := newCmd("heal [id...]", []string{"auto-heal", "patch", "sec-heal"}, "全舰队三层安全自愈：并发热修复组件/系统漏洞 + 单台串行滚动重启 + 异常熔断保护", nil, func(c *cobra.Command, args []string) error {
		mgr := fc.buildManager(c)
		resolvedCfg := resolveConfigFlag(c, fc.defaultConfigPath)
		if checkOnly {
			logger.Info("正在并发扫描全舰队节点的三层安全态势...")
		} else {
			logger.Info("正在对全舰队执行三层无感安全自愈（内核更新采用单台串行滚动重启 + 故障熔断）...")
		}
		rep, err := mgr.HealFleet(c.Context(), fleet.FleetHealOptions{
			CheckOnly: checkOnly, AllowReboot: !noReboot, EnableTimers: enableTimers, Schedule: schedule, TargetIDs: args,
		})
		if err != nil {
			return err
		}
		for _, r := range rep.Results {
			if r.Success {
				extra := ""
				if r.Rebooted {
					extra = fmt.Sprintf(" [已平滑滚动重启 · 健康分 %d/100]", r.DoctorScoreAfterReboot)
				} else if r.RebootRequired {
					extra = " [待维护窗口重启生效内核]"
				}
				logger.Success("✓ 子节点 [%s (%s)] %s%s", r.Name, r.ID, r.Summary, extra)
			} else {
				logger.Error("✗ 子节点 [%s (%s)] %s", r.Name, r.ID, r.Summary)
			}
		}
		if rep.CircuitBreakerHit {
			logger.Error("🚨 熔断告警: %s", rep.CircuitBreakerNote)
		}
		if len(args) == 0 && includeLocal {
			if enableTimers {
				p := heal.Scan(c.Context(), resolvedCfg, "").Policy
				p.AutoHealEnabled = true
				if strings.TrimSpace(schedule) != "" {
					p.Schedule = strings.TrimSpace(schedule)
				}
				_, _ = heal.ApplyPolicy(resolvedCfg, p)
			}
			if localRes, lErr := heal.Run(c.Context(), heal.RunOptions{ConfigPath: resolvedCfg, CheckOnly: checkOnly, Trigger: "fleet"}); lErr == nil {
				if checkOnly {
					logger.Info("✓ 主控本机态势: %s (待修复组件=%d, 系统补丁=%d, 需重启=%v)",
						localRes.Status.PostureLabel, localRes.Status.Core.PendingCount, localRes.Status.OS.SecurityCount, localRes.Status.Kernel.RebootRequired)
				} else {
					logger.Success("✓ 主控本机: %s", localRes.Execution.Summary)
				}
			}
		}
		return nil
	})
	cmd.Flags().BoolVar(&checkOnly, "check", false, "仅扫描全舰队安全态势，不执行变更或重启")
	cmd.Flags().BoolVar(&noReboot, "no-reboot", false, "仅热修复组件与动态库，跳过子节点的串行滚动重启")
	cmd.Flags().BoolVar(&enableTimers, "enable-timer", false, "为所有子节点及主控统一开启每日凌晨 04:00 自动安全自愈定时器")
	cmd.Flags().StringVar(&schedule, "schedule", "", "自定义自动巡检时间 (默认 '*-*-* 04:00:00')")
	cmd.Flags().BoolVar(&includeLocal, "include-master", true, "全量执行时同步自愈主控本机 (主控不自动重启)")
	return cmd
}

func newFleetBootstrapCmd(fc *fleetCmdContext) *cobra.Command {
	var bsIn fleet.BootstrapInput
	var bsHardenSSH, bsYes bool
	cmd := newCmd("new [host[:port] | id] [host[:port]]", []string{"init", "bs", "bootstrap"}, "新购裸机智能零配置开荒：复用主控凭据 + 自动创建 .cdn 灰云 DNS + SSH(22→2222免密) + 四核部署纳管", cobra.MaximumNArgs(2), func(c *cobra.Command, args []string) error {
		portChanged, userChanged := c.Flags().Changed("port"), c.Flags().Changed("user")
		applyPositionalFleetNewArgs(args, &bsIn, portChanged, userChanged)
		normalizeBootstrapHostFields(&bsIn, portChanged, userChanged)
		bsIn.HardenSSH = &bsHardenSSH
		bsIn.CFDNSKey = cmp.Or(bsIn.CFDNSKey, os.Getenv("CF_DNS_API_TOKEN"))
		mgr := fc.buildManager(c)
		usedWizard := false
		if strings.TrimSpace(bsIn.Host) == "" && strings.TrimSpace(bsIn.SSHAlias) == "" {
			if !isInteractiveTerminal() {
				return errors.New("请指定新服务器公网 IP (如 'singctl fl new 203.0.113.10')，或在交互式终端直接运行 'singctl fl new'")
			}
			fmt.Println("\n🚀 SingCtl 舰队智能零配置开荒向导（自动复用主控配置与 Cloudflare DNS）\n" + strings.Repeat("─", 70))
			hostVal, pErr := promptLine("1. 新服务器公网 IP 地址 (支持 ip:port): ")
			if pErr != nil || strings.TrimSpace(hostVal) == "" {
				return errors.New("已取消：新服务器公网 IP 不能为空")
			}
			bsIn.Host = strings.TrimSpace(hostVal)
			normalizeBootstrapHostFields(&bsIn, portChanged, userChanged)
			if bsIn.Password == "" && bsIn.KeyPath == "" {
				sec, sErr := promptPasswordNoEcho("2. root 初始 SSH 密码 (输入不回显，若已配免密直接回车): ")
				if sErr != nil {
					return sErr
				}
				bsIn.Password = strings.TrimSpace(sec)
			}
			usedWizard = true
		}
		plan, err := mgr.PreviewBootstrapNode(c.Context(), bsIn)
		if err != nil {
			return err
		}
		bsIn.ID, bsIn.Name = plan.ID, plan.Name
		if isInteractiveTerminal() && !bsYes && usedWizard && !confirmFleetBootstrapPlan(plan, bsIn.Port) {
			logger.Warn("已取消新节点开荒操作。")
			return nil
		}
		logger.Info("正在连接新机器 [%s (%s)] -> 域名: %s | SSH 收敛端口: %d (预计耗时 40~90 秒)...",
			plan.Name, plan.ID, cmp.Or(plan.Domain, "自动分配"), plan.TargetSSHPort)
		res, err := mgr.BootstrapNode(c.Context(), bsIn)
		if err != nil {
			return err
		}
		if !res.Success {
			return fmt.Errorf("%s", res.Message)
		}
		logger.Success("🎉 [%s] %s", res.Name, res.Message)
		return nil
	})
	cmd.Flags().StringVar(&bsIn.Name, "name", "", "(可选) 子节点显示名称，留空按 IP 归属地自动生成中文名")
	cmd.Flags().StringVar(&bsIn.Host, "host", "", "新服务器公网 IP 或主机名 (不传则进入免回显交互向导)")
	cmd.Flags().StringVar(&bsIn.SSHAlias, "alias", "", "本地 ~/.ssh/config 别名")
	cmd.Flags().IntVar(&bsIn.Port, "port", 22, "初始 SSH 端口 (新购裸机通常为 22)")
	cmd.Flags().StringVar(&bsIn.User, "user", "root", "SSH 用户名")
	cmd.Flags().StringVar(&bsIn.KeyPath, "key", "", "初始 SSH 私钥路径 (若新机使用密码登录可留空)")
	cmd.Flags().StringVar(&bsIn.Password, "password", "", "初始 SSH 登录密码 (加固完成后自动擦除明文并切为密钥免密)")
	cmd.Flags().BoolVar(&bsHardenSSH, "harden-ssh", true, "自动注入主控+本机公钥、验证切换 SSH 端口并禁用密码登录")
	cmd.Flags().IntVar(&bsIn.TargetSSHPort, "target-port", fleet.DefaultTargetSSHPort, "SSH 安全加固目标端口 (默认收敛至 2222)")
	cmd.Flags().StringVar(&bsIn.ExtraAuthorizedKeys, "extra-pubkey", "", "(可选) 额外写入新机的管理员 SSH 公钥字符串")
	cmd.Flags().StringVar(&bsIn.NodeDomain, "domain", "", "(可选) 绑定域名，留空自动从主控根域名分配 <id>.cdn.<根域名> 并创建灰云解析")
	cmd.Flags().IntVar(&bsIn.Hy2Port, "hy2-port", 443, "(可选) Hysteria 2 (UDP QUIC) 对外监听与订阅端口，默认 443")
	cmd.Flags().IntVar(&bsIn.VlessPort, "vless-port", 443, "(可选) VLESS Reality (TCP) 与 HTTPS 网关对外监听与订阅端口，默认 443")
	cmd.Flags().StringVar(&bsIn.SubstoreDomain, "sub-domain", "", "(可选) 独立订阅域名")
	cmd.Flags().StringVar(&bsIn.CFDNSKey, "cf-token", "", "(可选) Cloudflare DNS Token，留空自动复用主控配置")
	cmd.Flags().StringVar(&bsIn.NodeTag, "tag", "", "(可选) 节点代号，留空与自动推导的 <id> 一致")
	cmd.Flags().StringVar(&bsIn.SNI, "sni", "", "(可选) Reality SNI 伪装域名，留空自动复用主控配置")
	cmd.Flags().BoolVar(&bsIn.SkipDNS, "skip-dns", false, "跳过自动调用 Cloudflare API 创建/更新 DNS 记录")
	cmd.Flags().BoolVar(&bsIn.Reprovision, "reprovision", false, "针对已重装系统的已纳管节点执行原地重开")
	cmd.Flags().BoolVarP(&bsYes, "yes", "y", false, "交互模式下跳过最终确认直接执行")
	return cmd
}

func confirmFleetBootstrapPlan(plan fleet.BootstrapPlan, initialPort int) bool {
	dnsDesc := plan.Domain
	if plan.DomainAutoDerive {
		dnsDesc += " (自动创建 Cloudflare 灰云解析)"
	}
	cfDesc := "使用显式传入 Token"
	if plan.InheritCFToken {
		cfDesc = "复用主控 cf_dns_key"
	}
	fmt.Println(strings.Repeat("─", 70))
	fmt.Printf("  • 节点代号与名称 : %s (%s)\n  • 目标主机与端口 : %s (SSH %d → %d 免密禁密码 | HY2端口 %d | VLESS端口 %d)\n  • 绑定节点域名   : %s\n  • 继承主控参数   : %s | SNI=%s | HY2=%d/%d Mbps\n",
		plan.ID, plan.Name, plan.Host, cmp.Or(initialPort, 22), plan.TargetSSHPort, plan.Hy2Port, plan.VlessPort,
		cmp.Or(dnsDesc, "待指定"), cfDesc, plan.SNI, plan.Hy2Up, plan.Hy2Down)
	fmt.Println(strings.Repeat("─", 70))
	ans, _ := promptLine("确认开始全自动加固与部署? [Y/n]: ")
	ans = strings.ToLower(strings.TrimSpace(ans))
	return ans == "" || ans == "y" || ans == "yes"
}

func normalizeBootstrapHostFields(bsIn *fleet.BootstrapInput, portChanged, userChanged bool) {
	if h, p, u, ok := SplitHostPortUser(bsIn.Host); ok {
		bsIn.Host = h
		if p > 0 && !portChanged {
			bsIn.Port = p
		}
		if u != "" && !userChanged {
			bsIn.User = u
		}
	}
}

func isInteractiveTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func promptLine(prompt string) (string, error) {
	fmt.Print(prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

func promptPasswordNoEcho(prompt string) (string, error) {
	fmt.Print(prompt)
	if runtime.GOOS != "windows" {
		if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
			defer tty.Close()
			disable := exec.Command("stty", "-echo")
			disable.Stdin = tty
			if disable.Run() == nil {
				restore := func() { en := exec.Command("stty", "echo"); en.Stdin = tty; _ = en.Run() }
				sigCh := make(chan os.Signal, 1)
				signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
				done := make(chan struct{})
				go func() {
					select {
					case <-sigCh:
						restore()
						fmt.Fprintln(tty)
						os.Exit(130)
					case <-done:
					}
				}()
				line, rErr := bufio.NewReader(tty).ReadString('\n')
				close(done)
				signal.Stop(sigCh)
				restore()
				fmt.Fprintln(tty)
				return strings.TrimRight(line, "\r\n"), rErr
			}
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

// ApplyPositionalFleetNewArgs 解析 `singctl fl new` 的位置参数。
func ApplyPositionalFleetNewArgs(args []string, bsIn *fleet.BootstrapInput, portFlagChanged, userFlagChanged bool) {
	applyPositionalFleetNewArgs(args, bsIn, portFlagChanged, userFlagChanged)
}

func applyPositionalFleetNewArgs(args []string, bsIn *fleet.BootstrapInput, portFlagChanged, userFlagChanged bool) {
	if len(args) == 0 || bsIn == nil {
		return
	}
	if len(args) == 1 {
		arg := strings.TrimSpace(args[0])
		if (strings.ContainsAny(arg, ".:@") || net.ParseIP(arg) != nil) && strings.TrimSpace(bsIn.Host) == "" {
			applyHostArgToBootstrap(arg, bsIn, portFlagChanged, userFlagChanged)
			return
		}
		bsIn.ID = arg
		return
	}
	bsIn.ID = strings.TrimSpace(args[0])
	if strings.TrimSpace(bsIn.Host) == "" {
		applyHostArgToBootstrap(strings.TrimSpace(args[1]), bsIn, portFlagChanged, userFlagChanged)
	}
}

func applyHostArgToBootstrap(raw string, bsIn *fleet.BootstrapInput, portFlagChanged, userFlagChanged bool) {
	if h, p, u, ok := SplitHostPortUser(raw); ok {
		bsIn.Host = h
		if p > 0 && !portFlagChanged {
			bsIn.Port = p
		}
		if u != "" && !userFlagChanged {
			bsIn.User = u
		}
		return
	}
	bsIn.Host = raw
}

// SplitHostPortUser 解析形如 `[user@]host[:port]` 的连接目标表达式。
func SplitHostPortUser(raw string) (host string, port int, user string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", false
	}
	if u, rest, hasAt := strings.Cut(s, "@"); hasAt && u != "" && rest != "" {
		user, s = strings.TrimSpace(u), strings.TrimSpace(rest)
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil && h != "" && pStr != "" {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			return strings.Trim(h, "[]"), p, user, true
		}
	}
	if user != "" {
		return strings.Trim(s, "[]"), 0, user, true
	}
	return s, 0, "", false
}
