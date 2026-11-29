//go:build !lite

// 文件职责：提供 Web 运维终端 (`singctl sr term`) 与 SSH 安全基线加固 (`singctl ssh`) 子命令。
package cmd

import (
	"cmp"
	"fmt"
	"strings"

	"singctl/internal/config"
	"singctl/internal/logger"
	"singctl/internal/ssh"
	"singctl/internal/terminal"

	"github.com/spf13/cobra"
)

// NewTerminalCmd creates the terminal management command.
func NewTerminalCmd(configPath string) *cobra.Command {
	var path, password string
	var port int
	var force bool

	installCmd := cfgLeaf("install", []string{"i"}, "一键安装并配置 Web 终端 (GoTTY + Tmux + mTLS)", configPath, nil, func(_ *cobra.Command, cfg *config.Config, resolvedPath string, _ []string) error {
		res, err := terminal.Install(cfg, resolvedPath, terminal.InstallOptions{Path: path, Port: port, Password: password, Force: force})
		if err != nil {
			return err
		}
		printTermGuide(true, res.SSHPort, res.Domain, res.NodeTag, res.SSHTunnelPath, res.P12Path, res.Password, res.ClientCrtPath, res.ClientKeyPath, res.URL)
		return nil
	})
	installCmd.Flags().StringVar(&path, "path", "", "隐蔽访问路径 (默认自动生成高强度随机路径，如 /term-8f9a2b)")
	installCmd.Flags().IntVar(&port, "port", terminal.DefaultTerminalPort, "GoTTY 本地监听端口 (仅监听 127.0.0.1)")
	installCmd.Flags().StringVar(&password, "password", "", "客户端证书 (.p12) 导出密码 (默认自动生成)")
	installCmd.Flags().BoolVarP(&force, "force", "f", false, "强制重新生成证书与覆盖安装")

	cmd := newCmd("term [command]", []string{"terminal", "gotty"}, "终端  : 管理基于 mTLS 双向认证的 Web 终端 (GoTTY + Tmux)", nil, func(c *cobra.Command, _ []string) error {
		return c.Help()
	})
	cmd.Long = "管理基于 GoTTY + Tmux + Caddy mTLS 双向 TLS 认证的持久化 Web 运维终端。未持有客户端证书的访问直接返回 404。"
	cmd.AddCommand(
		installCmd,
		cfgLeaf("uninstall", []string{"u"}, "卸载 Web 终端与相关证书，恢复 Caddy 路由", configPath, nil, func(_ *cobra.Command, cfg *config.Config, resolvedPath string, _ []string) error {
			return terminal.Uninstall(cfg, resolvedPath)
		}),
		cfgLeaf("status", []string{"s"}, "查看 Web 终端运行状态与访问路径", configPath, nil, func(_ *cobra.Command, cfg *config.Config, _ string, _ []string) error {
			st, err := terminal.Status(cfg)
			if err != nil {
				return err
			}
			printStatusSummary(st)
			return nil
		}),
		cfgLeaf("cert", []string{"c", "client-cert"}, "查看/导出客户端 mTLS 证书 (.p12) 与导入指引", configPath, nil, func(_ *cobra.Command, cfg *config.Config, _ string, _ []string) error {
			st, err := terminal.Status(cfg)
			if err != nil {
				return err
			}
			if _, err := terminal.ExportCert(); err != nil {
				return err
			}
			printTermGuide(false, st.SSHPort, st.Domain, st.NodeTag, st.SSHTunnelPath, st.P12Path, st.Password, st.ClientCrtPath, st.ClientKeyPath, st.URL)
			return nil
		}),
	)
	return cmd
}

func printTermGuide(isInstall bool, sshPort int, domain, nodeTag, tunnelPath, p12Path, password, crtPath, keyPath, url string) {
	if sshPort <= 0 {
		sshPort = terminal.DetectSSHPort()
	}
	portFlag := ""
	if sshPort != 22 {
		portFlag = fmt.Sprintf("-P %d ", sshPort)
	}
	sshPathPrefix := cmp.Or(strings.TrimPrefix(tunnelPath, "/"), "ssh-ws")
	tag := cmp.Or(nodeTag, "vps")
	bar := strings.Repeat("═", 75)

	fmt.Println()
	if isInstall {
		logger.Success("🎉 GoTTY + Tmux + wstunnel + Caddy mTLS 双模式运维环境部署成功！")
		fmt.Println(bar)
		fmt.Printf("🌐 Web 终端地址   : %s\n🚀 SSH 穿透路径   : %s\n🎯 本地 SSH 目标  : 127.0.0.1:%d\n🔒 安全认证模式   : mTLS 双向 TLS 证书 (无证书访问直接返回 404)\n📦 客户端证书包   : %s (导入密码: %s)\n📜 原生证书/私钥  : %s , %s\n",
			url, tunnelPath, sshPort, p12Path, password, crtPath, keyPath)
		fmt.Println(bar)
	} else {
		logger.Info("%s", bar)
		logger.Info("🔐 mTLS 客户端证书与 SSH-over-WSS 配置导出")
		logger.Info("%s", bar)
		fmt.Printf("📁 证书路径: %s\n", p12Path)
		if password != "" {
			fmt.Printf("🔑 导入密码: %s\n", password)
		}
	}
	fmt.Printf("\n📱【方案一：Web 终端 (.p12 证书)】\n  scp %sroot@%s:%s ./%s-client.p12\n  双击导入密码 [%s] 后访问: %s\n",
		portFlag, domain, p12Path, tag, password, cmp.Or(url, "(见 status)"))
	fmt.Printf("\n⚡【方案二：WezTerm / 本地终端原生 SSH 穿透 443 + mTLS】\n  mkdir -p ~/.ssh\n  scp %sroot@%s:%s ~/.ssh/%s-client.crt\n  scp %sroot@%s:%s ~/.ssh/%s-client.key\n\n  cat << 'EOF' >> ~/.ssh/config\n\nHost vps-%s\n    HostName %s\n    Port %d\n    User root\n    ProxyCommand wstunnel client --log-lvl off --tls-certificate ~/.ssh/%s-client.crt --tls-private-key ~/.ssh/%s-client.key --http-upgrade-path-prefix %s -L stdio://127.0.0.1:%d wss://%s\nEOF\n\n  ssh vps-%s\n%s\n\n",
		portFlag, domain, crtPath, tag, portFlag, domain, keyPath, tag, tag, domain, sshPort, tag, tag, sshPathPrefix, sshPort, domain, tag, bar)
	_ = config.Config{}
}

func printStatusSummary(st *terminal.StatusResult) {
	bar := "═══════════════════════════════════════════════════════════"
	fmt.Println()
	logger.Info("%s", bar)
	logger.Info("📊 Web 终端与 SSH 穿透 (GoTTY + wstunnel + mTLS) 运行状态")
	logger.Info("%s", bar)
	if st.Enabled {
		logger.Success("配置启用状态  : 已启用 (Enabled)")
	} else {
		logger.Warn("配置启用状态  : 未启用 (Disabled)")
	}
	if st.ServiceActive {
		logger.Success("GoTTY Web服务 : 正在运行 (gotty.service active, 127.0.0.1:%d)", st.Port)
	} else {
		logger.Warn("GoTTY Web服务 : 未运行 (gotty.service inactive)")
	}
	if st.WstunnelActive {
		logger.Success("wstunnel 服务 : 正在运行 (wstunnel.service active, 127.0.0.1:%d -> 127.0.0.1:%d)", st.SSHTunnelPort, st.SSHPort)
	} else {
		logger.Warn("wstunnel 服务 : 未运行 (wstunnel.service inactive)")
	}
	if st.URL != "" {
		fmt.Printf("🌐 Web 访问 URL: %s\n", st.URL)
	}
	fmt.Printf("🚪 SSH 穿透路径: %s\n", st.SSHTunnelPath)
	if st.P12Exists {
		logger.Success("客户端证书包  : 已就绪 (%s)", st.P12Path)
		if st.Password != "" {
			fmt.Printf("🔑 证书导入密码: %s\n", st.Password)
		}
	} else {
		logger.Warn("客户端证书包  : 未找到 (%s)", st.P12Path)
	}
	if st.ClientCrtExists {
		logger.Success("原生证书密钥  : 已就绪 (%s, %s)", st.ClientCrtPath, st.ClientKeyPath)
	}
	fmt.Println(bar + "\n")
}

// NewSSHCmd creates the top-level 'ssh' command for singctl.
func NewSSHCmd() *cobra.Command {
	sshCmd := &cobra.Command{
		Use: "ssh", Short: "SSH   : 批量免密、端口收敛与安全加固管理",
		Long: "提供完整的服务器 SSH 安全基线加固与自动化免密管理能力，支持 ./ssh-init.yaml 批量双端口防锁死切换与 ~/.ssh/config 托管。",
	}
	var configFile, targetPath, hostName, outputPath string
	var concurrency, overridePort int
	var dryRun, skipConfig, disablePassword, force bool

	runWithHosts := func(use, short string, extraFlags func(*cobra.Command), fn func([]*ssh.Host) error) *cobra.Command {
		c := newCmd(use, nil, short, nil, func(*cobra.Command, []string) error {
			_, hosts, err := ssh.LoadConfig(configFile)
			if err != nil {
				return err
			}
			return fn(hosts)
		})
		c.Flags().StringVarP(&configFile, "file", "f", "ssh-init.yaml", "Path to configuration file")
		c.Flags().IntVarP(&concurrency, "concurrency", "j", 5, "Number of concurrent workers")
		if extraFlags != nil {
			extraFlags(c)
		}
		return c
	}

	initCmd := runWithHosts("init", "一键执行: 批量分发公钥、验证免密、切换端口与加固回写", func(c *cobra.Command) {
		c.Flags().BoolVar(&dryRun, "dry-run", false, "Simulate checks without making permanent changes")
		c.Flags().BoolVar(&skipConfig, "skip-config", false, "Do not write or update local ~/.ssh/config")
	}, func(hosts []*ssh.Host) error {
		ssh.PrintExecutionReport(ssh.NewRunner().RunInit(hosts, concurrency, dryRun, skipConfig))
		return nil
	})
	testCmd := runWithHosts("test", "健康审计: 探测主机端口连通性、免密状态与密码开关", nil, func(hosts []*ssh.Host) error {
		ssh.PrintTestReport(ssh.NewRunner().RunTest(hosts, concurrency))
		return nil
	})
	pushCmd := runWithHosts("push-key", "免密分发: 批量将本地公钥分发并授权至目标机器", nil, func(hosts []*ssh.Host) error {
		ssh.PrintExecutionReport(ssh.NewRunner().RunPushKey(hosts, concurrency))
		return nil
	})
	hardenCmd := runWithHosts("harden", "独立加固: 对已免密的主机执行端口收敛、关密码与防火墙配置", func(c *cobra.Command) {
		c.Flags().IntVarP(&overridePort, "target-port", "p", 0, "Override target SSH port")
		c.Flags().BoolVar(&disablePassword, "disable-password", true, "Disable password authentication")
		c.Flags().BoolVar(&skipConfig, "skip-config", false, "Do not write or update local ~/.ssh/config")
	}, func(hosts []*ssh.Host) error {
		ssh.PrintExecutionReport(ssh.NewRunner().RunHarden(hosts, concurrency, overridePort, disablePassword, skipConfig))
		return nil
	})

	configCmd := &cobra.Command{Use: "config", Short: "配置管理: 管理本地 ~/.ssh/config 增量托管块"}
	syncCmd := newCmd("sync", nil, "同步配置: 将 ssh-init.yaml 主机信息幂等写入 ~/.ssh/config", nil, func(*cobra.Command, []string) error {
		_, hosts, err := ssh.LoadConfig(configFile)
		if err != nil {
			return err
		}
		cfgMgr := ssh.NewLocalConfigManager(targetPath)
		if err := cfgMgr.SyncHosts(hosts); err != nil {
			return err
		}
		logger.Success("成功同步 %d 台主机配置至 %s", len(hosts), cfgMgr.GetConfigPath())
		return nil
	})
	syncCmd.Flags().StringVarP(&configFile, "file", "f", "ssh-init.yaml", "Path to configuration file")
	syncCmd.Flags().StringVarP(&targetPath, "output", "o", "", "Custom target ssh config path (defaults to ~/.ssh/config)")

	listCmd := newCmd("list", nil, "查看托管: 列出 ~/.ssh/config 中由 singctl 托管的所有节点", nil, func(*cobra.Command, []string) error {
		cfgMgr := ssh.NewLocalConfigManager(targetPath)
		hosts, err := cfgMgr.ListManagedHosts()
		if err != nil {
			return err
		}
		ssh.PrintManagedHosts(hosts, cfgMgr.GetConfigPath())
		return nil
	})
	listCmd.Flags().StringVarP(&targetPath, "ssh-config", "s", "", "Custom ssh config path")

	cleanCmd := newCmd("clean", nil, "清理托管: 从 ~/.ssh/config 中移除 singctl 托管标记块", nil, func(*cobra.Command, []string) error {
		cfgMgr := ssh.NewLocalConfigManager(targetPath)
		count, err := cfgMgr.CleanManagedHosts(hostName)
		if err != nil {
			return err
		}
		if count == 0 {
			logger.Warn("未匹配到需要清理的托管标记块。")
		} else {
			logger.Success("已成功从 %s 清理 %d 个托管标记块。", cfgMgr.GetConfigPath(), count)
		}
		return nil
	})
	cleanCmd.Flags().StringVarP(&hostName, "name", "n", "", "Host alias to clean (leave empty to clean all singctl hosts)")
	cleanCmd.Flags().StringVarP(&targetPath, "ssh-config", "s", "", "Custom ssh config path")
	configCmd.AddCommand(syncCmd, listCmd, cleanCmd)

	tplCmd := newCmd("tpl", []string{"template"}, "生成模板: 在当前目录生成标准 ssh-init.yaml 配置文件模板", nil, func(*cobra.Command, []string) error {
		if err := ssh.GenerateTemplate(outputPath, force); err != nil {
			return err
		}
		logger.Success("已在当前目录生成配置文件模板: %s", cmp.Or(outputPath, "ssh-init.yaml"))
		logger.Info("💡 提示: 请根据实际服务器 IP 与初始密码编辑该文件，然后运行 'singctl ssh init' 即可。")
		return nil
	})
	tplCmd.Flags().StringVarP(&outputPath, "output", "o", "ssh-init.yaml", "Destination file path")
	tplCmd.Flags().BoolVarP(&force, "force", "F", false, "Overwrite existing file if present")

	sshCmd.AddCommand(initCmd, testCmd, pushCmd, hardenCmd, configCmd, tplCmd)
	return sshCmd
}
