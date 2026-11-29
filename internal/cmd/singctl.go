package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"

	"singctl/configs"
	"singctl/internal/common/redact"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/doctor"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/safecommit"
	"singctl/internal/singbox"
	"singctl/internal/updater"
	"singctl/internal/webui"

	"github.com/spf13/cobra"
)

// NewInfoCommand creates the info command.
func NewInfoCommand(version string) *cobra.Command {
	return newCmd("info", nil, "配置  : 查看配置信息", nil, func(cmd *cobra.Command, _ []string) error {
		return showSystemInfo(cmd.Flag("config").Value.String(), version)
	})
}

// DoctorCmdDeps 封装 `singctl doctor` 命令的可注入依赖（零值回退生产默认实现）。
type DoctorCmdDeps struct {
	ProcRoot, SingBoxConfigPath, SmartDNSConfPath, AdGuardConfPath string
	Runner                                                         *doctor.Runner
	BuildEnv                                                       func(cfg *config.Config, resolvedPath string) *doctor.Env
	RunServerDoctor                                                func(cfg *config.Config) *doctor.DoctorReport
	IsServerEnv                                                    func(cfg *config.Config) bool
}

var allowedCLIDoctorFixes = map[string]bool{
	"protect-tailscale-oom": true, "sync-dns-local": true,
	"sync-smartdns-ipv6": true, "disable-flow-offload": true,
}

func buildCLIDoctorEnv(cfg *config.Config, resolvedPath string, deps DoctorCmdDeps) *doctor.Env {
	var env *doctor.Env
	if deps.BuildEnv != nil {
		env = deps.BuildEnv(cfg, resolvedPath)
	}
	if env == nil {
		env = &doctor.Env{
			Config: cfg, ConfigPath: resolvedPath,
			SingBoxConfigPath: cmp.Or(strings.TrimSpace(deps.SingBoxConfigPath), constant.SingBoxConfigFile),
			SmartDNSConfPath:  cmp.Or(strings.TrimSpace(deps.SmartDNSConfPath), constant.SmartDNSConfigFile),
			AdGuardConfPath:   cmp.Or(strings.TrimSpace(deps.AdGuardConfPath), constant.AdGuardConfigFile),
			ProcRoot:          strings.TrimSpace(deps.ProcRoot),
		}
	}
	if env.Config == nil {
		env.Config = cfg
	}
	procRoot := cmp.Or(strings.TrimSpace(env.ProcRoot), strings.TrimSpace(deps.ProcRoot))
	sbPath := cmp.Or(strings.TrimSpace(env.SingBoxConfigPath), strings.TrimSpace(deps.SingBoxConfigPath), constant.SingBoxConfigFile)
	workPath := ""
	if sbPath == constant.SingBoxConfigFile {
		workPath = constant.SingBoxWorkConfigFile
	}
	defaults := map[string]func(context.Context) (string, error){
		"protect-tailscale-oom": func(context.Context) (string, error) {
			st, err := safecommit.ProtectTailscaledOOM(procRoot)
			if err != nil {
				return "", err
			}
			return cmp.Or(st.Message, "已为 tailscaled 开启 OOM 免疫保护"), nil
		},
		"sync-dns-local": func(ctx context.Context) (string, error) {
			dnsPort, dnsEnabled := 5353, true
			if cfg != nil {
				dnsPort, dnsEnabled = cfg.DNS.GetDNSPort(), cfg.DNS.IsEnabled()
			}
			useExternal := dnsEnabled && doctor.ProbeLocalDNS(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))) == nil
			var changed bool
			var err error
			var fallbackIP string
			if useExternal {
				changed, err = singbox.SyncLiveSingBoxDNSLocal(ctx, sbPath, workPath, true, dnsPort)
			} else {
				fallbackIP = singbox.ProbeSafeWANFallbackDNS(nil, nil)
				changed, err = singbox.SyncLiveSingBoxDNSLocalWithFallback(ctx, sbPath, workPath, false, dnsPort, fallbackIP)
			}
			if err != nil {
				return "", err
			}
			if useExternal {
				return fmt.Sprintf("已同步 sing-box dns_local 至本地防劫持 DNS 127.0.0.1:%d (changed=%v)", dnsPort, changed), nil
			}
			return fmt.Sprintf("已同步 sing-box dns_local 至运营商/基础公网 DNS 兜底 (%s) (changed=%v)",
				cmp.Or(singbox.InspectSingBoxDNSLocalTarget(sbPath), "udp://"+fallbackIP+":53"), changed), nil
		},
		"sync-smartdns-ipv6": func(ctx context.Context) (string, error) {
			sdEng, ok := localdns.NewRegistry(cfg, localdns.EngineDeps{ConfigPath: resolvedPath}).Get(constant.DNSEngineSmartDNS)
			if !ok || sdEng == nil || !sdEng.IsInstalled() {
				return "", errors.New("未检测到已安装的 SmartDNS 引擎")
			}
			if err := sdEng.SyncCommonConfig(ctx); err != nil {
				return "", err
			}
			return "已按 gateway.ipv6_mode 同步 SmartDNS force-AAAA-SOA 策略", nil
		},
	}
	if env.QuickFixHandlers == nil {
		env.QuickFixHandlers = defaults
	} else {
		for k, fn := range defaults {
			if _, exists := env.QuickFixHandlers[k]; !exists {
				env.QuickFixHandlers[k] = fn
			}
		}
	}
	return env
}

// NewDoctorCmd creates the doctor command.
func NewDoctorCmd(configPath string) *cobra.Command { return NewDoctorCmdWithDeps(configPath, DoctorCmdDeps{}) }

// NewDoctorCmdWithDeps 创建带显式依赖注入的 `singctl doctor` 命令。
func NewDoctorCmdWithDeps(configPath string, deps DoctorCmdDeps) *cobra.Command {
	var asJSON bool
	var mode, fixAction string
	cmd := newCmd("doctor", []string{"doc", "check"}, "体检  : 全链路健康体检与故障自检", nil, func(cmd *cobra.Command, _ []string) error {
		normMode := strings.ToLower(strings.TrimSpace(cmp.Or(mode, "auto")))
		if normMode != "auto" && normMode != "client" && normMode != "server" {
			return fmt.Errorf("invalid --mode %q (expected auto|client|server)", mode)
		}
		cfg, resolvedPath, _ := loadCfgChecked(cmd, configPath)
		runner := deps.Runner
		if runner == nil {
			runner = doctor.NewDefaultRunner()
		}
		env := buildCLIDoctorEnv(cfg, resolvedPath, deps)
		if act := strings.TrimSpace(fixAction); act != "" {
			if !allowedCLIDoctorFixes[act] {
				return fmt.Errorf("unsupported --fix action %q (allowed: protect-tailscale-oom, sync-dns-local, sync-smartdns-ipv6, disable-flow-offload)", act)
			}
			msg, err := runner.Fix(cmd.Context(), env, act)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONStdout(cmd.OutOrStdout(), map[string]any{"ok": true, "action": act, "message": msg})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "✅ 快捷修复成功 [%s]: %s\n", act, msg)
			return nil
		}
		isServer := normMode == "server"
		if normMode == "auto" {
			if deps.IsServerEnv != nil {
				isServer = deps.IsServerEnv(cfg)
			} else if !isLiteEdition() {
				isServer = doctor.IsServerEnvironment(cfg)
			}
		}
		if isServer {
			runSrv := deps.RunServerDoctor
			if runSrv == nil {
				runSrv = doctor.RunServerDoctor
			}
			rep := runSrv(cfg)
			if asJSON {
				return writeJSONStdout(cmd.OutOrStdout(), rep)
			}
			doctor.PrintDoctorReport(rep)
			return nil
		}
		rep := runner.Run(cmd.Context(), env)
		if asJSON {
			return writeJSONStdout(cmd.OutOrStdout(), rep)
		}
		_, _ = fmt.Fprint(cmd.OutOrStdout(), doctor.FormatText(rep))
		return nil
	})
	cmd.Long = "客户端网关运行 8 项全链路深度体检与一键修复；服务端 VPS 兼容原有四核/TLS/Reality 体检报告。"
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 格式输出体检报告")
	cmd.Flags().StringVar(&mode, "mode", "auto", "体检模式: auto | client | server")
	cmd.Flags().StringVar(&fixAction, "fix", "", "执行深度体检安全快捷修复动作 (protect-tailscale-oom | sync-dns-local | sync-smartdns-ipv6 | disable-flow-offload)")
	return cmd
}

// SelfUpdateRestartDeps 封装 `singctl u s` 完成后重启客户端常驻进程的可注入依赖。
type SelfUpdateRestartDeps struct {
	IsDaemonRunning, IsEmbeddedWeb, IsWebRunning func() bool
	RestartDaemon, RestartWeb                    func(string) error
}

// RestartClientServicesAfterSelfUpdate 在自更新成功后协调守护进程与客户端 WebUI 重启。
func RestartClientServicesAfterSelfUpdate(resolvedPath string, fromWebUI bool, deps SelfUpdateRestartDeps) {
	if deps.IsDaemonRunning == nil {
		deps.IsDaemonRunning = daemon.IsDaemonRunning
	}
	if deps.IsEmbeddedWeb == nil {
		deps.IsEmbeddedWeb = func() bool { _, ok := daemon.ReadWebEmbeddedState(); return ok }
	}
	if deps.IsWebRunning == nil {
		deps.IsWebRunning = webui.IsWebRunningOrManaged
	}
	if deps.RestartDaemon == nil {
		deps.RestartDaemon = daemon.RestartDaemon
	}
	if deps.RestartWeb == nil {
		deps.RestartWeb = webui.RestartWeb
	}
	if deps.IsEmbeddedWeb() {
		if !fromWebUI && deps.IsDaemonRunning() {
			logger.Info("Restarting unified watchdog & embedded WebUI daemon to apply new version...")
			if rErr := deps.RestartDaemon(resolvedPath); rErr != nil {
				logger.Warn("Failed to restart unified daemon: %v", rErr)
			}
		}
		return
	}
	if deps.IsDaemonRunning() {
		logger.Info("Restarting watchdog daemon to apply new version...")
		if rErr := deps.RestartDaemon(resolvedPath); rErr != nil {
			logger.Warn("Failed to restart watchdog daemon: %v", rErr)
		}
	}
	if !fromWebUI && deps.IsWebRunning() {
		logger.Info("Restarting client WebUI daemon to apply new version...")
		if rErr := deps.RestartWeb(resolvedPath); rErr != nil {
			logger.Warn("Failed to restart client WebUI daemon: %v", rErr)
		}
	}
}

func NewUpdateCmd(configPath, version string) *cobra.Command {
	return cfgLeaf("update <target> or u <target>", []string{"u"}, "更新  : 更新singctl到最新版", configPath, cobra.ExactArgs(1), func(_ *cobra.Command, cfg *config.Config, resolvedPath string, args []string) error {
		if args[0] != "s" && args[0] != "self" {
			return fmt.Errorf("unknown target: %s", args[0])
		}
		if err := updater.New(cfg.GitHub.MirrorURL, constant.GitHubRepoURL).UpdateSelf(resolvedPath, version); err != nil {
			return err
		}
		restartServerServicesAfterSelfUpdate(resolvedPath)
		RestartClientServicesAfterSelfUpdate(resolvedPath, os.Getenv("SINGCTL_FROM_WEBUI") == "1", SelfUpdateRestartDeps{})
		return nil
	})
}

func NewInternalMigrateCmd() *cobra.Command {
	var configPath, templatePath string
	cmd := newCmd("internal-migrate", nil, "", nil, func(*cobra.Command, []string) error {
		if configPath == "" {
			return fmt.Errorf("--config is required")
		}
		tplData := configs.DefaultConfigYAML
		if strings.TrimSpace(templatePath) != "" {
			var err error
			if tplData, err = os.ReadFile(templatePath); err != nil {
				return fmt.Errorf("failed to read template file %s: %w", templatePath, err)
			}
		}
		if err := config.MigrateConfig(configPath, tplData); err != nil {
			return fmt.Errorf("migration failed: %w", err)
		}
		logger.Success("Config migration completed successfully.")
		return nil
	})
	cmd.Hidden = true
	cmd.Flags().StringVar(&configPath, "config", "", "Path to user config file")
	cmd.Flags().StringVar(&templatePath, "template", "", "Path to template file")
	return cmd
}

func NewVersionCmd(Version, BuildTime, GitCommit string) *cobra.Command {
	return &cobra.Command{
		Use: "version", Aliases: []string{"-v"}, Short: "查询  : 查询singctl版本",
		Run: func(*cobra.Command, []string) {
			logger.Info("SingCtl %s", Version)
			logger.Info("Build Time: %s", BuildTime)
			logger.Info("Git Commit: %s", GitCommit)
		},
	}
}

func showSystemInfo(configPath, version string) error {
	bar := "═══════════════════════════════════════════════════════════"
	sep := "───────────────────────────────────────────────────────────"
	statCheck := func(label, p string) {
		if _, err := os.Stat(p); err == nil {
			logger.Success("%s : %s ✓", label, p)
		} else {
			logger.Warn("%s : %s (不存在) ✗", label, p)
		}
	}
	logger.Info("%s", bar)
	logger.Success("           🎉 SINGCTL 系统信息 🎉")
	logger.Info("%s", bar)
	logger.Info("")
	logger.Success("🎯 Sing-Box Information")
	logger.Info("%s", sep)
	statCheck("安装路径       ", constant.SingBoxInstallDir)
	statCheck("配置文件路径   ", constant.SingBoxConfigFile)
	logger.Info("")
	logger.Success("🚀 SingCtl Information")
	logger.Info("%s", sep)
	logger.Success("版本            : %s ✓", version)
	if exePath, err := os.Executable(); err == nil {
		logger.Success("安装路径        : %s ✓", exePath)
	} else {
		logger.Warn("安装路径        : 未知 ✗")
	}
	statCheck("配置文件路径   ", configPath)
	logger.Info("")
	logger.Success("🤖 守护进程信息")
	logger.Info("%s", sep)
	cfg, cfgErr := config.Load(configPath)
	if daemon.IsDaemonRunning() {
		logger.Success("守护进程状态    : 运行中 ✓")
		maxRestarts := 3
		if cfg != nil && cfg.Watchdog.MaxRestarts > 0 {
			maxRestarts = cfg.Watchdog.MaxRestarts
		}
		limiter := daemon.NewRestartLimiterFromState(maxRestarts)
		logger.Info("重启统计        : %d/%d (最近1小时)", limiter.GetRestartCount(), limiter.GetMaxRestarts())
	} else {
		logger.Warn("守护进程状态    : 未运行 ✗")
	}
	logPath := daemon.GetDaemonLogPath()
	if _, err := os.Stat(logPath); err == nil {
		logger.Success("日志文件路径    : %s ✓", logPath)
	} else {
		logger.Info("日志文件路径    : %s (未生成)", logPath)
	}
	if runtime.GOOS == "linux" && cfg != nil {
		if active := localdns.NewRegistry(cfg, localdns.EngineDeps{ConfigPath: configPath}).ActiveEngine(); active != nil {
			st := active.Status(context.Background())
			logger.Info("")
			logger.Success("🛡️  %s (本地防劫持 DNS)", active.Meta().Name)
			logger.Info("%s", sep)
			logger.Info("引擎策略        : configured=%s / active=%s", cfg.DNS.GetEngine(), active.ID())
			switch {
			case st.DNSHealthy:
				logger.Success("运行状态        : 运行中 (%s) ✓", st.DNSAddr)
			case st.Installed:
				logger.Warn("运行状态        : 未运行 (%s) ✗", st.DNSAddr)
			default:
				logger.Warn("运行状态        : 未安装 ✗ (sing-box 纯 IP 加密 DoH 兜底防劫持中)")
			}
			if active.ID() == constant.DNSEngineAdGuard {
				logger.Info("Web 管理面板    : %s", st.WebURL)
				logger.Info("管理员账号      : %s", cfg.DNS.GetUsername())
				if cfg.DNS.GetPassword() != "" {
					logger.Info("管理员密码      : %s", cfg.DNS.GetPassword())
				}
			}
		}
	}
	logger.Info("")
	logger.Success("📡 订阅连接信息")
	logger.Info("%s", sep)
	if cfgErr != nil {
		logger.Warn("订阅数量        : 无法读取配置文件 ✗")
		logger.Error("配置文件错误: %v", cfgErr)
	} else if len(cfg.Subs) == 0 {
		logger.Warn("订阅数量        : 0 (未配置订阅) ✗")
	} else {
		logger.Success("订阅数量        : %d ✓", len(cfg.Subs))
		for i, sub := range cfg.Subs {
			logger.Info("  └─ %-12s: %s", cmp.Or(sub.Name, fmt.Sprintf("订阅 %d", i+1)), redact.MaskURL(sub.URL))
			if sub.SkipTlsVerify {
				logger.Info("      └─ 跳过TLS验证: 是")
			}
			if sub.RemoveEmoji {
				logger.Info("      └─ 移除Emoji  : 是")
			}
			if sub.Include != "" {
				logger.Info("      └─ 保留规则   : %s", sub.Include)
			}
			if sub.Exclude != "" {
				logger.Info("      └─ 剔除规则   : %s", sub.Exclude)
			}
			if len(sub.Rename) > 0 {
				logger.Info("      └─ 重命名规则 : %d 条", len(sub.Rename))
			}
		}
	}
	logger.Info("")
	logger.Info("%s", bar)
	return nil
}
