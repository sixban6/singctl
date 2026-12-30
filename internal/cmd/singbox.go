// 文件职责：提供客户端 sing-box 生命周期、配置生成、规则集本地缓存及 macOS 剪贴板复制子命令。
package cmd

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"singctl/configs"
	"singctl/internal/common/netx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/localdns"
	"singctl/internal/logger"
	"singctl/internal/singbox"
	ruleset_snapshot "singctl/internal/singbox/ruleset_snapshot"

	"github.com/spf13/cobra"
)

var (
	CommandRunner            = exec.Command
	RuntimeGOOS              = runtime.GOOS
	DefaultSingBoxConfigPath = constant.SingBoxConfigFile
)

// ClipboardDeps 描述将生成的 sing-box 配置复制到系统剪贴板所需的显式依赖。
type ClipboardDeps struct {
	GOOS                     string
	DefaultSingBoxConfigPath string
	CommandRunner            func(name string, arg ...string) *exec.Cmd
}

// CopyConfigToClipboard 在 macOS 默认目标路径下通过显式依赖将配置文件写入系统剪贴板（零全局可变状态）。
func CopyConfigToClipboard(targetPath string, deps ClipboardDeps) (bool, error) {
	if cmp.Or(strings.TrimSpace(deps.GOOS), runtime.GOOS) != "darwin" || targetPath != cmp.Or(deps.DefaultSingBoxConfigPath, constant.SingBoxConfigFile) {
		return false, nil
	}
	f, err := os.Open(targetPath)
	if err != nil {
		return false, fmt.Errorf("open generated config failed: %w", err)
	}
	defer f.Close()
	runner := deps.CommandRunner
	if runner == nil {
		runner = exec.Command
	}
	c := runner("pbcopy")
	c.Stdin = f
	if err := c.Run(); err != nil {
		return false, fmt.Errorf("run pbcopy failed: %w", err)
	}
	return true, nil
}

// CopyGeneratedConfigToClipboard 按当前运行平台与默认配置路径将生成结果复制到剪贴板。
func CopyGeneratedConfigToClipboard(targetPath string) (bool, error) {
	return CopyConfigToClipboard(targetPath, ClipboardDeps{
		GOOS: RuntimeGOOS, DefaultSingBoxConfigPath: DefaultSingBoxConfigPath, CommandRunner: CommandRunner,
	})
}

// ClearSingBoxStoppedState 在用户显式启动或重启 sing-box 时恢复期望运行状态（清除 singbox_enabled: false）。
func ClearSingBoxStoppedState(cfg *config.Config, configPath string) bool {
	if cfg == nil || cfg.Gateway.IsSingBoxEnabled() {
		return false
	}
	cfg.Gateway.SetSingBoxEnabled(true)
	if strings.TrimSpace(configPath) != "" {
		if err := config.Save(configPath, cfg); err != nil {
			logger.Warn("恢复 singbox_enabled=true 失败: %v", err)
		}
	}
	return true
}

func runStartSingbox(cfg *config.Config, configPath string) error {
	ClearSingBoxStoppedState(cfg, configPath)
	if runtime.GOOS == "linux" && cfg != nil && cfg.DNS.IsEnabled() {
		if active := localdns.NewRegistry(cfg, localdns.EngineDeps{ConfigPath: configPath}).ActiveEngine(); active != nil && active.IsInstalled() {
			if err := active.EnsureHealthy(context.Background()); err != nil {
				logger.Warn("%s 启动检查异常 (将继续启动 sing-box): %v", active.Meta().Name, err)
			}
		}
	}
	sb := singbox.New(cfg)
	if err := sb.ValidateConfig(); err != nil {
		logger.Info("Current config is invalid or missing, generating new config...")
		if !cfg.IsDirectAuditMode() {
			if err := cfg.ValidateSubs(); err != nil {
				return fmt.Errorf("subscription config invalid: %w", err)
			}
		}
		if err := sb.GenerateConfig(); err != nil {
			return err
		}
	} else {
		logger.Info("Using existing valid config")
		changed, stats, err := singbox.LocalizeConfigFile(constant.SingBoxConfigFile, singbox.LocalizeOptions{
			MirrorURL: cfg.GitHub.MirrorURL, CacheTTL: singbox.DefaultRuleSetCacheTTL, OfflineFirst: true,
		})
		if err != nil {
			logger.Warn("⚠️ 规则集缓存迁移失败(继续使用现有配置): %v", err)
		} else if changed {
			logger.Success("已将 %d 个规则集切换为本地缓存（本地缓存 %d 个，内置快照 %d 个），sing-box 启动不再依赖 GitHub",
				stats.Localized+stats.Snapshot, stats.Cached, stats.Snapshot)
		} else if stats.Remote > 0 {
			logger.Info("规则集缓存: %d 个远程条目保留原样（下载失败且无缓存）", stats.Kept)
		}
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return sb.StartGUI()
	}
	if err := sb.Start(); err != nil {
		return err
	}
	if daemon.IsDaemonRunning() {
		daemon.NotifyReload()
		logger.Info("Watchdog daemon already running")
	} else {
		logger.Info("Starting watchdog daemon...")
		c := exec.Command(os.Args[0], "dm", "start", "--config", configPath)
		c.Env = os.Environ()
		if out, err := c.CombinedOutput(); err != nil {
			logger.Warn("Failed to start watchdog daemon: %v\n%s", err, strings.TrimSpace(string(out)))
		} else {
			logger.Success("Watchdog daemon started")
		}
	}
	daemon.EnsureAutoStartFromConfig(context.Background(), cfg, configPath)
	return nil
}

// PruneConfigBackups 清理多余的 .backup.* 备份文件，仅保留最新的 keep 份，防止占满软路由 Flash 空间。
func PruneConfigBackups(targetPath string, keep int) {
	if keep <= 0 {
		return
	}
	matches, err := filepath.Glob(targetPath + ".backup.*")
	if err != nil || len(matches) <= keep {
		return
	}
	sort.Strings(matches)
	for _, old := range matches[:len(matches)-keep] {
		_ = os.Remove(old)
	}
}

// StopSingboxDeps 封装 `singctl sb stop` 的可注入依赖（保留守护进程与内嵌 WebUI，不中断会话）。
type StopSingboxDeps struct {
	GOOS            string
	IsDaemonRunning func() bool
	StopDaemon      func() error
	NotifyReload    func() bool
	StopSingBox     func(cfg *config.Config) error
}

// RunStopSingboxWithDeps 停用 sing-box 内核并持久化 singbox_enabled=false。
func RunStopSingboxWithDeps(cfg *config.Config, configPath string, deps StopSingboxDeps) error {
	if goos := cmp.Or(strings.TrimSpace(deps.GOOS), runtime.GOOS); goos == "darwin" || goos == "windows" {
		logger.Warn("Stop command is not supported/needed for GUI clients on this platform.")
		return nil
	}
	if cfg != nil && cfg.Gateway.IsSingBoxEnabled() {
		cfg.Gateway.SetSingBoxEnabled(false)
		if strings.TrimSpace(configPath) != "" {
			if err := config.Save(configPath, cfg); err != nil {
				logger.Warn("持久化 singbox_enabled=false 失败: %v", err)
			}
		}
	}
	isDMRunning := deps.IsDaemonRunning
	if isDMRunning == nil {
		isDMRunning = daemon.IsDaemonRunning
	}
	notifyReload := deps.NotifyReload
	if notifyReload == nil {
		notifyReload = daemon.NotifyReload
	}
	if isDMRunning() && notifyReload() {
		logger.Info("已通知守护进程停用 sing-box 巡检（WebUI 与 Tailscale 守护保持在线）")
	}
	stopSB := deps.StopSingBox
	if stopSB == nil {
		stopSB = func(c *config.Config) error { return singbox.New(c).Stop() }
	}
	return stopSB(cfg)
}

// StartSingboxDeps 封装 `singctl sb start` 与 `--safe-commit` 集成的可注入依赖（零值回退生产默认）。
type StartSingboxDeps struct {
	SafeCommit SafeCommitCmdDeps
	StartFunc  func(cfg *config.Config, configPath string) error
}

func newStartCmdWithDeps(defaultConfigPath string, deps StartSingboxDeps) *cobra.Command {
	var safeCommitSec int
	cmd := newCmd("start", nil, "生成配置并启动 sing-box / Generate config and start sing-box", nil, func(cmd *cobra.Command, _ []string) error {
		if safeCommitSec < 0 || (safeCommitSec > 0 && (safeCommitSec < constant.SafeCommitMinTTLSec || safeCommitSec > constant.SafeCommitMaxTTLSec)) {
			return fmt.Errorf("--safe-commit 必须为 0（关闭）或在 %d..%d 秒之间，当前值: %d",
				constant.SafeCommitMinTTLSec, constant.SafeCommitMaxTTLSec, safeCommitSec)
		}
		cfg, resolvedPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		if safeCommitSec > 0 {
			st, armErr := armSafeCommitCLI(cmd.Context(), resolvedPath, safeCommitSec, "singctl sb start", deps.SafeCommit)
			if armErr != nil {
				return fmt.Errorf("failed to arm safe-commit fuse: %w", armErr)
			}
			msg := fmt.Sprintf("🛡️ 已开启 Safe Commit 安全回滚保险丝 (%ds)，启动后请执行确认：\n  singctl safe-commit confirm --token %s", st.TTLSec, st.Token)
			logger.Warn("%s", msg)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), msg)
		}
		startFn := deps.StartFunc
		if startFn == nil {
			startFn = runStartSingbox
		}
		return startFn(cfg, resolvedPath)
	})
	cmd.Flags().IntVar(&safeCommitSec, "safe-commit", 0, "启动前开启安全回滚倒计时秒数（0=关闭，范围 60..600）")
	return cmd
}

func newGenCmd(defaultConfigPath string) *cobra.Command {
	var outputPath, platform string
	var stdout, noLocalize bool
	genCmd := cfgLeaf("gen", []string{"g"}, "生成 sing-box 配置文件(可指定目标平台) / Generate sing-box configuration", defaultConfigPath, nil, func(cmd *cobra.Command, effectiveCfg *config.Config, _ string, _ []string) error {
		target, err := singbox.ResolvePlatform(platform)
		if err != nil {
			return err
		}
		isIOS := target == singbox.PlatformIOS
		if isIOS || !effectiveCfg.IsDirectAuditMode() {
			if err := effectiveCfg.ValidateSubs(); err != nil {
				return fmt.Errorf("subscription config invalid: %w", err)
			}
		}
		generator := singbox.NewConfigGenerator(effectiveCfg)
		generator.SetLocalDNSProbe(localdns.NewRegistry(effectiveCfg, localdns.EngineDeps{}).MakeSingBoxProbe())
		configJSON, err := generator.GenerateForPlatform(target)
		if err != nil {
			return err
		}
		if isIOS {
			if err := singbox.CheckIOSCompatibility(configJSON); err != nil {
				return err
			}
		}
		if stdout {
			fmt.Print(configJSON)
			return nil
		}
		if isIOS {
			if err := GuardIOSOutputPath(outputPath); err != nil {
				return err
			}
			outputPath = cmp.Or(outputPath, DefaultIOSOutputPath())
		} else if !noLocalize {
			if localized, stats, err := singbox.LocalizeRuleSets(configJSON, singbox.LocalizeOptions{
				MirrorURL: effectiveCfg.GitHub.MirrorURL, CacheTTL: singbox.DefaultRuleSetCacheTTL, OfflineFirst: true,
			}); err != nil {
				logger.Warn("⚠️ 规则集本地化已跳过: %v", err)
			} else {
				configJSON = localized
				if stats.Remote > 0 {
					logger.Info("规则集本地化: 远程 %d → 本地缓存 %d, 内置快照 %d, 保留远程 %d",
						stats.Remote, stats.Cached, stats.Snapshot, stats.Kept)
				}
			}
		}
		targetPath := cmp.Or(outputPath, constant.SingBoxConfigFile)
		pureBaseJSON, preservedChanges := configJSON, 0
		if !isIOS && outputPath == "" {
			configJSON, preservedChanges = singbox.PrepareRegeneratedConfig(
				cmd.Context(), targetPath, pureBaseJSON, effectiveCfg.Watchdog.ShouldPreserveManualConfig(),
			)
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
			return fmt.Errorf("创建目录失败: %w", err)
		}
		if _, err := os.Stat(targetPath); err == nil {
			backupPath := fmt.Sprintf("%s.backup.%d", targetPath, time.Now().Unix())
			if err := os.Rename(targetPath, backupPath); err != nil {
				return fmt.Errorf("备份现有配置失败: %w", err)
			}
			_ = os.Chmod(backupPath, 0600)
			logger.Info("已备份现有配置到: %s", backupPath)
			PruneConfigBackups(targetPath, 3)
		}
		if err := os.WriteFile(targetPath, []byte(configJSON), 0600); err != nil {
			return fmt.Errorf("写入配置文件失败: %w", err)
		}
		_ = os.Chmod(targetPath, 0600)
		if !isIOS && outputPath == "" {
			_ = singbox.SaveBaseSnapshot(targetPath, pureBaseJSON)
			if preservedChanges > 0 {
				logger.Success("🛡️ 已自动合并保留 %d 处 config.json 手动修改", preservedChanges)
			}
		}
		logger.Success("配置已生成: %s", targetPath)
		if isIOS {
			logger.Info("导入 iPhone: AirDrop/隔空投送该文件 → 文件 App → 分享给 sing-box App; 或在 sing-box App 中新建配置时选择该文件")
			return nil
		}
		if copied, err := CopyGeneratedConfigToClipboard(targetPath); err != nil {
			logger.Warn("配置已生成，但复制到粘贴板失败: %v", err)
		} else if copied {
			logger.Success("配置文件已经复制到粘贴板，可以直接粘贴")
		}
		return nil
	})
	genCmd.Flags().StringVarP(&outputPath, "output", "o", "", "指定输出文件路径")
	genCmd.Flags().BoolVar(&stdout, "stdout", false, "输出到标准输出而不是文件")
	genCmd.Flags().BoolVar(&noLocalize, "no-localize", false, "不将远程规则集缓存到本地")
	genCmd.Flags().StringVar(&platform, "platform", "auto", "目标平台: auto/darwin/windows/linux/ios (ios=导出给 iPhone sing-box App)")
	return genCmd
}

// DefaultIOSOutputPath 返回 iOS 配置的默认导出路径(用户下载/导出目录)。
func DefaultIOSOutputPath() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Downloads", "singctl-ios.json")
	}
	return "singctl-ios.json"
}

// GuardIOSOutputPath 阻止 iOS 配置覆盖本机 sing-box 配置文件。
func GuardIOSOutputPath(outputPath string) error {
	if outputPath == "" {
		return nil
	}
	clean := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return filepath.Clean(p)
	}
	if slices.ContainsFunc([]string{constant.SingBoxConfigFile, "/etc/sing-box/config.json"}, func(p string) bool {
		return p != "" && clean(outputPath) == clean(p)
	}) {
		return fmt.Errorf("拒绝写入: %q 是本机 sing-box 配置文件, iOS 配置不能覆盖它(可用 -o 指定其它路径, 省略 -o 则导出到 ~/Downloads/singctl-ios.json)", outputPath)
	}
	return nil
}

// AutoMeasureAndSaveHy2Bandwidth 在客户端首次安装时自动测定网络上下行带宽并回写到 singctl.yaml 的 hy2.up / hy2.down。
func AutoMeasureAndSaveHy2Bandwidth(configPath string) {
	logger.Info("正在测定当前网络上下行带宽，以便自动配置 Hysteria2 最佳速率...")
	up, down, err := netx.MeasureHy2Bandwidth()
	if err != nil {
		logger.Warn("⚠️ 自动带宽测定未完成（保留默认带宽配置）: %v", err)
		return
	}
	if strings.TrimSpace(configPath) == "" || up <= 0 || down <= 0 {
		return
	}
	if _, statErr := os.Stat(configPath); os.IsNotExist(statErr) {
		_ = os.MkdirAll(filepath.Dir(configPath), 0755)
		_ = os.WriteFile(configPath, configs.ClientConfigYAML, 0600)
	}
	if err := config.UpdateHy2Bandwidth(configPath, up, down); err != nil {
		logger.Warn("⚠️ 回写 Hysteria2 测定带宽至 %s 失败: %v", configPath, err)
		return
	}
	logger.Success("✅ 已自动将测定带宽写入 %s -> hy2.up: %d Mbps, hy2.down: %d Mbps", configPath, up, down)
}

func newCacheCmd(defaultConfigPath string) *cobra.Command {
	return parentCmd("cache", nil, "管理规则集本地缓存 / Manage rule-set local cache",
		"管理规则集本地缓存：将配置中的远程规则集(rule_set)预下载到本地并改写为本地引用，使 sing-box 启动不依赖 GitHub。",
		newCmd("update", []string{"u"}, "刷新规则集缓存 / Refresh rule-set cache", nil, func(cmd *cobra.Command, _ []string) error {
			cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
			changed, stats, err := singbox.RefreshConfigCache(constant.SingBoxConfigFile, singbox.LocalizeOptions{MirrorURL: cfg.GitHub.MirrorURL})
			if err != nil {
				return fmt.Errorf("刷新规则集缓存失败: %w", err)
			}
			logger.Info("规则集缓存刷新完成: 新本地化 %d, 回退旧缓存 %d, 内置快照兑底 %d, 刷新已有 %d, 保留远程 %d",
				stats.Localized, stats.Fallback, stats.Snapshot, stats.Refreshed, stats.Kept)
			if changed {
				logger.Success("配置文件已更新为本地规则集引用")
			}
			return nil
		}),
		newCmd("status", nil, "查看规则集缓存状态 / Show rule-set cache status", nil, func(cmd *cobra.Command, _ []string) error {
			cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
			entries := singbox.CacheStatus(singbox.LocalizeOptions{MirrorURL: cfg.GitHub.MirrorURL})
			if len(entries) == 0 {
				logger.Info("暂无规则集缓存（配置生成或 sb start 时会自动建立）")
				return nil
			}
			snap := ruleset_snapshot.Load()
			logger.Info("规则集缓存目录: %s | 内置快照: %d 个（生成于 %s）", singbox.RuleSetCacheDir(), snap.Count(), snap.GeneratedAt())
			for _, e := range entries {
				state, snapMark := "✅", ""
				if !e.FileOK {
					state = pickStr(e.InSnapshot, "📦 仅内置快照", "❌ 缺失")
				} else if e.InSnapshot {
					snapMark = " +📦"
				}
				logger.Info("%s %-28s format=%-6s updated=%s%s", state, e.Tag, e.Format, cmp.Or(e.UpdatedAt, "-"), snapMark)
			}
			return nil
		}),
		newCmd("clear", nil, "还原配置并清空规则集缓存 / Revert config and clear rule-set cache", nil, func(cmd *cobra.Command, _ []string) error {
			cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
			reverted, err := singbox.RevertAndClearCache(constant.SingBoxConfigFile, singbox.LocalizeOptions{MirrorURL: cfg.GitHub.MirrorURL})
			if err != nil {
				return fmt.Errorf("清理规则集缓存失败: %w", err)
			}
			msg := pickStr(reverted > 0, fmt.Sprintf("已将 %d 个规则集还原为远程引用，缓存已清空", reverted), "缓存已清空（配置中无可还原的本地规则集）")
			logger.Success("%s", msg)
			return nil
		}),
	)
}

// InstallSingboxDeps 封装 `singctl sb install` 的可注入依赖（零值回退生产默认）。
type InstallSingboxDeps struct {
	EnsurePrereqs func(ctx context.Context) (singbox.ClientPrereqReport, error)
	InstallCore   func(cfg *config.Config) error
	AutoMeasure   func(configPath string)
}

// RunInstallSingboxWithDeps 先检测并安装 Linux/OpenWrt 客户端前置依赖，再安装 sing-box 核心并自动测速。
func RunInstallSingboxWithDeps(ctx context.Context, cfg *config.Config, configPath string, deps InstallSingboxDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ensureFn := deps.EnsurePrereqs
	if ensureFn == nil {
		ensureFn = func(c context.Context) (singbox.ClientPrereqReport, error) {
			return singbox.EnsureClientLinuxPrereqs(c, singbox.ClientPrereqDeps{})
		}
	}
	if _, err := ensureFn(ctx); err != nil {
		logger.Warn("⚠️ 部分客户端前置依赖自动安装未完成（将继续安装 sing-box 核心）: %v", err)
	}
	installFn := deps.InstallCore
	if installFn == nil {
		installFn = func(c *config.Config) error { return singbox.New(c).Install() }
	}
	if err := installFn(cfg); err != nil {
		return err
	}
	measureFn := deps.AutoMeasure
	if measureFn == nil {
		measureFn = AutoMeasureAndSaveHy2Bandwidth
	}
	measureFn(configPath)
	return nil
}

func NewSingboxCommand(configPath string) *cobra.Command {
	return NewSingboxCommandWithDeps(configPath, StartSingboxDeps{})
}

// NewSingboxCommandWithDeps 创建支持显式依赖注入的 `singctl sb` 命令树。
func NewSingboxCommandWithDeps(configPath string, deps StartSingboxDeps) *cobra.Command {
	return parentCmd("singbox", []string{"sb"}, "客户端: singbox客户端的启动和配置(简写singctl sb)", "",
		newStartCmdWithDeps(configPath, deps),
		newCmd("stop", nil, "停止 sing-box 内核（保持 WebUI 与守护在线） / Stop sing-box core", nil, func(c *cobra.Command, _ []string) error {
			return RunStopSingboxWithDeps(loadCfgOrEmpty(c, configPath), resolveConfigFlag(c, configPath), StopSingboxDeps{})
		}),
		cfgLeaf("restart", []string{"r"}, "重启 sing-box / Restart sing-box", configPath, nil, func(_ *cobra.Command, cfg *config.Config, resolvedPath string, _ []string) error {
			logger.Info("Restarting sing-box...")
			ClearSingBoxStoppedState(cfg, resolvedPath)
			if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
				if err := singbox.New(cfg).Stop(); err != nil {
					return err
				}
			}
			return runStartSingbox(cfg, resolvedPath)
		}),
		newGenCmd(configPath),
		newGroupsCmd(configPath),
		newCmd("install", nil, "安装 sing-box / Install sing-box", nil, func(c *cobra.Command, _ []string) error {
			return RunInstallSingboxWithDeps(c.Context(), loadCfgOrEmpty(c, configPath), resolveConfigFlag(c, configPath), InstallSingboxDeps{})
		}),
		newCmd("update", []string{"u"}, "更新 sing-box / Update sing-box", nil, func(c *cobra.Command, _ []string) error {
			return singbox.New(loadCfgOrEmpty(c, configPath)).Update()
		}),
		newCacheCmd(configPath), newAuditCmd(configPath),
		newBlockCmd(configPath), newUnblockCmd(configPath), newWhitelistCmd(configPath),
	)
}
