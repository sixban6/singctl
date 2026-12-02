// 文件职责：实现客户端 sing-box 进程启停、网关透明代理联动、核心版本下载升级与多平台包管理。
package singbox

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/gateway"
	"singctl/internal/logger"
	"singctl/internal/singbox/scripts"
	"slices"
	"strings"
	"time"
)

type SingBox struct {
	config          *config.Config
	configPath      string
	configGenerator *ConfigGenerator
	deps            InstallDeps
}

func New(cfg *config.Config) *SingBox { return NewWithDeps(cfg, InstallDeps{}) }
func NewWithDeps(cfg *config.Config, deps InstallDeps) *SingBox {
	cg := NewConfigGenerator(cfg)
	if deps.HTTPClient != nil || deps.APIBase != "" {
		cg = NewOfflineConfigGenerator(cfg)
	}
	return &SingBox{config: cfg, configPath: constant.SingBoxConfigFile, configGenerator: cg, deps: deps}
}

type GatewayOrchestrator interface {
	Apply(ctx context.Context, cfg config.GatewayConfig) error
	Teardown(ctx context.Context) error
}

func StartWithGateway(ctx context.Context, isLinux bool, gwCfg config.GatewayConfig, gw GatewayOrchestrator, runStartScript func() error) error {
	if isLinux {
		if err := gw.Apply(ctx, gwCfg); err != nil {
			return fmt.Errorf("apply gateway topology failed: %w", err)
		}
	}
	if err := runStartScript(); err != nil {
		if isLinux && gwCfg.IsSideRouter() {
			if tdErr := gw.Teardown(ctx); tdErr != nil {
				logger.Warn("启动 sing-box 失败后回滚旁路由规则异常: %v", tdErr)
			} else {
				logger.Warn("sing-box 启动失败，已自动回滚旁路由拦截与转发规则")
			}
		}
		return err
	}
	return nil
}
func runLifecycleScript(baseName string, writeFn func(string) error, extraEnv []string) error {
	ext, shell, args := ".sh", "sh", []string(nil)
	if runtime.GOOS == "windows" {
		ext, shell = ".bat", "cmd"
	}
	scriptPath := filepath.Join(os.TempDir(), baseName+ext)
	if err := writeFn(scriptPath); err != nil {
		return err
	}
	defer os.Remove(scriptPath)
	args = []string{scriptPath}
	if runtime.GOOS == "windows" {
		args = []string{"/C", scriptPath}
	}
	cmd := exec.Command(shell, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = extraEnv, os.Stdout, os.Stderr
	return cmd.Run()
}
func (sb *SingBox) Start() error {
	var gwCfg config.GatewayConfig
	if sb.config != nil {
		gwCfg = sb.config.Gateway
	}
	err := StartWithGateway(context.Background(), runtime.GOOS == "linux", gwCfg, gateway.NewController(), func() error {
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			_ = sb.cleanupNativeDataplane(context.Background())
		}
		totalRAM := readHostTotalRAMBytes()
		_ = EnforceLowMemoryBasicLogCap(sb.config, totalRAM, constant.SingBoxBasicLogFile)
		env := BuildSingBoxCommandEnv(os.Environ(), sb.config, totalRAM)
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			env = append(env, "SINGCTL_GO_DATAPLANE=1")
		}
		_, _, _ = proc.RaiseNoFileLimit(proc.DefaultNoFileLimit)
		if err := runLifecycleScript("start_singbox", scripts.WriteStartScript, env); err != nil {
			return fmt.Errorf("start sing-box failed: %w", err)
		}
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			if dpErr := sb.applyNativeDataplane(context.Background()); dpErr != nil {
				return fmt.Errorf("apply go native dataplane failed: %w", dpErr)
			}
		}
		_ = EnforceLowMemoryBasicLogCap(sb.config, totalRAM, constant.SingBoxBasicLogFile)
		return nil
	})
	if err != nil {
		return err
	}
	logger.Success("🚀🚀🚀Sing-box started successfully")
	logger.Info("Sing-Box 本地控制面已监听: %s (外置 Clash 面板已移除，请使用 SingCtl WebUI 原生节点控制台)", sb.configGenerator.GetWebUIAddress())
	return nil
}
func (sb *SingBox) Stop() error {
	var env []string
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		env = append(os.Environ(), "SINGCTL_GO_DATAPLANE=1")
	}
	if err := runLifecycleScript("stop_singbox", scripts.WriteStopScript, env); err != nil {
		return fmt.Errorf("stop sing-box failed: %w", err)
	}
	if runtime.GOOS == "linux" {
		if os.Geteuid() == 0 {
			_ = sb.cleanupNativeDataplane(context.Background())
		}
		_ = gateway.NewController().Teardown(context.Background())
	}
	logger.Success("Sing-box stopped successfully")
	return nil
}
func (sb *SingBox) ValidateConfig() error {
	if _, err := os.Stat(sb.configPath); os.IsNotExist(err) {
		return fmt.Errorf("config file does not exist: %s", sb.configPath)
	}
	content, err := os.ReadFile(sb.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}
	if c := strings.TrimSpace(string(content)); c == "" || c == "{}" || c == "null" {
		return fmt.Errorf("config file is empty or contains no valid configuration")
	}
	if err := exec.Command(constant.SingBoxInstallDir, "check", "-c", sb.configPath).Run(); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}
	logger.Success("Config validation passed: %s", sb.configPath)
	return nil
}
func (sb *SingBox) GenerateConfig() error {
	configContent, err := sb.configGenerator.Generate()
	if err != nil {
		return fmt.Errorf("generate config failed: %w", err)
	}
	pureBaseJSON := sb.localizeRuleSets(configContent)
	preserveManual := (sb.config == nil || !sb.config.IsDirectAuditMode()) &&
		(sb.config == nil || sb.config.Watchdog.ShouldPreserveManualConfig())
	configContent, preservedChanges := PrepareRegeneratedConfig(context.Background(), sb.configPath, pureBaseJSON, preserveManual)
	if _, err := os.Stat(sb.configPath); err == nil {
		backupPath := sb.configPath + "_bak"
		if err := os.Rename(sb.configPath, backupPath); err != nil {
			return fmt.Errorf("backup sing-box config file failed: %w", err)
		}
		_ = os.Chmod(backupPath, 0600)
		logger.Success("backup sing-box config file successfully, backup path: %s", backupPath)
	}
	if err := fsx.WriteAtomic0600(sb.configPath, []byte(configContent)); err != nil {
		return err
	}
	CleanupLegacyFlashCacheDB(sb.configPath, configContent)
	_ = SaveBaseSnapshot(sb.configPath, pureBaseJSON)
	if preservedChanges > 0 {
		logger.Success("🛡️ 已自动合并保留 %d 处 config.json 手动修改", preservedChanges)
	}
	logger.Success("Config generated: %s", sb.configPath)
	return nil
}
func (sb *SingBox) localizeRuleSets(configContent string) string {
	localized, stats, err := LocalizeRuleSets(configContent, LocalizeOptions{MirrorURL: sb.config.GitHub.MirrorURL, CacheTTL: DefaultRuleSetCacheTTL, OfflineFirst: true})
	if err != nil {
		logger.Warn("⚠️ 规则集本地化已跳过: %v", err)
		return configContent
	}
	if stats.Remote > 0 {
		logger.Info("规则集本地化: 远程 %d → 本地缓存 %d, 内置快照 %d, 保留远程 %d", stats.Remote, stats.Cached, stats.Snapshot, stats.Kept)
	}
	return localized
}
func (sb *SingBox) Install() error {
	if goos := sb.effectiveGOOS(); goos == "darwin" || goos == "windows" {
		return sb.InstallGUI()
	}
	return sb.installOrUpdate(sb.effectiveTargetPath())
}
func fetchLatestGUIAsset(goos string) (string, error) {
	var prefix, targetExt string
	switch goos {
	case "darwin":
		prefix, targetExt = "SFM-", "-Apple.pkg"
	case "windows":
		prefix, targetExt = "sing-box-", "-windows-amd64.zip"
	default:
		return "", fmt.Errorf("unsupported OS for GUI: %s", goos)
	}
	return releasepkg.NewClient("").FindAssetURL(context.Background(), UpstreamSingBoxRepo, func(name string) bool { return strings.HasPrefix(name, prefix) && strings.HasSuffix(name, targetExt) })
}
func (sb *SingBox) InstallGUI() error {
	logger.Info("Dynamically resolving the latest GUI client address from GitHub...")
	downloadURL, err := fetchLatestGUIAsset(runtime.GOOS)
	if err != nil {
		return fmt.Errorf("failed to fetch latest GUI asset: %w", err)
	}
	if downloadURL == "" {
		return fmt.Errorf("GUI download URL not found for %s", runtime.GOOS)
	}
	downloadURL = netx.GetReachableURL(downloadURL, sb.config.GitHub.MirrorURL)
	logger.Info("Downloading GUI client from: %s", downloadURL)
	tempFile, err := os.CreateTemp("", "singbox-gui-*"+filepath.Ext(downloadURL))
	if err != nil {
		return fmt.Errorf("create temp file failed: %w", err)
	}
	defer os.Remove(tempFile.Name())
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Get(downloadURL)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed with status: %s", resp.Status)
	}
	if _, err := io.Copy(tempFile, resp.Body); err != nil {
		return fmt.Errorf("write to file failed: %w", err)
	}
	tempFile.Close()
	switch runtime.GOOS {
	case "darwin":
		if strings.HasSuffix(downloadURL, ".pkg") {
			logger.Info("Installing PKG package (requires administrator privileges)...")
			cmd := exec.Command("osascript", "-e", fmt.Sprintf("do shell script \"installer -pkg '%s' -target /\" with administrator privileges", tempFile.Name()))
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			return cmd.Run()
		}
		if strings.HasSuffix(downloadURL, ".dmg") {
			logger.Info("Mounting DMG...")
			return exec.Command("open", tempFile.Name()).Run()
		}
	case "windows":
		logger.Info("Starting installer...")
		return exec.Command("cmd", "/C", "start", "", tempFile.Name()).Run()
	}
	return fmt.Errorf("unsupported installer format")
}
func (sb *SingBox) StartGUI() error {
	appName := constant.AppName
	appPath := fmt.Sprintf("/Applications/%s.app", appName)
	if _, err := os.Stat(appPath); os.IsNotExist(err) {
		logger.Info("App %s not found in /Applications", appName)
		fmt.Print("Do you want to install it now? [Y/n]: ")
		var input string
		fmt.Scanln(&input)
		if input != "" && strings.ToLower(input) != "y" {
			return fmt.Errorf("app not installed")
		}
		if err := sb.InstallGUI(); err != nil {
			return err
		}
	} else {
		logger.Success("App found at %s", appPath)
	}
	logger.Info("Config file is located at: %s", sb.configPath)
	if err := sb.ValidateConfig(); err != nil {
		if err2 := sb.config.ValidateSubs(); err2 != nil {
			logger.Warn("Cannot generate config, subscription invalid: %v", err2)
		} else if err := sb.GenerateConfig(); err != nil {
			logger.Warn("Failed to generate config: %v", err)
		} else {
			logger.Success("Config generated successfully.")
		}
	} else {
		logger.Info("Using existing valid config")
	}
	if runtime.GOOS == "darwin" {
		if err := exec.Command("open", "-a", appName).Run(); err != nil {
			return fmt.Errorf("启动应用失败: %w", err)
		}
		if err := exec.Command("open", "-t", sb.configPath).Run(); err != nil {
			return fmt.Errorf("打开配置失败: %w", err)
		}
		logger.Info("配置文件: %s, 请手动导入配置", sb.configPath)
		return nil
	}
	if runtime.GOOS == "windows" {
		return fmt.Errorf("windows start not fully implemented yet without known path")
	}
	return nil
}
func (sb *SingBox) installOrUpdate(targetPath string) error {
	ctx, client := context.Background(), sb.buildReleaseClient()
	if sb.shouldUseSingBoxLite(targetPath) {
		if fallback, err := sb.tryInstallSingBoxLite(ctx, client, targetPath); !fallback {
			return err
		}
	}
	info, err := client.FetchLatest(ctx, UpstreamSingBoxRepo)
	if err != nil {
		return fmt.Errorf("无法直连 GitHub API 获取 sing-box 发布信息（为保证供应链安全，元数据不走镜像）: %w", err)
	}
	var asset *releasepkg.Asset
	for i := range info.Assets {
		if sb.selectSingBoxAsset(info.Assets[i].Name) {
			asset = &info.Assets[i]
			break
		}
	}
	if asset == nil {
		return fmt.Errorf("no suitable asset found for OS: %s, Arch: %s", sb.effectiveGOOS(), sb.effectiveGOARCH())
	}
	if sb.shouldStreamDirectToTarget(targetPath, asset, false) {
		return sb.streamInstallSingBoxTarGz(ctx, client, UpstreamSingBoxRepo, info, asset, targetPath, false)
	}
	tempDir, err := os.MkdirTemp(sb.deps.TempDir, "singbox-install-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	res, err := client.Download(ctx, *asset, tempDir)
	if err != nil {
		return fmt.Errorf("download sing-box failed: %w", err)
	}
	if res.SHA256Verified {
		logger.Success("✅ sha256 校验通过，与 GitHub 官方 digest 一致 (%s)", asset.Name)
	} else if res.ViaMirror {
		logger.Warn("⚠️ sing-box 经镜像下载；官方元数据无 digest，仅按大小校验（%d 字节），无法进行加密校验", asset.Size)
	}
	extractDir := filepath.Join(tempDir, "extracted")
	if err := releasepkg.Extract(res.Path, extractDir); err != nil {
		return fmt.Errorf("extract sing-box archive failed: %w", err)
	}
	newExe, err := fsx.FindExecutable(extractDir, "sing-box")
	if err != nil {
		return fmt.Errorf("new executable not found in downloaded package: %w", err)
	}
	if err := fsx.InstallOrReplace(newExe, targetPath); err != nil {
		return fmt.Errorf("install or replace failed: %w", err)
	}
	logger.Success("Sing-box installed successfully")
	return nil
}
func (sb *SingBox) selectSingBoxAsset(assetName string) bool {
	name, arch := strings.ToLower(assetName), sb.effectiveGOARCH()
	if slices.ContainsFunc([]string{"dsym", "sfm", ".deb", ".rpm", "android", "glibc"}, func(p string) bool { return strings.Contains(name, p) }) || !strings.Contains(name, sb.effectiveGOOS()) {
		return false
	}
	archPats := map[string][]string{"amd64": {"amd64", "x86_64"}, "arm64": {"arm64", "aarch64"}}[arch]
	if archPats == nil {
		archPats = []string{arch}
	}
	return slices.ContainsFunc(archPats, func(p string) bool { return strings.Contains(name, p) }) && (strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".zip"))
}
func ParseSingBoxVersionOutput(raw string) (string, error) {
	first, _, _ := strings.Cut(strings.TrimSpace(raw), "\n")
	parts := strings.Fields(strings.TrimSpace(first))
	if len(parts) == 0 {
		return "", fmt.Errorf("unexpected sing-box version output: %q", raw)
	}
	return parts[len(parts)-1], nil
}
func (sb *SingBox) getCurrentVersion() (string, error) {
	if sb.deps.CurrentVersionFn != nil {
		return sb.deps.CurrentVersionFn()
	}
	out, err := exec.Command(sb.effectiveTargetPath(), "version").Output()
	if err != nil {
		return "", fmt.Errorf("failed to run sing-box version: %w", err)
	}
	return ParseSingBoxVersionOutput(string(out))
}
func (sb *SingBox) fetchLatestVersion(targetPath string) (string, error) {
	ctx, client := context.Background(), sb.buildReleaseClient()
	if sb.shouldUseSingBoxLite(targetPath) {
		_, _, asset, fb, err := sb.fetchLiteRelease(ctx, client)
		if err != nil {
			return "", err
		}
		if !fb {
			if ver, vErr := ParseSingBoxLiteAssetVersion(asset.Name); vErr == nil {
				return ver, nil
			}
		}
	}
	return client.FetchLatestTag(ctx, UpstreamSingBoxRepo)
}
func (sb *SingBox) CheckUpdate() (currentVersion, latestVersion string, upToDate bool, err error) {
	latest, err := sb.fetchLatestVersion(sb.effectiveTargetPath())
	if err != nil {
		return "", "", false, err
	}
	cur, cErr := sb.getCurrentVersion()
	if cErr != nil {
		return "", latest, false, nil
	}
	same := strings.TrimPrefix(strings.TrimSpace(cur), "v") == strings.TrimPrefix(strings.TrimSpace(latest), "v")
	return cur, latest, same, nil
}
func (sb *SingBox) Update() error {
	logger.Info("Checking for sing-box updates...")
	targetPath := sb.effectiveTargetPath()
	latest, err := sb.fetchLatestVersion(targetPath)
	if err != nil {
		logger.Warn("⚠️ 无法获取最新版本 (%v)，将继续尝试更新", err)
		latest = "unknown"
	} else {
		logger.Info("Latest sing-box version: %s", latest)
	}
	if cur, curErr := sb.getCurrentVersion(); curErr != nil {
		logger.Warn("无法获取当前版本 (%v)，继续执行更新...", curErr)
	} else if latest != "unknown" && strings.TrimPrefix(cur, "v") == strings.TrimPrefix(latest, "v") {
		logger.Success("✅ sing-box 已是最新版本 (当前: %s)", cur)
		return nil
	} else if latest != "unknown" {
		logger.Info("⬆️ sing-box 更新: %s -> %s", cur, latest)
	} else {
		logger.Info("Updating sing-box...")
	}
	return sb.installOrUpdate(targetPath)
}
