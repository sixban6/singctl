// 文件职责：AdGuard Home 发布包选择、下载安装、YAML 配置 AST 生成同步与管理器主控。
package adguard

import (
	"bufio"
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/semver"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"

	"gopkg.in/yaml.v3"
)

const (
	adGuardRepo               = "AdguardTeam/AdGuardHome"
	minFreshInstallDiskMB     = 80
	minUpgradeInstallDiskMB   = 45
	lowAvailableRAMGuardBytes = sysinfo.LowMemoryAvailableThresholdBytes
)

//go:embed templates/adguard_base.yaml
var adguardBaseYAML []byte

var (
	validUsernameRe        = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	installedCheckMu       sync.RWMutex
	installedCheckOverride func() bool
	assetByPlatform        = map[string]string{
		"linux/amd64": "AdGuardHome_linux_amd64.tar.gz", "linux/arm64": "AdGuardHome_linux_arm64.tar.gz",
		"linux/arm": "AdGuardHome_linux_armv7.tar.gz", "linux/386": "AdGuardHome_linux_386.tar.gz",
		"darwin/amd64": "AdGuardHome_darwin_amd64.zip", "darwin/arm64": "AdGuardHome_darwin_arm64.zip",
	}
)

type StatusInfo struct {
	Installed, Running, DNSHealthy, WebHealthy                bool
	BinaryPath, ConfigFile, Version, DNSAddr, WebAddr, WebURL string
	Username, Password                                        string
}
type InstallOptions struct {
	ConfigPath, Username                          string
	NonInteractive, ForceDownload, ForceLowMemory bool
	Input                                         io.Reader
	Context                                       context.Context
	SkipAccessSummary                             bool
}
type InstallHooks struct {
	IsRunning    func() bool
	Stop         func() error
	StartService func() error
	WaitDNSReady func(time.Duration) error
}
type Manager struct {
	cfg                                     *config.Config
	configPath, binPath                     string
	aghConfigDir, aghConfigFile, aghWorkDir string
	systemdUnit, initdScript                string
	readMemTotal                            func() uint64
	readMemInfo                             func() sysinfo.MemInfo
	probeUpstreamListFn                     func(ctx context.Context, upstreams []string, domain string, timeout time.Duration) []UpstreamProbeItem
	lookupIPFn                              func(ctx context.Context, host string) ([]net.IP, error)
	bypassFirewallFn                        func(ips []string)
	releaseClient                           *releasepkg.Client
	installHooks                            InstallHooks
}
type ConfigParams struct {
	LANIP, Username, PasswordHash string
	WebPort, DNSPort              int
	IsOpenWrt, DisablePrivatePTR  bool
	SubURLs, WhitelistDomains     []string
}
type SyncOptions struct {
	LANIP, Username, PasswordHash string
	WebPort, DNSPort              int
	UpdateAuth                    bool
	DisablePrivatePTR             *bool
}

func SetInstalledCheckForTest(fn func() bool) {
	installedCheckMu.Lock()
	installedCheckOverride = fn
	installedCheckMu.Unlock()
}
func HasInstalledCheckOverrideForTest() bool {
	installedCheckMu.RLock()
	defer installedCheckMu.RUnlock()
	return installedCheckOverride != nil
}
func IsSupportedPlatform() bool { return runtime.GOOS == "linux" || runtime.GOOS == "darwin" }
func IsInstalled() bool {
	installedCheckMu.RLock()
	fn := installedCheckOverride
	installedCheckMu.RUnlock()
	if fn != nil {
		return fn()
	}
	info, err := os.Stat(constant.AdGuardInstallPath)
	return constant.AdGuardInstallPath != "" && err == nil && !info.IsDir()
}
func NewManager(cfg *config.Config, singctlConfigPath string) *Manager {
	return &Manager{
		cfg: cmp.Or(cfg, &config.Config{}), configPath: singctlConfigPath, binPath: constant.AdGuardInstallPath,
		aghConfigDir: constant.AdGuardConfigDir, aghConfigFile: constant.AdGuardConfigFile,
		aghWorkDir: constant.AdGuardWorkDir, systemdUnit: constant.AdGuardSystemdService, initdScript: constant.AdGuardInitdScript,
	}
}
func (m *Manager) SetPathsForTest(binPath, aghConfigFile string) {
	if binPath != "" {
		m.binPath = binPath
	}
	if aghConfigFile != "" {
		m.aghConfigFile, m.aghConfigDir, m.aghWorkDir = aghConfigFile, filepath.Dir(aghConfigFile), filepath.Dir(aghConfigFile)
	}
}
func (m *Manager) SetReadMemTotalForTest(fn func() uint64)         { m.readMemTotal = fn }
func (m *Manager) SetReadMemInfoForTest(fn func() sysinfo.MemInfo) { m.readMemInfo = fn }
func (m *Manager) SetReleaseClientForTest(c *releasepkg.Client)    { m.releaseClient = c }
func (m *Manager) SetInstallHooksForTest(h InstallHooks)           { m.installHooks = h }
func (m *Manager) isRunning() bool {
	if m.installHooks.IsRunning != nil {
		return m.installHooks.IsRunning()
	}
	return isProcessRunning()
}
func (m *Manager) stopService() error {
	if m.installHooks.Stop != nil {
		return m.installHooks.Stop()
	}
	return m.Stop()
}
func (m *Manager) startService() error {
	if m.installHooks.StartService != nil {
		return m.installHooks.StartService()
	}
	return m.installAndStartService()
}
func (m *Manager) waitReady(d time.Duration) error {
	if m.installHooks.WaitDNSReady != nil {
		return m.installHooks.WaitDNSReady(d)
	}
	return m.waitDNSReady(d)
}
func (m *Manager) SetUpstreamHooksForTest(
	probeFn func(ctx context.Context, upstreams []string, domain string, timeout time.Duration) []UpstreamProbeItem,
	lookupFn func(ctx context.Context, host string) ([]net.IP, error),
	bypassFn func(ips []string),
) {
	m.probeUpstreamListFn, m.lookupIPFn, m.bypassFirewallFn = probeFn, lookupFn, bypassFn
}
func SelectAssetName(goos, goarch string) (string, error) {
	if name, ok := assetByPlatform[goos+"/"+goarch]; ok {
		return name, nil
	}
	if goos != "linux" && goos != "darwin" {
		return "", fmt.Errorf("AdGuard Home client integration is supported on Linux/OpenWrt (current OS: %s)", goos)
	}
	return "", fmt.Errorf("unsupported %s architecture for AdGuard Home: %s", goos, goarch)
}
func PromptAdminUsername(r io.Reader) string {
	var reader *bufio.Reader
	if r != nil {
		reader = bufio.NewReader(r)
	} else if f, err := os.Open("/dev/tty"); err == nil {
		defer f.Close()
		reader = bufio.NewReader(f)
	} else {
		return "root"
	}
	fmt.Print("请输入 AdGuard Home 管理员账号 [直接回车默认: root]: ")
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		fmt.Println()
		return "root"
	}
	candidate := strings.TrimSpace(line)
	if candidate == "" {
		return "root"
	}
	if !validUsernameRe.MatchString(candidate) {
		logger.Warn("用户名仅支持字母、数字及 _.- (1-32位)，已自动使用默认账号: root")
		return "root"
	}
	return candidate
}
func (m *Manager) Install(opts InstallOptions) (*StatusInfo, error) {
	ctx := cmp.Or(opts.Context, context.Background())
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !IsSupportedPlatform() {
		return nil, fmt.Errorf("singctl dns 仅支持 Linux / OpenWrt 客户端环境 (当前: %s)", runtime.GOOS)
	}
	if err := m.checkLowMemoryGuard(opts.ForceLowMemory); err != nil {
		return nil, err
	}
	alreadyHasBinary := m.isBinaryPresent()
	needMB := uint64(minFreshInstallDiskMB)
	if alreadyHasBinary {
		needMB = minUpgradeInstallDiskMB
	}
	for _, path := range []string{m.binPath, m.aghConfigDir} {
		if ds, err := sysinfo.Statfs(path); path != "" && err == nil && ds.AvailBytes/(1024*1024) < needMB {
			return nil, fmt.Errorf("磁盘可用空间不足 (%s 所在分区剩余 %d MB，安装 AdGuard Home 至少需要 %d MB)，已安全中止以保护软路由闪存", path, ds.AvailBytes/(1024*1024), needMB)
		}
	}
	chosenUser, firstInit := strings.TrimSpace(opts.Username), strings.TrimSpace(m.cfg.DNS.Password) == ""
	if chosenUser == "" && firstInit && !opts.NonInteractive {
		chosenUser = PromptAdminUsername(opts.Input)
	}
	m.cfg.DNS.SetEnabled(true)
	credChanged := m.cfg.DNS.EnsureCredentials(chosenUser)
	lanIP := sanitizeWebBindIP(netx.GetPrimaryLANIPv4())
	if ProbeDNS(net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.DNS.GetDNSPort())), 600*time.Millisecond) != nil {
		if availPort := SelectAvailableWebPort(lanIP, m.cfg.DNS.GetWebPort()); availPort != m.cfg.DNS.GetWebPort() {
			logger.Warn("端口 %d 已被其它服务占用，AdGuard Home Web 面板自动切换至端口 %d", m.cfg.DNS.GetWebPort(), availPort)
			m.cfg.DNS.WebPort, credChanged = availPort, true
		}
	}
	if credChanged && m.configPath != "" {
		if err := config.Save(m.configPath, m.cfg); err != nil {
			logger.Warn("保存 DNS 凭据到 %s 失败: %v", m.configPath, err)
		}
	}

	var (
		bakPath        string
		hasBackup      bool
		wasRunning     bool
		replacedBinary bool
		startedNew     bool
	)
	if !alreadyHasBinary || opts.ForceDownload {
		if alreadyHasBinary {
			wasRunning = m.isRunning()
			if rbDir, mkErr := os.MkdirTemp("", "adguard-rollback-*"); mkErr == nil {
				defer os.RemoveAll(rbDir)
				bakPath = filepath.Join(rbDir, "AdGuardHome.bak")
			}
		}
		backedUp, err := m.downloadAndInstallBinary(ctx, alreadyHasBinary, bakPath)
		if err != nil {
			return nil, err
		}
		hasBackup = backedUp
		replacedBinary = true
	} else {
		logger.Info("检测到已安装 AdGuard Home (%s)，跳过重复下载", m.binPath)
	}
	rollback := func(cause error) error {
		if !replacedBinary || !hasBackup || bakPath == "" {
			return cause
		}
		if startedNew {
			_ = m.stopService()
		}
		if restoreErr := fsx.InstallOrReplace(bakPath, m.binPath); restoreErr != nil {
			return fmt.Errorf("%w（且自动回滚旧版失败: %v）", cause, restoreErr)
		}
		invalidateBinaryVersionCache(m.binPath)
		if wasRunning {
			if restartErr := m.startService(); restartErr != nil {
				return fmt.Errorf("%w（已回滚旧版二进制，但重启服务失败: %v）", cause, restartErr)
			}
		}
		logger.Warn("AdGuard Home 升级校验/启动失败，已自动回滚至旧版二进制 (%s)", m.binPath)
		return fmt.Errorf("%w（已自动回滚旧版 AdGuard Home）", cause)
	}
	if err := m.ensureConfigFile(lanIP, firstInit || chosenUser != ""); err != nil {
		return nil, rollback(err)
	}
	if !m.isBinaryPresent() {
		return nil, rollback(errors.New("AdGuardHome 二进制不存在"))
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	out, checkErr := exec.CommandContext(checkCtx, m.binPath, "--check-config", "-c", m.aghConfigFile, "-w", m.aghWorkDir).CombinedOutput()
	cancel()
	if checkErr != nil {
		return nil, rollback(fmt.Errorf("AdGuardHome 配置语法校验失败: %w\n%s", checkErr, strings.TrimSpace(string(out))))
	}
	if err := m.startService(); err != nil {
		return nil, rollback(err)
	}
	startedNew = true
	if err := m.waitReady(10 * time.Second); err != nil {
		return nil, rollback(err)
	}
	_ = os.Chmod(m.aghConfigDir, 0700)
	_ = os.Chmod(m.aghConfigFile, 0600)
	st := m.Status()
	if !opts.SkipAccessSummary {
		m.PrintAccessSummary(st)
	}
	return st, nil
}
func (m *Manager) LowMemoryGuardWarning() string {
	if err := m.checkLowMemoryGuard(false); err != nil {
		return err.Error()
	}
	return ""
}
func (m *Manager) checkLowMemoryGuard(forceLowMemory bool) error {
	if forceLowMemory {
		return nil
	}
	var mem sysinfo.MemInfo
	if m.readMemInfo != nil {
		mem = m.readMemInfo()
	} else if m.readMemTotal != nil {
		mem.TotalBytes = m.readMemTotal()
	} else {
		mem, _ = sysinfo.ReadMemInfo()
	}
	const mib, fallbackHint = 1024 * 1024, "已拦截安装 AdGuard Home 以避免引发 OOM 死机；224M/256M 小内存路由器建议直接使用内置零额外内存的 sing-box 纯 IP DoH + geosite-ad1 去广告方案"
	if sysinfo.IsUltraLowMemoryRAM(mem.TotalBytes) {
		return fmt.Errorf("检测到超低内存设备（物理总内存约 %d MB <= 288 MB），%s", mem.TotalBytes/mib, fallbackHint)
	}
	if mem.AvailableBytes > 0 && mem.AvailableBytes <= lowAvailableRAMGuardBytes {
		return fmt.Errorf("检测到设备当前可用内存不足（总内存约 %d MB，可用内存约 %d MB <= 256 MB），%s", mem.TotalBytes/mib, mem.AvailableBytes/mib, fallbackHint)
	}
	return nil
}
func (m *Manager) isBinaryPresent() bool {
	info, err := os.Stat(m.binPath)
	return m.binPath != "" && err == nil && !info.IsDir()
}
func (m *Manager) newReleaseClient() *releasepkg.Client {
	if m.releaseClient != nil {
		return m.releaseClient
	}
	c := releasepkg.NewClient(m.cfg.GitHub.MirrorURL)
	c.DirectFirst = netx.CheckGoogleConnectivity()
	return c
}
func (m *Manager) CheckLatestVersion(ctx context.Context) (currentVersion, latestVersion string, upToDate bool, err error) {
	if !m.isBinaryPresent() {
		return "", "", false, nil
	}
	cur := strings.TrimSpace(CachedBinaryVersion(m.binPath))
	if cur == "" {
		return "", "", false, fmt.Errorf("无法解析本机 AdGuard Home 版本 (%s --version)", m.binPath)
	}
	info, fErr := m.newReleaseClient().FetchLatest(ctx, adGuardRepo)
	if fErr != nil {
		return cur, "", false, fErr
	}
	latest := strings.TrimSpace(info.TagName)
	if latest == "" {
		return cur, "", false, fmt.Errorf("上游 AdGuard Home 发布元数据缺少版本号")
	}
	return cur, latest, semver.IsUpToDate(cur, latest), nil
}
func copyExecutableBackup(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0700)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}
func (m *Manager) downloadAndInstallBinary(ctx context.Context, isUpgrade bool, backupPath string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	assetName, err := SelectAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return false, err
	}
	tempDir, err := os.MkdirTemp("", "adguard-install-*")
	if err != nil {
		return false, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	logger.Info("正在获取 AdGuard Home 最新稳定版发布信息 (%s)...", assetName)
	client := m.newReleaseClient()
	info, err := client.FetchLatest(ctx, adGuardRepo)
	if err != nil {
		return false, fmt.Errorf("无法直连 GitHub API 获取 AdGuard Home 发布元数据: %w", err)
	}
	idx := slices.IndexFunc(info.Assets, func(a releasepkg.Asset) bool { return a.Name == assetName })
	if idx < 0 {
		return false, fmt.Errorf("AdGuard Home %s 未提供当前架构安装包: %s", info.TagName, assetName)
	}
	targetAsset := info.Assets[idx]
	logger.Info("正在下载 AdGuard Home %s (%s)...", info.TagName, targetAsset.Name)
	res, err := client.Download(ctx, targetAsset, tempDir)
	if err != nil {
		return false, fmt.Errorf("下载 AdGuard Home 失败: %w", err)
	}
	if res.SHA256Verified {
		logger.Success("sha256 校验通过，与官方发布摘要一致 (%s)", targetAsset.Name)
	}
	extractDir := filepath.Join(tempDir, "extracted")
	if err := releasepkg.Extract(res.Path, extractDir); err != nil {
		return false, fmt.Errorf("解压 AdGuard Home 失败: %w", err)
	}
	newExe, err := fsx.FindExecutable(extractDir, "AdGuardHome")
	if err != nil {
		return false, fmt.Errorf("解压包中未找到 AdGuardHome 可执行文件: %w", err)
	}
	preCtx, preCancel := context.WithTimeout(ctx, 10*time.Second)
	preOut, vErr := exec.CommandContext(preCtx, newExe, "--version").CombinedOutput()
	preCancel()
	if vErr != nil {
		if !errors.Is(vErr, os.ErrPermission) {
			return false, fmt.Errorf("新下载的 AdGuardHome 二进制预检失败 (%w): %s", vErr, strings.TrimSpace(string(preOut)))
		}
		logger.Warn("临时目录无执行权限 (%v)，跳过下载前 --version 预检", vErr)
	} else if ParseVersionOutput(string(preOut)) == "" {
		return false, fmt.Errorf("新下载的 AdGuardHome 版本输出无法解析: %q", strings.TrimSpace(string(preOut)))
	}
	backedUp := false
	if isUpgrade && backupPath != "" {
		if copyErr := copyExecutableBackup(m.binPath, backupPath); copyErr != nil {
			logger.Warn("备份旧版 AdGuard Home 二进制失败（继续升级）: %v", copyErr)
		} else {
			backedUp = true
		}
	}
	stopped := false
	if m.isRunning() {
		_ = m.stopService()
		stopped = true
	}
	if err := fsx.InstallOrReplace(newExe, m.binPath); err != nil {
		if stopped {
			_ = m.startService()
		}
		return backedUp, fmt.Errorf("安装二进制到 %s 失败: %w", m.binPath, err)
	}
	invalidateBinaryVersionCache(m.binPath)
	logger.Success("AdGuard Home 核心已安装至 %s", m.binPath)
	return backedUp, nil
}
func (m *Manager) baseSyncOpts(lanIP string) SyncOptions {
	return SyncOptions{LANIP: sanitizeWebBindIP(lanIP), WebPort: m.cfg.DNS.GetWebPort(), DNSPort: m.cfg.DNS.GetDNSPort(), DisablePrivatePTR: new(true)}
}
func (m *Manager) ensureConfigFile(lanIP string, updateAuth bool) error {
	passHash, err := config.HashPassword(m.cfg.DNS.GetPassword())
	if err != nil {
		return fmt.Errorf("加密管理员密码失败: %w", err)
	}
	if _, statErr := os.Stat(m.aghConfigFile); statErr == nil {
		logger.Info("检测到已有配置文件 %s，执行无损同步（保留既有自定义规则与过滤器）...", m.aghConfigFile)
		opts := m.baseSyncOpts(lanIP)
		opts.Username, opts.PasswordHash, opts.UpdateAuth = m.cfg.DNS.GetUsername(), passHash, updateAuth
		if _, syncErr := SyncExistingConfig(m.aghConfigFile, opts); syncErr == nil {
			return nil
		} else {
			logger.Warn("现有 AdGuardHome.yaml 解析失败 (%v)，将备份并重新生成标准配置", syncErr)
		}
		_ = os.Rename(m.aghConfigFile, m.aghConfigFile+".bak")
	}
	var subURLs []string
	for _, s := range m.cfg.Subs {
		if strings.TrimSpace(s.URL) != "" {
			subURLs = append(subURLs, s.URL)
		}
	}
	yamlData, err := BuildInitialConfigYAML(ConfigParams{
		LANIP: lanIP, WebPort: m.cfg.DNS.GetWebPort(), DNSPort: m.cfg.DNS.GetDNSPort(), Username: m.cfg.DNS.GetUsername(), PasswordHash: passHash, IsOpenWrt: sysinfo.IsOpenWrt(),
		DisablePrivatePTR: true, SubURLs: subURLs, WhitelistDomains: m.effectiveSafeWhitelistDomains(),
	})
	if err != nil {
		return err
	}
	if err := WriteConfigAtomically(m.aghConfigFile, yamlData); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", m.aghConfigFile, err)
	}
	logger.Success("已生成免引导安全配置文件: %s (权限 0600)", m.aghConfigFile)
	return nil
}
func (m *Manager) SyncGatewayMode(lanIP string) error {
	if _, err := os.Stat(m.aghConfigFile); err != nil {
		return nil
	}
	changed, err := SyncExistingConfig(m.aghConfigFile, m.baseSyncOpts(lanIP))
	if err == nil && changed && m.isBinaryPresent() && m.isRunning() {
		return m.Restart()
	}
	return err
}
func (m *Manager) ResetCredentials(newUsername string) (string, string, error) {
	if trimmedUser := strings.TrimSpace(newUsername); trimmedUser != "" {
		if !validUsernameRe.MatchString(trimmedUser) {
			return "", "", fmt.Errorf("用户名仅支持字母、数字及 _.- (1-32位)")
		}
		m.cfg.DNS.Username = trimmedUser
	} else if strings.TrimSpace(m.cfg.DNS.Username) == "" {
		m.cfg.DNS.Username = "root"
	}
	m.cfg.DNS.Password = config.GenerateSecurePassword(16)
	if m.configPath != "" {
		if err := config.Save(m.configPath, m.cfg); err != nil {
			return "", "", fmt.Errorf("保存新密码到 %s 失败: %w", m.configPath, err)
		}
	}
	if _, err := os.Stat(m.aghConfigFile); err == nil {
		if err := m.ensureConfigFile(sanitizeWebBindIP(netx.GetPrimaryLANIPv4()), true); err != nil {
			return "", "", err
		}
		if m.isRunning() {
			if err := m.Restart(); err != nil {
				return "", "", err
			}
		}
	}
	return m.cfg.DNS.GetUsername(), m.cfg.DNS.GetPassword(), nil
}
func (m *Manager) EnsureHealthy() error {
	if !m.cfg.DNS.IsEnabled() || !m.isBinaryPresent() {
		return nil
	}
	if NeedsHardeningSync(m.aghConfigFile) {
		if changed, err := SyncExistingConfig(m.aghConfigFile, m.baseSyncOpts(netx.GetPrimaryLANIPv4())); err == nil && changed {
			logger.Warn("[Watchdog] 检测到 AdGuard Home 存在旧版私网 PTR 回环或噪声配置，正在自动加固并平滑重启...")
			return m.Restart()
		}
	}
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.DNS.GetDNSPort()))
	if ProbeDNSWithRetry(dnsAddr, 1500*time.Millisecond, 2, time.Second) == nil {
		return nil
	}
	logger.Warn("[Watchdog] AdGuard Home (%s) 未响应，正在自动拉起恢复...", dnsAddr)
	return m.Start()
}
func (m *Manager) Status() *StatusInfo {
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.DNS.GetDNSPort()))
	webAddr := cmp.Or(ReadCurrentHTTPAddress(m.aghConfigFile), net.JoinHostPort(sanitizeWebBindIP(netx.GetPrimaryLANIPv4()), strconv.Itoa(m.cfg.DNS.GetWebPort())))
	st := &StatusInfo{
		Installed: m.isBinaryPresent(), BinaryPath: m.binPath, ConfigFile: m.aghConfigFile, DNSAddr: dnsAddr, WebAddr: webAddr, WebURL: "http://" + webAddr,
		Username: m.cfg.DNS.GetUsername(), Password: m.cfg.DNS.GetPassword(),
	}
	if st.Installed {
		var wg sync.WaitGroup
		wg.Go(func() { st.Version = CachedBinaryVersion(m.binPath) })
		wg.Go(func() {
			st.DNSHealthy = ProbeDNSWithRetry(dnsAddr, 800*time.Millisecond, 2, 150*time.Millisecond) == nil
		})
		wg.Go(func() { st.WebHealthy = ProbeTCPPort(webAddr, 350*time.Millisecond) })
		wg.Wait()
		st.Running = st.DNSHealthy || st.WebHealthy || m.isRunning()
	}
	return st
}
func (m *Manager) PrintAccessSummary(st *StatusInfo) {
	if st == nil {
		return
	}
	logger.Info("───────────────────────────────────────────────────────────")
	logger.Success("🛡️  AdGuard Home 本地防劫持 DNS 已就绪")
	logger.Info("   • DNS 监听地址 : %s (仅供本机 sing-box dns_local 安全调用)", st.DNSAddr)
	logger.Info("   • Web 管理面板 : %s (仅限局域网访问)", st.WebURL)
	logger.Info("   • 管理员账号   : %s", st.Username)
	logger.Info("   • 管理员密码   : %s", cmp.Or(st.Password, "(已加密保存于 "+st.ConfigFile+"，可通过 singctl dns reset-password 重置)"))
	logger.Info("───────────────────────────────────────────────────────────")
}
func sanitizeWebBindIP(ipStr string) string {
	for _, cand := range []string{strings.TrimSpace(ipStr), netx.GetPrimaryLANIPv4()} {
		if ip := net.ParseIP(cand); ip != nil && !ip.IsUnspecified() {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}
	return "127.0.0.1"
}
func extractSubWhitelistRules(subURLs []string, extraDomains ...string) []string {
	seen, rules := make(map[string]struct{}), []string(nil)
	addHost := func(h string) {
		if h != "" && net.ParseIP(h) == nil && h != "localhost" {
			if _, ok := seen[h]; !ok {
				seen[h], rules = struct{}{}, append(rules, fmt.Sprintf("@@||%s^$important", h))
			}
		}
	}
	for _, raw := range subURLs {
		if h, ok := parseSubHost(raw); ok {
			addHost(h)
		}
	}
	for _, raw := range extraDomains {
		if d := normalizeAdGuardTarget(raw); d != "" && validRewriteDomainRe.MatchString(d) {
			addHost(d)
		}
	}
	return rules
}
func BuildInitialConfigYAML(p ConfigParams) ([]byte, error) {
	if strings.TrimSpace(p.PasswordHash) == "" || !config.IsHashedPassword(p.PasswordHash) {
		return nil, fmt.Errorf("PasswordHash must be a valid bcrypt hash")
	}
	var root yaml.Node
	if err := yaml.Unmarshal(adguardBaseYAML, &root); err != nil {
		return nil, fmt.Errorf("parse embedded adguard_base.yaml: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("invalid embedded adguard_base.yaml root node")
	}
	doc := root.Content[0]
	applySyncASTNodes(doc, SyncOptions{LANIP: p.LANIP, WebPort: p.WebPort, DNSPort: p.DNSPort, Username: cmp.Or(strings.TrimSpace(p.Username), "root"), PasswordHash: p.PasswordHash, UpdateAuth: true})
	queryLogInterval := "72h"
	if p.IsOpenWrt {
		queryLogInterval = "24h"
	}
	queryLogMap := ensureYAMLSubMap(doc, "querylog")
	setYAMLScalar(queryLogMap, "interval", queryLogInterval, "!!str")
	setYAMLScalar(queryLogMap, "file_enabled", strconv.FormatBool(!p.IsOpenWrt), "!!bool")
	setYAMLStringSlice(doc, "user_rules", extractSubWhitelistRules(p.SubURLs, p.WhitelistDomains...))
	out, err := yaml.Marshal(&root)
	if err != nil {
		return nil, fmt.Errorf("marshal AdGuardHome.yaml: %w", err)
	}
	return out, nil
}
func WriteConfigAtomically(configPath string, data []byte) error {
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)
	return fsx.WriteAtomic0600(configPath, data)
}
func readYAMLDoc[T any](path string) (T, bool) {
	var v T
	raw, err := os.ReadFile(path)
	return v, err == nil && yaml.Unmarshal(raw, &v) == nil
}
func mutateYAMLFile(configPath string, fn func(doc *yaml.Node) bool) (bool, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return false, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return false, fmt.Errorf("parse AdGuardHome.yaml: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return false, fmt.Errorf("invalid AdGuardHome.yaml root node")
	}
	if !fn(root.Content[0]) {
		_ = os.Chmod(configPath, 0600)
		return false, nil
	}
	out, err := yaml.Marshal(&root)
	if err != nil {
		return false, fmt.Errorf("marshal AdGuardHome.yaml: %w", err)
	}
	return true, WriteConfigAtomically(configPath, out)
}
func SyncExistingConfig(configPath string, opts SyncOptions) (bool, error) {
	return mutateYAMLFile(configPath, func(doc *yaml.Node) bool { return applySyncASTNodes(doc, opts) })
}
func yamlScalar(tag, val string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: val}
}
func applySyncASTNodes(doc *yaml.Node, opts SyncOptions) bool {
	changed, webPort, dnsPort := false, opts.WebPort, opts.DNSPort
	if webPort <= 0 || webPort > 65535 {
		webPort = 3000
	}
	changed = setYAMLScalar(ensureYAMLSubMap(doc, "http"), "address", net.JoinHostPort(sanitizeWebBindIP(opts.LANIP), strconv.Itoa(webPort)), "!!str")
	if dnsPort <= 0 || dnsPort > 65535 {
		dnsPort = 5353
	}
	dnsMap := ensureYAMLSubMap(doc, "dns")
	for _, upd := range [][3]string{{"port", strconv.Itoa(dnsPort), "!!int"}, {"ratelimit", "0", "!!int"}, {"use_private_ptr_resolvers", "false", "!!bool"}} {
		changed = setYAMLScalar(dnsMap, upd[0], upd[1], upd[2]) || changed
	}
	changed = setYAMLStringSlice(dnsMap, "bind_hosts", []string{"127.0.0.1"}) || changed
	for _, section := range []string{"querylog", "statistics"} {
		secMap := ensureYAMLSubMap(doc, section)
		changed = setYAMLScalar(secMap, "ignored_enabled", "true", "!!bool") || changed
		if _, node := findYAMLMapValue(secMap, "ignored"); node != nil && node.Kind == yaml.SequenceNode {
			if !slices.ContainsFunc(node.Content, func(item *yaml.Node) bool { return item.Value == "localhost" }) {
				node.Content, changed = append(node.Content, yamlScalar("!!str", "localhost")), true
			}
		} else {
			changed = setYAMLStringSlice(secMap, "ignored", []string{"localhost"}) || changed
		}
	}
	if opts.UpdateAuth && strings.TrimSpace(opts.Username) != "" && config.IsHashedPassword(opts.PasswordHash) {
		setYAMLNode(doc, "users", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{{
			Kind: yaml.MappingNode, Tag: "!!map",
			Content: []*yaml.Node{yamlScalar("!!str", "name"), yamlScalar("!!str", strings.TrimSpace(opts.Username)), yamlScalar("!!str", "password"), yamlScalar("!!str", opts.PasswordHash)},
		}}})
		changed = true
	}
	return changed
}
func ReadCurrentHTTPAddress(configPath string) string {
	if doc, ok := readYAMLDoc[struct {
		HTTP struct{ Address string } `yaml:"http"`
	}](configPath); ok {
		return strings.TrimSpace(doc.HTTP.Address)
	}
	return ""
}
func findYAMLMapValue(parent *yaml.Node, key string) (int, *yaml.Node) {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			return i + 1, parent.Content[i+1]
		}
	}
	return -1, nil
}
func ensureYAMLSubMap(parent *yaml.Node, key string) *yaml.Node {
	if idx, val := findYAMLMapValue(parent, key); idx >= 0 {
		if val.Kind == yaml.MappingNode {
			return val
		}
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		parent.Content[idx] = m
		return m
	}
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content, yamlScalar("!!str", key), m)
	return m
}
func setYAMLScalar(parent *yaml.Node, key, val, tag string) bool {
	if idx, node := findYAMLMapValue(parent, key); idx >= 0 {
		if node.Kind == yaml.ScalarNode && node.Value == val {
			return false
		}
		parent.Content[idx] = yamlScalar(tag, val)
		return true
	}
	parent.Content = append(parent.Content, yamlScalar("!!str", key), yamlScalar(tag, val))
	return true
}
func extractYAMLStringSlice(parent *yaml.Node, key string) []string {
	_, node := findYAMLMapValue(parent, key)
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		out = append(out, item.Value)
	}
	return out
}
func setYAMLStringSlice(parent *yaml.Node, key string, vals []string) bool {
	if existing := extractYAMLStringSlice(parent, key); existing != nil && slices.Equal(existing, vals) {
		return false
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, v := range vals {
		seq.Content = append(seq.Content, yamlScalar("!!str", v))
	}
	setYAMLNode(parent, key, seq)
	return true
}
func setYAMLNode(parent *yaml.Node, key string, node *yaml.Node) {
	if idx, _ := findYAMLMapValue(parent, key); idx >= 0 {
		parent.Content[idx] = node
		return
	}
	parent.Content = append(parent.Content, yamlScalar("!!str", key), node)
}
func NeedsHardeningSync(configPath string) bool {
	type ignoredSec struct {
		Ignored        []string `yaml:"ignored"`
		IgnoredEnabled bool     `yaml:"ignored_enabled"`
	}
	parsed, ok := readYAMLDoc[struct {
		DNS struct {
			UsePrivatePTR *bool `yaml:"use_private_ptr_resolvers"`
		} `yaml:"dns"`
		QueryLog   ignoredSec `yaml:"querylog"`
		Statistics ignoredSec `yaml:"statistics"`
	}](configPath)
	return ok && (parsed.DNS.UsePrivatePTR == nil || *parsed.DNS.UsePrivatePTR ||
		!parsed.QueryLog.IgnoredEnabled || !slices.Contains(parsed.QueryLog.Ignored, "localhost") ||
		!parsed.Statistics.IgnoredEnabled || !slices.Contains(parsed.Statistics.Ignored, "localhost"))
}
