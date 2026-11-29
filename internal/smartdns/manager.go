// 文件职责：SmartDNS 核心生命周期管理、硬件准入护栏、二进制流式安装与服务启停健康探活。
package smartdns

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
)

const (
	DefaultBinaryPath, DefaultConfigDir, DefaultConfigFile, DefaultRulesDir = "/usr/bin/smartdns", "/etc/singctl", "/etc/singctl/smartdns.conf", "/etc/singctl/smartdns-rules.d"
	DefaultFilterCacheDir, DefaultAuditLogPath, DefaultLogFilePath          = "/tmp/singctl-smartdns-filters", "/tmp/singctl-smartdns-audit.log", "/tmp/singctl-smartdns.log"
	DefaultPIDFilePath, DefaultServiceName, SmartDNSRepo                    = "/tmp/singctl-smartdns.pid", "singctl-smartdns", "pymumu/smartdns"
	DefaultDNSPort, MinInstallDiskMB, MinUpgradeDiskMB                      = 5353, 10, 6
	MinTotalRAMBytes, MinAvailRAMBytes, UltraLowTotalRAMBytes               = 112 * 1024 * 1024, 32 * 1024 * 1024, 288 * 1024 * 1024
)

type RewriteEntry struct {
	Domain string `json:"domain" yaml:"domain"`
	Answer string `json:"answer" yaml:"answer"`
}
type ConfigInput struct {
	DNSPort             int            `json:"dnsPort,omitzero"`
	Upstreams           []string       `json:"upstreams,omitzero"`
	UpstreamMode        string         `json:"upstreamMode,omitzero"`
	Whitelist           []string       `json:"whitelist,omitzero"`
	Rewrites            []RewriteEntry `json:"rewrites,omitzero"`
	AuditBlockedDomains []string       `json:"auditBlockedDomains,omitzero"`
	EnabledFilters      []string       `json:"enabledFilters,omitzero"`
	BlockAAAA           bool           `json:"blockAAAA,omitzero"`
	ProtectionPaused    bool           `json:"protectionPaused,omitzero"`
	MirrorURL           string         `json:"mirrorUrl,omitzero"`
	IsLowMemory         bool           `json:"isLowMemory,omitzero"`
	IsUltraLowMemory    bool           `json:"isUltraLowMemory,omitzero"`
}
type Options = ConfigInput
type InstallOptions struct {
	Config                                       ConfigInput
	ForceDownload, ForceLowMemory, SkipWaitReady bool
}
type StatusInfo struct {
	Supported        bool   `json:"supported"`
	Installed        bool   `json:"installed"`
	Running          bool   `json:"running"`
	DNSHealthy       bool   `json:"dnsHealthy"`
	Version          string `json:"version"`
	BinaryPath       string `json:"binaryPath"`
	ConfigFile       string `json:"configFile"`
	DNSAddr          string `json:"dnsAddr"`
	LowMemoryWarning string `json:"lowMemoryWarning,omitzero"`
	DiskWarning      string `json:"diskWarning,omitzero"`
	HardwareEligible bool   `json:"hardwareEligible"`
}
type ManagerOptions struct {
	BinaryPath, ConfigDir, ConfigFile, RulesDir, FilterCacheDir string
	AuditLogPath, LogFilePath, PIDFilePath, ServiceName         string
	SystemdDir, ProcdDir, ReleaseAPIBase, GOOS, GOARCH          string
	Config                                                      ConfigInput
	ServiceMgr                                                  servicemgr.Manager
	ReadMemInfo                                                 func() (sysinfo.MemInfo, error)
	ReadDiskSpace                                               func(path string) (sysinfo.DiskSpace, error)
	IsOpenWrt, IsLowFlashHost                                   func() bool
	HTTPClient                                                  *http.Client
	DownloadFunc                                                func(ctx context.Context, assetName, tmpDestPath string) error
	ExecVerifyFunc                                              func(ctx context.Context, binPath string) (string, error)
	ProbeDNSFunc                                                func(addr string, timeout time.Duration) error
}
type Manager struct {
	mu                                             sync.RWMutex
	binPath, configDir, configFile, rulesDir       string
	filterCacheDir, auditLogPath, logFilePath      string
	pidFilePath, serviceName, systemdDir, procdDir string
	releaseAPIBase, goos, goarch                   string
	cfg                                            ConfigInput
	serviceMgr                                     servicemgr.Manager
	readMemInfo                                    func() (sysinfo.MemInfo, error)
	readDiskSpace                                  func(path string) (sysinfo.DiskSpace, error)
	isOpenWrtFn, isLowFlashFn                      func() bool
	httpClient                                     *http.Client
	downloadFunc                                   func(ctx context.Context, assetName, tmpDestPath string) error
	execVerifyFunc                                 func(ctx context.Context, binPath string) (string, error)
	probeDNSFunc                                   func(addr string, timeout time.Duration) error
	bgCtx                                          context.Context
	bgCancel                                       context.CancelFunc
	bgSyncInFlight                                 atomic.Bool
	bgWG                                           sync.WaitGroup
}
type versionCacheEntry struct{ fingerprint, version string }

var (
	binVerCacheMu  sync.RWMutex
	binVerCache    = make(map[string]versionCacheEntry)
	smartdnsAssets = map[string]string{"arm64": "smartdns-aarch64", "amd64": "smartdns-x86_64", "arm": "smartdns-arm", "386": "smartdns-x86", "mips": "smartdns-mips", "mipsle": "smartdns-mipsel"}
)

func NewManager(opts ManagerOptions) *Manager {
	configFile, configDir := strings.TrimSpace(opts.ConfigFile), strings.TrimSpace(opts.ConfigDir)
	if configDir == "" && configFile != "" {
		configDir = filepath.Dir(configFile)
	}
	configDir = cmp.Or(configDir, DefaultConfigDir)
	configFile = cmp.Or(configFile, filepath.Join(configDir, "smartdns.conf"))
	rulesDir := strings.TrimSpace(opts.RulesDir)
	if rulesDir == "" {
		rulesDir = DefaultRulesDir
		if strings.TrimSpace(opts.ConfigDir) != "" || configFile != filepath.Join(DefaultConfigDir, "smartdns.conf") {
			rulesDir = filepath.Join(configDir, "smartdns-rules.d")
		}
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &Manager{
		binPath: cmp.Or(strings.TrimSpace(opts.BinaryPath), DefaultBinaryPath), configDir: configDir, configFile: configFile, rulesDir: rulesDir,
		filterCacheDir: strings.TrimSpace(opts.FilterCacheDir), auditLogPath: cmp.Or(strings.TrimSpace(opts.AuditLogPath), DefaultAuditLogPath),
		logFilePath: cmp.Or(strings.TrimSpace(opts.LogFilePath), DefaultLogFilePath), pidFilePath: cmp.Or(strings.TrimSpace(opts.PIDFilePath), DefaultPIDFilePath),
		serviceName: cmp.Or(strings.TrimSpace(opts.ServiceName), DefaultServiceName), systemdDir: strings.TrimSpace(opts.SystemdDir), procdDir: strings.TrimSpace(opts.ProcdDir), releaseAPIBase: strings.TrimSpace(opts.ReleaseAPIBase),
		cfg: cloneConfigInput(opts.Config), goos: cmp.Or(strings.TrimSpace(opts.GOOS), runtime.GOOS), goarch: cmp.Or(strings.TrimSpace(opts.GOARCH), runtime.GOARCH),
		serviceMgr: opts.ServiceMgr, readMemInfo: opts.ReadMemInfo, readDiskSpace: opts.ReadDiskSpace, isOpenWrtFn: opts.IsOpenWrt, isLowFlashFn: opts.IsLowFlashHost,
		httpClient: opts.HTTPClient, downloadFunc: opts.DownloadFunc, execVerifyFunc: opts.ExecVerifyFunc, probeDNSFunc: opts.ProbeDNSFunc, bgCtx: bgCtx, bgCancel: bgCancel,
	}
}
func cloneConfigInput(in ConfigInput) ConfigInput {
	in.Upstreams, in.Whitelist, in.Rewrites, in.AuditBlockedDomains, in.EnabledFilters = slices.Clone(in.Upstreams), slices.Clone(in.Whitelist), slices.Clone(in.Rewrites), slices.Clone(in.AuditBlockedDomains), slices.Clone(in.EnabledFilters)
	return in
}
func mergeSliceFallback[T any](override, base []T) []T {
	if len(override) == 0 && len(base) > 0 {
		return slices.Clone(base)
	}
	return override
}
func (m *Manager) snapshotConfig() ConfigInput {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneConfigInput(m.cfg)
}
func (m *Manager) setConfig(in ConfigInput) { m.mu.Lock(); m.cfg = cloneConfigInput(in); m.mu.Unlock() }
func (m *Manager) dnsPort() int {
	if p := m.snapshotConfig().DNSPort; p > 0 && p <= 65535 && p != 53 {
		return p
	}
	return DefaultDNSPort
}
func (m *Manager) dnsAddr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(m.dnsPort())) }
func (m *Manager) isBinaryPresent() bool {
	info, err := os.Stat(m.binPath)
	return m.binPath != "" && err == nil && !info.IsDir()
}
func (m *Manager) currentMemInfo() sysinfo.MemInfo {
	fn := m.readMemInfo
	if fn == nil {
		fn = sysinfo.ReadMemInfo
	}
	info, _ := fn()
	return info
}
func (m *Manager) checkLowMemoryGuard(forceLowMemory bool) error {
	if forceLowMemory {
		return nil
	}
	mem := m.currentMemInfo()
	const mib = 1024 * 1024
	if mem.TotalBytes > 0 && mem.TotalBytes < MinTotalRAMBytes {
		return fmt.Errorf("检测到极低内存设备（物理总内存约 %d MB < 112 MB），已拦截安装 SmartDNS 防 OOM（如确认内存充裕可通过 ForceLowMemory 强制覆盖）", mem.TotalBytes/mib)
	}
	if mem.AvailableBytes > 0 && mem.AvailableBytes < MinAvailRAMBytes {
		return fmt.Errorf("检测到设备当前可用内存不足（总内存约 %d MB，可用内存约 %d MB < 32 MB），已拦截安装 SmartDNS 防 OOM（如确认可运行可通过 ForceLowMemory 强制覆盖）", mem.TotalBytes/mib, mem.AvailableBytes/mib)
	}
	return nil
}
func (m *Manager) checkDiskSpace(alreadyInstalled bool) error {
	needMB := uint64(MinInstallDiskMB)
	if alreadyInstalled {
		needMB = MinUpgradeDiskMB
	}
	diskFn := sysinfo.Statfs
	if m.readDiskSpace != nil {
		diskFn = m.readDiskSpace
	}
	for i, p := range []string{m.binPath, m.configDir} {
		if p == "" || (i == 1 && p == m.binPath) {
			continue
		}
		if ds, err := diskFn(p); err == nil {
			if availMB := ds.AvailBytes / (1024 * 1024); availMB < needMB {
				return fmt.Errorf("磁盘可用空间不足（%s 所在分区剩余 %d MB，安装/升级 SmartDNS 至少需要 %d MB），已安全中止以保护软路由闪存", p, availMB, needMB)
			}
		}
	}
	return nil
}
func (m *Manager) HardwareGuardWarning() (lowMemWarn, diskWarn string) {
	if err := m.checkLowMemoryGuard(false); err != nil {
		lowMemWarn = err.Error()
	}
	if err := m.checkDiskSpace(m.isBinaryPresent()); err != nil {
		diskWarn = err.Error()
	}
	return lowMemWarn, diskWarn
}
func (m *Manager) Install(ctx context.Context, opts InstallOptions) (*StatusInfo, error) {
	ctx = cmp.Or(ctx, context.Background())
	if m.goos != "linux" {
		return nil, fmt.Errorf("SmartDNS 客户端托管仅支持 Linux / OpenWrt 环境 (当前: %s)", m.goos)
	}
	if _, err := SelectAssetName(m.goos, m.goarch); err != nil {
		return nil, err
	}
	alreadyHasBinary := m.isBinaryPresent()
	if err := cmp.Or(m.checkLowMemoryGuard(opts.ForceLowMemory), m.checkDiskSpace(alreadyHasBinary)); err != nil {
		return nil, err
	}
	base, out := m.snapshotConfig(), cloneConfigInput(opts.Config)
	out.DNSPort, out.UpstreamMode, out.MirrorURL = cmp.Or(out.DNSPort, base.DNSPort), cmp.Or(strings.TrimSpace(out.UpstreamMode), base.UpstreamMode), cmp.Or(strings.TrimSpace(out.MirrorURL), base.MirrorURL)
	out.Upstreams, out.Whitelist, out.Rewrites = mergeSliceFallback(out.Upstreams, base.Upstreams), mergeSliceFallback(out.Whitelist, base.Whitelist), mergeSliceFallback(out.Rewrites, base.Rewrites)
	out.AuditBlockedDomains, out.EnabledFilters = mergeSliceFallback(out.AuditBlockedDomains, base.AuditBlockedDomains), mergeSliceFallback(out.EnabledFilters, base.EnabledFilters)
	out.BlockAAAA, out.ProtectionPaused = out.BlockAAAA || base.BlockAAAA, out.ProtectionPaused || base.ProtectionPaused
	out.IsLowMemory, out.IsUltraLowMemory = out.IsLowMemory || base.IsLowMemory, out.IsUltraLowMemory || base.IsUltraLowMemory
	if _, err := m.buildConfig(out, m.effectiveFilterCacheDir(out), false); err != nil {
		return nil, err
	}
	m.setConfig(out)
	if !alreadyHasBinary || opts.ForceDownload {
		if err := m.downloadAndInstallBinary(ctx); err != nil {
			return nil, err
		}
	} else {
		logger.Info("检测到已安装 SmartDNS (%s)，跳过重复下载", m.binPath)
	}
	if err := m.writeConfigAndRules(ctx, out); err != nil {
		return nil, err
	}
	if err := m.installAndStartService(ctx); err != nil {
		return nil, err
	}
	if !opts.SkipWaitReady {
		if err := m.waitDNSReady(ctx, 10*time.Second); err != nil {
			return nil, err
		}
	}
	st := m.Status()
	return &st, nil
}
func (m *Manager) ApplyConfig(ctx context.Context, input ConfigInput) error {
	ctx = cmp.Or(ctx, context.Background())
	if err := m.writeConfigAndRules(ctx, input); err != nil {
		return err
	}
	m.setConfig(input)
	if m.isBinaryPresent() && m.isServiceActive() {
		return m.Reload()
	}
	return nil
}
func (m *Manager) writeConfigAndRules(ctx context.Context, input ConfigInput) error {
	filterDir := m.effectiveFilterCacheDir(input)
	if _, err := m.buildConfig(input, filterDir, false); err != nil {
		return err
	}
	if err := WriteManagedRules(m.rulesDir, RuleSetInput{Whitelist: input.Whitelist, Rewrites: input.Rewrites, AuditBlockedDomains: input.AuditBlockedDomains}); err != nil {
		return err
	}
	if err := m.ensureManagedBasePlaceholders(filterDir); err != nil {
		return err
	}
	usingSeparateTmpCache := m.cleanupLegacyFlashIfSeparated(filterDir)
	if len(input.EnabledFilters) > 0 || input.ProtectionPaused {
		if _, err := SyncAdblockFiltersWithMirror(ctx, m.httpClient, filterDir, input.EnabledFilters, input.ProtectionPaused, input.MirrorURL); err != nil {
			return err
		}
	} else if usingSeparateTmpCache {
		_ = os.Remove(filepath.Join(filterDir, "adblock.conf"))
	}
	return m.buildAndWriteConfig(input, filterDir, true)
}
func (m *Manager) Uninstall(ctx context.Context) error {
	ctx = cmp.Or(ctx, context.Background())
	if m.bgCancel != nil {
		m.bgCancel()
	}
	m.bgWG.Wait()
	mgr := m.activeServiceMgr()
	_ = mgr.Stop(ctx, m.serviceName)
	rmUnitErr := mgr.RemoveUnit(ctx, m.unitSpec())
	for _, f := range []string{m.binPath, m.binPath + ".tmp", m.configFile, m.auditLogPath, m.logFilePath, m.pidFilePath} {
		if strings.TrimSpace(f) != "" {
			_ = os.Remove(f)
		}
	}
	for _, dir := range []string{m.rulesDir, m.filterCacheDir} {
		if strings.TrimSpace(dir) != "" && dir != "/" && dir != m.configDir {
			_ = os.RemoveAll(dir)
		}
	}
	if strings.TrimSpace(m.filterCacheDir) == "" && m.rulesDir == DefaultRulesDir {
		_ = os.RemoveAll(DefaultFilterCacheDir)
	}
	return rmUnitErr
}
func (m *Manager) EnsureHealthy() error {
	if !m.isBinaryPresent() {
		return nil
	}
	if m.probeDNSWithRetry(m.dnsAddr(), 1500*time.Millisecond, 2, 300*time.Millisecond) != nil {
		logger.Warn("[Watchdog] SmartDNS (%s) 未响应，正在自动重启恢复...", m.dnsAddr())
		if err := m.Restart(); err != nil {
			return err
		}
	}
	m.triggerBackgroundFilterSync(m.snapshotConfig())
	return nil
}
func (m *Manager) Status() StatusInfo {
	lowMemWarn, diskWarn := m.HardwareGuardWarning()
	st := StatusInfo{
		Supported: m.goos == "linux", Installed: m.isBinaryPresent(), BinaryPath: m.binPath, ConfigFile: m.configFile,
		DNSAddr: m.dnsAddr(), LowMemoryWarning: lowMemWarn, DiskWarning: diskWarn, HardwareEligible: lowMemWarn == "" && diskWarn == "",
	}
	if st.Installed {
		var wg sync.WaitGroup
		var serviceActive bool
		for _, fn := range []func(){
			func() {
				if m.execVerifyFunc == nil {
					st.Version = CachedBinaryVersion(m.binPath)
					return
				}
				c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				ver, _ := m.execVerifyFunc(c, m.binPath)
				st.Version = ParseVersionOutput(ver)
			},
			func() {
				st.DNSHealthy = m.probeDNSWithRetry(st.DNSAddr, 800*time.Millisecond, 2, 150*time.Millisecond) == nil
			},
			func() { serviceActive = m.isServiceActive() },
		} {
			wg.Go(fn)
		}
		wg.Wait()
		st.Running = st.DNSHealthy || serviceActive
	}
	return st
}
func (m *Manager) EffectiveConfigPreview() (string, error) {
	var b strings.Builder
	if raw, err := os.ReadFile(m.configFile); err == nil {
		fmt.Fprintf(&b, "# === 主配置: %s ===\n%s", m.configFile, raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			b.WriteByte('\n')
		}
	} else if os.IsNotExist(err) {
		cfgSnap := m.snapshotConfig()
		preview, buildErr := m.buildConfig(cfgSnap, m.effectiveFilterCacheDir(cfgSnap), false)
		if buildErr != nil {
			return "", buildErr
		}
		fmt.Fprintf(&b, "# === 预览模式（尚未落盘）: %s ===\n%s", m.configFile, preview)
	} else {
		return "", fmt.Errorf("read smartdns config: %w", err)
	}
	for _, name := range []string{"whitelist.conf", "rewrites.conf", "audit_block.conf"} {
		appendRuleFileSummary(&b, m.rulesDir, name, 100)
	}
	filterDir := m.effectiveFilterCacheDir(m.snapshotConfig())
	if _, err := os.Stat(filepath.Join(filterDir, "adblock.conf")); err == nil {
		appendRuleFileSummary(&b, filterDir, "adblock.conf", 10)
	} else {
		appendRuleFileSummary(&b, m.rulesDir, "adblock.conf", 10)
	}
	return b.String(), nil
}
func appendRuleFileSummary(b *strings.Builder, rulesDir, name string, maxLines int) {
	raw, err := os.ReadFile(filepath.Join(rulesDir, name))
	if err != nil {
		return
	}
	fmt.Fprintf(b, "\n# === 托管规则: %s ===\n", name)
	totalRules, shown := 0, 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			totalRules++
			if shown < maxLines {
				b.WriteString(trimmed + "\n")
				shown++
			}
		}
	}
	if totalRules == 0 {
		b.WriteString("# (空)\n")
	} else if totalRules > shown {
		fmt.Fprintf(b, "# ... 其余 %d 条已折叠（共 %d 条）\n", totalRules-shown, totalRules)
	}
}
func SelectAssetName(goos, goarch string) (string, error) {
	if goos != "linux" {
		return "", fmt.Errorf("SmartDNS static binary is only supported on Linux/OpenWrt (current OS: %s)", goos)
	}
	if asset, ok := smartdnsAssets[goarch]; ok {
		return asset, nil
	}
	return "", fmt.Errorf("unsupported Linux architecture for SmartDNS: %s", goarch)
}
func ParseVersionOutput(raw string) string {
	for line := range strings.SplitSeq(raw, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}
func execSmartDNSVersion(ctx context.Context, binPath string) (string, error) {
	out, err := exec.CommandContext(ctx, binPath, "-v").CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return "", fmt.Errorf("%w (%s)", err, msg)
		}
		return "", err
	}
	ver := ParseVersionOutput(string(out))
	if ver == "" {
		return "", errors.New("smartdns -v returned empty output")
	}
	return ver, nil
}
func CachedBinaryVersion(binPath string) string {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		return ""
	}
	fp := fmt.Sprintf("%d|%d", info.ModTime().UnixNano(), info.Size())
	binVerCacheMu.RLock()
	if entry, ok := binVerCache[binPath]; ok && entry.fingerprint == fp && entry.version != "" {
		binVerCacheMu.RUnlock()
		return entry.version
	}
	binVerCacheMu.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ver, err := execSmartDNSVersion(ctx, binPath)
	if err != nil {
		return ""
	}
	binVerCacheMu.Lock()
	binVerCache[binPath] = versionCacheEntry{fingerprint: fp, version: ver}
	binVerCacheMu.Unlock()
	return ver
}
func (m *Manager) downloadAndInstallBinary(ctx context.Context) error {
	assetName, err := SelectAssetName(m.goos, m.goarch)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.binPath), 0755); err != nil {
		return fmt.Errorf("create smartdns binary dir %s: %w", filepath.Dir(m.binPath), err)
	}
	tmpPath := m.binPath + ".tmp"
	_ = os.Remove(tmpPath)
	defer os.Remove(tmpPath)
	if m.downloadFunc != nil {
		if err := m.downloadFunc(ctx, assetName, tmpPath); err != nil {
			return fmt.Errorf("下载 SmartDNS 失败: %w", err)
		}
	} else {
		cfg := m.snapshotConfig()
		logger.Info("正在获取 SmartDNS 最新稳定版发布信息 (%s)...", assetName)
		client := releasepkg.NewClient(cfg.MirrorURL)
		if m.httpClient != nil {
			client.HTTP = m.httpClient
		}
		if m.releaseAPIBase != "" {
			client.APIBase, client.DirectFirst = m.releaseAPIBase, true
		} else {
			client.DirectFirst = netx.CheckGoogleConnectivity()
		}
		info, fErr := client.FetchLatest(ctx, SmartDNSRepo)
		if fErr != nil {
			return fmt.Errorf("获取 SmartDNS 最新 Release 元数据失败: %w", fErr)
		}
		idx := slices.IndexFunc(info.Assets, func(a releasepkg.Asset) bool { return a.Name == assetName })
		if idx < 0 {
			return fmt.Errorf("SmartDNS %s 未提供当前架构静态二进制: %s", info.TagName, assetName)
		}
		stagedAsset := info.Assets[idx]
		origName := stagedAsset.Name
		stagedAsset.BrowserDownloadURL = cmp.Or(stagedAsset.BrowserDownloadURL, fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", SmartDNSRepo, info.TagName, origName))
		stagedAsset.Name = filepath.Base(tmpPath)
		logger.Info("正在流式下载 SmartDNS %s (%s -> %s)...", info.TagName, origName, tmpPath)
		res, dErr := client.Download(ctx, stagedAsset, filepath.Dir(tmpPath))
		if dErr != nil {
			return fmt.Errorf("流式下载 SmartDNS 失败: %w", dErr)
		}
		if res.SHA256Verified {
			logger.Success("SmartDNS sha256 官方摘要校验通过 (%s)", origName)
		}
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return fmt.Errorf("设置 SmartDNS 可执行权限失败: %w", err)
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var ver string
	if m.execVerifyFunc != nil {
		var rawVer string
		rawVer, err = m.execVerifyFunc(verifyCtx, tmpPath)
		ver = ParseVersionOutput(rawVer)
	} else {
		ver, err = execSmartDNSVersion(verifyCtx, tmpPath)
	}
	if err != nil {
		return fmt.Errorf("SmartDNS 二进制自检 (%s -v) 失败，已自动清理临时文件: %w", assetName, err)
	}
	if err := os.Rename(tmpPath, m.binPath); err != nil {
		return fmt.Errorf("原子替换 SmartDNS 二进制到 %s 失败: %w", m.binPath, err)
	}
	_ = os.Chmod(m.binPath, 0755)
	logger.Success("SmartDNS 核心 (%s) 已流式安装至 %s", ver, m.binPath)
	return nil
}
func sanitizeUnitValue(raw, fallback string) string {
	return cmp.Or(strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(raw)), fallback)
}
func BuildSystemdUnit(binPath, configFile, pidFile string) string {
	bin, conf, pid := sanitizeUnitValue(binPath, DefaultBinaryPath), sanitizeUnitValue(configFile, DefaultConfigFile), sanitizeUnitValue(pidFile, DefaultPIDFilePath)
	return fmt.Sprintf(`[Unit]
Description=SmartDNS local encrypted DNS engine (managed by singctl)
ConditionFileIsExecutable=%s
After=syslog.target network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -f -c %s -p %s
Restart=on-failure
RestartSec=3
MemoryMax=64M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, bin, bin, conf, pid)
}
func BuildOpenWrtInitScript(binPath, configFile, pidFile string) string {
	bin, conf, pid := sanitizeUnitValue(binPath, DefaultBinaryPath), sanitizeUnitValue(configFile, DefaultConfigFile), sanitizeUnitValue(pidFile, DefaultPIDFilePath)
	return fmt.Sprintf(`#!/bin/sh /etc/rc.common

START=89
STOP=15
USE_PROCD=1

PROG="%s"
CONF="%s"
PIDFILE="%s"

start_service() {
    [ -f "$CONF" ] && chmod 600 "$CONF" 2>/dev/null || true
    mkdir -p %s 2>/dev/null || true
    if [ -f "$CONF" ]; then
        for _cf in $(awk '/^conf-file[[:space:]]+\/tmp\/singctl-smartdns-filters\// {print $2}' "$CONF" 2>/dev/null); do
            [ -f "$_cf" ] || { : > "$_cf" && chmod 600 "$_cf" 2>/dev/null || true; }
        done
    fi
    TZ_VAL=""
    [ -s /etc/TZ ] && TZ_VAL="$(head -n 1 /etc/TZ 2>/dev/null | tr -d '\r\n')"
    procd_open_instance "singctl-smartdns"
    procd_set_param command "$PROG" -f -c "$CONF" -p "$PIDFILE"
    [ -n "$TZ_VAL" ] && procd_set_param env "TZ=$TZ_VAL"
    procd_set_param respawn 3600 5 5
    procd_set_param limits nofile="65536 65536"
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

reload_service() {
    stop
    start
}
`, bin, conf, pid, DefaultFilterCacheDir)
}
func (m *Manager) activeServiceMgr() servicemgr.Manager {
	if m.serviceMgr != nil {
		return m.serviceMgr
	}
	switch servicemgr.DetectHost().Kind {
	case servicemgr.InitProcd:
		return servicemgr.NewProcd(nil, m.procdDir)
	case servicemgr.InitSystemd:
		return servicemgr.NewSystemdWithDir(nil, m.systemdDir)
	default:
		return servicemgr.NewNoop()
	}
}
func (m *Manager) unitSpec() servicemgr.UnitSpec {
	spec := servicemgr.UnitSpec{Name: m.serviceName, SystemdBody: BuildSystemdUnit(m.binPath, m.configFile, m.pidFilePath), ProcdBody: BuildOpenWrtInitScript(m.binPath, m.configFile, m.pidFilePath)}
	if m.systemdDir != "" {
		spec.SystemdPath = filepath.Join(m.systemdDir, m.serviceName+".service")
	}
	if m.procdDir != "" {
		spec.ProcdPath = filepath.Join(m.procdDir, m.serviceName)
	}
	return spec
}
func (m *Manager) installAndStartService(ctx context.Context) error {
	if err := m.activeServiceMgr().InstallUnit(ctx, m.unitSpec()); err != nil {
		return fmt.Errorf("安装并启动托管服务 %s 失败: %w", m.serviceName, err)
	}
	return nil
}
func (m *Manager) isServiceActive() bool {
	return m.activeServiceMgr().IsActive(context.Background(), m.serviceName) || (m.serviceMgr == nil && proc.PgrepMatch("smartdns"))
}
func (m *Manager) Start() error {
	if !m.isBinaryPresent() {
		return fmt.Errorf("SmartDNS 尚未安装 (%s)，请先执行安装", m.binPath)
	}
	ctx, cfg := context.Background(), m.snapshotConfig()
	filterDir := m.effectiveFilterCacheDir(cfg)
	needsFilters, hasActiveFilters := !cfg.ProtectionPaused && len(cfg.EnabledFilters) > 0, len(ListActiveFilterFiles(filterDir)) > 0
	if _, statErr := os.Stat(m.configFile); os.IsNotExist(statErr) || (needsFilters && !hasActiveFilters) || m.configReferencesMissingFilterFile() {
		if os.IsNotExist(statErr) {
			if err := WriteManagedRules(m.rulesDir, RuleSetInput{Whitelist: cfg.Whitelist, Rewrites: cfg.Rewrites, AuditBlockedDomains: cfg.AuditBlockedDomains}); err != nil {
				return err
			}
		}
		if err := m.writeBootSafeConfigWithoutNetwork(cfg); err != nil {
			return err
		}
	}
	mgr := m.activeServiceMgr()
	if err := mgr.Start(ctx, m.serviceName); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("启动服务 %s 失败: %w", m.serviceName, err)
		}
		if installErr := m.installAndStartService(ctx); installErr != nil {
			return installErr
		}
	} else {
		_ = mgr.Enable(ctx, m.serviceName)
	}
	if needsFilters && !hasActiveFilters {
		m.triggerBackgroundFilterSync(cfg)
	}
	return nil
}
func (m *Manager) runServiceAction(label string, requireBin bool, fn func(servicemgr.Manager, context.Context, string) error) error {
	if requireBin && !m.isBinaryPresent() {
		return fmt.Errorf("SmartDNS 尚未安装 (%s)，无法%s", m.binPath, label)
	}
	if err := fn(m.activeServiceMgr(), context.Background(), m.serviceName); err != nil {
		return fmt.Errorf("%s服务 %s 失败: %w", label, m.serviceName, err)
	}
	return nil
}
func (m *Manager) Stop() error { return m.runServiceAction("停止", false, servicemgr.Manager.Stop) }
func (m *Manager) Restart() error {
	return m.runServiceAction("重启", true, servicemgr.Manager.Restart)
}
func (m *Manager) Reload() error {
	return m.runServiceAction("重载", true, servicemgr.Manager.ReloadOrRestart)
}
func (m *Manager) ClearCache() error {
	if !m.isBinaryPresent() {
		return fmt.Errorf("SmartDNS 尚未安装 (%s)，无法清理缓存", m.binPath)
	}
	if err := m.Restart(); err != nil {
		return err
	}
	return m.waitDNSReady(context.Background(), 5*time.Second)
}
func (m *Manager) probeDNS(addr string, timeout time.Duration) error {
	if m.probeDNSFunc != nil {
		return m.probeDNSFunc(addr, timeout)
	}
	return ProbeDNS(addr, timeout)
}
func (m *Manager) pollDNS(ctx context.Context, addr string, timeout, interval time.Duration, maxAttempts int, deadline time.Time) error {
	var lastErr error
	for i := 0; (maxAttempts <= 0 || i < maxAttempts) && (deadline.IsZero() || time.Now().Before(deadline)); i++ {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if lastErr = m.probeDNS(addr, timeout); lastErr == nil {
			return nil
		}
		if (maxAttempts > 0 && i+1 >= maxAttempts) || interval <= 0 {
			continue
		}
		if ctx == nil {
			time.Sleep(interval)
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	return lastErr
}
func (m *Manager) probeDNSWithRetry(addr string, timeout time.Duration, attempts int, retryDelay time.Duration) error {
	return m.pollDNS(nil, addr, timeout, retryDelay, max(1, attempts), time.Time{})
}
func (m *Manager) waitDNSReady(ctx context.Context, maxWait time.Duration) error {
	dnsAddr := m.dnsAddr()
	if err := m.pollDNS(ctx, dnsAddr, 800*time.Millisecond, 250*time.Millisecond, 0, time.Now().Add(maxWait)); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("等待 SmartDNS 端口 (%s) 就绪超时: %v", dnsAddr, err)
	}
	return nil
}
func ProbeDNS(addr string, timeout time.Duration) error {
	timeout = cmp.Or(max(0, timeout), 2*time.Second)
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var txid [2]byte
	_, _ = rand.Read(txid[:])
	query := []byte{txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01}
	if _, err := conn.Write(query); err != nil {
		return err
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return err
	}
	switch {
	case n < 12:
		return fmt.Errorf("short DNS response (%d bytes)", n)
	case resp[0] != txid[0] || resp[1] != txid[1]:
		return fmt.Errorf("mismatched DNS transaction ID")
	case resp[2]&0x80 == 0:
		return fmt.Errorf("response missing QR flag")
	default:
		return nil
	}
}
