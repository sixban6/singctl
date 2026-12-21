// 文件职责：定义 Tailscale 两阶段零失联升级状态机、流式下载解包暂存、版本预检与分离式 POSIX 原子替换脚本。
package tailscale

import (
	"archive/tar"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	"singctl/internal/common/proc"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/semver"
	"singctl/internal/common/sysinfo"
	"singctl/internal/constant"
	"singctl/internal/logger"
)

const (
	TailscaleSwapHandoffMarker, tailscaleReleaseRepo, tailscaleReleaseTag, legacyAutoFetchRepo       = "SINGCTL_TS_SWAP_HANDOFF", constant.GitHubRepo, "tailscale-latest", "sixban6/auto_fetch_tailscale"
	defaultUpgradeStateFile, defaultUpgradeLogFile, defaultUpgradeLockFile                           = "/tmp/singctl-ts-upgrade.state", "/tmp/singctl-ts-upgrade.log", "/tmp/singctl-ts-upgrade.lock"
	defaultUpgradeSystemd, StagedTailscaledName, StagedTailscaleName                                 = "tailscaled.service", ".tailscaled.new", ".tailscale.new"
	upgradeFlashSafetyMarginBytes, maxBinaryExtractBytes, maxLogTailBytes                      int64 = 4 << 20, 256 << 20, 8192
	UpgradePhaseIdle, UpgradePhaseStaging, UpgradePhaseSwapping, UpgradePhaseVerifying               = "idle", "staging", "swapping", "verifying"
	UpgradePhaseSucceeded, UpgradePhaseRolledBack, UpgradePhaseFailed                                = "succeeded", "rolled_back", "failed"
)

var releaseVersionRe = regexp.MustCompile(`tailscale_([\d\.]+)_`)

type UpgradePaths struct {
	InstallDir, StateFile, LogFile, LockFile, SocketPath, InitScript, SystemdUnit string
}

func (p UpgradePaths) withDefaults() UpgradePaths {
	return UpgradePaths{
		InstallDir: cmp.Or(strings.TrimSpace(p.InstallDir), installDir), StateFile: cmp.Or(strings.TrimSpace(p.StateFile), defaultUpgradeStateFile),
		LogFile: cmp.Or(strings.TrimSpace(p.LogFile), defaultUpgradeLogFile), LockFile: cmp.Or(strings.TrimSpace(p.LockFile), defaultUpgradeLockFile),
		SocketPath: cmp.Or(strings.TrimSpace(p.SocketPath), DefaultTailscaledSocket), InitScript: cmp.Or(strings.TrimSpace(p.InitScript), constant.TailscaleInitdScript),
		SystemdUnit: cmp.Or(strings.TrimSpace(p.SystemdUnit), defaultUpgradeSystemd),
	}
}

type UpgradeOptions struct {
	Force, DryRun, Wait              bool
	HealthTimeoutSec, GraceDelaySec  int
	Paths                            UpgradePaths
	ReleaseClient                    *releasepkg.Client
	ArchOverride, InitSystemOverride string
	LinuxCheck                       func() bool
	StatfsFn                         func(string) (uint64, error)
	MemInfoFn                        func() (uint64, uint64)
}
type UpgradeState struct {
	Phase                string `json:"phase"`
	FromVersion          string `json:"fromVersion,omitempty"`
	ToVersion            string `json:"toVersion,omitempty"`
	Arch                 string `json:"arch,omitempty"`
	Combined             bool   `json:"combined"`
	Force                bool   `json:"force"`
	StartedAt            string `json:"startedAt,omitempty"`
	UpdatedAt            string `json:"updatedAt,omitempty"`
	FinishedAt           string `json:"finishedAt,omitempty"`
	FlashFreeBeforeBytes uint64 `json:"flashFreeBeforeBytes,omitempty"`
	FlashFreeAfterBytes  uint64 `json:"flashFreeAfterBytes,omitempty"`
	Message              string `json:"message,omitempty"`
	Error                string `json:"error,omitempty"`
	RolledBack           bool   `json:"rolledBack"`
	LogTail              string `json:"logTail,omitempty"`
	SwapperPID           int    `json:"swapperPid,omitempty"`
}
type UpgradePreflight struct {
	Supported             bool          `json:"supported"`
	UnsupportedReason     string        `json:"unsupportedReason,omitempty"`
	Arch                  string        `json:"arch,omitempty"`
	IsOpenWrt             bool          `json:"isOpenWrt"`
	InitSystem            string        `json:"initSystem,omitempty"`
	CurrentVersion        string        `json:"currentVersion,omitempty"`
	LatestVersion         string        `json:"latestVersion,omitempty"`
	UpToDate              bool          `json:"upToDate"`
	AssetName             string        `json:"assetName,omitempty"`
	AssetSizeBytes        int64         `json:"assetSizeBytes,omitempty"`
	EstimatedInstallBytes int64         `json:"estimatedInstallBytes,omitempty"`
	RequiredFreeBytes     int64         `json:"requiredFreeBytes,omitempty"`
	CombinedMinimal       bool          `json:"combinedMinimal"`
	HasOfficialDigest     bool          `json:"hasOfficialDigest"`
	FlashFreeBytes        uint64        `json:"flashFreeBytes"`
	MemAvailableBytes     uint64        `json:"memAvailableBytes"`
	SwapFreeBytes         uint64        `json:"swapFreeBytes"`
	TailscaleRunning      bool          `json:"tailscaleRunning"`
	BackendState          string        `json:"backendState,omitempty"`
	CanProceed            bool          `json:"canProceed"`
	CanForceProceed       bool          `json:"canForceProceed"`
	BlockedReasons        []string      `json:"blockedReasons,omitempty"`
	Warnings              []string      `json:"warnings,omitempty"`
	ViaTailscale          bool          `json:"viaTailscale"`
	ActiveSwap            *UpgradeState `json:"activeSwap,omitempty"`
	selectedAsset         *releasepkg.Asset
	client                *releasepkg.Client
}

func (p *UpgradePreflight) SelectedAsset() *releasepkg.Asset {
	if p == nil {
		return nil
	}
	return p.selectedAsset
}
func ReadUpgradeState(paths UpgradePaths) (*UpgradeState, error) {
	paths = paths.withDefaults()
	raw, err := os.ReadFile(paths.StateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return &UpgradeState{Phase: UpgradePhaseIdle}, nil
		}
		return nil, fmt.Errorf("read upgrade state: %w", err)
	}
	var st UpgradeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode upgrade state: %w", err)
	}
	st.Phase = cmp.Or(st.Phase, UpgradePhaseIdle)
	if (st.Phase == UpgradePhaseSwapping || st.Phase == UpgradePhaseVerifying) && st.SwapperPID > 0 && !proc.IsAlive(st.SwapperPID) {
		st.Phase, st.Error = UpgradePhaseFailed, cmp.Or(st.Error, "后台切换进程已意外退出")
	}
	st.LogTail = readLogTail(paths.LogFile, maxLogTailBytes)
	return &st, nil
}
func WriteUpgradeState(paths UpgradePaths, st *UpgradeState) error {
	if st == nil {
		return fmt.Errorf("upgrade state is nil")
	}
	paths = paths.withDefaults()
	if err := os.MkdirAll(filepath.Dir(paths.StateFile), 0755); err != nil {
		return fmt.Errorf("mkdir state dir: %w", err)
	}
	copyState := *st
	copyState.LogTail, copyState.UpdatedAt = "", cmp.Or(copyState.UpdatedAt, time.Now().UTC().Format(time.RFC3339))
	data, err := json.Marshal(copyState)
	if err != nil {
		return fmt.Errorf("marshal upgrade state: %w", err)
	}
	if err := fsx.WriteAtomic0600(paths.StateFile, data); err != nil {
		return fmt.Errorf("write upgrade state: %w", err)
	}
	return nil
}
func readLogTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return ""
	}
	if info.Size() > maxBytes {
		if _, err := f.Seek(info.Size()-maxBytes, io.SeekStart); err != nil {
			return ""
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func isTarXzArchiveName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(lower, ".tar.xz") || strings.HasSuffix(lower, ".txz")
}
func SelectTailscaleAssetForArch(assetName, arch string) bool {
	name, arch := strings.ToLower(strings.TrimSpace(assetName)), strings.ToLower(strings.TrimSpace(arch))
	if arch == "" || !strings.Contains(name, "tailscale") ||
		(!strings.HasSuffix(name, ".tar.xz") && !strings.HasSuffix(name, ".txz") && !strings.HasSuffix(name, ".tgz") && !strings.HasSuffix(name, ".tar.gz")) {
		return false
	}
	return strings.Contains(name, "_"+arch+".") || strings.Contains(name, "_"+arch+"_") || strings.Contains(name, "-"+arch+".") || strings.Contains(name, "-"+arch+"-")
}
func (t *Tailscale) resolveArch(override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		return s, nil
	}
	if arch, err := t.GetSystemArchitecture(); err == nil && arch != "" {
		return arch, nil
	}
	if slices.Contains([]string{"amd64", "arm64", "arm", "386"}, runtime.GOARCH) {
		return runtime.GOARCH, nil
	}
	return "", fmt.Errorf("unsupported architecture: %s", runtime.GOARCH)
}
func (t *Tailscale) newReleaseClient(override *releasepkg.Client) *releasepkg.Client {
	if override != nil {
		return override
	}
	directOK, mirror := netx.CheckGoogleConnectivity(), ""
	if !directOK {
		mirror = t.DownloadURL
	}
	c := releasepkg.NewClient(mirror)
	c.DirectFirst, c.HTTP = directOK, &http.Client{Timeout: 120 * time.Second}
	return c
}
func resolveTailscaleReleaseAsset(ctx context.Context, client *releasepkg.Client, arch string) (*releasepkg.Info, *releasepkg.Asset, bool, error) {
	sourceRepo, unifiedChannel := tailscaleReleaseRepo, true
	info, err := client.FetchTag(ctx, tailscaleReleaseRepo, tailscaleReleaseTag)
	if err != nil && releasepkg.IsNotFound(err) {
		info, err = client.FetchLatest(ctx, legacyAutoFetchRepo)
		sourceRepo, unifiedChannel = legacyAutoFetchRepo, false
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("无法直连 GitHub API 获取发布元数据: %w", err)
	}
	var matched *releasepkg.Asset
	if arch != "" {
		for _, wantXZ := range []bool{true, false} {
			for i := range info.Assets {
				if SelectTailscaleAssetForArch(info.Assets[i].Name, arch) && isTarXzArchiveName(info.Assets[i].Name) == wantXZ {
					matched = &info.Assets[i]
					break
				}
			}
			if matched != nil {
				break
			}
		}
	}
	if matched == nil {
		return info, nil, unifiedChannel, fmt.Errorf("发布列表中未找到匹配架构 %q 的 Tailscale 压缩包", arch)
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(matched.Digest)), "sha256:") {
		if sums, err := client.FetchChecksums(ctx, sourceRepo, info.TagName, nil, info); err == nil && sums[matched.Name] != "" {
			matched.Digest = "sha256:" + sums[matched.Name]
		}
	}
	return info, matched, unifiedChannel, nil
}
func (t *Tailscale) PreflightUpgrade(ctx context.Context, opts UpgradeOptions) (*UpgradePreflight, error) {
	paths, isLinux := opts.Paths.withDefaults(), runtime.GOOS == "linux"
	if opts.LinuxCheck != nil {
		isLinux = opts.LinuxCheck()
	}
	if !isLinux {
		return &UpgradePreflight{Supported: false, UnsupportedReason: "仅支持 Linux / OpenWrt 系统，当前系统请使用 Tailscale 官方客户端", Arch: cmp.Or(opts.ArchOverride, runtime.GOARCH)}, nil
	}
	isOpenWrt := t.OpenWrtCheck != nil && t.OpenWrtCheck()
	initSys := detectInitSystem(paths, isOpenWrt, opts.InitSystemOverride)
	arch, archErr := t.resolveArch(opts.ArchOverride)
	clientVer, clientErr := t.getInstalledVersionOf(filepath.Join(paths.InstallDir, "tailscale"))
	daemonVer, daemonErr := t.getInstalledVersionOf(filepath.Join(paths.InstallDir, "tailscaled"))
	installedEqual, currentVer := clientErr == nil && daemonErr == nil && semver.Normalize(clientVer) != "" && semver.Normalize(clientVer) == semver.Normalize(daemonVer), cmp.Or(clientVer, daemonVer)
	var backendState string
	var tsRunning bool
	qCtx, qCancel := context.WithTimeout(ctx, 3*time.Second)
	if st, sErr := (&UnixLocalAPIClient{SocketPath: paths.SocketPath}).Status(qCtx); sErr == nil && st != nil && st.BackendState != "" {
		backendState, tsRunning = st.BackendState, st.BackendState == "Running"
	} else if _, sErr := os.Stat(filepath.Join(paths.InstallDir, "tailscale")); sErr == nil {
		if st, ok := queryStatusJSON(qCtx, filepath.Join(paths.InstallDir, "tailscale"), paths.SocketPath); ok {
			backendState, tsRunning = st.BackendState, st.BackendState == "Running"
		}
	}
	qCancel()
	statfsFn := opts.StatfsFn
	if statfsFn == nil {
		statfsFn = func(p string) (uint64, error) { ds, err := sysinfo.Statfs(p); return ds.AvailBytes, err }
	}
	flashFree, flashErr := statfsFn(paths.InstallDir)
	memInfoFn := opts.MemInfoFn
	if memInfoFn == nil {
		memInfoFn = func() (uint64, uint64) { mi, _ := sysinfo.ReadMemInfo(); return mi.AvailableBytes, mi.SwapFreeBytes }
	}
	memAvail, swapFree := memInfoFn()
	activeSwap, _ := ReadUpgradeState(paths)
	pre := &UpgradePreflight{Supported: true, Arch: arch, IsOpenWrt: isOpenWrt, InitSystem: initSys, CurrentVersion: currentVer, CombinedMinimal: arch == "arm64", FlashFreeBytes: flashFree, MemAvailableBytes: memAvail, SwapFreeBytes: swapFree, TailscaleRunning: tsRunning, BackendState: backendState, ActiveSwap: activeSwap, client: t.newReleaseClient(opts.ReleaseClient)}
	if archErr != nil {
		pre.BlockedReasons = append(pre.BlockedReasons, fmt.Sprintf("不支持的系统架构: %v", archErr))
	}
	if initSys == "unknown" {
		pre.BlockedReasons = append(pre.BlockedReasons, "未检测到 OpenWrt procd (/etc/init.d/tailscale) 或 systemd 服务管理器")
	}
	if rawPID, err := os.ReadFile(paths.LockFile); err == nil {
		if activePID, pErr := strconv.Atoi(strings.TrimSpace(string(rawPID))); pErr == nil && activePID > 0 && proc.IsAlive(activePID) {
			pre.BlockedReasons = append(pre.BlockedReasons, fmt.Sprintf("已有 Tailscale 升级切换任务在后台运行中 (PID %d)", activePID))
		}
	}
	if currentVer == "" {
		pre.Warnings = append(pre.Warnings, "当前未检测到已安装的 Tailscale 二进制，本次操作将尝试执行下载修复并启动")
	} else if !installedEqual {
		pre.Warnings = append(pre.Warnings, fmt.Sprintf("检测到 tailscale (%s) 与 tailscaled (%s) 版本不一致，建议执行更新对齐", cmp.Or(clientVer, "缺失"), cmp.Or(daemonVer, "缺失")))
	}
	metaCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	info, matched, unifiedChannel, err := resolveTailscaleReleaseAsset(metaCtx, pre.client, arch)
	if err != nil {
		pre.BlockedReasons = append(pre.BlockedReasons, err.Error())
		return pre, nil
	}
	isMinimal := unifiedChannel || arch == "arm64" || (matched.Size > 0 && matched.Size < 24<<20)
	pre.CombinedMinimal, pre.selectedAsset, pre.AssetName, pre.AssetSizeBytes = isMinimal, matched, matched.Name, matched.Size
	pre.HasOfficialDigest = strings.HasPrefix(strings.ToLower(strings.TrimSpace(matched.Digest)), "sha256:")
	pre.LatestVersion = strings.TrimPrefix(strings.TrimSpace(info.TagName), "v")
	if m := releaseVersionRe.FindStringSubmatch(matched.Name); len(m) > 1 {
		pre.LatestVersion = m[1]
	}
	est := max(matched.Size*5/2, 48<<20)
	if isMinimal {
		if isTarXzArchiveName(matched.Name) {
			est = max(matched.Size*9/2, 16<<20)
		} else {
			est = max(matched.Size*11/4, 16<<20)
		}
	}
	pre.EstimatedInstallBytes, pre.RequiredFreeBytes = est, est+upgradeFlashSafetyMarginBytes
	if flashErr != nil {
		pre.Warnings = append(pre.Warnings, fmt.Sprintf("无法读取 %s 所在分区剩余空间: %v", paths.InstallDir, flashErr))
	} else if int64(flashFree) < pre.RequiredFreeBytes {
		pre.BlockedReasons = append(pre.BlockedReasons, fmt.Sprintf("可用存储空间不足：剩余 %s，安全零失联切换（含回滚备份）需至少 %s", formatIECBytes(flashFree), formatIECBytes(uint64(pre.RequiredFreeBytes))))
	}
	if memAvail > 0 && memAvail < (24<<20) {
		pre.Warnings = append(pre.Warnings, fmt.Sprintf("当前可用内存偏低 (%s)，已启用 0 MB /tmp 流式直写模式", formatIECBytes(memAvail)))
	}
	if !pre.HasOfficialDigest {
		pre.Warnings = append(pre.Warnings, "上游发布元数据未提供 SHA256 digest，将仅校验文件大小与可执行性")
	}
	pre.UpToDate = installedEqual && semver.IsUpToDate(currentVer, pre.LatestVersion)
	pre.CanForceProceed = pre.Supported && len(pre.BlockedReasons) == 0 && pre.selectedAsset != nil
	pre.CanProceed = pre.CanForceProceed && !pre.UpToDate
	return pre, nil
}
func formatIECBytes(b uint64) string {
	const kib, mib, gib = 1024, 1024 * 1024, 1024 * 1024 * 1024
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.0f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
func detectInitSystem(paths UpgradePaths, isOpenWrt bool, override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	hasFile := func(p string) bool { _, err := os.Stat(p); return err == nil }
	if isOpenWrt && hasFile(paths.InitScript) {
		return "procd"
	}
	if _, err := exec.LookPath("systemctl"); err == nil && (hasFile("/run/systemd/system") || hasFile(constant.TailscaleSystemdService)) {
		return "systemd"
	}
	if hasFile(paths.InitScript) {
		return "procd"
	}
	return "unknown"
}
func writeFailedUpgradeState(paths UpgradePaths, pre *UpgradePreflight, combined, force bool, err error, msg string) {
	_ = WriteUpgradeState(paths, &UpgradeState{
		Phase: UpgradePhaseFailed, FromVersion: cmp.Or(pre.CurrentVersion, "unknown"), ToVersion: pre.LatestVersion,
		Arch: pre.Arch, Combined: combined, Force: force, FinishedAt: time.Now().UTC().Format(time.RFC3339), FlashFreeBeforeBytes: pre.FlashFreeBytes, Error: err.Error(), Message: msg,
	})
}
func (t *Tailscale) SafeUpdate(ctx context.Context, opts UpgradeOptions) error {
	paths, healthTimeout := opts.Paths.withDefaults(), min(max(cmp.Or(opts.HealthTimeoutSec, 25), 5), 60)
	graceDelay := min(max(opts.GraceDelaySec, 0), 5)
	if opts.GraceDelaySec == 0 {
		graceDelay = 2
	}
	logger.Info("正在执行 Tailscale 升级前体检...")
	pre, err := t.PreflightUpgrade(ctx, opts)
	if err != nil {
		return err
	}
	if !pre.Supported {
		return fmt.Errorf("%s", pre.UnsupportedReason)
	}
	mode := "标准双二进制"
	if pre.CombinedMinimal {
		mode = "精简合体版 (symlink)"
	}
	logger.Info("  架构: %s | 服务管理: %s | 包模式: %s", pre.Arch, pre.InitSystem, mode)
	logger.Info("  版本: %s -> %s | 状态: %s | Flash 剩余: %s (需 %s)", cmp.Or(pre.CurrentVersion, "未安装"), pre.LatestVersion, cmp.Or(pre.BackendState, "未运行"), formatIECBytes(pre.FlashFreeBytes), formatIECBytes(uint64(max(0, pre.RequiredFreeBytes))))
	for _, w := range pre.Warnings {
		logger.Warn("  ⚠️ %s", w)
	}
	for _, b := range pre.BlockedReasons {
		logger.Error("  ❌ %s", b)
	}
	if len(pre.BlockedReasons) > 0 {
		msg := "升级安全门禁已拦截: "
		if opts.DryRun {
			msg = "升级体检未通过: "
		}
		return fmt.Errorf("%s%s", msg, strings.Join(pre.BlockedReasons, "；"))
	}
	if opts.DryRun {
		logger.Success("✅ 升级前体检通过（--dry-run 模式未对系统做任何修改）")
		return nil
	}
	if pre.UpToDate && !opts.Force {
		logger.Success("✅ Tailscale 已是最新版本 (当前: %s)", pre.CurrentVersion)
		return nil
	}
	_ = WriteUpgradeState(paths, &UpgradeState{
		Phase: UpgradePhaseStaging, FromVersion: cmp.Or(pre.CurrentVersion, "unknown"), ToVersion: pre.LatestVersion,
		Arch: pre.Arch, Combined: pre.CombinedMinimal, Force: opts.Force, StartedAt: time.Now().UTC().Format(time.RFC3339),
		FlashFreeBeforeBytes: pre.FlashFreeBytes, Message: fmt.Sprintf("正在流式下载并直写 Flash (%s, 0 MB /tmp)...", pre.AssetName),
	})
	combined, shaOK, viaMirror, err := StreamStageTailscaleArchive(ctx, pre.client, *pre.selectedAsset, paths.InstallDir)
	if err != nil {
		writeFailedUpgradeState(paths, pre, false, opts.Force, err, "在线流式下载或完整性校验失败，当前服务完全未受影响")
		return err
	}
	if shaOK {
		logger.Success("✅ SHA256 流式强校验通过 (%s)", pre.AssetName)
	} else if viaMirror {
		logger.Warn("⚠️ 经镜像流式下载完成；官方元数据未提供 digest，已按文件大小校验 (%d 字节)", pre.AssetSizeBytes)
	}
	stagedVer, err := VerifyStagedBinaries(ctx, paths.InstallDir, combined)
	if err != nil {
		writeFailedUpgradeState(paths, pre, combined, opts.Force, err, "新版二进制兼容预检失败，已清理暂存文件，当前服务保持原状")
		return err
	}
	logger.Success("✅ 新版二进制预检通过 (version=%s, combined=%v)", stagedVer, combined)
	pid, err := launchDetachedSwapper(paths, pre, combined, opts.Force, graceDelay, healthTimeout, pre.LatestVersion)
	if err != nil {
		removeStagedFiles(paths.InstallDir)
		return err
	}
	logger.Info("%s pid=%d log=%s", TailscaleSwapHandoffMarker, pid, paths.LogFile)
	if !opts.Wait {
		return nil
	}
	return waitForSwapCompletion(ctx, paths, time.Duration(graceDelay+healthTimeout+25)*time.Second)
}
func waitForSwapCompletion(ctx context.Context, paths UpgradePaths, maxWait time.Duration) error {
	deadline, lastPhase, ticker := time.Now().Add(maxWait), "", time.NewTicker(time.Second)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		if st, err := ReadUpgradeState(paths); err == nil && st != nil {
			if st.Phase != lastPhase && st.Message != "" {
				logger.Info("  [%s] %s", st.Phase, st.Message)
				lastPhase = st.Phase
			}
			switch st.Phase {
			case UpgradePhaseSucceeded:
				logger.Success("✅ %s", cmp.Or(st.Message, "Tailscale 升级成功"))
				return nil
			case UpgradePhaseRolledBack:
				return fmt.Errorf("Tailscale 新版验证失败并已自动回滚 (%s): %s", cmp.Or(st.Error, "health check failed"), st.Message)
			case UpgradePhaseFailed:
				return fmt.Errorf("Tailscale 后台切换异常: %s", cmp.Or(st.Error, st.Message))
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return fmt.Errorf("等待 Tailscale 后台切换超时（请查看日志 %s）", paths.LogFile)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
func StreamStageTailscaleArchive(ctx context.Context, client *releasepkg.Client, asset releasepkg.Asset, installDir string) (combinedSymlink, shaVerified, viaMirror bool, err error) {
	client = cmp.Or(client, releasepkg.NewClient(""))
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return false, false, false, fmt.Errorf("create install dir: %w", err)
	}
	directURL := strings.TrimSpace(asset.BrowserDownloadURL)
	if directURL == "" {
		return false, false, false, fmt.Errorf("empty download URL for asset %s", asset.Name)
	}
	type candidate struct {
		url    string
		mirror bool
	}
	order := []candidate{{directURL, false}}
	if mirror := strings.TrimSpace(client.Mirror); mirror != "" {
		mCand := candidate{strings.TrimSuffix(mirror, "/") + "/" + directURL, true}
		order = []candidate{mCand, {directURL, false}}
		if client.DirectFirst {
			order = []candidate{{directURL, false}, mCand}
		}
	}
	expectedSHA := ""
	if d := strings.ToLower(strings.TrimSpace(asset.Digest)); !client.SkipSHA256 && strings.HasPrefix(d, "sha256:") {
		expectedSHA = strings.TrimSpace(strings.TrimPrefix(d, "sha256:"))
	}
	httpClient := cmp.Or(client.HTTP, &http.Client{Timeout: 120 * time.Second})
	var lastErr error
	for _, cand := range order {
		for range 2 {
			if combined, verified, attemptErr := streamStageOnce(ctx, httpClient, cand.url, asset.Name, asset.Size, expectedSHA, installDir); attemptErr == nil {
				return combined, verified, cand.mirror, nil
			} else {
				lastErr = fmt.Errorf("download from %s: %w", cand.url, attemptErr)
				removeStagedFiles(installDir)
			}
		}
	}
	return false, false, false, fmt.Errorf("all streaming download attempts failed: %w", lastErr)
}
func streamStageOnce(ctx context.Context, httpClient *http.Client, url, assetName string, expectedSize int64, expectedSHA, installDir string) (combinedSymlink, shaVerified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, false, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return false, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, false, fmt.Errorf("status: %s", resp.Status)
	}
	cr, hasher := &countingReader{r: resp.Body}, sha256.New()
	tee := io.TeeReader(cr, hasher)
	var wroteTSD, wroteTS bool
	if err = releasepkg.WalkTarGzStream(tee, func(hdr *tar.Header, tr io.Reader) error {
		cleanName := filepath.ToSlash(filepath.Clean(hdr.Name))
		base := filepath.Base(cleanName)
		if strings.Contains(strings.ToLower(cleanName), "systemd") || (base != "tailscaled" && base != "tailscale") {
			return nil
		}
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			dstPath, dstName, flag := filepath.Join(installDir, StagedTailscaledName), StagedTailscaledName, &wroteTSD
			if base == "tailscale" {
				dstPath, dstName, flag = filepath.Join(installDir, StagedTailscaleName), StagedTailscaleName, &wroteTS
			}
			f, fErr := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if fErr != nil {
				return fmt.Errorf("write %s: %w", dstName, fErr)
			}
			written, copyErr := io.Copy(f, io.LimitReader(tr, maxBinaryExtractBytes))
			if copyErr == nil && hdr.Size >= 0 && written != hdr.Size {
				copyErr = fmt.Errorf("short tar extract: wrote %d of %d bytes", written, hdr.Size)
			}
			if wErr := errors.Join(copyErr, f.Sync(), f.Close()); wErr != nil {
				_ = os.Remove(dstPath)
				return fmt.Errorf("write %s: %w", dstName, wErr)
			}
			if cErr := os.Chmod(dstPath, 0755); cErr != nil {
				return fmt.Errorf("write %s: %w", dstName, cErr)
			}
			*flag = true
		} else if (hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink) && base == "tailscale" && filepath.Base(strings.TrimPrefix(filepath.ToSlash(filepath.Clean(hdr.Linkname)), "./")) == "tailscaled" {
			combinedSymlink = true
		}
		return nil
	}); err != nil {
		return false, false, err
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return false, false, fmt.Errorf("drain archive trailer: %w", err)
	}
	if expectedSize > 0 && cr.n != expectedSize {
		return false, false, fmt.Errorf("size mismatch for %s: got %d bytes, expected %d", assetName, cr.n, expectedSize)
	}
	if expectedSHA != "" {
		if gotHex := hex.EncodeToString(hasher.Sum(nil)); !strings.EqualFold(gotHex, expectedSHA) {
			return false, false, fmt.Errorf("sha256 mismatch for %s: got %s, expected %s", assetName, gotHex, expectedSHA)
		}
		shaVerified = true
	}
	if !wroteTSD {
		return false, false, fmt.Errorf("archive missing tailscaled executable")
	}
	if combinedSymlink {
		if wroteTS {
			_ = os.Remove(filepath.Join(installDir, StagedTailscaleName))
		}
		return true, shaVerified, nil
	}
	if !wroteTS {
		return false, false, fmt.Errorf("archive missing tailscale CLI executable")
	}
	return false, shaVerified, nil
}
func removeStagedFiles(installDir string) {
	_ = os.Remove(filepath.Join(installDir, StagedTailscaledName))
	_ = os.Remove(filepath.Join(installDir, StagedTailscaleName))
}
func VerifyStagedBinaries(ctx context.Context, installDir string, combinedSymlink bool) (string, error) {
	check := func(binName, arg, execErrFmt, parseErrFmt string) (string, error) {
		p := filepath.Join(installDir, binName)
		ver, rawOut, err := runVersionCheck(ctx, p, arg, 5*time.Second)
		if err != nil {
			removeStagedFiles(installDir)
			if strings.Contains(err.Error(), "unexpected tailscale version output") {
				return "", fmt.Errorf(parseErrFmt, err)
			}
			return "", fmt.Errorf(execErrFmt, p, err, rawOut)
		}
		return ver, nil
	}
	ver, err := check(StagedTailscaledName, "--version", "新版本二进制兼容预检失败 (%s --version): %w (%s)", "新版本输出解析失败: %w")
	if err != nil || combinedSymlink {
		return ver, err
	}
	if _, err := check(StagedTailscaleName, "version", "新版 CLI 兼容预检失败 (%s version): %w (%s)", "新版 CLI 输出解析失败: %w"); err != nil {
		return "", err
	}
	return ver, nil
}
func launchDetachedSwapper(paths UpgradePaths, pre *UpgradePreflight, combined, force bool, graceDelaySec, healthTimeoutSec int, toVersion string) (int, error) {
	paths = paths.withDefaults()
	if err := os.MkdirAll(filepath.Dir(paths.LogFile), 0755); err != nil {
		return 0, fmt.Errorf("mkdir log dir: %w", err)
	}
	logF, err := os.OpenFile(paths.LogFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return 0, fmt.Errorf("open upgrade log file: %w", err)
	}
	defer logF.Close()
	startedAt, fromVer := time.Now().UTC().Format(time.RFC3339), cmp.Or(pre.CurrentVersion, "unknown")
	if err := WriteUpgradeState(paths, &UpgradeState{
		Phase: UpgradePhaseSwapping, FromVersion: fromVer, ToVersion: toVersion, Arch: pre.Arch,
		Combined: combined, Force: force, StartedAt: startedAt, UpdatedAt: startedAt, FlashFreeBeforeBytes: pre.FlashFreeBytes,
		Message: fmt.Sprintf("已脱离父进程接管，正在原子切换 Tailscale (%s -> %s)...", fromVer, toVersion),
	}); err != nil {
		return 0, err
	}
	b01 := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	cmd := exec.Command("/bin/sh",
		"-c", posixDetachedSwapperScript, "--",
		paths.InstallDir, pre.InitSystem, paths.InitScript, paths.SystemdUnit,
		paths.SocketPath, paths.StateFile, paths.LockFile, b01(combined),
		fromVer, toVersion, pre.Arch, b01(force), b01(pre.TailscaleRunning),
		strconv.Itoa(graceDelaySec), strconv.Itoa(healthTimeoutSec), startedAt, strconv.FormatUint(pre.FlashFreeBytes, 10),
	)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, logF, logF
	proc.SetDetachedAttr(cmd)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start detached swapper: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

const posixDetachedSwapperScript = `umask 077
INSTALL_DIR=$1; INIT_SYSTEM=$2; INIT_SCRIPT=$3; SYSTEMD_UNIT=$4
SOCKET_PATH=$5; STATE_FILE=$6; LOCK_FILE=$7; COMBINED=$8
FROM_VER=$9; shift 9
TO_VER=$1; ARCH=$2; FORCE=$3; WAS_RUNNING=$4
GRACE_SEC=$5; HEALTH_TIMEOUT=$6; STARTED_AT=$7; FREE_BEFORE=$8
if [ -f "$LOCK_FILE" ]; then
  _old=$(cat "$LOCK_FILE" 2>/dev/null || true)
  [ -n "$_old" ] && kill -0 "$_old" 2>/dev/null && { echo "[ABORT] Another tailscale swapper is active (PID $_old)"; exit 1; }
fi
printf '%s\n' "$$" > "$LOCK_FILE"
trap 'rm -f "$LOCK_FILE"' EXIT
json_esc() { printf '%s' "$1" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g'; }
get_free_bytes() {
  _kb=$(df -Pk "$INSTALL_DIR" 2>/dev/null | awk 'NR==2{print $4}')
  case "$_kb" in ''|*[!0-9]*) printf '0' ;; *) awk -v kb="$_kb" 'BEGIN { printf "%.0f", kb * 1024 }' ;; esac
}
write_state() {
  _now=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '%s' "$STARTED_AT")
  _comb_json=false; [ "$COMBINED" = "1" ] && _comb_json=true
  _force_json=false; [ "$FORCE" = "1" ] && _force_json=true
  cat > "${STATE_FILE}.tmp.$$" <<EOF
{"phase":"$1","fromVersion":"$(json_esc "$FROM_VER")","toVersion":"$(json_esc "$TO_VER")","arch":"$(json_esc "$ARCH")","combined":$_comb_json,"force":$_force_json,"startedAt":"$(json_esc "$STARTED_AT")","updatedAt":"$_now","finishedAt":"$5","flashFreeBeforeBytes":$FREE_BEFORE,"flashFreeAfterBytes":$6,"message":"$(json_esc "$2")","error":"$(json_esc "$3")","rolledBack":$4,"swapperPid":$$}
EOF
  chmod 600 "${STATE_FILE}.tmp.$$" 2>/dev/null || true
  mv -f "${STATE_FILE}.tmp.$$" "$STATE_FILE"
}
is_tailscaled_running() {
  if command -v pidof >/dev/null 2>&1; then pidof tailscaled >/dev/null 2>&1; return $?; fi
  if command -v pgrep >/dev/null 2>&1; then pgrep -f "$INSTALL_DIR/tailscaled" >/dev/null 2>&1; return $?; fi
  if command -v ps >/dev/null 2>&1; then ps 2>/dev/null | grep -q '[t]ailscaled'; return $?; fi
  return 0
}
stop_tailscaled() {
  if [ "$INIT_SYSTEM" = "procd" ]; then "$INIT_SCRIPT" stop >/dev/null 2>&1 || true; else systemctl stop "$SYSTEMD_UNIT" >/dev/null 2>&1 || true; fi
  _w=0
  while [ "$_w" -lt 5 ]; do
    if ! is_tailscaled_running; then rm -f "$SOCKET_PATH"; return 0; fi
    sleep 1; _w=$((_w + 1))
  done
  command -v killall >/dev/null 2>&1 && killall -9 tailscaled >/dev/null 2>&1 || true
  sleep 1; rm -f "$SOCKET_PATH"; return 0
}
start_tailscaled() {
  if [ "$INIT_SYSTEM" = "procd" ]; then "$INIT_SCRIPT" start; else systemctl start "$SYSTEMD_UNIT"; fi
}
check_socket_healthy() {
  [ -S "$SOCKET_PATH" ] || return 1
  _st=$("$INSTALL_DIR/tailscale" --socket="$SOCKET_PATH" status --json 2>/dev/null || true)
  if [ "$WAS_RUNNING" = "1" ]; then printf '%s' "$_st" | grep -q '"BackendState"[[:space:]]*:[[:space:]]*"Running"'; else printf '%s' "$_st" | grep -q '"BackendState"'; fi
}
do_rollback() {
  _reason=$1
  echo "[ROLLBACK] Triggering automatic rollback: $_reason"
  if [ "$INIT_SYSTEM" = "procd" ] && command -v logread >/dev/null 2>&1; then logread -e tailscale 2>/dev/null | tail -n 15 || true
  elif command -v journalctl >/dev/null 2>&1; then journalctl -u "$SYSTEMD_UNIT" -n 15 --no-pager 2>/dev/null || true; fi
  stop_tailscaled || true
  rm -f "$INSTALL_DIR/.tailscaled.new" "$INSTALL_DIR/.tailscale.new" "$INSTALL_DIR/.tailscale.lnk"
  for _b in tailscaled tailscale; do
    if [ -L "$INSTALL_DIR/.$_b.bak" ] || [ -e "$INSTALL_DIR/.$_b.bak" ]; then mv -f "$INSTALL_DIR/.$_b.bak" "$INSTALL_DIR/$_b" || true; fi
  done
  start_tailscaled || true
  _rk=0; _recovered=0
  while [ "$_rk" -lt 15 ]; do
    if check_socket_healthy; then _recovered=1; break; fi
    sleep 1; _rk=$((_rk + 1))
  done
  _free_after=$(get_free_bytes)
  _fin=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '%s' "$STARTED_AT")
  if [ "$_recovered" = "1" ]; then
    write_state "rolled_back" "新版启动或连通性校验失败，已自动回滚至旧版本 v$FROM_VER 并恢复在线" "$_reason" "true" "$_fin" "$_free_after"
  else
    write_state "rolled_back" "已自动还原旧版本 v$FROM_VER，服务仍在恢复中" "$_reason" "true" "$_fin" "$_free_after"
  fi
  echo "[ROLLBACK] Finished (recovered=$_recovered)"; exit 1
}
echo "[INFO] Detached swapper started (PID $$): $FROM_VER -> $TO_VER (init=$INIT_SYSTEM combined=$COMBINED force=$FORCE)"
if [ "$GRACE_SEC" -gt 0 ] 2>/dev/null; then
  echo "[INFO] Waiting ${GRACE_SEC}s grace window so caller responses flush cleanly..."; sleep "$GRACE_SEC"
fi
write_state "swapping" "正在停止旧版服务并执行同分区原子替换..." "" "false" "" "0"
stop_tailscaled
echo "[INFO] Backing up old binaries and swapping new binaries atomically..."
rm -f "$INSTALL_DIR/.tailscaled.bak" "$INSTALL_DIR/.tailscale.bak" "$INSTALL_DIR/.tailscale.lnk"
for _b in tailscaled tailscale; do
  if [ -L "$INSTALL_DIR/$_b" ] || [ -e "$INSTALL_DIR/$_b" ]; then mv -f "$INSTALL_DIR/$_b" "$INSTALL_DIR/.$_b.bak" || do_rollback "failed to backup old $_b"; fi
done
mv -f "$INSTALL_DIR/.tailscaled.new" "$INSTALL_DIR/tailscaled" || do_rollback "failed to move .tailscaled.new into place"
chmod 755 "$INSTALL_DIR/tailscaled" 2>/dev/null || true
if [ "$COMBINED" = "1" ]; then
  ln -sf tailscaled "$INSTALL_DIR/.tailscale.lnk" || do_rollback "failed to create tailscale symlink"
  mv -f "$INSTALL_DIR/.tailscale.lnk" "$INSTALL_DIR/tailscale" || do_rollback "failed to install tailscale symlink"
else
  mv -f "$INSTALL_DIR/.tailscale.new" "$INSTALL_DIR/tailscale" || do_rollback "failed to move .tailscale.new into place"
  chmod 755 "$INSTALL_DIR/tailscale" 2>/dev/null || true
fi
echo "[INFO] Starting new tailscaled via $INIT_SYSTEM..."
start_tailscaled || do_rollback "service start command failed"
write_state "verifying" "新版已启动，正在执行 ${HEALTH_TIMEOUT}s 健康门禁校验..." "" "false" "" "0"
_i=0; _ok=0; _idle_ok=0
while [ "$_i" -lt "$HEALTH_TIMEOUT" ]; do
  if check_socket_healthy; then
    if [ "$WAS_RUNNING" = "1" ]; then _ok=1; break; else _idle_ok=$((_idle_ok + 1)); [ "$_idle_ok" -ge 2 ] && { _ok=1; break; }; fi
  elif [ "$_i" -ge 4 ] && [ ! -S "$SOCKET_PATH" ] && ! is_tailscaled_running; then
    do_rollback "new tailscaled process exited unexpectedly during startup"
  fi
  sleep 1; _i=$((_i + 1))
done
[ "$_ok" = "1" ] || do_rollback "health gate timed out after ${HEALTH_TIMEOUT}s without healthy BackendState"
_actual_ver=$("$INSTALL_DIR/tailscale" version 2>/dev/null | head -n 1 || printf '%s' "$TO_VER")
echo "[SUCCESS] Health gate passed (version=$_actual_ver); removing backup binaries..."
rm -f "$INSTALL_DIR/.tailscaled.bak" "$INSTALL_DIR/.tailscale.bak" "$INSTALL_DIR/.tailscaled.new" "$INSTALL_DIR/.tailscaled.new" "$INSTALL_DIR/.tailscale.lnk"
_free_after=$(get_free_bytes)
_fin=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '%s' "$STARTED_AT")
if [ "$FORCE" = "1" ] && [ "$FROM_VER" = "$_actual_ver" ]; then _done_msg="已完成 Tailscale v$_actual_ver 零失联强制重刷并恢复健康"
else _done_msg="已零失联安全升级 Tailscale: $FROM_VER -> $_actual_ver"; fi
write_state "succeeded" "$_done_msg" "" "false" "$_fin" "$_free_after"
echo "[SUCCESS] $_done_msg (flash_free=${_free_after}B)"; exit 0
`
