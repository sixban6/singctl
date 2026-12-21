// 文件职责：负责 SingCtl 自升级版本检测、平台/Lite 资产筛选、归档升级及零 /tmp 流式直写自升级。
package updater

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/configs"
	"singctl/internal/common/fsx"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/semver"
	"singctl/internal/common/sysinfo"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/singbox/ruleset_snapshot"
	"strings"
)

const (
	SkipChecksumEnv                  = "SINGCTL_SKIP_CHECKSUM"
	minTmpAvailBytesForArchiveUpdate = uint64(64 * 1024 * 1024)
)

type Deps struct {
	APIBase, DLBase, Repo, GOOS, GOARCH, TempDir string
	HTTPClient                                   *http.Client
	IsLite                                       *bool
	ReadTotalRAMBytes                            func() uint64
	IsLowFlashHost                               func() bool
	IsServerHost                                 func(configPath string) bool
	StatTmpSpace                                 func(path string) (sysinfo.DiskSpace, error)
	ResolveExePath                               func() (string, error)
}
type Updater struct {
	mirrorURL, repoURL string
	deps               Deps
}

func New(mirrorURL, repoURL string) *Updater { return NewWithDeps(mirrorURL, repoURL, Deps{}) }
func NewWithDeps(mirrorURL, repoURL string, deps Deps) *Updater {
	return &Updater{mirrorURL: mirrorURL, repoURL: cmp.Or(repoURL, constant.GitHubRepoURL), deps: deps}
}
func (u *Updater) buildReleaseClient() *releasepkg.Client {
	c := releasepkg.NewClient(u.mirrorURL)
	c.APIBase, c.DLBase = cmp.Or(u.deps.APIBase, c.APIBase), cmp.Or(u.deps.DLBase, c.DLBase)
	if u.deps.HTTPClient != nil {
		c.HTTP = u.deps.HTTPClient
	}
	c.SkipSHA256 = os.Getenv(SkipChecksumEnv) == "1"
	return c
}
func (u *Updater) targetRepo() string {
	return cmp.Or(strings.TrimSpace(u.deps.Repo), constant.GitHubRepo)
}
func (u *Updater) isLowMemoryHost() bool {
	if u.deps.ReadTotalRAMBytes != nil {
		return sysinfo.IsLowMemoryRAM(u.deps.ReadTotalRAMBytes())
	}
	return sysinfo.IsLowMemoryHost()
}
func (u *Updater) isLowFlashHost() bool {
	if u.deps.IsLowFlashHost != nil {
		return u.deps.IsLowFlashHost()
	}
	return sysinfo.IsLowFlashHost()
}
func (u *Updater) isServerHost(configPath string) bool {
	if u.deps.IsServerHost != nil {
		return u.deps.IsServerHost(configPath)
	}
	if p := strings.TrimSpace(configPath); p != "" {
		if cfg, err := config.Load(p); err == nil && cfg.HasActiveServerConfig() {
			return true
		}
	}
	if u.deps.ResolveExePath == nil && runtime.GOOS == "linux" {
		for _, unitPath := range []string{constant.SubHubSystemdService, "/etc/systemd/system/singctl-ui.service"} {
			if statExists(unitPath) {
				return true
			}
		}
	}
	return false
}
func (u *Updater) resolveLiteTarget(goos, configPath string, isLiteBuild bool) (bool, string) {
	if isLiteBuild {
		return true, ""
	}
	if goos != "linux" || u.isServerHost(configPath) {
		return false, ""
	}
	switch lowFlash, lowMem := u.isLowFlashHost(), u.isLowMemoryHost(); {
	case lowFlash && lowMem:
		return true, "检测到小闪存且低内存宿主机，自动优先匹配 -lite 精简包以防撑爆 /overlay"
	case lowFlash:
		return true, "检测到小闪存宿主机（<=160MiB 总容量或 <=64MiB 可用空间），自动优先匹配 -lite 精简包以防撑爆 /overlay"
	case lowMem:
		return true, "检测到低内存宿主机，自动优先匹配 -lite 精简包以降低闪存与内存占用"
	default:
		return false, ""
	}
}
func (u *Updater) resolveCurrentExe() (string, error) {
	if u.deps.ResolveExePath != nil {
		return u.deps.ResolveExePath()
	}
	return ResolveExecutablePath()
}
func (u *Updater) CheckLatest(ctx context.Context, currentVersion string) (string, bool, error) {
	info, err := u.buildReleaseClient().FetchLatest(ctx, u.targetRepo())
	if err != nil {
		return "", false, err
	}
	latest, cur := semver.Normalize(info.TagName), semver.Normalize(currentVersion)
	return latest, cur != "" && cur != "dev" && semver.IsUpToDate(cur, latest), nil
}
func (u *Updater) UpdateSelf(configPath, currentVersion string) error {
	logger.Info("Checking for singctl updates...")
	ctx, client, repo := context.Background(), u.buildReleaseClient(), u.targetRepo()
	info, err := client.FetchLatest(ctx, repo)
	if err != nil {
		return fmt.Errorf("无法直连 GitHub API 获取版本信息（为保证供应链安全，元数据不走镜像）: %w", err)
	}
	cur, latest := semver.Normalize(currentVersion), semver.Normalize(info.TagName)
	if cur != "" && cur != "dev" {
		logger.Info("Latest singctl version: %s, current: %s", latest, cur)
		if semver.IsUpToDate(cur, latest) {
			logger.Success("✅ singctl 已是最新版本 (当前: %s)", cur)
			return nil
		}
		if cp, lp := strings.Split(cur, "."), strings.Split(latest, "."); len(cp) >= 2 && len(lp) >= 2 {
			if lm := lp[0] + "." + lp[1]; cp[0]+"."+cp[1] != lm {
				logger.Warn("🚀 检测到全新的 sing-box 大版本内核升级: %s -> %s (适配 sing-box %s.x)", cur, latest, lm)
			} else {
				logger.Info("⬆️ singctl 同轨升级: %s -> %s", cur, latest)
			}
		} else {
			logger.Info("⬆️ singctl 更新: %s -> %s", cur, latest)
		}
	}
	isLiteBuild := ruleset_snapshot.IsLite
	if u.deps.IsLite != nil {
		isLiteBuild = *u.deps.IsLite
	}
	goos, goarch := cmp.Or(u.deps.GOOS, runtime.GOOS), cmp.Or(u.deps.GOARCH, runtime.GOARCH)
	wantLite, liteReason := u.resolveLiteTarget(goos, configPath, isLiteBuild)
	if liteReason != "" {
		logger.Info("📦 %s", liteReason)
	}
	asset := SelectSingCtlAsset(info.Assets, goos, goarch, wantLite)
	if asset == nil {
		return fmt.Errorf("no suitable asset found for OS: %s, Arch: %s (lite=%v)", goos, goarch, wantLite)
	}
	if u.shouldUseZeroTmpStreaming(asset) {
		return u.updateSelfZeroTmpStream(ctx, client, repo, info, asset, goos, configPath)
	}
	return u.updateSelfArchive(ctx, client, repo, info, asset, configPath)
}
func (u *Updater) updateSelfArchive(ctx context.Context, client *releasepkg.Client, repo string, info *releasepkg.Info, asset *releasepkg.Asset, configPath string) error {
	tempDir, err := os.MkdirTemp(u.deps.TempDir, "singctl-update-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	res, err := client.Download(ctx, *asset, tempDir)
	if err != nil {
		return fmt.Errorf("download new version failed: %w", err)
	}
	if res.SHA256Verified {
		logger.Success("✅ sha256 校验通过，与 GitHub 官方 digest 一致 (%s)", asset.Name)
	} else if expected, _, cErr := u.resolveExpectedAssetSHA256(ctx, client, repo, info, asset); cErr != nil {
		return cErr
	} else if expected != "" {
		if err := releasepkg.VerifySHA256(res.Path, expected); err != nil {
			prefix := "安装包校验失败（可能被篡改或损坏），已中止"
			if res.ViaMirror {
				prefix = "镜像下载的安装包校验失败（可能被篡改或损坏），已中止"
			}
			return fmt.Errorf("%s: %w", prefix, err)
		}
		logger.Success("✅ sha256 校验通过 (%s)", asset.Name)
	}
	extractDir := filepath.Join(tempDir, "extracted")
	if err := releasepkg.Extract(res.Path, extractDir); err != nil {
		return fmt.Errorf("extract archive failed: %w", err)
	}
	newExe, err := fsx.FindExecutable(extractDir, "singctl")
	if err != nil {
		return fmt.Errorf("new executable not found in downloaded package: %w", err)
	}
	u.syncExtractedConfigs(ctx, extractDir, newExe, configPath)
	currentExe, err := u.resolveCurrentExe()
	if err != nil {
		return fmt.Errorf("get current executable: %w", err)
	}
	if err := fsx.SafeReplace(currentExe, newExe); err != nil {
		return err
	}
	logger.Success("SingCtl updated successfully")
	logger.Info("Binary replaced on disk: %s", currentExe)
	return nil
}
func (u *Updater) syncExtractedConfigs(ctx context.Context, extractDir, newExe, configPath string) {
	if configPath == "" {
		return
	}
	var configsSrc string
	_ = filepath.Walk(extractDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() && info.Name() == "configs" {
			configsSrc = path
			return filepath.SkipDir
		}
		return nil
	})
	if configsSrc == "" {
		return
	}
	configDir := filepath.Dir(configPath)
	logger.Info("Syncing default configurations to %s...", configDir)
	if err := fsx.CopyDir(configsSrc, configDir); err != nil {
		logger.Warn("Failed to sync configs directory: %v", err)
	}
	runConfigMigration(ctx, newExe, configPath, filepath.Join(configsSrc, "singctl.yaml"), nil)
}
func runConfigMigration(ctx context.Context, exePath, configPath, templatePath string, fallbackYAML []byte) {
	args := []string{"internal-migrate", "--config", configPath}
	if templatePath != "" {
		args = append(args, "--template", templatePath)
	}
	if out, err := exec.CommandContext(ctx, exePath, args...).CombinedOutput(); err == nil {
		logger.Success("Main configuration migrated successfully using new version.")
		return
	} else {
		logger.Warn("New binary migrate command returned %v (%s), falling back to in-process migration", err, strings.TrimSpace(string(out)))
	}
	if len(fallbackYAML) == 0 && templatePath != "" {
		var err error
		if fallbackYAML, err = os.ReadFile(templatePath); err != nil {
			logger.Warn("Failed to read downloaded template config %s: %v", templatePath, err)
			return
		}
	}
	if err := config.MigrateConfig(configPath, fallbackYAML); err != nil {
		logger.Warn("Failed to migrate config %s: %v", configPath, err)
	}
}
func ResolveExecutablePath() (string, error) {
	exe, err := os.Executable()
	var cleaned string
	if err == nil {
		cleaned = SanitizeExecutablePath(exe)
		if statExists(cleaned) {
			return cleaned, nil
		}
	}
	for _, fb := range []string{"/usr/bin/singctl", "/usr/local/bin/singctl"} {
		if statExists(fb) {
			return fb, nil
		}
	}
	if err == nil {
		return cleaned, nil
	}
	return "", err
}
func statExists(p string) bool { _, err := os.Stat(p); return err == nil }
func SanitizeExecutablePath(exe string) string {
	for p := strings.TrimSpace(exe); ; {
		next := strings.TrimSuffix(strings.TrimSuffix(p, " (deleted)"), ".backup")
		if next == p {
			return p
		}
		p = next
	}
}
func singctlArchiveRank(lowerName string) int {
	switch {
	case strings.HasSuffix(lowerName, ".tar.xz"), strings.HasSuffix(lowerName, ".txz"):
		return 3
	case strings.HasSuffix(lowerName, ".tar.gz"), strings.HasSuffix(lowerName, ".tgz"):
		return 2
	case strings.HasSuffix(lowerName, ".zip"):
		return 1
	default:
		return 0
	}
}
func SelectSingCtlAsset(assets []releasepkg.Asset, goos, goarch string, isLite bool) *releasepkg.Asset {
	goos, goarch = strings.ToLower(goos), strings.ToLower(goarch)
	var stdMatch, liteMatch *releasepkg.Asset
	var stdRank, liteRank int
	for i := range assets {
		name := strings.ToLower(assets[i].Name)
		rank := singctlArchiveRank(name)
		if rank == 0 || strings.Contains(name, "checksums") || !strings.Contains(name, "singctl") || !strings.Contains(name, goos) ||
			(goarch == "amd64" && !strings.Contains(name, "amd64") && !strings.Contains(name, "x86_64")) ||
			(goarch != "amd64" && !strings.Contains(name, goarch)) {
			continue
		}
		if strings.Contains(name, "-lite.") || strings.Contains(name, "-lite-") || strings.Contains(name, "_lite.") {
			if liteMatch == nil || rank > liteRank {
				liteMatch, liteRank = &assets[i], rank
			}
		} else if stdMatch == nil || rank > stdRank {
			stdMatch, stdRank = &assets[i], rank
		}
	}
	if isLite && liteMatch != nil {
		return liteMatch
	}
	return stdMatch
}

type byteCountReader struct {
	r io.Reader
	n int64
}

func (b *byteCountReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	return n, err
}
func (u *Updater) shouldUseZeroTmpStreaming(asset *releasepkg.Asset) bool {
	if asset == nil {
		return false
	}
	if lower := strings.ToLower(strings.TrimSpace(asset.Name)); !strings.HasSuffix(lower, ".tar.xz") && !strings.HasSuffix(lower, ".txz") && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		return false
	}
	if u.isLowMemoryHost() || u.isLowFlashHost() {
		return true
	}
	statFn := u.deps.StatTmpSpace
	if statFn == nil {
		statFn = sysinfo.Statfs
	}
	requiredTmp := minTmpAvailBytesForArchiveUpdate
	if asset.Size > 0 {
		requiredTmp = max(requiredTmp, uint64(asset.Size)*3)
	}
	ds, err := statFn(cmp.Or(u.deps.TempDir, os.TempDir()))
	return err == nil && ds.AvailBytes > 0 && ds.AvailBytes < requiredTmp
}
func (u *Updater) resolveExpectedAssetSHA256(ctx context.Context, client *releasepkg.Client, repo string, info *releasepkg.Info, asset *releasepkg.Asset) (string, bool, error) {
	if client.SkipSHA256 {
		logger.Warn("⚠️  %s=1 已设置，跳过 sha256 校验。镜像或网络被劫持时可能安装恶意程序，请自行承担风险！", SkipChecksumEnv)
		return "", false, nil
	}
	if algo, sum, ok := strings.Cut(strings.ToLower(strings.TrimSpace(asset.Digest)), ":"); ok && algo == "sha256" && len(sum) == sha256.Size*2 {
		return sum, true, nil
	}
	sums, err := client.FetchChecksums(ctx, repo, info.TagName, nil, info)
	if err != nil {
		return "", false, fmt.Errorf("无法直连 GitHub 获取 checksums.txt（校验必需，不走镜像）。请检查网络后重试；确要跳过请设置 %s=1: %w", SkipChecksumEnv, err)
	}
	sum, ok := sums[asset.Name]
	if !ok || sum == "" {
		return "", false, fmt.Errorf("checksums.txt 中没有资产 %s 的记录，拒绝安装", asset.Name)
	}
	return strings.ToLower(strings.TrimSpace(sum)), false, nil
}

func (u *Updater) updateSelfZeroTmpStream(ctx context.Context, client *releasepkg.Client, repo string, info *releasepkg.Info, asset *releasepkg.Asset, goos, configPath string) error {
	currentExe, err := u.resolveCurrentExe()
	if err != nil {
		return fmt.Errorf("get current executable: %w", err)
	}
	expectedSHA, fromDigest, err := u.resolveExpectedAssetSHA256(ctx, client, repo, info, asset)
	if err != nil {
		return err
	}
	targetDir := filepath.Dir(currentExe)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("prepare target binary directory %s: %w", targetDir, err)
	}
	stagedTmp, err := os.CreateTemp(targetDir, ".singctl-stream-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged temp file in %s: %w", targetDir, err)
	}
	stagedPath := stagedTmp.Name()
	_ = stagedTmp.Close()
	_ = os.Remove(stagedPath)
	defer func() { _ = os.Remove(stagedPath) }()
	binName := "singctl"
	if goos == "windows" {
		binName = "singctl.exe"
	}
	logger.Info("Low-memory / low-/tmp mode enabled: streaming %s directly to %s (0 MB /tmp archive usage)...", asset.Name, targetDir)
	directURL := cmp.Or(strings.TrimSpace(asset.BrowserDownloadURL), cmp.Or(strings.TrimSuffix(client.DLBase, "/"), "https://github.com")+"/"+asset.Name)
	type cand struct {
		url    string
		mirror bool
	}
	cands := []cand{{directURL, false}}
	if m := strings.TrimSuffix(strings.TrimSpace(client.Mirror), "/"); m != "" {
		if client.DirectFirst {
			cands = append(cands, cand{m + "/" + directURL, true})
		} else {
			cands = []cand{{m + "/" + directURL, true}, {directURL, false}}
		}
	}
	httpClient := cmp.Or(client.HTTP, http.DefaultClient)
	var lastErr error
	for _, c := range cands {
		if err := streamExtractAndVerifyOnce(ctx, httpClient, c.url, binName, stagedPath, asset.Size, expectedSHA); err != nil {
			_ = os.Remove(stagedPath)
			kind := "direct"
			if c.mirror {
				kind = "mirror"
			}
			lastErr = fmt.Errorf("%s stream %s failed: %w", kind, c.url, err)
			continue
		}
		if expectedSHA != "" {
			if fromDigest {
				logger.Success("✅ sha256 流式校验通过，与 GitHub 官方 digest 一致 (%s)", asset.Name)
			} else {
				logger.Success("✅ sha256 流式校验通过 (%s)", asset.Name)
			}
		}
		if goos == "windows" {
			if err := fsx.SafeReplace(currentExe, stagedPath); err != nil {
				return err
			}
		} else {
			if err := os.Chmod(stagedPath, 0755); err != nil {
				return fmt.Errorf("chmod staged binary %s: %w", stagedPath, err)
			}
			if err := os.Rename(stagedPath, currentExe); err != nil {
				return fmt.Errorf("atomic replace %s: %w", currentExe, err)
			}
		}
		_ = os.Remove(stagedPath)
		if configPath != "" && statExists(configPath) {
			runConfigMigration(ctx, currentExe, configPath, "", configs.DefaultConfigYAML)
		}
		logger.Success("SingCtl updated successfully (zero-/tmp streaming mode)")
		logger.Info("Binary replaced on disk: %s", currentExe)
		return nil
	}
	return fmt.Errorf("all zero-/tmp streaming download attempts failed: %w", lastErr)
}
func streamExtractAndVerifyOnce(ctx context.Context, httpClient *http.Client, downloadURL, binName, stagedPath string, expectedSize int64, expectedSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	counter := &byteCountReader{r: resp.Body}
	hasher := sha256.New()
	tee := io.TeeReader(counter, hasher)
	if err := releasepkg.ExtractBinaryStream(tee, binName, stagedPath, releasepkg.DefaultMaxBinaryBytes); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return fmt.Errorf("drain archive tail: %w", err)
	}
	if expectedSize > 0 && counter.n != expectedSize {
		return fmt.Errorf("archive size mismatch: got %d bytes, want %d", counter.n, expectedSize)
	}
	if expectedSHA != "" {
		if actualSHA := hex.EncodeToString(hasher.Sum(nil)); !strings.EqualFold(actualSHA, expectedSHA) {
			return fmt.Errorf("sha256 mismatch: got %s, want %s", actualSHA, expectedSHA)
		}
	}
	return nil
}
