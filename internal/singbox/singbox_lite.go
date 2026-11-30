// 文件职责：实现小内存/小闪存网关 sing-box-lite 自动通道判定、版本资产匹配与零 /tmp 流式 SHA256 直写安装。
package singbox

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/netx"
	releasepkg "singctl/internal/common/release"
	"singctl/internal/common/sysinfo"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/singbox/ruleset_snapshot"
	"strings"
)

const (
	SingBoxLiteEnv                           = "SINGCTL_SINGBOX_LITE"
	SingBoxLiteDiskThresholdBytes     uint64 = 120 * 1024 * 1024
	UpstreamSingBoxRepo                      = "SagerNet/sing-box"
	minTmpAvailBytesForSingBoxArchive uint64 = 96 * 1024 * 1024
)

var liteVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$`)

type InstallDeps struct {
	GOOS, GOARCH        string
	IsLiteBinary        *bool
	ReadTotalRAMBytes   func() uint64
	StatDiskSpace       func(path string) (sysinfo.DiskSpace, error)
	Getenv              func(key string) string
	TargetPath, TempDir string
	CurrentVersionFn    func() (string, error)
	APIBase, DLBase     string
	HTTPClient          *http.Client
	DirectFirst         *bool
	LiteRepo            string
}

func ShouldUseSingBoxLite(goos, goarch string, isLiteBinary, lowMemory bool, availDiskBytes uint64, envOverride string) bool {
	osNorm, archNorm := strings.ToLower(strings.TrimSpace(goos)), strings.ToLower(strings.TrimSpace(goarch))
	if osNorm != "linux" || (archNorm != "amd64" && archNorm != "arm64") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(envOverride)) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return isLiteBinary || lowMemory || (availDiskBytes > 0 && availDiskBytes < SingBoxLiteDiskThresholdBytes)
}
func SelectSingBoxLiteAsset(assets []releasepkg.Asset, goarch string) *releasepkg.Asset {
	archNorm := strings.ToLower(strings.TrimSpace(goarch))
	if archNorm != "amd64" && archNorm != "arm64" {
		return nil
	}
	for _, suffix := range []string{"-linux-" + archNorm + "-lite.tar.xz", "-linux-" + archNorm + "-lite.tar.gz"} {
		for i := range assets {
			if lower := strings.ToLower(strings.TrimSpace(assets[i].Name)); strings.HasPrefix(lower, "sing-box-") && strings.HasSuffix(lower, suffix) {
				if _, err := ParseSingBoxLiteAssetVersion(assets[i].Name); err == nil {
					return &assets[i]
				}
			}
		}
	}
	return nil
}
func ParseSingBoxLiteAssetVersion(assetName string) (string, error) {
	trimmed := strings.TrimSpace(assetName)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "sing-box-") {
		return "", fmt.Errorf("invalid sing-box-lite asset prefix: %q", assetName)
	}
	suffixLen := 0
	for _, sfx := range []string{"-linux-amd64-lite.tar.xz", "-linux-arm64-lite.tar.xz", "-linux-amd64-lite.tar.gz", "-linux-arm64-lite.tar.gz"} {
		if strings.HasSuffix(lower, sfx) {
			suffixLen = len(sfx)
			break
		}
	}
	if suffixLen == 0 {
		return "", fmt.Errorf("invalid sing-box-lite asset suffix: %q", assetName)
	}
	rawVer := strings.TrimPrefix(trimmed[len("sing-box-"):len(trimmed)-suffixLen], "v")
	if rawVer == "" || strings.Contains(rawVer, "..") || !liteVersionPattern.MatchString(rawVer) {
		return "", fmt.Errorf("invalid version %q in sing-box-lite asset %q", rawVer, assetName)
	}
	return rawVer, nil
}
func (sb *SingBox) effectiveGOOS() string {
	return cmp.Or(strings.TrimSpace(sb.deps.GOOS), runtime.GOOS)
}
func (sb *SingBox) effectiveGOARCH() string {
	return cmp.Or(strings.TrimSpace(sb.deps.GOARCH), runtime.GOARCH)
}
func (sb *SingBox) effectiveTargetPath() string {
	return cmp.Or(strings.TrimSpace(sb.deps.TargetPath), constant.SingBoxInstallDir)
}
func (sb *SingBox) liteRepo() string {
	return cmp.Or(strings.TrimSpace(sb.deps.LiteRepo), constant.GitHubRepo)
}
func (sb *SingBox) effectiveIsLiteBinary() bool {
	if sb.deps.IsLiteBinary != nil {
		return *sb.deps.IsLiteBinary
	}
	return ruleset_snapshot.IsLite
}
func (sb *SingBox) effectiveTotalRAMBytes() uint64 {
	if sb.deps.ReadTotalRAMBytes != nil {
		return sb.deps.ReadTotalRAMBytes()
	}
	return readHostTotalRAMBytes()
}
func (sb *SingBox) effectiveAvailDiskBytes(path string) uint64 {
	statFn := sb.deps.StatDiskSpace
	if statFn == nil {
		statFn = sysinfo.Statfs
	}
	if ds, err := statFn(path); err == nil {
		return ds.AvailBytes
	}
	return 0
}
func (sb *SingBox) effectiveGetenv(key string) string {
	if sb.deps.Getenv != nil {
		return sb.deps.Getenv(key)
	}
	return os.Getenv(key)
}
func (sb *SingBox) buildReleaseClient() *releasepkg.Client {
	mirror := ""
	if sb.config != nil {
		mirror = sb.config.GitHub.MirrorURL
	}
	client := releasepkg.NewClient(mirror)
	client.APIBase, client.DLBase = cmp.Or(sb.deps.APIBase, client.APIBase), cmp.Or(sb.deps.DLBase, client.DLBase)
	if sb.deps.HTTPClient != nil {
		client.HTTP = sb.deps.HTTPClient
	}
	if sb.deps.DirectFirst != nil {
		client.DirectFirst = *sb.deps.DirectFirst
	} else {
		client.DirectFirst = netx.CheckGoogleConnectivity()
	}
	return client
}
func (sb *SingBox) shouldUseSingBoxLite(targetPath string) bool {
	totalRAM := sb.effectiveTotalRAMBytes()
	return ShouldUseSingBoxLite(sb.effectiveGOOS(), sb.effectiveGOARCH(), sb.effectiveIsLiteBinary(),
		sb.config.EffectiveLowMemory(totalRAM), sb.effectiveAvailDiskBytes(filepath.Dir(targetPath)), sb.effectiveGetenv(SingBoxLiteEnv))
}
func (sb *SingBox) shouldStreamDirectToTarget(targetPath string, asset *releasepkg.Asset, forceStream bool) bool {
	if asset == nil {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(asset.Name))
	if !strings.HasSuffix(lower, ".tar.xz") && !strings.HasSuffix(lower, ".txz") && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		return false
	}
	if forceStream || sb.config.EffectiveLowMemory(sb.effectiveTotalRAMBytes()) {
		return true
	}
	if avail := sb.effectiveAvailDiskBytes(filepath.Dir(targetPath)); avail > 0 && avail < SingBoxLiteDiskThresholdBytes {
		return true
	}
	reqTmp := minTmpAvailBytesForSingBoxArchive
	if asset.Size > 0 {
		reqTmp = max(reqTmp, uint64(asset.Size)*3)
	}
	availTmp := sb.effectiveAvailDiskBytes(cmp.Or(strings.TrimSpace(sb.deps.TempDir), os.TempDir()))
	return availTmp > 0 && availTmp < reqTmp
}
func isValidHexSHA256(sum string) bool {
	if len(sum) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil
}
func resolveAssetSHA256(ctx context.Context, client *releasepkg.Client, repo string, info *releasepkg.Info, asset *releasepkg.Asset, requireChecksum bool) (string, bool, error) {
	if algo, sum, ok := strings.Cut(strings.ToLower(strings.TrimSpace(asset.Digest)), ":"); ok && algo == "sha256" && isValidHexSHA256(sum) {
		return sum, true, nil
	}
	sums, fetchErr := client.FetchChecksums(ctx, repo, info.TagName, nil, info)
	if fetchErr == nil {
		if sum := strings.ToLower(strings.TrimSpace(sums[asset.Name])); isValidHexSHA256(sum) {
			return sum, false, nil
		}
	}
	if requireChecksum {
		if fetchErr != nil {
			return "", false, fmt.Errorf("无法直连 GitHub 获取 sing-box-lite 校验清单 checksums.txt: %w", fetchErr)
		}
		return "", false, fmt.Errorf("checksums.txt 中缺少资产 %s 的 SHA256 记录，拒绝未校验安装", asset.Name)
	}
	return "", false, nil
}

type downloadCandidate struct {
	url       string
	viaMirror bool
}

func buildDownloadCandidates(client *releasepkg.Client, asset *releasepkg.Asset) []downloadCandidate {
	directURL := cmp.Or(strings.TrimSpace(asset.BrowserDownloadURL), cmp.Or(strings.TrimSuffix(client.DLBase, "/"), "https://github.com")+"/"+asset.Name)
	mirror := strings.TrimSuffix(strings.TrimSpace(client.Mirror), "/")
	if mirror == "" {
		return []downloadCandidate{{url: directURL}}
	}
	cDirect, cMirror := downloadCandidate{url: directURL}, downloadCandidate{url: mirror + "/" + directURL, viaMirror: true}
	if client.DirectFirst {
		return []downloadCandidate{cDirect, cMirror}
	}
	return []downloadCandidate{cMirror, cDirect}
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
func streamExtractVerifyOnce(ctx context.Context, httpClient *http.Client, downloadURL, binaryName, stagedPath string, expectedSize int64, expectedSHA string) error {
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
		return fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	counter, hasher := &countingReader{r: resp.Body}, sha256.New()
	tee := io.TeeReader(counter, hasher)
	if err := releasepkg.ExtractBinaryStream(tee, binaryName, stagedPath, releasepkg.DefaultMaxBinaryBytes); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return fmt.Errorf("drain archive trailer: %w", err)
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
func (sb *SingBox) streamInstallSingBoxTarGz(ctx context.Context, client *releasepkg.Client, repo string, info *releasepkg.Info, asset *releasepkg.Asset, targetPath string, requireChecksum bool) error {
	expectedSHA, fromDigest, err := resolveAssetSHA256(ctx, client, repo, info, asset, requireChecksum)
	if err != nil {
		return err
	}
	targetDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("prepare target binary directory %s: %w", targetDir, err)
	}
	stagedTmp, err := os.CreateTemp(targetDir, ".sing-box-stream-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged temp file in %s: %w", targetDir, err)
	}
	stagedPath := stagedTmp.Name()
	_ = stagedTmp.Close()
	_ = os.Remove(stagedPath)
	defer func() { _ = os.Remove(stagedPath) }()
	binName := "sing-box"
	if sb.effectiveGOOS() == "windows" {
		binName = "sing-box.exe"
	}
	logger.Info("Zero-/tmp flash streaming mode: streaming %s directly into %s (0 MB /tmp archive usage)...", asset.Name, targetDir)
	httpClient := cmp.Or(client.HTTP, http.DefaultClient)
	var lastErr error
	for _, cand := range buildDownloadCandidates(client, asset) {
		if err := streamExtractVerifyOnce(ctx, httpClient, cand.url, binName, stagedPath, asset.Size, expectedSHA); err != nil {
			_ = os.Remove(stagedPath)
			kind := "direct"
			if cand.viaMirror {
				kind = "mirror"
			}
			lastErr = fmt.Errorf("%s stream %s: %w", kind, cand.url, err)
			continue
		}
		if expectedSHA != "" {
			src := "官方 checksums.txt"
			if fromDigest {
				src = "GitHub 官方 digest"
			}
			logger.Success("✅ sha256 流式校验通过，与%s一致 (%s)", src, asset.Name)
		} else if cand.viaMirror {
			logger.Warn("⚠️ sing-box 经镜像流式下载；官方元数据无 digest，仅按大小校验（%d 字节）", asset.Size)
		}
		if err := os.Chmod(stagedPath, 0755); err != nil {
			return fmt.Errorf("chmod staged binary: %w", err)
		}
		if sb.effectiveGOOS() == "windows" {
			err = fsx.InstallOrReplace(stagedPath, targetPath)
		} else if err = os.Rename(stagedPath, targetPath); err != nil {
			err = fmt.Errorf("atomic rename %s -> %s: %w", stagedPath, targetPath, err)
		}
		if err != nil {
			return err
		}
		logger.Success("Sing-box installed successfully (%s -> %s)", asset.Name, targetPath)
		return nil
	}
	return fmt.Errorf("all streaming download attempts failed for %s: %w", asset.Name, lastErr)
}
func (sb *SingBox) fetchLiteRelease(ctx context.Context, client *releasepkg.Client) (repo string, info *releasepkg.Info, asset *releasepkg.Asset, fallback bool, err error) {
	repo, arch := sb.liteRepo(), sb.effectiveGOARCH()
	info, err = client.FetchTag(ctx, repo, constant.SingBoxLiteReleaseTag)
	if err != nil {
		if releasepkg.IsNotFound(err) {
			logger.Warn("⚠️ sing-box-lite 精简通道 (%s@%s) 尚未就绪 (404)，平滑回退上游 %s", repo, constant.SingBoxLiteReleaseTag, UpstreamSingBoxRepo)
			return repo, nil, nil, true, nil
		}
		return repo, nil, nil, false, fmt.Errorf("无法直连 GitHub API 获取 sing-box-lite 发布信息（元数据不走镜像）: %w", err)
	}
	asset = SelectSingBoxLiteAsset(info.Assets, arch)
	if asset == nil {
		logger.Warn("⚠️ sing-box-lite 通道 (%s) 未找到 linux/%s 资产，平滑回退上游 %s", constant.SingBoxLiteReleaseTag, arch, UpstreamSingBoxRepo)
		return repo, nil, nil, true, nil
	}
	return repo, info, asset, false, nil
}
func (sb *SingBox) tryInstallSingBoxLite(ctx context.Context, client *releasepkg.Client, targetPath string) (fallback bool, err error) {
	repo, info, asset, fb, err := sb.fetchLiteRelease(ctx, client)
	if fb || err != nil {
		return fb, err
	}
	ver, _ := ParseSingBoxLiteAssetVersion(asset.Name)
	logger.Info("📦 命中 sing-box-lite 小闪存/低内存精简通道: v%s (%s)", ver, asset.Name)
	return false, sb.streamInstallSingBoxTarGz(ctx, client, repo, info, asset, targetPath, true)
}
