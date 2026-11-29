package deploy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/common/release"
	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/singbox"
	"strconv"
	"strings"
	"time"
)

func newDeployReleaseClient(cfg *config.Config) *release.Client {
	c := release.NewClient(getMirrorURL(cfg))
	if ReleaseClient != nil {
		c.HTTP = ReleaseClient
	}
	return c
}

type UpgradeResult struct {
	Component   string `json:"component"`
	DisplayName string `json:"displayName"`
	OldVersion  string `json:"oldVersion"`
	NewVersion  string `json:"newVersion"`
	Message     string `json:"message"`
	Updated     bool   `json:"updated"`
}
type CheckUpdateResult struct {
	Component      string `json:"component"`
	DisplayName    string `json:"displayName"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	Message        string `json:"message"`
}

func leadingUint(s string) int {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}
func IsNewerVersion(localVer, remoteVer string) bool {
	l, r := NormalizeVersion(localVer), NormalizeVersion(remoteVer)
	if l == "" || r == "" || l == r {
		return false
	}
	lParts, rParts := strings.Split(l, "."), strings.Split(r, ".")
	partNum := func(p []string, i int) int {
		if i < len(p) {
			return leadingUint(p[i])
		}
		return 0
	}
	for i := range max(len(lParts), len(rParts)) {
		if lNum, rNum := partNum(lParts, i), partNum(rParts, i); rNum != lNum {
			return rNum > lNum
		}
	}
	return false
}
func upgradeResultToInfo(r *UpgradeResult) *component.UpgradeInfo {
	if r == nil {
		return nil
	}
	return &component.UpgradeInfo{Component: r.Component, DisplayName: r.DisplayName, OldVersion: r.OldVersion, NewVersion: r.NewVersion, Message: r.Message, Updated: r.Updated}
}
func noUpdateResult(id, displayName, label, oldVer string) *UpgradeResult {
	logger.Success("%s 已是最新版本 (%s)，无需重复更新", label, oldVer)
	return &UpgradeResult{Component: id, DisplayName: displayName, OldVersion: oldVer, NewVersion: oldVer, Message: fmt.Sprintf("%s 当前已是最新版本 (v%s)，无需重复更新", label, oldVer)}
}
func updatedResult(id, displayName, label, oldVer, newVer string) *UpgradeResult {
	return &UpgradeResult{Component: id, DisplayName: displayName, OldVersion: oldVer, NewVersion: newVer, Message: fmt.Sprintf("%s 已成功平滑更新 (当前版本: %s)", label, newVer), Updated: true}
}
func CheckComponentUpdate(target string, cfg *config.Config) (*CheckUpdateResult, error) {
	var info *component.CheckUpdateInfo
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "singctl", "subhub", "substore":
		info = checkGitHubComponentUpdate(cfg, "singctl", "SingCtl 主程序 (WebUI + SubHub)", "SingCtl 主程序与 SubHub", constant.GitHubRepo, NormalizeVersion(GetInstalledSubhubVersion()))
	default:
		comp, err := ServerRegistry().Resolve(target)
		up, ok := comp.(component.Upgradable)
		if err != nil || !ok {
			return nil, fmt.Errorf("未知的服务组件: %s (支持: singctl, singbox, caddy, warp)", target)
		}
		if info, err = up.CheckUpdate(cfg); err != nil {
			return nil, err
		}
	}
	return &CheckUpdateResult{Component: info.Component, DisplayName: info.DisplayName, CurrentVersion: info.CurrentVersion, LatestVersion: info.LatestVersion, HasUpdate: info.HasUpdate, Message: info.Message}, nil
}
func UpgradeSingbox(cfg *config.Config) (*UpgradeResult, error) {
	oldVer := GetInstalledSingBoxVersion()
	latestTag, _ := newDeployReleaseClient(cfg).FetchLatestTag(context.Background(), "SagerNet/sing-box")
	if latest := NormalizeVersion(latestTag); latest != "" && !IsNewerVersion(oldVer, latest) {
		return noUpdateResult("singbox", "sing-box 代理核心", "sing-box", oldVer), nil
	}
	sb := singbox.New(cfg)
	if err := sb.Update(); err != nil {
		if iErr := sb.Install(); iErr != nil {
			return nil, fmt.Errorf("sing-box upgrade failed: %w", iErr)
		}
	}
	_ = serviceMgr().Restart(context.Background(), "sing-box")
	return updatedResult("singbox", "sing-box 代理核心", "sing-box", oldVer, GetInstalledSingBoxVersion()), nil
}
func CaddyCustomDownloadURLs(cfg *config.Config, arch string) []string {
	normArch := strings.ToLower(strings.TrimSpace(arch))
	if normArch != "amd64" && normArch != "arm64" {
		return nil
	}
	caddyTar := fmt.Sprintf("caddy-custom-linux-%s.tar.gz", normArch)
	directURLs := []string{fmt.Sprintf("%s/releases/download/%s/%s", constant.GitHubRepoURL, constant.CaddyReleaseTag, caddyTar), fmt.Sprintf("%s/releases/latest/download/%s", constant.GitHubRepoURL, caddyTar)}
	mirror := strings.TrimRight(strings.TrimSpace(getMirrorURL(cfg)), "/")
	urls := make([]string, 0, len(directURLs)*2)
	for _, u := range directURLs {
		if mirror != "" {
			urls = append(urls, mirror+"/"+u)
		}
		urls = append(urls, u)
	}
	return urls
}
func downloadAndExtractBinary(prefix, tarName, binName string, urls []string) (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	archivePath := filepath.Join(tmpDir, tarName)
	var dlErr error
	for _, u := range urls {
		if dlErr = downloadToFile(u, archivePath); dlErr == nil {
			break
		}
	}
	if dlErr != nil {
		cleanup()
		return "", nil, dlErr
	}
	extracted := filepath.Join(tmpDir, binName)
	if err := release.ExtractBinary(archivePath, binName, extracted); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to extract %s: %w", binName, err)
	}
	return extracted, cleanup, nil
}
func UpgradeCaddy(cfg *config.Config) (*UpgradeResult, error) {
	oldVer := GetInstalledCaddyVersion()
	latestTag, _ := newDeployReleaseClient(cfg).FetchLatestTag(context.Background(), "caddyserver/caddy")
	if latest := NormalizeVersion(latestTag); latest != "" && !IsNewerVersion(oldVer, latest) {
		return noUpdateResult("caddy", "Caddy 网关", "Caddy", oldVer), nil
	}
	arch := runtime.GOARCH
	urls := CaddyCustomDownloadURLs(cfg, arch)
	if len(urls) == 0 {
		return nil, fmt.Errorf("unsupported CPU architecture for custom Caddy build: %s", arch)
	}
	extracted, cleanup, err := downloadAndExtractBinary("caddy-upgrade-*", fmt.Sprintf("caddy-custom-linux-%s.tar.gz", arch), "caddy", urls)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if err := fsx.SafeReplace("/usr/bin/caddy", extracted); err != nil {
		return nil, fmt.Errorf("failed to replace /usr/bin/caddy: %w", err)
	}
	if _, err := os.Stat("/usr/local/bin/caddy"); err == nil {
		_ = fsx.SafeReplace("/usr/local/bin/caddy", extracted)
	}
	DetachCaddyFromApt()
	_ = serviceMgr().Restart(context.Background(), "caddy")
	return updatedResult("caddy", "Caddy 网关", "Caddy", oldVer, GetInstalledCaddyVersion()), nil
}
func UpgradeWarp(cfg *config.Config) (*UpgradeResult, error) {
	_, _ = PurgeLegacyFscarmenWarp()
	oldVer := GetInstalledWarpVersion()
	wireproxyTar := fmt.Sprintf("wireproxy_linux_%s.tar.gz", runtime.GOARCH)
	latestTag, err := newDeployReleaseClient(cfg).FetchLatestTag(context.Background(), "windtf/wireproxy")
	if err != nil {
		latestTag = "latest"
	}
	if latest := NormalizeVersion(latestTag); IsWindtfWireproxyBinary(DefaultWireproxyBin) && latest != "" && latest != "latest" && !IsNewerVersion(oldVer, latest) {
		return noUpdateResult("warp", "WARP (wireproxy)", "WARP (wireproxy)", oldVer), nil
	}
	downloadURL := fmt.Sprintf("https://github.com/windtf/wireproxy/releases/download/%s/%s", latestTag, wireproxyTar)
	if latestTag == "latest" {
		downloadURL = fmt.Sprintf("https://github.com/windtf/wireproxy/releases/latest/download/%s", wireproxyTar)
	}
	if m := strings.TrimRight(getMirrorURL(cfg), "/"); m != "" {
		downloadURL = m + "/" + downloadURL
	}
	extracted, cleanup, err := downloadAndExtractBinary("wireproxy-upgrade-*", wireproxyTar, "wireproxy", []string{downloadURL})
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if err := fsx.SafeReplace(DefaultWireproxyBin, extracted); err != nil {
		return nil, fmt.Errorf("failed to replace %s: %w", DefaultWireproxyBin, err)
	}
	_ = serviceMgr().Restart(context.Background(), "wireproxy")
	return updatedResult("warp", "WARP (wireproxy)", "WARP (wireproxy)", oldVer, GetInstalledWarpVersion()), nil
}
func UpgradeComponent(target string, cfg *config.Config) ([]*UpgradeResult, error) {
	infoToRes := func(i *component.UpgradeInfo) *UpgradeResult {
		if i == nil {
			return nil
		}
		return &UpgradeResult{Component: i.Component, DisplayName: i.DisplayName, OldVersion: i.OldVersion, NewVersion: i.NewVersion, Message: i.Message, Updated: i.Updated}
	}
	if strings.EqualFold(strings.TrimSpace(target), "all") {
		var results []*UpgradeResult
		var errs []string
		for _, comp := range ServerRegistry().All() {
			if up, ok := comp.(component.Upgradable); ok {
				if info, err := up.Upgrade(cfg); err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", comp.DisplayName(), err))
				} else if info != nil {
					results = append(results, infoToRes(info))
				}
			}
		}
		if len(errs) > 0 && len(results) == 0 {
			return nil, fmt.Errorf("全量更新失败: %s", strings.Join(errs, "; "))
		}
		return results, nil
	}
	if comp, err := ServerRegistry().Resolve(target); err == nil {
		if up, ok := comp.(component.Upgradable); ok {
			info, upErr := up.Upgrade(cfg)
			if upErr != nil {
				return nil, upErr
			}
			return []*UpgradeResult{infoToRes(info)}, nil
		}
	}
	return nil, fmt.Errorf("未知的服务组件: %s (支持: singbox, caddy, warp, all)", target)
}
func downloadToFile(url, destPath string) error {
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Get(url)
	if err != nil {
		return fmt.Errorf("failed to download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s failed with status %d", url, resp.StatusCode)
	}
	outFile, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer outFile.Close()
	_, err = io.Copy(outFile, resp.Body)
	return err
}
