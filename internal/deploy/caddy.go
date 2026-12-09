// 文件职责：负责服务端 Caddy 网关部署、Caddyfile 模板渲染、原子校验回滚、伪装站生成与 APT/dpkg 解耦。
package deploy

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"singctl/internal/common/fsx"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy/masksite"
	"singctl/internal/logger"
	"slices"
	"strings"
	"text/template"
)

const (
	caddyStandaloneSystemdUnitPath = "/etc/systemd/system/caddy.service"
	caddyAptSourceListPath         = "/etc/apt/sources.list.d/caddy-stable.list"
	caddyAptKeyringPath            = "/usr/share/keyrings/caddy-stable-archive-keyring.gpg"
	caddyBinaryPath                = "/usr/bin/caddy"
	caddyDpkgDivertPath            = "/usr/bin/caddy.dpkg-dist"
	caddyDpkgInfoDir               = "/var/lib/dpkg/info"
)

func UninstallCaddy() error {
	logger.Info("Uninstalling Caddy...")
	if err := runEmbeddedScript("uninstall_caddy.sh"); err != nil {
		return fmt.Errorf("caddy uninstallation failed: %w", err)
	}
	_ = runCmd("apt-mark", "unhold", "caddy")
	logger.Success("Caddy uninstallation completed.")
	return nil
}
func RestartCaddy() error {
	logger.Info("Restarting Caddy service...")
	return restartUnit("caddy", true, true)
}
func finalizeCaddyMaintenance() { CleanupLegacyCaddyMtlsDir(); DetachCaddyFromApt() }
func SyncCaddyfile(cfg *config.Config) error {
	targetPath := caddyfilePath()
	if _, err := os.Stat(targetPath); os.IsNotExist(err) {
		return nil
	}
	content, err := PreviewCaddyfile(prepareRuntimeCaddyConfig(cfg))
	if err != nil {
		return fmt.Errorf("failed to render Caddyfile: %w", err)
	}
	existing, rErr := os.ReadFile(targetPath)
	changed := rErr != nil || string(existing) != content
	var prev []byte
	var hadPrev bool
	if changed {
		if prev, hadPrev, err = writeCaddyfileAtomically(targetPath, content); err != nil {
			return err
		}
	}
	ctx, mgr := context.Background(), serviceMgr()
	if !changed && mgr.IsActive(ctx, "caddy") {
		finalizeCaddyMaintenance()
		return nil
	}
	if err := mgr.Reload(ctx, "caddy"); err != nil {
		if rErr := RestartCaddy(); rErr != nil {
			if changed && hadPrev {
				rollbackCaddyfile(targetPath, prev, hadPrev)
			}
			return rErr
		}
	}
	finalizeCaddyMaintenance()
	return nil
}
func RotateCloudflareToken(cfg *config.Config) error {
	logger.Info("Rendering and saving Caddyfile with new Cloudflare API token...")
	prev, hadPrev, err := renderCaddyfileWithBackup(cfg)
	if err != nil {
		return fmt.Errorf("failed to render Caddyfile: %w", err)
	}
	if err := RestartCaddy(); err != nil {
		rollbackCaddyfile(caddyfilePath(), prev, hadPrev)
		return err
	}
	finalizeCaddyMaintenance()
	logger.Success("Cloudflare API token rotated and Caddy restarted successfully.")
	return nil
}
func RegenerateMaskSite() (*masksite.SiteMeta, error) {
	logger.Info("Generating new randomized camouflage blog...")
	meta, err := masksite.GenerateAndWrite(constant.MaskSiteDir)
	if err != nil {
		return nil, fmt.Errorf("failed to regenerate mask site: %w", err)
	}
	logger.Success("Generated unique camouflage blog: '%s' by %s (%s)", meta.BlogTitle, meta.AuthorName, meta.Category)
	return meta, nil
}
func FormatIPForCaddy(ip string) string {
	t := strings.TrimSpace(ip)
	if strings.Contains(t, ":") && !strings.HasPrefix(t, "[") {
		return "[" + t + "]"
	}
	return t
}
func StripIPBrackets(ip string) string     { return strings.Trim(strings.TrimSpace(ip), "[]") }
func DeployCaddy(cfg *config.Config) error { return DeployCaddyWithOutput(cfg, nil) }
func DeployCaddyWithOutput(cfg *config.Config, out io.Writer) error {
	logger.Info("Starting Caddy deployment...")
	if err := runEmbeddedScriptWithIO("install_caddy.sh", nil, out); err != nil {
		return fmt.Errorf("caddy installation failed: %w", err)
	}
	if cfg != nil && cfg.Server.ServerIP == "" && cfg.Server.GetHy2Port() == 443 && cfg.Server.GetVlessPort() == 443 {
		if ip := config.DiscoverPublicIP(); ip != "" {
			cfg.Server.ServerIP = ip
		}
	}
	if err := os.MkdirAll(constant.MaskSiteDir, 0755); err != nil {
		return fmt.Errorf("failed to create mask site root: %w", err)
	}
	indexPath := filepath.Join(constant.MaskSiteDir, "index.html")
	data, statErr := os.ReadFile(indexPath)
	cStr := strings.TrimSpace(string(data))
	if statErr != nil || len(cStr) < 512 || strings.Contains(cStr, "Alex Chen") || strings.Contains(cStr, "DevNotes | Systems, Architecture") {
		if meta, err := masksite.GenerateAndWrite(constant.MaskSiteDir); err != nil {
			if maskHTML, rErr := TemplateFiles.ReadFile("templates/mask_index.html"); rErr == nil {
				_ = os.WriteFile(indexPath, maskHTML, 0644)
			}
		} else {
			logger.Success("Camouflage fallback blog ready: '%s' by %s (%s)", meta.BlogTitle, meta.AuthorName, meta.Category)
		}
	}
	_ = os.MkdirAll("/var/www/html", 0755)
	prev, hadPrev, err := renderCaddyfileWithBackup(cfg)
	if err != nil {
		return err
	}
	if err := RestartCaddy(); err != nil {
		rollbackCaddyfile(caddyfilePath(), prev, hadPrev)
		return err
	}
	finalizeCaddyMaintenance()
	logger.Success("Caddy deployment completed successfully.")
	return nil
}
func normalizeLeadingPath(raw, fallback string) string {
	p := cmp.Or(strings.TrimSpace(raw), fallback)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimSuffix(p, "/")
}
func PreviewCaddyfile(cfg *config.Config) (string, error) {
	tmplData, err := TemplateFiles.ReadFile("templates/caddyfile.tpl")
	if err != nil {
		return "", fmt.Errorf("could not read embedded Caddyfile template: %w", err)
	}
	t, err := template.New("caddyfile").Parse(string(tmplData))
	if err != nil {
		return "", fmt.Errorf("failed to parse caddyfile template: %w", err)
	}
	tc := struct {
		NodeDomain, SubstoreDomain, CFDNSKey, Sni string
		Hy2Port, VlessPort                        int
		SSKey, ServerIP, ServerIPFormatted        string
		TerminalPath                              string
		TerminalPort                              int
		SSHTunnelPath                             string
		SSHTunnelPort                             int
		MtlsCA, AdminPath                         string
		AdminPort                                 int
		AdminGatewayToken, ACMEEmail              string
		DerpEnabled, DerpUseCaddyL4               bool
		DerpDomain                                string
		DerpPort                                  int
	}{Hy2Port: 443, VlessPort: 443, TerminalPort: 18080, SSHTunnelPort: 18081, AdminPort: 8092, DerpPort: 3443}
	if cfg != nil {
		tc.Hy2Port, tc.VlessPort = cfg.Server.GetHy2Port(), cfg.Server.GetVlessPort()
		tc.NodeDomain = cfg.Server.GetNodeDomain()
		tc.SubstoreDomain = cmp.Or(cfg.Server.GetSubstoreDomain(), tc.NodeDomain)
		tc.CFDNSKey, tc.Sni = cfg.Server.CFDNSKey, cfg.Server.Sni
		tc.ServerIP, tc.ServerIPFormatted = StripIPBrackets(cfg.Server.ServerIP), FormatIPForCaddy(cfg.Server.ServerIP)
		if cfg.Server.WebAdmin.Enabled || cfg.Server.WebAdmin.Path != "" {
			tc.AdminPath, tc.AdminPort = cfg.Server.GetWebAdminPath(), cfg.Server.GetWebAdminPort()
		}
		if cfg.Server.WebTerminal.Enabled {
			tc.TerminalPath = normalizeLeadingPath(cfg.Server.WebTerminal.Path, "")
			tc.TerminalPort = cmp.Or(cfg.Server.WebTerminal.Port, 18080)
			tc.SSHTunnelPath = normalizeLeadingPath(cfg.Server.WebTerminal.SSHTunnelPath, "/ssh-ws")
			tc.SSHTunnelPort = cmp.Or(cfg.Server.WebTerminal.SSHTunnelPort, 18081)
			tc.MtlsCA = NormalizeMtlsCAPath(cfg.Server.WebTerminal.MtlsCA)
		}
		if cfg.Server.Derp.Enabled {
			tc.DerpEnabled = true
			tc.DerpUseCaddyL4 = cfg.Server.Derp.EffectiveUseCaddyL4()
			tc.DerpDomain = strings.TrimSpace(cfg.Server.Derp.Domain)
			tc.DerpPort = cfg.Server.Derp.EffectiveDerpPort()
		}
	}
	if keyBytes, err := os.ReadFile(filepath.Join(constant.SubStoreDir, "key")); err == nil {
		tc.SSKey = strings.TrimSpace(string(keyBytes))
	}
	tc.ACMEEmail = "admin@example.com"
	if dom := cmp.Or(tc.SubstoreDomain, tc.NodeDomain); dom != "" {
		if parts := strings.Split(strings.TrimSpace(dom), "."); len(parts) >= 2 {
			tc.ACMEEmail = "admin@" + strings.Join(parts[len(parts)-2:], ".")
		} else {
			tc.ACMEEmail = "admin@" + dom
		}
	}
	tc.AdminGatewayToken = config.DeriveGatewayToken(tc.AdminPath)
	var buf bytes.Buffer
	if err := t.Execute(&buf, tc); err != nil {
		return "", fmt.Errorf("failed to execute caddyfile template: %w", err)
	}
	return buf.String(), nil
}
func caddyfilePath() string { return filepath.Join(caddyConfigDir(), "Caddyfile") }
func PrepareRuntimeCaddyConfig(cfg *config.Config) *config.Config {
	return prepareRuntimeCaddyConfig(cfg)
}
func prepareRuntimeCaddyConfig(cfg *config.Config) *config.Config {
	if cfg == nil || !cfg.Server.WebTerminal.Enabled {
		return cfg
	}
	resolvedCA, ready, err := EnsureCaddyMtlsTrustPool(cfg.Server.WebTerminal.MtlsCA)
	if err != nil || !ready {
		logger.Warn("检测到 web_terminal 已启用但 mTLS 根证书 (%s) 缺失，已临时跳过 Web 终端路由以保障 Caddy 网关正常运行", resolvedCA)
		eff := *cfg
		eff.Server.WebTerminal.Enabled = false
		return &eff
	}
	if strings.TrimSpace(cfg.Server.WebTerminal.MtlsCA) != resolvedCA && resolvedCA != "" {
		eff := *cfg
		eff.Server.WebTerminal.MtlsCA = resolvedCA
		return &eff
	}
	return cfg
}
func renderCaddyfileWithBackup(cfg *config.Config) ([]byte, bool, error) {
	content, err := PreviewCaddyfile(prepareRuntimeCaddyConfig(cfg))
	if err != nil {
		return nil, false, err
	}
	return writeCaddyfileAtomically(caddyfilePath(), content)
}
func writeCaddyfileAtomically(targetPath, content string) (prev []byte, hadPrev bool, err error) {
	if existing, rErr := os.ReadFile(targetPath); rErr == nil {
		prev, hadPrev = existing, true
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return prev, hadPrev, err
	}
	if hadPrev {
		bakPath := targetPath + ".bak"
		if fsx.WriteAtomic(bakPath, prev, 0640) == nil {
			_ = applyCaddyfileOwnership(bakPath)
		}
	}
	tmpPath, cleanup, err := writeTempFile(dir, ".Caddyfile.tmp.*", 0640, content)
	if err != nil {
		return prev, hadPrev, err
	}
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()
	if err := applyCaddyfileOwnership(tmpPath); err != nil {
		return prev, hadPrev, err
	}
	if caddyBin, lookErr := exec.LookPath("caddy"); lookErr == nil {
		if out, vErr := exec.Command(caddyBin, "validate", "--config", tmpPath, "--adapter", "caddyfile").CombinedOutput(); vErr != nil {
			return prev, hadPrev, fmt.Errorf("caddyfile validate failed: %s (%w)", strings.TrimSpace(string(out)), vErr)
		}
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return prev, hadPrev, err
	}
	cleanup = nil
	return prev, hadPrev, applyCaddyfileOwnership(targetPath)
}
func rollbackCaddyfile(targetPath string, prev []byte, hadPrev bool) {
	if !hadPrev {
		return
	}
	logger.Warn("Caddy 启动或重载失败，正在自动回滚上一份有效 Caddyfile...")
	if fsx.WriteAtomic(targetPath, prev, 0640) == nil {
		_ = applyCaddyfileOwnership(targetPath)
		_ = RestartCaddy()
	}
}
func applyCaddyfileOwnership(path string) error {
	if err := chownCaddyGroup(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return ensureFilePermissions(path, 0640)
}

// --- APT/dpkg decoupling ---
func BuildStandaloneCaddyServiceUnit() string {
	return `[Unit]
Description=Caddy (Custom build with Cloudflare DNS & Layer4, managed by singctl)
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target
[Service]
Type=notify
User=caddy
Group=caddy
ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
`
}
func NeutralizeCaddyDpkgMetadata(dpkgInfoDir string) error {
	if strings.TrimSpace(dpkgInfoDir) == "" {
		return nil
	}
	if info, err := os.Stat(dpkgInfoDir); err != nil || !info.IsDir() {
		return nil
	}
	if conffiles := filepath.Join(dpkgInfoDir, "caddy.conffiles"); func() bool { _, err := os.Stat(conffiles); return err == nil }() {
		if err := os.WriteFile(conffiles, []byte{}, 0644); err != nil {
			return fmt.Errorf("truncate %s: %w", conffiles, err)
		}
	}
	noop := []byte("#!/bin/sh\nexit 0\n")
	for _, ext := range []string{"prerm", "postrm"} {
		p := filepath.Join(dpkgInfoDir, "caddy."+ext)
		if _, err := os.Stat(p); err == nil {
			if err := os.WriteFile(p, noop, 0755); err != nil {
				return fmt.Errorf("neutralize %s: %w", p, err)
			}
		}
	}
	return nil
}
func isCaddyRegisteredInDpkg() bool {
	if _, err := exec.LookPath("dpkg-query"); err != nil {
		return false
	}
	out, err := exec.Command("dpkg-query", "-W", "-f=${Status}", "caddy").Output()
	st := strings.TrimSpace(string(out))
	return err == nil && st != "" && !strings.Contains(st, "not-installed")
}
func hasLegacyCaddyAptArtifacts() bool {
	return slices.ContainsFunc([]string{caddyAptSourceListPath, caddyAptKeyringPath}, func(p string) bool { _, err := os.Stat(p); return err == nil }) || isCaddyRegisteredInDpkg()
}
func ensureCaddySystemUserAndDirs() {
	if _, err := exec.LookPath("groupadd"); err == nil {
		_ = exec.Command("groupadd", "--system", "caddy").Run()
	}
	if _, err := exec.LookPath("id"); err == nil && exec.Command("id", "-u", "caddy").Run() != nil {
		if _, uErr := exec.LookPath("useradd"); uErr == nil {
			_ = exec.Command("useradd", "--system", "--gid", "caddy", "--create-home", "--home-dir", "/var/lib/caddy", "--shell", "/usr/sbin/nologin", "--comment", "Caddy web server", "caddy").Run()
		}
	}
	_ = os.MkdirAll("/etc/caddy", 0755)
	_ = os.MkdirAll("/var/lib/caddy", 0750)
	_ = exec.Command("chown", "-R", "caddy:caddy", "/var/lib/caddy").Run()
}
func ensureStandaloneCaddySystemdUnit() error {
	if fi, err := os.Lstat(caddyStandaloneSystemdUnitPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(caddyStandaloneSystemdUnitPath)
	}
	unit := BuildStandaloneCaddyServiceUnit()
	if existing, err := os.ReadFile(caddyStandaloneSystemdUnitPath); err == nil && string(existing) == unit {
		return nil
	}
	return writeFileAtomic(caddyStandaloneSystemdUnitPath, []byte(unit), 0644)
}
func backupKeepFile(path string, perm os.FileMode) string {
	keep := path + ".singctl-keep"
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		_ = os.WriteFile(keep, data, perm)
	}
	return keep
}
func restoreOrCleanKeepFile(path, keep string, perm os.FileMode) {
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		if _, kErr := os.Stat(keep); kErr == nil {
			_ = os.Rename(keep, path)
			_ = os.Chmod(path, perm)
		}
		return
	}
	_ = os.Remove(keep)
}
func DetachCaddyFromApt() {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	if !hasLegacyCaddyAptArtifacts() {
		if _, err := os.Stat(caddyBinaryPath); err == nil {
			_ = ensureStandaloneCaddySystemdUnit()
		}
		return
	}
	logger.Info("检测到遗留的 Caddy APT/dpkg 账面记录或第三方源，正在执行零停机独立化收口...")
	ensureCaddySystemUserAndDirs()
	binKeep, cfPath := backupKeepFile(caddyBinaryPath, 0755), caddyfilePath()
	cfKeep := backupKeepFile(cfPath, 0644)
	_ = ensureStandaloneCaddySystemdUnit()
	if isCaddyRegisteredInDpkg() {
		_ = exec.Command("apt-mark", "unhold", "caddy").Run()
		diverted := false
		if _, err := exec.LookPath("dpkg-divert"); err == nil {
			diverted = exec.Command("dpkg-divert", "--local", "--divert", caddyDpkgDivertPath, "--add", caddyBinaryPath).Run() == nil
		}
		_ = NeutralizeCaddyDpkgMetadata(caddyDpkgInfoDir)
		_ = exec.Command("dpkg", "--purge", "caddy").Run()
		if diverted {
			_ = exec.Command("dpkg-divert", "--local", "--remove", caddyBinaryPath).Run()
		}
		_ = os.Remove(caddyDpkgDivertPath)
	}
	restoreOrCleanKeepFile(caddyBinaryPath, binKeep, 0755)
	restoreOrCleanKeepFile(cfPath, cfKeep, 0644)
	_ = ensureStandaloneCaddySystemdUnit()
	ctx, mgr := context.Background(), serviceMgr()
	_ = mgr.DaemonReload(ctx)
	_ = mgr.Enable(ctx, "caddy")
	removedRepo := os.Remove(caddyAptSourceListPath) == nil
	_ = os.Remove(caddyAptKeyringPath)
	if matches, err := filepath.Glob("/var/lib/apt/lists/*caddy*"); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
			removedRepo = true
		}
	}
	if removedRepo {
		if _, err := exec.LookPath("apt-get"); err == nil {
			_ = exec.Command("apt-get", "update", "-qq").Run()
		}
	}
	logger.Success("已清理 Caddy APT/dpkg 遗留账面记录，网关现由 singctl 独立托管")
}
