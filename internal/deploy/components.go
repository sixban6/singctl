package deploy

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/logger"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/subhub"
	"strings"
	"time"
)

var defaultServerRegistry = func() *component.Registry {
	reg := component.NewRegistry()
	reg.MustRegister(&singboxServerComponent{})
	reg.MustRegister(&caddyServerComponent{})
	reg.MustRegister(&subhubServerComponent{})
	reg.MustRegister(&warpServerComponent{})
	return reg
}()

func ServerRegistry() *component.Registry { return defaultServerRegistry }
func dispatchActionRestartOnReload(ctx context.Context, action string, mgr servicemgr.Manager, unit string) error {
	if action == "reload" {
		action = "restart"
	}
	return component.DispatchServiceAction(ctx, mgr, action, unit)
}
func validateWithTempFile(pattern, content string, check func(tmpPath string) error) error {
	p, cleanup, err := writeTempFile("", pattern, 0600, content)
	if err != nil {
		return nil
	}
	defer cleanup()
	return check(p)
}
func checkGitHubComponentUpdate(cfg *config.Config, id, displayName, label, repo, curr string) *component.CheckUpdateInfo {
	tag, err := newDeployReleaseClient(cfg).FetchLatestTag(context.Background(), repo)
	latest := NormalizeVersion(tag)
	if err != nil || latest == "" {
		latest = curr
	}
	hasUp := IsNewerVersion(curr, latest)
	msg := fmt.Sprintf("%s 已是最新版本 (v%s)", label, curr)
	if hasUp {
		msg = fmt.Sprintf("发现 %s 新版本: v%s (当前: v%s)", label, latest, curr)
	}
	return &component.CheckUpdateInfo{Component: id, DisplayName: displayName, CurrentVersion: curr, LatestVersion: latest, HasUpdate: hasUp, Message: msg}
}
func locateFirstBin(fallbackName string, candidates ...string) string {
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(fallbackName); err == nil {
		return p
	}
	return ""
}

type singboxServerComponent struct{}

func (*singboxServerComponent) ID() string               { return "singbox" }
func (*singboxServerComponent) Aliases() []string        { return []string{"sb", "sing-box"} }
func (*singboxServerComponent) DisplayName() string      { return "sing-box 代理核心" }
func (*singboxServerComponent) UnitName() string         { return "sing-box" }
func (*singboxServerComponent) ApplyOwnership(string)    {}
func (*singboxServerComponent) InstalledVersion() string { return GetInstalledSingBoxVersion() }
func (*singboxServerComponent) UninstallServer() error   { return UninstallSingbox() }
func (s *singboxServerComponent) ExecuteServiceAction(ctx context.Context, action string, mgr servicemgr.Manager, _ servicemgr.CmdRunner, _ string) error {
	return dispatchActionRestartOnReload(ctx, action, mgr, s.UnitName())
}
func (*singboxServerComponent) ResolveConfigTarget(overridePath string) (component.ConfigTarget, error) {
	return component.ConfigTarget{PrimaryPath: cmp.Or(strings.TrimSpace(overridePath), constant.SingBoxConfigFile, "/etc/sing-box/config.json"), FileMode: 0600}, nil
}
func (*singboxServerComponent) ValidateConfig(ctx context.Context, content string, runner servicemgr.CmdRunner, binOverride string) error {
	var js json.RawMessage
	if err := json.Unmarshal([]byte(content), &js); err != nil {
		return fmt.Errorf("sing-box 配置必须是合法的 JSON 格式: %w", err)
	}
	sbBin := cmp.Or(strings.TrimSpace(binOverride), locateFirstBin("sing-box", "/usr/local/bin/sing-box", "/usr/bin/sing-box"))
	if sbBin == "" || runner == nil {
		return nil
	}
	return validateWithTempFile("singbox-validate-*.json", content, func(p string) error {
		if out, err := runner.CombinedOutput(ctx, 15*time.Second, sbBin, "check", "-c", p); err != nil {
			return fmt.Errorf("sing-box 配置预校验未通过（已拦截写入以防断网）: %s", strings.TrimSpace(string(out)))
		}
		return nil
	})
}
func (s *singboxServerComponent) ReloadAfterSave(ctx context.Context, _ string, mgr servicemgr.Manager, _ servicemgr.CmdRunner, canSystemctl bool) error {
	if !canSystemctl {
		return nil
	}
	return mgr.Restart(ctx, s.UnitName())
}
func (s *singboxServerComponent) CheckUpdate(cfg *config.Config) (*component.CheckUpdateInfo, error) {
	return checkGitHubComponentUpdate(cfg, s.ID(), s.DisplayName(), "sing-box", "SagerNet/sing-box", GetInstalledSingBoxVersion()), nil
}
func (*singboxServerComponent) Upgrade(cfg *config.Config) (*component.UpgradeInfo, error) {
	res, err := UpgradeSingbox(cfg)
	return upgradeResultToInfo(res), err
}
func (*singboxServerComponent) DeployServer(cfg *config.Config) error {
	return deployOrReinstallSingbox(cfg, false)
}
func (*singboxServerComponent) ReinstallServer(cfg *config.Config) error {
	return deployOrReinstallSingbox(cfg, true)
}
func deployOrReinstallSingbox(cfg *config.Config, reinstall bool) error {
	if reinstall {
		logger.Info("Reinstalling sing-box...")
	}
	sbs, err := NewSingBoxServer(cfg)
	if err != nil {
		return err
	}
	_ = sbs.LoadExistingCredentials()
	if reinstall {
		if err := UninstallSingbox(); err != nil {
			logger.Warn("Failed to uninstall sing-box: %v", err)
		}
		sbs.RefreshCaddyCertPath()
	}
	if err := sbs.DeploySingbox(); err != nil {
		return err
	}
	if _, err := os.Stat(cmp.Or(constant.SubStoreDir, "/etc/sub-store")); err == nil {
		if err := NewSubstore(cfg, "").UpdateSubstoreConfig(sbs); err != nil {
			logger.Warn("SubHub config sync failed (non-fatal): %v", err)
		}
	}
	return nil
}

type caddyServerComponent struct{}

func (*caddyServerComponent) ID() string                            { return "caddy" }
func (*caddyServerComponent) Aliases() []string                     { return nil }
func (*caddyServerComponent) DisplayName() string                   { return "Caddy 网关" }
func (*caddyServerComponent) UnitName() string                      { return "caddy" }
func (*caddyServerComponent) InstalledVersion() string              { return GetInstalledCaddyVersion() }
func (*caddyServerComponent) DeployServer(cfg *config.Config) error { return DeployCaddy(cfg) }
func (*caddyServerComponent) UninstallServer() error                { return UninstallCaddy() }
func (c *caddyServerComponent) ExecuteServiceAction(ctx context.Context, action string, mgr servicemgr.Manager, runner servicemgr.CmdRunner, cfgPathOverride string) error {
	if action == "reload" {
		caddyCfg := cmp.Or(strings.TrimSpace(cfgPathOverride), caddyfilePath(), "/etc/caddy/Caddyfile")
		if runner != nil && runner.Run(ctx, 25*time.Second, "caddy", "reload", "--config", caddyCfg) == nil {
			return nil
		}
		return mgr.Reload(ctx, c.UnitName())
	}
	return component.DispatchServiceAction(ctx, mgr, action, c.UnitName())
}
func (*caddyServerComponent) ResolveConfigTarget(overridePath string) (component.ConfigTarget, error) {
	return component.ConfigTarget{PrimaryPath: cmp.Or(strings.TrimSpace(overridePath), caddyfilePath(), "/etc/caddy/Caddyfile"), FileMode: 0640}, nil
}
func (*caddyServerComponent) ValidateConfig(ctx context.Context, content string, runner servicemgr.CmdRunner, _ string) error {
	if runner == nil {
		return nil
	}
	return validateWithTempFile("caddyfile-validate-*.caddy", content, func(p string) error {
		if out, err := runner.CombinedOutput(ctx, 15*time.Second, "caddy", "validate", "--config", p, "--adapter", "caddyfile"); err != nil {
			return fmt.Errorf("Caddy 语法校验失败: %s", string(out))
		}
		return nil
	})
}
func (*caddyServerComponent) ApplyOwnership(path string) { _ = chownCaddyGroup(path) }
func (*caddyServerComponent) ReloadAfterSave(ctx context.Context, path string, _ servicemgr.Manager, runner servicemgr.CmdRunner, _ bool) error {
	if runner == nil {
		return nil
	}
	return runner.Run(ctx, 25*time.Second, "caddy", "reload", "--config", path)
}
func (c *caddyServerComponent) CheckUpdate(cfg *config.Config) (*component.CheckUpdateInfo, error) {
	return checkGitHubComponentUpdate(cfg, c.ID(), c.DisplayName(), "Caddy", "caddyserver/caddy", GetInstalledCaddyVersion()), nil
}
func (*caddyServerComponent) Upgrade(cfg *config.Config) (*component.UpgradeInfo, error) {
	res, err := UpgradeCaddy(cfg)
	return upgradeResultToInfo(res), err
}
func (*caddyServerComponent) ReinstallServer(cfg *config.Config) error {
	logger.Info("Reinstalling Caddy...")
	_ = MigrateLegacyCaddyMtlsToVault()
	if err := UninstallCaddy(); err != nil {
		logger.Warn("Failed to uninstall Caddy: %v", err)
	}
	return DeployCaddy(cfg)
}

type subhubServerComponent struct{}

func (*subhubServerComponent) ID() string               { return "subhub" }
func (*subhubServerComponent) Aliases() []string        { return []string{"substore", "sub-store"} }
func (*subhubServerComponent) DisplayName() string      { return "SubHub 订阅引擎" }
func (*subhubServerComponent) UnitName() string         { return subhub.ServiceName }
func (*subhubServerComponent) InstalledVersion() string { return GetInstalledSubhubVersion() }
func (s *subhubServerComponent) ExecuteServiceAction(ctx context.Context, action string, mgr servicemgr.Manager, _ servicemgr.CmdRunner, _ string) error {
	return dispatchActionRestartOnReload(ctx, action, mgr, s.UnitName())
}

type warpServerComponent struct{}

func (*warpServerComponent) ID() string                        { return "warp" }
func (*warpServerComponent) Aliases() []string                 { return []string{"wireproxy"} }
func (*warpServerComponent) DisplayName() string               { return "WARP 出口" }
func (*warpServerComponent) UnitName() string                  { return "wireproxy" }
func (*warpServerComponent) ApplyOwnership(string)             {}
func (*warpServerComponent) InstalledVersion() string          { return GetInstalledWarpVersion() }
func (*warpServerComponent) DeployServer(*config.Config) error { return DeployWarp() }
func (*warpServerComponent) UninstallServer() error            { return UninstallWarp() }
func (*warpServerComponent) ValidateConfig(context.Context, string, servicemgr.CmdRunner, string) error {
	return nil
}
func (w *warpServerComponent) ExecuteServiceAction(ctx context.Context, action string, mgr servicemgr.Manager, _ servicemgr.CmdRunner, _ string) error {
	return dispatchActionRestartOnReload(ctx, action, mgr, w.UnitName())
}
func (*warpServerComponent) ResolveConfigTarget(string) (component.ConfigTarget, error) {
	primary, mirrors, _ := ResolveWireproxyConfigPaths()
	return component.ConfigTarget{PrimaryPath: primary, MirrorPaths: mirrors, FileMode: 0600}, nil
}
func (w *warpServerComponent) ReloadAfterSave(ctx context.Context, _ string, mgr servicemgr.Manager, _ servicemgr.CmdRunner, canSystemctl bool) error {
	if !canSystemctl {
		return nil
	}
	return mgr.Restart(ctx, w.UnitName())
}
func (w *warpServerComponent) CheckUpdate(cfg *config.Config) (*component.CheckUpdateInfo, error) {
	return checkGitHubComponentUpdate(cfg, w.ID(), w.DisplayName(), "WARP (wireproxy)", "windtf/wireproxy", GetInstalledWarpVersion()), nil
}
func (*warpServerComponent) Upgrade(cfg *config.Config) (*component.UpgradeInfo, error) {
	res, err := UpgradeWarp(cfg)
	return upgradeResultToInfo(res), err
}
func (*warpServerComponent) ReinstallServer(*config.Config) error {
	logger.Info("Reinstalling WARP...")
	_ = UninstallWarp()
	return DeployWarp()
}
