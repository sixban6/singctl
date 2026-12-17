//go:build !lite

package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"singctl/internal/common/tui"
	"singctl/internal/component"
	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/doctor"
	"singctl/internal/logger"
	"singctl/internal/terminal"

	"github.com/spf13/cobra"
)

func NewServerCmd(configPath string, version ...string) *cobra.Command {
	ver := "dev"
	if len(version) > 0 && strings.TrimSpace(version[0]) != "" {
		ver = strings.TrimSpace(version[0])
	}
	cmd := &cobra.Command{Use: "server", Aliases: []string{"sr"}, Short: "服务端: singbox服务端部署命令(简写singctl sr)"}
	cmd.AddCommand(
		newInitServerCmd(configPath), newPreflightServerCmd(configPath), newInstallServerCmd(configPath, ver),
		NewReinstallServerCmd(configPath), newUninstallServerCmd(), newSniCmd(configPath),
		NewCfTokenCmd(configPath), newResetServerCmd(configPath), NewSyncServerCmd(configPath),
		NewInfoServerCmd(configPath), NewTerminalCmd(configPath), NewServerWebCmd(configPath, ver),
		newServerSubCmd(configPath, ver), newServerTopCmd(), NewFleetCmd(configPath), NewNetCmd(configPath),
		newServerDoctorCmd(configPath), newServerHealCmd(configPath, ver), newMaskSiteCmd(configPath),
		newServerUpdateCmd(configPath), newServerCheckCmd(configPath), newServerWarpCtlCmd(configPath),
		newServerConnCtlCmd(configPath), newServerDerpCmd(configPath),
	)
	return cmd
}

func resolveServerTarget(target, errMsg string) (component.ServerLifecycle, error) {
	comp, err := deploy.ServerRegistry().Resolve(target)
	if err != nil {
		return nil, fmt.Errorf(errMsg, target)
	}
	life, ok := comp.(component.ServerLifecycle)
	if !ok {
		return nil, fmt.Errorf(errMsg, target)
	}
	return life, nil
}

func requireValidServerConfig(resolvedPath string) (*config.Config, error) {
	cfg, err := config.Load(resolvedPath)
	if err != nil || cfg == nil {
		return nil, fmt.Errorf("加载配置文件失败: %w", err)
	}
	nd, cf := strings.TrimSpace(cfg.Server.GetNodeDomain()), strings.TrimSpace(cfg.Server.CFDNSKey)
	if nd == "" || nd == "node.example.com" || cf == "" || cf == "your_cloudflare_api_token" {
		return nil, fmt.Errorf("缺少有效的服务端域名或 Cloudflare API Token（server.node_domain / server.cf_dns_key）：请先运行「singctl sr init」完成向导初始化（或运行「singctl sr cf-token <token>」设置 Token）")
	}
	return cfg, nil
}

func newInstallServerCmd(configPath, _ string) *cobra.Command {
	var verbose bool
	cmd := newCmd("install", nil, "安装服务端组件 / Install server components (common|caddy|singbox|substore)", nil, func(cmd *cobra.Command, args []string) error {
		resolvedPath := resolveConfigFlag(cmd, configPath)
		if len(args) == 0 {
			return runFullServerInstallWithOptions(resolvedPath, verbose || os.Getenv("SINGCTL_VERBOSE") == "1", false)
		}
		cfg, err := requireValidServerConfig(resolvedPath)
		if err != nil {
			return err
		}
		if args[0] == "common" {
			return deploy.DeployCommonWithConfig(cfg)
		}
		life, err := resolveServerTarget(args[0], "unknown target: %s (must be common, caddy, singbox, or warp)")
		if err != nil {
			return err
		}
		return life.DeployServer(cfg)
	})
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "安装部署时实时打印完整原始命令日志")
	return cmd
}

func runFullServerInstallWithOptions(resolvedPath string, verbose bool, inRail bool) error {
	cfg, err := requireValidServerConfig(resolvedPath)
	if err != nil {
		return err
	}
	if cfg.Server.EnsureWebAdminCredentials() {
		_ = config.Save(resolvedPath, cfg)
	}
	ui := tui.New(os.Stdin, os.Stdout)
	logPath := fmt.Sprintf("/tmp/singctl-deploy-%s.log", time.Now().Format("20060102-150405"))
	if !inRail {
		ui.Banner("SingCtl 服务端全组件部署", "自动校验并安装核心服务 · 失败自动爆出诊断")
	}
	ui.Step(fmt.Sprintf("开始全组件自动部署 (详细日志: %s)", logPath))

	var sbs *deploy.SingBoxServer
	var sbt *deploy.Substore
	type deployStage struct {
		label string
		run   func(*tui.CaptureBuffer) error
	}
	stages := []deployStage{
		{"环境预检与 BBR 内核调优", func(*tui.CaptureBuffer) error {
			if _, pErr := deploy.RunPreflight(cfg, true); pErr != nil {
				logger.Warn("预检发现警告: %v", pErr)
			}
			return nil
		}},
		{"系统安全加固与防火墙放行", func(capOut *tui.CaptureBuffer) error { return deploy.DeployCommonWithOutput(cfg, capOut) }},
		{"部署 WARP 本地分流出口", func(*tui.CaptureBuffer) error { return deploy.DeployWarp() }},
	}
	if cfg.Server.WebTerminal.Enabled {
		stages = append(stages, deployStage{"准备 Web 终端与 mTLS 证书", func(*tui.CaptureBuffer) error {
			if _, tErr := terminal.Install(cfg, resolvedPath, terminal.InstallOptions{SkipCaddyDeploy: true}); tErr != nil {
				logger.Warn("前置恢复 Web 终端警告 (Caddy 将自动安全降级保护网关): %v", tErr)
			} else if refreshed, lErr := config.Load(resolvedPath); lErr == nil && refreshed != nil {
				cfg = refreshed
			}
			return nil
		}})
	}
	stages = append(stages,
		deployStage{"部署 Caddy 网关与 TLS 证书", func(capOut *tui.CaptureBuffer) error { return deploy.DeployCaddyWithOutput(cfg, capOut) }},
		deployStage{"部署 sing-box 双协议核心", func(*tui.CaptureBuffer) error {
			var sErr error
			if sbs, sErr = deploy.NewSingBoxServer(cfg); sErr != nil {
				return sErr
			}
			sbs.SkipLoginBanner = true
			_ = sbs.LoadExistingCredentials()
			return sbs.DeploySingbox()
		}},
		deployStage{"部署 SubHub 聚合订阅服务", func(*tui.CaptureBuffer) error {
			sbt = deploy.NewSubstore(cfg, "")
			sbt.ConfigPath = resolvedPath
			if dErr := sbt.DeploySubstore(); dErr != nil {
				return dErr
			}
			return sbt.UpdateSubstoreConfig(sbs)
		}},
		deployStage{"安装并启动服务端 Web 管理后台", func(*tui.CaptureBuffer) error {
			if uErr := installServerUIService(resolvedPath); uErr != nil {
				logger.Warn("安装服务端管理面板服务警告: %v", uErr)
			}
			return nil
		}},
	)
	sp := tui.NewStepProgress(ui, len(stages), logPath, verbose)
	defer func() {
		logger.ResetOutput()
		_ = sp.Close()
	}()
	ctx := context.Background()
	for _, st := range stages {
		if err := sp.RunStep(ctx, st.label, func(capOut *tui.CaptureBuffer) error {
			if !verbose {
				logger.SetOutput(capOut)
				logger.SetColor(false)
				defer logger.ResetOutput()
			}
			return st.run(capOut)
		}); err != nil {
			return err
		}
	}
	sp.Finish("全组件自动部署完成")
	logger.ResetOutput()
	_ = sp.Close()
	showUnifiedInstallSummary(cfg, sbs, sbt)
	return nil
}

func newUninstallServerCmd() *cobra.Command {
	return newCmd("uninstall", nil, "卸载服务端组件 / Uninstall server components (caddy|singbox|warp)", nil, func(_ *cobra.Command, args []string) error {
		if len(args) == 0 {
			logger.Info("Uninstalling all server components...")
			_ = uninstallServerUIService()
			for _, u := range []struct {
				name string
				fn   func() error
			}{{"Caddy", deploy.UninstallCaddy}, {"sing-box", deploy.UninstallSingbox}, {"SubHub", deploy.UninstallSubstore}, {"WARP", deploy.UninstallWarp}} {
				if err := u.fn(); err != nil {
					logger.Warn("Failed to uninstall %s: %v", u.name, err)
				}
			}
			logger.Success("All specified server components have been uninstalled.")
			return nil
		}
		life, err := resolveServerTarget(args[0], "unknown target: %s (must be caddy, singbox, or warp)")
		if err != nil {
			return err
		}
		return life.UninstallServer()
	})
}

func newServerCheckCmd(configPath string) *cobra.Command {
	return cfgLeaf("check-update [component]", []string{"checkver", "cu"}, "检查外部核心组件远端是否有新版本 / Check latest remote versions (singbox|caddy|warp)", configPath, nil, func(_ *cobra.Command, cfg *config.Config, _ string, args []string) error {
		target := "singbox"
		if len(args) > 0 {
			target = args[0]
		}
		res, err := deploy.CheckComponentUpdate(target, cfg)
		if err != nil {
			return err
		}
		if res.HasUpdate {
			logger.Warn("[%s] 发现新版本: v%s (当前本地: v%s)，可运行 'singctl sr update %s' 进行升级", res.DisplayName, res.LatestVersion, res.CurrentVersion, res.Component)
		} else {
			logger.Success("[%s] %s", res.DisplayName, res.Message)
		}
		return nil
	})
}

func newServerUpdateCmd(configPath string) *cobra.Command {
	return cfgLeaf("update [component]", []string{"upgrade", "up"}, "平滑升级外部核心组件 / Smooth upgrade server components (singbox|caddy|warp|all)", configPath, nil, func(_ *cobra.Command, cfg *config.Config, _ string, args []string) error {
		target := "all"
		if len(args) > 0 {
			target = args[0]
		}
		logger.Info("开始执行核心组件平滑升级: %s ...", target)
		results, err := deploy.UpgradeComponent(target, cfg)
		if err != nil {
			return err
		}
		for _, r := range results {
			if r.OldVersion != "" && r.OldVersion != r.NewVersion {
				logger.Success("[%s] 已成功从 %s 升级至 %s", r.DisplayName, r.OldVersion, r.NewVersion)
			} else {
				logger.Success("[%s] %s", r.DisplayName, r.Message)
			}
		}
		return nil
	})
}

func newServerDoctorCmd(configPath string) *cobra.Command {
	return cfgLeaf("doctor", []string{"doc", "check"}, "全链路健康体检与故障自检 / Full-stack health check and diagnostics", configPath, nil, func(_ *cobra.Command, cfg *config.Config, _ string, _ []string) error {
		doctor.PrintDoctorReport(doctor.RunServerDoctor(cfg))
		return nil
	})
}
