// 文件职责：提供纯内网 HTTPS 反向代理控制 CLI 子命令（singctl https status/enable/disable/renew/ca-cert），并联动本地 DNS 重写与 OpenWrt dnsmasq 豁免对账。
package cmd

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/daemon"
	"singctl/internal/homedomain"
	"singctl/internal/lanhttps"
	"singctl/internal/localdns"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/singbox"

	"github.com/spf13/cobra"
)

type LANHTTPSCmdDeps struct {
	StatusService *lanhttps.Service
	ApplyService  *lanhttps.Service
	DNSEngineFn   func(cfg *config.Config) localdns.Engine
	DnsmasqDeps   homedomain.DnsmasqDeps
	SingBoxPath   string
	SkipRestart   bool
	NotifyReload  func() bool
}

func restartWebUIIfRunning(cmd *cobra.Command) {
	mgr := servicemgr.Detect(nil)
	ctx := cmd.Context()
	for _, unit := range []string{"singctl-web", "singctl-daemon"} {
		if mgr.IsActive(ctx, unit) {
			if err := mgr.Restart(ctx, unit); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "提示: 自动重启 %s 失败 (%v)，请手动重启以应用 443 端口监听\n", unit, err)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "已平滑重启 %s 使内网 HTTPS 配置生效\n", unit)
			}
			return
		}
	}
}

func resolveCLIDNSEngine(cfg *config.Config, cfgPath string, deps LANHTTPSCmdDeps) localdns.Engine {
	if deps.DNSEngineFn != nil {
		return deps.DNSEngineFn(cfg)
	}
	return localdns.NewRegistry(cfg, localdns.EngineDeps{
		ConfigPath:        cfgPath,
		SingBoxConfigPath: cmp.Or(strings.TrimSpace(deps.SingBoxPath), constant.SingBoxConfigFile),
	}).ActiveEngine()
}

func syncLANHTTPSDNSForCLI(
	ctx context.Context,
	cfg *config.Config,
	cfgPath string,
	prevManaged []config.DNSRewriteRule,
	prevSuffix string,
	prevExtra []string,
	svc *lanhttps.Service,
	deps LANHTTPSCmdDeps,
) homedomain.SyncResult {
	sbPath := cmp.Or(strings.TrimSpace(deps.SingBoxPath), constant.SingBoxConfigFile)
	var applySB func(context.Context, string, string) error
	if strings.TrimSpace(deps.SingBoxPath) == "" {
		applySB = func(aCtx context.Context, p, updatedJSON string) error {
			return singbox.ApplyLiveSingBoxConfig(aCtx, p, constant.SingBoxWorkConfigFile, updatedJSON, "lanhttps")
		}
	}
	return homedomain.SyncAllReconcile(ctx, cfg, prevManaged, prevSuffix, homedomain.SyncAllDeps{
		Engine:             resolveCLIDNSEngine(cfg, cfgPath, deps),
		SingBoxConfigPath:  sbPath,
		DnsmasqDeps:        deps.DnsmasqDeps,
		ApplySingBoxConfig: applySB,
		LANIP:              svc.LANIP(),
		WebUIUpstream:      svc.WebUIUpstream(),
		PrevExtraDomains:   prevExtra,
	})
}

func enrichCLIStatusWithDNSEngine(cfg *config.Config, cfgPath string, st *lanhttps.StatusReport, svc *lanhttps.Service, deps LANHTTPSCmdDeps) {
	if st == nil {
		return
	}
	eng := resolveCLIDNSEngine(cfg, cfgPath, deps)
	if eng != nil && eng.IsInstalled() {
		st.DNSEngine = eng.Meta().Name
	} else {
		st.DNSEngine = ""
	}
	if cfg != nil && cfg.LANHTTPS.Enabled {
		if st.LANIP == "" {
			st.DNSSynced = false
			st.DNSWarnings = append(st.DNSWarnings, "未检测到主局域网 IPv4 地址，无法生成局域网 DNS 解析记录")
		} else if st.DNSEngine == "" {
			st.DNSSynced = false
			st.DNSWarnings = append(st.DNSWarnings, "未检测到已安装的 AdGuard Home 或 SmartDNS 本地 DNS 引擎")
		} else {
			st.DNSSynced = lanhttps.AreManagedDNSRewritesSynced(cfg, svc.WebUIUpstream(), st.LANIP)
		}
	} else {
		st.DNSSynced = false
	}
}

func NewLANHTTPSCmd(defaultConfigPath string) *cobra.Command {
	return NewLANHTTPSCmdWithDeps(defaultConfigPath, LANHTTPSCmdDeps{})
}

func NewLANHTTPSCmdWithDeps(defaultConfigPath string, deps LANHTTPSCmdDeps) *cobra.Command {
	statusSvc := deps.StatusService
	if statusSvc == nil {
		statusSvc = lanhttps.NewService(lanhttps.Deps{ProbeLivePort: true})
	}
	svc := deps.ApplyService
	if svc == nil {
		svc = lanhttps.NewService(lanhttps.Deps{})
	}
	notifyReload := deps.NotifyReload
	if notifyReload == nil {
		notifyReload = daemon.NotifyReload
	}

	statusCmd := newCmd("status", []string{"st"}, "查看纯内网 HTTPS 反向代理状态、私网监听地址与证书有效期", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		st := statusSvc.Status(cfg)
		enrichCLIStatusWithDNSEngine(cfg, resolveConfigFlag(cmd, defaultConfigPath), &st, statusSvc, deps)
		return writeJSONStdout(cmd.OutOrStdout(), st)
	})

	var port int
	var certMode, domain, cfKey string
	var autoHome bool
	enableCmd := newCmd("enable", []string{"on"}, "签发内网证书并启用纯私网 HTTPS 反向代理（同步本地 DNS 解析）", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		prevManaged := homedomain.BuildCombinedManagedRewrites(cfg, svc.WebUIUpstream(), svc.LANIP())
		prevSuffix := cfg.HomeDomain.EffectiveSuffix()
		prevExtra := lanhttps.ManagedExtraDNSDomains(cfg)

		next := cfg.LANHTTPS.Clone()
		next.Enabled = true
		if cmd.Flags().Changed("port") {
			next.ListenPort = port
		}
		if certMode != "" {
			next.CertMode = certMode
		}
		if domain != "" {
			next.Domain = domain
		}
		if cfKey != "" {
			next.CFDNSKey = cfKey
		}
		if cmd.Flags().Changed("auto-home-domain") {
			next.AutoHomeDomain = &autoHome
		}
		trial := cfg.Clone()
		trial.LANHTTPS = next
		if err := svc.EnsureCerts(cmd.Context(), trial); err != nil {
			return err
		}
		syncRes := syncLANHTTPSDNSForCLI(cmd.Context(), trial, cfgPath, prevManaged, prevSuffix, prevExtra, svc, deps)
		if err := config.Save(cfgPath, trial); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "已启用纯内网 HTTPS（%s 模式，私网端口 %d；DNS 同步 +%d/-%d 条重写）\n",
			next.EffectiveCertMode(), next.EffectiveListenPort(), syncRes.AddedRewrites, syncRes.DeletedRewrites)
		for _, w := range syncRes.Warnings {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "提示: %s\n", w)
		}
		_ = notifyReload()
		if !deps.SkipRestart {
			restartWebUIIfRunning(cmd)
		}
		return nil
	})
	enableCmd.Flags().IntVar(&port, "port", 443, "纯私网 HTTPS 监听端口")
	enableCmd.Flags().StringVar(&certMode, "cert-mode", "", "证书模式: local_ca | acme_cf")
	enableCmd.Flags().StringVar(&domain, "domain", "", "ACME DNS-01 模式泛域名（例如 lan.example.com）")
	enableCmd.Flags().StringVar(&cfKey, "cf-key", "", "Cloudflare DNS API Token（仅 acme_cf 模式）")
	enableCmd.Flags().BoolVar(&autoHome, "auto-home-domain", true, "自动将 home_domain 域名与路由表纳入 HTTPS 反代")

	disableCmd := newCmd("disable", []string{"off"}, "关闭纯内网 HTTPS 反向代理、释放私网监听端口并清理托管 DNS 重写", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg, cfgPath, err := loadCfgChecked(cmd, defaultConfigPath)
		if err != nil {
			return err
		}
		prevManaged := homedomain.BuildCombinedManagedRewrites(cfg, svc.WebUIUpstream(), svc.LANIP())
		prevSuffix := cfg.HomeDomain.EffectiveSuffix()
		prevExtra := lanhttps.ManagedExtraDNSDomains(cfg)

		cfg.LANHTTPS.Enabled = false
		syncRes := syncLANHTTPSDNSForCLI(cmd.Context(), cfg, cfgPath, prevManaged, prevSuffix, prevExtra, svc, deps)
		if err := config.Save(cfgPath, cfg); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "已关闭纯内网 HTTPS 配置（DNS 清理 %d 条，恢复 %d 条）\n", syncRes.DeletedRewrites, syncRes.AddedRewrites)
		for _, w := range syncRes.Warnings {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "提示: %s\n", w)
		}
		_ = notifyReload()
		if !deps.SkipRestart {
			restartWebUIIfRunning(cmd)
		}
		return nil
	})

	renewCmd := newCmd("renew", nil, "强制续签当前纯内网 HTTPS 证书", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		cfg := loadCfgOrEmpty(cmd, defaultConfigPath)
		st, err := svc.RenewCert(cmd.Context(), cfg)
		if err != nil {
			return err
		}
		if !deps.SkipRestart {
			restartWebUIIfRunning(cmd)
		}
		return writeJSONStdout(cmd.OutOrStdout(), st)
	})

	var appleProfile bool
	caCertCmd := newCmd("ca-cert", nil, "输出内置局部根 CA 证书 (PEM) 或 Apple .mobileconfig 描述文件", cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		var out []byte
		var err error
		if appleProfile {
			out, err = svc.ExportAppleProfile()
		} else {
			out, err = svc.ExportCACert()
		}
		if err != nil {
			return err
		}
		_, err = cmd.OutOrStdout().Write(out)
		return err
	})
	caCertCmd.Flags().BoolVar(&appleProfile, "mobileconfig", false, "输出 iOS/macOS .mobileconfig 信任描述文件")

	return parentCmd("https", []string{"lan-https"}, "纯内网 HTTPS 反向代理", "在回环/局域网/Tailscale 私网端口提供 TLS 1.3 内网反向代理（内置 Root CA 或 Cloudflare ACME）", statusCmd, enableCmd, disableCmd, renewCmd, caCertCmd)
}
