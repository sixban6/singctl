//go:build !lite

package cmd

import (
	"fmt"
	"strings"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/deploy"
	"singctl/internal/logger"
	"singctl/internal/subhub"

	"github.com/spf13/cobra"
)

func newServerSubCmd(configPath string, version ...string) *cobra.Command {
	ver := "dev"
	if len(version) > 0 && strings.TrimSpace(version[0]) != "" {
		ver = strings.TrimSpace(version[0])
	}

	var listen string

	runForeground := func(cmd *cobra.Command) error {
		srv := subhub.NewServer(subhub.Options{
			Listen: listen, ConfigPath: resolveConfigFlag(cmd, configPath),
			DataDir: constant.SubStoreDir, FilePath: constant.SubStoreFile, Version: ver,
		})
		return srv.Start()
	}
	deploySubFromCmd := func(cmd *cobra.Command) error {
		resolvedCfg := resolveConfigFlag(cmd, configPath)
		cfg, _ := config.Load(resolvedCfg)
		sbt := deploy.NewSubstore(cfg, "")
		sbt.ConfigPath = resolvedCfg
		return sbt.DeploySubstore()
	}

	root := newCmd("sub", []string{"subhub"}, "原生多协议订阅聚合服务 (singctl-sub) / Native SubHub subscription service (start|stop|restart|status|rotate-key)", nil, func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("未知子命令: %q (可用: start, stop, restart, status, rotate-key)", args[0])
		}
		return runForeground(cmd)
	})
	root.PersistentFlags().StringVarP(&listen, "listen", "l", subhub.DefaultListenAddr, "HTTP 监听地址 / Listen address")

	serveCmd := newCmd("serve", nil, "前台运行 SubHub 订阅服务 / Run SubHub HTTP server in foreground", nil, func(cmd *cobra.Command, _ []string) error {
		return runForeground(cmd)
	})
	serveCmd.Hidden = true

	root.AddCommand(
		serveCmd,
		newCmd("start", nil, "安装并启动 singctl-sub 守护服务 / Install and start singctl-sub service", nil, func(cmd *cobra.Command, _ []string) error {
			return deploySubFromCmd(cmd)
		}),
		newCmd("stop", nil, "停止 singctl-sub 守护服务 / Stop singctl-sub service", nil, func(*cobra.Command, []string) error {
			if err := subhub.StopService(); err != nil {
				return err
			}
			logger.Success("SubHub 订阅服务已停止")
			return nil
		}),
		newCmd("restart", []string{"r"}, "重启 singctl-sub 守护服务 / Restart singctl-sub service", nil, func(cmd *cobra.Command, _ []string) error {
			if err := subhub.RestartService(); err != nil {
				return err
			}
			if !subhub.IsRunning() {
				return deploySubFromCmd(cmd)
			}
			logger.Success("SubHub 订阅服务已重启")
			return nil
		}),
		newCmd("status", nil, "查看 SubHub 运行状态与订阅地址 / Show SubHub service status and subscription URL", nil, func(cmd *cobra.Command, _ []string) error {
			cfg, _ := config.Load(resolveConfigFlag(cmd, configPath))
			sources, _ := subhub.NewStore(constant.SubStoreDir, constant.SubStoreFile).ListSources()
			if subhub.IsRunning() {
				if verStr := deploy.GetInstalledSubhubVersion(); verStr != "" {
					logger.Success("SubHub 订阅服务运行中 (v%s, 监听 http://%s)", verStr, subhub.DefaultListenAddr)
				} else {
					logger.Success("SubHub 订阅服务运行中 (监听 http://%s)", subhub.DefaultListenAddr)
				}
			} else {
				logger.Warn("SubHub 订阅服务当前未运行 (可执行 'singctl sr sub start' 启动)")
			}
			logger.Info("  ➜  已配置订阅源数量: %d", len(sources))
			if subURL := deploy.NewSubstore(cfg, "").GetSubscriptionURL(); subURL != "" {
				logger.Info("  ➜  客户端聚合订阅链接: %s", subURL)
			}
			return nil
		}),
		newCmd("rotate-key", nil, "轮换订阅访问密钥并同步更新 Caddy 路由 / Rotate subscription secret key and reload Caddy", nil, func(cmd *cobra.Command, _ []string) error {
			cfg, _ := config.Load(resolveConfigFlag(cmd, configPath))
			newKey, err := subhub.NewStore(constant.SubStoreDir, constant.SubStoreFile).RotateKey()
			if err != nil {
				return err
			}
			if cfg != nil {
				if err := deploy.SyncCaddyfile(cfg); err != nil {
					logger.Warn("同步更新 Caddyfile 路由警告: %v", err)
				}
			}
			logger.Success("订阅密钥已成功轮换！旧订阅链接已立即失效。")
			if subURL := deploy.NewSubstore(cfg, newKey).GetSubscriptionURL(); subURL != "" {
				logger.Info("  ➜  最新全平台订阅链接: %s", subURL)
			}
			return nil
		}),
	)
	return root
}
