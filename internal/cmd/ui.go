//go:build !lite

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"singctl/internal/config"
	"singctl/internal/deploy"
	"singctl/internal/logger"
	"singctl/internal/serverweb"

	"github.com/spf13/cobra"
)

// NewServerWebCmd 创建服务端专用 Web 管理后台命令 (`singctl sr ui`)。
func NewServerWebCmd(configPath string, version ...string) *cobra.Command {
	ver := "dev"
	if len(version) > 0 && strings.TrimSpace(version[0]) != "" {
		ver = strings.TrimSpace(version[0])
	}
	var listen, adminPath, username, password string
	mkOpts := func(c *cobra.Command) serverweb.Options {
		resolvedCfg := resolveConfigFlag(c, configPath)
		effListen := strings.TrimSpace(listen)
		if effListen == "" {
			effListen = serverweb.DefaultListenAddr
			if cfg, err := config.Load(resolvedCfg); err == nil && cfg != nil && cfg.Server.GetWebAdminPort() > 0 {
				effListen = fmt.Sprintf("127.0.0.1:%d", cfg.Server.GetWebAdminPort())
			}
		}
		u, p := resolveServerUICreds(resolvedCfg, username, password)
		return serverweb.Options{ConfigPath: resolvedCfg, Listen: effListen, Username: u, Password: p, Version: ver}
	}

	root := newCmd("ui", []string{"web", "panel"}, "控制台: 管理服务端专用 Web 管理后台 (仅监听本地回环 + Caddy HTTPS 鉴权)", nil, func(c *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("未知子命令: %q (可用: start, stop, restart, status, unban)", args[0])
		}
		o := mkOpts(c)
		logger.Info("服务端管理后台启动: http://%s%s (账号: %s)", o.Listen, adminPath, o.Username)
		return serverweb.New(o).ListenAndServe()
	})
	root.PersistentFlags().StringVarP(&listen, "listen", "l", "", "监听地址 (默认从配置文件 server.web_admin.port 读取，通常为 127.0.0.1:8092)")
	root.PersistentFlags().StringVar(&adminPath, "path", "", "挂载前缀路径 (例如 /adm-xxxxxx)")
	root.PersistentFlags().StringVarP(&username, "username", "u", "", "管理员账号 (默认读取 singctl.yaml 中的 server.web_admin.username)")
	root.PersistentFlags().StringVarP(&password, "password", "p", "", "管理员密码 (默认读取或自动生成 0600 密码并持久化至 singctl.yaml)")

	root.AddCommand(
		newCmd("start", nil, "安装并启动 singctl-ui 守护服务 / Install and start singctl-ui service", nil, func(c *cobra.Command, _ []string) error {
			o := mkOpts(c)
			if err := serverweb.InstallService(o.ConfigPath); err != nil {
				return err
			}
			logger.Success("服务端管理面板 (singctl-ui) 已启动")
			printServerUIAccessSummary(o)
			return nil
		}),
		newCmd("restart", []string{"r"}, "重启 singctl-ui 守护服务 / Restart singctl-ui service", nil, func(c *cobra.Command, _ []string) error {
			o := mkOpts(c)
			if err := serverweb.RestartService(); err != nil {
				return err
			}
			if !serverweb.IsRunning(o.ConfigPath) {
				if err := serverweb.InstallService(o.ConfigPath); err != nil {
					return err
				}
			}
			logger.Success("服务端管理面板 (singctl-ui) 已重启")
			printServerUIAccessSummary(o)
			return nil
		}),
		newCmd("stop", nil, "停止 singctl-ui 守护服务 / Stop singctl-ui service", nil, func(*cobra.Command, []string) error {
			if err := serverweb.StopService(); err != nil {
				return err
			}
			logger.Success("服务端管理面板 (singctl-ui) 已停止")
			return nil
		}),
		newCmd("status", nil, "查看 singctl-ui 运行状态与访问地址 / Show singctl-ui service status", nil, func(c *cobra.Command, _ []string) error {
			resolvedCfg := resolveConfigFlag(c, configPath)
			if !serverweb.IsRunning(resolvedCfg) {
				logger.Warn("服务端管理面板 (singctl-ui) 当前未运行 (可执行 'singctl sr ui start' 启动)")
				return nil
			}
			logger.Success("服务端管理面板 (singctl-ui) 运行中")
			if cfg, err := config.Load(resolvedCfg); err == nil && cfg != nil {
				logger.Info("  ➜  本地监听: http://127.0.0.1:%d", cfg.Server.GetWebAdminPort())
				if domain := serverUIDomain(cfg); domain != "" && cfg.Server.GetWebAdminPath() != "" {
					logger.Success("  ➜  HTTPS 面板专属访问地址: https://%s%s/", domain, cfg.Server.GetWebAdminPath())
				}
				logger.Info("  ➜  管理员账号: %s", cfg.Server.GetWebAdminUsername())
			}
			return nil
		}),
		newServerWebUnbanCmd(configPath),
	)
	return root
}

func serverUIDomain(cfg *config.Config) string {
	if d := cfg.Server.GetSubstoreDomain(); d != "" {
		return d
	}
	return cfg.Server.GetNodeDomain()
}

func resolveServerUICreds(cfgPath, username, password string) (string, string) {
	if username != "" && password != "" {
		return username, password
	}
	if cfg, err := config.Load(cfgPath); err == nil && cfg != nil {
		if cfg.Server.EnsureWebAdminCredentials() {
			_ = config.Save(cfgPath, cfg)
		}
		if username == "" {
			username = cfg.Server.GetWebAdminUsername()
		}
		if password == "" {
			password = cfg.Server.GetWebAdminPassword()
		}
	}
	if username == "" {
		username = "admin"
	}
	return username, password
}

func printServerUIAccessSummary(o serverweb.Options) {
	cfg, err := config.Load(o.ConfigPath)
	if err != nil || cfg == nil {
		return
	}
	if err := deploy.SyncCaddyfile(cfg); err != nil {
		logger.Warn("同步 Caddy 路由失败 (非致命): %v", err)
	}
	if domain, adminPath := serverUIDomain(cfg), cfg.Server.GetWebAdminPath(); domain != "" && adminPath != "" {
		logger.Success("  ➜  HTTPS 面板专属访问地址: https://%s%s/", domain, adminPath)
	}
	logger.Info("  ➜  管理员账号: %s", o.Username)
	if o.Password != "" && cfg.Server.WebAdmin.PasswordPendingAck && !config.IsHashedPassword(o.Password) {
		logger.Info("  ➜  管理密码: %s", o.Password)
		logger.Info("  ➜  此密码在你于面板确认已保存之前才会显示。请写入密码管理器，终端记录和截图都会留下它。")
	}
}

func newServerWebUnbanCmd(configPath string) *cobra.Command {
	return newCmd("unban [IP|all]", nil, "解封被限制登录的 IP (默认解封全部) / Unban locked IP address (default all)", nil, func(cmd *cobra.Command, args []string) error {
		targetIP := "all"
		if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
			targetIP = strings.TrimSpace(args[0])
		}
		resolvedConfig := resolveConfigFlag(cmd, configPath)
		port, adminUser, adminPass := 8092, "", ""
		if cfg, err := config.Load(resolvedConfig); err == nil && cfg != nil {
			port, adminUser, adminPass = cfg.Server.GetWebAdminPort(), cfg.Server.GetWebAdminUsername(), cfg.Server.GetWebAdminPassword()
		} else if err != nil {
			logger.Warn("读取配置失败，尝试直接清理本地持久化封禁记录: %v", err)
		}
		banFile := serverweb.ResolveBanFilePath(resolvedConfig)
		cliToken := ""
		if rawTok, err := os.ReadFile(serverweb.ResolveCLITokenPath(resolvedConfig)); err == nil {
			cliToken = strings.TrimSpace(string(rawTok))
		}
		bodyBytes, _ := json.Marshal(map[string]string{"ip": targetIP})
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/server/unban", port), bytes.NewReader(bodyBytes))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if cliToken != "" {
			req.Header.Set("Authorization", "Bearer "+cliToken)
		} else if adminPass != "" && !config.IsHashedPassword(adminPass) {
			req.SetBasicAuth(adminUser, adminPass)
		}
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			if fErr := serverweb.UnbanPersistedIP(banFile, targetIP); fErr == nil {
				logger.Success("服务端管理面板当前未连接，已直接清理本地封禁文件 (%s)", targetIP)
				return nil
			}
			logger.Warn("向服务端管理面板发送解封请求失败: %v", err)
			logger.Info("提示: 重启服务可直接重置全部封禁: singctl sr ui restart")
			return nil
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			logger.Success("已成功解封 IP: %s", targetIP)
		} else {
			_ = serverweb.UnbanPersistedIP(banFile, targetIP)
			logger.Warn("在线解封响应状态 %s，已同步清理磁盘封禁记录；如仍受限可执行 singctl sr ui restart", resp.Status)
		}
		return nil
	})
}

func installServerUIService(cfgPath string) error { return serverweb.InstallService(cfgPath) }
func uninstallServerUIService() error          { return serverweb.UninstallService() }
func restartServerUIService() error            { return serverweb.RestartService() }
func isServerUIServiceRunning(cfgPath string) bool { return serverweb.IsRunning(cfgPath) }
