// 文件职责：提供客户端 WebUI (`singctl web` / `singctl w`) 前后台启停、状态查询及单进程合体模式无缝兼容子命令。
package cmd

import (
	"context"
	"fmt"
	"os/signal"
	"syscall"

	"singctl/internal/daemon"
	"singctl/internal/logger"
	"singctl/internal/webui"

	"github.com/spf13/cobra"
)

// WebCmdDeps 显式注入 Web 子命令的后台状态与重启依赖（供离线单测驱动合体模式分支）。
type WebCmdDeps struct {
	Background webui.BackgroundDeps
}

// NewWebCmd 创建 Web 管理界面命令
func NewWebCmd(version string) *cobra.Command { return NewWebCmdWithDeps(version, WebCmdDeps{}) }

// NewWebCmdWithDeps 使用显式依赖创建 Web 管理界面命令。
func NewWebCmdWithDeps(version string, deps WebCmdDeps) *cobra.Command {
	var listen, password string
	var managed, noService, clearPassword, allowPublic bool

	root := newCmd("web", []string{"w"}, "网页  : 启动Web管理界面(简写singctl w)", nil, func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("未知子命令: %q (可用: start, stop, status)", args[0])
		}
		configPath := cmd.Flag("config").Value.String()
		opts := webui.Options{
			ConfigPath: configPath, Listen: listen, AllowPublicListen: allowPublic,
			Password: webui.ResolveWebPassword(password, configPath), Version: version,
		}
		if managed {
			cleanup, managedBy := webui.SetupManagedRuntime(opts)
			defer cleanup()
			opts.OnReady = func(actualListen string) { webui.WriteManagedReadyState(opts, actualListen, managedBy) }
			sigCtx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
			defer stopSig()
			return webui.New(opts).ServeContext(sigCtx)
		}
		logger.Info("前台运行中,按 Ctrl+C 停止;后台模式请使用: singctl web start")
		return webui.New(opts).ListenAndServe()
	})
	root.Long = "启动 SingCtl Web 管理界面,在浏览器中管理 sing-box、守护进程、Tailscale、防火墙和配置。\n\n" +
		"  singctl web                  # 前台运行(Ctrl+C 停止)\n  singctl web start            # 后台启动(支持系统服务托管)\n" +
		"  singctl web stop             # 停止后台 WebUI (简写 singctl w s)\n  singctl web status           # 查看后台运行状态"
	root.PersistentFlags().StringVarP(&listen, "listen", "l", ":8090", "监听地址（默认通配仅绑回环/内网/Tailscale，不暴露公网 WAN） / Listen address (default binds private/loopback/Tailscale only)")
	root.PersistentFlags().BoolVar(&allowPublic, "allow-public", false, "显式允许通配地址绑定公网接口（不推荐，亦可设 SINGCTL_WEB_ALLOW_PUBLIC=1）")
	root.PersistentFlags().StringVarP(&password, "password", "p", "", "访问口令(用户名固定 admin,留空则不鉴权) / Web UI password (username: admin)")
	root.Flags().BoolVar(&managed, "managed", false, "由 procd/systemd 系统服务托管运行（内部标志）")
	_ = root.Flags().MarkHidden("managed")

	mkOpts := func() webui.Options {
		cfgPath := root.Flag("config").Value.String()
		pw := webui.ResolveWebPassword(password, cfgPath)
		if clearPassword {
			pw = ""
		}
		return webui.Options{
			ConfigPath: cfgPath, Listen: listen, AllowPublicListen: allowPublic, Password: pw,
			NoService: noService, ClearPassword: clearPassword, Version: version,
		}
	}
	startCmd := newCmd("start", nil, "后台启动 WebUI / Start WebUI in background", nil, func(*cobra.Command, []string) error {
		if webui.IsBackgroundChild() {
			webui.InstallChildSignalCleanup()
			o := mkOpts()
			o.OnReady = func(actualListen string) { webui.ChildReadyWithOptions(o, actualListen) }
			return webui.New(o).ListenAndServe()
		}
		bg := deps.Background
		if bg.EmbeddedStatus == nil && bg.RestartDaemon == nil && bg.ServiceMgr == nil {
			return webui.StartBackground(mkOpts())
		}
		return webui.StartBackgroundWithDeps(mkOpts(), bg)
	})
	startCmd.Flags().BoolVar(&noService, "no-service", false, "禁用 procd/systemd 自动托管，仅以独立后台进程启动")
	startCmd.Flags().BoolVar(&clearPassword, "clear-password", false, "清空已保存的 0600 访问口令文件")

	bg := deps.Background
	root.AddCommand(
		startCmd,
		newCmd("stop", []string{"s"}, "停止后台 WebUI / Stop background WebUI", nil, func(*cobra.Command, []string) error {
			stopped, err := webui.StopWebWithDeps(bg)
			if err != nil {
				return err
			}
			if stopped {
				logger.Success("WebUI 已停止")
				return nil
			}
			if st, ok := webui.WebStatusWithDeps(bg); ok && st.Embedded {
				logger.Warn("WebUI 运行中 (内嵌于守护进程 pid=%d, 低内存单进程合体模式)；如需一并停止请执行: singctl dm stop", st.Pid)
				return nil
			}
			logger.Warn("WebUI 未在运行")
			return nil
		}),
		newCmd("restart", []string{"r"}, "平滑重启后台 WebUI / Restart background WebUI", nil, func(*cobra.Command, []string) error {
			if !webui.IsWebRunningOrManagedWithDeps(bg) {
				logger.Warn("WebUI 未在运行，请使用: singctl web start")
				return nil
			}
			st, _ := webui.WebStatusWithDeps(bg)
			if err := webui.RestartWebWithDeps(root.Flag("config").Value.String(), bg); err != nil {
				return err
			}
			if st.Embedded {
				logger.Success("已联动平滑重启合体守护进程与内嵌 WebUI")
			}
			return nil
		}),
		newCmd("status", []string{"st"}, "查看后台 WebUI 状态 / Show background WebUI status", nil, func(*cobra.Command, []string) error {
			st, running := webui.WebStatusWithDeps(bg)
			if !running {
				logger.Info("WebUI 未在后台运行 (启动: singctl web start)")
				return nil
			}
			switch {
			case st.Embedded:
				logger.Success("WebUI 运行中 (内嵌于守护进程 pid=%d, 低内存单进程合体模式)", st.Pid)
			case st.ManagedBy != "" && st.Pid > 0:
				logger.Success("WebUI 后台运行中 (%s 系统服务托管, pid=%d)", st.ManagedBy, st.Pid)
			case st.ManagedBy != "":
				logger.Success("WebUI 后台运行中 (%s 系统服务托管)", st.ManagedBy)
			default:
				logger.Success("WebUI 后台运行中 (pid=%d)", st.Pid)
			}
			for _, u := range webui.ListenURLs(st.Listen) {
				logger.Info("  ➜  http://%s", u)
			}
			if st.Embedded {
				logger.Info("日志: %s   状态: %s", daemon.GetDaemonLogPath(), daemon.GetWebEmbeddedPath())
			} else {
				logger.Info("日志: %s   状态: %s", webui.WebLogPath(), webui.WebStatePath())
			}
			return nil
		}),
	)
	return root
}
