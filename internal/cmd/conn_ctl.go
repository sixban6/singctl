//go:build !lite

// 文件职责：承载 `singctl sr conn-ctl` 隐藏子命令，委托 internal/deploy 执行本机连接明细与封禁/白名单 JSON RPC 控制。
package cmd

import (
	"fmt"
	"io"
	"os"

	"singctl/internal/deploy"

	"github.com/spf13/cobra"
)

func newServerConnCtlCmd(configPath string) *cobra.Command {
	return &cobra.Command{
		Use:    "conn-ctl <snapshot|close-proxy|kill-host|ban|unban|whitelist>",
		Short:  "Internal cluster JSON RPC endpoint for connection visibility and management",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPath, sub := resolveConfigFlag(cmd, configPath), args[0]
			payload, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			out, err := deploy.ExecuteLocalConnCLI(cmd.Context(), sub, payload, deploy.LocalConnCLIOptions{ConfigPath: resolvedPath})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(os.Stdout, string(out))
			return err
		},
	}
}
