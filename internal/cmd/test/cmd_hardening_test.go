//go:build !lite

// 文件职责：验证全量 CLI 命令树无标志位冲突、内部配置迁移命令与舰队位置参数解析。
package cmd_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"singctl/configs"
	"singctl/internal/cmd"
	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

func TestFullCLICommandTree_NoFlagPanics_And_InternalMigrate(t *testing.T) {
	cfgPath := testkit.NewTempConfigYAML(t, "hy2:\n  up: 35\n  down: 220\n")
	tplPath := filepath.Join(filepath.Dir(cfgPath), "template.yaml")
	testkit.WriteFile0600(t, tplPath, configs.ClientConfigYAML)

	root := &cobra.Command{Use: "singctl"}
	root.PersistentFlags().StringP("config", "c", cfgPath, "config file")
	root.AddCommand(
		cmd.NewServerCmd(cfgPath, "v1.14.135"), cmd.NewFleetCmd(cfgPath), cmd.NewReinstallServerCmd(cfgPath),
		cmd.NewCfTokenCmd(cfgPath), cmd.NewSingboxCommand(cfgPath), cmd.NewDNSCmd(cfgPath), cmd.NewGFWCmd(),
		cmd.NewNetCmd(cfgPath), cmd.NewWebCmd("v1.14.135"), cmd.NewTailscaleCmd(cfgPath), cmd.NewDoctorCmd(cfgPath),
		cmd.NewInfoCommand("v1.14.135"), cmd.NewUpdateCmd(cfgPath, "v1.14.135"),
		cmd.NewVersionCmd("v1.14.135", "2026-05-01", "abcdef0"), cmd.NewDaemonCommand("v1.14.135"),
		cmd.NewTerminalCmd(cfgPath), cmd.NewSSHCmd(), cmd.NewFirewallCmd(), cmd.NewUtilCmd(), cmd.NewInternalMigrateCmd(),
	)

	root.SetArgs([]string{"version"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	migErrCmd := cmd.NewInternalMigrateCmd()
	migErrCmd.SetArgs([]string{})
	if err := migErrCmd.Execute(); err == nil {
		t.Fatal("expected internal-migrate without flags to error")
	}

	root.SetArgs([]string{"internal-migrate", "--config", cfgPath, "--template", tplPath})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if migrated, err := os.ReadFile(cfgPath); err != nil || !strings.Contains(string(migrated), "up: 35") || !strings.Contains(string(migrated), "down: 220") {
		t.Fatalf("migrated:\n%s err=%v", string(migrated), err)
	}

	var bs, bs2 fleet.BootstrapInput
	cmd.ApplyPositionalFleetNewArgs([]string{"root@203.0.113.10:2222"}, &bs, false, false)
	cmd.ApplyPositionalFleetNewArgs([]string{"jp1", "jp1.example.com:15500"}, &bs2, false, false)
	if bs.Host != "203.0.113.10" || bs.Port != 2222 || bs.User != "root" || bs2.ID != "jp1" || bs2.Host != "jp1.example.com" || bs2.Port != 15500 {
		t.Fatalf("positional parse mismatch: %+v %+v", bs, bs2)
	}
}
