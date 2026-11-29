// 文件职责：验证 singctl dns 双引擎子命令（switch / --engine 标志、拒绝 singbox 引擎）与 sing-box 生成器探测注入契约。
package cmd_test

import (
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/cmd"
	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/localdns"
	"singctl/internal/testkit"
)

func TestDNSCmd_SupportsSwitchAndDualEngineFlags(t *testing.T) {
	cfgPath := testkit.NewTempConfig(t, &config.Config{})
	dir := filepath.Dir(cfgPath)
	root := cmd.NewDNSCmd(cfgPath)

	switchCmd, _, err := root.Find([]string{"switch"})
	if err != nil || switchCmd == nil || switchCmd.Flags().Lookup("force-low-memory") == nil {
		t.Fatalf("dns switch lookup failed: %v %v", switchCmd, err)
	}
	for _, sub := range []string{"switch", "install", "start", "stop", "restart", "uninstall"} {
		sc, _, findErr := root.Find([]string{sub})
		if findErr != nil || sc == nil {
			t.Fatalf("expected 'dns %s': %v", sub, findErr)
		}
		if f := sc.Flags().Lookup("engine"); f == nil || strings.Contains(strings.ToLower(f.Usage), "singbox") {
			t.Fatalf("dns %s --engine invalid: %v", sub, f)
		}
	}

	root.SetArgs([]string{"switch", "--engine", "singbox"})
	if err := root.Execute(); err == nil {
		t.Fatal("expected 'dns switch --engine singbox' rejected")
	}

	reg := localdns.NewRegistry(&config.Config{DNS: config.ClientDNSConfig{Engine: constant.DNSEngineAuto}}, localdns.EngineDeps{
		AdGuardBinPath: filepath.Join(dir, "missing-agh"), SmartDNSBinPath: filepath.Join(dir, "missing-sd"),
	})
	probe := reg.MakeSingBoxProbe()
	if probe(constant.DNSEngineAdGuard, 5353) || probe(constant.DNSEngineSmartDNS, 5353) {
		t.Fatal("missing engines must report false")
	}
}
