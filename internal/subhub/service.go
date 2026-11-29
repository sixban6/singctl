package subhub

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"singctl/internal/constant"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
	"strings"
	"time"
)

const ServiceName = "singctl-sub"

func subhubUnitSpec(exePath, cfgPath string) servicemgr.UnitSpec {
	return servicemgr.UnitSpec{
		Name:        ServiceName,
		SystemdPath: cmp.Or(constant.SubHubSystemdService, "/etc/systemd/system/singctl-sub.service"),
		SystemdBody: fmt.Sprintf("[Unit]\nDescription=SingCtl Native Subscription Aggregation Engine (SubHub)\nAfter=network.target\n\n[Service]\nType=simple\nUser=root\nExecStart=%s -c %s sr sub --listen %s\nRestart=always\nRestartSec=3\nNoNewPrivileges=true\nPrivateTmp=true\nLimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n", exePath, cfgPath, DefaultListenAddr),
		ProcdPath:   cmp.Or(constant.SubHubInitdScript, "/etc/init.d/singctl-sub"),
		ProcdBody:   fmt.Sprintf("#!/bin/sh /etc/rc.common\n\nSTART=98\nSTOP=10\nUSE_PROCD=1\n\nstart_service() {\n    procd_open_instance\n    procd_set_param command %s -c %s sr sub --listen %s\n    procd_set_param respawn\n    procd_set_param stdout 1\n    procd_set_param stderr 1\n    procd_close_instance\n}\n", exePath, cfgPath, DefaultListenAddr),
	}
}

// InstallService installs, enables, and starts the singctl-sub service.
func InstallService(cfgPath string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("singctl-sub service installation is only supported on Linux (current: %s)", runtime.GOOS)
	}
	exePath, err := updater.ResolveExecutablePath()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	if realExe, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = updater.SanitizeExecutablePath(realExe)
	}
	absCfg := cmp.Or(strings.TrimSpace(cfgPath), "/etc/singctl/singctl.yaml")
	if resolved, err := filepath.Abs(absCfg); err == nil {
		absCfg = resolved
	}
	if err := os.MkdirAll(constant.SubStoreDir, 0755); err != nil {
		return fmt.Errorf("create %s: %w", constant.SubStoreDir, err)
	}
	if _, err := NewStore(constant.SubStoreDir, constant.SubStoreFile).EnsureKey(); err != nil {
		return fmt.Errorf("ensure subscription key: %w", err)
	}
	if err := servicemgr.Detect(nil).InstallUnit(context.Background(), subhubUnitSpec(exePath, absCfg)); err != nil {
		return err
	}
	waitForReady(3 * time.Second)
	return nil
}

// StopService stops the singctl-sub service.
func StopService() error { return servicemgr.Detect(nil).Stop(context.Background(), ServiceName) }

// RestartService restarts the singctl-sub service if installed.
func RestartService() error {
	spec := subhubUnitSpec("", "")
	if servicemgr.IsOpenWrt() {
		if _, err := os.Stat(spec.ProcdPath); err != nil {
			return nil
		}
		return servicemgr.NewProcd(nil, filepath.Dir(spec.ProcdPath)).Restart(context.Background(), ServiceName)
	}
	if _, err := os.Stat(spec.SystemdPath); err != nil {
		return nil
	}
	return servicemgr.NewSystemd(nil).Restart(context.Background(), ServiceName)
}

// UninstallService stops and removes the singctl-sub service and optionally /etc/sub-store.
func UninstallService(removeData bool) error {
	if runtime.GOOS == "linux" {
		_ = servicemgr.Detect(nil).RemoveUnit(context.Background(), subhubUnitSpec("", ""))
	}
	if removeData && constant.SubStoreDir != "" {
		if err := os.RemoveAll(constant.SubStoreDir); err != nil {
			return fmt.Errorf("remove %s: %w", constant.SubStoreDir, err)
		}
	}
	return nil
}
func checkLocalHealthz(timeout time.Duration) bool {
	resp, err := (&http.Client{Timeout: timeout}).Get("http://" + DefaultListenAddr + "/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// IsRunning checks whether SubHub is active via systemd or responding on 127.0.0.1:3001/healthz.
func IsRunning() bool {
	if runtime.GOOS == "linux" && !servicemgr.IsOpenWrt() {
		if servicemgr.NewSystemd(nil).IsActive(context.Background(), ServiceName) {
			return true
		}
	}
	return checkLocalHealthz(1200 * time.Millisecond)
}
func waitForReady(maxWait time.Duration) {
	for deadline := time.Now().Add(maxWait); time.Now().Before(deadline); time.Sleep(150 * time.Millisecond) {
		if checkLocalHealthz(500 * time.Millisecond) {
			return
		}
	}
}
