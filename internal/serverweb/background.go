// 文件职责：管理 singctl-ui 后台 systemd 单元安装、重启、卸载、就绪探测及旧版守护进程平滑清理。
package serverweb

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/config"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/updater"
)

const (
	ServiceName       = "singctl-ui"
	DefaultListenAddr = "127.0.0.1:8092"
	systemdUnitPath   = "/etc/systemd/system/singctl-ui.service"
	legacyUnitPath    = "/etc/systemd/system/singctl-serverweb.service"
	legacyStatePath   = "/tmp/singctl-serverweb.pid"
	legacyLogPath     = "/tmp/singctl-serverweb.log"
)

func defaultSystemdMgr() servicemgr.Manager {
	return servicemgr.NewSystemd(execx.DefaultRunner{})
}

// InstallService installs, enables and starts the singctl-ui systemd service.
func InstallService(cfgPath string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("singctl-ui service installation is only supported on Linux (current: %s)", runtime.GOOS)
	}
	cleanupLegacyProcessAndUnit()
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
	content := fmt.Sprintf(`[Unit]
Description=SingCtl Server Admin UI
After=network.target caddy.service

[Service]
Type=simple
User=root
ExecStart=%s -c %s sr ui
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, exePath, absCfg)

	if err := defaultSystemdMgr().InstallUnit(context.Background(), servicemgr.UnitSpec{
		Name: ServiceName, SystemdPath: systemdUnitPath, SystemdBody: content,
	}); err != nil {
		return err
	}
	waitForReady(resolveListenAddr(absCfg), 3*time.Second)
	return nil
}

// StopService stops the singctl-ui systemd service and cleans up any legacy process.
func StopService() error {
	cleanupLegacyProcessAndUnit()
	if _, err := os.Stat(systemdUnitPath); err != nil {
		return nil
	}
	return defaultSystemdMgr().Stop(context.Background(), ServiceName)
}

// RestartService restarts the singctl-ui systemd service if installed.
func RestartService() error {
	cleanupLegacyProcessAndUnit()
	if _, err := os.Stat(systemdUnitPath); err != nil {
		return nil
	}
	return defaultSystemdMgr().Restart(context.Background(), ServiceName)
}

// UninstallService stops and removes the singctl-ui systemd service.
func UninstallService() error {
	cleanupLegacyProcessAndUnit()
	if runtime.GOOS == "linux" {
		_ = defaultSystemdMgr().RemoveUnit(context.Background(), servicemgr.UnitSpec{Name: ServiceName, SystemdPath: systemdUnitPath})
	}
	return nil
}

// IsRunning checks whether singctl-ui is active via systemd or listening on its configured address.
func IsRunning(cfgPath ...string) bool {
	if runtime.GOOS == "linux" && defaultSystemdMgr().IsActive(context.Background(), ServiceName) {
		return true
	}
	cfg := ""
	if len(cfgPath) > 0 {
		cfg = cfgPath[0]
	}
	conn, err := net.DialTimeout("tcp", resolveListenAddr(cfg), 800*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func resolveListenAddr(cfgPath string) string {
	if cfgPath != "" {
		if cfg, err := config.Load(cfgPath); err == nil && cfg != nil {
			return fmt.Sprintf("127.0.0.1:%d", cfg.Server.GetWebAdminPort())
		}
	}
	return DefaultListenAddr
}

func waitForReady(listenAddr string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", listenAddr, 300*time.Millisecond); err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func cleanupLegacyProcessAndUnit() {
	if runtime.GOOS == "linux" {
		if _, err := os.Stat(legacyUnitPath); err == nil {
			_ = defaultSystemdMgr().RemoveUnit(context.Background(), servicemgr.UnitSpec{
				Name: "singctl-serverweb.service", SystemdPath: legacyUnitPath,
			})
		}
	}
	if data, err := os.ReadFile(legacyStatePath); err == nil {
		var st struct {
			Pid int `json:"pid"`
		}
		if json.Unmarshal(data, &st) == nil && st.Pid > 0 {
			if proc, err := os.FindProcess(st.Pid); err == nil {
				_ = proc.Signal(syscall.SIGTERM)
				for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
					if proc.Signal(syscall.Signal(0)) != nil {
						break
					}
				}
				_ = proc.Kill()
			}
		}
		_ = os.Remove(legacyStatePath)
	}
	_ = os.Remove(legacyLogPath)
}
