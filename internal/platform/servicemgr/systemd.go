package servicemgr

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"singctl/internal/common/execx"
)

const defaultSystemdDir = "/etc/systemd/system"

type SystemdManager struct {
	runner  CmdRunner
	unitDir string
}

func NewSystemd(runner CmdRunner) *SystemdManager {
	return NewSystemdWithDir(runner, defaultSystemdDir)
}
func NewSystemdWithDir(runner CmdRunner, unitDir string) *SystemdManager {
	return &SystemdManager{runner: execx.Active(runner), unitDir: cmp.Or(strings.TrimSpace(unitDir), defaultSystemdDir)}
}

func (m *SystemdManager) Kind() InitKind { return InitSystemd }

func (m *SystemdManager) unitFilePath(name string) string {
	if !strings.HasSuffix(name, ".service") {
		name += ".service"
	}
	return filepath.Join(m.unitDir, name)
}

func (m *SystemdManager) hasLocalUnitOverride(name string) bool {
	if m.unitDir == "" || m.unitDir == defaultSystemdDir {
		return false
	}
	_, err := os.Stat(m.unitFilePath(name))
	return err != nil
}

func (m *SystemdManager) runAction(ctx context.Context, verb, name string) error {
	if err := ValidateUnitName(name); err != nil {
		return err
	}
	if (verb == "stop" || verb == "restart") && m.hasLocalUnitOverride(name) {
		return nil
	}
	if err := m.runner.Run(ctx, defaultActionTimeout, "systemctl", verb, name); err != nil {
		return fmt.Errorf("systemctl %s %s: %w", verb, name, err)
	}
	return nil
}

func (m *SystemdManager) Start(ctx context.Context, name string) error {
	return m.runAction(ctx, "start", name)
}
func (m *SystemdManager) Stop(ctx context.Context, name string) error {
	return m.runAction(ctx, "stop", name)
}
func (m *SystemdManager) Restart(ctx context.Context, name string) error {
	return m.runAction(ctx, "restart", name)
}
func (m *SystemdManager) Reload(ctx context.Context, name string) error {
	return m.runAction(ctx, "reload", name)
}
func (m *SystemdManager) ReloadOrRestart(ctx context.Context, name string) error {
	return m.runAction(ctx, "reload-or-restart", name)
}
func (m *SystemdManager) Enable(ctx context.Context, name string) error {
	return m.runAction(ctx, "enable", name)
}
func (m *SystemdManager) Disable(ctx context.Context, name string) error {
	return m.runAction(ctx, "disable", name)
}
func (m *SystemdManager) ResetFailed(ctx context.Context, name string) error {
	return m.runAction(ctx, "reset-failed", name)
}

func (m *SystemdManager) DaemonReload(ctx context.Context) error {
	if out, err := m.runner.CombinedOutput(ctx, defaultActionTimeout, "systemctl", "daemon-reload"); err != nil {
		return wrapCmdErr("systemctl daemon-reload", out, err)
	}
	return nil
}

func (m *SystemdManager) IsActive(ctx context.Context, name string) bool {
	return ValidateUnitName(name) == nil && m.runner.Run(ctx, defaultProbeTimeout, "systemctl", "is-active", "--quiet", name) == nil
}

func (m *SystemdManager) InstallUnit(ctx context.Context, spec UnitSpec) error {
	if err := ValidateUnitName(spec.Name); err != nil {
		return err
	}
	renderedBody, err := RenderSystemdBody(spec)
	if err != nil {
		return err
	}
	unitPath := cmp.Or(strings.TrimSpace(spec.SystemdPath), m.unitFilePath(spec.Name))
	if err := writeUnitFile(unitPath, renderedBody, "create unit dir", 0644); err != nil {
		return err
	}
	if err := m.DaemonReload(ctx); err != nil {
		return err
	}
	_ = m.Enable(ctx, spec.Name)
	if spec.BootOnly {
		return nil
	}
	return m.Restart(ctx, spec.Name)
}

func (m *SystemdManager) RemoveUnit(ctx context.Context, spec UnitSpec) error {
	if err := ValidateUnitName(spec.Name); err != nil {
		return err
	}
	_ = m.runAction(ctx, "stop", spec.Name)
	_ = m.runAction(ctx, "disable", spec.Name)
	unitPath := cmp.Or(strings.TrimSpace(spec.SystemdPath), m.unitFilePath(spec.Name))
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", unitPath, err)
	}
	_ = m.DaemonReload(ctx)
	return nil
}
