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

const defaultProcdDir = "/etc/init.d"

type ProcdManager struct {
	runner  CmdRunner
	initDir string
}

func NewProcd(runner CmdRunner, initDir string) *ProcdManager {
	return &ProcdManager{runner: execx.Active(runner), initDir: cmp.Or(strings.TrimSpace(initDir), defaultProcdDir)}
}

func (m *ProcdManager) Kind() InitKind { return InitProcd }
func (m *ProcdManager) scriptPath(n string) string {
	return filepath.Join(m.initDir, strings.TrimSuffix(n, ".service"))
}
func (m *ProcdManager) rcdDir() string { return filepath.Join(filepath.Dir(m.initDir), "rc.d") }

func (m *ProcdManager) runScript(ctx context.Context, name, verb string, idempotentOnMissing bool) error {
	if err := ValidateUnitName(name); err != nil {
		return err
	}
	script := m.scriptPath(name)
	if _, err := os.Stat(script); err != nil {
		if idempotentOnMissing && os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if out, err := m.runner.CombinedOutput(ctx, defaultActionTimeout, script, verb); err != nil {
		return wrapCmdErr(script+" "+verb, out, err)
	}
	return nil
}

func (m *ProcdManager) Start(ctx context.Context, name string) error {
	return m.runScript(ctx, name, "start", false)
}
func (m *ProcdManager) Stop(ctx context.Context, name string) error {
	return m.runScript(ctx, name, "stop", true)
}
func (m *ProcdManager) Restart(ctx context.Context, name string) error {
	return m.runScript(ctx, name, "restart", true)
}
func (m *ProcdManager) Enable(ctx context.Context, name string) error {
	return m.runScript(ctx, name, "enable", false)
}
func (m *ProcdManager) Disable(ctx context.Context, name string) error {
	return m.runScript(ctx, name, "disable", true)
}
func (m *ProcdManager) DaemonReload(context.Context) error { return nil }
func (m *ProcdManager) ReloadOrRestart(ctx context.Context, name string) error {
	return m.Reload(ctx, name)
}

func (m *ProcdManager) Reload(ctx context.Context, name string) error {
	if m.runScript(ctx, name, "reload", false) == nil {
		return nil
	}
	return m.Restart(ctx, name)
}

func (m *ProcdManager) IsActive(ctx context.Context, name string) bool {
	if ValidateUnitName(name) != nil {
		return false
	}
	script := m.scriptPath(name)
	if _, err := os.Stat(script); err != nil {
		return false
	}
	out, err := m.runner.CombinedOutput(ctx, defaultProbeTimeout, script, "status")
	return err == nil && strings.Contains(strings.ToLower(string(out)), "running")
}

func (m *ProcdManager) IsEnabled(_ context.Context, name string) bool {
	if ValidateUnitName(name) != nil {
		return false
	}
	if _, err := os.Stat(m.scriptPath(name)); err != nil {
		return false
	}
	matches, err := filepath.Glob(filepath.Join(m.rcdDir(), "S[0-9][0-9]"+strings.TrimSuffix(name, ".service")))
	return err == nil && len(matches) > 0
}

func (m *ProcdManager) InstallUnit(ctx context.Context, spec UnitSpec) error {
	if err := ValidateUnitName(spec.Name); err != nil {
		return err
	}
	renderedBody, err := RenderProcdBody(spec)
	if err != nil {
		return err
	}
	script := cmp.Or(strings.TrimSpace(spec.ProcdPath), m.scriptPath(spec.Name))
	if err := writeUnitFile(script, renderedBody, "create init dir", 0755); err != nil {
		return err
	}
	_ = m.runner.Run(ctx, defaultActionTimeout, script, "enable")
	if spec.BootOnly {
		return nil
	}
	if out, err := m.runner.CombinedOutput(ctx, defaultActionTimeout, script, "restart"); err != nil {
		return wrapCmdErr("restart "+script, out, err)
	}
	return nil
}

func (m *ProcdManager) RemoveUnit(ctx context.Context, spec UnitSpec) error {
	if err := ValidateUnitName(spec.Name); err != nil {
		return err
	}
	script := cmp.Or(strings.TrimSpace(spec.ProcdPath), m.scriptPath(spec.Name))
	if _, err := os.Stat(script); err == nil {
		_ = m.runner.Run(ctx, defaultActionTimeout, script, "stop")
		_ = m.runner.Run(ctx, defaultActionTimeout, script, "disable")
	}
	if links, err := filepath.Glob(filepath.Join(m.rcdDir(), "[SK][0-9][0-9]"+strings.TrimSuffix(spec.Name, ".service"))); err == nil {
		for _, link := range links {
			_ = os.Remove(link)
		}
	}
	if err := os.Remove(script); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", script, err)
	}
	return nil
}
