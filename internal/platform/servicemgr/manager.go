// 文件职责：提供面向宿主服务管理器（systemd / OpenWrt procd）的统一适配契约，底层执行委托 common/execx 与 common/sysinfo。
package servicemgr

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"singctl/internal/common/execx"
	"singctl/internal/common/sysinfo"
)

const (
	defaultActionTimeout = 25 * time.Second
	defaultProbeTimeout  = execx.DefaultProbeTimeout
)

type InitKind string

const (
	InitUnknown InitKind = "unknown"
	InitSystemd InitKind = "systemd"
	InitProcd   InitKind = "procd"
)

type HostInfo struct {
	OS        string
	IsOpenWrt bool
	Kind      InitKind
}

type (
	CmdRunner     = execx.Runner
	DefaultRunner = execx.DefaultRunner
)

func wrapCmdErr(op string, out []byte, err error) error {
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return fmt.Errorf("%s: %w (%s)", op, err, msg)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func writeUnitFile(path, body, dirErrLabel string, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("%s %s: %w", dirErrLabel, dir, err)
		}
	}
	if err := os.WriteFile(path, []byte(body), perm); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

type UnitSpec struct {
	Name, SystemdPath, SystemdBody, ProcdPath, ProcdBody string
	Env                                                  map[string]string
	BootOnly                                             bool
}

type Manager interface {
	Kind() InitKind
	Start(ctx context.Context, name string) error
	Stop(ctx context.Context, name string) error
	Restart(ctx context.Context, name string) error
	Reload(ctx context.Context, name string) error
	ReloadOrRestart(ctx context.Context, name string) error
	Enable(ctx context.Context, name string) error
	Disable(ctx context.Context, name string) error
	DaemonReload(ctx context.Context) error
	IsActive(ctx context.Context, name string) bool
	IsEnabled(ctx context.Context, name string) bool
	InstallUnit(ctx context.Context, spec UnitSpec) error
	RemoveUnit(ctx context.Context, spec UnitSpec) error
}

// UnitInspector 是可选正交能力接口，提供 systemd 单元属性探测与 failed 状态重置。
type UnitInspector interface {
	ShowProperties(ctx context.Context, timeout time.Duration, name string, props ...string) (map[string]string, error)
	ResetFailed(ctx context.Context, name string) error
}

var unitNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*$`)

func ValidateUnitName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name || strings.Contains(trimmed, "..") || !unitNameRe.MatchString(trimmed) {
		return fmt.Errorf("invalid service unit name: %q", name)
	}
	return nil
}

func IsOpenWrt() bool { return sysinfo.IsOpenWrt() }

func DetectHost() HostInfo {
	info := HostInfo{OS: runtime.GOOS, IsOpenWrt: IsOpenWrt(), Kind: InitUnknown}
	if runtime.GOOS != "linux" {
		return info
	}
	if info.IsOpenWrt {
		if _, err := os.Stat("/etc/rc.common"); err == nil {
			info.Kind = InitProcd
			return info
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if _, err := exec.LookPath("systemctl"); err == nil {
			info.Kind = InitSystemd
		}
	}
	return info
}

func Detect(runner CmdRunner) Manager {
	host := DetectHost()
	switch host.Kind {
	case InitProcd:
		return NewProcd(runner, "")
	case InitSystemd:
		return NewSystemd(runner)
	default:
		if runtime.GOOS == "linux" && !host.IsOpenWrt {
			return NewSystemd(runner)
		}
		return NewNoop()
	}
}

type NoopManager struct{ osName string }

func NewNoop() *NoopManager { return &NoopManager{osName: cmp.Or(runtime.GOOS, "unknown")} }
func (n *NoopManager) unsupportedErr(action, name string) error {
	return fmt.Errorf("service %s for %q is unsupported on host OS %s", action, name, n.osName)
}
func (n *NoopManager) Kind() InitKind { return InitUnknown }
func (n *NoopManager) Start(_ context.Context, name string) error {
	return n.unsupportedErr("start", name)
}
func (n *NoopManager) Stop(_ context.Context, name string) error {
	return n.unsupportedErr("stop", name)
}
func (n *NoopManager) Restart(_ context.Context, name string) error {
	return n.unsupportedErr("restart", name)
}
func (n *NoopManager) Reload(_ context.Context, name string) error {
	return n.unsupportedErr("reload", name)
}
func (n *NoopManager) ReloadOrRestart(_ context.Context, name string) error {
	return n.unsupportedErr("reload-or-restart", name)
}
func (n *NoopManager) Enable(_ context.Context, name string) error {
	return n.unsupportedErr("enable", name)
}
func (n *NoopManager) Disable(_ context.Context, name string) error {
	return n.unsupportedErr("disable", name)
}
func (n *NoopManager) DaemonReload(context.Context) error     { return nil }
func (n *NoopManager) IsActive(context.Context, string) bool  { return false }
func (n *NoopManager) IsEnabled(context.Context, string) bool { return false }
func (n *NoopManager) InstallUnit(_ context.Context, s UnitSpec) error {
	return n.unsupportedErr("install-unit", s.Name)
}
func (n *NoopManager) RemoveUnit(context.Context, UnitSpec) error { return nil }
