// 文件职责：提供 systemd 批量状态探测（show）、属性查询及立即启停（enable/disable --now）受控扩展能力。
package servicemgr

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type UnitStatus struct {
	ID, PID, ActiveEnterTimestamp string
	Running                       bool
}

var systemdPropNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)

func ParseSystemdShowBatch(raw string) map[string]UnitStatus {
	out := make(map[string]UnitStatus)
	var curUnit string
	var curSnap UnitStatus
	flush := func() {
		if curUnit != "" {
			curSnap.ID = curUnit
			out[curUnit] = curSnap
		}
		curUnit, curSnap = "", UnitStatus{}
	}
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k, v = strings.TrimSpace(k), strings.TrimSpace(v); k {
		case "Id":
			curUnit = strings.TrimSuffix(v, ".service")
		case "ActiveState":
			curSnap.Running = v == "active"
		case "MainPID":
			if v != "" && v != "0" {
				curSnap.PID = v
			}
		case "ActiveEnterTimestamp":
			if v != "" && v != "n/a" {
				curSnap.ActiveEnterTimestamp = v
			}
		}
	}
	flush()
	return out
}

func (m *SystemdManager) ShowUnitsBatch(ctx context.Context, timeout time.Duration, units ...string) map[string]UnitStatus {
	if len(units) == 0 {
		return map[string]UnitStatus{}
	}
	for _, u := range units {
		if ValidateUnitName(u) != nil {
			return map[string]UnitStatus{}
		}
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	args := append([]string{"show", "--property=Id,ActiveState,MainPID,ActiveEnterTimestamp"}, units...)
	out, err := m.runner.CombinedOutput(ctx, timeout, "systemctl", args...)
	if err != nil && len(out) == 0 {
		return map[string]UnitStatus{}
	}
	return ParseSystemdShowBatch(string(out))
}

func (m *SystemdManager) IsEnabled(ctx context.Context, name string) bool {
	if ValidateUnitName(name) != nil {
		return false
	}
	out, err := m.runner.CombinedOutput(ctx, defaultProbeTimeout, "systemctl", "is-enabled", name)
	if err != nil {
		return false
	}
	state := strings.TrimSpace(string(out))
	return state == "enabled" || state == "static"
}

func (m *SystemdManager) runNowAction(ctx context.Context, verb, name string) error {
	if err := ValidateUnitName(name); err != nil {
		return err
	}
	if verb == "disable" && m.hasLocalUnitOverride(name) {
		return nil
	}
	if out, err := m.runner.CombinedOutput(ctx, defaultActionTimeout, "systemctl", verb, "--now", name); err != nil {
		return wrapCmdErr("systemctl "+verb+" --now "+name, out, err)
	}
	return nil
}

func (m *SystemdManager) EnableNow(ctx context.Context, name string) error {
	return m.runNowAction(ctx, "enable", name)
}
func (m *SystemdManager) DisableNow(ctx context.Context, name string) error {
	return m.runNowAction(ctx, "disable", name)
}

func (m *SystemdManager) ShowProperties(ctx context.Context, timeout time.Duration, name string, props ...string) (map[string]string, error) {
	if err := ValidateUnitName(name); err != nil {
		return nil, err
	}
	if len(props) == 0 {
		return nil, errors.New("empty systemd property list")
	}
	cleanProps := make([]string, 0, len(props))
	for _, p := range props {
		trimmed := strings.TrimSpace(p)
		if !systemdPropNameRe.MatchString(trimmed) {
			return nil, fmt.Errorf("invalid systemd property name: %q", p)
		}
		cleanProps = append(cleanProps, trimmed)
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	out, err := m.runner.CombinedOutput(ctx, timeout, "systemctl", "show", name, "--property="+strings.Join(cleanProps, ","))
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("systemctl show %s: %w", name, err)
	}
	res := make(map[string]string, len(cleanProps))
	for line := range strings.SplitSeq(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			v = strings.TrimSpace(v)
			if v == "n/a" {
				v = ""
			}
			res[strings.TrimSpace(k)] = v
		}
	}
	return res, nil
}
