package servicemgr

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

type MockManager struct {
	mu      sync.Mutex
	active  map[string]bool
	enabled map[string]bool
	props   map[string]map[string]string
	calls   []string
}

func NewMock() *MockManager {
	return &MockManager{
		active:  make(map[string]bool),
		enabled: make(map[string]bool),
		props:   make(map[string]map[string]string),
	}
}

func (m *MockManager) recordOp(op, name string, setActive, setEnabled *bool) error {
	if err := ValidateUnitName(name); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, op+" "+name)
	if setActive != nil {
		m.active[name] = *setActive
	}
	if setEnabled != nil {
		if m.enabled == nil {
			m.enabled = make(map[string]bool)
		}
		m.enabled[name] = *setEnabled
	}
	return nil
}

func (m *MockManager) SetEnabled(name string, v bool) {
	m.mu.Lock()
	if m.enabled == nil {
		m.enabled = make(map[string]bool)
	}
	m.enabled[name] = v
	m.mu.Unlock()
}

func (m *MockManager) SetProperties(name string, props map[string]string) {
	m.mu.Lock()
	if m.props == nil {
		m.props = make(map[string]map[string]string)
	}
	m.props[name] = maps.Clone(props)
	m.mu.Unlock()
}

func (m *MockManager) Calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}
func (m *MockManager) Kind() InitKind { return InitSystemd }

var (
	mockTrue  = true
	mockFalse = false
)

func (m *MockManager) Start(_ context.Context, n string) error {
	return m.recordOp("start", n, &mockTrue, nil)
}
func (m *MockManager) Stop(_ context.Context, n string) error {
	return m.recordOp("stop", n, &mockFalse, nil)
}
func (m *MockManager) Restart(_ context.Context, n string) error {
	return m.recordOp("restart", n, &mockTrue, nil)
}
func (m *MockManager) Reload(_ context.Context, n string) error {
	return m.recordOp("reload", n, nil, nil)
}
func (m *MockManager) ReloadOrRestart(ctx context.Context, n string) error { return m.Reload(ctx, n) }
func (m *MockManager) Enable(_ context.Context, n string) error {
	return m.recordOp("enable", n, nil, &mockTrue)
}
func (m *MockManager) Disable(_ context.Context, n string) error {
	return m.recordOp("disable", n, nil, &mockFalse)
}
func (m *MockManager) DaemonReload(context.Context) error {
	m.mu.Lock()
	m.calls = append(m.calls, "daemon-reload ")
	m.mu.Unlock()
	return nil
}
func (m *MockManager) IsActive(_ context.Context, n string) bool {
	if ValidateUnitName(n) != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active[n]
}
func (m *MockManager) IsEnabled(_ context.Context, n string) bool {
	if ValidateUnitName(n) != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled[n]
}
func (m *MockManager) InstallUnit(_ context.Context, spec UnitSpec) error {
	if err := ValidateEnvMap(spec.Env); err != nil {
		return err
	}
	return m.recordOp("install-unit", spec.Name, &mockTrue, &mockTrue)
}
func (m *MockManager) RemoveUnit(_ context.Context, spec UnitSpec) error {
	return m.recordOp("remove-unit", spec.Name, &mockFalse, &mockFalse)
}

func (m *MockManager) ResetFailed(_ context.Context, name string) error {
	return m.recordOp("reset-failed", name, nil, nil)
}

func (m *MockManager) ShowProperties(_ context.Context, _ time.Duration, name string, props ...string) (map[string]string, error) {
	if err := ValidateUnitName(name); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := m.props[name]
	out := make(map[string]string, len(props))
	for _, p := range props {
		if stored != nil {
			if v, ok := stored[p]; ok {
				out[p] = v
			}
		}
	}
	return out, nil
}
