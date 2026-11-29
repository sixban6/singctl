// 文件职责：提供并发安全的纯内存 rtnl.Client 测试替身，供零宿主机污染单元测试与回归验证使用。
package rtnl

import (
	"net/netip"
	"slices"
	"sync"
)

type MockClient struct {
	mu                                             sync.Mutex
	Addresses                                      []InterfaceAddr
	Neighbors                                      map[int][]NeighborEntry
	DefaultRoutes                                  map[int]DefaultRoute
	LocalTables                                    map[[2]int]bool
	ReconcileErr, CleanupErr, ReplaceErr, ThrowErr error
	ListNeighborErr                                error
	reconciledSpecs                                []TProxyRouteSpec
	cleanedTables                                  [][]int
	replacedDefaultRoutes                          []DefaultRoute
	replacedUnicastRoutes, deletedUnicastRoutes    []UnicastRouteSpec
	ensuredThrows                                  []netip.Prefix
}

func NewMockClient() *MockClient {
	return &MockClient{Neighbors: make(map[int][]NeighborEntry), DefaultRoutes: make(map[int]DefaultRoute), LocalTables: make(map[[2]int]bool)}
}

func (m *MockClient) ListAddresses() ([]InterfaceAddr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.Addresses), nil
}
func (m *MockClient) ListNeighbors(family int) ([]NeighborEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.Neighbors[family]), m.ListNeighborErr
}
func (m *MockClient) GetDefaultRoute(family int) (DefaultRoute, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.DefaultRoutes[family]
	return r, ok, nil
}
func (m *MockClient) HasRouteTableLocal(family, table int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LocalTables[[2]int{family, table}], nil
}

func (m *MockClient) ReplaceDefaultRoute(family int, gw netip.Addr, ifName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ReplaceErr != nil {
		return m.ReplaceErr
	}
	r := DefaultRoute{Family: family, Gateway: gw, IfName: ifName}
	m.DefaultRoutes[family], m.replacedDefaultRoutes = r, append(m.replacedDefaultRoutes, r)
	return nil
}

func (m *MockClient) ReplaceUnicastRoute(spec UnicastRouteSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ReplaceErr == nil {
		m.replacedUnicastRoutes = append(m.replacedUnicastRoutes, spec)
	}
	return m.ReplaceErr
}

func (m *MockClient) DeleteUnicastRoute(spec UnicastRouteSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.CleanupErr == nil {
		m.deletedUnicastRoutes = append(m.deletedUnicastRoutes, spec)
	}
	return m.CleanupErr
}

func (m *MockClient) EnsureThrowRoutes(_, _ int, prefixes []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ThrowErr == nil {
		m.ensuredThrows = append(m.ensuredThrows, prefixes...)
	}
	return m.ThrowErr
}

func (m *MockClient) ReconcileTProxyRoutes(spec TProxyRouteSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ReconcileErr == nil {
		m.reconciledSpecs = append(m.reconciledSpecs, spec)
	}
	return m.ReconcileErr
}

func (m *MockClient) CleanupTProxyRoutes(tables ...int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.CleanupErr == nil {
		m.cleanedTables = append(m.cleanedTables, slices.Clone(tables))
	}
	return m.CleanupErr
}

func (m *MockClient) ReplacedUnicastRoutes() []UnicastRouteSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.replacedUnicastRoutes)
}
func (m *MockClient) DeletedUnicastRoutes() []UnicastRouteSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.deletedUnicastRoutes)
}
func (m *MockClient) ReconciledSpecs() []TProxyRouteSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.reconciledSpecs)
}
func (m *MockClient) EnsuredThrows() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.ensuredThrows)
}
func (m *MockClient) CleanedTables() [][]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]int, len(m.cleanedTables))
	for i, c := range m.cleanedTables {
		out[i] = slices.Clone(c)
	}
	return out
}
