// 文件职责：Fleet Store 50 节点热路径列表读取性能基准测试。
package fleet_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"singctl/internal/fleet"
)

func BenchmarkStore_List_50Nodes(b *testing.B) {
	fleetPath := filepath.Join(b.TempDir(), "fleet.yaml")
	s := fleet.NewStore(fleetPath)
	for i := range 50 {
		if _, err := s.Upsert(fleet.UpsertInput{
			ID:        fmt.Sprintf("node-%02d", i),
			Name:      fmt.Sprintf("Worker Node %02d", i),
			Host:      fmt.Sprintf("198.51.100.%d", i+10),
			User:      "root",
			Password:  "bench-password",
			Hy2Port:   10443 + i,
			VlessPort: 20443 + i,
		}); err != nil {
			b.Fatal(err)
		}
	}
	_, _ = s.List()

	b.ReportAllocs()
	for b.Loop() {
		nodes, err := s.List()
		if err != nil || len(nodes) != 50 {
			b.Fatalf("unexpected len=%d err=%v", len(nodes), err)
		}
	}
}
