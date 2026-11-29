// 文件职责：保留审计包非线性评估发动机与 200 活跃连接采样吞吐/分配性能基准。
package audit_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"singctl/internal/audit"
	"singctl/internal/config"
)

func BenchmarkNonlinearEngine_EvaluateFlow_And_IsBlocked(b *testing.B) {
	eng := audit.NewNonlinearEngine(&config.Config{
		Audit:       config.AuditConfig{Whitelist: []string{"corp.example.com", "cdn.example.com"}},
		CustomRules: config.CustomRulesConfig{Block: []config.BlockRule{{Target: "ads.example.com"}, {Target: "tracker.example.com"}, {Target: "198.51.100.99", SourceIP: "192.168.1.50"}, {Target: "pcdn.example.net"}}},
	})
	flows := make([]audit.FlowRecord, 64)
	for i := range flows {
		flows[i] = audit.FlowRecord{DeviceIP: fmt.Sprintf("192.168.1.%d", 10+(i%20)), DeviceName: "iPhone-15", Target: fmt.Sprintf("sub-%d.api.service.example.org", i), DestPort: 443, UploadBytes: 512 * 1024, DownloadBytes: 2 * 1024 * 1024, ConnCount: 8, ActiveSpanSec: 600, IntervalCV: 0.45}
	}
	b.ReportAllocs()
	for b.Loop() {
		for idx := range flows {
			f := flows[idx]
			_ = eng.IsBlocked(f.DeviceIP, f.Target)
			eng.EvaluateFlow(&f)
		}
	}
}

func BenchmarkCollector_SampleActiveConnections_Idle_200Conns(b *testing.B) {
	var body strings.Builder
	body.WriteString(`{"connections":[`)
	for i := range 200 {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"id":"c-%d","upload":1024,"download":8192,"start":"2026-11-21T12:00:00Z","chains":["Proxy"],"rule":"final","metadata":{"network":"tcp","sourceIP":"192.168.100.%d","destinationIP":"203.0.113.%d","destinationPort":"443","host":"host%d.example.com"}}`, i, (i%50)+10, (i%200)+1, i)
	}
	payload := []byte(body.String() + `]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	tmpDir := b.TempDir()
	c := audit.NewCollector(&config.Config{})
	c.SetLeaseFilesForTest(nil, filepath.Join(tmpDir, "missing-arp"), filepath.Join(tmpDir, "missing-hosts"))
	c.SetEndpointsForTest([]string{srv.URL}, "", filepath.Join(tmpDir, "audit-state.json"))
	c.SampleActiveConnections(b.Context())
	b.ReportAllocs()
	for b.Loop() {
		if !c.SampleActiveConnections(b.Context()) {
			b.Fatal("sample failed")
		}
	}
}
