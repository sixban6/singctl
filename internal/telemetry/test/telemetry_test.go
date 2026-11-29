// 文件职责：覆盖 telemetry 遥测采集器的 clashapi 接入、目标站点脱敏聚合、连接精准踢断、配置缓存、原子注入与 300 连接基准测试。
package telemetry_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/telemetry"
	"singctl/internal/testkit"
)

func TestTelemetry_InjectDestinationsEvictAndCache(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, cfgPath, []byte(`{"inbounds":[]}`))
	ch, addr, sec, err := telemetry.EnsureConfigTelemetry(cfgPath)
	if err != nil || !ch || addr != telemetry.DefaultControllerAddr || len(sec) < 16 {
		t.Fatalf("EnsureConfigTelemetry: ch=%v addr=%q sec=%q err=%v", ch, addr, sec, err)
	}
	testkit.AssertPerm0600(t, cfgPath)
	if ch2, addr2, sec2, err := telemetry.EnsureConfigTelemetry(cfgPath); err != nil || ch2 || addr2 != addr || sec2 != sec {
		t.Fatalf("idempotent EnsureConfigTelemetry failed: ch2=%v err=%v", ch2, err)
	}

	var mu sync.Mutex
	var deletedIDs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret-123456" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/connections" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"downloadTotal": 12000, "uploadTotal": 3000,
				"connections": []map[string]any{
					{"id": "c1", "upload": 100, "download": 900, "chains": []string{"DC"}, "rule": "final", "metadata": map[string]any{"type": "hysteria2", "sourceIP": "192.0.2.50", "host": "cdn.example.com", "destinationIP": "198.51.100.10"}},
					{"id": "c2", "upload": 200, "download": 1800, "chains": []string{"DC"}, "rule": "final", "metadata": map[string]any{"type": "hysteria2", "sourceIP": "192.0.2.50", "host": "cdn.example.com", "destinationIP": "198.51.100.10"}},
					{"id": "c3", "upload": 50, "download": 500, "chains": []string{"WARP"}, "rule": "rule_set=rule-reddit", "metadata": map[string]any{"type": "vless", "sourceIP": "192.0.2.51", "host": "www.reddit.com", "destinationIP": "198.51.100.20"}},
				},
			})
			return
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/") {
			mu.Lock()
			deletedIDs = append(deletedIDs, strings.TrimPrefix(r.URL.Path, "/connections/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{"experimental": map[string]any{"clash_api": map[string]any{"external_controller": strings.TrimPrefix(srv.URL, "http://"), "secret": "test-secret-123456"}}})
	testkit.WriteFile0600(t, cPath, rawCfg)

	col := telemetry.NewCollector(cPath)
	ctx := t.Context()
	groups, err := col.GetActiveDestinations(ctx, "", "all")
	if err != nil || len(groups) != 2 || groups[0].Target != "cdn.example.com" || groups[0].RootDomain != "example.com" || groups[0].Connections != 2 || groups[0].TotalBytes != 3000 {
		t.Fatalf("GetActiveDestinations: %+v err=%v", groups, err)
	}
	ser, _ := json.Marshal(groups)
	if strings.Contains(string(ser), "192.0.2.50") || strings.Contains(string(ser), "192.0.2.51") {
		t.Fatal("client source IP leaked")
	}
	if warpOnly, err := col.GetActiveDestinations(ctx, "", "WARP"); err != nil || len(warpOnly) != 1 || warpOnly[0].Target != "www.reddit.com" {
		t.Fatalf("WARP filter: %+v err=%v", warpOnly, err)
	}
	if evicted, err := col.EvictMismatchedConnections(ctx, func(host, _, _, out string) bool { return strings.HasSuffix(host, "example.com") && out == "Direct" }); err != nil || evicted != 2 || len(deletedIDs) != 2 {
		t.Fatalf("EvictMismatched: evicted=%d deleted=%v err=%v", evicted, deletedIDs, err)
	}

	// Config cache & modification reload.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sec := r.Header.Get("Authorization"); sec != "Bearer secret-one-123456" && sec != "Bearer secret-two-654321" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"uploadTotal":100,"downloadTotal":200,"connections":[]}`))
	}))
	defer srv2.Close()
	cPath2 := filepath.Join(t.TempDir(), "config.json")
	writeCfg := func(s string) {
		b, _ := json.Marshal(map[string]any{"experimental": map[string]any{"clash_api": map[string]any{"external_controller": strings.TrimPrefix(srv2.URL, "http://"), "secret": s}}})
		testkit.WriteFile0600(t, cPath2, b)
	}
	writeCfg("secret-one-123456")
	col2 := telemetry.NewCollector(cPath2)
	for range 20 {
		if s := col2.Collect(ctx); !s.Enabled || !s.Reachable {
			t.Fatalf("Collect failed: %+v", s)
		}
	}
	if col2.ConfigDiskReads() != 1 {
		t.Fatalf("ConfigDiskReads=%d want 1", col2.ConfigDiskReads())
	}
	writeCfg("secret-two-654321")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(cPath2, future, future)
	if s := col2.Collect(ctx); !s.Enabled || !s.Reachable || col2.ConfigDiskReads() != 2 {
		t.Fatalf("reload failed: %+v reads=%d", s, col2.ConfigDiskReads())
	}
	_ = os.Remove(cPath2)
	if col2.Collect(ctx).Enabled {
		t.Fatal("removed config should report Enabled=false")
	}
}

func BenchmarkCollector_Collect_300Conns(b *testing.B) {
	var body strings.Builder
	body.WriteString(`{"downloadTotal":987654321,"uploadTotal":12345678,"memory":33554432,"connections":[`)
	for i := range 300 {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body,
			`{"id":"t-%d","upload":%d,"download":%d,"chains":["WARP"],"rule":"final","metadata":{"network":"tcp","type":"hysteria2","sourceIP":"192.0.2.%d","host":"cdn%d.example.com","destinationIP":"198.51.100.%d","destinationPort":"443"}}`,
			i, i*100, i*1000, (i%200)+1, i%25, (i%200)+1,
		)
	}
	body.WriteString(`]}`)
	payload := []byte(body.String())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	cfgPath := filepath.Join(b.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": strings.TrimPrefix(srv.URL, "http://"),
				"secret":              "bench-secret-123456",
			},
		},
	})
	if err := os.WriteFile(cfgPath, rawCfg, 0600); err != nil {
		b.Fatal(err)
	}

	c := telemetry.NewCollector(cfgPath)
	ctx := b.Context()
	c.Collect(ctx)

	b.ReportAllocs()
	for b.Loop() {
		snap := c.Collect(ctx)
		if !snap.Reachable || snap.ActiveConnections != 300 {
			b.Fatalf("unexpected snap: reachable=%v active=%d", snap.Reachable, snap.ActiveConnections)
		}
	}
}
