// 文件职责：覆盖服务端 sing-box 代理连接明细解析、按连接 ID 速率游标、Caddy L4 模式判定、过滤/批量踢断与防注入测试。
package telemetry_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/telemetry"
	"singctl/internal/testkit"
)

func TestCollector_ListAndCloseConnections(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	var mu sync.Mutex
	var closedIDs []string
	var closedAll int
	callNum := 0
	startAt := time.Now().Add(-30 * time.Second).UTC().Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret-123456" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/connections" {
			mu.Lock()
			callNum++
			n := callNum
			mu.Unlock()
			up1, down1 := int64(1000*n), int64(5000*n)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"downloadTotal": down1 + 2000, "uploadTotal": up1 + 500,
				"connections": []map[string]any{
					{
						"id": "conn-1", "upload": up1, "download": down1, "start": startAt,
						"chains": []string{"DC"}, "rule": "final",
						"metadata": map[string]any{
							"network": "tcp", "type": "vless/vless-in",
							"sourceIP": "127.0.0.1", "sourcePort": "45120",
							"destinationIP": "198.51.100.10", "destinationPort": "443",
							"host": "api.example.com", "sniffHost": "api.example.com",
							"inbound": "vless", "inboundName": "vless-in", "inboundUser": "user1",
						},
					},
					{
						"id": "conn-2", "upload": 500, "download": 2000, "start": startAt,
						"chains": []string{"WARP"}, "rule": "rule_set=warp",
						"metadata": map[string]any{
							"network": "udp", "type": "hysteria2/hy2-in",
							"sourceIP": "127.0.0.1", "sourcePort": "51111",
							"destinationIP": "203.0.113.88", "destinationPort": "443",
							"host": "chat.example.com",
						},
					},
				},
			})
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
			mu.Lock()
			closedAll++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/") {
			mu.Lock()
			closedIDs = append(closedIDs, strings.TrimPrefix(r.URL.Path, "/connections/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cPath := filepath.Join(t.TempDir(), "config.json")
	rawCfg, _ := json.Marshal(map[string]any{
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": strings.TrimPrefix(srv.URL, "http://"),
				"secret":              "test-secret-123456",
			},
		},
	})
	testkit.WriteFile0600(t, cPath, rawCfg)
	col := telemetry.NewCollector(cPath)

	s1, err := col.ListConnections(ctx, telemetry.ProxyQuery{})
	testkit.AssertNoErr(t, err)
	if len(s1.Items) != 2 || s1.SourceMode != "caddy_l4_loopback" {
		t.Fatalf("ListConnections #1 mismatch: %+v", s1)
	}
	if s1.Items[0].User != "user1" || s1.Items[0].InboundTag != "vless-in" || s1.Items[0].RootDomain != "example.com" {
		t.Fatalf("metadata parsing mismatch: %+v", s1.Items[0])
	}

	time.Sleep(30 * time.Millisecond)
	s2, err := col.ListConnections(ctx, telemetry.ProxyQuery{Outbound: "WARP"})
	testkit.AssertNoErr(t, err)
	if len(s2.Items) != 1 || s2.Items[0].ID != "conn-2" || s2.UpBps <= 0 {
		t.Fatalf("ListConnections #2 filter/rate mismatch: %+v", s2)
	}

	// Single close + injection rejection.
	if err := col.CloseConnection(ctx, "../configs"); err == nil {
		t.Fatal("expected invalid connection ID error")
	}
	if err := col.CloseConnection(ctx, "conn-1; rm -rf /"); err == nil {
		t.Fatal("expected shell injection ID error")
	}
	testkit.AssertNoErr(t, col.CloseConnection(ctx, "conn-1"))
	if !slices.Contains(closedIDs, "conn-1") {
		t.Fatalf("expected conn-1 closed, got %v", closedIDs)
	}

	// Filter close (target=example.com) + All close.
	closedN, failedN, err := col.CloseConnections(ctx, telemetry.CloseFilter{
		Mode: "filter", Target: "chat.example.com",
	})
	testkit.AssertNoErr(t, err)
	if closedN != 1 || failedN != 0 || !slices.Contains(closedIDs, "conn-2") {
		t.Fatalf("CloseConnections filter mismatch: closed=%d failed=%d ids=%v", closedN, failedN, closedIDs)
	}

	_, _, err = col.CloseConnections(ctx, telemetry.CloseFilter{Mode: "all"})
	testkit.AssertNoErr(t, err)
	if closedAll != 1 {
		t.Fatalf("expected CloseAllConnections hit, closedAll=%d", closedAll)
	}

	// Concurrent reads under -race.
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			_, _ = col.ListConnections(ctx, telemetry.ProxyQuery{})
		})
	}
	wg.Wait()
}
