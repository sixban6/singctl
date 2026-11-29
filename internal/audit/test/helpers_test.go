// 文件职责：提供 audit 黑盒测试共享 Clash API 模拟服务、采集器/执行器构造、时钟、并发竞赛及断言辅助函数。
package audit_test

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/configs"
	"singctl/internal/audit"
	"singctl/internal/config"
	"singctl/internal/testkit"
)

func sMC(id, src, dst, host string, up, dn int64, st time.Time) mockConn {
	return mockConn{ID: id, SrcIP: src, DstIP: dst, Host: host, Upload: up, Download: dn, Start: st.Format(time.RFC3339)}
}

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}
func raceN(n int, fn func(int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { fn(i) })
	}
	wg.Wait()
}

type mockConn struct {
	ID, Start, Rule, RulePayload, SrcIP, SrcPort, DstIP, DstPort, Host, Network, InboundType string
	Upload, Download                                                                         int64
	Chains                                                                                   []string
}

func newMockClashServer(t *testing.T, authToken string, initConns ...mockConn) (*httptest.Server, func([]mockConn), func() []string) {
	t.Helper()
	var mu sync.Mutex
	conns, deleted := append([]mockConn(nil), initConns...), []string(nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authToken != "" && r.Header.Get("Authorization") != "Bearer "+authToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			snap := make([]map[string]any, 0, len(conns))
			for _, c := range conns {
				chains := c.Chains
				if len(chains) == 0 {
					chains = []string{"DIRECT"}
				}
				meta := map[string]any{"network": cmp.Or(c.Network, "tcp"), "sourceIP": c.SrcIP, "destinationIP": c.DstIP, "destinationPort": cmp.Or(c.DstPort, "443"), "host": c.Host, "sourcePort": c.SrcPort, "type": c.InboundType}
				snap = append(snap, map[string]any{"id": c.ID, "upload": c.Upload, "download": c.Download, "start": c.Start, "chains": chains, "rule": c.Rule, "rulePayload": c.RulePayload, "metadata": meta})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": snap})
		case r.Method == http.MethodDelete && (r.URL.Path == "/connections" || strings.HasPrefix(r.URL.Path, "/connections/")):
			id := cmp.Or(strings.TrimPrefix(r.URL.Path, "/connections/"), "/connections")
			if r.URL.Path == "/connections" {
				id = "/connections"
			}
			deleted = append(deleted, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func(next []mockConn) { mu.Lock(); conns = append([]mockConn(nil), next...); mu.Unlock() }, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), deleted...)
		deleted = nil
		return out
	}
}
func newTestClock(start time.Time) (func() time.Time, func(time.Time), func(time.Duration)) {
	var mu sync.Mutex
	cur := start
	return func() time.Time { mu.Lock(); defer mu.Unlock(); return cur },
		func(ts time.Time) { mu.Lock(); cur = ts; mu.Unlock() },
		func(d time.Duration) { mu.Lock(); cur = cur.Add(d); mu.Unlock() }
}
func newTestCollector(t *testing.T, cfg *config.Config, endpoints []string, token string, opts ...audit.CollectorOptions) (*audit.Collector, string) {
	t.Helper()
	dir := t.TempDir()
	var opt audit.CollectorOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	c := audit.NewCollectorWithOptions(cfg, opt)
	c.SetEndpointsForTest(endpoints, token, filepath.Join(dir, "audit-state.json"))
	c.SetLeaseFilesForTest(nil, filepath.Join(dir, "no-arp"), filepath.Join(dir, "no-hosts"))
	return c, dir
}
func newTestEnforcer(t *testing.T, dir, pfx, sbJSON, clashURL string, cfgOverride *config.Config) (*audit.Enforcer, string, string) {
	t.Helper()
	cp, sp := filepath.Join(dir, pfx+"singctl.yaml"), filepath.Join(dir, pfx+"config.json")
	if cfgOverride != nil {
		_ = config.Save(cp, cfgOverride)
	} else {
		testkit.WriteFile0600(t, cp, configs.ClientConfigYAML)
		cfgOverride, _ = config.Load(cp)
	}
	testkit.WriteFile0600(t, sp, []byte(sbJSON))
	enf := audit.NewEnforcer(cfgOverride, cp)
	enf.SetPathsForTest(sp, filepath.Join(dir, pfx+"missing-agh.yaml"), []string{clashURL}, "")
	return enf, cp, sp
}
