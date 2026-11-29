// 文件职责：覆盖 clashapi 统一客户端的端点解析、策略切换、并发测速、SSRF 防护、流式流量摘要、DNS 探活与并发竞态测试。
package clashapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/singbox/clashapi"
)

func chk(t testing.TB, cond bool, msg string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(msg, args...)
	}
}

func TestNormalizeURL_SSRFGuard_And_ChainResolution(t *testing.T) {
	t.Parallel()
	for _, tc := range [][2]string{{"", ""}, {"   ", ""}, {"127.0.0.1:9099", "http://127.0.0.1:9099"}, {":9090", "http://127.0.0.1:9090"}, {"0.0.0.0:9090", "http://127.0.0.1:9090"}, {"[::]:9090", "http://127.0.0.1:9090"}, {"http://127.0.0.1:9090/", "http://127.0.0.1:9090"}} {
		chk(t, clashapi.NormalizeBaseURL(tc[0]) == tc[1], "Normalize(%q)", tc[0])
	}
	chk(t, clashapi.ValidateProbeURL(clashapi.DefaultDelayProbeURL) == nil, "default probe URL")
	for _, bad := range []string{"", "not-a-url", "ftp://example.com/204", "file:///etc/passwd", "https://user:pass@example.com/204", "http://localhost:8090/api/status", "http://sub.localhost/test", "http://router.local/probe", "http://127.0.0.1:8080/health", "http://[::1]:8080/", "http://10.0.0.1/status", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/", "http://100.64.0.1/", "http://0.0.0.0/", "http://198.18.0.1/"} {
		chk(t, clashapi.ValidateProbeURL(bad) != nil, "SSRF %q", bad)
	}
	proxies := map[string]clashapi.ProxyItem{"Proxy": {Type: "Selector", Now: "#Auto"}, "#Auto": {Type: "URLTest", Now: "HK-01", History: []clashapi.HistoryEntry{{Delay: 55}}}, "HK-01": {Type: "VLESS", History: []clashapi.HistoryEntry{{Delay: 42}}}, "LoopA": {Type: "Selector", Now: "LoopB"}, "LoopB": {Type: "Selector", Now: "LoopA"}}
	chain, leaf, delay := clashapi.ResolveOutboundChain(proxies, "Proxy")
	loopChain, loopLeaf, _ := clashapi.ResolveOutboundChain(proxies, "LoopA")
	chk(t, clashapi.IsProxyGroupType("selector") && clashapi.IsProxyGroupType("URLTest") && !clashapi.IsProxyGroupType("vless") && clashapi.CanonicalGroupType("urltest") == "URLTest" && clashapi.CanonicalGroupType("selector") == "Selector" &&
		slices.Equal(chain, []string{"Proxy", "#Auto", "HK-01"}) && leaf == "HK-01" && delay == 42 && len(loopChain) == 2 && loopLeaf != "", "group/chain")
}

func TestClient_EndToEndOperationsAndAuth(t *testing.T) {
	t.Parallel()
	const secret = "clash-secret-xyz"
	var mu sync.Mutex
	curMode, curProxyNow, deletedIDs := "rule", "#Auto", []string(nil)
	decKey := func(r *http.Request, k string) string {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		return m[k]
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch p := r.URL.Path; {
		case r.Method == http.MethodGet && p == "/version":
			_, _ = w.Write([]byte(`{"version":"1.14.0"}`))
		case r.Method == http.MethodGet && p == "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": curMode})
		case r.Method == http.MethodPatch && p == "/configs":
			curMode = decKey(r, "mode")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && p == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{"Proxy": map[string]any{"type": "Selector", "now": curProxyNow, "all": []string{"#Auto", "SG-01"}}, "SG-01": map[string]any{"type": "VLESS", "udp": true}, "JP-02": map[string]any{"type": "Hysteria2", "udp": true}}})
		case r.Method == http.MethodPut && p == "/proxies/Proxy":
			curProxyNow = decKey(r, "name")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/proxies/") && strings.HasSuffix(p, "/delay"):
			if node, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(p, "/proxies/"), "/delay")); node == "SG-01" {
				_, _ = w.Write([]byte(`{"delay":38}`))
				return
			}
			http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
		case r.Method == http.MethodGet && p == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"uploadTotal": 1024, "downloadTotal": 4096, "memory": 16777216, "connections": []map[string]any{{"id": "c-1", "upload": 512, "download": 2048, "chains": []string{"SG-01", "Proxy"}, "rule": "final", "metadata": map[string]any{"network": "tcp", "type": "mixed", "sourceIP": "192.168.1.50", "destinationIP": "198.51.100.10", "destinationPort": "443", "host": "api.example.com", "sniffHost": "api.example.com"}}}})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/connections/"):
			deletedIDs = append(deletedIDs, strings.TrimPrefix(p, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && p == "/traffic":
			_, _ = w.Write([]byte("{\"up\":111,\"down\":222}\n{\"up\":333,\"down\":444}\n"))
		case r.Method == http.MethodGet && p == "/memory":
			_, _ = w.Write([]byte("{\"inuse\":8388608}\n"))
		case r.Method == http.MethodGet && p == "/dns/query":
			_ = json.NewEncoder(w).Encode(map[string]any{"Status": 0, "Answer": []map[string]any{{"Name": r.URL.Query().Get("name"), "Type": 1, "TTL": 60, "data": "198.51.100.88"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	sbPath := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(sbPath, fmt.Appendf(nil, `{"experimental":{"clash_api":{"external_controller":%q,"secret":%q}}}`, strings.TrimPrefix(srv.URL, "http://"), secret), 0600)
	cli, ctx := clashapi.NewClient(clashapi.Options{ConfigPath: sbPath}), t.Context()
	base, sec, err := cli.ResolveEndpoint(ctx)
	proxies, e1 := cli.ProxiesAt(ctx, base, sec)
	b, m, e2 := cli.ResolveProxiesAcross(ctx, []string{"http://127.0.0.1:1", base}, sec)
	eSw := cli.SwitchSelectorAt(ctx, base, sec, "Proxy", "SG-01")
	ePa := cli.PatchModeAt(ctx, base, sec, "global")
	mode, e3 := cli.ModeAt(ctx, base, sec)
	d, e4 := cli.ProbeDelayAt(ctx, base, sec, "SG-01", clashapi.DefaultDelayProbeURL, 1500)
	batch := cli.ProbeDelaysBatchAt(ctx, base, sec, []string{"SG-01", "JP-02"}, clashapi.DefaultDelayProbeURL, 1500, 4)
	snap, e5 := cli.ConnectionsAt(ctx, base, sec)
	up, dn, cnt, gotOK := cli.ConnectionsSummaryAt(ctx, base, sec)
	eCl := cli.CloseConnectionAt(ctx, base, sec, "c-1")
	var mem struct {
		Inuse int64 `json:"inuse"`
	}
	var ticks [][2]int64
	sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = cli.StreamTrafficAt(sCtx, base, sec, func(u, dn int64) { ticks = append(ticks, [2]int64{u, dn}) })
	badOK, _, _ := cli.QueryDNSAcross(ctx, []string{base}, "wrong", []string{"example.com"})
	dnsOK, latMs, detail := cli.QueryDNSAcross(ctx, []string{base}, sec, []string{"example.com"})
	chk(t, err == nil && e1 == nil && e2 == nil && eSw == nil && ePa == nil && e3 == nil && e4 == nil && e5 == nil && eCl == nil &&
		base == srv.URL && sec == secret && proxies["Proxy"].Now == "#Auto" && b == base && len(m) == 3 && mode == "global" && d == 38 &&
		batch["SG-01"] == 38 && batch["JP-02"] == 0 && len(snap.Connections) == 1 && snap.Connections[0].Metadata.Host == "api.example.com" &&
		gotOK && up == 1024 && dn == 4096 && cnt == 1 && slices.Equal(deletedIDs, []string{"c-1"}) && cli.ReadFirstStreamObjectAt(ctx, base, sec, "/memory", &mem) &&
		mem.Inuse == 8388608 && len(ticks) == 2 && ticks[0] == [2]int64{111, 222} && ticks[1] == [2]int64{333, 444} && !badOK && dnsOK && latMs > 0 && strings.Contains(detail, "198.51.100.88"), "clashapi e2e")
}

func buildSyntheticConnectionsJSON(n int) []byte {
	var buf bytes.Buffer
	buf.Grow(n * 260)
	buf.WriteString(`{"downloadTotal":9876543210,"uploadTotal":123456789,"memory":45678912,"connections":[`)
	for i := range n {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"id":"conn-%d","upload":%d,"download":%d,"chains":["Proxy"],"rule":"final","metadata":{"network":"tcp","sourceIP":"192.168.1.%d","destinationIP":"203.0.113.%d","destinationPort":"443","host":"cdn%d.example.com"}}`, i, i*128, i*2048, (i%200)+1, (i%200)+1, i%10)
	}
	return append(buf.Bytes(), ']', '}')
}

func TestDecodeConnectionsSummary_BoundariesAndConcurrentRace(t *testing.T) {
	t.Parallel()
	payload := buildSyntheticConnectionsJSON(300)
	up, down, cnt, gotOK := clashapi.DecodeConnectionsSummary(bytes.NewReader(payload))
	chk(t, gotOK && up == 123456789 && down == 9876543210 && cnt == 300, "got (%d,%d,%d,%v)", up, down, cnt, gotOK)
	for _, valid := range []string{`{"uploadTotal":10,"downloadTotal":20,"connections":[]}`, `{"uploadTotal":10,"downloadTotal":20,"connections":null}`, `{"connections":[{"id":"a","extra":{"nested":[1,true,null]}}],"unknown":[1,2],"uploadTotal":5,"downloadTotal":9}`} {
		_, _, _, okE := clashapi.DecodeConnectionsSummary(strings.NewReader(valid))
		chk(t, okE, "valid %s", valid)
	}
	for _, bad := range []string{"", "not-json", "[]", `{"uploadTotal":"bad","connections":[]}`, `{"connections":{}}`, `{"uploadTotal":1,"connections":[{}`, `{"uploadTotal":1,"connections":[]} trailing`} {
		_, _, _, badOK := clashapi.DecodeConnectionsSummary(strings.NewReader(bad))
		chk(t, !badOK, "bad %q", bad)
	}
	var connCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		connCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	cli := clashapi.NewClient(clashapi.Options{})
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			for range 10 {
				if u, d, c, g := cli.ConnectionsSummaryAt(t.Context(), srv.URL, ""); !g || u != 123456789 || d != 9876543210 || c != 300 {
					t.Errorf("summary (%d,%d,%d,%v)", u, d, c, g)
					return
				}
			}
		})
	}
	wg.Wait()
	chk(t, connCount.Load() == 120, "requests=%d", connCount.Load())
}

func BenchmarkDecodeConnectionsSummary_800(b *testing.B) {
	payload := buildSyntheticConnectionsJSON(800)
	var r bytes.Reader
	b.ReportAllocs()
	for b.Loop() {
		r.Reset(payload)
		if _, _, cnt, ok := clashapi.DecodeConnectionsSummary(&r); !ok || cnt != 800 {
			b.Fatalf("got (%d, %v)", cnt, ok)
		}
	}
}
