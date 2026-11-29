// 文件职责：合并验证客户端策略组查询/切换/测速/SSRF 拦截/速率缓存、Clash 流式摘要解析及 /api/status SWR 缓存与基准。
package webui_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/daemon"
	"singctl/internal/singbox/clashapi"
	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestHandleSbProxies_SwitchDelayModeTrafficAndAuth(t *testing.T) {
	dir := t.TempDir()
	daemon.StateFilePathOverride = filepath.Join(dir, "daemon.state")
	t.Cleanup(func() { daemon.StateFilePathOverride = "" })
	daemon.UpdateRuntimeState(func(s *daemon.DaemonRuntimeSnapshot) {
		s.ActiveFailovers = []daemon.FailoverActiveItem{{Group: "Proxy", Origin: "#Auto", Current: "#Auto", Since: "2026-11-14 01:00:00"}}
	})
	var mu sync.Mutex
	mode, proxyNow, vpsNow, secret := "rule", "#Auto", "🇸🇬 SG-VPS", "mocksecret123"
	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch p := r.URL.Path; {
		case p == "/version":
			_, _ = w.Write([]byte(`{"version":"1.14.4","meta":true}`))
		case p == "/configs" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": mode})
		case p == "/configs" && r.Method == http.MethodPatch:
			mode = fmt.Sprint(decBodyMap(r)["mode"])
			w.WriteHeader(http.StatusNoContent)
		case p == "/proxies" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{"GLOBAL": map[string]any{"type": "Selector", "now": "Proxy", "all": []string{"Proxy", "#VPS", "DIRECT"}}, "Proxy": map[string]any{"type": "Selector", "now": proxyNow, "all": []string{"#Auto", "#VPS", "🇭🇰 HK-01", "#DC"}}, "#VPS": map[string]any{"type": "Selector", "now": vpsNow, "all": []string{"🇸🇬 SG-VPS", "🇺🇸 US-VPS"}}, "AI": map[string]any{"type": "Selector", "now": "#VPS", "all": []string{"#VPS", "🇺🇸 US-VPS"}}, "#Auto": map[string]any{"type": "URLTest", "now": "🇭🇰 HK-01", "all": []string{"🇭🇰 HK-01", "🇯🇵 JP-02"}, "history": []map[string]any{{"delay": 62}}}, "🇭🇰 HK-01": map[string]any{"type": "VLESS", "udp": true, "history": []map[string]any{{"delay": 62}}}, "🇯🇵 JP-02": map[string]any{"type": "Hysteria2", "udp": true, "history": []map[string]any{{"delay": 0}}}, "🇸🇬 SG-VPS": map[string]any{"type": "VLESS", "udp": true, "history": []map[string]any{{"delay": 45}}}, "🇺🇸 US-VPS": map[string]any{"type": "VLESS", "udp": true}, "#DC": map[string]any{"type": "Direct"}}})
		case strings.HasPrefix(p, "/proxies/") && strings.HasSuffix(p, "/delay") && r.Method == http.MethodGet:
			name, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(p, "/proxies/"), "/delay"))
			if name == "🇯🇵 JP-02" {
				http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
			} else if d, ok := map[string]string{"🇭🇰 HK-01": `{"delay":58}`, "🇸🇬 SG-VPS": `{"delay":41}`}[name]; ok {
				_, _ = w.Write([]byte(d))
			} else {
				_, _ = w.Write([]byte(`{"delay":120}`))
			}
		case strings.HasPrefix(p, "/proxies/") && r.Method == http.MethodPut:
			group, val := func() string { g, _ := url.PathUnescape(strings.TrimPrefix(p, "/proxies/")); return g }(), fmt.Sprint(decBodyMap(r)["name"])
			if group == "Proxy" {
				proxyNow = val
			} else if group == "#VPS" {
				vpsNow = val
			}
			w.WriteHeader(http.StatusNoContent)
		case p == "/connections":
			_, _ = w.Write([]byte(`{"uploadTotal":102400,"downloadTotal":2048000,"connections":[{"id":"1"},{"id":"2"},{"id":"3"}]}`))
		case p == "/traffic":
			_, _ = w.Write([]byte("{\"up\":12345,\"down\":67890}\n"))
		case p == "/memory":
			_, _ = w.Write([]byte("{\"inuse\":33554432,\"oslimit\":0}\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockClash.Close()
	sbPath := filepath.Join(dir, "singbox.json")
	testkit.WriteFile0600(t, sbPath, []byte(fmt.Sprintf(`{"experimental":{"clash_api":{"external_controller":%q,"secret":%q}},"outbounds":[{"type":"selector","tag":"Proxy","outbounds":["#Auto","#VPS","🇭🇰 HK-01","#DC"]},{"type":"selector","tag":"#VPS","outbounds":["🇸🇬 SG-VPS","🇺🇸 US-VPS"]},{"type":"urltest","tag":"#Auto","outbounds":["🇭🇰 HK-01","🇯🇵 JP-02"]},{"type":"direct","tag":"#DC"}],"route":{"rules":[]}}`, strings.TrimPrefix(mockClash.URL, "http://"), secret)))
	srv := newUI(t, func(o *webui.Options) {
		o.ConfigPath, o.SingBoxConfigPath, o.Password = testkit.NewTempConfigYAML(t, "mode: router\n"), sbPath, "testpass"
	})
	tok := srv.SessionToken()
	runReqs(t, srv, "", []rc{{http.MethodGet, "/api/sb/proxies", nil, 401, nil}, {http.MethodGet, "/clash/version", nil, 401, nil}, {http.MethodGet, "/proxies", nil, 401, nil}, {http.MethodGet, "/connections", nil, 401, nil}})
	snap := doJSON[webui.SbProxiesSnapshot](t, srv, http.MethodGet, "/api/sb/proxies", nil, tok)
	mustCode(t, srv, http.MethodPut, "/api/sb/proxies/switch", `{"group":"Proxy","target":"#VPS"}`, http.StatusOK, tok)
	foLeft := len(daemon.LoadRuntimeSnapshot().ActiveFailovers)
	mustCode(t, srv, http.MethodPut, "/api/sb/proxies/switch", `{"group":"#Auto","target":"🇭🇰 HK-01"}`, http.StatusBadRequest, tok)
	delays := doMap(t, srv, http.MethodPost, "/api/sb/proxies/delay", `{"group":"__all__"}`, tok)["delays"].(map[string]any)
	runReqs(t, srv, tok, []rc{{http.MethodPut, "/api/sb/mode", `{"mode":"global"}`, 200, nil}, {http.MethodPut, "/api/sb/mode", `{"mode":"invalid"}`, 400, nil}})
	gSnap, tr := doJSON[webui.SbProxiesSnapshot](t, srv, http.MethodGet, "/api/sb/proxies", nil, tok), doJSON[webui.SbTrafficResponse](t, srv, http.MethodGet, "/api/sb/traffic", nil, tok)
	chk(t, snap.Running && snap.Mode == "rule" && len(snap.Groups) == 4 && snap.PrimaryGroup == "Proxy" && snap.PrimaryNode == "🇭🇰 HK-01" && snap.PrimaryDelay == 62 &&
		snap.Groups[0].FailedOver && snap.Groups[0].UsedByCount > 0 && !snap.Groups[3].CanSelect && foLeft == 0 &&
		delays["🇭🇰 HK-01"] == float64(58) && delays["🇸🇬 SG-VPS"] == float64(41) && delays["#DC"] == nil &&
		gSnap.Mode == "global" && gSnap.Groups[0].Name == "GLOBAL" && tr.Running && tr.Up == 12345 && tr.Down == 67890 && tr.Connections == 3 && tr.Memory == 33554432, snap, gSnap, tr)
}

func TestProxiesDelaySSRF_TrafficBackoff_And_StatusSWR(t *testing.T) {
	srvAuth := newUI(t, func(o *webui.Options) { o.Password, o.Version = "test-pass", "v1.14.207" })
	tok := srvAuth.SessionToken()
	for _, u := range []string{"http://127.0.0.1:8080/health", "http://[::1]:8080/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/status", "http://192.168.1.1/", "http://100.64.0.1/", "http://localhost:8090/api/status", "http://router.local/probe", "file:///etc/passwd", "ftp://example.com/resource", "https://user:pass@example.com/204"} {
		mustCode(t, srvAuth, http.MethodPost, "/api/sb/proxies/delay", map[string]any{"node": "hk-node", "url": u}, http.StatusBadRequest, tok)
	}
	raceN(6, func(int) { mustCode(t, srvAuth, http.MethodGet, "/api/status", nil, http.StatusOK, tok) })
	mustCode(t, srvAuth, http.MethodPut, "/api/system/auto-update", `{"singbox":true}`, http.StatusOK, tok)
	var memHits, connHits atomic.Int32
	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/connections":
			connHits.Add(1)
			_, _ = w.Write([]byte(`{"uploadTotal":100,"downloadTotal":200,"connections":[{}]}`))
		case "/memory":
			memHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		default:
			if body, ok := map[string]string{"/version": `{"version":"1.14.0"}`, "/traffic": "{\"up\":11,\"down\":22}\n"}[r.URL.Path]; ok {
				_, _ = w.Write([]byte(body))
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		}
	}))
	defer mockClash.Close()
	sbPath := filepath.Join(t.TempDir(), "config.json")
	testkit.WriteFile0600(t, sbPath, []byte(fmt.Sprintf(`{"experimental":{"clash_api":{"external_controller":%q,"secret":""}}}`, strings.TrimPrefix(mockClash.URL, "http://"))))
	s := newUI(t, func(o *webui.Options) { o.SingBoxConfigPath = sbPath })
	mustCode(t, s, http.MethodGet, "/api/sb/traffic", nil, http.StatusOK)
	start := time.Now()
	resp := doJSON[webui.SbTrafficResponse](t, s, http.MethodGet, "/api/sb/traffic", nil)
	dur := time.Since(start)
	chk(t, dur <= 50*time.Millisecond && resp.Running && resp.Up == 11 && resp.Down == 22 && resp.Connections == 1 && connHits.Load() > 0 && memHits.Load() == 1 &&
		doMap(t, srvAuth, http.MethodGet, "/api/status", nil, tok)["singctlVersion"] == "v1.14.207", resp, dur)
}

func buildSyntheticClashConnectionsPayload(n int) []byte {
	var buf bytes.Buffer
	buf.Grow(n * 320)
	buf.WriteString(`{"downloadTotal":9876543210,"uploadTotal":123456789,"memory":45678912,"connections":[`)
	for i := range n {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"id":"conn-%d","upload":%d,"download":%d,"start":"2026-11-21T12:00:00Z","chains":["node-%d","Proxy","Selector"],"rule":"rule_set=geosite-youtube","rulePayload":"youtube.com","metadata":{"network":"tcp","type":"mixed","sourceIP":"192.168.100.%d","destinationIP":"203.0.113.%d","sourcePort":"%d","destinationPort":"443","host":"rr%d---sn-test.googlevideo.com","dnsMode":"normal"}}`, i, i*128, i*2048, i%5, (i%200)+10, (i%200)+10, 40000+i, i%10)
	}
	return append(buf.Bytes(), ']', '}')
}

func BenchmarkDecodeClashConnections_LegacyUnmarshal(b *testing.B) {
	payload := buildSyntheticClashConnectionsPayload(800)
	b.ReportAllocs()
	for b.Loop() {
		var connDoc struct {
			UploadTotal, DownloadTotal int64
			Connections                []any
		}
		if err := json.Unmarshal(payload, &connDoc); err != nil || len(connDoc.Connections) != 800 {
			b.Fatalf("err=%v len=%d", err, len(connDoc.Connections))
		}
	}
}

func BenchmarkDecodeClashConnections_Streaming(b *testing.B) {
	payload := buildSyntheticClashConnectionsPayload(800)
	var r bytes.Reader
	b.ReportAllocs()
	for b.Loop() {
		r.Reset(payload)
		if _, _, cnt, ok := clashapi.DecodeConnectionsSummary(&r); !ok || cnt != 800 {
			b.Fatalf("(%d,%v)", cnt, ok)
		}
	}
}

func BenchmarkCollectStatusSnapshot_Fresh(b *testing.B) {
	srv := webui.New(webui.Options{ConfigPath: b.TempDir() + "/singctl.yaml", Version: "v1.14.207", SkipAdGuardProbeForTest: true})
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rec := httptest.NewRecorder()
		srv.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status?fresh=1", nil))
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}
