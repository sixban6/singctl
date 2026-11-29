// 文件职责：覆盖 SubHub 访问审计、三阶段启停与 config.Store 快照、策略链解码、7 协议编解码/OCP 注册表及强类型存储同步。
package subhub_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/subhub"
	"singctl/internal/testkit"

	"github.com/sixban6/singgen/pkg/model"
	"gopkg.in/yaml.v3"
)

func TestSubHub_AccessRiskAndAuditLog(t *testing.T) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	oldStr := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)

	if r := subhub.EvaluateAccessRisk(nil); r.Level != "safe" || r.Reasons == nil || len(r.Reasons) != 0 {
		t.Fatalf("empty risk: %+v", r)
	}
	if r := subhub.EvaluateAccessRisk([]subhub.AccessLogEntry{
		{Timestamp: nowStr, IP: "198.51.100.1", CountryCode: "SG", UserAgent: "Shadowrocket/2075", Status: "ok"},
		{Timestamp: nowStr, IP: "198.51.100.2", CountryCode: "SG", UserAgent: "ClashMetaForAndroid/2.10", Status: "ok"},
		{Timestamp: oldStr, IP: "203.0.113.99", CountryCode: "RU", UserAgent: "python-requests/2.31", Status: "ok"},
	}); r.Level != "safe" || r.UniqueIPs24h != 2 || r.UniqueCountries24h != 1 {
		t.Fatalf("safe risk: %+v", r)
	}
	if r := subhub.EvaluateAccessRisk([]subhub.AccessLogEntry{
		{Timestamp: nowStr, IP: "198.51.100.10", Status: "denied"},
		{Timestamp: nowStr, IP: "198.51.100.11", Status: "denied"},
		{Timestamp: nowStr, IP: "198.51.100.12", Status: "denied"},
	}); r.Level != "warn" || r.DeniedHits24h != 3 {
		t.Fatalf("denied warn: %+v", r)
	}
	var highLogs []subhub.AccessLogEntry
	for i := 1; i <= 11; i++ {
		highLogs = append(highLogs, subhub.AccessLogEntry{
			Timestamp: nowStr, IP: fmt.Sprintf("203.0.113.%d", i),
			CountryCode: []string{"US", "NL", "DE", "RU"}[i%4], UserAgent: "python-requests/2.31.0", Status: "ok",
		})
	}
	if r := subhub.EvaluateAccessRisk(highLogs); r.Level != "high" || r.UniqueIPs24h != 11 || r.UniqueCountries24h != 4 || len(r.Reasons) < 2 {
		t.Fatalf("high risk: %+v", r)
	}
	if !subhub.IsSuspiciousSubUA("") || !subhub.IsSuspiciousSubUA("curl/8.5.0") || !subhub.IsSuspiciousSubUA("Go-http-client/2.0") || subhub.IsSuspiciousSubUA("Shadowrocket/2078") {
		t.Fatal("IsSuspiciousSubUA mismatch")
	}

	dir := t.TempDir()
	st := subhub.NewStore(dir, filepath.Join(dir, "sub-store.json"))
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			st.RecordAccess(subhub.AccessLogEntry{IP: fmt.Sprintf("198.51.100.%d", i+1), ClientApp: "Sing-box", UserAgent: "SFI/1.12.0", Target: "Sing-Box", Status: "ok"})
			_, _ = st.ListAccessLogs()
		})
	}
	wg.Wait()
	testkit.AssertPerm0600(t, filepath.Join(dir, ".access_audit.json"))
}

func TestSubHub_LifecycleAndConfigStore(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	readyCh, errCh := make(chan string, 1), make(chan error, 1)
	srv := subhub.NewServer(subhub.Options{Listen: "127.0.0.1:0", DataDir: dir, Version: "v1.14.158", OnReady: func(a string) { readyCh <- a }})
	go func() { errCh <- srv.ServeContext(ctx) }()

	var addr string
	select {
	case addr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("OnReady timeout")
	}
	testkit.AssertPerm0600(t, filepath.Join(dir, "key"))
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeContext shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeContext shutdown timeout")
	}

	cCtx, cCancel := context.WithCancel(t.Context())
	cCancel()
	if err := subhub.NewServer(subhub.Options{Listen: "127.0.0.1:0", DataDir: t.TempDir()}).ServeContext(cCtx); err == nil {
		t.Fatal("expected error for pre-cancelled context")
	}

	// Hot-path config.Store snapshot reuse & invalidation.
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "singctl.yaml")
	testkit.WriteFile0600(t, cfgPath, []byte("github:\n  mirror_url: \"https://mirror.example.com\"\nhy2:\n  up: 80\n  down: 260\n"))
	var loadCalls atomic.Int32
	store := config.NewStore(cfgPath, config.WithLoader(func(p string) (*config.Config, error) { loadCalls.Add(1); return config.Load(p) }))
	srv2 := subhub.NewServer(subhub.Options{DataDir: cfgDir, ConfigPath: cfgPath, ConfigStore: store})
	key, err := srv2.Store().EnsureKey()
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	if _, err := srv2.Store().UpsertSource(t.Context(), subhub.SourceUpsertInput{
		Name: "test_src", Source: "local", Content: "hysteria2://test-pass@198.51.100.10:443?sni=node.example.com#hy2-node", Enabled: &enabled,
	}); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:3001/"+key+"/download/collection/all?target=ClashMeta", nil)
		req.RemoteAddr = "198.51.100.25:51234"
		if opts := srv2.LoadRenderOptions(req, subhub.TargetClashMeta); opts.MirrorURL != "https://mirror.example.com" || opts.UpMbps != 80 || opts.DownMbps != 260 {
			t.Fatalf("unexpected opts: %+v", opts)
		}
	}
	if loadCalls.Load() != 1 {
		t.Fatalf("expected 1 YAML load, got %d", loadCalls.Load())
	}
	testkit.WriteFile0600(t, cfgPath, []byte("github:\n  mirror_url: \"https://mirror2.example.com/gh\"\nhy2:\n  up: 150\n  down: 500\n"))
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:3001/"+key+"/download/collection/all?target=ClashMeta", nil)
	if opts2 := srv2.LoadRenderOptions(req2, subhub.TargetClashMeta); !strings.Contains(opts2.MirrorURL, "mirror2.example.com") || opts2.UpMbps != 150 || opts2.DownMbps != 500 || loadCalls.Load() != 2 {
		t.Fatalf("reload failed: opts=%+v loads=%d", opts2, loadCalls.Load())
	}
}

func TestSubHub_PayloadDecoderChain(t *testing.T) {
	ctx := t.Context()
	for _, in := range [][]byte{nil, {}, []byte("   \r\n\t  "), bytes.Repeat([]byte("A"), subhub.MaxRemoteSubBytes+64), []byte("<html><body>403 Forbidden</body></html>")} {
		if n, u := subhub.DecodeRawSubscriptionWithChain(ctx, in); len(n) != 0 || len(u) != 0 {
			t.Fatalf("expected empty for invalid payload (%d bytes): n=%d u=%d", len(in), len(n), len(u))
		}
	}

	legacySS := base64.RawStdEncoding.EncodeToString([]byte("aes-256-gcm:test-pass@node1.example.com:8388"))
	plain := "# comment\n// ignore\nvless://11111111-1111-1111-1111-111111111111@node1.example.com:443?security=tls&sni=node1.example.com#测试节点\nss://" + legacySS + "#SS节点\nnot-a-valid-line\n"
	for _, raw := range [][]byte{[]byte(plain), []byte(base64.RawURLEncoding.EncodeToString([]byte(plain)))} {
		if n, u := subhub.DecodeRawSubscriptionWithChain(ctx, raw); len(u) != 2 || len(n) == 0 {
			t.Fatalf("plain/b64 decode failed: n=%d u=%v", len(n), u)
		}
	}
	sbJSON := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"us1","server":"198.51.100.10","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"server_name":"node1.example.com"}},{"type":"hysteria2","tag":"jp1","server":"203.0.113.20","server_port":443,"password":"test-pass","tls":{"enabled":true,"server_name":"node2.example.com"}}]}`
	if n, u := subhub.DecodeRawSubscriptionWithChain(ctx, []byte(sbJSON)); len(n) != 2 || len(u) != 2 {
		t.Fatalf("singbox JSON decode: n=%d u=%d", len(n), len(u))
	}
	if n, u := subhub.DecodeRawSubscriptionWithChain(ctx, []byte("proxies:\n  - name: hk1\n    type: trojan\n    server: node1.example.com\n    port: 443\n    password: test-pass\n")); len(n) != 1 || len(u) != 1 {
		t.Fatalf("clash YAML decode: n=%d u=%d", len(n), len(u))
	}
	custom := subhub.SubscriptionPayloadDecoder{
		Name: "custom_token", Match: func(s string) bool { return s == "CUSTOM-SCHEME" },
		Decode: func(context.Context, string) ([]model.Node, []string) {
			return []model.Node{{Type: "trojan", Tag: "custom", Addr: "198.51.100.1", Port: 443, Password: "test"}}, []string{"trojan://test@198.51.100.1:443#custom"}
		},
	}
	if n, u := subhub.DecodeRawSubscriptionWithChain(ctx, []byte("CUSTOM-SCHEME"), custom); len(n) != 1 || len(u) != 1 || n[0].Tag != "custom" {
		t.Fatalf("custom decoder failed: %+v %v", n, u)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if n, u := subhub.DecodeRawSubscriptionWithChain(ctx, []byte("vless://11111111-1111-1111-1111-111111111111@node1.example.com:443#n1\n")); len(n) == 0 || len(u) != 1 {
				t.Errorf("concurrent decode failed: n=%d u=%d", len(n), len(u))
			}
		})
	}
	wg.Wait()
}

func TestSubHub_ProtocolCodecAndOCP(t *testing.T) {
	ctx := t.Context()
	reg := subhub.DefaultProtocols()
	for _, typ := range []string{"vless", "hysteria2", "trojan", "shadowsocks", "ss", "vmess", "tuic", "anytls"} {
		if _, ok := reg.Resolve(typ); !ok {
			t.Fatalf("missing protocol %q", typ)
		}
	}
	if _, ok := reg.Resolve("unknown_proto"); ok || reg.HasSupportedScheme("socks://198.51.100.1:1080#s") {
		t.Fatal("unknown protocol/scheme must fail")
	}
	for _, u := range []string{"vless://11111111-1111-1111-1111-111111111111@node1.example.com:443#v", "hy2://test-pass@node1.example.com:443#h", "anytls://test-pass@node1.example.com:443#a", "tuic://11111111-1111-1111-1111-111111111111:test-pass@node1.example.com:443#t"} {
		if !reg.HasSupportedScheme(u) {
			t.Fatalf("expected supported scheme %s", u)
		}
	}

	sbJSON := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"vless-1","server":"198.51.100.10","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"node1.example.com","alpn":["h2"],"utls":{"fingerprint":"firefox"},"reality":{"enabled":true,"public_key":"pub123","short_id":"abcd"}}},{"type":"hysteria2","tag":"hy2-1","server":"198.51.100.11","server_port":8443,"password":"test-pass","obfs":{"type":"salamander","password":"obfs-pass"},"tls":{"enabled":true,"server_name":"hy2.example.com"}},{"type":"trojan","tag":"trojan-1","server":"198.51.100.12","server_port":443,"password":"test-pass","tls":{"enabled":true,"server_name":"tr.example.com"},"transport":{"type":"ws","path":"/ws","headers":{"Host":"ws.example.com"}}},{"type":"shadowsocks","tag":"ss-1","server":"198.51.100.13","server_port":8388,"password":"test-pass","method":"2022-blake3-aes-128-gcm"},{"type":"vmess","tag":"vmess-1","server":"198.51.100.14","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"server_name":"vm.example.com"},"transport":{"type":"grpc","service_name":"grpc-svc"}},{"type":"tuic","tag":"tuic-1","server":"198.51.100.15","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"test-pass","congestion_control":"bbr","udp_relay_mode":"native","tls":{"enabled":true,"server_name":"tuic.example.com"}},{"type":"anytls","tag":"anytls-1","server":"198.51.100.16","server_port":443,"password":"test-pass","idle_session_check_interval":"30s","idle_session_timeout":"30s","min_idle_session":5,"tls":{"enabled":true,"server_name":"any.example.com"}},{"type":"unknown_proto","tag":"skip-me","server":"198.51.100.17","server_port":443}]}`
	if n, u := subhub.ParseRawSubscriptionPayload(ctx, []byte(sbJSON)); len(n) != 7 || len(u) != 7 || n[0].Extra["security"] != "reality" || n[1].Extra["obfs"] == nil || n[3].Extra["method"] != "2022-blake3-aes-128-gcm" || n[5].Extra["congestion_control"] != "bbr" || n[6].Extra["min_idle_session"] != 5 {
		t.Fatalf("singbox 7-proto decode failed: n=%+v u=%d", n, len(u))
	}
	clashYAML := "proxies:\n  - {name: vless-c, type: vless, server: 203.0.113.10, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, servername: v.example.com, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: {public-key: pub123, short-id: abcd}}\n  - {name: hy2-c, type: hysteria2, server: 203.0.113.11, port: 8443, password: test-pass, sni: h.example.com, obfs: salamander, obfs-password: opw}\n  - {name: tr-c, type: trojan, server: 203.0.113.12, port: 443, password: test-pass, sni: t.example.com, network: ws, ws-opts: {path: /ws, headers: {Host: ws.example.com}}}\n  - {name: ss-c, type: ss, server: 203.0.113.13, port: 8388, password: test-pass, cipher: aes-256-gcm}\n  - {name: vm-c, type: vmess, server: 203.0.113.14, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, servername: vm.example.com}\n  - {name: tuic-c, type: tuic, server: 203.0.113.15, port: 443, uuid: 11111111-1111-1111-1111-111111111111, password: test-pass, sni: tuic.example.com}\n  - {name: any-c, type: anytls, server: 203.0.113.16, port: 443, password: test-pass, sni: any.example.com}\n  - {name: invalid-port, type: trojan, server: 203.0.113.17, port: 0, password: test-pass}\n  - {name: unknown-c, type: wireguard, server: 203.0.113.18, port: 51820}\n"
	if n, u := subhub.ParseRawSubscriptionPayload(ctx, []byte(clashYAML)); len(n) != 7 || len(u) != 7 {
		t.Fatalf("clash 7-proto decode failed: n=%d u=%d", len(n), len(u))
	}

	nodes := []model.Node{
		{Type: "vless", Tag: "v1,test", Addr: "198.51.100.10", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: model.Security{TLS: true, ServerName: "v.example.com", ALPN: []string{"h2"}}, Transport: model.Transport{Net: "ws", Host: "ws.example.com", Path: "/ws"}, Extra: map[string]any{"flow": "xtls-rprx-vision", "security": "reality", "public_key": "pk1", "short_id": "sid1"}},
		{Type: "hysteria2", Tag: "hy2-1", Addr: "198.51.100.11", Port: 8443, Password: "test-pass", Security: model.Security{TLS: true, SkipVerify: true, ServerName: "hy2.example.com", ALPN: []string{"h3"}}, Extra: map[string]any{"obfs": map[string]string{"type": "salamander", "password": "opw"}}},
		{Type: "trojan", Tag: "tr-1", Addr: "198.51.100.12", Port: 443, Password: "test-pass", Security: model.Security{TLS: true, ServerName: "tr.example.com"}, Transport: model.Transport{Net: "grpc", Path: "grpc-svc"}},
		{Type: "ss", Tag: "ss-1", Addr: "198.51.100.13", Port: 8388, Password: "test-pass"},
		{Type: "vmess", Tag: "vm-1", Addr: "198.51.100.14", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: model.Security{TLS: true, ServerName: "vm.example.com", ALPN: []string{"h2"}}},
		{Type: "tuic", Tag: "tuic-1", Addr: "198.51.100.15", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Password: "test-pass", Security: model.Security{TLS: true, SkipVerify: true, ServerName: "tuic.example.com"}, Extra: map[string]any{"congestion_control": "bbr", "udp_relay_mode": "native"}},
		{Type: "anytls", Tag: "any-1", Addr: "198.51.100.16", Port: 443, Password: "test-pass", Security: model.Security{TLS: true, ServerName: "any.example.com"}, Extra: map[string]any{"idle_session_check_interval": "30s", "min_idle_session": 3}},
		{Type: "unknown_proto", Tag: "skip", Addr: "198.51.100.17", Port: 443},
		{Type: "trojan", Tag: "bad-port", Addr: "198.51.100.18", Port: 0},
	}
	for i := range 7 {
		if subhub.NodeToURI(nodes[i]) == "" {
			t.Fatalf("empty URI for %s", nodes[i].Type)
		}
	}
	if subhub.NodeToURI(nodes[7]) != "" {
		t.Fatal("expected empty URI for unknown_proto")
	}
	rawVM, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(subhub.NodeToURI(nodes[4]), "vmess://"))
	var vmMap map[string]any
	if err := json.Unmarshal(rawVM, &vmMap); err != nil || vmMap["tls"] != "tls" {
		t.Fatalf("vmess payload: %s", string(rawVM))
	}
	if ssURI := subhub.NodeToURI(model.Node{Type: "ss", Tag: "t", Addr: "198.51.100.13", Port: 8388, Password: "p?"}); !strings.HasPrefix(ssURI, "ss://") || strings.Contains(ssURI, "/@") {
		t.Fatalf("ss URI: %s", ssURI)
	}

	bundle := &subhub.ResolvedBundle{Name: "test-bundle", Nodes: nodes}
	clashRes, err := subhub.RenderBundle(ctx, bundle, subhub.RenderOptions{Target: subhub.TargetClashMeta, UpMbps: 100, DownMbps: 200})
	if err != nil {
		t.Fatal(err)
	}
	var clashDoc struct{ Proxies []map[string]any `yaml:"proxies"` }
	if err := yaml.Unmarshal(clashRes.Body, &clashDoc); err != nil || len(clashDoc.Proxies) != 7 || clashDoc.Proxies[0]["client-fingerprint"] != "chrome" || clashDoc.Proxies[3]["cipher"] != "aes-256-gcm" {
		t.Fatalf("ClashMeta render: err=%v proxies=%d", err, len(clashDoc.Proxies))
	}
	surgeRes, _ := subhub.RenderBundle(ctx, bundle, subhub.RenderOptions{Target: subhub.TargetSurge, DownMbps: 200})
	for _, want := range []string{"= hysteria2,", "= trojan,", "= ss,", "= vmess,", "= tuic-v5,", "= anytls,"} {
		if !strings.Contains(string(surgeRes.Body), want) {
			t.Fatalf("Surge missing %q", want)
		}
	}
	if strings.Contains(string(surgeRes.Body), "vless") {
		t.Fatal("Surge must skip vless")
	}
	loonRes, _ := subhub.RenderBundle(ctx, bundle, subhub.RenderOptions{Target: subhub.TargetLoon})
	for _, want := range []string{"= Hysteria2,", "= VLESS,", "= trojan,", "= Shadowsocks,"} {
		if !strings.Contains(string(loonRes.Body), want) {
			t.Fatalf("Loon missing %q", want)
		}
	}
	for _, skip := range []string{"tuic-1", "vm-1", "any-1"} {
		if strings.Contains(string(loonRes.Body), skip) {
			t.Fatalf("Loon should skip %q", skip)
		}
	}
	if fb, _ := subhub.RenderBundle(ctx, bundle, subhub.RenderOptions{Target: subhub.TargetFormat("unknown")}); fb.Format != subhub.TargetBase64 {
		t.Fatalf("fallback format=%s", fb.Format)
	}

	customReg := subhub.NewProtocolRegistry(subhub.ProtocolCodec{
		Type: "customproto", Aliases: []string{"cp"}, URISchemes: []string{"customproto://", "cp://"},
		DecodeSingBox: func(ob map[string]any, n *model.Node) bool { n.Password = subhub.AsString(ob["token"]); return n.Password != "" },
		DecodeClash:   func(p map[string]any, n *model.Node) bool { n.Password = subhub.AsString(p["token"]); return n.Password != "" },
		EncodeURI:     func(n model.Node, hp, frag string) string { return "customproto://" + url.User(n.Password).String() + "@" + hp + "#" + frag },
		EncodeClash:   func(n model.Node, b map[string]any, _ subhub.RenderOptions) (map[string]any, bool) { b["type"], b["token"] = "customproto", n.Password; return b, true },
		EncodeSurgeLine: func(n model.Node, tag string, _ subhub.RenderOptions) (string, bool) { return tag + " = customproto, " + n.Addr, true },
		EncodeLoonLine:  func(n model.Node, tag string, _ subhub.RenderOptions) (string, bool) { return tag + " = CustomProto, " + n.Addr, true },
	})
	var sbNode, clashNode model.Node
	if !customReg.HasSupportedScheme("cp://secret@198.51.100.1:443#n") || !customReg.DecodeSingBox("cp", map[string]any{"token": "tok1"}, &sbNode) || sbNode.Password != "tok1" || !customReg.DecodeClash("customproto", map[string]any{"token": "tok2"}, &clashNode) {
		t.Fatal("custom OCP codec failed")
	}
	sbNode.Addr, sbNode.Port = "198.51.100.1", 443
	if customReg.EncodeURI(sbNode, "198.51.100.1:443", "n1") != "customproto://tok1@198.51.100.1:443#n1" {
		t.Fatal("custom EncodeURI failed")
	}
	if p, ok := customReg.EncodeClash(sbNode, map[string]any{"name": "n1"}, subhub.RenderOptions{}); !ok || p["token"] != "tok1" {
		t.Fatal("custom EncodeClash failed")
	}
	if l, ok := customReg.EncodeSurgeLine(sbNode, "n1", subhub.RenderOptions{}); !ok || !strings.Contains(l, "customproto") {
		t.Fatal("custom Surge failed")
	}
	if l, ok := customReg.EncodeLoonLine(sbNode, "n1", subhub.RenderOptions{}); !ok || !strings.Contains(l, "CustomProto") {
		t.Fatal("custom Loon failed")
	}

	var wg sync.WaitGroup
	raceBundle := &subhub.ResolvedBundle{Name: "race", Nodes: nodes[:2]}
	for range 8 {
		wg.Go(func() {
			for _, target := range []subhub.TargetFormat{subhub.TargetBase64, subhub.TargetPlain, subhub.TargetClashMeta, subhub.TargetSurge, subhub.TargetLoon} {
				if _, err := subhub.RenderBundle(ctx, raceBundle, subhub.RenderOptions{Target: target}); err != nil {
					t.Errorf("concurrent RenderBundle(%s): %v", target, err)
				}
			}
		})
	}
	wg.Wait()
}

func TestSubHub_TypedDocLosslessAndSync(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "sub-store.json")
	otherHy2 := "hysteria2://other-uuid@jp1.example.com:443/?sni=jp1.example.com&alpn=h3&insecure=0#sec_jp1_hy2"
	oldHy2 := "hysteria2://old-uuid@us1.example.com:443/?sni=us1.example.com&alpn=h3&insecure=0#sec_us1_hy2"
	seed := `{"schemaVersion":"2.1","customPlugin":{"enabled":true,"ttl":300},"subs":[{"name":"auto_generated_hy2","display-name":"Legacy Hy2 Name","source":"local","content":"` + otherHy2 + `\n` + oldHy2 + `","customSubAttr":"keep-sub-extra"},{"name":"auto_generated_hy2","displayName":"Duplicate Entry","source":"local","content":"` + oldHy2 + `"},{"name":"auto_generated_tuic","displayName":"Deprecated TUIC","source":"local","content":"tuic://11111111-1111-1111-1111-111111111111:pass@us1.example.com:443/#old"},{"name":"auto_generated_anytls","displayName":"Deprecated AnyTLS","source":"local","content":"anytls://pass@us1.example.com:443/#old"},{"name":"manual_extra","display-name":"Manual Legacy Display","source":"local","content":"ss://YWVzLTI1Ni1nY206cGFzcw@203.0.113.88:8388#Manual-SS","icon":"https://example.com/icon.png"}],"collections":[{"name":"Auto","displayName":"Auto","subscriptions":["auto_generated_hy2"]},{"name":"all","displayName":"all","subscriptions":["manual_extra","ghost_sub","auto_generated_tuic"],"customColAttr":"keep-col-extra"}]}`
	testkit.WriteFile0600(t, filePath, []byte(seed))

	st := subhub.NewStore(dir, filePath)
	newHy2 := "hysteria2://11111111-1111-1111-1111-111111111111@us1.example.com:8443/?sni=us1.example.com&alpn=h3&insecure=0#sec_us1_hy2"
	newVLESS := "vless://11111111-1111-1111-1111-111111111111@us1.example.com:443?type=tcp&encryption=none&security=reality&pbk=testpbk&fp=chrome&sni=www.example.com&sid=01020304&flow=xtls-rprx-vision#sec_us1_vr"
	if err := st.SyncAutoServerNodes(subhub.SyncServerNodesInput{NodeDomain: "us1.example.com", Hy2URI: newHy2, Hy2Tag: "sec_us1_hy2", VlessURI: newVLESS, VrTag: "sec_us1_vr"}); err != nil {
		t.Fatal(err)
	}
	testkit.AssertPerm0600(t, filePath+".bak", filePath)
	rawOut, _ := os.ReadFile(filePath)
	if strings.Contains(string(rawOut), `"display-name"`) {
		t.Fatal("must not dual-write legacy display-name")
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawOut, &parsed); err != nil || parsed["schemaVersion"] != "2.1" || parsed["customPlugin"] == nil {
		t.Fatalf("extra top-level lost: %v", parsed)
	}
	sources, err := st.ListSources()
	if err != nil || len(sources) != 3 {
		t.Fatalf("expected 3 sources, got %d err=%v", len(sources), err)
	}
	byName := make(map[string]subhub.SourceItem, len(sources))
	for _, s := range sources {
		byName[s.Name] = s
	}
	if byName["manual_extra"].DisplayName != "Manual Legacy Display" || byName["auto_generated_vless"].Content != newVLESS {
		t.Fatalf("source migration mismatch: %+v", byName)
	}
	if lines := strings.Split(byName["auto_generated_hy2"].Content, "\n"); len(lines) != 2 || lines[0] != otherHy2 || lines[1] != newHy2 {
		t.Fatalf("hy2 sync lines=%v", lines)
	}
	cols := parsed["collections"].([]any)
	if len(cols) != 1 || cols[0].(map[string]any)["customColAttr"] != "keep-col-extra" || len(cols[0].(map[string]any)["subscriptions"].([]any)) != 3 {
		t.Fatalf("collections mismatch: %v", cols)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _, _ = st.ListSources() })
		wg.Go(func() {
			_ = st.SyncAutoServerNodes(subhub.SyncServerNodesInput{NodeDomain: "us1.example.com", Hy2URI: newHy2, Hy2Tag: "sec_us1_hy2", VlessURI: newVLESS, VrTag: "sec_us1_vr"})
		})
	}
	wg.Wait()
}
