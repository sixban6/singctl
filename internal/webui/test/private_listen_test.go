// 文件职责：验证客户端 WebUI 默认仅绑定内网/回环/Tailscale 接口、拒绝公网 IP 监听与来源访问、以及接口热插拔动态增删监听（TDD 前置测试）。
package webui_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"singctl/internal/testkit"
	"singctl/internal/webui"
)

func TestPrivateListen_IsPrivateBindIP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		ip   string
		want bool
	}{
		{"loopback_v4", "127.0.0.1", true},
		{"loopback_v4_alt", "127.0.0.2", true},
		{"loopback_v6", "::1", true},
		{"rfc1918_10", "10.0.0.1", true},
		{"rfc1918_172", "172.16.8.1", true},
		{"rfc1918_192", "192.168.1.1", true},
		{"tailscale_cgnat_low", "100.64.0.1", true},
		{"tailscale_cgnat_high", "100.127.255.254", true},
		{"ula_tailscale_v6", "fd7a:115c:a1e0::1", true},
		{"ula_fc00", "fc00::1", true},
		{"v4_mapped_private", "::ffff:192.168.1.1", true},
		{"v4_mapped_cgnat", "::ffff:100.64.1.2", true},
		{"public_v4_doc1", "203.0.113.10", false},
		{"public_v4_doc2", "198.51.100.20", false},
		{"public_v4_100_outside_cgnat", "100.128.0.1", false},
		{"public_v4_100_below_cgnat", "100.63.255.254", false},
		{"public_v6_global", "2001:db8::1", false},
		{"public_v6_isp", "240e:390::1", false},
		{"v4_mapped_public", "::ffff:203.0.113.10", false},
		{"link_local_v4", "169.254.1.1", false},
		{"link_local_v6", "fe80::1", false},
		{"unspecified_v4", "0.0.0.0", false},
		{"unspecified_v6", "::", false},
		{"multicast_v4", "224.0.0.1", false},
		{"multicast_v6", "ff02::1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tc.ip)
			if got := webui.IsPrivateBindIP(ip); got != tc.want {
				t.Fatalf("IsPrivateBindIP(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
	if webui.IsPrivateBindIP(netip.Addr{}) {
		t.Fatalf("expected invalid zero netip.Addr to return false")
	}
}

func TestPrivateListen_IsExcludedWANInterfaceName(t *testing.T) {
	t.Parallel()
	for _, excluded := range []string{"pppoe-wan", "PPPOE-WAN", "ppp0", "wan", "wan6", "wwan0", " pppoe-isp "} {
		if !webui.IsExcludedWANInterfaceName(excluded) {
			t.Fatalf("expected %q to be excluded as WAN interface", excluded)
		}
	}
	for _, allowed := range []string{"lo", "br-lan", "br-lan.27", "eth0", "eth1", "tailscale0", "en0", "utun3", ""} {
		if webui.IsExcludedWANInterfaceName(allowed) {
			t.Fatalf("expected %q NOT to be excluded", allowed)
		}
	}
}

func TestPrivateListen_IsWildcardListenAddr(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr     string
		wantPort string
		wantOK   bool
	}{
		{":8090", "8090", true},
		{"0.0.0.0:8090", "8090", true},
		{"[::]:8090", "8090", true},
		{":0", "0", true},
		{"127.0.0.1:8090", "", false},
		{"192.168.1.1:8090", "", false},
		{"[::1]:8090", "", false},
		{"", "", false},
		{"bad-addr", "", false},
	}
	for _, tc := range cases {
		port, ok := webui.IsWildcardListenAddr(tc.addr)
		if ok != tc.wantOK || port != tc.wantPort {
			t.Fatalf("IsWildcardListenAddr(%q) = (%q, %v), want (%q, %v)", tc.addr, port, ok, tc.wantPort, tc.wantOK)
		}
	}
}

func TestPrivateListen_SelectPrivateBindAddrs(t *testing.T) {
	t.Parallel()
	mustIP := netip.MustParseAddr
	ifaces := []webui.PrivateBindInterface{
		{Name: "lo", Up: true, Addrs: []netip.Addr{mustIP("127.0.0.1"), mustIP("::1")}},
		{Name: "br-lan", Up: true, Addrs: []netip.Addr{mustIP("192.168.1.1"), mustIP("2001:db8:1::1"), mustIP("fe80::1")}},
		{Name: "pppoe-wan", Up: true, Addrs: []netip.Addr{mustIP("203.0.113.10"), mustIP("2001:db8:2::1"), mustIP("100.64.99.99"), mustIP("192.168.250.1")}},
		{Name: "tailscale0", Up: true, Addrs: []netip.Addr{mustIP("100.64.0.10"), mustIP("fd7a:115c:a1e0::1")}},
		{Name: "br-down", Up: false, Addrs: []netip.Addr{mustIP("10.9.9.1")}},
		{Name: "dup-lan", Up: true, Addrs: []netip.Addr{mustIP("192.168.1.1")}},
	}
	got := webui.SelectPrivateBindAddrs(ifaces)
	want := []netip.Addr{
		mustIP("127.0.0.1"),
		mustIP("192.168.1.1"),
		mustIP("100.64.0.10"),
		mustIP("::1"),
		mustIP("fd7a:115c:a1e0::1"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("SelectPrivateBindAddrs mismatch:\n got=%v\nwant=%v", got, want)
	}

	// Empty or nil interfaces must still anchor on 127.0.0.1
	fallback := webui.SelectPrivateBindAddrs(nil)
	if !slices.Equal(fallback, []netip.Addr{mustIP("127.0.0.1")}) {
		t.Fatalf("SelectPrivateBindAddrs(nil) = %v, want [127.0.0.1]", fallback)
	}
}

func TestPrivateListen_WrapPrivateSourceGuard(t *testing.T) {
	t.Parallel()
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	guarded := webui.WrapPrivateSourceGuard(inner)

	cases := []struct {
		name       string
		remoteAddr string
		wantCode   int
	}{
		{"loopback_v4", "127.0.0.1:45123", http.StatusOK},
		{"loopback_v6", "[::1]:45123", http.StatusOK},
		{"rfc1918_192", "192.168.1.50:45123", http.StatusOK},
		{"rfc1918_10", "10.10.0.5:45123", http.StatusOK},
		{"tailscale_v4", "100.64.0.10:45123", http.StatusOK},
		{"tailscale_v6", "[fd7a:115c:a1e0::1]:45123", http.StatusOK},
		{"link_local_v6", "[fe80::1]:45123", http.StatusOK},
		{"public_v4_blocked", "203.0.113.9:51234", http.StatusForbidden},
		{"public_v6_blocked", "[2001:db8::9]:51234", http.StatusForbidden},
		{"v4_mapped_public_blocked", "[::ffff:198.51.100.5]:51234", http.StatusForbidden},
		{"empty_remote_blocked", "", http.StatusForbidden},
		{"malformed_remote_blocked", "not-an-ip", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			req.RemoteAddr = tc.remoteAddr
			rec := httptest.NewRecorder()
			guarded.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("RemoteAddr=%q got HTTP %d, want %d (body=%q)", tc.remoteAddr, rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

type fakeBindListener struct {
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func newFakeBindListener(addr string) *fakeBindListener {
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		tcpAddr = &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8090}
	}
	return &fakeBindListener{addr: tcpAddr, closed: make(chan struct{})}
}

func (f *fakeBindListener) Accept() (net.Conn, error) {
	<-f.closed
	return nil, net.ErrClosed
}

func (f *fakeBindListener) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeBindListener) Addr() net.Addr { return f.addr }

func TestPrivateListen_ServeContextDynamicReconcileAndNoWildcard(t *testing.T) {
	t.Parallel()
	mustIP := netip.MustParseAddr
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\n")

	var mu sync.Mutex
	ifaces := []webui.PrivateBindInterface{
		{Name: "lo", Up: true, Addrs: []netip.Addr{mustIP("127.0.0.1")}},
		{Name: "br-lan", Up: true, Addrs: []netip.Addr{mustIP("192.168.1.1"), mustIP("2001:db8:1::1")}},
		{Name: "pppoe-wan", Up: true, Addrs: []netip.Addr{mustIP("203.0.113.10"), mustIP("2001:db8:2::1")}},
	}
	active := map[string]*fakeBindListener{}
	var allBound []string

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	readyCh := make(chan string, 1)
	srv := webui.New(webui.Options{
		ConfigPath:                     cfgPath,
		Listen:                         ":8090",
		Version:                        "v1.14.245-test",
		SkipAdGuardProbeForTest:        true,
		DisableAuditIPC:                true,
		EmbeddedInDaemon:               true,
		PrivateListenReconcileInterval: 20 * time.Millisecond,
		ListenInterfacesForTest: func() ([]webui.PrivateBindInterface, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(ifaces), nil
		},
		PrivateListenDialerForTest: func(_, address string) (net.Listener, error) {
			ln := newFakeBindListener(address)
			mu.Lock()
			allBound = append(allBound, address)
			active[address] = ln
			mu.Unlock()
			return ln, nil
		},
		OnReady: func(addr string) {
			select {
			case readyCh <- addr:
			default:
			}
		},
	})

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeContext(ctx) }()

	select {
	case readyAddr := <-readyCh:
		if readyAddr != "127.0.0.1:8090" {
			t.Fatalf("OnReady addr = %q, want 127.0.0.1:8090", readyAddr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for ServeContext OnReady")
	}

	// Verify initial bindings: only 127.0.0.1:8090 and 192.168.1.1:8090 (zero wildcard, zero public IP)
	mu.Lock()
	for _, b := range allBound {
		if b == ":8090" || b == "0.0.0.0:8090" || b == "[::]:8090" || b == "203.0.113.10:8090" || b == "[2001:db8:1::1]:8090" || b == "[2001:db8:2::1]:8090" {
			mu.Unlock()
			t.Fatalf("forbidden wildcard or public listen address bound: %s", b)
		}
	}
	if _, ok := active["127.0.0.1:8090"]; !ok {
		mu.Unlock()
		t.Fatalf("expected 127.0.0.1:8090 bound, got %v", allBound)
	}
	if _, ok := active["192.168.1.1:8090"]; !ok {
		mu.Unlock()
		t.Fatalf("expected 192.168.1.1:8090 bound, got %v", allBound)
	}
	// Hotplug tailscale0 interface
	ifaces = append(ifaces, webui.PrivateBindInterface{
		Name: "tailscale0", Up: true, Addrs: []netip.Addr{mustIP("100.64.0.10"), mustIP("fd7a:115c:a1e0::1")},
	})
	mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		_, hasTS4 := active["100.64.0.10:8090"]
		_, hasTS6 := active["[fd7a:115c:a1e0::1]:8090"]
		mu.Unlock()
		if hasTS4 && hasTS6 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	ts4Ln, hasTS4 := active["100.64.0.10:8090"]
	ts6Ln, hasTS6 := active["[fd7a:115c:a1e0::1]:8090"]
	mu.Unlock()
	if !hasTS4 || !hasTS6 {
		t.Fatalf("expected hotplugged tailscale0 listeners (v4=%v, v6=%v)", hasTS4, hasTS6)
	}

	// Remove tailscale0 and verify listeners are closed cleanly
	mu.Lock()
	ifaces = ifaces[:len(ifaces)-1]
	mu.Unlock()
	select {
	case <-ts4Ln.closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected removed tailscale0 IPv4 listener to be closed")
	}
	select {
	case <-ts6Ln.closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected removed tailscale0 IPv6 listener to be closed")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeContext shutdown returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("ServeContext did not exit after cancel")
	}
}

func TestPrivateListen_ServeContextLoopbackFailureAndAllowPublicOptIn(t *testing.T) {
	t.Parallel()
	cfgPath := testkit.NewTempConfigYAML(t, "subs:\n  - name: main\n    url: https://example.com/sub\n")

	// 1. Mandatory 127.0.0.1 failure must fail fast
	srvFail := webui.New(webui.Options{
		ConfigPath:              cfgPath,
		Listen:                  ":8090",
		SkipAdGuardProbeForTest: true,
		DisableAuditIPC:         true,
		EmbeddedInDaemon:        true,
		ListenInterfacesForTest: func() ([]webui.PrivateBindInterface, error) { return nil, nil },
		PrivateListenDialerForTest: func(_, _ string) (net.Listener, error) {
			return nil, errors.New("address already in use")
		},
	})
	if err := srvFail.ServeContext(t.Context()); err == nil {
		t.Fatalf("expected ServeContext to fail when 127.0.0.1 fails to bind")
	}

	// 2. Real TCP loopback bind on ":0" must serve HTTP 200 OK cleanly
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	readyCh := make(chan string, 1)
	srvReal := webui.New(webui.Options{
		ConfigPath:              cfgPath,
		Listen:                  ":0",
		SkipAdGuardProbeForTest: true,
		DisableAuditIPC:         true,
		EmbeddedInDaemon:        true,
		ListenInterfacesForTest: func() ([]webui.PrivateBindInterface, error) {
			return []webui.PrivateBindInterface{{Name: "lo", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}, nil
		},
		OnReady: func(addr string) { readyCh <- addr },
	})
	doneCh := make(chan error, 1)
	go func() { doneCh <- srvReal.ServeContext(ctx) }()
	var addr string
	select {
	case addr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for real loopback ServeContext")
	}
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("HTTP GET to private-bound loopback failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 from loopback, got %d", resp.StatusCode)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("real loopback ServeContext exit error: %v", err)
	}

	// 2b. Secondary private IP bind error must be non-fatal (127.0.0.1 still starts cleanly)
	ctxSec, cancelSec := context.WithCancel(t.Context())
	defer cancelSec()
	readySec := make(chan string, 1)
	srvSec := webui.New(webui.Options{
		ConfigPath:              cfgPath,
		Listen:                  ":8090",
		SkipAdGuardProbeForTest: true,
		DisableAuditIPC:         true,
		EmbeddedInDaemon:        true,
		ListenInterfacesForTest: func() ([]webui.PrivateBindInterface, error) {
			return []webui.PrivateBindInterface{
				{Name: "lo", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
				{Name: "br-lan", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.1")}},
			}, nil
		},
		PrivateListenDialerForTest: func(_, address string) (net.Listener, error) {
			if address == "192.168.1.1:8090" {
				return nil, errors.New("cannot assign requested address")
			}
			return newFakeBindListener(address), nil
		},
		OnReady: func(a string) { readySec <- a },
	})
	doneSec := make(chan error, 1)
	go func() { doneSec <- srvSec.ServeContext(ctxSec) }()
	select {
	case gotAddr := <-readySec:
		if gotAddr != "127.0.0.1:8090" {
			t.Fatalf("secondary-fail OnReady = %q, want 127.0.0.1:8090", gotAddr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for secondary-fail ServeContext")
	}
	cancelSec()
	if err := <-doneSec; err != nil {
		t.Fatalf("secondary-fail ServeContext exit error: %v", err)
	}

	// 3. Explicit AllowPublicListen opt-in keeps wildcard bind
	var gotWildcard string
	ctxPub, cancelPub := context.WithCancel(t.Context())
	defer cancelPub()
	readyPub := make(chan string, 1)
	srvPub := webui.New(webui.Options{
		ConfigPath:              cfgPath,
		Listen:                  ":8090",
		AllowPublicListen:       true,
		SkipAdGuardProbeForTest: true,
		DisableAuditIPC:         true,
		EmbeddedInDaemon:        true,
		PrivateListenDialerForTest: func(_, address string) (net.Listener, error) {
			gotWildcard = address
			return newFakeBindListener("127.0.0.1:8090"), nil
		},
		OnReady: func(a string) { readyPub <- a },
	})
	donePub := make(chan error, 1)
	go func() { donePub <- srvPub.ServeContext(ctxPub) }()
	select {
	case <-readyPub:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for AllowPublicListen ServeContext")
	}
	if gotWildcard != ":8090" {
		t.Fatalf("AllowPublicListen expected wildcard ':8090', got %q", gotWildcard)
	}
	cancelPub()
	if err := <-donePub; err != nil {
		t.Fatalf("AllowPublicListen ServeContext exit error: %v", err)
	}
}
