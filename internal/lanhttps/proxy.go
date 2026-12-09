// 文件职责：负责纯内网接口筛选与监听池管理、私网来源访问护栏与基于 host 动态分发的 TLS 1.3 反向代理内核。
package lanhttps

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type InterfaceInfo struct {
	Name     string
	Up       bool
	Loopback bool
	Addrs    []netip.Addr
}

var excludedWANPrefixes = []string{
	"pppoe", "ppp", "wan", "tun", "tap", "utun", "wg",
	"docker", "veth", "virbr", "cni", "flannel", "cali", "zt", "ham", "sit", "ip6tnl", "gre",
}

func IsExcludedInterfaceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	return slices.ContainsFunc(excludedWANPrefixes, func(p string) bool { return strings.HasPrefix(n, p) })
}

func SelectPrivateBindAddrs(ifaces []InterfaceInfo) []string {
	var addrs []string
	add := func(s string) {
		if !slices.Contains(addrs, s) {
			addrs = append(addrs, s)
		}
	}
	add("127.0.0.1")
	for _, ifc := range ifaces {
		if !ifc.Up || IsExcludedInterfaceName(ifc.Name) {
			continue
		}
		for _, ip := range ifc.Addrs {
			if !ip.IsValid() {
				continue
			}
			ip = ip.Unmap()
			if IsPrivateAddr(ip) {
				add(ip.String())
			}
		}
	}
	return addrs
}

func SystemPrivateBindAddrs() []string {
	netIfs, err := net.Interfaces()
	if err != nil {
		return []string{"127.0.0.1"}
	}
	infos := make([]InterfaceInfo, 0, len(netIfs))
	for _, ifc := range netIfs {
		info := InterfaceInfo{
			Name:     ifc.Name,
			Up:       ifc.Flags&net.FlagUp != 0,
			Loopback: ifc.Flags&net.FlagLoopback != 0,
		}
		rawAddrs, _ := ifc.Addrs()
		for _, raw := range rawAddrs {
			var ipStr string
			switch v := raw.(type) {
			case *net.IPNet:
				ipStr = v.IP.String()
			case *net.IPAddr:
				ipStr = v.IP.String()
			default:
				ipStr, _, _ = strings.Cut(raw.String(), "/")
			}
			if addr, pErr := netip.ParseAddr(strings.TrimSpace(ipStr)); pErr == nil {
				info.Addrs = append(info.Addrs, addr)
			}
		}
		infos = append(infos, info)
	}
	return SelectPrivateBindAddrs(infos)
}

type runtimeProxyTable struct {
	byHost   map[string]http.Handler
	excluded map[string]struct{}
	defaultH http.Handler
}

func compileProxyTable(routes []EffectiveRoute, excludedHosts []string, defaultUpstream string) *runtimeProxyTable {
	tbl := &runtimeProxyTable{
		byHost:   make(map[string]http.Handler, len(routes)),
		excluded: make(map[string]struct{}, len(excludedHosts)),
	}
	for _, h := range excludedHosts {
		if norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")); norm != "" {
			tbl.excluded[norm] = struct{}{}
		}
	}
	for _, r := range routes {
		if h := buildSingleReverseProxy(r.Target, r.InsecureSkipVerify); h != nil {
			tbl.byHost[strings.ToLower(r.Host)] = h
		}
	}
	if defaultUpstream != "" {
		tbl.defaultH = buildSingleReverseProxy(defaultUpstream, false)
	}
	return tbl
}

func buildSingleReverseProxy(rawTarget string, insecureSkipVerify bool) http.Handler {
	u, err := url.Parse(rawTarget)
	if err != nil {
		return nil
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.FlushInterval = -1
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origHost := req.Host
		origDirector(req)
		if origHost != "" {
			req.Host = origHost
			req.Header.Set("X-Forwarded-Host", origHost)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	baseTransport := http.DefaultTransport.(*http.Transport).Clone()
	baseTransport.TLSHandshakeTimeout = 8 * time.Second
	baseTransport.ResponseHeaderTimeout = 90 * time.Second
	if insecureSkipVerify {
		baseTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	proxy.Transport = baseTransport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, pErr error) {
		http.Error(w, "LAN HTTPS upstream unavailable: "+pErr.Error(), http.StatusBadGateway)
	}
	return proxy
}

func wrapPrivateSourceGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if zoneIdx := strings.IndexByte(host, '%'); zoneIdx >= 0 {
			host = host[:zoneIdx]
		}
		addr, pErr := netip.ParseAddr(host)
		if pErr != nil || !IsPrivateAddr(addr) {
			http.Error(w, "forbidden: private LAN access only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type listenerSet struct {
	mu        sync.Mutex
	port      int
	listeners []net.Listener
	addrs     []string
	srv       *http.Server
	wg        sync.WaitGroup
}

func startPrivateTLSListeners(port int, bindAddrs []string, handler http.Handler, certPtr *atomic.Pointer[tls.Certificate], usePortZero bool) (*listenerSet, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := certPtr.Load(); c != nil {
				return c, nil
			}
			return nil, fmt.Errorf("LAN HTTPS certificate not ready")
		},
	}
	ls := &listenerSet{port: port}
	ls.srv = &http.Server{
		Handler:           wrapPrivateSourceGuard(handler),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	bindPort := port
	if usePortZero {
		bindPort = 0
	}
	for _, rawIP := range bindAddrs {
		addr, err := netip.ParseAddr(rawIP)
		if err != nil || !IsPrivateAddr(addr) {
			continue
		}
		network := "tcp4"
		if addr.Is6() {
			network = "tcp6"
		}
		hostPort := net.JoinHostPort(addr.String(), strconv.Itoa(bindPort))
		rawLn, err := net.Listen(network, hostPort)
		if err != nil {
			if len(ls.listeners) == 0 && addr.String() == "127.0.0.1" {
				ls.closeAll()
				return nil, fmt.Errorf("bind LAN HTTPS %s failed: %w", hostPort, err)
			}
			continue
		}
		tlsLn := tls.NewListener(rawLn, tlsCfg)
		ls.listeners = append(ls.listeners, tlsLn)
		ls.addrs = append(ls.addrs, rawLn.Addr().String())
		ls.wg.Go(func() {
			_ = ls.srv.Serve(tlsLn)
		})
	}
	if len(ls.listeners) == 0 {
		return nil, fmt.Errorf("no private LAN interface available to bind port %d", port)
	}
	return ls, nil
}

func (ls *listenerSet) closeAll() {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	if ls.srv != nil {
		_ = ls.srv.Close()
	}
	for _, ln := range ls.listeners {
		_ = ln.Close()
	}
	ls.listeners = nil
	ls.mu.Unlock()
	ls.wg.Wait()
}
