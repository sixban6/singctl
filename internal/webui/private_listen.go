// 文件职责：实现客户端 WebUI 内网隔离监听池（默认仅绑定回环/RFC1918/Tailscale CGNAT/ULA，排除公网与 PPPoE WAN，支持接口热插拔动态增删及非内网来源拦截）。
package webui

import (
	"cmp"
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"singctl/internal/common/httpx"
	"singctl/internal/logger"
)

const defaultPrivateListenReconcileInterval = 15 * time.Second

var cgnatTailscalePrefix = netip.MustParsePrefix("100.64.0.0/10")

// PrivateBindInterface 描述宿主机单个网络接口及其可用 IP 地址快照。
type PrivateBindInterface struct {
	Name  string
	Up    bool
	Addrs []netip.Addr
}

// IsPrivateBindIP 判定地址是否属于允许客户端 WebUI 监听的内网/回环/Tailscale 地址段（严格排除公网 IPv4/IPv6 与链路本地地址）。
func IsPrivateBindIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || (ip.Is4() && cgnatTailscalePrefix.Contains(ip))
}

// IsExcludedWANInterfaceName 判定接口名是否属于严禁绑定管理面板的公网/拨号 WAN 接口。
func IsExcludedWANInterfaceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	return n == "wan" || n == "wan6" ||
		strings.HasPrefix(n, "pppoe-") ||
		strings.HasPrefix(n, "ppp") ||
		strings.HasPrefix(n, "wwan")
}

// IsWildcardListenAddr 判定监听地址是否为通配地址（:port / 0.0.0.0:port / [::]:port），命中时返回端口。
func IsWildcardListenAddr(listen string) (string, bool) {
	norm := NormalizeLegacyWildcardListen(listen)
	host, port, err := net.SplitHostPort(norm)
	if err != nil || strings.TrimSpace(port) == "" {
		return "", false
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return port, true
	default:
		return "", false
	}
}

// SystemPrivateBindInterfaces 枚举宿主机当前全部网络接口及其 IP 地址（零子进程纯 netlink/sysctl 查询）。
func SystemPrivateBindInterfaces() ([]PrivateBindInterface, error) {
	sysIfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]PrivateBindInterface, 0, len(sysIfaces))
	for _, iface := range sysIfaces {
		item := PrivateBindInterface{
			Name: iface.Name,
			Up:   iface.Flags&net.FlagUp != 0,
		}
		if !item.Up {
			out = append(out, item)
			continue
		}
		rawAddrs, aerr := iface.Addrs()
		if aerr != nil {
			out = append(out, item)
			continue
		}
		for _, raw := range rawAddrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipNet.IP); ok {
				item.Addrs = append(item.Addrs, ip.Unmap())
			}
		}
		out = append(out, item)
	}
	return out, nil
}

// SelectPrivateBindAddrs 从宿主机接口列表中筛选确定性有序的内网/回环/Tailscale 监听地址，始终以 127.0.0.1 作为锚点。
func SelectPrivateBindAddrs(ifaces []PrivateBindInterface) []netip.Addr {
	loopback4 := netip.MustParseAddr("127.0.0.1")
	loopback6 := netip.MustParseAddr("::1")
	seen := map[netip.Addr]struct{}{loopback4: {}}
	var rfc1918v4, cgnatv4, ulav6 []netip.Addr
	hasLoopback6 := false

	for _, iface := range ifaces {
		if !iface.Up || IsExcludedWANInterfaceName(iface.Name) {
			continue
		}
		for _, raw := range iface.Addrs {
			if !IsPrivateBindIP(raw) {
				continue
			}
			ip := raw.Unmap()
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			switch {
			case ip == loopback6:
				hasLoopback6 = true
			case ip.Is4() && ip.IsPrivate():
				rfc1918v4 = append(rfc1918v4, ip)
			case ip.Is4() && cgnatTailscalePrefix.Contains(ip):
				cgnatv4 = append(cgnatv4, ip)
			case ip.Is6() && ip.IsPrivate():
				ulav6 = append(ulav6, ip)
			}
		}
	}

	slices.SortFunc(rfc1918v4, netip.Addr.Compare)
	slices.SortFunc(cgnatv4, netip.Addr.Compare)
	slices.SortFunc(ulav6, netip.Addr.Compare)

	out := make([]netip.Addr, 0, 2+len(rfc1918v4)+len(cgnatv4)+len(ulav6))
	out = append(out, loopback4)
	out = append(out, rfc1918v4...)
	out = append(out, cgnatv4...)
	if hasLoopback6 {
		out = append(out, loopback6)
	}
	out = append(out, ulav6...)
	return out
}

// WrapPrivateSourceGuard 作为应用层纵深防御，拒绝非内网/非回环/非 Tailscale/非链路本地来源 IP 访问客户端 Web 管理面板。
func WrapPrivateSourceGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
		if err != nil {
			httpx.WriteError(w, httpx.Forbidden("仅允许内网或 Tailscale 来源访问 Web 管理面板"))
			return
		}
		ip, perr := netip.ParseAddr(host)
		if perr != nil {
			httpx.WriteError(w, httpx.Forbidden("仅允许内网或 Tailscale 来源访问 Web 管理面板"))
			return
		}
		ip = ip.Unmap()
		if !IsPrivateBindIP(ip) && !ip.IsLinkLocalUnicast() {
			httpx.WriteError(w, httpx.Forbidden("仅允许内网或 Tailscale 来源访问 Web 管理面板"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

type privateListenerPool struct {
	mu         sync.Mutex
	port       string
	listenFn   func(network, address string) (net.Listener, error)
	listIfaces func() ([]PrivateBindInterface, error)
	srv        *http.Server
	active     map[netip.Addr]net.Listener
	closed     bool
	wg         sync.WaitGroup
}

func newPrivateListenerPool(port string, listenFn func(string, string) (net.Listener, error), listIfaces func() ([]PrivateBindInterface, error)) *privateListenerPool {
	if listenFn == nil {
		listenFn = net.Listen
	}
	if listIfaces == nil {
		listIfaces = SystemPrivateBindInterfaces
	}
	return &privateListenerPool{
		port:       port,
		listenFn:   listenFn,
		listIfaces: listIfaces,
		active:     make(map[netip.Addr]net.Listener),
	}
}

func listenNetworkForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "tcp6"
	}
	return "tcp4"
}

func (p *privateListenerPool) start(srv *http.Server) (string, []string, error) {
	p.srv = srv
	loopback4 := netip.MustParseAddr("127.0.0.1")
	anchorAddr := net.JoinHostPort(loopback4.String(), p.port)
	anchorLn, err := p.listenFn("tcp4", anchorAddr)
	if err != nil {
		return "", nil, err
	}
	actualAnchor := anchorLn.Addr().String()
	if _, actualPort, serr := net.SplitHostPort(actualAnchor); serr == nil && actualPort != "" {
		p.port = actualPort
	}
	p.mu.Lock()
	p.active[loopback4] = anchorLn
	p.mu.Unlock()
	p.serveOne(anchorLn)
	p.reconcile()
	return actualAnchor, p.boundDisplayAddrs(), nil
}

func (p *privateListenerPool) serveOne(ln net.Listener) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		_ = p.srv.Serve(ln)
	}()
}

func (p *privateListenerPool) reconcile() {
	ifaces, err := p.listIfaces()
	if err != nil {
		return
	}
	desired := SelectPrivateBindAddrs(ifaces)
	desiredSet := make(map[netip.Addr]struct{}, len(desired))
	for _, ip := range desired {
		desiredSet[ip] = struct{}{}
	}
	loopback4 := netip.MustParseAddr("127.0.0.1")

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	var toAdd []netip.Addr
	for _, ip := range desired {
		if _, ok := p.active[ip]; !ok {
			toAdd = append(toAdd, ip)
		}
	}
	var toClose []net.Listener
	for ip, ln := range p.active {
		if ip == loopback4 {
			continue
		}
		if _, ok := desiredSet[ip]; !ok {
			delete(p.active, ip)
			toClose = append(toClose, ln)
		}
	}
	p.mu.Unlock()

	for _, ln := range toClose {
		_ = ln.Close()
	}

	for _, ip := range toAdd {
		bindAddr := net.JoinHostPort(ip.String(), p.port)
		ln, lerr := p.listenFn(listenNetworkForIP(ip), bindAddr)
		if lerr != nil {
			logger.Warn("[WebUI] 绑定内网监听地址 %s 失败（已忽略，稍后重试）: %v", bindAddr, lerr)
			continue
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = ln.Close()
			continue
		}
		if _, exists := p.active[ip]; exists {
			p.mu.Unlock()
			_ = ln.Close()
			continue
		}
		p.active[ip] = ln
		p.mu.Unlock()
		p.serveOne(ln)
	}
}

func (p *privateListenerPool) boundDisplayAddrs() []string {
	p.mu.Lock()
	ips := make([]netip.Addr, 0, len(p.active))
	for ip := range p.active {
		ips = append(ips, ip)
	}
	port := p.port
	p.mu.Unlock()

	// Prefer LAN IPv4 -> Tailscale IPv4 -> loopback IPv4 -> IPv6 in banner display
	loopback4 := netip.MustParseAddr("127.0.0.1")
	var lanV4, tsV4, otherV6 []netip.Addr
	hasLoopback4 := false
	for _, ip := range ips {
		switch {
		case ip == loopback4:
			hasLoopback4 = true
		case ip.Is4() && ip.IsPrivate():
			lanV4 = append(lanV4, ip)
		case ip.Is4() && cgnatTailscalePrefix.Contains(ip):
			tsV4 = append(tsV4, ip)
		default:
			otherV6 = append(otherV6, ip)
		}
	}
	slices.SortFunc(lanV4, netip.Addr.Compare)
	slices.SortFunc(tsV4, netip.Addr.Compare)
	slices.SortFunc(otherV6, netip.Addr.Compare)

	ordered := make([]netip.Addr, 0, len(ips))
	ordered = append(ordered, lanV4...)
	ordered = append(ordered, tsV4...)
	if hasLoopback4 {
		ordered = append(ordered, loopback4)
	}
	ordered = append(ordered, otherV6...)

	out := make([]string, 0, len(ordered))
	for _, ip := range ordered {
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	return out
}

func (p *privateListenerPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	toClose := make([]net.Listener, 0, len(p.active))
	for ip, ln := range p.active {
		delete(p.active, ip)
		toClose = append(toClose, ln)
	}
	p.mu.Unlock()
	for _, ln := range toClose {
		_ = ln.Close()
	}
}

func (p *privateListenerPool) wait() { p.wg.Wait() }

func (s *Server) allowPublicListen() bool {
	if s.opts.AllowPublicListen {
		return true
	}
	return strings.TrimSpace(os.Getenv("SINGCTL_WEB_ALLOW_PUBLIC")) == "1"
}

func (s *Server) privateListenReconcileInterval() time.Duration {
	return cmp.Or(s.opts.PrivateListenReconcileInterval, defaultPrivateListenReconcileInterval)
}

func (s *Server) servePrivatePool(ctx context.Context, port string) error {
	pool := newPrivateListenerPool(port, s.opts.PrivateListenDialerForTest, s.opts.ListenInterfacesForTest)
	srv := &http.Server{
		Handler:           WrapPrivateSourceGuard(s.Handler()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	actualAddr, displayAddrs, err := pool.start(srv)
	if err != nil {
		return err
	}
	if strings.TrimSpace(s.opts.Listen) == "" || strings.HasSuffix(strings.TrimSpace(s.opts.Listen), ":0") {
		s.opts.Listen = actualAddr
	}
	bgCtx, cancelBg := context.WithCancel(ctx)
	lc := s.buildLifecycle(bgCtx, cancelBg)
	if err := lc.Start(bgCtx); err != nil {
		cancelBg()
		pool.closeAll()
		pool.wait()
		return err
	}
	defer func() { cancelBg(); _ = lc.Close() }()

	if s.opts.OnReady != nil {
		s.opts.OnReady(actualAddr)
	}
	s.printBannerAddrs(displayAddrs, true)

	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		ticker := time.NewTicker(s.privateListenReconcileInterval())
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-s.shutdownCh:
				return
			case <-ticker.C:
				pool.reconcile()
			}
		}
	}()

	select {
	case <-ctx.Done():
	case <-s.shutdownCh:
	}

	cancelBg()
	<-reconcileDone
	pool.closeAll()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(shutCtx)
	shutCancel()
	pool.wait()
	if s.shutdownReq.Load() && !s.opts.EmbeddedInDaemon {
		removeOwnWebStateFile()
	}
	return nil
}
