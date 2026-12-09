// 文件职责：纯 Go RFC 1035 DNS 报文索引/应答器及仅绑定 Tailscale 虚拟接口（100.x:53）的 Split-DNS UDP/TCP 权威服务。
package homedomain

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"singctl/internal/config"
	"singctl/internal/tailscale"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	TypeA                 uint16 = 1
	TypeAAAA              uint16 = 28
	TypeANY               uint16 = 255
	ClassIN               uint16 = 1
	defaultTT                    = 60
	RcodeNoError          uint8  = 0
	RcodeFormErr          uint8  = 1
	RcodeNXDomain         uint8  = 3
	RcodeRefused          uint8  = 5
	maxConcurrentTCPConns        = 64
	tcpIOReadTimeout             = 3 * time.Second
)

type hostAddrs struct{ v4, v6 []netip.Addr }
type RecordIndex struct {
	suffix   string
	exact    map[string]hostAddrs
	wildcard map[string]hostAddrs
	count    int
}

func NewRecordIndex(suffix string, rules []config.DNSRewriteRule) *RecordIndex {
	normSfx, err := config.NormalizeHomeDomainSuffix(suffix)
	if err != nil || normSfx == "" {
		normSfx = config.DefaultHomeDomainSuffix
	}
	idx := &RecordIndex{suffix: normSfx, exact: make(map[string]hostAddrs, len(rules)), wildcard: make(map[string]hostAddrs)}
	addAddr := func(m map[string]hostAddrs, key string, addr netip.Addr) {
		cur := m[key]
		if addr.Is4() {
			if slices.Contains(cur.v4, addr) {
				return
			}
			cur.v4 = append(cur.v4, addr)
		} else if addr.Is6() {
			if slices.Contains(cur.v6, addr) {
				return
			}
			cur.v6 = append(cur.v6, addr)
		}
		m[key] = cur
		idx.count++
	}
	for _, r := range rules {
		dom := strings.ToLower(strings.Trim(strings.TrimSpace(r.Domain), "."))
		addr, aErr := netip.ParseAddr(strings.TrimSpace(r.Answer))
		if dom == "" || aErr != nil {
			continue
		}
		addr = addr.Unmap()
		if base, isWild := strings.CutPrefix(dom, "*."); isWild {
			if base != "" {
				addAddr(idx.wildcard, base, addr)
			}
		} else {
			addAddr(idx.exact, dom, addr)
		}
	}
	return idx
}
func (idx *RecordIndex) Suffix() string {
	if idx == nil {
		return config.DefaultHomeDomainSuffix
	}
	return idx.suffix
}
func (idx *RecordIndex) Count() int {
	if idx == nil {
		return 0
	}
	return idx.count
}
func (idx *RecordIndex) lookup(qname string) (hostAddrs, bool) {
	if idx == nil {
		return hostAddrs{}, false
	}
	if a, ok := idx.exact[qname]; ok {
		return a, true
	}
	for cur := qname; ; {
		_, parent, ok := strings.Cut(cur, ".")
		if !ok || parent == "" {
			return hostAddrs{}, false
		}
		if a, ok := idx.wildcard[parent]; ok {
			return a, true
		}
		cur = parent
	}
}
func parseDNSName(msg []byte, offset int) (string, int, bool) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, false
	}
	var labels []string
	for cur, nextAfter, jumps := offset, -1, 0; cur < len(msg); {
		length := int(msg[cur])
		if length == 0 {
			if nextAfter < 0 {
				nextAfter = cur + 1
			}
			return strings.Join(labels, "."), nextAfter, true
		}
		if length&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if jumps++; ptr >= len(msg) || ptr == cur || jumps > 16 {
				return "", 0, false
			}
			if nextAfter < 0 {
				nextAfter = cur + 2
			}
			cur = ptr
			continue
		}
		if length&0xc0 != 0 || length > 63 || cur+1+length > len(msg) || len(labels) >= 128 {
			return "", 0, false
		}
		labels = append(labels, strings.ToLower(string(msg[cur+1:cur+1+length])))
		cur += 1 + length
	}
	return "", 0, false
}
func AppendDNSNameForTest(dst []byte, name string) []byte {
	if trimmed := strings.Trim(strings.TrimSpace(name), "."); trimmed != "" {
		for label := range strings.SplitSeq(trimmed, ".") {
			if len(label) > 0 && len(label) <= 63 {
				dst = append(append(dst, byte(len(label))), label...)
			}
		}
	}
	return append(dst, 0)
}
func (idx *RecordIndex) AnswerPacket(req []byte) ([]byte, bool) {
	if len(req) < 12 {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(req[2:4])
	if flags&0x8000 != 0 || binary.BigEndian.Uint16(req[4:6]) == 0 {
		return nil, false
	}
	qname, nextOff, ok := parseDNSName(req, 12)
	if !ok || nextOff+4 > len(req) {
		return nil, false
	}
	qtype, qclass, questionEnd := binary.BigEndian.Uint16(req[nextOff:nextOff+2]), binary.BigEndian.Uint16(req[nextOff+2:nextOff+4]), nextOff+4
	rcode := RcodeNoError
	var answers []netip.Addr
	if idx == nil || (qclass != ClassIN && qclass != TypeANY) {
		rcode = RcodeRefused
	} else if addrs, found := idx.lookup(qname); found {
		switch qtype {
		case TypeA:
			answers = addrs.v4
		case TypeAAAA:
			answers = addrs.v6
		case TypeANY:
			answers = append(append([]netip.Addr(nil), addrs.v4...), addrs.v6...)
		}
	} else if idx.suffix != "" && (qname == idx.suffix || strings.HasSuffix(qname, "."+idx.suffix)) {
		rcode = RcodeNXDomain
	} else {
		rcode = RcodeRefused
	}
	resp := make([]byte, 0, questionEnd+len(answers)*28)
	resp = append(resp, req[:12]...)
	binary.BigEndian.PutUint16(resp[2:4], uint16(0x8400)|(flags&0x0100)|uint16(rcode&0x0f))
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	resp = append(resp, req[12:questionEnd]...)
	for _, ip := range answers {
		rrType := TypeA
		if ip.Is6() {
			rrType = TypeAAAA
		}
		raw := ip.AsSlice()
		resp = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(resp, 0xc0, 0x0c), rrType), ClassIN)
		resp = append(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint32(resp, defaultTT), uint16(len(raw))), raw...)
	}
	return resp, true
}
func ProbeDNSRecord(ctx context.Context, serverAddr, domain string, timeout time.Duration) ([]string, time.Duration, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", serverAddr)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	pkt := make([]byte, 12)
	_, _ = rand.Read(pkt[:2])
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	pkt = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(AppendDNSNameForTest(pkt, domain), TypeA), ClassIN)
	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return nil, time.Since(start), err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	rtt := time.Since(start)
	if err != nil {
		return nil, rtt, err
	}
	if n < 12 || buf[0] != pkt[0] || buf[1] != pkt[1] || buf[2]&0x80 == 0 {
		return nil, rtt, errors.New("invalid DNS response header")
	}
	if rcode := buf[3] & 0x0f; rcode != RcodeNoError {
		return nil, rtt, fmt.Errorf("DNS rcode=%d", rcode)
	}
	off := 12
	for range binary.BigEndian.Uint16(buf[4:6]) {
		_, next, ok := parseDNSName(buf[:n], off)
		if !ok || next+4 > n {
			return nil, rtt, errors.New("malformed DNS response question")
		}
		off = next + 4
	}
	var ips []string
	for range binary.BigEndian.Uint16(buf[6:8]) {
		_, next, ok := parseDNSName(buf[:n], off)
		if !ok || next+10 > n {
			break
		}
		rtype, rdlen, rdataStart := binary.BigEndian.Uint16(buf[next:next+2]), int(binary.BigEndian.Uint16(buf[next+8:next+10])), next+10
		if rdataStart+rdlen > n {
			break
		}
		if (rtype == TypeA && rdlen == 4) || (rtype == TypeAAAA && rdlen == 16) {
			if ip, ok := netip.AddrFromSlice(buf[rdataStart : rdataStart+rdlen]); ok {
				ips = append(ips, ip.String())
			}
		}
		off = rdataStart + rdlen
	}
	return ips, rtt, nil
}

type ResponderStatus struct {
	Running     bool   `json:"running"`
	ListenAddr  string `json:"listenAddr,omitempty"`
	Suffix      string `json:"suffix,omitempty"`
	RecordCount int    `json:"recordCount"`
	QueryCount  uint64 `json:"queryCount"`
	LastError   string `json:"lastError,omitempty"`
}
type ResponderDeps struct{ AllowSource func(ip netip.Addr) bool }

func IsTailscaleSourceIP(ip netip.Addr) bool {
	return ip.IsValid() && tailscale.IsTailscaleAddr(ip.Unmap().String())
}

type TailscaleDNSResponder struct {
	allowSource         func(netip.Addr) bool
	index               atomic.Pointer[RecordIndex]
	queryCount          atomic.Uint64
	mu                  sync.Mutex
	running             bool
	listenAddr, lastErr string
	udpConn             net.PacketConn
	tcpLn               net.Listener
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	tcpSem              chan struct{}
}

func NewResponder(deps ResponderDeps) *TailscaleDNSResponder {
	allow := deps.AllowSource
	if allow == nil {
		allow = func(ip netip.Addr) bool {
			return ip.IsValid() && (ip.Unmap().IsLoopback() || IsTailscaleSourceIP(ip.Unmap()))
		}
	}
	r := &TailscaleDNSResponder{allowSource: allow, tcpSem: make(chan struct{}, maxConcurrentTCPConns)}
	r.index.Store(NewRecordIndex(config.DefaultHomeDomainSuffix, nil))
	return r
}
func (r *TailscaleDNSResponder) UpdateRecords(suffix string, rules []config.DNSRewriteRule) {
	if r != nil {
		r.index.Store(NewRecordIndex(suffix, rules))
	}
}
func (r *TailscaleDNSResponder) Start(ctx context.Context, listenAddr string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		if r.listenAddr == listenAddr {
			return nil
		}
		r.stopLocked()
	}
	ctx = cmp.Or(ctx, context.Background())
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		r.lastErr = "empty listen address"
		return errors.New(r.lastErr)
	}
	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		r.lastErr = err.Error()
		return err
	}
	actualAddr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", actualAddr)
	if err != nil {
		_ = udpConn.Close()
		r.lastErr = err.Error()
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.udpConn, r.tcpLn, r.listenAddr, r.running, r.lastErr, r.cancel = udpConn, tcpLn, actualAddr, true, "", cancel
	r.wg.Add(2)
	go r.serveUDP(runCtx, udpConn)
	go r.serveTCP(runCtx, tcpLn)
	go func() {
		<-runCtx.Done()
		_ = udpConn.Close()
		_ = tcpLn.Close()
		r.mu.Lock()
		if r.udpConn == udpConn {
			r.running, r.listenAddr, r.udpConn, r.tcpLn = false, "", nil, nil
		}
		r.mu.Unlock()
	}()
	return nil
}
func (r *TailscaleDNSResponder) Close() error {
	r.mu.Lock()
	r.stopLocked()
	r.mu.Unlock()
	return nil
}
func (r *TailscaleDNSResponder) stopLocked() {
	if !r.running {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	for _, c := range []io.Closer{r.udpConn, r.tcpLn} {
		if c != nil {
			_ = c.Close()
		}
	}
	r.udpConn, r.tcpLn, r.running, r.listenAddr = nil, nil, false, ""
	r.mu.Unlock()
	r.wg.Wait()
	r.mu.Lock()
}
func (r *TailscaleDNSResponder) ListenAddr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listenAddr
}
func (r *TailscaleDNSResponder) Status() ResponderStatus {
	r.mu.Lock()
	running, addr, lastErr := r.running, r.listenAddr, r.lastErr
	r.mu.Unlock()
	idx := r.index.Load()
	return ResponderStatus{Running: running, ListenAddr: addr, Suffix: idx.Suffix(), RecordCount: idx.Count(), QueryCount: r.queryCount.Load(), LastError: lastErr}
}
func (r *TailscaleDNSResponder) isAllowedAddr(remote net.Addr) bool {
	if remote == nil {
		return false
	}
	var ip net.IP
	switch v := remote.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	default:
		if host, _, err := net.SplitHostPort(remote.String()); err == nil {
			ip = net.ParseIP(host)
		}
	}
	addr, ok := netip.AddrFromSlice(ip)
	return ok && r.allowSource(addr.Unmap())
}
func (r *TailscaleDNSResponder) serveUDP(ctx context.Context, conn net.PacketConn) {
	defer r.wg.Done()
	buf := make([]byte, 1500)
	for {
		n, remote, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !r.isAllowedAddr(remote) {
			continue
		}
		if resp, ok := r.index.Load().AnswerPacket(buf[:n]); ok {
			r.queryCount.Add(1)
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.WriteTo(resp, remote)
		}
	}
}
func (r *TailscaleDNSResponder) serveTCP(ctx context.Context, ln net.Listener) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !r.isAllowedAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		select {
		case r.tcpSem <- struct{}{}:
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				defer func() { <-r.tcpSem }()
				r.handleTCPConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}
func (r *TailscaleDNSResponder) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(tcpIOReadTimeout))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen < 12 || qLen > 4096 {
		return
	}
	req := make([]byte, qLen)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	resp, ok := r.index.Load().AnswerPacket(req)
	if !ok {
		return
	}
	r.queryCount.Add(1)
	var respLen [2]byte
	binary.BigEndian.PutUint16(respLen[:], uint16(len(resp)))
	_, _ = conn.Write(respLen[:])
	_, _ = conn.Write(resp)
}
