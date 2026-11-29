package rtnl_test

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"

	"singctl/internal/platform/rtnl"
)

func align4(n int) int { return (n + 3) &^ 3 }

func buildRtAttr(typ uint16, payload []byte) []byte {
	buf := make([]byte, align4(4+len(payload)))
	binary.NativeEndian.PutUint16(buf[0:2], uint16(4+len(payload)))
	binary.NativeEndian.PutUint16(buf[2:4], typ)
	copy(buf[4:], payload)
	return buf
}

func buildNLMsg(typ, flags uint16, seq, pid uint32, body []byte) []byte {
	total := align4(16 + len(body))
	buf := make([]byte, total)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(total))
	binary.NativeEndian.PutUint16(buf[4:6], typ)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], pid)
	copy(buf[16:], body)
	return buf
}

func u32Bytes(v uint32) []byte { var b [4]byte; binary.NativeEndian.PutUint32(b[:], v); return b[:] }
func nlDone(seq uint32) []byte { return buildNLMsg(3, 0x2, seq, 0, []byte{0, 0, 0, 0}) }

func TestRTNL_ParsersAndMockConcurrency(t *testing.T) {
	t.Parallel()
	// 1. ParseNewNeighMessages (IPv6 + filtering failed/noarp/zeroMAC/cross-family + malformed)
	mkNeigh := func(fam uint8, idx int32, st uint16, dst, mac []byte) []byte {
		h := make([]byte, 12)
		h[0] = fam
		binary.NativeEndian.PutUint32(h[4:8], uint32(idx))
		binary.NativeEndian.PutUint16(h[8:10], st)
		if dst != nil {
			h = append(h, buildRtAttr(1, dst)...)
		}
		if mac != nil {
			h = append(h, buildRtAttr(2, mac)...)
		}
		return buildNLMsg(28, 0x2, 1, 100, h)
	}
	macA, macB, zMAC := []byte{0xAA, 0xBB, 0xCC, 1, 2, 3}, []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}, make([]byte, 6)
	v6a, v6b, v6f, v6n, v6z := netip.MustParseAddr("2001:db8:1::10").As16(), netip.MustParseAddr("fe80::20").As16(), netip.MustParseAddr("2001:db8:1::99").As16(), netip.MustParseAddr("2001:db8:1::88").As16(), netip.MustParseAddr("2001:db8:1::77").As16()
	v4n := netip.MustParseAddr("192.0.2.50").As4()
	var nStream []byte
	for _, f := range [][]byte{
		mkNeigh(10, 3, 0x02, v6a[:], macA), mkNeigh(10, 3, 0x04, v6b[:], macB),
		mkNeigh(10, 3, 0x20, v6f[:], macA), mkNeigh(10, 3, 0x40, v6n[:], macA),
		mkNeigh(10, 3, 0x02, v6z[:], zMAC), mkNeigh(2, 3, 0x02, v4n[:], macA), nlDone(1),
	} {
		nStream = append(nStream, f...)
	}
	neighs, err := rtnl.ParseNewNeighMessages(nStream, 6)
	if err != nil || len(neighs) != 2 || neighs[0].IP.String() != "2001:db8:1::10" || neighs[0].MAC != "aa:bb:cc:01:02:03" || neighs[1].IP.String() != "fe80::20" {
		t.Fatalf("ParseNewNeighMessages=(%+v,%v)", neighs, err)
	}
	for _, bad := range [][]byte{nil, {}, {4, 0, 0, 0}, {0xff, 0xff, 0, 0, 0x1c, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}} {
		if entries, err := rtnl.ParseNewNeighMessages(bad, 6); err != nil && len(entries) != 0 {
			t.Fatal("malformed frame returned entries with error")
		}
	}

	// 2. ParseIfInfoMessages + ParseNewAddrMessages + ExtractLANIPv6Prefixes
	mkLink := func(idx int32, flags uint32, name string) []byte {
		h := make([]byte, 16)
		binary.NativeEndian.PutUint32(h[4:8], uint32(idx))
		binary.NativeEndian.PutUint32(h[8:12], flags)
		return buildNLMsg(16, 0x2, 1, 100, append(h, buildRtAttr(3, append([]byte(name), 0))...))
	}
	mkAddr := func(fam, plen, scope uint8, idx uint32, ip []byte, ext uint32) []byte {
		h := make([]byte, 8)
		h[0], h[1], h[3] = fam, plen, scope
		binary.NativeEndian.PutUint32(h[4:8], idx)
		h = append(h, buildRtAttr(1, ip)...)
		if ext != 0 {
			h = append(h, buildRtAttr(8, u32Bytes(ext))...)
		}
		return buildNLMsg(20, 0x2, 2, 100, h)
	}
	var lStream, aStream []byte
	for _, f := range [][]byte{mkLink(1, 0x9, "lo"), mkLink(2, 0x1, "br-lan"), mkLink(3, 0x1, "tailscale0"), mkLink(4, 0x0, "eth2"), nlDone(1)} {
		lStream = append(lStream, f...)
	}
	links, err := rtnl.ParseIfInfoMessages(lStream)
	if err != nil || links[2].Name != "br-lan" || !links[2].IsUp || !links[1].IsLoop || links[4].IsUp {
		t.Fatalf("ParseIfInfoMessages=(%+v,%v)", links, err)
	}
	g1, u1, l1, dep, ts := netip.MustParseAddr("2001:db8:abcd:1::1").As16(), netip.MustParseAddr("fd12:3456:789a::1").As16(), netip.MustParseAddr("fe80::1").As16(), netip.MustParseAddr("2001:db8:dead:beef::99").As16(), netip.MustParseAddr("fd7a:115c:a1e0::1234").As16()
	v4L := netip.MustParseAddr("192.0.2.1").As4()
	for _, f := range [][]byte{mkAddr(10, 64, 0, 2, g1[:], 0x80), mkAddr(10, 64, 0, 2, u1[:], 0x80), mkAddr(10, 64, 0xfd, 2, l1[:], 0x80), mkAddr(10, 64, 0, 2, dep[:], 0x20), mkAddr(10, 48, 0, 3, ts[:], 0x80), mkAddr(2, 24, 0, 2, v4L[:], 0x80), nlDone(2)} {
		aStream = append(aStream, f...)
	}
	addrs, err := rtnl.ParseNewAddrMessages(aStream, links)
	if err != nil || len(addrs) != 6 {
		t.Fatalf("ParseNewAddrMessages=(%d,%v)", len(addrs), err)
	}
	lanV6 := rtnl.ExtractLANIPv6Prefixes(addrs, "br-lan")
	if len(lanV6) != 2 || lanV6[0].String() != "2001:db8:abcd:1::/64" || lanV6[1].String() != "fd12:3456:789a::/64" {
		t.Fatalf("ExtractLANIPv6Prefixes=%v", lanV6)
	}

	// 3. SelectDefaultRouteFromMessages + HasTableLocalRouteInMessages + ParseRuleMessages
	mkRoute := func(fam, tSmall, typ uint8, t32 uint32, gw []byte, oif, prio uint32) []byte {
		h := make([]byte, 12)
		h[0], h[4], h[7] = fam, tSmall, typ
		if gw != nil {
			h = append(h, buildRtAttr(5, gw)...)
		}
		if oif != 0 {
			h = append(h, buildRtAttr(4, u32Bytes(oif))...)
		}
		if t32 != 0 {
			h = append(h, buildRtAttr(15, u32Bytes(t32))...)
		}
		if prio != 0 {
			h = append(h, buildRtAttr(6, u32Bytes(prio))...)
		}
		return buildNLMsg(24, 0x2, 3, 100, h)
	}
	rLinks := map[int]rtnl.LinkInfo{1: {Index: 1, Name: "lo", IsUp: true, IsLoop: true}, 5: {Index: 5, Name: "eth0", IsUp: true}}
	gw4, gwL := netip.MustParseAddr("198.51.100.1").As4(), netip.MustParseAddr("203.0.113.1").As4()
	var rtStream []byte
	for _, f := range [][]byte{mkRoute(2, 100, 2, 100, gwL[:], 1, 1), mkRoute(2, 254, 1, 254, gwL[:], 5, 200), mkRoute(2, 254, 1, 254, gw4[:], 5, 50), nlDone(3)} {
		rtStream = append(rtStream, f...)
	}
	def, found, err := rtnl.SelectDefaultRouteFromMessages(rtStream, 4, rLinks)
	if err != nil || !found || def.Gateway.String() != "198.51.100.1" || def.IfName != "eth0" || !rtnl.HasTableLocalRouteInMessages(rtStream, 4, 100) || rtnl.HasTableLocalRouteInMessages(rtStream, 4, 101) {
		t.Fatalf("route parsing mismatch: def=%+v found=%v err=%v", def, found, err)
	}

	mkRule := func(fam, tSmall uint8, prio, mark, mask, t32 uint32, iif string) []byte {
		h := make([]byte, 12)
		h[0], h[4], h[7] = fam, tSmall, 1
		h = append(h, buildRtAttr(6, u32Bytes(prio))...)
		h = append(h, buildRtAttr(10, u32Bytes(mark))...)
		h = append(h, buildRtAttr(16, u32Bytes(mask))...)
		h = append(h, buildRtAttr(15, u32Bytes(t32))...)
		if iif != "" {
			h = append(h, buildRtAttr(3, append([]byte(iif), 0))...)
		}
		return buildNLMsg(32, 0x2, 4, 100, h)
	}
	var ruStream []byte
	ruStream = append(ruStream, mkRule(2, 100, 32764, 1, 0xffffffff, 100, "")...)
	ruStream = append(ruStream, mkRule(10, 101, 32765, 2, 0xffffffff, 101, "lo")...)
	ruStream = append(ruStream, nlDone(4)...)
	v4R, e4 := rtnl.ParseRuleMessages(ruStream, 4)
	v6R, e6 := rtnl.ParseRuleMessages(ruStream, 6)
	if e4 != nil || e6 != nil || len(v4R) != 1 || v4R[0].Table != 100 || len(v6R) != 1 || v6R[0].IifName != "lo" {
		t.Fatalf("ParseRuleMessages mismatch: v4=%+v(%v) v6=%+v(%v)", v4R, e4, v6R, e6)
	}

	// 4. Default throw prefixes & MockClient race safety
	v4, v6 := rtnl.DefaultThrowV4Prefixes(), rtnl.DefaultThrowV6Prefixes()
	if len(v4) < 7 || len(v6) < 4 {
		t.Fatalf("throw counts v4=%d v6=%d", len(v4), len(v6))
	}
	mock := rtnl.NewMockClient()
	mock.DefaultRoutes[4] = rtnl.DefaultRoute{Family: 4, Gateway: netip.MustParseAddr("192.0.2.1"), IfIndex: 2, IfName: "br-lan"}
	mock.Neighbors[6] = []rtnl.NeighborEntry{{IP: netip.MustParseAddr("2001:db8::5"), MAC: "aa:bb:cc:dd:ee:05", IfIndex: 2, State: 0x02}}
	spec := rtnl.TProxyRouteSpec{ForwardFwMark: 1, ForwardTable: 100, LocalFwMark: 2, LocalTable: 101, EnableIPv6: true, ThrowV4Prefixes: v4, ThrowV6Prefixes: v6}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _, _ = mock.GetDefaultRoute(4)
			_, _ = mock.ListNeighbors(6)
			_ = mock.ReconcileTProxyRoutes(spec)
			_ = mock.CleanupTProxyRoutes(100, 101)
		})
	}
	wg.Wait()
	if len(mock.ReconciledSpecs()) != 8 || len(mock.CleanedTables()) != 8 {
		t.Fatalf("mock call counts mismatch")
	}
}
