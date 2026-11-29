// 文件职责：提供 Linux 平台基于 AF_NETLINK / NETLINK_ROUTE 的纯 Go 零子进程内核路由与邻居表客户端实现。
//go:build linux

package rtnl

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type linuxClient struct{}

func newDefaultClient() Client { return &linuxClient{} }

var nlSeqCounter atomic.Uint32

func doNetlink(msgType, flags uint16, body []byte, isDump bool) ([]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 2}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	seq, total := nlSeqCounter.Add(1), align4(16+len(body))
	pkt := make([]byte, total)
	binary.NativeEndian.PutUint32(pkt[0:4], uint32(total))
	binary.NativeEndian.PutUint16(pkt[4:6], msgType)
	binary.NativeEndian.PutUint16(pkt[6:8], flags)
	binary.NativeEndian.PutUint32(pkt[8:12], seq)
	copy(pkt[16:], body)
	if err := unix.Sendto(fd, pkt, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	var out []byte
	bufSize := 8192
	if isDump {
		bufSize = 32768
	}
	recvBuf := make([]byte, bufSize)
	for {
		n, _, rErr := unix.Recvfrom(fd, recvBuf, 0)
		if errors.Is(rErr, unix.EINTR) {
			continue
		}
		if rErr != nil {
			return nil, rErr
		}
		if n < 16 {
			if !isDump {
				return nil, fmt.Errorf("short netlink ack (%d bytes)", n)
			}
			break
		}
		chunk := recvBuf[:n]
		if isDump {
			out = append(out, chunk...)
		}
		done := false
		for off := 0; off+16 <= len(chunk); {
			msgLen := int(binary.NativeEndian.Uint32(chunk[off : off+4]))
			if msgLen < 16 || off+msgLen > len(chunk) {
				done = isDump
				break
			}
			typ := binary.NativeEndian.Uint16(chunk[off+4 : off+6])
			mFlags := binary.NativeEndian.Uint16(chunk[off+6 : off+8])
			if binary.NativeEndian.Uint32(chunk[off+8:off+12]) == seq {
				if isDump && typ == unix.NLMSG_DONE {
					done = true
					break
				}
				if typ == unix.NLMSG_ERROR && msgLen >= 20 {
					if errno := int32(binary.NativeEndian.Uint32(chunk[off+16 : off+20])); errno != 0 {
						return nil, unix.Errno(-errno)
					}
					if !isDump {
						return nil, nil
					}
					done = true
					break
				}
				if isDump && mFlags&unix.NLM_F_MULTI == 0 {
					done = true
				}
			}
			off += align4(msgLen)
		}
		if done {
			break
		}
	}
	return out, nil
}

func queryNetlinkDump(msgType uint16, body []byte) ([]byte, error) {
	return doNetlink(msgType, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, body, true)
}

func execNetlinkAck(msgType, flags uint16, body []byte) error {
	_, err := doNetlink(msgType, flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK, body, false)
	return err
}

func appendNLAttr(buf []byte, typ uint16, data []byte) []byte {
	attrLen := 4 + len(data)
	start := len(buf)
	buf = append(buf, make([]byte, align4(attrLen))...)
	binary.NativeEndian.PutUint16(buf[start:start+2], uint16(attrLen))
	binary.NativeEndian.PutUint16(buf[start+2:start+4], typ)
	copy(buf[start+4:], data)
	return buf
}

func u32AttrBytes(v uint32) []byte {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return b[:]
}

func toUnixAF(family int) uint8 {
	if family == 4 {
		return unix.AF_INET
	}
	if family == 6 {
		return unix.AF_INET6
	}
	return unix.AF_UNSPEC
}

func makeRtBody(af, dstLen, table, prot, scope, rtType uint8) []byte {
	b := make([]byte, unix.SizeofRtMsg)
	b[0], b[1], b[4], b[5], b[6], b[7] = af, dstLen, table, prot, scope, rtType
	return b
}

func dumpFamily(msgType uint16, af uint8, sz int) ([]byte, error) {
	b := make([]byte, sz)
	b[0] = af
	return queryNetlinkDump(msgType, b)
}

func (c *linuxClient) dumpLinks() (map[int]LinkInfo, error) {
	raw, err := dumpFamily(unix.RTM_GETLINK, unix.AF_UNSPEC, unix.SizeofIfInfomsg)
	if err != nil {
		return nil, err
	}
	return ParseIfInfoMessages(raw)
}

func (c *linuxClient) ListAddresses() ([]InterfaceAddr, error) {
	links, err := c.dumpLinks()
	if err != nil {
		return nil, err
	}
	raw, err := dumpFamily(unix.RTM_GETADDR, unix.AF_UNSPEC, unix.SizeofIfAddrmsg)
	if err != nil {
		return nil, err
	}
	return ParseNewAddrMessages(raw, links)
}

func (c *linuxClient) ListNeighbors(family int) ([]NeighborEntry, error) {
	raw, err := dumpFamily(unix.RTM_GETNEIGH, toUnixAF(family), unix.SizeofNdMsg)
	if err != nil {
		return nil, err
	}
	return ParseNewNeighMessages(raw, family)
}

func (c *linuxClient) GetDefaultRoute(family int) (DefaultRoute, bool, error) {
	links, err := c.dumpLinks()
	if err != nil {
		return DefaultRoute{}, false, err
	}
	raw, err := dumpFamily(unix.RTM_GETROUTE, toUnixAF(family), unix.SizeofRtMsg)
	if err != nil {
		return DefaultRoute{}, false, err
	}
	return SelectDefaultRouteFromMessages(raw, family, links)
}

func (c *linuxClient) ReplaceDefaultRoute(_ int, gw netip.Addr, ifName string) error {
	gw = gw.Unmap()
	if !gw.IsValid() {
		return fmt.Errorf("invalid gateway IP")
	}
	af := uint8(unix.AF_INET)
	if gw.Is6() {
		af = unix.AF_INET6
	}
	body := appendNLAttr(makeRtBody(af, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST), unix.RTA_GATEWAY, gw.AsSlice())
	if ifName != "" {
		ifi, err := net.InterfaceByName(ifName)
		if err != nil {
			return fmt.Errorf("lookup interface %s: %w", ifName, err)
		}
		body = appendNLAttr(body, unix.RTA_OIF, u32AttrBytes(uint32(ifi.Index)))
	}
	return execNetlinkAck(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, body)
}

func buildUnicastRouteBody(spec UnicastRouteSpec, forDelete bool) ([]byte, error) {
	if !spec.Dst.IsValid() {
		return nil, fmt.Errorf("invalid destination prefix %v", spec.Dst)
	}
	if !spec.Gateway.IsValid() {
		return nil, fmt.Errorf("invalid gateway address %v", spec.Gateway)
	}
	dst, gwAddr := spec.Dst.Masked(), spec.Gateway.Unmap()
	dstAddr := dst.Addr().Unmap()
	if dstAddr.Is4() != gwAddr.Is4() {
		return nil, fmt.Errorf("address family mismatch between dst %s and gateway %s", dst, gwAddr)
	}
	af, tbl, tblByte := uint8(unix.AF_INET), cmp.Or(spec.Table, int(unix.RT_TABLE_MAIN)), uint8(unix.RT_TABLE_UNSPEC)
	if dstAddr.Is6() {
		af = unix.AF_INET6
	}
	if tbl > 0 && tbl < 256 {
		tblByte = uint8(tbl)
	}
	var body []byte
	if forDelete {
		body = makeRtBody(af, uint8(dst.Bits()), tblByte, unix.RTPROT_UNSPEC, unix.RT_SCOPE_NOWHERE, unix.RTN_UNSPEC)
	} else {
		body = makeRtBody(af, uint8(dst.Bits()), tblByte, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST)
	}
	if dst.Bits() > 0 {
		body = appendNLAttr(body, unix.RTA_DST, dstAddr.AsSlice())
	}
	body = appendNLAttr(body, unix.RTA_GATEWAY, gwAddr.AsSlice())
	if spec.IfName != "" {
		ifi, err := net.InterfaceByName(spec.IfName)
		if err != nil {
			return nil, fmt.Errorf("lookup interface %s: %w", spec.IfName, err)
		}
		body = appendNLAttr(body, unix.RTA_OIF, u32AttrBytes(uint32(ifi.Index)))
	}
	if spec.Priority > 0 {
		body = appendNLAttr(body, unix.RTA_PRIORITY, u32AttrBytes(spec.Priority))
	}
	if tbl >= 256 {
		body = appendNLAttr(body, unix.RTA_TABLE, u32AttrBytes(uint32(tbl)))
	}
	return body, nil
}

func (c *linuxClient) ReplaceUnicastRoute(spec UnicastRouteSpec) error {
	body, err := buildUnicastRouteBody(spec, false)
	if err != nil {
		return err
	}
	return execNetlinkAck(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, body)
}

func (c *linuxClient) DeleteUnicastRoute(spec UnicastRouteSpec) error {
	body, err := buildUnicastRouteBody(spec, true)
	if err != nil {
		return err
	}
	if err = execNetlinkAck(unix.RTM_DELROUTE, 0, body); errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func (c *linuxClient) HasRouteTableLocal(family, table int) (bool, error) {
	raw, err := dumpFamily(unix.RTM_GETROUTE, toUnixAF(family), unix.SizeofRtMsg)
	if err != nil {
		return false, err
	}
	return HasTableLocalRouteInMessages(raw, family, table), nil
}

func addLocalLoopbackRoute(af uint8, loIndex, table int) error {
	body := appendNLAttr(makeRtBody(af, 0, unix.RT_TABLE_UNSPEC, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL), unix.RTA_OIF, u32AttrBytes(uint32(loIndex)))
	return execNetlinkAck(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, appendNLAttr(body, unix.RTA_TABLE, u32AttrBytes(uint32(table))))
}

func addThrowPrefixRoute(pfx netip.Prefix, table int) error {
	if !pfx.IsValid() {
		return nil
	}
	addr, af := pfx.Masked().Addr().Unmap(), uint8(unix.AF_INET)
	if addr.Is6() {
		af = unix.AF_INET6
	}
	body := makeRtBody(af, uint8(pfx.Bits()), unix.RT_TABLE_UNSPEC, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_THROW)
	if pfx.Bits() > 0 {
		body = appendNLAttr(body, unix.RTA_DST, addr.AsSlice())
	}
	return execNetlinkAck(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, appendNLAttr(body, unix.RTA_TABLE, u32AttrBytes(uint32(table))))
}

func ensureMarkRule(af uint8, mark uint32, table int) error {
	famInt := 4
	if af == unix.AF_INET6 {
		famInt = 6
	}
	if raw, err := dumpFamily(unix.RTM_GETRULE, af, unix.SizeofRtMsg); err == nil {
		if existing, pErr := ParseRuleMessages(raw, famInt); pErr == nil {
			for _, r := range existing {
				if r.Mark == mark && r.Table == table {
					return nil
				}
			}
		}
	}
	req := makeRtBody(af, 0, unix.RT_TABLE_UNSPEC, 0, 0, unix.FR_ACT_TO_TBL)
	req = appendNLAttr(req, unix.FRA_FWMARK, u32AttrBytes(mark))
	req = appendNLAttr(req, unix.FRA_FWMASK, u32AttrBytes(0xffffffff))
	req = appendNLAttr(req, unix.FRA_TABLE, u32AttrBytes(uint32(table)))
	if err := execNetlinkAck(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, req); !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

func (c *linuxClient) EnsureThrowRoutes(family, table int, prefixes []netip.Prefix) error {
	for _, pfx := range prefixes {
		addr := pfx.Addr().Unmap()
		if (family == 4 && !addr.Is4()) || (family == 6 && !addr.Is6()) {
			continue
		}
		if err := addThrowPrefixRoute(pfx, table); err != nil {
			return err
		}
	}
	return nil
}

func (c *linuxClient) ReconcileTProxyRoutes(spec TProxyRouteSpec) error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return fmt.Errorf("lookup lo interface: %w", err)
	}
	fwdMark, fwdTable := cmp.Or(spec.ForwardFwMark, uint32(0x1)), cmp.Or(spec.ForwardTable, 100)
	localMark, localTable := cmp.Or(spec.LocalFwMark, uint32(0x2)), cmp.Or(spec.LocalTable, 101)
	v4Throws, v6Throws := spec.ThrowV4Prefixes, spec.ThrowV6Prefixes
	if len(v4Throws) == 0 {
		v4Throws = DefaultThrowV4Prefixes()
	}
	if len(v6Throws) == 0 {
		v6Throws = DefaultThrowV6Prefixes()
	}
	type stack struct {
		fam    int
		af     uint8
		throws []netip.Prefix
	}
	stacks := []stack{{4, unix.AF_INET, v4Throws}}
	if spec.EnableIPv6 {
		stacks = append(stacks, stack{6, unix.AF_INET6, v6Throws})
	}
	for _, st := range stacks {
		for _, err := range []error{
			ensureMarkRule(st.af, fwdMark, fwdTable), addLocalLoopbackRoute(st.af, lo.Index, fwdTable),
			c.EnsureThrowRoutes(st.fam, fwdTable, st.throws), ensureMarkRule(st.af, localMark, localTable),
			addLocalLoopbackRoute(st.af, lo.Index, localTable),
		} {
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func deleteByTable(af uint8, getMsg, newType, delMsg, tblAttr uint16, tables []int) error {
	raw, err := dumpFamily(getMsg, af, unix.SizeofRtMsg)
	if err != nil {
		return nil
	}
	var firstErr error
	_ = iterNLMsgs(raw, newType, unix.SizeofRtMsg, func(b []byte) {
		if firstErr != nil {
			return
		}
		tbl := int(b[4])
		for _, a := range parseAttrs(b[unix.SizeofRtMsg:]) {
			if a.Type == tblAttr {
				if v, ok := attrU32(a.Data); ok {
					tbl = int(v)
				}
			}
		}
		if slices.Contains(tables, tbl) {
			if delErr := execNetlinkAck(delMsg, 0, b); delErr != nil && !errors.Is(delErr, unix.ESRCH) && !errors.Is(delErr, unix.ENOENT) {
				firstErr = delErr
			}
		}
	})
	return firstErr
}

func (c *linuxClient) CleanupTProxyRoutes(tables ...int) error {
	if len(tables) == 0 {
		return nil
	}
	for _, af := range []uint8{unix.AF_INET, unix.AF_INET6} {
		if err := deleteByTable(af, unix.RTM_GETRULE, unix.RTM_NEWRULE, unix.RTM_DELRULE, unix.FRA_TABLE, tables); err != nil {
			return err
		}
		if err := deleteByTable(af, unix.RTM_GETROUTE, unix.RTM_NEWROUTE, unix.RTM_DELROUTE, unix.RTA_TABLE, tables); err != nil {
			return err
		}
	}
	return nil
}
