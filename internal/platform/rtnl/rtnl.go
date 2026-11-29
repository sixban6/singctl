// 文件职责：定义零外部依赖 AF_NETLINK/NETLINK_ROUTE 契约接口、跨平台数据类型、标准前缀常量与纯二进制 RTNETLINK 报文解析器。
package rtnl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

var ErrUnsupportedPlatform = errors.New("rtnl: AF_NETLINK is only supported on Linux")

const (
	afUnspec, afInet, afInet6               = 0, 2, 10
	nlmsgNoop, nlmsgError, nlmsgDone        = 1, 2, 3
	rtmNewLink, rtmNewAddr, rtmNewRoute     = 16, 20, 24
	rtmNewNeigh, rtmNewRule                 = 28, 32
	iffUp, iffLoopback                      = 0x1, 0x8
	iflaIfname                              = 3
	ifaAddress, ifaLocal, ifaFlags          = 1, 2, 8
	ifaFDadFailed, ifaFDeprecated, ifaFTent = 0x8, 0x20, 0x40
	nudIncomplete, nudFailed, nudNoarp      = 0x01, 0x20, 0x40
	ndaDst, ndaLladdr                       = 1, 2
	rtaDst, rtaOif, rtaGateway              = 1, 4, 5
	rtaPriority, rtaTable                   = 6, 15
	fraIifname, fraPriority, fraFwmark      = 3, 6, 10
	fraTable, fraFwmask                     = 15, 16
	rtTableMain                             = 254
	rtnUnicast, rtnLocal                    = 1, 2
)

type NeighborEntry struct {
	IP      netip.Addr
	MAC     string
	IfIndex int
	State   uint16
}
type LinkInfo struct {
	Index        int
	Name         string
	IsUp, IsLoop bool
}
type InterfaceAddr struct {
	IfIndex      int
	IfName       string
	IsUp, IsLoop bool
	Flags        uint32
	Scope        uint8
	Prefix       netip.Prefix
}
type DefaultRoute struct {
	Family, IfIndex int
	Gateway         netip.Addr
	IfName          string
	Priority        uint32
}
type RuleSpec struct {
	Family, Table        int
	Priority, Mark, Mask uint32
	IifName              string
}
type TProxyRouteSpec struct {
	ForwardFwMark, LocalFwMark       uint32
	ForwardTable, LocalTable         int
	EnableIPv6                       bool
	ThrowV4Prefixes, ThrowV6Prefixes []netip.Prefix
}
type UnicastRouteSpec struct {
	Dst      netip.Prefix
	Gateway  netip.Addr
	IfName   string
	Priority uint32
	Table    int
}

type Client interface {
	ListAddresses() ([]InterfaceAddr, error)
	ListNeighbors(family int) ([]NeighborEntry, error)
	GetDefaultRoute(family int) (DefaultRoute, bool, error)
	ReplaceDefaultRoute(family int, gw netip.Addr, ifName string) error
	ReplaceUnicastRoute(spec UnicastRouteSpec) error
	DeleteUnicastRoute(spec UnicastRouteSpec) error
	HasRouteTableLocal(family int, table int) (bool, error)
	EnsureThrowRoutes(family int, table int, prefixes []netip.Prefix) error
	ReconcileTProxyRoutes(spec TProxyRouteSpec) error
	CleanupTProxyRoutes(tables ...int) error
}

func Default() Client { return newDefaultClient() }

func parsePrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func DefaultThrowV4Prefixes() []netip.Prefix {
	return parsePrefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32")
}
func DefaultThrowV6Prefixes() []netip.Prefix {
	return parsePrefixes("::1/128", "fc00::/7", "fe80::/10", "fd7a:115c:a1e0::/48", "ff00::/8")
}

func align4(n int) int { return (n + 3) &^ 3 }

type rawNLMsg struct {
	Type, Flags uint16
	Seq, Pid    uint32
	Body        []byte
}

func splitNLMsgs(raw []byte) ([]rawNLMsg, error) {
	var msgs []rawNLMsg
	for off := 0; off+16 <= len(raw); {
		msgLen := int(binary.NativeEndian.Uint32(raw[off : off+4]))
		if msgLen < 16 || off+msgLen > len(raw) {
			break
		}
		typ := binary.NativeEndian.Uint16(raw[off+4 : off+6])
		if typ == nlmsgDone {
			break
		}
		if typ == nlmsgError && msgLen >= 20 {
			if errno := int32(binary.NativeEndian.Uint32(raw[off+16 : off+20])); errno != 0 {
				return nil, fmt.Errorf("netlink error: errno %d", -errno)
			}
		} else if typ != nlmsgNoop && typ != nlmsgError {
			msgs = append(msgs, rawNLMsg{
				Type: typ, Flags: binary.NativeEndian.Uint16(raw[off+6 : off+8]),
				Seq: binary.NativeEndian.Uint32(raw[off+8 : off+12]), Pid: binary.NativeEndian.Uint32(raw[off+12 : off+16]),
				Body: raw[off+16 : off+msgLen],
			})
		}
		off += align4(msgLen)
	}
	return msgs, nil
}

type rawAttr struct {
	Type uint16
	Data []byte
}

func parseAttrs(b []byte) []rawAttr {
	var attrs []rawAttr
	for off := 0; off+4 <= len(b); {
		rtaLen := int(binary.NativeEndian.Uint16(b[off : off+2]))
		if rtaLen < 4 || off+rtaLen > len(b) {
			break
		}
		attrs = append(attrs, rawAttr{Type: binary.NativeEndian.Uint16(b[off+2:off+4]) & 0x7fff, Data: b[off+4 : off+rtaLen]})
		off += align4(rtaLen)
	}
	return attrs
}

func iterNLMsgs(raw []byte, wantType uint16, minBody int, fn func(body []byte)) error {
	msgs, err := splitNLMsgs(raw)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Type == wantType && len(m.Body) >= minBody {
			fn(m.Body)
		}
	}
	return nil
}

func attrU32(b []byte) (uint32, bool) {
	if len(b) < 4 {
		return 0, false
	}
	return binary.NativeEndian.Uint32(b[:4]), true
}

func attrAddr(b []byte) (netip.Addr, bool) {
	ip, ok := netip.AddrFromSlice(b)
	return ip.Unmap(), ok
}

func wantAF(family int) uint8 {
	if family == 4 {
		return afInet
	}
	if family == 6 {
		return afInet6
	}
	return afUnspec
}

func ParseIfInfoMessages(raw []byte) (map[int]LinkInfo, error) {
	out := make(map[int]LinkInfo)
	err := iterNLMsgs(raw, rtmNewLink, 16, func(b []byte) {
		idx := int(int32(binary.NativeEndian.Uint32(b[4:8])))
		if idx <= 0 {
			return
		}
		flags := binary.NativeEndian.Uint32(b[8:12])
		var name string
		for _, a := range parseAttrs(b[16:]) {
			if a.Type == iflaIfname {
				name = strings.TrimRight(string(a.Data), "\x00")
				break
			}
		}
		out[idx] = LinkInfo{Index: idx, Name: name, IsUp: flags&iffUp != 0, IsLoop: flags&iffLoopback != 0}
	})
	return out, err
}

func ParseNewNeighMessages(raw []byte, family int) ([]NeighborEntry, error) {
	wAF, zeroMAC := wantAF(family), make([]byte, 6)
	var out []NeighborEntry
	err := iterNLMsgs(raw, rtmNewNeigh, 12, func(b []byte) {
		state := binary.NativeEndian.Uint16(b[8:10])
		if (wAF != afUnspec && b[0] != wAF) || state == 0 || state&(nudFailed|nudIncomplete|nudNoarp) != 0 {
			return
		}
		var dst netip.Addr
		var mac string
		for _, a := range parseAttrs(b[12:]) {
			if a.Type == ndaDst {
				if ip, ok := attrAddr(a.Data); ok {
					dst = ip
				}
			} else if a.Type == ndaLladdr && len(a.Data) == 6 && !slices.Equal(a.Data, zeroMAC) {
				mac = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", a.Data[0], a.Data[1], a.Data[2], a.Data[3], a.Data[4], a.Data[5])
			}
		}
		if dst.IsValid() && mac != "" {
			out = append(out, NeighborEntry{IP: dst, MAC: mac, IfIndex: int(int32(binary.NativeEndian.Uint32(b[4:8]))), State: state})
		}
	})
	return out, err
}

func ParseNewAddrMessages(raw []byte, links map[int]LinkInfo) ([]InterfaceAddr, error) {
	var out []InterfaceAddr
	err := iterNLMsgs(raw, rtmNewAddr, 8, func(b []byte) {
		af, prefixLen, flags, scope := b[0], int(b[1]), uint32(b[2]), b[3]
		ifIdx := int(binary.NativeEndian.Uint32(b[4:8]))
		var addrLocal, addrPeer netip.Addr
		for _, a := range parseAttrs(b[8:]) {
			switch a.Type {
			case ifaLocal:
				if ip, ok := attrAddr(a.Data); ok {
					addrLocal = ip
				}
			case ifaAddress:
				if ip, ok := attrAddr(a.Data); ok {
					addrPeer = ip
				}
			case ifaFlags:
				if v, ok := attrU32(a.Data); ok {
					flags = v
				}
			}
		}
		ip := addrLocal
		if !ip.IsValid() {
			ip = addrPeer
		}
		if af == afInet && prefixLen == 0 {
			prefixLen = 32
		}
		if ip.IsValid() {
			if pfx := netip.PrefixFrom(ip, prefixLen); pfx.IsValid() {
				li := links[ifIdx]
				out = append(out, InterfaceAddr{IfIndex: ifIdx, IfName: li.Name, IsUp: li.IsUp, IsLoop: li.IsLoop, Flags: flags, Scope: scope, Prefix: pfx})
			}
		}
	})
	return out, err
}

func ExtractLANIPv6Prefixes(addrs []InterfaceAddr, lanIface string) []netip.Prefix {
	var out []netip.Prefix
	tsNet := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	for _, a := range addrs {
		if !a.IsUp || a.IsLoop || (lanIface != "" && !strings.EqualFold(a.IfName, lanIface)) || a.Flags&(ifaFDeprecated|ifaFDadFailed|ifaFTent) != 0 {
			continue
		}
		lower := strings.ToLower(a.IfName)
		if strings.HasPrefix(lower, "tailscale") || strings.HasPrefix(lower, "wg") || strings.HasPrefix(lower, "tun") || (lanIface == "" && strings.HasPrefix(lower, "pppoe")) {
			continue
		}
		addr := a.Prefix.Addr().Unmap()
		if !addr.Is6() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || tsNet.Contains(addr) {
			continue
		}
		bits := a.Prefix.Bits()
		if bits <= 0 || bits > 64 {
			bits = 64
		}
		if norm := netip.PrefixFrom(addr, bits).Masked(); !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out
}

func SelectDefaultRouteFromMessages(raw []byte, family int, links map[int]LinkInfo) (DefaultRoute, bool, error) {
	wAF := wantAF(family)
	var best DefaultRoute
	found := false
	err := iterNLMsgs(raw, rtmNewRoute, 12, func(b []byte) {
		if b[0] != wAF || b[1] != 0 || b[7] != rtnUnicast {
			return
		}
		table := uint32(b[4])
		var gw netip.Addr
		var oif int
		var prio uint32
		hasDst := false
		for _, a := range parseAttrs(b[12:]) {
			switch a.Type {
			case rtaTable:
				if v, ok := attrU32(a.Data); ok {
					table = v
				}
			case rtaGateway:
				if ip, ok := attrAddr(a.Data); ok {
					gw = ip
				}
			case rtaOif:
				if v, ok := attrU32(a.Data); ok {
					oif = int(v)
				}
			case rtaPriority:
				if v, ok := attrU32(a.Data); ok {
					prio = v
				}
			case rtaDst:
				hasDst = true
			}
		}
		if !hasDst && table == rtTableMain {
			cand := DefaultRoute{Family: family, Gateway: gw, IfIndex: oif, IfName: links[oif].Name, Priority: prio}
			if !found || cand.Priority < best.Priority {
				best, found = cand, true
			}
		}
	})
	return best, found, err
}

func HasTableLocalRouteInMessages(raw []byte, family, targetTable int) bool {
	wAF, found := wantAF(family), false
	_ = iterNLMsgs(raw, rtmNewRoute, 12, func(b []byte) {
		if found || b[0] != wAF || b[7] != rtnLocal {
			return
		}
		table := int(b[4])
		for _, a := range parseAttrs(b[12:]) {
			if a.Type == rtaTable {
				if v, ok := attrU32(a.Data); ok {
					table = int(v)
				}
			}
		}
		found = table == targetTable
	})
	return found
}

func ParseRuleMessages(raw []byte, family int) ([]RuleSpec, error) {
	var out []RuleSpec
	err := iterNLMsgs(raw, rtmNewRule, 12, func(b []byte) {
		fam := 4
		if b[0] == afInet6 {
			fam = 6
		} else if b[0] != afInet {
			return
		}
		if family != 0 && fam != family {
			return
		}
		spec := RuleSpec{Family: fam, Table: int(b[4]), Mask: 0xffffffff}
		for _, a := range parseAttrs(b[12:]) {
			switch a.Type {
			case fraTable:
				if v, ok := attrU32(a.Data); ok {
					spec.Table = int(v)
				}
			case fraPriority:
				if v, ok := attrU32(a.Data); ok {
					spec.Priority = v
				}
			case fraFwmark:
				if v, ok := attrU32(a.Data); ok {
					spec.Mark = v
				}
			case fraFwmask:
				if v, ok := attrU32(a.Data); ok {
					spec.Mask = v
				}
			case fraIifname:
				spec.IifName = strings.TrimRight(string(a.Data), "\x00")
			}
		}
		out = append(out, spec)
	})
	return out, err
}
