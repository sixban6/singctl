// 文件职责：提供公网运营商单播 IPv4 DNS 校验原语（严格剔除回环、私网、CGNAT、FakeIP 及本机接口 IP 防自环）。
package netx

import "net"

func IsPublicISPUnicastIPv4(ip net.IP, localIPSet map[string]struct{}) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil || v4.IsLoopback() || v4.IsPrivate() || v4.IsUnspecified() || v4.IsMulticast() ||
		v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() ||
		v4[0] == 0 || v4[0] >= 240 ||
		(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
		(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
		return false
	}
	_, isSelf := localIPSet[v4.String()]
	return !isSelf
}
