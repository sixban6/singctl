//go:build linux

// 文件职责：Linux 平台默认主机 Socket 探测（ss -tunapH / /proc/net）与 ss -K 终止器工厂。
package netdiag

func DefaultHostSocketProvider() HostSocketProvider {
	return &SSProvider{}
}

func DefaultSocketTerminator() SocketTerminator {
	return &SSTerminator{}
}
