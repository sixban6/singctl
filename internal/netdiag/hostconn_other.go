//go:build !linux

// 文件职责：非 Linux 开发/测试平台主机 Socket 探测与终止器的空实现降级。
package netdiag

import (
	"context"
	"fmt"
)

type noopSocketManager struct{}

func (noopSocketManager) ListSockets(context.Context) ([]HostSocket, error) {
	return []HostSocket{}, nil
}

func (noopSocketManager) KillSocket(context.Context, KillSocketSpec) error {
	return fmt.Errorf("主机 Socket 终止仅支持 Linux 内核")
}

func (noopSocketManager) KillPeer(context.Context, string) (int, error) {
	return 0, fmt.Errorf("主机 Socket 终止仅支持 Linux 内核")
}

func DefaultHostSocketProvider() HostSocketProvider { return noopSocketManager{} }
func DefaultSocketTerminator() SocketTerminator     { return noopSocketManager{} }
