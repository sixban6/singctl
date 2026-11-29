//go:build !windows

// 文件职责：提供 Unix 平台后台进程组分离属性（Setsid）与基于 syscall.Fstat S_IFIFO 校验的安全就绪管道通知。
package proc

import (
	"os/exec"
	"syscall"
)

func SetDetachedAttr(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
}

func NotifyReadyPipe(fd int) { NotifyReadyPipeResult(fd, true) }

// NotifyReadyPipeResult 仅在确认 fd 为真实 FIFO 管道且成功写入 1 字节后关闭 fd，防止 os.NewFile GC 误关 runtime netpoller。
func NotifyReadyPipeResult(fd int, ok bool) {
	if fd < 0 {
		return
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFIFO {
		return
	}
	sig := byte(0)
	if ok {
		sig = 1
	}
	if n, err := syscall.Write(fd, []byte{sig}); err == nil && n == 1 {
		_ = syscall.Close(fd)
	}
}
