//go:build windows

package proc

import (
	"os/exec"
	"syscall"
)

func SetDetachedAttr(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | 0x00000008}
	}
}

func NotifyReadyPipe(int)             {}
func NotifyReadyPipeResult(int, bool) {}
