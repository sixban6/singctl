//go:build linux || darwin

// 文件职责：Unix (Linux/Darwin) 平台共享终端宽度探测、Raw 模式切换与 Poll 超时读取封装。
package tui

import "golang.org/x/sys/unix"

func isTerminalFD(fd int) bool {
	if fd < 0 {
		return false
	}
	_, err := unix.IoctlGetTermios(fd, termiosGetReq)
	return err == nil
}

func terminalWidthFD(fd int) int {
	if fd < 0 {
		return 80
	}
	ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 {
		return 80
	}
	return int(ws.Col)
}

func enableRawModeFD(fd int) (func(), error) {
	orig, err := unix.IoctlGetTermios(fd, termiosGetReq)
	if err != nil {
		return nil, err
	}
	raw := *orig
	raw.Iflag &^= unix.BRKINT | unix.ICRNL | unix.INPCK | unix.ISTRIP | unix.IXON
	raw.Lflag &^= unix.ECHO | unix.ICANON | unix.IEXTEN | unix.ISIG
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, termiosSetReq, &raw); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, termiosSetReq, orig) }, nil
}

func pollReadableFD(fd, timeoutMs int) bool {
	if fd < 0 {
		return false
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, timeoutMs)
		if err == unix.EINTR {
			continue
		}
		return err == nil && n > 0 && (fds[0].Revents&(unix.POLLIN|unix.POLLHUP)) != 0
	}
}
