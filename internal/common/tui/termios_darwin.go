//go:build darwin

package tui

import "golang.org/x/sys/unix"

const (
	termiosGetReq = unix.TIOCGETA
	termiosSetReq = unix.TIOCSETA
)
