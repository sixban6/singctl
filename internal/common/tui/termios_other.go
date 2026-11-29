//go:build !linux && !darwin

package tui

import "errors"

func isTerminalFD(_ int) bool   { return false }
func terminalWidthFD(_ int) int { return 80 }
func enableRawModeFD(_ int) (func(), error) {
	return nil, errors.New("raw tty unsupported on this platform")
}
func pollReadableFD(_, _ int) bool { return false }
