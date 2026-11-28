//go:build !linux && !darwin

// 文件职责：非 POSIX 平台（如 Windows/WASM）的终端能力安全退化占位实现。
package tui

import "errors"

func isTerminalFD(_ int) bool { return false }

func terminalWidthFD(_ int) int { return 80 }

func enableRawModeFD(_ int) (func(), error) {
	return nil, errors.New("raw tty unsupported on this platform")
}

func pollReadableFD(_ int, _ int) bool { return false }
