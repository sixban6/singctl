//go:build !linux

// 文件职责：提供非 Linux 平台的 RLIMIT_NOFILE 安全空实现（避免干扰 macOS OPEN_MAX 或 Windows 运行时）。
package proc

func raiseNoFileLimitPlatform(uint64) (uint64, uint64, error) {
	return 0, 0, nil
}
