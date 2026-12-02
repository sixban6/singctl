//go:build linux

// 文件职责：实现 Linux 平台基于 syscall.Getrlimit/Setrlimit 的 RLIMIT_NOFILE 提升（同步清除 Go origRlimitNofile 还原钩子，确保子进程继承）。
package proc

import "syscall"

func raiseNoFileLimitPlatform(target uint64) (uint64, uint64, error) {
	return RaiseNoFileLimitWith(
		target,
		FallbackNoFileLimit,
		func() (uint64, uint64, error) {
			var lim syscall.Rlimit
			if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
				return 0, 0, err
			}
			return lim.Cur, lim.Max, nil
		},
		func(cur, hard uint64) error {
			lim := syscall.Rlimit{Cur: cur, Max: hard}
			return syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
		},
	)
}
