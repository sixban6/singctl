// 文件职责：提供跨平台进程 RLIMIT_NOFILE（打开文件描述符上限）安全提升与阶梯回退原语。
package proc

const (
	// DefaultNoFileLimit 是 sing-box、守护进程与 WebUI 期望的默认打开文件描述符上限。
	DefaultNoFileLimit uint64 = 65536
	// FallbackNoFileLimit 是在受限内核或容器无法设置 65536 时的降级目标上限。
	FallbackNoFileLimit uint64 = 32768
)

// RaiseNoFileLimitWith 使用可注入的读取与设置回调提升 RLIMIT_NOFILE（不降低既有更高上限，失败时阶梯回退）。
func RaiseNoFileLimitWith(target, fallback uint64, getLimit func() (cur, hard uint64, err error), setLimit func(cur, hard uint64) error) (cur, hard uint64, err error) {
	if getLimit == nil || setLimit == nil {
		return 0, 0, nil
	}
	if target == 0 {
		target = DefaultNoFileLimit
	}
	cur, hard, err = getLimit()
	if err != nil {
		return 0, 0, err
	}
	if cur >= target && hard >= target {
		return cur, hard, nil
	}

	wantCur := max(cur, target)
	wantHard := max(hard, wantCur)
	if err = setLimit(wantCur, wantHard); err == nil {
		return wantCur, wantHard, nil
	}
	lastErr := err

	if fallback > 0 && fallback < target && (cur < fallback || hard < fallback) {
		fbCur := max(cur, fallback)
		fbHard := max(hard, fbCur)
		if err = setLimit(fbCur, fbHard); err == nil {
			return fbCur, fbHard, nil
		}
		lastErr = err
	}

	if hard > cur {
		if softCap := min(hard, target); softCap > cur {
			if err = setLimit(softCap, hard); err == nil {
				return softCap, hard, nil
			}
			lastErr = err
		}
	}
	return cur, hard, lastErr
}

// RaiseNoFileLimit 在 Linux 宿主机上将当前进程 RLIMIT_NOFILE 提升至至少 target（含 32768 降级与非致命回退）。
func RaiseNoFileLimit(target uint64) (cur, hard uint64, err error) {
	return raiseNoFileLimitPlatform(target)
}
