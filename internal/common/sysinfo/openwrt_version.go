// 文件职责：解析 OpenWrt/ImmortalWrt 主版本号并判定是否命中旧版 libubox/ujail FS#3943 溢出风险版本。
package sysinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// MinSafeOpenWrtUjailMajorVersion 为默认允许启用 ujail 沙盒的最低 OpenWrt 主版本号。
// OpenWrt/ImmortalWrt <= 21.02 携带未修复的 libubox uloop.c:tv_diff() 32 位毫秒溢出缺陷（FS#3943 / GH#9103），
// 运行满 24.855 天后 ujail 及受托管进程会挂死。
const MinSafeOpenWrtUjailMajorVersion = 22

var openWrtMajorVersionOnce = sync.OnceValue(func() int {
	if runtime.GOOS != "linux" {
		return 0
	}
	return OpenWrtMajorVersionAt("/")
})

// ParseOpenWrtMajorVersion 依次从 os-release 的 VERSION、VERSION_ID 与 openwrt_release 的 DISTRIB_RELEASE
// 解析 OpenWrt 主版本号；去除引号与可选前导 R/r/v/V 后提取前导整数，未知/SNAPSHOT/空值/畸形输入返回 0。
func ParseOpenWrtMajorVersion(osRelease, openwrtRelease string) int {
	for _, probe := range []struct{ raw, key string }{
		{osRelease, "VERSION"},
		{osRelease, "VERSION_ID"},
		{openwrtRelease, "DISTRIB_RELEASE"},
	} {
		if v := parseReleaseKeyMajor(probe.raw, probe.key); v > 0 {
			return v
		}
	}
	return 0
}

func parseReleaseKeyMajor(raw, key string) int {
	prefix := key + "="
	for line := range strings.SplitSeq(raw, "\n") {
		val, ok := strings.CutPrefix(strings.TrimSpace(line), prefix)
		if !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if len(val) >= 2 && (val[0] == 'R' || val[0] == 'r' || val[0] == 'v' || val[0] == 'V') && val[1] >= '0' && val[1] <= '9' {
			val = val[1:]
		}
		end := 0
		for end < len(val) && val[end] >= '0' && val[end] <= '9' {
			end++
		}
		if end > 0 {
			if major, err := strconv.Atoi(val[:end]); err == nil && major > 0 {
				return major
			}
		}
	}
	return 0
}

// OpenWrtMajorVersionAt 读取指定根目录下的 etc/os-release 与 etc/openwrt_release 并解析 OpenWrt 主版本号；
// 非 OpenWrt 根目录或无法识别时返回 0。
func OpenWrtMajorVersionAt(root string) int {
	if root == "" {
		root = "/"
	}
	if !IsOpenWrtAt(root) {
		return 0
	}
	osRelease, _ := os.ReadFile(filepath.Join(root, "etc", "os-release"))
	openwrtRelease, _ := os.ReadFile(filepath.Join(root, "etc", "openwrt_release"))
	return ParseOpenWrtMajorVersion(string(osRelease), string(openwrtRelease))
}

// OpenWrtMajorVersion 返回当前宿主机的 OpenWrt 主版本号（进程级缓存，非 Linux 或未知返回 0）。
func OpenWrtMajorVersion() int {
	return openWrtMajorVersionOnce()
}

// IsLegacyOpenWrtUjailMajor 判断给定 OpenWrt 主版本号是否属于存在 FS#3943 ujail 挂死风险的旧版本（1..21）。
func IsLegacyOpenWrtUjailMajor(major int) bool {
	return major > 0 && major < MinSafeOpenWrtUjailMajorVersion
}

// IsOpenWrtUjailSafeAt 判断指定根目录对应的宿主是否安全支持 ujail 沙盒。
func IsOpenWrtUjailSafeAt(root string) bool {
	return !IsLegacyOpenWrtUjailMajor(OpenWrtMajorVersionAt(root))
}

// IsOpenWrtUjailSafe 判断当前宿主是否安全支持 ujail 沙盒。
func IsOpenWrtUjailSafe() bool {
	return !IsLegacyOpenWrtUjailMajor(OpenWrtMajorVersion())
}
