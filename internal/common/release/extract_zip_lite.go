//go:build lite

// 文件职责：在 Linux/OpenWrt -tags lite 精简版中剔除 archive/zip 依赖（仅消费 .tar.xz / .tar.gz）。
package release

import "fmt"

func extractZip(archive, _ string) error {
	return fmt.Errorf("zip archive unsupported in lite build: %s", archive)
}
