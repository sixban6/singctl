//go:build !lite

// 文件职责：在标准完整构建（!lite）下提供带 Zip-Slip 防护的 .zip 归档解压实现。
package release

import (
	"archive/zip"
	"fmt"
	"os"
)

func extractZip(archive, destDir string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()
	for _, f := range r.File {
		target, err := safeJoin(destDir, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("open zip entry %s: %w", f.Name, err)
		}
		err = writeModeAtomic(rc, target, f.Mode(), DefaultMaxBinaryBytes)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
