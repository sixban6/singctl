// 文件职责：提供带 0600 离线预检、自动备份轮转与健康探测失败自动回滚的事务化配置落盘原语 CommitVerified。
package fsx

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type CommitOptions struct {
	TargetPath string
	Data       []byte
	Perm       os.FileMode
	KeepBackup int
	Verify     func(stagedPath string) error
	PostApply  func() error
}

func CommitVerified(opts CommitOptions) error {
	cleanPath := strings.TrimSpace(opts.TargetPath)
	if cleanPath == "" {
		return fmt.Errorf("empty target file path")
	}
	perm := opts.Perm
	if perm == 0 {
		perm = 0600
	}
	if err := ensureParentDir(cleanPath, perm); err != nil {
		return err
	}
	stagedPath, err := stageTempFile(cleanPath, ".stage-*", opts.Data, perm)
	if err != nil {
		return fmt.Errorf("create staged config: %w", err)
	}
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	if opts.Verify != nil {
		if err := opts.Verify(stagedPath); err != nil {
			return fmt.Errorf("verify staged file failed: %w", err)
		}
	}
	prevBytes, prevErr := os.ReadFile(cleanPath)
	hadPrev := prevErr == nil
	if hadPrev {
		if opts.KeepBackup > 0 {
			_, _ = BackupAndPrune(cleanPath, opts.KeepBackup)
		} else {
			_ = WriteAtomic0600(cleanPath+".bak", prevBytes)
		}
	}
	if err := os.Rename(stagedPath, cleanPath); err != nil {
		return fmt.Errorf("atomic rename %s: %w", cleanPath, err)
	}
	cleanupStaged = false
	_ = os.Chmod(cleanPath, perm)

	if opts.PostApply != nil {
		if applyErr := opts.PostApply(); applyErr != nil {
			if hadPrev {
				_ = WriteAtomic(cleanPath, prevBytes, perm)
			} else {
				_ = os.Remove(cleanPath)
			}
			return fmt.Errorf("post-apply check failed (rolled back %s): %w", filepath.Base(cleanPath), applyErr)
		}
	}
	return nil
}

func BackupAndPrune(targetPath string, keep int) (string, error) {
	cleanPath := strings.TrimSpace(targetPath)
	if cleanPath == "" {
		return "", fmt.Errorf("empty backup target path")
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	bakPath := fmt.Sprintf("%s.backup.%d", cleanPath, time.Now().UnixNano())
	if err := WriteAtomic0600(bakPath, raw); err != nil {
		return "", err
	}
	if keep > 0 {
		if matches, gErr := filepath.Glob(cleanPath + ".backup.*"); gErr == nil && len(matches) > keep {
			slices.Sort(matches)
			for _, old := range matches[:len(matches)-keep] {
				_ = os.Remove(old)
			}
		}
	}
	return bakPath, nil
}
