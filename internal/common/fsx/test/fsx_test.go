// 文件职责：验证 fsx 随机临时文件 0600 原子写入、CommitVerified 事务回滚、SafeReplace、异步快照及定长日志截断保护。
package fsx_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/fsx"
)

func chk(t *testing.T, ok bool, args ...any) {
	t.Helper()
	if !ok {
		t.Fatal(args...)
	}
}

func TestFSX_AtomicCommitReplaceSnapshotAndCapTail(t *testing.T) {
	dir := t.TempDir()
	secretPath, cfgPath := filepath.Join(dir, "nested", "secret.json"), filepath.Join(dir, "config.json")
	var wg sync.WaitGroup
	payloads := make([][]byte, 16)
	for i := range 16 {
		payloads[i] = bytes.Repeat([]byte{byte('a' + i)}, 512)
		p := payloads[i]
		wg.Go(func() {
			if err := fsx.WriteAtomic0600(secretPath, p); err != nil {
				t.Errorf("WriteAtomic0600: %v", err)
			}
		})
	}
	wg.Wait()
	got, err := os.ReadFile(secretPath)
	st, sErr := os.Stat(secretPath)
	eV1 := fsx.CommitVerified(fsx.CommitOptions{TargetPath: cfgPath, Data: []byte(`{"version":1}`), Verify: func(staged string) error {
		if st, sErr := os.Stat(staged); sErr != nil || st.Mode().Perm() != 0600 {
			return errors.New("bad perm")
		}
		return nil
	}})
	eFailV := fsx.CommitVerified(fsx.CommitOptions{TargetPath: cfgPath, Data: []byte(`{broken`), Verify: func(string) error { return errors.New("fail") }})
	ePost := fsx.CommitVerified(fsx.CommitOptions{TargetPath: cfgPath, Data: []byte(`{"version":2}`), KeepBackup: 2, Verify: func(string) error { return nil }, PostApply: func() error {
		live, _ := os.ReadFile(cfgPath)
		chk(t, string(live) == `{"version":2}`, string(live))
		return errors.New("probe failed")
	}})
	afterRB, _ := os.ReadFile(cfgPath)
	chk(t, fsx.WriteAtomic("", []byte("x"), 0600) != nil && err == nil && sErr == nil && st.Mode().Perm() == 0600 &&
		slices.ContainsFunc(payloads, func(p []byte) bool { return bytes.Equal(got, p) }) &&
		eV1 == nil && eFailV != nil && ePost != nil && string(afterRB) == `{"version":1}`, eV1, eFailV, ePost)
	for v := range 4 {
		chk(t, fsx.CommitVerified(fsx.CommitOptions{TargetPath: cfgPath, Data: []byte(`{"version":` + string(rune('3'+v)) + `}`), KeepBackup: 2}) == nil, v)
	}
	_, bErr := fsx.BackupAndPrune(cfgPath, 2)
	chk(t, bErr == nil, bErr)
	targetBin, srcV1, srcV2, nested, cfgSrc, cfgDst, snapPath := filepath.Join(dir, "bin/singctl"), filepath.Join(dir, "v1"), filepath.Join(dir, "v2"), filepath.Join(dir, "ext/a/b"), filepath.Join(dir, "csrc"), filepath.Join(dir, "cdst"), filepath.Join(dir, "snap.json")
	_ = os.MkdirAll(nested, 0755)
	_ = os.MkdirAll(cfgSrc, 0755)
	for p, b := range map[string]string{srcV1: "v1", srcV2: "v2", filepath.Join(nested, "singctl-linux"): "exe", filepath.Join(cfgSrc, "skip.go"): "package x", filepath.Join(cfgSrc, "a.yaml"): "a: 1\n"} {
		_ = os.WriteFile(p, []byte(b), 0644)
	}
	w := fsx.NewAsyncSnapshotWriter(snapPath, nil)
	w.SetWriteFunc(fsx.WriteAtomic0600)
	for seq := uint64(1); seq <= 5; seq++ {
		w.Submit([]byte(`{"seq":`+string(rune('0'+seq))+`}`), seq, 50*time.Millisecond)
	}
	w.Close(time.Second)
	var flag atomic.Bool
	done := make(chan struct{}, 1)
	fsx.TrySingleFlight(&flag, time.Second, func(context.Context) { done <- struct{}{} })
	<-done
	found, errFind := fsx.FindExecutable(filepath.Join(dir, "ext"), "singctl")
	rawSnap, errSnap := os.ReadFile(snapPath)
	_, errSkip := os.Stat(filepath.Join(cfgDst, "skip.go"))
	chk(t, fsx.InstallOrReplace(srcV1, targetBin) == nil && fsx.InstallOrReplace(srcV2, targetBin) == nil && fsx.SafeReplace(targetBin, filepath.Join(dir, "missing")) != nil &&
		errFind == nil && strings.HasSuffix(found, "singctl-linux") && fsx.CopyDir(cfgSrc, cfgDst) == nil && os.IsNotExist(errSkip) && errSnap == nil && string(rawSnap) == `{"seq":5}`, found, errFind, errSnap)
	bBin, _ := os.ReadFile(targetBin)
	chk(t, string(bBin) == "v2", string(bBin))
	logPath := filepath.Join(dir, "logs", "daemon.log")
	f, err := fsx.OpenCappedAppendFile(logPath, 256, 0)
	_, errEmptyOpen := fsx.OpenCappedAppendFile("   ", 1024, 0600)
	chk(t, errEmptyOpen != nil && fsx.CapFileTail("", 1024) != nil && fsx.CapFileTail(dir, 1024) != nil && fsx.CapFileTail(filepath.Join(dir, "missing.log"), 256*1024) == nil && err == nil, errEmptyOpen, err)
	_, _ = f.WriteString("boot-line-1\n")
	_ = f.Close()
	for _, lim := range []int64{0, -1, 256} {
		_ = fsx.CapFileTail(logPath, lim)
	}
	stLog, sErrLog := os.Stat(logPath)
	rawShort, _ := os.ReadFile(logPath)
	const maxLogBytes = 256 * 1024
	var buf bytes.Buffer
	for i := range 10000 {
		fmt.Fprintf(&buf, "line-%05d-payload-padding-for-tmpfs-protection\n", i)
	}
	fullPayload := buf.Bytes()
	_ = os.WriteFile(logPath, fullPayload, 0600)
	errCap := fsx.CapFileTail(logPath, maxLogBytes)
	capped, _ := os.ReadFile(logPath)
	_ = fsx.CapFileTail(logPath, maxLogBytes)
	again, _ := os.ReadFile(logPath)
	_ = os.WriteFile(logPath, fullPayload, 0640)
	appFile, _ := fsx.OpenCappedAppendFile(logPath, maxLogBytes, 0640)
	_, _ = appFile.WriteString("TAIL_APPEND_AFTER_CAP\n")
	_ = appFile.Close()
	after, _ := os.ReadFile(logPath)
	for range 8 {
		wg.Go(func() { _ = fsx.CapFileTail(logPath, 4096) })
	}
	wg.Wait()
	entries, _ := os.ReadDir(filepath.Dir(logPath))
	chk(t, sErrLog == nil && stLog.Mode().Perm() == 0600 && string(rawShort) == "boot-line-1\n" && errCap == nil && int64(len(capped)) == maxLogBytes/2 &&
		bytes.HasSuffix(fullPayload, capped) && strings.Contains(string(capped), "line-09999-payload") && bytes.Equal(capped, again) &&
		int64(len(after)) == maxLogBytes/2+int64(len("TAIL_APPEND_AFTER_CAP\n")) && strings.HasSuffix(string(after), "TAIL_APPEND_AFTER_CAP\n") && len(entries) == 1, errCap, len(entries))
}
