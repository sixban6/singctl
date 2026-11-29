//go:build !windows

// 文件职责：在 Unix 平台上验证 proc 包的安全 FIFO 就绪管道握手（syscall.Fstat 防误关非 FIFO 普通文件描述符）。
package proc_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"singctl/internal/common/proc"
)

func TestNotifyReadyPipe_NeverClosesNonFIFOFileDescriptor(t *testing.T) {
	regFile, err := os.OpenFile(filepath.Join(t.TempDir(), "regular.txt"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer regFile.Close()
	proc.NotifyReadyPipe(int(regFile.Fd()))
	proc.NotifyReadyPipeResult(int(regFile.Fd()), false)
	var st syscall.Stat_t
	proc.NotifyReadyPipe(-1)
	proc.NotifyReadyPipe(999999)
	r, w, _ := os.Pipe()
	defer r.Close()
	go proc.NotifyReadyPipe(int(w.Fd()))
	e1 := proc.WaitReadyPipe(r, 2*time.Second)
	r2, w2, _ := os.Pipe()
	defer r2.Close()
	_ = w2.Close()
	e2 := proc.WaitReadyPipe(r2, time.Second)
	r3, w3, _ := os.Pipe()
	defer r3.Close()
	go proc.NotifyReadyPipeResult(int(w3.Fd()), false)
	e3 := proc.WaitReadyPipe(r3, time.Second)
	r4, w4, _ := os.Pipe()
	defer r4.Close()
	defer w4.Close()
	e4 := proc.WaitReadyPipe(r4, 40*time.Millisecond)
	if syscall.Fstat(int(regFile.Fd()), &st) != nil || st.Size != 0 || e1 != nil || !errors.Is(e2, proc.ErrChildExited) || !errors.Is(e3, proc.ErrChildExited) || e4 == nil || errors.Is(e4, proc.ErrChildExited) {
		t.Fatalf("pipe assertions failed: (%v,%v,%v,%v)", e1, e2, e3, e4)
	}
}
