// 文件职责：提供无锁后台单飞执行辅助 TrySingleFlight 与防慢盘 D 状态阻塞的单协程异步快照合并落盘器 AsyncSnapshotWriter。
package fsx

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultFlushTimeout = 500 * time.Millisecond

func TrySingleFlight(flag *atomic.Bool, timeout time.Duration, fn func(context.Context)) {
	if flag == nil || fn == nil || !flag.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer flag.Store(false)
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		fn(ctx)
	}()
}

type AsyncSnapshotWriter struct {
	filePath       string
	mu             sync.Mutex
	writeFn        func(string, []byte) error
	latestData     []byte
	latestSeq      uint64
	writtenSeq     uint64
	workerRunning  bool
	writeStartedAt time.Time
	closed         bool
	waiters        map[uint64][]chan struct{}
}

func NewAsyncSnapshotWriter(filePath string, writeFn func(string, []byte) error) *AsyncSnapshotWriter {
	if writeFn == nil {
		writeFn = WriteAtomic0600
	}
	return &AsyncSnapshotWriter{filePath: strings.TrimSpace(filePath), writeFn: writeFn, waiters: make(map[uint64][]chan struct{})}
}

func (w *AsyncSnapshotWriter) SetWriteFunc(fn func(string, []byte) error) {
	if w == nil || fn == nil {
		return
	}
	w.mu.Lock()
	w.writeFn = fn
	w.mu.Unlock()
}

func waitOrTimeout(ch <-chan struct{}, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
}

func (w *AsyncSnapshotWriter) Submit(data []byte, seq uint64, maxWait time.Duration) {
	if w == nil || w.filePath == "" || len(data) == 0 || seq == 0 {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	if seq > w.latestSeq {
		w.latestSeq, w.latestData = seq, data
	}
	if w.writtenSeq >= seq {
		w.mu.Unlock()
		return
	}
	alreadyStalled := w.workerRunning && !w.writeStartedAt.IsZero() && maxWait > 0 && time.Since(w.writeStartedAt) >= maxWait
	var waitCh chan struct{}
	if maxWait > 0 && !alreadyStalled {
		waitCh = make(chan struct{})
		w.waiters[seq] = append(w.waiters[seq], waitCh)
	}
	if !w.workerRunning {
		w.workerRunning = true
		go w.runWorker()
	}
	w.mu.Unlock()
	if waitCh != nil {
		waitOrTimeout(waitCh, maxWait)
	}
}

func (w *AsyncSnapshotWriter) Flush(timeout time.Duration) {
	if w == nil || w.filePath == "" {
		return
	}
	if timeout <= 0 {
		timeout = defaultFlushTimeout
	}
	w.mu.Lock()
	targetSeq := w.latestSeq
	if targetSeq == 0 || (w.writtenSeq >= targetSeq && !w.workerRunning) {
		w.mu.Unlock()
		return
	}
	waitCh := make(chan struct{})
	w.waiters[targetSeq] = append(w.waiters[targetSeq], waitCh)
	if !w.workerRunning && w.writtenSeq < targetSeq && !w.closed {
		w.workerRunning = true
		go w.runWorker()
	}
	w.mu.Unlock()
	waitOrTimeout(waitCh, timeout)
}

func (w *AsyncSnapshotWriter) Close(timeout time.Duration) {
	if w == nil {
		return
	}
	w.Flush(timeout)
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
}

func (w *AsyncSnapshotWriter) notifyUpToLocked(seq uint64) {
	for s, chans := range w.waiters {
		if s <= seq {
			for _, ch := range chans {
				close(ch)
			}
			delete(w.waiters, s)
		}
	}
}

func (w *AsyncSnapshotWriter) runWorker() {
	for {
		w.mu.Lock()
		if w.closed || w.latestSeq <= w.writtenSeq || len(w.latestData) == 0 {
			w.workerRunning, w.writeStartedAt = false, time.Time{}
			w.notifyUpToLocked(w.latestSeq)
			w.mu.Unlock()
			return
		}
		seq, data, fn := w.latestSeq, w.latestData, w.writeFn
		w.writeStartedAt = time.Now()
		w.mu.Unlock()

		err := fn(w.filePath, data)

		w.mu.Lock()
		w.writeStartedAt = time.Time{}
		if err == nil {
			w.writtenSeq = max(w.writtenSeq, seq)
			w.notifyUpToLocked(seq)
			w.mu.Unlock()
			continue
		}
		w.notifyUpToLocked(seq)
		if w.latestSeq <= seq {
			w.workerRunning = false
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
	}
}
