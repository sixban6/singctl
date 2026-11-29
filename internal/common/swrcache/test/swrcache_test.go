// 文件职责：验证 swrcache 泛型有界单飞缓存的高并发合并（Single-Flight）、TTL 命中、慢 I/O 超时陈旧值兜底与显式失效。
package swrcache_test

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/common/swrcache"
)

func TestBounded_SingleFlight_TTL_And_StaleFallback(t *testing.T) {
	var loadCalls atomic.Int32
	gate := make(chan struct{})
	cache := swrcache.NewBounded(200*time.Millisecond, time.Second, func(context.Context) (string, error) {
		n := loadCalls.Add(1)
		<-gate
		return "v" + string(rune('0'+n)), nil
	})
	var wg sync.WaitGroup
	results := make([]string, 32)
	for i := range 32 {
		wg.Go(func() { results[i], _ = cache.Get(t.Context()) })
	}
	time.Sleep(15 * time.Millisecond)
	close(gate)
	wg.Wait()
	for i, r := range results {
		if r != "v1" || loadCalls.Load() != 1 {
			t.Fatalf("results[%d]=%q calls=%d", i, r, loadCalls.Load())
		}
	}
	v1, e1 := cache.Get(t.Context())
	cache.Set("manual")
	v2, e2 := cache.Get(t.Context())
	cache.Invalidate()
	blockCh := make(chan struct{})
	defer close(blockCh)
	slow := swrcache.NewBounded(10*time.Millisecond, 30*time.Millisecond, func(context.Context) (int, error) { <-blockCh; return 99, nil })
	slow.Set(42)
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	val, errS := slow.GetWithFallback(t.Context(), 25*time.Millisecond, -1)
	cold := swrcache.NewBounded(time.Second, 20*time.Millisecond, func(context.Context) (string, error) { <-blockCh; return "never", nil })
	fb, errC := cold.GetWithFallback(t.Context(), 20*time.Millisecond, "fallback-default")
	if e1 != nil || v1 != "v1" || loadCalls.Load() != 1 || e2 != nil || v2 != "manual" ||
		time.Since(start) > 500*time.Millisecond || val != 42 || !errors.Is(errS, os.ErrDeadlineExceeded) || fb != "fallback-default" || !errors.Is(errC, os.ErrDeadlineExceeded) {
		t.Fatal("swrcache failed")
	}
}
