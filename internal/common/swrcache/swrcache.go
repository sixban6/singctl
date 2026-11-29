// 文件职责：提供零外部依赖的泛型有界单飞缓存（Single-Flight + Stale-While-Revalidate + 硬超时回退）。
package swrcache

import (
	"cmp"
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

type inflightCall[T any] struct {
	done chan struct{}
	val  T
	err  error
}

type Bounded[T any] struct {
	ttl, maxWait time.Duration
	loader       func(context.Context) (T, error)
	mu           sync.Mutex
	val          T
	hasValue     bool
	fetchedAt    time.Time
	inflight     *inflightCall[T]
}

func NewBounded[T any](ttl, maxWait time.Duration, loader func(context.Context) (T, error)) *Bounded[T] {
	if maxWait <= 0 {
		maxWait = 2 * time.Second
	}
	return &Bounded[T]{ttl: ttl, maxWait: maxWait, loader: loader}
}

func (b *Bounded[T]) Get(ctx context.Context) (T, error) {
	var zero T
	return b.GetWithFallback(ctx, b.maxWait, zero)
}

func (b *Bounded[T]) GetWithFallback(ctx context.Context, maxWait time.Duration, fallback T) (T, error) {
	if b == nil {
		return fallback, errors.New("nil swrcache.Bounded")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.Lock()
	if b.hasValue && b.ttl > 0 && time.Since(b.fetchedAt) < b.ttl {
		v := b.val
		b.mu.Unlock()
		return v, nil
	}
	staleVal, hasStale := b.val, b.hasValue
	if b.loader == nil {
		b.mu.Unlock()
		if hasStale {
			return staleVal, nil
		}
		return fallback, errors.New("swrcache loader not configured")
	}
	call := b.inflight
	if call == nil {
		call = &inflightCall[T]{done: make(chan struct{})}
		b.inflight = call
		go b.runInflight(call, b.loader)
	}
	b.mu.Unlock()

	ret := func(err error) (T, error) {
		if hasStale {
			return staleVal, err
		}
		return fallback, err
	}
	timer := time.NewTimer(cmp.Or(maxWait, b.maxWait))
	defer timer.Stop()
	select {
	case <-call.done:
		if call.err == nil {
			return call.val, nil
		}
		return ret(call.err)
	case <-ctx.Done():
		return ret(ctx.Err())
	case <-timer.C:
		return ret(os.ErrDeadlineExceeded)
	}
}

func (b *Bounded[T]) runInflight(call *inflightCall[T], loader func(context.Context) (T, error)) {
	loadCtx, cancel := context.WithTimeout(context.Background(), max(b.maxWait*4, 5*time.Second))
	defer cancel()
	v, err := loader(loadCtx)
	b.mu.Lock()
	if err == nil {
		b.val, b.hasValue, b.fetchedAt = v, true, time.Now()
	}
	if b.inflight == call {
		b.inflight = nil
	}
	call.val, call.err = v, err
	close(call.done)
	b.mu.Unlock()
}

func (b *Bounded[T]) Set(val T) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.val, b.hasValue, b.fetchedAt = val, true, time.Now()
	b.mu.Unlock()
}

func (b *Bounded[T]) Invalidate() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.fetchedAt = time.Time{}
	b.mu.Unlock()
}
