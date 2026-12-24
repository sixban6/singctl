// 文件职责：覆盖 WarpCluster FetchRemoteConnections 10s 缓存、15s 失败负缓存、有界防 OOM 驱逐与 ctx 取消响应测试。
package fleet_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

func TestWarpCluster_FetchRemoteConnectionsCacheNegCacheAndBound(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	s := fleet.NewStore(filepath.Join(t.TempDir(), "fleet.yaml"))
	node, err := s.Upsert(fleet.UpsertInput{ID: "sg1", Name: "SG-1", Host: "192.0.2.21", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"})
	testkit.AssertNoErr(t, err)

	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	var shouldFail atomic.Bool
	mgr := &fleet.Manager{
		Store: s,
		Runner: func(_ context.Context, _ fleet.Node, _ string) (string, int, error) {
			calls.Add(1)
			if shouldFail.Load() {
				return "", 10, errors.New("ssh dial timeout")
			}
			return `{"enabled":true,"destinations":[],"total":1}`, 15, nil
		},
	}
	coord := fleet.NewWarpClusterCoordinator(mgr)
	coord.Now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	// 1. Concurrent empty-query calls coalesce and cache for 10s per (nodeID, outbound).
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			res := coord.FetchRemoteConnections(ctx, node, "", "all")
			if enabled, _ := res["enabled"].(bool); !enabled {
				t.Errorf("expected enabled=true, got %+v", res)
			}
		})
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced SSH call, got %d", got)
	}

	nowMu.Lock()
	curNow = curNow.Add(9 * time.Second)
	nowMu.Unlock()
	_ = coord.FetchRemoteConnections(ctx, node, "", "all")
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 10s cache hit at t+9s, got %d calls", got)
	}

	// Different outbound misses cache.
	_ = coord.FetchRemoteConnections(ctx, node, "", "WARP")
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected separate cache key for outbound=WARP, got %d calls", got)
	}

	// Non-empty query bypasses cache.
	_ = coord.FetchRemoteConnections(ctx, node, "example.com", "all")
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected non-empty query to bypass cache, got %d calls", got)
	}

	// 2. After 10s, failure enters 15s negative cache.
	shouldFail.Store(true)
	nowMu.Lock()
	curNow = curNow.Add(2 * time.Second) // t+11s
	nowMu.Unlock()
	resFail := coord.FetchRemoteConnections(ctx, node, "", "all")
	if enabled, _ := resFail["enabled"].(bool); enabled {
		t.Fatalf("expected enabled=false on failure, got %+v", resFail)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("expected 4 calls after TTL expiry, got %d", got)
	}

	nowMu.Lock()
	curNow = curNow.Add(14 * time.Second) // 14s into negative cache
	nowMu.Unlock()
	_ = coord.FetchRemoteConnections(ctx, node, "", "all")
	if got := calls.Load(); got != 4 {
		t.Fatalf("expected 15s negative cache hit at +14s, got %d calls", got)
	}

	// Past 15s negative cache, retry succeeds.
	shouldFail.Store(false)
	nowMu.Lock()
	curNow = curNow.Add(2 * time.Second) // 16s into negative cache
	nowMu.Unlock()
	resOK := coord.FetchRemoteConnections(ctx, node, "", "all")
	if enabled, _ := resOK["enabled"].(bool); !enabled {
		t.Fatalf("expected recovery after 15s negative cache, got %+v", resOK)
	}
	if got := calls.Load(); got != 5 {
		t.Fatalf("expected 5 calls after negative cache expiry, got %d", got)
	}

	// 3. Bounded cache size eviction prevents unbounded memory growth.
	for i := range 320 {
		n := node
		n.ID = fmt.Sprintf("node-%d", i)
		_ = coord.FetchRemoteConnections(ctx, n, "", "all")
	}
	if sz := coord.ConnectionsCacheLen(); sz > 256 {
		t.Fatalf("expected bounded connections cache <= 256, got %d", sz)
	}
}
