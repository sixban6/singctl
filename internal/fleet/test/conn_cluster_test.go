// 文件职责：覆盖 Fleet 连接管理远端 Base64 RPC 脚本构造、5 秒单飞缓存、有界广播与旧子节点缺失 conn-ctl 降级测试。
package fleet_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

func TestBuildRemoteConnCtlScript_AllowlistAndBase64(t *testing.T) {
	t.Parallel()

	if _, err := fleet.BuildRemoteConnCtlScript("evil;id", nil); err == nil {
		t.Fatal("expected invalid subcommand error")
	}
	script, err := fleet.BuildRemoteConnCtlScript("ban", map[string]string{"target": "203.0.113.99", "ttl": "7d"})
	testkit.AssertNoErr(t, err)
	if !strings.Contains(script, "singctl --config /etc/singctl/singctl.yaml sr conn-ctl ban") || !strings.Contains(script, "base64 -d") {
		t.Fatalf("unexpected conn-ctl script:\n%s", script)
	}
}

func TestConnClusterCoordinator_SingleFlightCacheAndOldNodeFallback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	s := fleet.NewStore(filepath.Join(t.TempDir(), "fleet.yaml"))
	_, _ = s.Upsert(fleet.UpsertInput{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"})
	_, _ = s.Upsert(fleet.UpsertInput{ID: "old1", Name: "Old-1", Host: "198.51.100.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw2"})

	var usCalls atomic.Int32
	mgr := &fleet.Manager{
		Store: s,
		Runner: func(_ context.Context, node fleet.Node, _ string) (string, int, error) {
			if node.ID == "old1" {
				return "", 20, errors.New(`Error: unknown command "conn-ctl" for "singctl sr"`)
			}
			usCalls.Add(1)
			raw, _ := json.Marshal(deploy.NodeConnectionsSnapshot{
				Capabilities: deploy.ConnectionCapabilities{ClashAPI: true, SSKill: true, NFTables: true, RemoteRPC: true},
				KPI:          deploy.ConnectionKPI{ProxyActive: 5, HostExternal: 3},
			})
			return string(raw), 25, nil
		},
	}

	coord := fleet.NewConnClusterCoordinator(mgr)

	// Concurrent snapshot calls hit single-flight / 5s TTL cache (only 1 SSH call).
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			_, _ = coord.GetNodeSnapshot(ctx, "us1", false)
		})
	}
	wg.Wait()
	if got := usCalls.Load(); got != 1 {
		t.Fatalf("expected single-flight cache to execute 1 SSH call, got %d", got)
	}

	// Old node gracefully degrades with RemoteRPC=false instead of crashing.
	oldSnap, err := coord.GetNodeSnapshot(ctx, "old1", true)
	if err == nil && oldSnap.Capabilities.RemoteRPC {
		t.Fatalf("expected degraded RemoteRPC=false on old node, got %+v", oldSnap)
	}
}

func TestConnClusterCoordinator_10sTTL15sNegCacheAndCtxCancel(t *testing.T) {
	t.Parallel()

	s := fleet.NewStore(filepath.Join(t.TempDir(), "fleet.yaml"))
	_, err := s.Upsert(fleet.UpsertInput{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"})
	testkit.AssertNoErr(t, err)

	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	var shouldFail atomic.Bool
	blockFlight := make(chan struct{})
	flightStarted := make(chan struct{}, 2)

	mgr := &fleet.Manager{
		Store: s,
		Runner: func(ctx context.Context, _ fleet.Node, _ string) (string, int, error) {
			calls.Add(1)
			select {
			case flightStarted <- struct{}{}:
			default:
			}
			select {
			case <-blockFlight:
			case <-ctx.Done():
				return "", 0, ctx.Err()
			}
			if shouldFail.Load() {
				return "", 10, errors.New("remote ssh down")
			}
			raw, _ := json.Marshal(deploy.NodeConnectionsSnapshot{
				Capabilities: deploy.ConnectionCapabilities{RemoteRPC: true},
				KPI:          deploy.ConnectionKPI{HostExternal: 7},
			})
			return string(raw), 15, nil
		},
	}
	coord := fleet.NewConnClusterCoordinator(mgr)
	coord.Now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	// 1. Waiter blocked on in-flight request MUST return ctx.Err() promptly on cancel.
	close(blockFlight)
	blockFlight = make(chan struct{})
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		_, _ = coord.GetNodeSnapshot(t.Context(), "us1", false)
	}()
	select {
	case <-flightStarted:
	case <-time.After(time.Second):
		t.Fatal("leader flight did not start")
	}

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelWait()
	startWait := time.Now()
	_, waitErr := coord.GetNodeSnapshot(waitCtx, "us1", false)
	if !errors.Is(waitErr, context.DeadlineExceeded) {
		t.Fatalf("expected waiter to exit with context.DeadlineExceeded, got %v", waitErr)
	}
	if time.Since(startWait) > 250*time.Millisecond {
		t.Fatalf("waiter blocked too long on <-fl.done: %v", time.Since(startWait))
	}
	close(blockFlight)
	<-leaderDone
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 leader SSH call, got %d", got)
	}

	// 2. 10s positive TTL: hit at +9s, miss at +10.1s.
	nowMu.Lock()
	curNow = curNow.Add(9 * time.Second)
	nowMu.Unlock()
	_, err = coord.GetNodeSnapshot(t.Context(), "us1", false)
	testkit.AssertNoErr(t, err)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 10s TTL cache hit at +9s, got %d calls", got)
	}

	shouldFail.Store(true)
	nowMu.Lock()
	curNow = curNow.Add(2 * time.Second) // +11s
	nowMu.Unlock()
	_, err = coord.GetNodeSnapshot(t.Context(), "us1", false)
	if err == nil {
		t.Fatal("expected failure after 10s TTL expiry")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2nd call after 10s TTL expiry, got %d", got)
	}

	// 3. 15s negative cache: hit at +14s, retry at +16s.
	nowMu.Lock()
	curNow = curNow.Add(14 * time.Second)
	nowMu.Unlock()
	_, err = coord.GetNodeSnapshot(t.Context(), "us1", false)
	if err == nil {
		t.Fatal("expected cached negative error at +14s")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 15s negative cache hit (calls=2), got %d", got)
	}

	shouldFail.Store(false)
	nowMu.Lock()
	curNow = curNow.Add(2 * time.Second) // +16s
	nowMu.Unlock()
	snap, err := coord.GetNodeSnapshot(t.Context(), "us1", false)
	testkit.AssertNoErr(t, err)
	if snap.KPI.HostExternal != 7 || calls.Load() != 3 {
		t.Fatalf("expected recovery after 15s neg cache (calls=3), got snap=%+v calls=%d", snap, calls.Load())
	}

	// 4. context.Canceled from leader MUST NOT poison 15s negative cache.
	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	_, _ = coord.GetNodeSnapshot(canceledCtx, "us1", true)
	nowMu.Lock()
	curNow = curNow.Add(11 * time.Second)
	nowMu.Unlock()
	if _, err := coord.GetNodeSnapshot(t.Context(), "us1", false); err != nil {
		t.Fatalf("expected context.Canceled not to poison negative cache, got %v", err)
	}
}
