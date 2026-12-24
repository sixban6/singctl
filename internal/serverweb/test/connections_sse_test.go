// 文件职责：覆盖连接全景 SSE 按节点解耦、无全局锁阻塞、远端单飞广播、差异化推送周期与 CIDR 动态 TTL 校验单测。
package serverweb_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singctl/internal/deploy"
	"singctl/internal/fleet"
	"singctl/internal/serverweb"
	"singctl/internal/telemetry"
	"singctl/internal/testkit"
)

type syncSSERecorder struct {
	mu  sync.Mutex
	rec *httptest.ResponseRecorder
}

func newSyncSSERecorder() *syncSSERecorder {
	return &syncSSERecorder{rec: httptest.NewRecorder()}
}

func (s *syncSSERecorder) Header() http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Header()
}

func (s *syncSSERecorder) WriteHeader(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec.WriteHeader(code)
}

func (s *syncSSERecorder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Write(p)
}

func (s *syncSSERecorder) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec.Flush()
}

func (s *syncSSERecorder) bodyString() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Body.String()
}

func TestConnectionsSSE_NoGlobalLockAndRemoteSingleFlight(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	if _, err := srv.FleetManager().Store.Upsert(fleet.UpsertInput{
		ID: "sg1", Name: "Singapore-1", Host: "192.0.2.21", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1", Enabled: new(true),
	}); err != nil {
		t.Fatal(err)
	}

	releaseRemote := make(chan struct{})
	remoteStarted := make(chan struct{}, 4)
	var remoteCalls atomic.Int32
	srv.FleetManager().Runner = func(ctx context.Context, node fleet.Node, script string) (string, int, error) {
		if node.ID == "sg1" && strings.Contains(script, "conn-ctl snapshot") {
			remoteCalls.Add(1)
			select {
			case remoteStarted <- struct{}{}:
			default:
			}
			select {
			case <-releaseRemote:
			case <-ctx.Done():
				return "", 0, ctx.Err()
			}
			b, _ := json.Marshal(deploy.NodeConnectionsSnapshot{
				Capabilities: deploy.ConnectionCapabilities{RemoteRPC: true},
				KPI:          deploy.ConnectionKPI{HostExternal: 9},
				FetchedAt:    time.Now().Format(time.RFC3339),
			})
			return string(b), 12, nil
		}
		return "", 0, nil
	}
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			ProxyFetcher: func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error) {
				return telemetry.ProxyConnectionsSnapshot{Enabled: true, Reachable: true}, nil
			},
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	startSSE := func(node string, timeout time.Duration) (context.CancelFunc, *syncSSERecorder, <-chan struct{}) {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		req := httptest.NewRequest(http.MethodGet, "/api/server/connections/stream?node="+node, nil).WithContext(ctx)
		req.RemoteAddr = "127.0.0.1:41000"
		req.Header.Set("Authorization", "Bearer "+srv.CLIToken())
		rec := newSyncSSERecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.Mux.ServeHTTP(rec, req)
		}()
		return cancel, rec, done
	}

	// Start 2 remote SSE clients blocked in SSH I/O.
	cancelR1, recR1, doneR1 := startSSE("sg1", 3*time.Second)
	cancelR2, recR2, doneR2 := startSSE("sg1", 3*time.Second)
	defer cancelR1()
	defer cancelR2()

	select {
	case <-remoteStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for remote SSE fetch to start")
	}

	// While sg1 is blocked, local SSE MUST deliver its first frame quickly without waiting on global sseMu.
	startLocal := time.Now()
	cancelL, recL, doneL := startSSE("local", 400*time.Millisecond)
	defer cancelL()
	for time.Since(startLocal) < 250*time.Millisecond {
		if strings.Contains(recL.bodyString(), "data: ") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(recL.bodyString(), "data: ") {
		t.Fatalf("local SSE was blocked by slow remote SSE (elapsed=%v, body=%q)", time.Since(startLocal), recL.bodyString())
	}

	close(releaseRemote)
	time.Sleep(120 * time.Millisecond)
	cancelR1()
	cancelR2()
	cancelL()
	<-doneR1
	<-doneR2
	<-doneL

	if !strings.Contains(recR1.bodyString(), "data: ") || !strings.Contains(recR2.bodyString(), "data: ") {
		t.Fatalf("expected both remote SSE clients to receive frames, r1=%q r2=%q", recR1.bodyString(), recR2.bodyString())
	}
	if got := remoteCalls.Load(); got != 1 {
		t.Fatalf("expected 1 single-flight remote SSH fetch across 2 SSE subscribers, got %d", got)
	}
}

func TestConnectionsSSE_DecoupledLocalVsRemoteInterval(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	if _, err := srv.FleetManager().Store.Upsert(fleet.UpsertInput{
		ID: "sg2", Name: "Singapore-2", Host: "192.0.2.22", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1", Enabled: new(true),
	}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var remoteCalls int
	srv.FleetManager().Runner = func(_ context.Context, _ fleet.Node, _ string) (string, int, error) {
		mu.Lock()
		remoteCalls++
		mu.Unlock()
		return `{"capabilities":{"remoteRpc":true},"kpi":{"hostExternal":1}}`, 5, nil
	}
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			ProxyFetcher: func(context.Context, telemetry.ProxyQuery) (telemetry.ProxyConnectionsSnapshot, error) {
				return telemetry.ProxyConnectionsSnapshot{Enabled: true, Reachable: true}, nil
			},
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})

	ctx, cancel := context.WithTimeout(t.Context(), 3100*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/api/server/connections/stream?node=sg2", nil).WithContext(ctx)
	req.RemoteAddr = "127.0.0.1:41002"
	req.Header.Set("Authorization", "Bearer "+srv.CLIToken())
	rec := httptest.NewRecorder()
	srv.Mux.ServeHTTP(rec, req)

	frames := strings.Count(rec.Body.String(), "data: ")
	if frames != 1 {
		t.Fatalf("expected remote SSE (10s interval) to emit exactly 1 frame in 3.1s, got %d", frames)
	}
	mu.Lock()
	defer mu.Unlock()
	if remoteCalls != 1 {
		t.Fatalf("expected 1 remote SSH call in 3.1s, got %d", remoteCalls)
	}
}

func TestConnectionsAPI_RejectsCIDRWithDynamicTTL(t *testing.T) {
	srv, tmpDir := setupConnTestServer(t)
	srv.SetDeps(serverweb.Deps{
		ConnDeps: &serverweb.ConnDeps{
			Fail2banSocketPath:       filepath.Join(tmpDir, "missing-f2b.sock"),
			DisableDefaultSystemSync: true,
		},
	})
	rec := testkit.DoServerReq(t, srv, http.MethodPost, "/api/server/connections/ban", map[string]any{
		"target": "203.0.113.0/24",
		"ttl":    "7d",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting CIDR with dynamic TTL 7d, got %d (%s)", rec.Code, rec.Body.String())
	}
}
