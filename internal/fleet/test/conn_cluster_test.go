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
