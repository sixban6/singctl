// 文件职责：覆盖舰队防火墙状态探测（SINGCTL_FW_* / v4+v6 MASTER_IP）、update 同步修复、金丝雀 fw-sync 与熔断中止测试。
package fleet_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

func TestFleetFirewallSync_CanaryPassAndCircuitBreakerAbort(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	storePath := filepath.Join(t.TempDir(), "fleet.yaml")
	s := fleet.NewStore(storePath)
	for _, n := range []fleet.UpsertInput{
		{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"},
		{ID: "sg1", Name: "SG-1", Host: "198.51.100.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw2"},
	} {
		if _, err := s.Upsert(n); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Canary pass -> proceeds to node #2 and persists FirewallStatus on nodes.
	var mu sync.Mutex
	var calls []string
	mgr := &fleet.Manager{
		Store: s,
		Runner: func(_ context.Context, node fleet.Node, script string) (string, int, error) {
			mu.Lock()
			calls = append(calls, node.ID+":"+strings.SplitN(strings.TrimSpace(script), "\n", 2)[0])
			mu.Unlock()
			switch {
			case strings.Contains(script, "fw status --json"):
				return `{"supported":true,"enabled":true,"kernelActive":true,"ruleFileExists":true,"unitFailed":false,"templateVersion":3,"expectedTemplateVersion":3,"templateDrifted":false,"sshRateLimitActive":true,"sshDailyLimitActive":true}`, 15, nil
			case strings.Contains(script, "SINGCTL_FW_STATUS"):
				return "SINGCTL_VER=v1.15.0\nSINGCTL_LOAD=0.1 0.1 0.1\nSINGCTL_MEM=20.0\nSINGCTL_CC=bbr\nSINGCTL_FW_STATUS=healthy\nSINGCTL_FW_VER=3\nSINGCTL_FW_DRIFT=false\n", 12, nil
			default:
				return "ok", 10, nil
			}
		},
	}

	rep, err := mgr.SyncFirewallFleet(ctx, nil)
	testkit.AssertNoErr(t, err)
	if rep.CircuitBreakerHit || len(rep.Results) != 2 || !rep.Results[0].Success || !rep.Results[1].Success {
		t.Fatalf("expected 2/2 fw-sync success without circuit breaker, got %+v", rep)
	}
	// Canary (us1) must finish before sg1 starts.
	if len(calls) == 0 || !strings.HasPrefix(calls[0], "us1:") {
		t.Fatalf("expected canary us1 first, got %v", calls)
	}

	// Verify SyncNode updates FirewallStatus / FirewallTemplateVersion / FirewallDrifted on Node.
	syncRes := mgr.SyncNode(ctx, "us1")
	if !syncRes.Success {
		t.Fatalf("SyncNode failed: %+v", syncRes)
	}
	gotNode, ok, _ := s.Get("us1")
	if !ok || gotNode.FirewallStatus != "healthy" || gotNode.FirewallTemplateVersion != 3 || gotNode.FirewallDrifted {
		t.Fatalf("Node firewall fields mismatch: %+v", gotNode)
	}

	// 2. Canary verification failure -> circuit breaker aborts before touching sg1!
	var failCalls []string
	failMgr := &fleet.Manager{
		Store: s,
		Runner: func(_ context.Context, node fleet.Node, script string) (string, int, error) {
			mu.Lock()
			failCalls = append(failCalls, node.ID)
			mu.Unlock()
			if strings.Contains(script, "fw status --json") {
				return "", 0, errors.New("ssh unreachable after firewall reload")
			}
			return "ok", 10, nil
		},
	}
	failRep, err := failMgr.SyncFirewallFleet(ctx, nil)
	testkit.AssertNoErr(t, err)
	if !failRep.CircuitBreakerHit || len(failRep.Results) != 1 || failRep.Results[0].Success {
		t.Fatalf("expected circuit breaker on canary failure, got %+v", failRep)
	}
	for _, c := range failCalls {
		if c == "sg1" {
			t.Fatalf("circuit breaker failed: sg1 should never be touched after canary fail (%v)", failCalls)
		}
	}
}

func TestFleetScripts_UpdateAndSSHStageHardening(t *testing.T) {
	t.Parallel()

	stage1, err := os.ReadFile(filepath.Join("..", "scripts", "ssh_stage1.sh"))
	testkit.AssertNoErr(t, err)
	s1 := string(stage1)
	for _, want := range []string{"whitelist_ip6", "ssh_rate_v4", "ssh_rate_v6", "restore_sshd_snapshot", "-T"} {
		if !strings.Contains(s1, want) {
			t.Fatalf("ssh_stage1.sh missing %q", want)
		}
	}

	fin, err := os.ReadFile(filepath.Join("..", "scripts", "ssh_finalize.sh"))
	testkit.AssertNoErr(t, err)
	if !strings.Contains(string(fin), "fw reconcile") || !strings.Contains(string(fin), "fw sync-f2b") {
		t.Fatalf("ssh_finalize.sh missing fw reconcile / sync-f2b:\n%s", string(fin))
	}

	boot, err := os.ReadFile(filepath.Join("..", "scripts", "bootstrap_install.sh"))
	testkit.AssertNoErr(t, err)
	if !strings.Contains(string(boot), "fw enable") {
		t.Fatalf("bootstrap_install.sh missing fw enable")
	}
}
