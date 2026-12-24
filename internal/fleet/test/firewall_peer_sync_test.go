// 文件职责：验证舰队对端白名单 PeerIPs 严格校验去重、fw-sync/update 透传 --peer-ip 及 RunFresh 独立保险丝校验。
package fleet_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/firewall"
	"singctl/internal/fleet"
	"singctl/internal/testkit"
)

func TestManagerPeerIPs_ValidationAndFiltering(t *testing.T) {
	t.Parallel()

	storePath := filepath.Join(t.TempDir(), "fleet.yaml")
	s := fleet.NewStore(storePath)
	disabled := false
	for _, in := range []fleet.UpsertInput{
		{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "sg1", Name: "SG-1", Host: "198.51.100.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "jp1", Name: "JP-1", Host: "2001:db8::10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "dup", Name: "DUP", Host: "::ffff:192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "off", Name: "OFF", Host: "203.0.113.20", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw", Enabled: &disabled},
		{ID: "dom", Name: "DOM", Host: "node.example.com", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "lo", Name: "LO", Host: "127.0.0.1", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "zero", Name: "ZERO", Host: "0.0.0.0", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "mc", Name: "MC", Host: "224.0.0.1", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
		{ID: "zone", Name: "ZONE", Host: "fe80::1%eth0", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw"},
	} {
		_, err := s.Upsert(in)
		testkit.AssertNoErr(t, err)
	}
	// Inject malformed host directly into YAML store to verify defense-in-depth validation.
	badNode := fleet.Node{ID: "bad1", Name: "BAD", Host: "192.0.2.99;id", Port: 22, User: "root", AuthType: fleet.AuthPassword, Password: "pw", Enabled: true}
	_, _ = s.Upsert(fleet.UpsertInput{ID: "bad1", Name: "BAD", Host: "192.0.2.99", Port: 22, User: "root", AuthType: fleet.AuthPassword, Password: "pw"})
	_, _ = s.UpdateRuntimeState("bad1", func(n *fleet.Node) { n.Host = badNode.Host })

	mgr := fleet.NewManager(s, nil)
	gotAll := mgr.PeerIPs("")
	wantAll := []string{"192.0.2.10", "198.51.100.10", "2001:db8::10"}
	if !slices.Equal(gotAll, wantAll) {
		t.Fatalf("PeerIPs(\"\") = %v, want %v", gotAll, wantAll)
	}
	gotExcl := mgr.PeerIPs("us1")
	wantExcl := []string{"192.0.2.10", "198.51.100.10", "2001:db8::10"}
	// dup shares IP 192.0.2.10 with us1, so excluding only us1 keeps dup's IP; excluding sg1 drops 198.51.100.10.
	if !slices.Equal(gotExcl, wantExcl) {
		t.Fatalf("PeerIPs(\"us1\") = %v, want %v", gotExcl, wantExcl)
	}
	gotExclSG := mgr.PeerIPs("sg1")
	wantExclSG := []string{"192.0.2.10", "2001:db8::10"}
	if !slices.Equal(gotExclSG, wantExclSG) {
		t.Fatalf("PeerIPs(\"sg1\") = %v, want %v", gotExclSG, wantExclSG)
	}

	var nilMgr *fleet.Manager
	if len(nilMgr.PeerIPs("")) != 0 {
		t.Fatalf("expected nil Manager PeerIPs to be empty")
	}
}

func TestSyncFirewallFleet_And_Update_PropagatePeerIPsAndUseRunFresh(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	storePath := filepath.Join(t.TempDir(), "fleet.yaml")
	s := fleet.NewStore(storePath)
	disabled := false
	for _, in := range []fleet.UpsertInput{
		{ID: "us1", Name: "US-1", Host: "192.0.2.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw1"},
		{ID: "sg1", Name: "SG-1", Host: "198.51.100.10", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw2"},
		{ID: "off", Name: "OFF", Host: "203.0.113.30", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw3", Enabled: &disabled},
	} {
		_, err := s.Upsert(in)
		testkit.AssertNoErr(t, err)
	}
	// Mutate an extra node with shell metacharacters directly to verify script builder rejects it.
	_, err := s.Upsert(fleet.UpsertInput{ID: "inj", Name: "INJ", Host: "203.0.113.99", Port: 2222, User: "root", AuthType: fleet.AuthPassword, Password: "pw4"})
	testkit.AssertNoErr(t, err)
	_, err = s.UpdateRuntimeState("inj", func(n *fleet.Node) { n.Host = "203.0.113.99 $(id)" })
	testkit.AssertNoErr(t, err)

	var (
		mu          sync.Mutex
		runnerLog   = make(map[string][]string)
		freshStatus []string
	)
	mgr := &fleet.Manager{
		Store: s,
		Runner: func(_ context.Context, node fleet.Node, script string) (string, int, error) {
			mu.Lock()
			runnerLog[node.ID] = append(runnerLog[node.ID], script)
			mu.Unlock()
			if strings.TrimSpace(script) == "singctl fw status --json" {
				t.Errorf("fw status --json must run via FreshRunner, not Runner (node=%s)", node.ID)
			}
			if strings.Contains(script, "SINGCTL_FW_OK_MARK=") {
				return "SINGCTL_FW_OK_MARK=/tmp/singctl-fw-ok.1\nSINGCTL_FW_BAK=/tmp/singctl-fw-bak.1\n", 10, nil
			}
			return "SINGCTL_VER=v1.15.0\nSINGCTL_FW_STATUS=healthy\nSINGCTL_FW_VER=3\nSINGCTL_FW_DRIFT=false\n", 10, nil
		},
		FreshRunner: func(_ context.Context, node fleet.Node, script string) (string, int, error) {
			mu.Lock()
			freshStatus = append(freshStatus, node.ID)
			mu.Unlock()
			if !strings.Contains(script, "fw status --json") {
				t.Errorf("unexpected FreshRunner script for %s: %s", node.ID, script)
			}
			return `{"supported":true,"enabled":true,"kernelActive":true,"ruleFileExists":true,"unitFailed":false,"templateVersion":3,"expectedTemplateVersion":3,"templateDrifted":false,"sshRateLimitActive":true,"sshDailyLimitActive":true}`, 12, nil
		},
	}

	rep, err := mgr.SyncFirewallFleet(ctx, []string{"us1", "sg1"})
	testkit.AssertNoErr(t, err)
	if rep.CircuitBreakerHit || len(rep.Results) != 2 || !rep.Results[0].Success || !rep.Results[1].Success {
		t.Fatalf("expected 2/2 fw-sync success, got %+v", rep)
	}
	if len(freshStatus) != 2 {
		t.Fatalf("expected FreshRunner called for both nodes, got %v", freshStatus)
	}

	for id, wantPeer := range map[string]string{"us1": "--peer-ip 198.51.100.10", "sg1": "--peer-ip 192.0.2.10"} {
		scripts := runnerLog[id]
		if len(scripts) == 0 {
			t.Fatalf("no scripts captured for %s", id)
		}
		syncScript := scripts[0]
		if !strings.Contains(syncScript, "fw reconcile --persist-caller-ip") || !strings.Contains(syncScript, wantPeer) {
			t.Fatalf("node %s fw reconcile missing %q:\n%s", id, wantPeer, syncScript)
		}
		if !strings.Contains(syncScript, "fw sync-f2b "+wantPeer) {
			t.Fatalf("node %s fw sync-f2b missing %q:\n%s", id, wantPeer, syncScript)
		}
		for _, forbidden := range []string{"203.0.113.30", "203.0.113.99", "$(id)"} {
			if strings.Contains(syncScript, forbidden) {
				t.Fatalf("node %s sync script leaked forbidden %q:\n%s", id, forbidden, syncScript)
			}
		}
	}

	nodeAfter, ok, err := s.Get("us1")
	testkit.AssertNoErr(t, err)
	if !ok || nodeAfter.FirewallTemplateVersion != firewall.CurrentTemplateVersion {
		t.Fatalf("expected template version %d on us1, got %+v", firewall.CurrentTemplateVersion, nodeAfter)
	}

	// Verify RunAcross("update") also propagates --peer-ip.
	updateRes, err := mgr.RunAcross(ctx, "update", []string{"us1"})
	testkit.AssertNoErr(t, err)
	if len(updateRes) != 1 || !updateRes[0].Success {
		t.Fatalf("update failed: %+v", updateRes)
	}
	foundUpdateWithPeer := false
	for _, sc := range runnerLog["us1"] {
		if strings.Contains(sc, "singctl update self") &&
			strings.Contains(sc, "fw reconcile --if-managed --persist-caller-ip --peer-ip 198.51.100.10") &&
			strings.Contains(sc, "fw sync-f2b --peer-ip 198.51.100.10") &&
			!strings.Contains(sc, "$(id)") {
			foundUpdateWithPeer = true
		}
	}
	if !foundUpdateWithPeer {
		t.Fatalf("update script for us1 missing validated --peer-ip flags: %v", runnerLog["us1"])
	}
}
