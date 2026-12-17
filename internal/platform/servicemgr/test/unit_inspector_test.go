// 文件职责：覆盖 servicemgr.UnitInspector 接口（ShowProperties / ResetFailed）与 MockManager 实现测试。
package servicemgr_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"singctl/internal/platform/servicemgr"
)

func TestUnitInspector_SystemdAndMock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	runner := newFakeRunner()
	runner.outText["systemctl show singctl-firewall.service --property=ActiveState,SubState,Result,UnitFileState"] =
		"ActiveState=failed\nSubState=failed\nResult=exit-code\nUnitFileState=enabled\n"
	runner.failOn["systemctl reset-failed broken.service"] = errors.New("reset denied")

	sysMgr := servicemgr.NewSystemdWithDir(runner, t.TempDir())
	var inspector servicemgr.UnitInspector = sysMgr

	props, err := inspector.ShowProperties(ctx, time.Second, "singctl-firewall.service", "ActiveState", "SubState", "Result", "UnitFileState")
	if err != nil || props["ActiveState"] != "failed" || props["UnitFileState"] != "enabled" {
		t.Fatalf("ShowProperties mismatch: props=%+v err=%v", props, err)
	}
	if err := inspector.ResetFailed(ctx, "singctl-firewall.service"); err != nil {
		t.Fatalf("ResetFailed unexpected err: %v", err)
	}
	if err := inspector.ResetFailed(ctx, "broken.service"); err == nil {
		t.Fatal("expected ResetFailed error on failing runner")
	}
	if err := inspector.ResetFailed(ctx, "evil;unit"); err == nil {
		t.Fatal("expected ResetFailed error on invalid unit name")
	}

	mock := servicemgr.NewMock()
	var mockInspector servicemgr.UnitInspector = mock
	mock.SetProperties("singctl-firewall.service", map[string]string{
		"ActiveState":   "failed",
		"UnitFileState": "enabled",
	})
	mProps, err := mockInspector.ShowProperties(ctx, time.Second, "singctl-firewall.service", "ActiveState", "UnitFileState")
	if err != nil || mProps["ActiveState"] != "failed" || mProps["UnitFileState"] != "enabled" {
		t.Fatalf("MockManager ShowProperties mismatch: %+v err=%v", mProps, err)
	}
	if _, err := mockInspector.ShowProperties(ctx, time.Second, "bad;unit", "ActiveState"); err == nil {
		t.Fatal("MockManager should reject invalid unit name")
	}
	if err := mockInspector.ResetFailed(ctx, "singctl-firewall.service"); err != nil {
		t.Fatalf("MockManager ResetFailed failed: %v", err)
	}
	if !slices.Contains(mock.Calls(), "reset-failed singctl-firewall.service") {
		t.Fatalf("MockManager Calls() missing reset-failed: %v", mock.Calls())
	}
}
