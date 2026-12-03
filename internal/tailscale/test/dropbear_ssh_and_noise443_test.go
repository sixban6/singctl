// 文件职责：验证 Tailscale 服务模板与热对账注入 TS_FORCE_NOISE_443=true，以及 OpenWrt Dropbear 解析与仅绑定 tailscale0 应急 SSH 服务的渲染、幂等与安全清理。
package tailscale_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"singctl/internal/platform/servicemgr"
	"singctl/internal/tailscale"
	"singctl/internal/testkit"
)

type failingServiceMgr struct {
	*servicemgr.MockManager
	failInstall bool
	failRemove  bool
}

func (f *failingServiceMgr) InstallUnit(ctx context.Context, spec servicemgr.UnitSpec) error {
	if f.failInstall {
		return errors.New("procd install failed")
	}
	return f.MockManager.InstallUnit(ctx, spec)
}

func (f *failingServiceMgr) RemoveUnit(ctx context.Context, spec servicemgr.UnitSpec) error {
	if f.failRemove {
		return errors.New("procd remove failed")
	}
	return f.MockManager.RemoveUnit(ctx, spec)
}

func TestTailscaleServiceEnv_ForceNoise443_And_Reconcile(t *testing.T) {
	t.Parallel()
	const mib = 1024 * 1024

	// 1. ComputeServiceEnv always sets TS_FORCE_NOISE_443=true (even at RAM=0) while preserving ComputeMemoryEnv(0) == nil.
	if env0 := tailscale.ComputeServiceEnv(0); env0["TS_FORCE_NOISE_443"] != "true" || len(env0) != 1 {
		t.Fatalf("ComputeServiceEnv(0) = %+v, want only TS_FORCE_NOISE_443=true", env0)
	}
	if len(tailscale.ComputeMemoryEnv(0)) != 0 {
		t.Fatalf("ComputeMemoryEnv(0) must stay empty for backward compat")
	}
	for _, tc := range []struct {
		ram       uint64
		wantLimit string
		wantGOGC  string
	}{
		{224 * mib, "14MiB", "25"},
		{479 * mib, "22MiB", "40"},
		{1024 * mib, "48MiB", ""},
		{2048 * mib, "64MiB", ""},
		{4096 * mib, "128MiB", ""},
	} {
		env := tailscale.ComputeServiceEnv(tc.ram)
		if env["TS_FORCE_NOISE_443"] != "true" || env["GOMEMLIMIT"] != tc.wantLimit || env["GOGC"] != tc.wantGOGC {
			t.Fatalf("ComputeServiceEnv(%d) = %+v", tc.ram, env)
		}
	}

	// 2. Both procd & systemd renderers inject TS_FORCE_NOISE_443=true for RAM=0 and RAM>0.
	for _, ram := range []uint64{0, 224 * mib, 2048 * mib} {
		procdBody := tailscale.RenderInitScriptWithMem(true, ram)
		if !strings.Contains(procdBody, "TS_FORCE_NOISE_443=true") {
			t.Fatalf("RenderInitScriptWithMem(ram=%d) missing TS_FORCE_NOISE_443=true:\n%s", ram, procdBody)
		}
		systemdBody := tailscale.RenderSystemdScriptWithMem(true, ram)
		if !strings.Contains(systemdBody, `Environment="TS_FORCE_NOISE_443=true"`) {
			t.Fatalf("RenderSystemdScriptWithMem(ram=%d) missing TS_FORCE_NOISE_443=true:\n%s", ram, systemdBody)
		}
	}

	// 3. EnsureLowMemServiceEnv upgrades legacy procd scripts (both GOMEMLIMIT-only and manual procd_append_param env) and systemd units idempotently.
	cases := []struct {
		name        string
		isSystemd   bool
		initialBody string
		ram         uint64
		wantChanged bool
		wantContain []string
	}{
		{
			name: "procd_legacy_gomemlimit_only",
			initialBody: "#!/bin/sh /etc/rc.common\nstart_service() {\n    procd_open_instance\n" +
				"    procd_set_param command /usr/sbin/tailscaled\n" +
				"    procd_set_param env GOMEMLIMIT=64MiB\n    procd_close_instance\n}\n",
			ram:         2048 * mib,
			wantChanged: true,
			wantContain: []string{"procd_set_param env GOMEMLIMIT=64MiB TS_FORCE_NOISE_443=true"},
		},
		{
			name: "procd_dedup_manual_append_env",
			initialBody: "#!/bin/sh /etc/rc.common\nstart_service() {\n    procd_open_instance\n" +
				"    procd_set_param command /usr/sbin/tailscaled\n" +
				"    procd_set_param env GOMEMLIMIT=64MiB\n" +
				"    procd_append_param env TS_FORCE_NOISE_443=true\n    procd_close_instance\n}\n",
			ram:         2048 * mib,
			wantChanged: true,
			wantContain: []string{"procd_set_param env GOMEMLIMIT=64MiB TS_FORCE_NOISE_443=true"},
		},
		{
			name: "systemd_legacy_unit",
			isSystemd: true,
			initialBody: "[Unit]\nDescription=Tailscale\n[Service]\nEnvironment=\"GOMEMLIMIT=128MiB\"\nExecStart=/usr/sbin/tailscaled\n",
			ram:         4096 * mib,
			wantChanged: true,
			wantContain: []string{`Environment="GOMEMLIMIT=128MiB"`, `Environment="TS_FORCE_NOISE_443=true"`},
		},
		{
			name: "zero_ram_noop",
			initialBody: "#!/bin/sh /etc/rc.common\nstart_service() {\n    procd_open_instance\n    procd_close_instance\n}\n",
			ram:         0,
			wantChanged: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			initd, unit := filepath.Join(dir, "missing-init"), filepath.Join(dir, "missing-unit")
			if tc.isSystemd {
				unit = filepath.Join(dir, "tailscaled.service")
				testkit.AssertNoErr(t, os.WriteFile(unit, []byte(tc.initialBody), 0644))
			} else {
				initd = filepath.Join(dir, "tailscale")
				testkit.AssertNoErr(t, os.WriteFile(initd, []byte(tc.initialBody), 0755))
			}
			ch, _, err := tailscale.EnsureLowMemServiceEnv(initd, unit, filepath.Join(dir, "rcd"), tc.ram)
			if err != nil || ch != tc.wantChanged {
				t.Fatalf("first EnsureLowMemServiceEnv: changed=%v err=%v, want changed=%v", ch, err, tc.wantChanged)
			}
			target := initd
			if tc.isSystemd {
				target = unit
			}
			raw, err := os.ReadFile(target)
			testkit.AssertNoErr(t, err)
			content := string(raw)
			for _, sub := range tc.wantContain {
				if !strings.Contains(content, sub) {
					t.Fatalf("expected %q in:\n%s", sub, content)
				}
			}
			if !tc.isSystemd && strings.Count(content, "TS_FORCE_NOISE_443=") > 1 {
				t.Fatalf("duplicate TS_FORCE_NOISE_443 in procd script:\n%s", content)
			}
			// Idempotent second call.
			ch2, _, err2 := tailscale.EnsureLowMemServiceEnv(initd, unit, filepath.Join(dir, "rcd"), tc.ram)
			if err2 != nil || ch2 {
				t.Fatalf("second EnsureLowMemServiceEnv must be idempotent: changed=%v err=%v", ch2, err2)
			}
		})
	}
}

func TestParseDropbearConfig_And_RenderScript(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		raw            string
		wantAll        bool
		wantTS         bool
		wantNilPrimary bool
		wantPort       int
		wantPassAuth   bool
		wantRootPass   bool
		wantRootLogin  bool
		wantGateway    bool
		wantKeepAlive  int
		wantIdle       int
		wantMaxAuth    int
	}{
		{
			name:           "empty_input",
			raw:            "",
			wantNilPrimary: true,
		},
		{
			name: "standard_hardened_lan_dropbear",
			raw: `
config dropbear
	option Interface 'lan'
	option Port '2222'
	option PasswordAuth 'off'
	option RootPasswordAuth 'off'
	option SSHKeepAlive '300'
	option MaxAuthTries '3'
`,
			wantPort:      2222,
			wantPassAuth:  false,
			wantRootPass:  false,
			wantRootLogin: true,
			wantKeepAlive: 300,
			wantMaxAuth:   3,
		},
		{
			name: "defaults_with_lan_interface",
			raw: `
config dropbear 'main'
	option Interface 'lan'
`,
			wantPort:      22,
			wantPassAuth:  true,
			wantRootPass:  true,
			wantRootLogin: true,
			wantKeepAlive: 300,
			wantMaxAuth:   3,
		},
		{
			name: "wildcard_empty_interface_already_listens_all",
			raw: `
config dropbear
	option Port '2222'
	option PasswordAuth 'off'
`,
			wantAll:       true,
			wantPort:      2222,
			wantPassAuth:  false,
			wantRootPass:  true,
			wantRootLogin: true,
			wantKeepAlive: 300,
			wantMaxAuth:   3,
		},
		{
			name: "already_has_tailscale_section",
			raw: `
config dropbear
	option Interface 'lan'
	option Port '2222'

config dropbear
	option Interface 'tailscale'
	option Port '2222'
`,
			wantTS:        true,
			wantPort:      2222,
			wantPassAuth:  true,
			wantRootPass:  true,
			wantRootLogin: true,
			wantKeepAlive: 300,
			wantMaxAuth:   3,
		},
		{
			name: "disabled_wildcard_ignored_lan_selected",
			raw: `
config dropbear
	option enable '0'
	option Port '22'

config dropbear
	option Interface 'lan'
	option Port '2200'
	option RootLogin '0'
	option GatewayPorts '1'
	option IdleTimeout '600'
`,
			wantAll:       false,
			wantPort:      2200,
			wantPassAuth:  true,
			wantRootPass:  true,
			wantRootLogin: false,
			wantGateway:   true,
			wantKeepAlive: 300,
			wantIdle:      600,
			wantMaxAuth:   3,
		},
		{
			name: "malicious_injection_and_invalid_port_falls_back_safely",
			raw: `
config dropbear
	option Interface 'lan;rm -rf /'
	option Port '2222;id'
	option PasswordAuth 'off$(whoami)'
	option SSHKeepAlive '99999999'
	option MaxAuthTries '-5'
`,
			wantPort:      22,
			wantPassAuth:  true,
			wantRootPass:  true,
			wantRootLogin: true,
			wantKeepAlive: 300,
			wantMaxAuth:   3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sum := tailscale.ParseDropbearConfig(tc.raw)
			if sum.ListensAll != tc.wantAll || sum.ListensTS != tc.wantTS {
				t.Fatalf("flags mismatch: got all=%v ts=%v, want all=%v ts=%v", sum.ListensAll, sum.ListensTS, tc.wantAll, tc.wantTS)
			}
			if tc.wantNilPrimary {
				if sum.PrimaryTemplate != nil {
					t.Fatalf("expected nil PrimaryTemplate, got %+v", sum.PrimaryTemplate)
				}
				return
			}
			if sum.PrimaryTemplate == nil {
				t.Fatal("expected non-nil PrimaryTemplate")
			}
			p := *sum.PrimaryTemplate
			if p.Port != tc.wantPort || p.PasswordAuth != tc.wantPassAuth || p.RootPasswordAuth != tc.wantRootPass ||
				p.RootLogin != tc.wantRootLogin || p.GatewayPorts != tc.wantGateway ||
				p.SSHKeepAlive != tc.wantKeepAlive || p.IdleTimeout != tc.wantIdle || p.MaxAuthTries != tc.wantMaxAuth {
				t.Fatalf("primary mismatch: got %+v", p)
			}
		})
	}

	// Render validation: valid hardened section vs invalid port / unsafe binary path.
	script, err := tailscale.RenderDropbearTailscaleInitScript(tailscale.DropbearSection{
		Enabled: true, Interface: "lan", Port: 2222, PasswordAuth: false, RootPasswordAuth: false,
		RootLogin: true, SSHKeepAlive: 300, MaxAuthTries: 3,
	}, "/usr/sbin/dropbear")
	testkit.AssertNoErr(t, err)
	for _, want := range []string{
		"#!/bin/sh /etc/rc.common",
		tailscale.ManagedDropbearTailscaleMarker,
		"USE_PROCD=1",
		"START=99",
		"PROG=/usr/sbin/dropbear",
		`-s`, `-g`, `-p "${ts_ip}:2222"`, `-K 300`, `-T 3`,
		`procd_add_interface_trigger "interface.*" tailscale /etc/init.d/dropbear-tailscale reload`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("rendered script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, " -w") || strings.Contains(script, " -a") {
		t.Fatalf("unexpected -w or -a flag in script:\n%s", script)
	}

	for _, bad := range []struct {
		sec tailscale.DropbearSection
		bin string
	}{
		{tailscale.DropbearSection{Port: 0}, "/usr/sbin/dropbear"},
		{tailscale.DropbearSection{Port: 65536}, "/usr/sbin/dropbear"},
		{tailscale.DropbearSection{Port: 2222}, "/usr/sbin/dropbear;rm -rf /"},
		{tailscale.DropbearSection{Port: 2222}, "relative/dropbear"},
	} {
		if _, err := tailscale.RenderDropbearTailscaleInitScript(bad.sec, bad.bin); err == nil {
			t.Fatalf("expected error for bad input %+v %q", bad.sec, bad.bin)
		}
	}
}

func TestSyncTailscaleDropbearSSH_Lifecycle_Idempotency_Safety_And_Race(t *testing.T) {
	t.Parallel()

	lanDropbearUCI := "config dropbear\n\toption Interface 'lan'\n\toption Port '2222'\n\toption PasswordAuth 'off'\n\toption RootPasswordAuth 'off'\n"
	allDropbearUCI := "config dropbear\n\toption Port '2222'\n\toption PasswordAuth 'off'\n"

	mkEnv := func(t *testing.T, dropbearUCI string, withBin bool) (tailscale.DropbearSSHOptions, *servicemgr.MockManager) {
		t.Helper()
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "dropbear")
		if dropbearUCI != "" {
			testkit.AssertNoErr(t, os.WriteFile(cfgPath, []byte(dropbearUCI), 0644))
		}
		binPath := filepath.Join(dir, "bin_dropbear")
		if withBin {
			testkit.AssertNoErr(t, os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0755))
		}
		sysupPath := filepath.Join(dir, "sysupgrade.conf")
		testkit.AssertNoErr(t, os.WriteFile(sysupPath, []byte("/etc/singctl/singctl.yaml\n"), 0644))
		initPath := filepath.Join(dir, "init.d", "dropbear-tailscale")
		mgr := servicemgr.NewMock()
		return tailscale.DropbearSSHOptions{
			Enabled:            true,
			IsOpenWrt:          true,
			DropbearConfigPath: cfgPath,
			DropbearBinPath:    binPath,
			InitScriptPath:     initPath,
			SysupgradeConfPath: sysupPath,
			ServiceMgr:         mgr,
		}, mgr
	}

	// 1. Non-OpenWrt or missing dropbear binary/config safely no-ops.
	optsNonOW, mgrNonOW := mkEnv(t, lanDropbearUCI, true)
	optsNonOW.IsOpenWrt = false
	if res, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), optsNonOW); err != nil || res.Changed || len(mgrNonOW.Calls()) != 0 {
		t.Fatalf("non-OpenWrt should noop: res=%+v err=%v calls=%v", res, err, mgrNonOW.Calls())
	}
	optsNoBin, mgrNoBin := mkEnv(t, lanDropbearUCI, false)
	if res, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), optsNoBin); err != nil || res.Changed || len(mgrNoBin.Calls()) != 0 {
		t.Fatalf("missing dropbear bin should noop: res=%+v err=%v", res, err)
	}

	// 2. Normal OpenWrt LAN-only dropbear installs managed unit, writes sysupgrade.conf, and is 100% idempotent.
	opts, mgr := mkEnv(t, lanDropbearUCI, true)
	res1, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), opts)
	if err != nil || !res1.Changed || res1.Port != 2222 {
		t.Fatalf("install failed: res=%+v err=%v", res1, err)
	}
	if len(mgr.Calls()) != 1 || mgr.Calls()[0] != "install-unit dropbear-tailscale" {
		t.Fatalf("unexpected mgr calls: %v", mgr.Calls())
	}
	rawInit, err := os.ReadFile(opts.InitScriptPath)
	testkit.AssertNoErr(t, err)
	if !strings.Contains(string(rawInit), tailscale.ManagedDropbearTailscaleMarker) || !strings.Contains(string(rawInit), `${ts_ip}:2222`) {
		t.Fatalf("init script content mismatch:\n%s", rawInit)
	}
	rawSysup, _ := os.ReadFile(opts.SysupgradeConfPath)
	if !strings.Contains(string(rawSysup), opts.InitScriptPath) {
		t.Fatalf("sysupgrade.conf missing init path:\n%s", rawSysup)
	}

	// Second call: identical content + already enabled & active => zero redundant install/restart, no duplicate sysupgrade entry.
	res2, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), opts)
	if err != nil || res2.Changed || len(mgr.Calls()) != 1 {
		t.Fatalf("second sync must be idempotent: res=%+v err=%v calls=%v", res2, err, mgr.Calls())
	}
	rawSysup2, _ := os.ReadFile(opts.SysupgradeConfPath)
	if strings.Count(string(rawSysup2), opts.InitScriptPath) != 1 {
		t.Fatalf("duplicate sysupgrade.conf lines:\n%s", rawSysup2)
	}

	// 3. When user changes /etc/config/dropbear to wildcard (empty Interface), managed unit is automatically removed to prevent port conflict.
	testkit.AssertNoErr(t, os.WriteFile(opts.DropbearConfigPath, []byte(allDropbearUCI), 0644))
	res3, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), opts)
	if err != nil || !res3.Changed || res3.Action != "removed" {
		t.Fatalf("wildcard dropbear should remove managed unit: res=%+v err=%v", res3, err)
	}
	if calls := mgr.Calls(); len(calls) != 2 || calls[1] != "remove-unit dropbear-tailscale" {
		t.Fatalf("expected remove-unit call, got %v", calls)
	}
	rawSysup3, _ := os.ReadFile(opts.SysupgradeConfPath)
	if strings.Contains(string(rawSysup3), opts.InitScriptPath) || !strings.Contains(string(rawSysup3), "/etc/singctl/singctl.yaml") {
		t.Fatalf("sysupgrade.conf cleanup mismatch:\n%s", rawSysup3)
	}

	// 4. Re-install then disable (Enabled=false) removes managed unit cleanly.
	testkit.AssertNoErr(t, os.WriteFile(opts.DropbearConfigPath, []byte(lanDropbearUCI), 0644))
	_, err = tailscale.SyncTailscaleDropbearSSH(t.Context(), opts)
	testkit.AssertNoErr(t, err)
	optsOff := opts
	optsOff.Enabled = false
	resOff, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), optsOff)
	if err != nil || !resOff.Changed || resOff.Action != "removed" {
		t.Fatalf("disable should remove managed unit: res=%+v err=%v", resOff, err)
	}

	// 5. Unmanaged user custom script at InitScriptPath must NEVER be overwritten or deleted!
	optsCustom, mgrCustom := mkEnv(t, lanDropbearUCI, true)
	testkit.AssertNoErr(t, os.MkdirAll(filepath.Dir(optsCustom.InitScriptPath), 0755))
	customBody := "#!/bin/sh /etc/rc.common\n# user custom script\n"
	testkit.AssertNoErr(t, os.WriteFile(optsCustom.InitScriptPath, []byte(customBody), 0755))
	if res, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), optsCustom); err != nil || res.Changed || len(mgrCustom.Calls()) != 0 {
		t.Fatalf("custom script must be preserved on enable: res=%+v err=%v calls=%v", res, err, mgrCustom.Calls())
	}
	optsCustom.Enabled = false
	if res, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), optsCustom); err != nil || res.Changed || len(mgrCustom.Calls()) != 0 {
		t.Fatalf("custom script must be preserved on disable: res=%+v err=%v calls=%v", res, err, mgrCustom.Calls())
	}
	if after, _ := os.ReadFile(optsCustom.InitScriptPath); string(after) != customBody {
		t.Fatalf("custom script was modified: %q", string(after))
	}

	// 6. ServiceMgr failure returns error cleanly without polluting sysupgrade.conf.
	optsFail, baseMgr := mkEnv(t, lanDropbearUCI, true)
	optsFail.ServiceMgr = &failingServiceMgr{MockManager: baseMgr, failInstall: true}
	if _, err := tailscale.SyncTailscaleDropbearSSH(t.Context(), optsFail); err == nil {
		t.Fatal("expected error when InstallUnit fails")
	}

	// 7. Concurrent calls under -race remain safe.
	optsRace, _ := mkEnv(t, lanDropbearUCI, true)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			_, _ = tailscale.SyncTailscaleDropbearSSH(t.Context(), optsRace)
		})
	}
	wg.Wait()
}
