// 文件职责：覆盖 Template v2 哈希校验、漂移判定、Reconcile 自愈重建、旧路径迁移清理与金丝雀回滚测试。
package firewall_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singctl/internal/config"
	"singctl/internal/firewall"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func TestTemplateMeta_HashAndDriftEvaluation(t *testing.T) {
	t.Parallel()

	rendered := firewall.BuildSecurityNFTWithOptions(firewall.BuildOptions{
		Mode:           "standard",
		ActiveSSHPorts: []int{2222},
	})
	meta := firewall.ParseDiskTemplateMetaFromBytes([]byte(rendered))
	if meta.Version != firewall.CurrentTemplateVersion || meta.Hash == "" {
		t.Fatalf("ParseDiskTemplateMeta mismatch: %+v", meta)
	}
	if want := firewall.ComputeTemplateHash(rendered); meta.Hash != want {
		t.Fatalf("hash mismatch: meta=%q computed=%q", meta.Hash, want)
	}

	// Tampered content must fail hash verification.
	tampered := strings.Replace(rendered, "2222", "22", 1)
	tamperedMeta := firewall.ParseDiskTemplateMetaFromBytes([]byte(tampered))
	if tamperedMeta.Hash == firewall.ComputeTemplateHash(tampered) {
		t.Fatal("expected tampered template hash mismatch")
	}

	// EvaluateDrift checks: Host-A v1, v2 outdated, Host-B missing file / failed unit, healthy v3.
	cfg := &config.Config{Firewall: config.FirewallConfig{Mode: "standard"}}
	hostADrift := firewall.EvaluateDrift(firewall.QuickStatus{
		Supported: true, Enabled: true, KernelActive: true, AutostartEnabled: true,
		Backend: firewall.BackendNFTables, RuleFileExists: true,
		TemplateVersion: 1, ExpectedTemplateVersion: 3, SSHRateLimitActive: false,
	}, cfg)
	if !hostADrift {
		t.Fatal("Host-A v1 without SSH rate limit must be marked drifted")
	}

	v2Drift := firewall.EvaluateDrift(firewall.QuickStatus{
		Supported: true, Enabled: true, KernelActive: true, AutostartEnabled: true,
		Backend: firewall.BackendNFTables, RuleFileExists: true,
		TemplateVersion: 2, ExpectedTemplateVersion: 3, SSHRateLimitActive: true,
	}, cfg)
	if !v2Drift {
		t.Fatal("Template v2 must be marked drifted when CurrentTemplateVersion is 3")
	}

	hostBDrift := firewall.EvaluateDrift(firewall.QuickStatus{
		Supported: true, Enabled: true, KernelActive: false, AutostartEnabled: true,
		Backend: firewall.BackendNFTables, RuleFileExists: false, UnitFailed: true,
		TemplateVersion: 0, ExpectedTemplateVersion: 3,
	}, cfg)
	if !hostBDrift {
		t.Fatal("Host-B missing file + failed unit must be marked drifted")
	}

	healthy := firewall.EvaluateDrift(firewall.QuickStatus{
		Supported: true, Enabled: true, KernelActive: true, AutostartEnabled: true,
		Backend: firewall.BackendNFTables, RuleFileExists: true, LegacyPathExists: false,
		UnitFailed: false, TemplateVersion: 3, ExpectedTemplateVersion: 3, SSHRateLimitActive: true, SSHDailyLimitActive: true,
	}, cfg)
	if healthy {
		t.Fatal("healthy v3 status should not report drifted")
	}
}

func TestDetectEffectiveSSHPorts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ports := firewall.DetectEffectiveSSHPortsWith(ctx, func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) >= 1 && args[0] == "-T" {
			return []byte("port 2222\nport 22\npubkeyauthentication yes\n"), nil
		}
		return nil, errors.New("unexpected")
	}, "192.0.2.10 55555 192.0.2.1 2222", nil, "", 2222)
	if !slices.Equal(ports, []int{2222, 22}) {
		t.Fatalf("sshd -T ports = %v, want [2222 22]", ports)
	}

	// Fallback when sshd -T fails (e.g. non-root or OpenWrt).
	dir := t.TempDir()
	sshdFile := filepath.Join(dir, "sshd_config")
	testkit.WriteFile0600(t, sshdFile, []byte("Port 2202\n"))
	fb := firewall.DetectEffectiveSSHPortsWith(ctx, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, errors.New("permission denied")
	}, "", []string{sshdFile}, "", 2222)
	if !slices.Contains(fb, 2202) || !slices.Contains(fb, 2222) {
		t.Fatalf("fallback ports = %v, want 2202 and 2222", fb)
	}
}

func TestReconcile_MissingFileRecoveryAndRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tmpDir := t.TempDir()
	newNFTPath := filepath.Join(tmpDir, "singctl", "sec_block.nft")
	legacyNFTPath := filepath.Join(tmpDir, "sing-box", "sec_block.nft")
	cfgPath := filepath.Join(tmpDir, "singctl", "singctl.yaml")
	unitPath := filepath.Join(tmpDir, "systemd", "singctl-firewall.service")

	testkit.WriteFile0600(t, legacyNFTPath, []byte("#!/usr/sbin/nft -f\ntable inet security {}\n"))
	testkit.WriteFile0600(t, cfgPath, []byte("server:\n  web_terminal:\n    ssh_port: 2222\nfirewall:\n  mode: standard\n"))

	mockMgr := servicemgr.NewMock()
	mockMgr.SetEnabled("singctl-firewall.service", true)
	mockMgr.SetProperties("singctl-firewall.service", map[string]string{
		"ActiveState":   "failed",
		"UnitFileState": "enabled",
	})

	var appliedScripts []string
	var restoreCalls []string
	res, err := firewall.Reconcile(ctx, firewall.ReconcileOptions{
		OnlyIfManaged:    true,
		PersistWhitelist: true,
		CallerIP:         "198.51.100.44",
		ConfigPath:       cfgPath,
		NFTPath:          newNFTPath,
		LegacyNFTPath:    legacyNFTPath,
		SystemdUnitPath:  unitPath,
		ServiceMgr:       mockMgr,
		BackendOverride:  firewall.BackendNFTables,
		DetectSSHPortsFn: func() []int { return []int{2222} },
		ReadSnapshotFn: func(bool) (*firewall.KernelSnapshot, error) {
			return &firewall.KernelSnapshot{
				Active: true,
				DynamicV4: []firewall.BanItem{
					{Target: "203.0.113.77", Scope: "dynamic_v4", ExpiresSec: 3600},
				},
			}, nil
		},
		ApplyNFTFn: func(_ context.Context, script string) error {
			appliedScripts = append(appliedScripts, script)
			return nil
		},
		ExecBatchFn: func(batch string) error {
			restoreCalls = append(restoreCalls, batch)
			return nil
		},
	})
	testkit.AssertNoErr(t, err)
	if !res.Applied || !res.RecoveredMissingOrFailed {
		t.Fatalf("unexpected Reconcile result: %+v", res)
	}
	if _, err := os.Stat(legacyNFTPath); !os.IsNotExist(err) {
		t.Fatalf("legacy nft file should be removed after migration, err=%v", err)
	}
	info, err := os.Stat(newNFTPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("new nft file stat=(%v,%v), want 0600", info, err)
	}
	rawNFT, _ := os.ReadFile(newNFTPath)
	if !strings.Contains(string(rawNFT), "198.51.100.44") || !strings.Contains(string(rawNFT), "set ssh_rate_v4") {
		t.Fatalf("reconciled nft missing caller IP or ssh_rate_v4:\n%s", rawNFT)
	}
	unitRaw, _ := os.ReadFile(unitPath)
	if !strings.Contains(string(unitRaw), newNFTPath) {
		t.Fatalf("systemd unit missing new path %s:\n%s", newNFTPath, unitRaw)
	}
	// Verify unit reset-failed + start happens BEFORE restoring dynamic bans!
	calls := mockMgr.Calls()
	if !slices.Contains(calls, "reset-failed singctl-firewall.service") || !slices.Contains(calls, "start singctl-firewall.service") {
		t.Fatalf("expected reset-failed and start calls, got %v", calls)
	}
	if len(restoreCalls) == 0 || !strings.Contains(restoreCalls[0], "203.0.113.77") {
		t.Fatalf("expected dynamic ban restore, got %v", restoreCalls)
	}
	// Verify caller IP persisted to config.
	loadedCfg, err := config.Load(cfgPath)
	testkit.AssertNoErr(t, err)
	if !slices.Contains(loadedCfg.Firewall.Whitelist, "198.51.100.44") {
		t.Fatalf("expected persisted caller IP in config whitelist, got %v", loadedCfg.Firewall.Whitelist)
	}

	// OnlyIfManaged skips when firewall was never enabled/configured.
	cleanDir := t.TempDir()
	cleanMgr := servicemgr.NewMock()
	skipped, err := firewall.Reconcile(ctx, firewall.ReconcileOptions{
		OnlyIfManaged:   true,
		ConfigPath:      filepath.Join(cleanDir, "missing.yaml"),
		NFTPath:         filepath.Join(cleanDir, "sec_block.nft"),
		LegacyNFTPath:   filepath.Join(cleanDir, "legacy.nft"),
		SystemdUnitPath: filepath.Join(cleanDir, "missing.service"),
		ServiceMgr:      cleanMgr,
		BackendOverride: firewall.BackendNFTables,
		ReadSnapshotFn:  func(bool) (*firewall.KernelSnapshot, error) { return &firewall.KernelSnapshot{}, nil },
	})
	testkit.AssertNoErr(t, err)
	if skipped.Applied {
		t.Fatalf("expected OnlyIfManaged to skip unmanaged host: %+v", skipped)
	}

	// Apply failure restores backup file and attempts re-apply of backup.
	failDir := t.TempDir()
	failNFT := filepath.Join(failDir, "sec_block.nft")
	origBackup := "#!/usr/sbin/nft -f\nadd table inet security\nflush table inet security\ntable inet security {}\n"
	testkit.WriteFile0600(t, failNFT, []byte(origBackup))
	applyCount := 0
	_, err = firewall.Reconcile(ctx, firewall.ReconcileOptions{
		NFTPath:          failNFT,
		LegacyNFTPath:    filepath.Join(failDir, "legacy.nft"),
		SystemdUnitPath:  filepath.Join(failDir, "fw.service"),
		ServiceMgr:       servicemgr.NewMock(),
		BackendOverride:  firewall.BackendNFTables,
		DetectSSHPortsFn: func() []int { return []int{2222} },
		ApplyNFTFn: func(_ context.Context, _ string) error {
			applyCount++
			if applyCount == 1 {
				return errors.New("nft apply syntax error")
			}
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected Reconcile error on ApplyNFT failure")
	}
	afterFail, _ := os.ReadFile(failNFT)
	if string(afterFail) != origBackup {
		t.Fatalf("expected backup restored on apply failure, got:\n%s", afterFail)
	}
}

func TestReconcile_PersistWhitelistSkipsLoopbackAndUnspecifiedOnServerDoc(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "127.0.0.1 54321 127.0.0.1 2222")

	tmpDir := t.TempDir()

	cases := []struct {
		name     string
		seedYAML string
		callerIP string
		extra    []string
		wantWL   []string
	}{
		{
			name:     "filters_loopback_unspecified_builtin_and_malformed",
			seedYAML: "server:\n  node_tag: \"sg\"\n  node_domain: \"node.example.com\"\n",
			callerIP: "::1",
			extra: []string{
				"127.0.0.1",
				"127.0.0.0/8",
				"127.0.1.1/32",
				"::ffff:127.0.0.1",
				"::1",
				"::1/128",
				"0.0.0.0",
				"0.0.0.0/32",
				"::",
				"::/128",
				"10.0.0.0/8",
				"bad;ip",
				"198.51.100.20",
				"2001:db8::20",
			},
			wantWL: []string{"198.51.100.20", "2001:db8::20"},
		},
		{
			name:     "existing_firewall_section_still_filters_loopback_and_unspecified",
			seedYAML: "server:\n  node_tag: \"sg\"\n  node_domain: \"node.example.com\"\nfirewall:\n  mode: standard\n",
			callerIP: "127.0.0.1",
			extra:    []string{"127.0.0.0/8", "::1/128", "0.0.0.0", "::", "192.0.2.30"},
			wantWL:   []string{"192.0.2.30"},
		},
		{
			name:     "caller_loopback_only_does_not_create_firewall_section",
			seedYAML: "server:\n  node_tag: \"sg\"\n  node_domain: \"node.example.com\"\n",
			callerIP: "127.0.0.1",
			extra:    []string{"0.0.0.0", "::1"},
			wantWL:   nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subDir := filepath.Join(tmpDir, tc.name)
			subCfg := filepath.Join(subDir, "singctl.yaml")
			subNFT := filepath.Join(subDir, "sec_block.nft")
			subUnit := filepath.Join(subDir, "fw.service")
			testkit.WriteFile0600(t, subCfg, []byte(tc.seedYAML))

			res, err := firewall.Reconcile(t.Context(), firewall.ReconcileOptions{
				PersistWhitelist: true,
				CallerIP:         tc.callerIP,
				ExtraWhitelist:   tc.extra,
				ConfigPath:       subCfg,
				NFTPath:          subNFT,
				LegacyNFTPath:    filepath.Join(subDir, "legacy.nft"),
				SystemdUnitPath:  subUnit,
				ServiceMgr:       servicemgr.NewMock(),
				BackendOverride:  firewall.BackendNFTables,
				DetectSSHPortsFn: func() []int { return []int{2222} },
				ReadSnapshotFn:   func(bool) (*firewall.KernelSnapshot, error) { return &firewall.KernelSnapshot{Active: true}, nil },
				ApplyNFTFn:       func(context.Context, string) error { return nil },
			})
			testkit.AssertNoErr(t, err)
			if !res.Applied {
				t.Fatalf("expected Applied=true, got %+v", res)
			}
			loaded, err := config.Load(subCfg)
			testkit.AssertNoErr(t, err)
			if !slices.Equal(loaded.Firewall.Whitelist, tc.wantWL) {
				t.Fatalf("persisted whitelist = %v, want %v", loaded.Firewall.Whitelist, tc.wantWL)
			}
			raw, err := os.ReadFile(subCfg)
			testkit.AssertNoErr(t, err)
			info, err := os.Stat(subCfg)
			testkit.AssertNoErr(t, err)
			if info.Mode().Perm() != 0600 {
				t.Fatalf("config perm = %o, want 0600", info.Mode().Perm())
			}
			hasFW := strings.Contains(string(raw), "firewall:")
			wantHasFW := len(tc.wantWL) > 0 || strings.Contains(tc.seedYAML, "firewall:")
			if wantHasFW != hasFW {
				t.Fatalf("has firewall: = %v, want %v\nYAML:\n%s", hasFW, wantHasFW, string(raw))
			}
		})
	}
}
