// 文件职责：覆盖 fail2ban 加固策略渲染、bantime.factor=1 防二次乘算、dbpurgeage 持久化、recidive 日志源自适应、旧版降级回滚与强度诊断测试。
package firewall_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singctl/internal/config"
	"singctl/internal/constant"
	"singctl/internal/firewall"
	"singctl/internal/platform/servicemgr"
	"singctl/internal/testkit"
)

func TestFail2banPolicy_DefaultsAndRendering(t *testing.T) {
	t.Parallel()

	p := firewall.DefaultFail2banPolicy()
	if p.Mode != "aggressive" || p.FindTime != "6h" || p.MaxRetry != 5 || p.BanTime != "24h" ||
		!p.Increment || p.MaxTime != "30d" || !p.Recidive || p.RecidiveAllPorts || p.DBPurgeAge != "35d" {
		t.Fatalf("unexpected DefaultFail2banPolicy: %+v", p)
	}

	dbConf := firewall.RenderFail2banDBLocal("35d")
	if !strings.Contains(dbConf, "[Definition]") || !strings.Contains(dbConf, "dbpurgeage = 35d") {
		t.Fatalf("unexpected RenderFail2banDBLocal:\n%s", dbConf)
	}
	if badDB := firewall.RenderFail2banDBLocal("35d;rm"); !strings.Contains(badDB, "dbpurgeage = 35d") || strings.Contains(badDB, ";rm") {
		t.Fatalf("injection leaked in RenderFail2banDBLocal:\n%s", badDB)
	}

	// PeerIPs must land in ignoreip alongside Whitelist and CallerIPs; recidive defaults to SSH-only multiport.
	rendered := firewall.RenderFail2banJailLocal(firewall.Fail2banConfig{
		Ports:       []int{2222},
		BanAction:   "nftables[type=multiport, blocktype=drop, actionstart_on_demand=false]",
		BackendName: "nftables",
		UseSystemd:  true,
		Whitelist:   []string{"203.0.113.10"},
		PeerIPs:     []string{"192.0.2.20", "198.51.100.30", "bad;peer"},
		CallerIPs:   []string{"198.51.100.5"},
		Policy:      &p,
		RecidiveLog: firewall.RecidiveLogSource{Available: true, LogPath: "/var/log/fail2ban.log"},
	})
	for _, want := range []string{
		"192.0.2.20", "198.51.100.30", "203.0.113.10", "198.51.100.5",
		"mode = aggressive",
		"findtime = 6h",
		"maxretry = 5",
		"bantime = 24h",
		"bantime.increment = true",
		"bantime.factor = 1",
		"bantime.maxtime = 30d",
		"[recidive]",
		"filter = recidive",
		"logpath = /var/log/fail2ban.log",
		"port = 2222",
		"banaction = nftables[type=multiport, blocktype=drop, actionstart_on_demand=false]",
		"findtime = 7d",
		"maxretry = 3",
		"bantime = 30d",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered jail.local missing %q:\n%s", want, rendered)
		}
	}
	for _, forbidden := range []string{"bantime.factor = 2", "bad;peer", "type=allports"} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("rendered jail.local must NOT contain %q:\n%s", forbidden, rendered)
		}
	}

	// Explicit RecidiveAllPorts=true switches recidive to allports; systemd log source omits logpath.
	pAll := p
	pAll.RecidiveAllPorts = true
	renderedSysd := firewall.RenderFail2banJailLocal(firewall.Fail2banConfig{
		Ports:       []int{2222},
		BanAction:   "nftables[type=multiport, blocktype=drop, actionstart_on_demand=false]",
		BackendName: "nftables",
		Policy:      &pAll,
		RecidiveLog: firewall.RecidiveLogSource{Available: true, UseSystemd: true, JournalMatch: "_SYSTEMD_UNIT=fail2ban.service"},
	})
	for _, want := range []string{"backend = systemd", "journalmatch = _SYSTEMD_UNIT=fail2ban.service", "type=allports"} {
		if !strings.Contains(renderedSysd, want) {
			t.Fatalf("systemd recidive jail missing %q:\n%s", want, renderedSysd)
		}
	}
	if strings.Contains(renderedSysd, "logpath =") {
		t.Fatalf("systemd recidive must omit logpath:\n%s", renderedSysd)
	}

	// When RecidiveLog is unavailable, [recidive] must be omitted cleanly so fail2ban cannot crash.
	renderedNoRec := firewall.RenderFail2banJailLocal(firewall.Fail2banConfig{
		Ports:       []int{2222},
		BanAction:   "iptables-multiport",
		Policy:      &p,
		RecidiveLog: firewall.RecidiveLogSource{Available: false, Warning: "no log source"},
	})
	if strings.Contains(renderedNoRec, "[recidive]") {
		t.Fatalf("unavailable recidive log source must skip [recidive]:\n%s", renderedNoRec)
	}
}

func TestDetectRecidiveLogSource(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logFile := filepath.Join(dir, "fail2ban.log")
	testkit.WriteFile0600(t, logFile, []byte("ok\n"))
	hasJournal := func(bin string) (string, error) {
		if bin == "journalctl" {
			return "/usr/bin/journalctl", nil
		}
		return "", errors.New("missing")
	}
	noJournal := func(string) (string, error) { return "", errors.New("missing") }

	// 1. Explicit existing file.
	src := firewall.DetectRecidiveLogSource(logFile, os.Stat, noJournal)
	if !src.Available || src.UseSystemd || src.LogPath != logFile {
		t.Fatalf("file source mismatch: %+v", src)
	}
	// 2. SYSTEMD-JOURNAL / SYSLOG with journalctl.
	for _, tgt := range []string{"SYSTEMD-JOURNAL", "SYSLOG", "logtarget = SYSLOG"} {
		s := firewall.DetectRecidiveLogSource(tgt, os.Stat, hasJournal)
		if !s.Available || !s.UseSystemd || s.JournalMatch != "_SYSTEMD_UNIT=fail2ban.service" {
			t.Fatalf("journal source for %q mismatch: %+v", tgt, s)
		}
	}
	// 3. SYSLOG without journalctl -> unavailable with warning.
	sNoJ := firewall.DetectRecidiveLogSource("SYSLOG", os.Stat, noJournal)
	if sNoJ.Available || sNoJ.Warning == "" {
		t.Fatalf("expected unavailable warning for SYSLOG without journalctl: %+v", sNoJ)
	}
	// 4. Missing explicit file -> unavailable with warning (prevents Have not found any log file crash).
	sMissing := firewall.DetectRecidiveLogSource(filepath.Join(dir, "missing.log"), os.Stat, hasJournal)
	if sMissing.Available || sMissing.Warning == "" {
		t.Fatalf("expected unavailable warning for missing log file: %+v", sMissing)
	}
}

func TestSyncFail2ban_DBDropinLegacyDegradeAndRecidiveSkip(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tmpDir := t.TempDir()
	dropinPath := filepath.Join(tmpDir, "jail.d", "99-singctl-sshd.local")
	dbDropinPath := filepath.Join(tmpDir, "fail2ban.d", "99-singctl-db.local")
	systemdDropin := filepath.Join(tmpDir, "systemd", "10-singctl-ordering.conf")
	sockPath := filepath.Join(tmpDir, "fail2ban.sock")
	f2bLog := filepath.Join(tmpDir, "fail2ban.log")
	testkit.WriteFile0600(t, sockPath, []byte{})
	testkit.WriteFile0600(t, f2bLog, []byte("2026-12-24 fail2ban started\n"))

	mockMgr := servicemgr.NewMock()
	mockMgr.SetEnabled("fail2ban", true)

	// Case 1: Legacy fail2ban (<0.11) rejects bantime.increment -> auto-degrade and retry succeeds.
	var mu sync.Mutex
	testCalls := 0
	depsLegacy := firewall.Fail2banDeps{
		ServiceMgr:        mockMgr,
		JailDropinPath:    dropinPath,
		DBDropinPath:      dbDropinPath,
		SystemdDropinPath: systemdDropin,
		SocketPath:        sockPath,
		Fail2banLogPath:   f2bLog,
		ReadyPollInterval: time.Millisecond,
		ReadyWaitTimeout:  300 * time.Millisecond,
		IsOpenWrt:         func() bool { return false },
		Stat:              os.Stat,
		LookPath: func(bin string) (string, error) {
			if slices.Contains([]string{"fail2ban-client", "nft", "journalctl"}, bin) {
				return "/usr/bin/" + bin, nil
			}
			return "", errors.New("not found")
		},
		DetectSSHPorts: func(context.Context) []int { return []int{2222} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			joined := name + " " + strings.Join(args, " ")
			switch {
			case joined == "fail2ban-client get logtarget":
				return []byte(f2bLog + "\n"), nil
			case joined == "fail2ban-client -t":
				testCalls++
				if testCalls == 1 {
					return []byte("ERROR  No option 'bantime.increment' in section: 'sshd'"), errors.New("exit 255")
				}
				return []byte("OK"), nil
			case joined == "fail2ban-client status sshd":
				return []byte("Status for the jail: sshd\n   |- Currently banned:\t0\n"), nil
			case joined == "fail2ban-client status recidive":
				return []byte("Status for the jail: recidive\n   |- Currently banned:\t0\n"), nil
			case joined == "fail2ban-client -d":
				return []byte("['set', 'dbpurgeage', '35d']\n['set', 'sshd', 'mode', 'aggressive']\n['set', 'sshd', 'findtime', '6h']\n['set', 'sshd', 'maxretry', 5]\n['set', 'sshd', 'bantime', '24h']\n['set', 'sshd', 'addport', '2222']\n['set', 'sshd', 'addaction', 'nftables']\n['add', 'recidive', 'auto']\n"), nil
			case joined == "fail2ban-client set sshd banip "+constant.Fail2banCanaryIP:
				return []byte("1"), nil
			case joined == "fail2ban-client unban "+constant.Fail2banCanaryIP:
				return []byte("1"), nil
			case joined == "nft list table inet f2b-table":
				return []byte("table inet f2b-table {\n\tset addr-set-sshd { type ipv4_addr; elements = { " + constant.Fail2banCanaryIP + " } }\n\tchain f2b-chain {\n\t\ttcp dport { 2222 } ip saddr @addr-set-sshd drop\n\t}\n}"), nil
			default:
				return nil, fmt.Errorf("unexpected cmd: %s", joined)
			}
		},
	}

	res, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{
		Whitelist: []string{"203.0.113.10"},
		PeerIPs:   []string{"192.0.2.50"},
	}, depsLegacy)
	testkit.AssertNoErr(t, err)
	if testCalls != 2 || !res.IncrementDowngraded || len(res.Warnings) == 0 || !res.RecidiveEnabled {
		t.Fatalf("expected legacy degrade retry=2, res=%+v testCalls=%d", res, testCalls)
	}
	jailRaw, _ := os.ReadFile(dropinPath)
	if strings.Contains(string(jailRaw), "bantime.increment") || !strings.Contains(string(jailRaw), "findtime = 6h") ||
		!strings.Contains(string(jailRaw), "maxretry = 5") || !strings.Contains(string(jailRaw), "bantime = 24h") ||
		!strings.Contains(string(jailRaw), "mode = aggressive") || !strings.Contains(string(jailRaw), "192.0.2.50") {
		t.Fatalf("degraded jail.local mismatch:\n%s", jailRaw)
	}
	dbRaw, err := os.ReadFile(dbDropinPath)
	testkit.AssertNoErr(t, err)
	if !strings.Contains(string(dbRaw), "dbpurgeage = 35d") {
		t.Fatalf("db dropin missing dbpurgeage = 35d:\n%s", dbRaw)
	}

	// Case 2: Non-increment syntax error rolls back BOTH jail and db dropins.
	rbDir := filepath.Join(tmpDir, "rb")
	rbJail := filepath.Join(rbDir, "99-singctl-sshd.local")
	rbDB := filepath.Join(rbDir, "99-singctl-db.local")
	testkit.WriteFile0600(t, rbJail, []byte("# old jail\n"))
	testkit.WriteFile0600(t, rbDB, []byte("# old db\n"))
	depsRB := depsLegacy
	depsRB.JailDropinPath = rbJail
	depsRB.DBDropinPath = rbDB
	depsRB.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "fail2ban-client" && len(args) == 1 && args[0] == "-t" {
			return []byte("ERROR invalid port"), errors.New("exit 255")
		}
		if name == "fail2ban-client" && slices.Equal(args, []string{"get", "logtarget"}) {
			return []byte(f2bLog), nil
		}
		return nil, nil
	}
	if _, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{}, depsRB); err == nil {
		t.Fatal("expected rollback error")
	}
	if got, _ := os.ReadFile(rbJail); string(got) != "# old jail\n" {
		t.Fatalf("jail not rolled back: %q", got)
	}
	if got, _ := os.ReadFile(rbDB); string(got) != "# old db\n" {
		t.Fatalf("db dropin not rolled back: %q", got)
	}

	// Case 3: Missing fail2ban log skips [recidive] with warning without failing.
	noLogDeps := depsLegacy
	noLogDeps.JailDropinPath = filepath.Join(tmpDir, "nolog", "99-singctl-sshd.local")
	noLogDeps.DBDropinPath = filepath.Join(tmpDir, "nolog", "99-singctl-db.local")
	noLogDeps.Fail2banLogPath = filepath.Join(tmpDir, "nolog", "absent.log")
	noLogDeps.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		switch {
		case joined == "fail2ban-client get logtarget":
			return []byte(noLogDeps.Fail2banLogPath), nil
		case joined == "fail2ban-client -t":
			return []byte("OK"), nil
		case joined == "fail2ban-client status sshd":
			return []byte("Status for the jail: sshd\n   |- Currently banned:\t0\n"), nil
		case joined == "fail2ban-client -d":
			return []byte("['set', 'sshd', 'addport', '2222']\n['set', 'sshd', 'addaction', 'nftables']\n"), nil
		case joined == "fail2ban-client set sshd banip "+constant.Fail2banCanaryIP,
			joined == "fail2ban-client unban "+constant.Fail2banCanaryIP:
			return []byte("1"), nil
		case joined == "nft list table inet f2b-table":
			return []byte("table inet f2b-table {\n\tset addr-set-sshd { type ipv4_addr; elements = { " + constant.Fail2banCanaryIP + " } }\n\tchain f2b-chain {\n\t\ttcp dport { 2222 } ip saddr @addr-set-sshd drop\n\t}\n}"), nil
		default:
			return nil, fmt.Errorf("unexpected cmd: %s", joined)
		}
	}
	resNoLog, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{}, noLogDeps)
	testkit.AssertNoErr(t, err)
	if resNoLog.RecidiveEnabled || len(resNoLog.Warnings) == 0 {
		t.Fatalf("expected recidive skipped with warning, got %+v", resNoLog)
	}
	noLogRaw, _ := os.ReadFile(noLogDeps.JailDropinPath)
	if strings.Contains(string(noLogRaw), "[recidive]") {
		t.Fatalf("jail.local must omit [recidive] when log file absent:\n%s", noLogRaw)
	}

	// Case 4: InspectFail2ban parses policy strength fields.
	st := firewall.InspectFail2ban(ctx, depsLegacy)
	if st.Mode != "aggressive" || st.FindTime != "6h" || st.MaxRetry != 5 || st.BanTime != "24h" ||
		!st.RecidiveActive || st.DBPurgeAge != "35d" || st.WeakPolicy {
		t.Fatalf("InspectFail2ban strong policy mismatch: %+v", st)
	}
	weak, issues := firewall.EvaluateFail2banPolicyStrength(firewall.Fail2banStatus{
		Installed: true, JailActive: true, Mode: "normal", FindTime: "10m", MaxRetry: 5, BanTime: "10m", RecidiveActive: false, DBPurgeAge: "1d",
	})
	if !weak || len(issues) < 4 {
		t.Fatalf("expected weak policy with >=4 issues, got weak=%v issues=%v", weak, issues)
	}

	// Fail2banPolicyFromConfig honors config overrides.
	cfg := &config.Config{Firewall: config.FirewallConfig{Fail2banMode: "ddos", Fail2banFindTime: "12h", Fail2banMaxRetry: 3, Fail2banBanTime: "48h"}}
	cp := firewall.Fail2banPolicyFromConfig(cfg)
	if cp.Mode != "ddos" || cp.FindTime != "12h" || cp.MaxRetry != 3 || cp.BanTime != "48h" {
		t.Fatalf("Fail2banPolicyFromConfig mismatch: %+v", cp)
	}
}

func TestFail2ban_LogTargetTree_DropinModeFallback_RecidiveDegrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// B2.1: Multi-line fail2ban-client get logtarget output with tree prefix must detect SYSLOG/SYSTEMD-JOURNAL.
	for _, tc := range []struct {
		name       string
		raw        string
		wantSystem bool
		wantPath   string
	}{
		{
			name:       "tree_syslog",
			raw:        "Current logging target is:\n`- SYSLOG\n",
			wantSystem: true,
		},
		{
			name:       "tree_journal",
			raw:        "Current logging target is:\n|- SYSTEMD-JOURNAL\n",
			wantSystem: true,
		},
		{
			name:     "tree_file",
			raw:      "Current logging target is:\n`- /var/log/fail2ban.log\n",
			wantPath: "/var/log/fail2ban.log",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f2bLog := filepath.Join(t.TempDir(), "fail2ban.log")
			if tc.wantPath != "" {
				tc.raw = "Current logging target is:\n`- " + f2bLog + "\n"
				tc.wantPath = f2bLog
				testkit.AssertNoErr(t, os.WriteFile(f2bLog, []byte(""), 0600))
			}
			src := firewall.DetectRecidiveLogSource(
				tc.raw,
				os.Stat,
				func(bin string) (string, error) {
					if bin == "journalctl" {
						return "/usr/bin/journalctl", nil
					}
					return "", os.ErrNotExist
				},
			)
			if !src.Available || src.UseSystemd != tc.wantSystem || src.LogPath != tc.wantPath {
				t.Fatalf("DetectRecidiveLogSource(%q) = %+v, want avail=true systemd=%v path=%q", tc.raw, src, tc.wantSystem, tc.wantPath)
			}
		})
	}

	// B2.2: InspectFail2ban falls back to [sshd] mode in JailDropinPath when fail2ban-client -d omits mode.
	tmpDir := t.TempDir()
	jailPath := filepath.Join(tmpDir, "jail.d", "99-singctl-sshd.local")
	dbPath := filepath.Join(tmpDir, "fail2ban.d", "99-singctl-db.local")
	sockPath := filepath.Join(tmpDir, "fail2ban.sock")
	testkit.AssertNoErr(t, os.MkdirAll(filepath.Dir(jailPath), 0755))
	testkit.AssertNoErr(t, os.MkdirAll(filepath.Dir(dbPath), 0755))
	testkit.AssertNoErr(t, os.WriteFile(sockPath, []byte(""), 0600))
	testkit.AssertNoErr(t, os.WriteFile(jailPath, []byte("[DEFAULT]\nmode = normal\n[sshd]\nenabled = true\nmode = aggressive\n[recidive]\nmode = ddos\n"), 0644))
	testkit.AssertNoErr(t, os.WriteFile(dbPath, []byte("[Definition]\ndbpurgeage = 35d\n"), 0644))
	mgr := servicemgr.NewMock()
	depsInspect := firewall.Fail2banDeps{
		IsOpenWrt:      func() bool { return false },
		LookPath:       func(bin string) (string, error) {
			if slices.Contains([]string{"fail2ban-client", "nft", "journalctl"}, bin) {
				return "/usr/bin/" + bin, nil
			}
			return "", errors.New("not found")
		},
		Stat:           os.Stat,
		ReadFile:       os.ReadFile,
		WriteFile:      os.WriteFile,
		ServiceMgr:     mgr,
		SocketPath:     sockPath,
		JailDropinPath: jailPath,
		DBDropinPath:   dbPath,
		DetectSSHPorts: func(context.Context) []int { return []int{2222} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			joined := name + " " + strings.Join(args, " ")
			switch joined {
			case "fail2ban-client status sshd":
				return []byte("Status for the jail: sshd\n   |- Currently banned:\t0\n"), nil
			case "fail2ban-client -d":
				return []byte("['set', 'sshd', 'addport', '2222']\n['set', 'sshd', 'findtime', '6h']\n['set', 'sshd', 'maxretry', 5]\n['set', 'sshd', 'bantime', '24h']\n['set', 'recidive', 'add']\n"), nil
			default:
				return nil, fmt.Errorf("unexpected cmd: %s", joined)
			}
		},
	}
	st := firewall.InspectFail2ban(ctx, depsInspect)
	if st.Mode != "aggressive" || st.WeakPolicy {
		t.Fatalf("expected InspectFail2ban to fall back to drop-in [sshd] mode=aggressive and not be weak, got %+v", st)
	}

	// M3: When fail2ban-client -t fails due to [recidive]/systemd backend error, degrade skipping [recidive] while preserving [sshd] hardening.
	degDir := filepath.Join(tmpDir, "deg")
	degJail := filepath.Join(degDir, "jail.d", "99-singctl-sshd.local")
	degDB := filepath.Join(degDir, "fail2ban.d", "99-singctl-db.local")
	degOrd := filepath.Join(degDir, "systemd", "override.conf")
	tCalls := 0
	degDeps := firewall.Fail2banDeps{
		IsOpenWrt:         func() bool { return false },
		LookPath:          func(bin string) (string, error) {
			if slices.Contains([]string{"fail2ban-client", "nft", "journalctl"}, bin) {
				return "/usr/bin/" + bin, nil
			}
			return "", errors.New("not found")
		},
		Stat:              os.Stat,
		ReadFile:          os.ReadFile,
		WriteFile:         os.WriteFile,
		ServiceMgr:        mgr,
		SocketPath:        sockPath,
		JailDropinPath:    degJail,
		DBDropinPath:      degDB,
		SystemdDropinPath: degOrd,
		ReadyWaitTimeout:  50 * time.Millisecond,
		ReadyPollInterval: 5 * time.Millisecond,
		DetectSSHPorts:    func(context.Context) []int { return []int{2222} },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			joined := name + " " + strings.Join(args, " ")
			switch joined {
			case "fail2ban-client get logtarget":
				return []byte("Current logging target is:\n`- SYSLOG\n"), nil
			case "fail2ban-client -t":
				tCalls++
				if tCalls == 1 {
					return []byte("ERROR  Failed to initialize jail 'recidive': No module named 'systemd'"), errors.New("exit 255")
				}
				return []byte("OK"), nil
			case "fail2ban-client status sshd":
				return []byte("Status for the jail: sshd\n   |- Currently banned:\t0\n"), nil
			case "fail2ban-client -d":
				return []byte("['set', 'sshd', 'addport', '2222']\n['set', 'sshd', 'addaction', 'nftables']\n"), nil
			case "fail2ban-client set sshd banip " + constant.Fail2banCanaryIP,
				"fail2ban-client unban " + constant.Fail2banCanaryIP:
				return []byte("1"), nil
			case "nft list table inet f2b-table":
				return []byte("table inet f2b-table {\n\tset addr-set-sshd { type ipv4_addr; elements = { " + constant.Fail2banCanaryIP + " } }\n\tchain f2b-chain {\n\t\ttcp dport { 2222 } ip saddr @addr-set-sshd drop\n\t}\n}"), nil
			default:
				return nil, fmt.Errorf("unexpected cmd: %s", joined)
			}
		},
	}
	res, err := firewall.SyncFail2ban(ctx, firewall.Fail2banSyncOptions{}, degDeps)
	testkit.AssertNoErr(t, err)
	if res.RecidiveEnabled || tCalls != 2 || len(res.Warnings) == 0 {
		t.Fatalf("expected recidive degrade retry on systemd/recidive -t failure, got res=%+v tCalls=%d", res, tCalls)
	}
	rawJail, _ := os.ReadFile(degJail)
	if strings.Contains(string(rawJail), "[recidive]") || !strings.Contains(string(rawJail), "mode = aggressive") {
		t.Fatalf("degraded jail.local must drop [recidive] while keeping [sshd] aggressive:\n%s", rawJail)
	}
}
