// 文件职责：验证 Linux/OpenWrt 客户端安装前置依赖（opkg/apk/apt-get/dnf/yum、内核模块回退、BusyBox ip 防误判、单项失败隔离与并发安全）。
package singbox_test

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"singctl/internal/singbox"
)

type prereqCall struct {
	env  []string
	name string
	args []string
}

func (c prereqCall) String() string {
	if len(c.args) == 0 {
		return c.name
	}
	return c.name + " " + strings.Join(c.args, " ")
}

type prereqHarness struct {
	mu      sync.Mutex
	calls   []prereqCall
	files   map[string]bool
	content map[string]string
	bins    map[string]string
	runFn   func(env []string, name string, args ...string) ([]byte, error)
}

func newPrereqHarness() *prereqHarness {
	return &prereqHarness{
		files:   map[string]bool{},
		content: map[string]string{},
		bins:    map[string]string{},
	}
}

func (h *prereqHarness) callStrings() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.calls))
	for i, c := range h.calls {
		out[i] = c.String()
	}
	return out
}

func (h *prereqHarness) countCall(target string) int {
	n := 0
	for _, s := range h.callStrings() {
		if s == target {
			n++
		}
	}
	return n
}

func (h *prereqHarness) deps(goos string, isOW bool, euid int, env map[string]string) singbox.ClientPrereqDeps {
	return singbox.ClientPrereqDeps{
		GOOS:      goos,
		Geteuid:   func() int { return euid },
		Getenv:    func(k string) string { return env[k] },
		IsOpenWrt: func() bool { return isOW },
		LookPath: func(bin string) (string, error) {
			if p, ok := h.bins[bin]; ok {
				return p, nil
			}
			return "", exec.ErrNotFound
		},
		StatPath: func(p string) bool { return h.files[p] },
		ReadFile: func(p string) ([]byte, error) {
			if s, ok := h.content[p]; ok {
				return []byte(s), nil
			}
			return nil, errors.New("not found")
		},
		RunCmd: func(_ context.Context, cmdEnv []string, name string, args ...string) ([]byte, error) {
			h.mu.Lock()
			h.calls = append(h.calls, prereqCall{env: slices.Clone(cmdEnv), name: name, args: slices.Clone(args)})
			h.mu.Unlock()
			if h.runFn != nil {
				return h.runFn(cmdEnv, name, args...)
			}
			return nil, nil
		},
	}
}

func TestOpenWrtClientPrereqSpecs_OrderAndImmutability(t *testing.T) {
	t.Parallel()
	want := []string{"kmod-nft-tproxy", "kmod-nft-socket", "kmod-inet-diag", "ip-full", "kmod-tun"}
	specs := singbox.OpenWrtClientPrereqSpecs()
	if len(specs) != len(want) {
		t.Fatalf("got %d specs (%+v), want %v", len(specs), specs, want)
	}
	for i, name := range want {
		if specs[i].Name != name {
			t.Fatalf("spec[%d]=%q, want %q", i, specs[i].Name, name)
		}
	}
	if !specs[0].Required {
		t.Fatalf("expected kmod-nft-tproxy to be Required=true")
	}
	specs[0].Name = "mutated"
	if singbox.OpenWrtClientPrereqSpecs()[0].Name != "kmod-nft-tproxy" {
		t.Fatalf("mutating returned slice affected internal state")
	}
}

func TestEnsureClientLinuxPrereqs_Matrix(t *testing.T) {
	t.Parallel()
	wantOW := []string{"kmod-nft-tproxy", "kmod-nft-socket", "kmod-inet-diag", "ip-full", "kmod-tun"}

	t.Run("openwrt_opkg_all_missing_order_and_modprobe", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["opkg"] = "/bin/opkg"
		h.bins["modprobe"] = "/sbin/modprobe"
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "opkg" && len(args) >= 2 && args[0] == "status" {
				return nil, nil
			}
			return []byte("ok"), nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if rep.PackageManager != "opkg" || !slices.Equal(rep.Installed, wantOW) || len(rep.Failed) != 0 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if h.countCall("opkg update") != 1 {
			t.Fatalf("expected exactly 1 opkg update, calls=%v", h.callStrings())
		}
		var installOrder []string
		for _, c := range h.callStrings() {
			if rest, ok := strings.CutPrefix(c, "opkg install "); ok {
				installOrder = append(installOrder, rest)
			}
		}
		if !slices.Equal(installOrder, wantOW) {
			t.Fatalf("installOrder=%v, want %v (all calls=%v)", installOrder, wantOW, h.callStrings())
		}
		if h.countCall("modprobe tun") != 1 {
			t.Fatalf("expected modprobe tun after kmod-tun install, calls=%v", h.callStrings())
		}
	})

	t.Run("openwrt_apk_partial_missing", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["apk"] = "/sbin/apk"
		h.bins["modprobe"] = "/sbin/modprobe"
		installed := map[string]bool{"kmod-nft-tproxy": true, "ip-full": true}
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "apk" && len(args) == 3 && args[0] == "info" && args[1] == "-e" {
				if installed[args[2]] {
					return nil, nil
				}
				return nil, errors.New("not installed")
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		wantAlready := []string{"kmod-nft-tproxy", "ip-full"}
		wantInst := []string{"kmod-nft-socket", "kmod-inet-diag", "kmod-tun"}
		if rep.PackageManager != "apk" || !slices.Equal(rep.AlreadyInstalled, wantAlready) || !slices.Equal(rep.Installed, wantInst) {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if h.countCall("apk update") != 1 {
			t.Fatalf("expected 1 apk update, calls=%v", h.callStrings())
		}
		var added []string
		for _, c := range h.callStrings() {
			if rest, ok := strings.CutPrefix(c, "apk add --no-cache "); ok {
				added = append(added, rest)
			}
		}
		if !slices.Equal(added, wantInst) {
			t.Fatalf("added=%v, want %v", added, wantInst)
		}
	})

	t.Run("openwrt_idempotent_all_installed", func(t *testing.T) {
		t.Parallel()
		for _, pm := range []string{"opkg", "apk"} {
			t.Run(pm, func(t *testing.T) {
				t.Parallel()
				h := newPrereqHarness()
				h.bins[pm] = "/usr/bin/" + pm
				h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
					if name == "opkg" && args[0] == "status" {
						return []byte("Package: " + args[1] + "\nStatus: install user installed\n"), nil
					}
					if name == "apk" && args[0] == "info" && args[1] == "-e" {
						return nil, nil
					}
					return nil, nil
				}
				rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
				if err != nil {
					t.Fatalf("%s unexpected err: %v", pm, err)
				}
				if !slices.Equal(rep.AlreadyInstalled, wantOW) || len(rep.Installed) != 0 {
					t.Fatalf("%s unexpected report: %+v", pm, rep)
				}
				for _, c := range h.callStrings() {
					if strings.Contains(c, "update") || strings.Contains(c, "install") || strings.Contains(c, "add ") {
						t.Fatalf("%s should not mutate packages when all installed, got %q", pm, c)
					}
				}
			})
		}
	})

	t.Run("openwrt_opkg_status_negative_states", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["opkg"] = "/bin/opkg"
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "opkg" && args[0] == "status" {
				switch args[1] {
				case "kmod-nft-tproxy":
					return []byte("Package: kmod-nft-tproxy\nStatus: unknown ok not-installed\n"), nil
				case "kmod-nft-socket":
					return []byte("Package: kmod-nft-socket\nStatus: deinstall ok config-files\n"), nil
				default:
					return []byte("Package: " + args[1] + "\nStatus: install user installed\n"), nil
				}
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		wantMissing := []string{"kmod-nft-tproxy", "kmod-nft-socket"}
		if !slices.Equal(rep.Installed, wantMissing) {
			t.Fatalf("got installed=%v, want %v", rep.Installed, wantMissing)
		}
	})

	t.Run("openwrt_busybox_ip_trap", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["opkg"] = "/bin/opkg"
		h.bins["ip"] = "/sbin/ip" // BusyBox ip exists, NOT ip-full!
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "opkg" && args[0] == "status" {
				if args[1] == "ip-full" {
					return nil, nil
				}
				return []byte("Package: " + args[1] + "\nStatus: install ok installed\n"), nil
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !slices.Equal(rep.Installed, []string{"ip-full"}) {
			t.Fatalf("expected ip-full to be installed despite BusyBox /sbin/ip, report=%+v", rep)
		}
	})

	t.Run("openwrt_builtin_kernel_fallback", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["opkg"] = "/bin/opkg"
		h.files["/sys/module/nft_tproxy"] = true
		h.content["/proc/modules"] = "nft_socket 16384 0 - Live 0x0000000000000000\ninet_diag 24576 1 tcp_diag, Live 0x0000000000000000\n"
		h.files["/usr/libexec/ip-full"] = true
		h.files["/dev/net/tun"] = true
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !slices.Equal(rep.AlreadyInstalled, wantOW) || len(rep.Installed) != 0 {
			t.Fatalf("expected all 5 satisfied via kernel/fs fallback, got %+v", rep)
		}
		if h.countCall("opkg update") != 0 {
			t.Fatalf("should skip opkg update when all satisfied, calls=%v", h.callStrings())
		}
	})

	t.Run("openwrt_partial_failure_isolation_and_vermagic_hint", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["opkg"] = "/bin/opkg"
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "opkg" && args[0] == "status" {
				return nil, nil
			}
			if name == "opkg" && len(args) == 2 && args[0] == "install" && args[1] == "kmod-nft-socket" {
				return []byte("incompatible kernel vermagic"), errors.New("exit 255")
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err == nil {
			t.Fatal("expected error when kmod-nft-socket fails")
		}
		wantInst := []string{"kmod-nft-tproxy", "kmod-inet-diag", "ip-full", "kmod-tun"}
		if !slices.Equal(rep.Installed, wantInst) || len(rep.Failed) != 1 || rep.Failed[0].Name != "kmod-nft-socket" {
			t.Fatalf("unexpected partial failure report: %+v", rep)
		}
		msg := err.Error()
		for _, tok := range []string{"kmod-nft-socket", "opkg install kmod-nft-socket", "vermagic"} {
			if !strings.Contains(strings.ToLower(msg), strings.ToLower(tok)) {
				t.Fatalf("error %q missing %q", msg, tok)
			}
		}
	})

	t.Run("openwrt_update_failure_still_attempts_install", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["opkg"] = "/bin/opkg"
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "opkg" && args[0] == "update" {
				return []byte("feed timeout"), errors.New("exit 1")
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err != nil || !slices.Equal(rep.Installed, wantOW) {
			t.Fatalf("expected resilient install despite update failure: rep=%+v err=%v", rep, err)
		}
	})

	t.Run("debian_apt_get_noninteractive_and_modprobe", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["apt-get"] = "/usr/bin/apt-get"
		h.bins["dpkg-query"] = "/usr/bin/dpkg-query"
		h.bins["modprobe"] = "/sbin/modprobe"
		h.files["/sys/module/tun"] = true
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "dpkg-query" {
				return []byte("unknown ok not-installed"), nil
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", false, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if rep.PackageManager != "apt-get" || !slices.Equal(rep.Installed, []string{"iproute2", "nftables"}) {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if h.countCall("apt-get update -qq") != 1 {
			t.Fatalf("expected 1 apt-get update -qq, calls=%v", h.callStrings())
		}
		sawNonInteractive := false
		for _, c := range h.calls {
			if c.String() == "apt-get install -y --no-install-recommends nftables" && slices.Contains(c.env, "DEBIAN_FRONTEND=noninteractive") {
				sawNonInteractive = true
			}
		}
		if !sawNonInteractive {
			t.Fatalf("missing DEBIAN_FRONTEND=noninteractive on apt-get install: %+v", h.calls)
		}
		for _, mod := range []string{"nft_tproxy", "nft_socket", "inet_diag"} {
			if h.countCall("modprobe "+mod) != 1 {
				t.Fatalf("expected modprobe %s, calls=%v", mod, h.callStrings())
			}
		}
		if h.countCall("modprobe tun") != 0 {
			t.Fatalf("should skip modprobe tun when /sys/module/tun already exists")
		}
	})

	t.Run("rhel_dnf_and_yum", func(t *testing.T) {
		t.Parallel()
		for _, pm := range []string{"dnf", "yum"} {
			t.Run(pm, func(t *testing.T) {
				t.Parallel()
				h := newPrereqHarness()
				h.bins[pm] = "/usr/bin/" + pm
				h.bins["rpm"] = "/usr/bin/rpm"
				h.bins["modprobe"] = "/sbin/modprobe"
				h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
					if name == "rpm" && args[0] == "-q" {
						if args[1] == "iproute" {
							return []byte("iproute-6.2.0"), nil
						}
						return nil, errors.New("not installed")
					}
					return nil, nil
				}
				rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", false, 0, nil))
				if err != nil {
					t.Fatalf("%s unexpected err: %v", pm, err)
				}
				if rep.PackageManager != pm || !slices.Equal(rep.Installed, []string{"nftables"}) {
					t.Fatalf("%s unexpected report: %+v", pm, rep)
				}
				if h.countCall(pm+" update") != 0 {
					t.Fatalf("%s should not run separate update cmd", pm)
				}
				if h.countCall(pm+" install -y nftables") != 1 {
					t.Fatalf("%s missing install call: %v", pm, h.callStrings())
				}
			})
		}
	})

	t.Run("alpine_apk_never_uses_openwrt_kmods", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		h.bins["apk"] = "/sbin/apk"
		h.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "apk" && args[0] == "info" {
				return nil, errors.New("missing")
			}
			return nil, nil
		}
		rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", false, 0, nil))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !slices.Equal(rep.Installed, []string{"iproute2", "nftables"}) {
			t.Fatalf("unexpected alpine installed=%v", rep.Installed)
		}
		for _, c := range h.callStrings() {
			if strings.Contains(c, "kmod-") || strings.Contains(c, "ip-full") {
				t.Fatalf("alpine must never install OpenWrt packages, got %q", c)
			}
		}
	})

	t.Run("skip_non_linux_and_env_guard", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name, goos string
			env        map[string]string
		}{
			{"darwin", "darwin", nil},
			{"windows", "windows", nil},
			{"env_checked", "linux", map[string]string{singbox.SkipClientPrereqsEnv: "1"}},
		} {
			h := newPrereqHarness()
			h.bins["opkg"] = "/bin/opkg"
			rep, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps(tc.goos, true, 0, tc.env))
			if err != nil || !rep.Skipped || len(h.callStrings()) != 0 {
				t.Fatalf("%s: expected skipped with 0 cmds, rep=%+v err=%v calls=%v", tc.name, rep, err, h.callStrings())
			}
		}
	})

	t.Run("non_root_linux", func(t *testing.T) {
		t.Parallel()
		hMissing := newPrereqHarness()
		hMissing.bins["opkg"] = "/bin/opkg"
		_, err := singbox.EnsureClientLinuxPrereqs(t.Context(), hMissing.deps("linux", true, 1000, nil))
		if err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatalf("expected root permission error, got %v", err)
		}
		if hMissing.countCall("opkg update") != 0 {
			t.Fatalf("non-root must not invoke opkg update")
		}

		hOK := newPrereqHarness()
		hOK.bins["opkg"] = "/bin/opkg"
		hOK.runFn = func(_ []string, name string, args ...string) ([]byte, error) {
			if name == "opkg" && args[0] == "status" {
				return []byte("Status: install user installed\n"), nil
			}
			return nil, nil
		}
		if _, err := singbox.EnsureClientLinuxPrereqs(t.Context(), hOK.deps("linux", true, 1000, nil)); err != nil {
			t.Fatalf("non-root with all installed should succeed, got %v", err)
		}
	})

	t.Run("missing_pm_when_packages_needed", func(t *testing.T) {
		t.Parallel()
		h := newPrereqHarness()
		_, err := singbox.EnsureClientLinuxPrereqs(t.Context(), h.deps("linux", true, 0, nil))
		if err == nil || !strings.Contains(err.Error(), "kmod-nft-tproxy") {
			t.Fatalf("expected actionable error listing missing packages, got %v", err)
		}
	})

	t.Run("nil_ctx_and_race_safety", func(t *testing.T) {
		t.Parallel()
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				h := newPrereqHarness()
				h.bins["opkg"] = "/bin/opkg"
				_, _ = singbox.EnsureClientLinuxPrereqs(nil, h.deps("linux", true, 0, nil)) //nolint:staticcheck
			})
		}
		wg.Wait()
	})
}
