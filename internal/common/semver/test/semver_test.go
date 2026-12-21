// 文件职责：覆盖 SemVer 2.0.0 规范化、横幅版本提取防误报、优先级比较、无溢出及并发安全单元测试。
package semver_test

import (
	"sync"
	"testing"

	"singctl/internal/common/semver"
)

func TestNormalize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in, want string
	}{
		{"v1.0.2", "1.0.2"},
		{"V1.0.2", "1.0.2"},
		{"  v1.0.2 \r\n", "1.0.2"},
		{"\tV0.108.0-b.56\n", "0.108.0-b.56"},
		{"1.0.2", "1.0.2"},
		{"dev", "dev"},
		{"version", "version"},
		{"Version", "Version"},
		{"vv1.0.2", "vv1.0.2"},
		{"v", "v"},
		{"V", "V"},
		{"", ""},
		{"   \t\n", ""},
	} {
		if got := semver.Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExtract(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in, want string
	}{
		// Positive extractions
		{"AdGuard Home, version v1.0.2", "1.0.2"},
		{"AdGuard Home, version v0.108.0-b.56", "0.108.0-b.56"},
		{"v0.108.0-a.1000+abc1234", "0.108.0-a.1000+abc1234"},
		{"AdGuard Home,\r\nversion v1.0.2\r\ncommit deadbeef", "1.0.2"},
		{"(v1.0.2),", "1.0.2"},
		{"[V2.3.4+meta.1];", "2.3.4+meta.1"},
		{"version=v1.0.2", "1.0.2"},
		{"version:v1.0.2", "1.0.2"},
		{"sing-box version 1.13.0-rc.1 (linux/arm64)", "1.13.0-rc.1"},
		{"1.94.2-t8b5c6e7f8", "1.94.2-t8b5c6e7f8"},
		{"1.0.2", "1.0.2"},

		// Strict rejections
		{"127.0.0.1", ""},
		{"listen 127.0.0.1:5353", ""},
		{"192.168.1.1", ""},
		{"http://198.51.100.1/v1.0.2", ""},
		{"https://example.com/v1.0.2", ""},
		{"2026.04.19", ""},
		{"retry after 2.0s", ""},
		{"Go 1.27", ""},
		{"AdGuard Home, version dev", ""},
		{"", ""},
		{"   \r\n\t", ""},
		{"v1.0.2$(id)", ""},
		{"v1.0.2;id", ""},
		{"vv1.0.2", ""},
		{"01.2.3", ""},
	} {
		if got := semver.Extract(tc.in); got != tc.want {
			t.Errorf("Extract(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()

	// Full SemVer 2.0.0 §11 precedence chain
	chain := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
	}
	for i := range chain {
		if c, ok := semver.Compare(chain[i], chain[i]); !ok || c != 0 {
			t.Errorf("Compare(%q, %q) = (%d, %v), want (0, true)", chain[i], chain[i], c, ok)
		}
		for j := i + 1; j < len(chain); j++ {
			if c, ok := semver.Compare(chain[i], chain[j]); !ok || c != -1 {
				t.Errorf("Compare(%q, %q) = (%d, %v), want (-1, true)", chain[i], chain[j], c, ok)
			}
			if c, ok := semver.Compare(chain[j], chain[i]); !ok || c != 1 {
				t.Errorf("Compare(%q, %q) = (%d, %v), want (1, true)", chain[j], chain[i], c, ok)
			}
		}
	}

	// Domain-specific, 2-segment, +build, leading-zero prerelease, and overflow-free comparisons
	for _, tc := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"0.107.80", "1.0.2", -1, true},
		{"v0.107.80", "v1.0.2", -1, true},
		{"0.108.0-b.56", "0.107.80", 1, true},
		{"0.108.0-b.56", "0.108.0", -1, true},
		{"1.94.2-t8b5c6e7f8", "1.94.2", -1, true},
		{"1.104.8-t8b5c6e7f8", "1.104.7", 1, true},
		{"v1.14.259-local", "v1.14.258", 1, true},
		{"v1.14.259-local", "v1.14.259", -1, true},
		{"1.2", "1.2.0", 0, true},
		{"1.2", "1.2.1", -1, true},
		{"1.0.0+build-1", "1.0.0", 0, true},
		{"1.0.0+a", "1.0.0+b", 0, true},
		{"1.0.0-rc.1+build.1", "1.0.0-rc.1+build.2", 0, true},
		{"1.0.0-01", "1.0.0-1", 0, true},
		{"1.0.0-02", "1.0.0-11", -1, true},
		{"99999999999999999999999999999.0.0", "100000000000000000000000000000.0.0", -1, true},
		{"1.0.0-99999999999999999999999999999", "1.0.0-100000000000000000000000000000", -1, true},

		// Invalid inputs -> (0, false)
		{"1.2.3.4", "1.2.3", 0, false},
		{"127.0.0.1", "1.0.0", 0, false},
		{"1.0.0+", "1.0.0", 0, false},
		{"1.0.0-", "1.0.0", 0, false},
		{"01.2.3", "1.2.3", 0, false},
		{"1.02.3", "1.2.3", 0, false},
		{"1.2.03", "1.2.3", 0, false},
		{"", "1.0.0", 0, false},
		{"1.0.0", "", 0, false},
		{"1", "1.0.0", 0, false},
		{"vv1.0.2", "1.0.2", 0, false},
		{"1.0.0-a..b", "1.0.0", 0, false},
		{"1.0.0+a..b", "1.0.0", 0, false},
		{"1.0.0-a$b", "1.0.0", 0, false},
		{"1.0.0+a$b", "1.0.0", 0, false},
		{"dev", "1.0.0", 0, false},
	} {
		got, ok := semver.Compare(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Errorf("Compare(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsUpToDateAndIsNewer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cur, lat     string
		wantUpToDate bool
		wantNewer    bool
	}{
		{"", "", false, false},
		{"", "1.0.0", false, false},
		{"1.0.0", "", false, false},
		{"v1.0.2", "v1.0.2", true, false},
		{"v1.0.3", "v1.0.2", true, false},
		{"v0.107.80", "v1.0.2", false, true},
		{"v0.108.0-b.56", "v0.108.0", false, true},
		{"v0.108.0-b.56", "v0.107.80", true, false},
		{"1.14.0-rc.1", "1.14.0", false, true},
		{"1.14.0", "1.14.0-rc.1", true, false},
		{"1.14.259-local", "1.14.258", true, false},
		{"1.14.259-local", "1.14.259", false, true},
		{"1.2", "1.2.0", true, false},
		{"1.0.0+a", "1.0.0+b", true, false},
		// Non-semver fallback behavior
		{"dev", "dev", true, false},
		{"dev", "1.0.0", false, false},
		{"1.2.3.4", "1.2.3.4", true, false},
		{"1.2.3.4", "1.2.3.5", false, false},
	} {
		if got := semver.IsUpToDate(tc.cur, tc.lat); got != tc.wantUpToDate {
			t.Errorf("IsUpToDate(%q, %q) = %v, want %v", tc.cur, tc.lat, got, tc.wantUpToDate)
		}
		if got := semver.IsNewer(tc.cur, tc.lat); got != tc.wantNewer {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.cur, tc.lat, got, tc.wantNewer)
		}
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if semver.Extract("AdGuard Home, version v1.0.2") != "1.0.2" {
				t.Errorf("concurrent Extract mismatch")
			}
			if !semver.IsUpToDate("v1.0.3", "v1.0.2") || !semver.IsNewer("v0.107.80", "v1.0.2") {
				t.Errorf("concurrent comparison mismatch")
			}
		})
	}
	wg.Wait()
}
