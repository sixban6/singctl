// 文件职责：验证 OpenWrt 主版本号解析、根目录探测、FS#3943 ujail 安全版本判定与并发安全性。
package sysinfo_test

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"singctl/internal/common/sysinfo"
)

func TestParseOpenWrtMajorVersion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		osRelease      string
		openwrtRelease string
		want           int
	}{
		{
			name:      "openwrt_19_07",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"19.07.10\"\nID=\"openwrt\"\n",
			want:      19,
		},
		{
			name:      "openwrt_21_02",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"21.02.7\"\nID=\"openwrt\"\n",
			want:      21,
		},
		{
			name:      "openwrt_21_02_snapshot",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"21.02-SNAPSHOT\"\nID=\"openwrt\"\n",
			want:      21,
		},
		{
			name:           "immortalwrt_21_02_snapshot",
			osRelease:      "NAME=\"ImmortalWrt\"\nVERSION=\"21.02-SNAPSHOT\"\nID=\"immortalwrt\"\n",
			openwrtRelease: "DISTRIB_ID='ImmortalWrt'\nDISTRIB_RELEASE='21.02-SNAPSHOT'\n",
			want:           21,
		},
		{
			name:      "openwrt_22_03",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"22.03.5\"\nID=\"openwrt\"\n",
			want:      22,
		},
		{
			name:      "openwrt_23_05",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"23.05.4\"\nID=\"openwrt\"\n",
			want:      23,
		},
		{
			name:      "openwrt_24_10",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"24.10.0\"\nID=\"openwrt\"\n",
			want:      24,
		},
		{
			name:      "openwrt_25_12",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"25.12\"\nID=\"openwrt\"\n",
			want:      25,
		},
		{
			name:      "snapshot_unknown",
			osRelease: "NAME=\"OpenWrt\"\nVERSION=\"SNAPSHOT\"\nVERSION_ID=\"snapshot\"\nID=\"openwrt\"\n",
			want:      0,
		},
		{
			name:           "fallback_to_distrib_release_when_os_snapshot",
			osRelease:      "NAME=\"OpenWrt\"\nVERSION=\"SNAPSHOT\"\n",
			openwrtRelease: "DISTRIB_RELEASE='21.02.7'\n",
			want:           21,
		},
		{
			name:           "distrib_release_only",
			openwrtRelease: "DISTRIB_RELEASE='23.05.4'\n",
			want:           23,
		},
		{
			name:      "version_id_fallback",
			osRelease: "ID=openwrt\nVERSION_ID=\"21.02.3\"\n",
			want:      21,
		},
		{
			name:           "leading_R_prefix",
			openwrtRelease: "DISTRIB_RELEASE='R21.2.1'\n",
			want:           21,
		},
		{
			name:           "leading_lowercase_v_prefix",
			openwrtRelease: "DISTRIB_RELEASE=\"v23.05.1\"\n",
			want:           23,
		},
		{
			name:      "leading_uppercase_V_prefix",
			osRelease: "VERSION=\"V24.10.1\"\n",
			want:      24,
		},
		{
			name:      "leading_lowercase_r_prefix",
			osRelease: "VERSION='r21.02.1'\n",
			want:      21,
		},
		{
			name:      "crlf_and_spaces",
			osRelease: "  VERSION = \"21.02.5\"\r\n  VERSION=\"21.02.5\"  \r\n",
			want:      21,
		},
		{
			name:      "empty_inputs",
			osRelease: "",
			want:      0,
		},
		{
			name:      "malformed_command_injection",
			osRelease: "VERSION=\"$(rm -rf /)\"\nVERSION_ID=\";echo 21\"\n",
			want:      0,
		},
		{
			name:           "malformed_prefix_before_digits",
			osRelease:      "VERSION=\"bad 21.02\"\n",
			openwrtRelease: "DISTRIB_RELEASE='foo23'\n",
			want:           0,
		},
		{
			name:      "zero_version_rejected",
			osRelease: "VERSION=\"0.1\"\n",
			want:      0,
		},
		{
			name:      "overflow_integer_rejected",
			osRelease: "VERSION=\"999999999999999999999999999.0\"\n",
			want:      0,
		},
		{
			name:      "prefix_only_without_digit",
			osRelease: "VERSION=\"R\"\nVERSION_ID=\"v\"\n",
			want:      0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := sysinfo.ParseOpenWrtMajorVersion(tc.osRelease, tc.openwrtRelease)
			if got != tc.want {
				t.Fatalf("ParseOpenWrtMajorVersion() = %d, want %d (os=%q, ow=%q)", got, tc.want, tc.osRelease, tc.openwrtRelease)
			}
		})
	}
}

func TestIsLegacyOpenWrtUjailMajor(t *testing.T) {
	t.Parallel()
	if sysinfo.MinSafeOpenWrtUjailMajorVersion != 22 {
		t.Fatalf("MinSafeOpenWrtUjailMajorVersion = %d, want 22", sysinfo.MinSafeOpenWrtUjailMajorVersion)
	}
	for _, tc := range []struct {
		major int
		want  bool
	}{
		{-1, false},
		{0, false},
		{18, true},
		{19, true},
		{21, true},
		{22, false},
		{23, false},
		{24, false},
		{25, false},
	} {
		if got := sysinfo.IsLegacyOpenWrtUjailMajor(tc.major); got != tc.want {
			t.Fatalf("IsLegacyOpenWrtUjailMajor(%d) = %v, want %v", tc.major, got, tc.want)
		}
	}
}

func TestOpenWrtMajorVersionAtAndSafety(t *testing.T) {
	t.Parallel()
	mkRoot := func(files map[string]string) string {
		root := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	tests := []struct {
		name      string
		files     map[string]string
		wantMajor int
		wantSafe  bool
	}{
		{
			name: "openwrt_21_02_legacy",
			files: map[string]string{
				"etc/os-release":      "NAME=\"OpenWrt\"\nVERSION=\"21.02.7\"\nID=\"openwrt\"\n",
				"etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='21.02.7'\n",
			},
			wantMajor: 21,
			wantSafe:  false,
		},
		{
			name: "immortalwrt_21_02_snapshot_legacy",
			files: map[string]string{
				"etc/os-release":      "NAME=\"ImmortalWrt\"\nVERSION=\"21.02-SNAPSHOT\"\nID=\"immortalwrt\"\n",
				"etc/openwrt_release": "DISTRIB_ID='ImmortalWrt'\nDISTRIB_RELEASE='21.02-SNAPSHOT'\n",
			},
			wantMajor: 21,
			wantSafe:  false,
		},
		{
			name: "openwrt_22_03_safe",
			files: map[string]string{
				"etc/os-release":      "NAME=\"OpenWrt\"\nVERSION=\"22.03.5\"\nID=\"openwrt\"\n",
				"etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='22.03.5'\n",
			},
			wantMajor: 22,
			wantSafe:  true,
		},
		{
			name: "openwrt_23_05_safe",
			files: map[string]string{
				"etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.4'\n",
			},
			wantMajor: 23,
			wantSafe:  true,
		},
		{
			name: "openwrt_snapshot_unknown_safe",
			files: map[string]string{
				"etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='SNAPSHOT'\n",
			},
			wantMajor: 0,
			wantSafe:  true,
		},
		{
			name: "non_openwrt_debian_12_returns_zero_safe",
			files: map[string]string{
				"etc/os-release":     "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n",
				"etc/debian_version": "12.7\n",
			},
			wantMajor: 0,
			wantSafe:  true,
		},
		{
			name: "non_openwrt_ubuntu_20_04_returns_zero_safe",
			files: map[string]string{
				"etc/os-release": "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"20.04\"\n",
			},
			wantMajor: 0,
			wantSafe:  true,
		},
		{
			name:      "empty_root",
			files:     map[string]string{},
			wantMajor: 0,
			wantSafe:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := mkRoot(tc.files)
			if got := sysinfo.OpenWrtMajorVersionAt(root); got != tc.wantMajor {
				t.Fatalf("OpenWrtMajorVersionAt() = %d, want %d", got, tc.wantMajor)
			}
			if got := sysinfo.IsOpenWrtUjailSafeAt(root); got != tc.wantSafe {
				t.Fatalf("IsOpenWrtUjailSafeAt() = %v, want %v", got, tc.wantSafe)
			}
		})
	}
}

func TestOpenWrtMajorVersionConcurrency(t *testing.T) {
	t.Parallel()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			major := sysinfo.OpenWrtMajorVersion()
			safe := sysinfo.IsOpenWrtUjailSafe()
			if runtime.GOOS != "linux" && (major != 0 || !safe) {
				t.Errorf("non-linux got major=%d safe=%v, want 0/true", major, safe)
			}
			if safe != !sysinfo.IsLegacyOpenWrtUjailMajor(major) {
				t.Errorf("inconsistent major=%d safe=%v", major, safe)
			}
		})
	}
	wg.Wait()
}
