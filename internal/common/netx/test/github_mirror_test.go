// 文件职责：测试 GitHub 规则集与资源下载的镜像候选地址构造（优先用户配置镜像、幂等防重复前缀、非 GitHub 直连与防注入）。
package netx_test

import (
	"slices"
	"testing"

	"singctl/internal/common/netx"
)

func TestBuildGitHubDownloadCandidates(t *testing.T) {
	for _, tc := range []struct {
		raw, mirror string
		want        []string
	}{
		{"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt", "https://gh-proxy.com/", []string{"https://gh-proxy.com/https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"}},
		{"https://github.com/example/rules/raw/main/ad.srs", "https://mirror.example.com", []string{"https://mirror.example.com/https://github.com/example/rules/raw/main/ad.srs", "https://github.com/example/rules/raw/main/ad.srs"}},
		{"https://gh-proxy.com/https://raw.githubusercontent.com/a/b/main/c.srs", "https://gh-proxy.com", []string{"https://gh-proxy.com/https://raw.githubusercontent.com/a/b/main/c.srs"}},
		{"https://anti-ad.net/anti-ad-for-smartdns.conf", "https://gh-proxy.com", []string{"https://anti-ad.net/anti-ad-for-smartdns.conf"}},
		{"https://raw.githubusercontent.com/a/b/main/c.srs", "https://github.com", []string{"https://raw.githubusercontent.com/a/b/main/c.srs"}},
	} {
		if got := netx.BuildGitHubDownloadCandidates(tc.raw, tc.mirror); !slices.Equal(got, tc.want) {
			t.Fatalf("(%q,%q)=%v want %v", tc.raw, tc.mirror, got, tc.want)
		}
	}
}
