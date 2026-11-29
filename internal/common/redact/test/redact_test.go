// 文件职责：验证 redact.MaskURL 对订阅链接中 BasicAuth 凭据、公网 IPv4/IPv6 段、查询密钥及多字节 UTF-8 域名的脱敏保护。
package redact_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"singctl/internal/common/redact"
)

func TestMaskURL_TableDriven(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		forbid   []string
	}{
		{"", "未配置", nil}, {"just-a-secret-token", "***", nil}, {"https://", "***", nil},
		{"https://admin:my_super_secret_token@intranet/api/sub", "", []string{"admin", "my_super_secret_token", "/api/sub"}},
		{"https://203.0.113.45:8443/sub/secret_key", "https://203.***.***.***:8443/***", []string{"113.45", "secret_key"}},
		{"https://[2001:db8::dead:beef]:8443/sub?token=abc123", "https://[***]:8443/***", []string{"dead", "beef", "abc123"}},
		{"https://订阅节点.example.com/api/v1?token=secret", "", []string{"节点", "secret"}},
	} {
		got := redact.MaskURL(tc.in)
		if !utf8.ValidString(got) || (tc.want != "" && got != tc.want) {
			t.Fatalf("MaskURL(%q)=%q want %q", tc.in, got, tc.want)
		}
		for _, bad := range tc.forbid {
			if strings.Contains(got, bad) {
				t.Fatalf("MaskURL(%q) leaked %q", tc.in, bad)
			}
		}
	}
}
