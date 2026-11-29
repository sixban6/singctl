// 文件职责：提供零外部依赖的 URL 敏感信息脱敏纯函数（剥离认证口令、隐藏公网 IP 段与路径 Token 并保持合法 UTF-8）。
package redact

import (
	"net"
	"strings"
)

func MaskURL(rawURL string) string {
	if rawURL == "" {
		return "未配置"
	}
	schemeIdx := strings.Index(rawURL, "://")
	if schemeIdx < 0 {
		return "***"
	}
	scheme, authority := rawURL[:schemeIdx+3], rawURL[schemeIdx+3:]
	if authority == "" {
		return "***"
	}
	for _, sep := range []byte{'/', '?', '#'} {
		if idx := strings.IndexByte(authority, sep); idx >= 0 {
			authority = authority[:idx]
		}
	}
	if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
		authority = authority[atIdx+1:]
	}
	if authority == "" {
		return "***"
	}
	host, portSuffix := authority, ""
	if h, p, err := net.SplitHostPort(authority); err == nil && h != "" {
		host, portSuffix = h, ":"+p
	}
	hostClean := strings.Trim(host, "[]")
	if ip := net.ParseIP(hostClean); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			parts := strings.Split(v4.String(), ".")
			return scheme + parts[0] + ".***.***.***" + portSuffix + "/***"
		}
		return scheme + "[***]" + portSuffix + "/***"
	}
	maskWord := func(s string) string {
		if runes := []rune(s); len(runes) > 1 {
			return string(runes[0]) + strings.Repeat("*", len(runes)-1)
		}
		return ""
	}
	if domainParts := strings.Split(hostClean, "."); len(domainParts) >= 2 {
		if m := maskWord(domainParts[0]); m != "" {
			domainParts[0] = m
		}
		return scheme + strings.Join(domainParts, ".") + portSuffix + "/***"
	}
	if m := maskWord(hostClean); m != "" {
		return scheme + m + portSuffix + "/***"
	}
	return scheme + "***" + portSuffix + "/***"
}
