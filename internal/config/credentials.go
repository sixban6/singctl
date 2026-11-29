// 文件职责：负责服务端/网关面板的密码哈希（bcrypt）、常量时间校验、高熵随机 Token/管理路径与随机密码生成。
package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"strings"
)

func IsHashedPassword(secret string) bool {
	t := strings.TrimSpace(secret)
	return strings.HasPrefix(t, "$2a$") || strings.HasPrefix(t, "$2b$") || strings.HasPrefix(t, "$2y$")
}
func HashPassword(plain string) (string, error) {
	trimmed := strings.TrimSpace(plain)
	if trimmed == "" {
		return "", fmt.Errorf("password cannot be empty")
	}
	if IsHashedPassword(trimmed) {
		return trimmed, nil
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(trimmed), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hashed), nil
}
func VerifyPassword(stored, candidate string) bool {
	stored = strings.TrimSpace(stored)
	if stored == "" || candidate == "" {
		return false
	}
	if IsHashedPassword(stored) {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(candidate)) == nil
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(candidate)) == 1
}
func DeriveGatewayToken(adminPath string) string {
	p := strings.TrimSuffix(strings.TrimSpace(adminPath), "/")
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	mac := hmac.New(sha256.New, []byte("singctl-caddy-gateway-v1"))
	_, _ = mac.Write([]byte(p))
	return hex.EncodeToString(mac.Sum(nil))
}
func randomTokenFromCharsets(length, minLen int, upper, lower, digits string) string {
	length = max(length, minLen)
	all := upper + lower + digits
	buf := make([]byte, length)
	buf[0] = upper[cryptoRandInt(len(upper))]
	buf[1] = lower[cryptoRandInt(len(lower))]
	buf[2] = digits[cryptoRandInt(len(digits))]
	for i := 3; i < length; i++ {
		buf[i] = all[cryptoRandInt(len(all))]
	}
	for i := length - 1; i > 0; i-- {
		j := cryptoRandInt(i + 1)
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf)
}
func GenerateAdminToken(length int) string {
	return randomTokenFromCharsets(length, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789")
}
func GenerateRandomAdminPath() string { return "/sr/" + GenerateAdminToken(24) }
func GenerateSecurePassword(length int) string {
	return randomTokenFromCharsets(length, 8, "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789")
}
func cryptoRandInt(n int) int {
	if n <= 0 {
		return 0
	}
	b := make([]byte, 1)
	for {
		_, _ = rand.Read(b)
		if val := int(b[0]); val < 256-(256%n) {
			return val % n
		}
	}
}
