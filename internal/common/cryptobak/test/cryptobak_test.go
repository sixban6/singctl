// 文件职责：验证 cryptobak 灾备快照信封的 PBKDF2-HMAC-SHA256 + AES-256-GCM 加解密、AAD 防降级与防篡改边界。
package cryptobak_test

import (
	"encoding/json"
	"strings"
	"testing"

	"singctl/internal/common/cryptobak"
)

func TestEncryptAndDecrypt_RoundTripAndTamperRejection(t *testing.T) {
	type sampleBundle struct {
		Version     string            `json:"version"`
		SingctlYAML string            `json:"singctlYaml"`
		Keys        map[string][]byte `json:"keys"`
	}
	orig := sampleBundle{Version: "1.20.0", SingctlYAML: "server:\n  node_domain: node.example.com\n", Keys: map[string][]byte{"node1": []byte("dummy-test-key")}}
	_, errShort := cryptobak.Encrypt("SINGCTL-BAK-V1", "short", orig)
	rawEnv, err := cryptobak.Encrypt("SINGCTL-BAK-V1", "StrongPassphrase!2026", orig)
	got, errDec := cryptobak.Decrypt[sampleBundle]("SINGCTL-BAK-V1", "StrongPassphrase!2026", rawEnv)
	if errShort == nil || err != nil || strings.Contains(string(rawEnv), "node.example.com") || strings.Contains(string(rawEnv), "dummy-test-key") || errDec != nil || got.SingctlYAML != orig.SingctlYAML || string(got.Keys["node1"]) != "dummy-test-key" {
		t.Fatal("encrypt/decrypt failed")
	}
	var tampered cryptobak.Envelope
	_ = json.Unmarshal(rawEnv, &tampered)
	tampered.Iterations = 100
	lowIterBytes, _ := json.Marshal(tampered)
	for _, tc := range []struct {
		fmt, pass string
		raw       []byte
	}{{"SINGCTL-BAK-V1", "WrongPassphrase!9999", rawEnv}, {"SINGCTL-CLIENT-BAK-V1", "StrongPassphrase!2026", rawEnv}, {"SINGCTL-BAK-V1", "StrongPassphrase!2026", []byte("{bad")}, {"SINGCTL-BAK-V1", "StrongPassphrase!2026", lowIterBytes}} {
		if _, err := cryptobak.Decrypt[sampleBundle](tc.fmt, tc.pass, tc.raw); err == nil {
			t.Fatalf("expected decrypt fail (%s,%s)", tc.fmt, tc.pass)
		}
	}
}
