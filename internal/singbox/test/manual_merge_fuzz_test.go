// 文件职责：针对三路合并执行 Fuzz 模糊测试，确保任意畸形输入不 panic 且输出合法 JSON。
package singbox_test

import (
	"encoding/json"
	"strings"
	"testing"

	"singctl/internal/singbox"
)

func FuzzMergeManualConfig(f *testing.F) {
	f.Add(
		`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"action":"sniff"}]}}`,
		`{"log":{"level":"debug"},"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"my-socks","server":"127.0.0.1","server_port":1080}],"route":{"rules":[{"action":"sniff"},{"domain":["example.com"],"outbound":"my-socks"}]}}`,
		`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"Proxy","outbounds":["direct"]}],"route":{"rules":[{"action":"sniff"}]}}`,
	)
	f.Add(`{}`, `{"inbounds":"not-a-slice","outbounds":[null,123,{"tag":""}]}`, `{"inbounds":[],"outbounds":[]}`)
	f.Fuzz(func(t *testing.T, baseJSON, curJSON, freshJSON string) {
		out, _, err := singbox.MergeManualConfig(baseJSON, curJSON, freshJSON)
		if err != nil {
			return
		}
		var freshObj map[string]any
		if json.Unmarshal([]byte(freshJSON), &freshObj) == nil && freshObj != nil && strings.TrimSpace(out) != "" {
			var outObj map[string]any
			if uErr := json.Unmarshal([]byte(out), &outObj); uErr != nil {
				t.Fatalf("MergeManualConfig produced invalid JSON %q: %v", out, uErr)
			}
		}
	})
}
