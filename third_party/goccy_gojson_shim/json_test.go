// 文件职责：验证 goccy/go-json stdlib 轻量替代层在禁用 HTML 转义、缩进、合法性校验、反序列化与错误路径下的契约一致性。
package json_test

import (
	"strings"
	"testing"

	json "github.com/goccy/go-json"
)

func TestShimJSONCompat(t *testing.T) {
	payload := map[string]string{"url": "https://example.com?a=1&b=2"}

	raw, err := json.MarshalWithOption(payload, json.DisableHTMLEscape())
	if err != nil {
		t.Fatalf("MarshalWithOption: %v", err)
	}
	if got := string(raw); got != `{"url":"https://example.com?a=1&b=2"}` || strings.HasSuffix(got, "\n") {
		t.Fatalf("MarshalWithOption got %q", got)
	}

	indented, err := json.MarshalIndentWithOption(payload, "", "  ", json.DisableHTMLEscape())
	if err != nil {
		t.Fatalf("MarshalIndentWithOption: %v", err)
	}
	if got := string(indented); !strings.Contains(got, "https://example.com?a=1&b=2") || strings.Contains(got, `\u0026`) || strings.HasSuffix(got, "\n") {
		t.Fatalf("MarshalIndentWithOption got %q", got)
	}

	if !json.Valid(raw) || json.Valid([]byte("{broken")) {
		t.Fatal("Valid mismatch")
	}

	var decoded map[string]string
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded["url"] != payload["url"] {
		t.Fatalf("Unmarshal: err=%v got=%v", err, decoded)
	}

	var rm json.RawMessage = raw
	if len(rm) == 0 {
		t.Fatal("empty RawMessage")
	}

	if _, err := json.MarshalWithOption(make(chan int), json.DisableHTMLEscape()); err == nil {
		t.Fatal("expected marshal error for unsupported chan type")
	}
}
