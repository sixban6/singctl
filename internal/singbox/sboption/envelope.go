// 文件职责：实现 sboption 各层配置结构体的 Extra 未知字段无损捕获、合并序列化与零反射深拷贝辅助函数。
package sboption

import (
	"bytes"
	"encoding/json"
	"fmt"
)

func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func parseMap[T any](m map[string]any) (T, error) {
	var zero, out T
	b, err := json.Marshal(m)
	if err != nil {
		return zero, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return zero, err
	}
	return out, nil
}

func CloneRawMap(src map[string]json.RawMessage) map[string]json.RawMessage {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]json.RawMessage, len(src))
	for k, v := range src {
		dst[k] = bytes.Clone(v)
	}
	return dst
}

func unmarshalEnvelope(data []byte, typedTarget any, knownKeys map[string]bool, extra *map[string]json.RawMessage) error {
	if err := json.Unmarshal(data, typedTarget); err != nil {
		return err
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return err
	}
	for k := range knownKeys {
		delete(rawMap, k)
	}
	if len(rawMap) > 0 {
		*extra = rawMap
	} else {
		*extra = nil
	}
	return nil
}

func marshalEnvelope(typedVal any, knownKeys map[string]bool, extra map[string]json.RawMessage) ([]byte, error) {
	baseBytes, err := json.Marshal(typedVal)
	if err != nil || len(extra) == 0 {
		return baseBytes, err
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &merged); err != nil {
		return nil, err
	}
	if merged == nil {
		merged = make(map[string]json.RawMessage, len(extra))
	}
	for k, v := range extra {
		if !knownKeys[k] && len(v) > 0 {
			merged[k] = v
		}
	}
	return json.Marshal(merged)
}

func CanonicalJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var norm any
	if err := json.Unmarshal(raw, &norm); err != nil {
		return "", err
	}
	out, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func PrettyBytes(raw []byte) (string, error) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return "", fmt.Errorf("pretty: invalid JSON: %w", err)
	}
	return buf.String(), nil
}
