// 文件职责：为上游依赖 github.com/sixban6/singgen 提供零额外依赖的 stdlib encoding/json 轻量替代层，彻底剥离 goccy/go-json 反射 VM 与 encoding/json/v2 体积膨胀。
package json

import (
	"bytes"
	stdjson "encoding/json"
)

// RawMessage aliases standard library encoding/json.RawMessage.
type RawMessage = stdjson.RawMessage

type encodeConfig struct {
	disableHTMLEscape bool
}

// EncodeOptionFunc configures JSON marshaling behavior.
type EncodeOptionFunc func(*encodeConfig)

// DisableHTMLEscape disables HTML escaping (<, >, &) during marshaling.
func DisableHTMLEscape() EncodeOptionFunc {
	return func(cfg *encodeConfig) {
		cfg.disableHTMLEscape = true
	}
}

// Marshal delegates to encoding/json.Marshal.
func Marshal(v any) ([]byte, error) {
	return stdjson.Marshal(v)
}

// MarshalIndent delegates to encoding/json.MarshalIndent.
func MarshalIndent(v any, prefix, indent string) ([]byte, error) {
	return stdjson.MarshalIndent(v, prefix, indent)
}

// Unmarshal delegates to encoding/json.Unmarshal.
func Unmarshal(data []byte, v any) error {
	return stdjson.Unmarshal(data, v)
}

// Valid delegates to encoding/json.Valid.
func Valid(data []byte) bool {
	return stdjson.Valid(data)
}

// MarshalWithOption marshals v with optional HTML escaping control and no trailing newline.
func MarshalWithOption(v any, opts ...EncodeOptionFunc) ([]byte, error) {
	return marshalWithOpts(v, "", "", false, opts...)
}

// MarshalIndentWithOption marshals v with indentation, optional HTML escaping control, and no trailing newline.
func MarshalIndentWithOption(v any, prefix, indent string, opts ...EncodeOptionFunc) ([]byte, error) {
	return marshalWithOpts(v, prefix, indent, true, opts...)
}

func marshalWithOpts(v any, prefix, indent string, useIndent bool, opts ...EncodeOptionFunc) ([]byte, error) {
	var cfg encodeConfig
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	var buf bytes.Buffer
	enc := stdjson.NewEncoder(&buf)
	enc.SetEscapeHTML(!cfg.disableHTMLEscape)
	if useIndent {
		enc.SetIndent(prefix, indent)
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
