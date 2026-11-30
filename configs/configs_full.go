//go:build !lite

// 文件职责：在标准完整版中嵌入包含服务端与客户端完整字段注释的 singctl.yaml 默认模板。
package configs

import _ "embed"

// DefaultConfigYAML embeds the full singctl.yaml template.
//
//go:embed singctl.yaml
var DefaultConfigYAML []byte
