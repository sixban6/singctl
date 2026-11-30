//go:build lite

// 文件职责：在 -tags lite 纯客户端精简版中直接复用客户端配置模板作为 DefaultConfigYAML，避免重复嵌入完整服务端配置。
package configs

// DefaultConfigYAML aliases ClientConfigYAML in -tags lite pure-client builds.
var DefaultConfigYAML = ClientConfigYAML
