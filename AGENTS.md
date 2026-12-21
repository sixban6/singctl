# SingCtl AI Agent Mandatory Rules

## Project
`singctl` 是一个基于 Go 语言开发（含内置前端 Web UI）的 OpenWrt/Linux 路由器 `sing-box` 纯 TProxy 透明代理控制平面，统一编排 `nftables`/`iptables` 防火墙、`ujail` 沙箱隔离、AdGuard Home/SmartDNS 切换与 Tailscale 规则，通过 `go build` 编译为单二进制文件部署后，经由 CLI 子命令或内置 Web 面板即可启动运行。

## Done means（完成标准）

每次在本仓库执行任务（开发、测试、文档、真机部署或上传 GitHub）前，必须严格遵守 `.agent/rules/` 目录下的全部红线规则：

@[敏感数据脱敏与 GitHub 提交铁律](./.agent/rules/01-security-and-github-sanitization.md)

@[线上与软路由零断网防锁死铁律](./.agent/rules/02-zero-downtime-live-ops.md)

@[代码质量与发布测试门禁准则](./.agent/rules/03-code-quality-and-release-gates.md)

@[对标 sing-box 模块化架构与防劣化铁律](./.agent/rules/04-singbox-architecture-principles.md)

@[WebUI 页面流畅、首屏秒开与热路径零卡顿铁律](./.agent/rules/05-ui-smoothness-and-hotpath-latency.md)

