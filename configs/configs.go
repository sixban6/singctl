package configs

import _ "embed"

// DefaultGroupsYAML embeds the starter /etc/singctl/groups.yaml template.
//
//go:embed groups.yaml
var DefaultGroupsYAML []byte

// DefaultAppCatalogYAML embeds the built-in declarative audit app classification catalog.
//
//go:embed app_catalog.yaml
var DefaultAppCatalogYAML []byte

// ClientConfigYAML is the concise client-only singctl.yaml template (without server section).
var ClientConfigYAML = []byte(`subs:
  - name: "main"                              # 订阅名称 (多订阅时必填)
    url: ""                                   # 你VPN订阅地址
    skip_tls_verify: false                    # 是否跳过TLS验证
    remove-emoji: true
    # include: ""                             # (可选) 仅保留匹配正则的节点 (如 "HK|SG|JP")
    # exclude: ""                             # (可选) 剔除匹配正则的节点 (如 "剩余|到期|官网|流量")
    # rename:                                 # (可选) 按正则顺序批量重命名节点
    #   - {match: " Premium$", replace: ""}
  # 多订阅示例 (可选):
  # - name: "backup"
  #   url: "https://example.com/subscription"
  #   skip_tls_verify: false
  #   remove-emoji: true

github:
  mirror_url: "https://gh-proxy.com"            # GitHub镜像地址,用于加速

hy2:
  up: 20                                         # Hysteria2 上行带宽 (Mbps)
  down: 200                                      # Hysteria2 下行带宽 (Mbps)

dns:                                             # (可选) 客户端本地防劫持 DNS (AdGuard Home) 配置
  enabled: true                                  # 是否启用本地 AdGuard Home 接管 dns_local
  dns_port: 5353                                 # 本地 DNS 监听端口 (仅绑定 127.0.0.1)
  web_port: 3000                                 # Web 管理面板端口 (仅绑定本机局域网 IP)
  username: "root"                               # 管理面板账号 (安装时可自定义，回车默认 root)
  password: ""                                   # 管理面板密码 (留空首次安装自动生成随机强密码)

gateway:                                         # (可选) 客户端网关部署模式配置
  mode: "main"                                   # "main" (默认主路由模式) | "side" (旁路由单臂网关模式)
  # work_mode: "auto"                            # "auto" (有订阅=代理, 无订阅=审计) | "audit" | "proxy" | "delegated" (主路由纯网关直通托管给旁路由)
  main_router_ip: ""                             # (旁路由模式必填) 上级主路由/网关 IP，例如 "192.168.1.1"
  # side_router_ip: ""                           # (主路由旁路由托管模式可选) 局域网旁路由 IP，例如 "192.168.1.2"
  # side_router_failover: true                   # (旁路由托管默认 true) 旁路由连续失联时自动摘除策略路由回退主路由直连
  # modem_ip: ""                                 # (可选) 指定上游光猫私网 IPv4 地址（留空自动探测）
  # lan_iface: ""                                # (可选) 指定单臂局域网网卡名，留空自动探测
  ipv6_mode: "off"                               # "off" (纯 IPv4) | "cn_only" (推荐：国内原生 IPv6 + 海外 0ms 静音 AAAA 防泄漏) | "full" (全量双栈；旁路由自动保持 off)

tailscale:                                      # (可选) Tailscale 部署配置
  auth_key: ""                                  # (可选) Tailscale 授权密钥。默认是: ""
  subnets: ""                                   # (可选) 配置通告的子网，默认为空，程序会自动获取
  use_build: false                              # (可选) 是否使用singbox内置的TailScale。默认：false, 不启用
  # snat_subnet_routes: false                   # (可选) 子网回程 SNAT 伪装。留空自动按网关模式决定：旁路由(side)默认 true，主路由(main)默认 false
  # accept_routes: false                        # (可选) 是否接收其他 Tailscale 节点通告的远端路由（--accept-routes）；纯应急 client 节点可显式设为 false

watchdog:                                      # (可选) 看门狗守护进程配置 (singctl dm)
  interval: 180                                 # 检查间隔(秒), 默认 180
  confirm_wait: 30                              # 检测失败后二次确认等待(秒), 默认 30
  max_restarts: 3                               # 每小时最大自动重启次数, 默认 3
  sub_sync_interval: 600                        # 订阅节点变化自动无感同步间隔(秒), 默认 600 (10分钟; 设为 -1 关闭)
  # preserve_manual_config: true                # 刷新订阅或更新版本时是否自动保留 config.json 手动修改, 默认 true
  # auto_start: true                            # 是否开启路由器开机自启动与掉电恢复, 默认 true (可在 WebUI 系统与维护页一键开关)
  # failover:                                   # (可选) 策略组自动故障切换配置 (默认开启, 可在 WebUI 看门狗页可视化配置)
  #   enabled: true                             # 是否启用故障切换与恢复回切, 默认 true
  #   groups: ["Proxy", "AI", "#VPS"]           # 默认仅守护活跃核心组 (不含底层闲置单节点池 #Nodes)
  #   patrol_interval: 300                      # 巡检间隔(秒), 默认 300 (5分钟)
  #   probe_timeout_ms: 5000                    # 单次探测超时(毫秒), 默认 5000
  #   confirm_retries: 2                        # 切备前阶梯复测次数, 默认 2 (5s -> 8s 退避防抖动)
  #   failback_cooldown: 180                    # 切备后自动回切冷却期(秒), 默认 180 (设为 -1 关闭自动回切)

# custom_rules:                                 # (可选) 自定义策略组、路由与 DNS 规则注入扩展
#   outbounds:                                  # 按 tag 定制或过滤策略组候选节点池与测速参数
#     - tag: "#Auto"
#       include: "香港|HK|Hong Kong|台灣|台湾|TW|Taiwan|獅城|新加坡|SG|Singapore|日本|JP|Japan"
#       exclude: "美國|美国|US|德國|德国|英國|英国|澳門|澳门"
#       interval: "3m"
#       tolerance: 80
#       interrupt_exist_connections: false
#   route:
#     - action: route
#       domain_suffix: [example.com, internal.example.org]
#       outbound: "#DC"
#   dns:
#     - domain_suffix: [example.com, internal.example.org]
#       server: dns_local

# firewall:                                     # (可选) nftables inet security 防火墙加固自定义配置
#   mode: "standard"                            # standard (高危端口诱捕+黑段封禁) | minimal (极简黑名单)
#   ban_timeout_days: 7                         # 动态黑名单封禁天数 (1~30)
#   ping_limit_per_sec: 10                      # ICMP Ping 每秒限速阈值 (1~100)
#   whitelist:                                  # 自定义放行 IP/CIDR 白名单
#     - "203.0.113.10"

# audit:                                        # (可选) 客户端局域网设备流量审计与防 PCDN 配置
#   pcdn_block: true                            # 默认开启内置防 PCDN 规则集拦截 (设为 false 可关闭)
#   direct_devices: ["192.168.1.50"]            # (可选) 禁止走海外代理的局域网设备 IP 列表 (全部流量强制走 Direct 直连)
#   profile_merge:                              # (可选) 跨 IP 漂移可逆自动合并引擎（应对 iOS/Android 随机 MAC 轮换）
#     enabled: true                             # 默认开启
#     auto_threshold: 88                        # 自动合并置信度阈值 (75~98, 默认 88%; 70%~(阈值-1) 进入人工确认推荐)
#     policy_follow: true                       # 高置信度合并时自动跟随继承同网段 Tailscale 白/黑名单与禁出海策略（冲突/拆分时自动撤销）
#     policy_threshold: 90                      # 策略自动跟随置信度门槛 (85~98, 默认 90%)
#   whitelist:                                  # 信任放行域名后缀或 IP/CIDR 白名单
#     - "sync.example.com"
#   throttles:                                  # 单目标上行限速防爆列表 (不断网封顶)
#     - target: "iot-cloud.example.com"
#       port: 443
#       rate_kbps: 5

# traffic_routing:                              # (可选) 客户端「智能分流开关中心」预设覆盖 (建议在 WebUI 面板可视化切换)
#   presets:
#     openai:
#       enabled: true
#       outbound: "#VPS"
#     apple:
#       enabled: false
`)

// ServerConfigYAML is the concise server-only singctl.yaml template (only server section).
var ServerConfigYAML = []byte(`server: # 服务器部署配置
  node_tag: "" # (可选) 节点地区/代号 (例如: los, sg, hk)，留空自动根据公网 IP 智能识别
  node_domain: "node.example.com" # 你的域名（用于 SubHub 订阅与 Hysteria 2）
  # hy2_port: 443 # (可选) Hysteria 2 (UDP) 对外监听与订阅端口，默认 443；NAT 小鸡可指定独立 UDP 端口 (如 11501)
  # vless_port: 443 # (可选) VLESS Reality (TCP) 与 HTTPS 网关对外监听与订阅端口，默认 443；NAT 小鸡可指定独立 TCP 端口 (如 11502)
  substore_domain: "" # (可选) 订阅聚合专属域名，留空默认使用 node_domain
  server_ip: "" # (可选) 公网 IP 地址（未填自动探测用于申请 Let's Encrypt 原生 IP 证书）
  cf_dns_key: "your_cloudflare_api_token" # 你的 Cloudflare API Token
  sni: "" # (可选) Reality SNI 伪装域名。默认: swdist.apple.com
  # web_admin: # (可选) 服务端专属管理后台 (通过 Caddy HTTPS 自动反代，免开公网端口)
  #   enabled: true
  #   port: 8092
  #   path: "" # (留空首次部署自动生成随机安全路径如 /sr/k9X2Mn8Pq4Rw7T1Z)
  #   username: "singctl"
  #   password: "" # (留空首次部署自动生成高强度随机密码)
  # warp_routing: # (可选) 服务端 WARP 智能分流策略 (可在 WebUI WARP 分流中心可视化管理)
  #   mode: "split" # split | global_warp | bypass
  #   presets:
  #     reddit: true
  #     hk_edu: true
  #   warp_domains: ["example.com"]
  #   warp_cidrs: ["198.51.100.0/24"]
`)
