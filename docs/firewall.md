# 防火墙加固 (Firewall Hardening)

命令前缀：`singctl fw` / `singctl firewall`

> **平台限制**：仅适用于 **Linux / OpenWrt**，需要 root 权限。

一键部署独立的安全护盾（优先 `nftables` `table inet security`，在 OpenWrt 21.02 / `fw3` 等无 `nft` 固件上自动切换 1:1 等价的 **`iptables` + `ip6tables` + `ipset`** `SINGCTL_SECURITY` 独立隔离链），屏蔽高危扫描端口并动态关押恶意探测源，同时内置多级防锁死机制与开机自启；卸载或禁用时整表/隔离链干净清理，不影响 OpenWrt `fw4`/`fw3`、`sing-box` 透明代理或其它既有表。

---

## 命令详解

### `singctl fw enable` — 启用防火墙规则

启用安全拦截规则并设置开机自启（OpenWrt 自动写入 `/etc/init.d/singctl-firewall`，systemd 发行版注册独立单元）。

```bash
singctl fw enable
```

**效果**：
- 自动识别 OpenSSH（`sshd_config`）与 OpenWrt Dropbear（`/etc/config/dropbear`）监听中的 SSH 端口并自动豁免，防止远程管理锁死
- 默认信任 RFC1918 局域网段、`100.64.0.0/10`（Tailscale）、回环及隧道接口（`lo`、`tailscale0`、`wg*`、`tun*`）与当前操作源 IP
- 在 `standard` 模式下启用常见高危端口诱捕（含 IPv4 + IPv6 双栈），触发探测即自动关押进 `blocklist_ip4` / `blocklist_ip6` 动态黑名单（默认 7 天）
- **模板 v3（标准规范路径 `/etc/singctl/sec_block.nft`，自动迁移清理旧路径 `/etc/sing-box/sec_block.nft`）**：自动识别真实 SSH 端口并在 `inet security` 表启用双层新建连接防护：
  - **小时级速率桶**（`ssh_rate_v4` / `ssh_rate_v6`，桶记录空闲 `2h` 过期）：默认每小时 `20` 次、突发 `15`；一旦超限即关押进动态黑名单 `blocklist_ip4` / `blocklist_ip6`（按 `ban_timeout_days` 封禁，默认 `7` 天），白名单与已建立连接豁免。
  - **每日累计上限**（`ssh_daily_v4` / `ssh_daily_v6`，桶记录 `24h` 过期）：默认单 IP 每日 `64` 次、突发 `24`（公式 `clamp(limit*3/8, min(limit, 8), 32)`），拦截每小时仅数次的慢速字典扫描；超限同样关押进 `blocklist_ip4` / `blocklist_ip6`（默认 `7` 天），设为 `-1` 可显式关闭。
  - **动态封禁重启持久化**：将剩余有效期 `> 24h` 的动态封禁条目按**真实剩余 TTL**（而非重置满 7 天）原子持久化至 `/etc/singctl/sec_bans_state.nft`（权限 `0600`），`singctl-firewall.service` 通过 `ExecStartPost=-` 容错加载（不阻塞主表启动）。
- **iptables 兜底同步加固**：补齐独立桶名 `singctl_ssh_day_v4` / `singctl_ssh_day_v6` 每日上限规则，并修复小时规则复用同名 hashlimit 导致的二次计桶问题。
- 拦截内置高危恶意威胁网段（`blocklist_ip4_forever` / `blocklist_ip6_forever`）
- 与 `fail2ban` 加固联动：`singctl` 服务端部署时自动安装并托管 `fail2ban`（Debian/Ubuntu 无 `auth.log` 时自动装配 `python3-systemd` + systemd backend），生成以下基线并验证内核跳转链生效：
  - `[sshd]` 默认 `mode = aggressive`、`findtime = 6h`、`maxretry = 5`、`bantime = 24h`、`bantime.increment = true`、`bantime.factor = 1`（避免与公式 `1<<ban.Count` 二次乘算）、`bantime.maxtime = 30d`；遇到旧版 fail2ban（`< 0.11`）时自动降级关闭 `bantime.increment` 并保留其余策略。
  - 同步写入 `/etc/fail2ban/fail2ban.d/99-singctl-db.local`（`dbpurgeage = 35d`），防止上游默认 `1d` 提前清库令累犯递增失效。
  - `[recidive]` 自适应日志源：文件存在则走 `/var/log/fail2ban.log`，`SYSLOG`/`SYSTEMD-JOURNAL` 则走 `backend = systemd` + `journalmatch = _SYSTEMD_UNIT=fail2ban.service`，均不可用时优雅跳过并告警（不引发启动崩溃）；默认仅封 SSH 端口保留 `443` 救生口，可按需开启 `fail2ban_recidive_all_ports: true`。
  - 可通过 `fw reconcile --peer-ip <IP>` / `fw sync-f2b --peer-ip <IP>` 重复传入舰队对端节点 IP，同步写入防火墙白名单与 `fail2ban` `ignoreip` 防互锁。

---

### `singctl fw disable` — 禁用防火墙规则

移除所有由 singctl 添加的安全规则并取消自启配置。

```bash
singctl fw disable
```

---

## WebUI 可视化管控（网络与组网 → 防火墙加固）

除 CLI 外，路由器 WebUI 提供 4 层可视化安全中心：
1. **三态健康探测与实时 KPI**：核验内核规则生效态、开机自启态及漂移状态，实时展示累计拦截包数/流量、`blocklist_ip4` / `blocklist_ip6` 动态关押数、永久威胁段数与防锁死豁免状态。
2. **防自锁预检与热重载**：展示自动识别的 SSH 端口、核心豁免服务端口与共存内核表；支持切换 `standard`（标准防扫描）/ `minimal`（轻量仅黑名单），**热重载时保留当前在线的 7 天动态黑名单**（`preserveDynamic`）。
3. **3 标签规则治理**：
   - **封禁名单**：支持按 IPv4/IPv6 动态、永久黑段过滤与服务端分页检索，支持一键解封、手动封禁及清空动态黑名单（拒绝私网、Tailscale、公共 DNS、过宽网段与当前访问源 IP）。
   - **分级白名单**：区分内置防锁死白名单（锁定保护）、配置持久化白名单、内核历史附加项，支持一键放行当前访问者 IP。
   - **受保护端口与参数**：可微调动态封禁超时（1～30 天）、ICMP Ping 限速（1～100/秒）及自定义诱捕端口（SSH 与核心业务端口禁止误选）。
4. **实时日志与规则透视**：抽屉式查看已剥离本地 WAN 目的 IP（`DST=`）的 `[NFT]` 拦截日志，并支持大集合折叠后的 `table inet security` 规则骨架只读预览。

---

### `singctl fw status` / `reconcile` / `sync-f2b` — 漂移巡检与自动对齐

```bash
# 查看规则文件、systemd 单元、模板版本/SHA-256 与 SSH 速率规则状态
singctl fw status

# 自动重建丢失/漂移的 /etc/singctl/sec_block.nft 并激活开机自启
singctl fw reconcile

# 将 fail2ban sshd 监狱端口、ignoreip 白名单与内核 nft/iptables 链对齐并验证
singctl fw sync-f2b
```

---

## `singctl.yaml` 持久化配置示例

以下为客户端/服务端 `firewall` 可选配置段（所有示例地址均为 RFC 5737 测试占位段，`singctl` 以 `0600` 权限落盘）：

```yaml
firewall:
  mode: standard          # standard（高危端口诱捕 + 黑名单 + SSH 速率封禁）| minimal（仅黑名单）
  ban_timeout_days: 7     # 动态黑名单封禁天数 (1~30)
  ping_limit_per_sec: 10  # ICMP Echo 限速 (1~100 / 秒)
  ssh_rate_limit: true                # 是否在真实 SSH 端口启用速率封禁（默认 true）
  ssh_rate_per_hour: 20               # 单 IP 每小时允许新建 SSH 连接阈值 (5~600)
  ssh_rate_burst: 15                  # 单 IP 每小时 SSH 突发配额 (3~100)
  ssh_daily_limit: 64                 # 单 IP 每日累计新建 SSH 连接上限 (10~2000, 默认 64, 设为 -1 关闭)
  fail2ban_mode: "aggressive"         # normal | aggressive | ddos | extra
  fail2ban_findtime: "6h"             # 失败统计窗口
  fail2ban_maxretry: 5                # 窗口内最大失败次数 (2~50)
  fail2ban_bantime: "24h"             # 首次封禁时长
  fail2ban_increment: true            # 累犯递增 (factor=1, maxtime=30d; 旧版自动降级)
  fail2ban_recidive: true             # 启用 recidive 累犯监狱 (7d 内 3 次封 30d)
  fail2ban_recidive_all_ports: false  # false=仅封 SSH 端口保留 443 救生口
  # protected_ports: [20, 21, 22, 23, 25, 110, 465, 587, 993, 995, 1433, 1434, 1521, 3306, 3389, 6379]
  whitelist:
    - "203.0.113.10"
  extra_forever_ban:
    - "198.51.100.0/24"
```
