# SingCtl 多节点全球舰队与软路由全自动闭环解说指南

> **适用人群**：拥有 **2 台及以上不同国家/地区 VPS**（例如美西 + 新加坡 + 日本），并且家里部署了 **OpenWrt 软路由（或全屋透明网关）**、出门使用 **5G 手机/笔记本**，希望彻底告别“每买一台新机器重复敲一堆命令、改一次密码到处复制粘贴订阅”的进阶玩家。

---

## 一、 核心架构：一主多从 + 软路由无感跟随

在多节点舰队架构中，我们把设备清晰划分为三个角色：**司令部（Master 主控 VPS）**、**前线节点（Worker 子节点 VPS）**、**终端消费者（家里软路由 + 随身手机/电脑）**。

```mermaid
flowchart TB
    subgraph Consumers["🏠 终端与家庭网关层 (永远只填同一条总订阅 URL)"]
        Router["📦 家里 OpenWrt 软路由<br/>singctl dm 看门狗每10分钟静默比对订阅指纹<br/>节点有变自动预校验热同步 · 平时零重启不断流"]
        Mobile["📱 出门在外 5G 手机 / 💻 笔记本<br/>Shadowrocket / Clash.Meta / Sing-Box"]
    end

    subgraph MasterVPS["👑 舰队主控 Master VPS (如美西 los · 203.0.113.10)"]
        MasterWeb["🖥️ 主控隐蔽 Web 驾驶舱 (全球舰队面板)"]
        FleetMgr["⚙️ 无 Agent 舰队引擎 (singctl fleet)<br/>清单: /etc/singctl/fleet.yaml (0600)<br/>专用密钥: /etc/singctl/fleet_keys/master_ed25519"]
        MasterSubHub["📡 统一聚合中心 SubHub<br/>合并: 主控本机节点 + fleet_san + fleet_sg + ..."]
        MasterProxy["⚡ 主控自身双协议代理<br/>(sec_los_hy2 / sec_los_vr)"]

        MasterWeb --> FleetMgr
        FleetMgr -->|"自动写入/清理节点"| MasterSubHub
        MasterProxy -.->|"本机节点"| MasterSubHub
    end

    subgraph Workers["🛰️ 全球工作子节点群 (零常驻监控 Agent · 零额外内存损耗)"]
        W1["🇺🇸 美西子节点 (san · 198.51.100.20)<br/>SSH 2222 免密 · sec_san_hy2 / vr"]
        W2["🇸🇬 新加坡子节点 (sg · 192.0.2.30)<br/>裸机一键开荒 · SSH 2222 免密 · sec_sg_hy2 / vr"]
        W3["🇯🇵 新增日本裸机 (jp · 203.0.113.99)<br/>初始 22 端口密码 ➔ 自动加固为 2222 免密"]
    end

    Consumers ==>|"HTTPS 拉取唯一总订阅"| MasterSubHub
    FleetMgr ==>|"按需并发 SSH (13~180ms 海外千兆直连)"| W1
    FleetMgr ==>|"按需并发 SSH"| W2
    FleetMgr ==>|"一键 SSH 加固 + 部署 + 拉取节点"| W3
```

### 为什么推荐「云端 VPS 当 Master + 家里软路由自动跟随」，而不是拿家里软路由当 Master？

| 对比维度 | **云端 VPS 当 Master（推荐黄金架构）** | **家里软路由当 Master** |
| :--- | :--- | :--- |
| **📱 出门在外 5G 手机体验** | **极佳**：自带公网 HTTPS 域名与正式证书，出门在外用流量随时一键拉取全网所有节点 | **痛点**：家庭宽带无公网 443 端口，人在外面手机根本拉不到家里软路由的订阅 |
| **🌐 开荒速度与救灾抗封锁** | **极佳**：海外机房互连仅十几个毫秒、GitHub 千兆直连（~40 秒开荒一台新机），**完全不受国内晚高峰丢包或跨境阻断影响** | **脆弱**：跨国直连 SSH 易受晚高峰 QoS/阻断影响，最需要换密码救灾时反而可能连不出去 |
| **🖥️ 随时随地可视化管控** | 在公司或旅途中打开主控隐蔽 HTTPS 面板即可巡检、换密码、加机器 | 必须人在家里内网（或先套娃拨通回家 VPN）才能操作 |
| **🔄 软路由同步体验** | 内置 `singctl dm` 看门狗订阅指纹热同步，主控改完后软路由自动静默生效，平时零干预 | 本地直接生成重载 |

---

## 二、 舰队搭建全流程（四步到位）

> [!IMPORTANT]
> **防晕口诀：所有 `singctl fleet`（简写 `singctl fl`）命令 100% 只在 Master 主控这一台机器上执行！** 子节点 VPS 和家里软路由上完全不需要敲任何 `fleet` 命令。

### 第一步：选定 1 台稳定 VPS 作为 Master 主控

挑选你手头线路最稳、续费周期最长的一台 VPS（例如 `los`）按[《单节点指南》](./guide-single-node.md)完成常规部署。它既是你的主力代理节点之一，也同时兼任舰队司令部与统一订阅中心（`SubHub`）。

### 第二步：新买一台空白裸机 VPS？零配置一条命令开荒到底（`fl new`）

假设你刚买了一台全新的新加坡或日本 Debian 12 裸机（IP `203.0.113.99`，初始默认是 **SSH 22 端口 + root 密码登录**）。你**不需要登录新机，甚至不需要提前去 Cloudflare 手动添加 DNS 记录**——直接在 **Master 主控**上任选以下三种极简方式之一：

```bash
# 方式 1（最推荐）：零参数交互向导 —— 密码免回显不进 .bash_history，自动展示推导预览卡片
singctl fl new

# 方式 2：极简一行命令 —— 只填新机 IP 与初始密码，其余 100% 自动继承主控并创建灰云 DNS
singctl fl new 203.0.113.99 --password '新机初始Root密码'

# 方式 3（高级自定义，完全兼容）：手动指定唯一代号、中文名或独立域名
singctl fl new jp1 203.0.113.99 \
  --name "日本东京主力" \
  --password '新机初始Root密码' \
  --domain jp1.example.com

# 方式 4（共享 IP 的 NAT 小鸡开荒）：直接通过 ip:port 指定初始 SSH 端口，以及独立的 HY2 (UDP) / VLESS (TCP) 节点端口
singctl fl new 203.0.113.99:15500 --hy2-port 11501 --vless-port 11502 --password '新机初始Root密码'
```

*(你也可以直接在手机或电脑打开主控自适应 Web 后台 ->「全球节点舰队 -> 新机零配置开荒」，默认同样只需填写 **IP + 初始密码** 两项即可一键完成。)*

#### 📋 智能默认继承与可选参数详解

| 参数 / 位置 | 是否必填 | 智能默认行为与填写说明 |
| :--- | :---: | :--- |
| **`[id]`**（位置参数，如 `sg1` / `jp1`） | **可选（自动推导）** | **省略时**：自动探测新机 IP 归属地分配编号代号（如新加坡首台为 `sg1`，同国买第 2 台自动避让递增为 `sg2`）。<br>**手动指定时**：可自定义 1～32 位字母/数字/连字符唯一代号，用于节点标签（`sec_<id>_hy2`）及单点运维（`singctl fl doc <id>`、`singctl fl rm <id>`）。 |
| `--name` | 可选（自动生成） | 人类易读中文名；省略时按归属地自动生成（如 `"新加坡"`、`"日本·东京 #2"`）。 |
| `--host` | **必填**（向导模式会提示输入） | 新买 VPS 的公网 IPv4 / IPv6 地址。 |
| `--password` | 二选一 | 新机初始 `root` 密码（加固切为 `2222` 免密后明文立即擦除，绝不落盘）。若新机已是密钥登录可改传 `--key`。 |
| `--domain` | **可选（自动创建 `.cdn` 灰云 DNS）** | **省略时**：自动复用主控 `cf_dns_key` 查询 Cloudflare 根域名，分配空闲子域名 `<id>.cdn.<根域名>`（如 `sg1.cdn.example.com`）并创建灰云（`proxied: false`）A/AAAA 解析，**绝不覆盖指向其他 IP 的既有记录**；后续执行 `singctl fl rm <id>` 下线时还会自动清理该条 DNS（加 `--keep-dns` 可保留）。 |
| `--cf-token` | **可选（自动继承主控）** | 省略时自动复用主控 `/etc/singctl/singctl.yaml` 中的 `server.cf_dns_key`。 |
| `--sni` | 可选（自动继承主控） | 省略时自动复用主控的 Reality SNI 伪装域名与 HY2 带宽配置。 |
| `--port` / `--hy2-port` / `--vless-port` | 可选（适配 NAT 小鸡） | 初始 SSH 端口默认 `22`（NAT 小鸡可传 `--port 15500`，若 `2222` 未映射会自动原地免密加固并保留机内 DNAT 端口）；HY2 (UDP) 与 VLESS (TCP) 节点端口默认均为 `443`，可分开指定（如 `--hy2-port 11501 --vless-port 11502`）。 |
| `--reprovision` | 可选（仅重装系统用） | 默认会拒绝与 `fleet.yaml` 中已有同代号或同 IP 的节点重复开荒（避免误创建 `-2` 影子记录并轮换凭据）；仅当已纳管机器**重装系统（OS wipe）**后，加 `--reprovision` 按原代号与原域名原地重装收编。<br>⚠️ 若在线节点仅需修复 Caddy 或 Web 终端，**请勿使用 `fl new`**，直接在节点执行 `singctl sr term install` 或通过 `singctl fl sync <id>` 修复。 |

#### 这一条命令在后台自动帮你干了哪 4 件大事？（约 40～60 秒）

1. **自动生成并注入“双公钥”（防锁死你自己的电脑）**：
   - 主控自动检查或生成专用管理密钥 `/etc/singctl/fleet_keys/master_ed25519`（`0600` 权限）；
   - 同时自动读取主控自身 `~/.ssh/authorized_keys` 里的管理员公钥（也就是你平时登录主控用的 Mac/PC 电脑公钥，也可通过 `--extra-pubkey` 追加），一并免密写入新机器！
2. **双端口防失联切换 `22 → 2222` 并彻底禁用密码登录**：
   - 自动在 `ufw` / `firewalld` / `SELinux` 放行 `2222` 端口（并置顶放行主控 IP 防误封）；
   - 先让 `sshd` 同时监听 `22` 和 `2222`，**由主控从外部真实发起 `2222` 端口纯密钥免密连接验证**：
     - 若新机云厂商控制台安全组忘了开 `TCP 2222` 导致验证不通，**立即自动回滚保留 22 端口与密码登录**，绝不锁死服务器！
     - 验证一旦通过，立即关闭 `22` 端口、关闭 `PasswordAuthentication`，完成铜墙铁壁加固。
3. **零明文密码落盘（写入人类可读 `fleet.yaml`）**：
   - 初始 root 密码在内存中用完即焚，**绝不写入磁盘**；`/etc/singctl/fleet.yaml` 直接以 `port: 2222` + `auth_type: key_file` 记录该节点。
4. **全自动部署四核代理并汇入总订阅**：
   - 自动下载校验最新版 `SingCtl`（SHA-256 校验），开启 BBR、部署 WARP、申请 Let's Encrypt 证书、启动 Sing-Box（Hysteria2 + Reality）与本地遥测，并自动提取生成的 2 个日本节点写入主控 `SubHub`（标记为 `fleet_jp`）！

### 第三步：手里已有装好 SingCtl 的存量老机器？直接无损收编（`fl add`）

如果某台老机器（如 `198.51.100.20`，已加固在 `2222` 端口）以前装过 `SingCtl`，不需要重装，只需把主控 `/etc/singctl/fleet_keys/master_ed25519.pub` 公钥加进老机器的 `~/.ssh/authorized_keys`，然后在 Master 上执行：

```bash
singctl fl add san \
  --name "美西圣何塞" \
  --host 198.51.100.20 \
  --port 2222 \
  --key /etc/singctl/fleet_keys/master_ed25519
```

1 秒钟内，老机器的 `HY2 + Reality` 节点就会被原封不动提取并合并进 Master 的总订阅池。

### 第四步：家里软路由与手机统一接入唯一总订阅

在你的 OpenWrt 软路由（`/etc/singctl/singctl.yaml`）和手机 App 里，**永远只需要保留 Master 主控这一条订阅链接**：

```yaml
subs:
  - name: master
    url: "https://los.example.com/<主控订阅密钥>/download/collection/all"
    skip_tls_verify: false
    remove-emoji: true

watchdog:
  interval: 180            # 每 3 分钟检查代理健康度
  confirm_wait: 30
  max_restarts: 3
  sub_sync_interval: 600   # 每 10 分钟静默比对订阅节点指纹，有变自动热同步（设 -1 可关闭）
```

在软路由上启动服务后即可彻底放手：
```bash
singctl sb start
singctl web start
```

---

## 三、 人类可读的 `/etc/singctl/fleet.yaml` 结构解析

所有纳管的子节点信息都保存在主控的 `/etc/singctl/fleet.yaml`（严格锁定 `0600` 权限；若从旧版升级，原有的 `fleet.json` 会在首次启动时自动无损迁移为 `fleet.yaml` 并清理旧文件）：

```yaml
# SingCtl 全球节点舰队清单 (由 singctl fleet 自动维护，支持人工查阅编辑，请保持 0600 权限)
version: "1"
nodes:
  - id: san
    name: 美西圣何塞
    host: 198.51.100.20
    port: 2222
    user: root
    auth_type: key_file
    key_path: /etc/singctl/fleet_keys/master_ed25519
    enabled: true
    online: true
    latency_ms: 13
    singctl_version: v1.14.33
    doctor_score: 100
    doctor_summary: 健康指数 100 / 100
    bbr_enabled: true
    synced_nodes: 2
    protocols:
      - hy2
      - vless_reality
  - id: jp
    name: 日本东京主力
    host: 203.0.113.99
    port: 2222
    user: root
    auth_type: key_file
    key_path: /etc/singctl/fleet_keys/master_ed25519
    enabled: true
    online: true
    latency_ms: 105
    singctl_version: v1.14.33
    doctor_score: 100
    synced_nodes: 2
    protocols:
      - hy2
      - vless_reality
```

---

## 四、 日常集中运维高频操作速查

全部操作既可以在 **Master Web 面板 ->「全球舰队」** 点按钮完成，也可以在 Master 终端一行命令搞定：

| 你的运维意图 | 在 Master 上执行的命令 | 软路由与客户端会发生什么？ |
| :--- | :--- | :--- |
| **看全网在线状态、延迟与健康分** | `singctl fl ls`（实时探活加 `--probe`） | 无影响（纯只读展示；主控 `sr web` 后台默认每 3 分钟自动对子节点 `:443` 做零 SSH 日志低频巡检） |
| **毫秒级零 SSH 日志探活与证书检测** | `singctl fl probe` | 仅对子节点 `:443` 发起轻量 TLS + HEAD 握手，更新在线状态、延迟与证书剩余天数，远端 `sshd` 零日志 |
| **并发给所有子节点做深度体检** | `singctl fl doc`（加 `-v` 看完整报告） | 无影响（并发检查证书、BBR、流媒体解锁） |
| **全网一键换密码/换密钥救灾** | `singctl fl reset`（或单台 `singctl fl reset jp`） | 主控自动收回新链接更新订阅池；家里软路由看门狗检测到节点指纹变更后**自动预校验并无感热重载** |
| **全网对齐防火墙模板与 Fail2ban** | `singctl fl fw-sync` | 先试运行并校准首台节点，确认幂等且 `sshd` 端口与 `/etc/singctl/sec_block.nft` 哈希一致后并发同步其余节点 |
| **发新版本后全网一键升级** | `singctl fl up` | 所有子节点并发升级重启服务，并自动同步防火墙规则与最新版本 |
| **全网三层安全漏洞自愈** | `singctl fl heal`（加 `--enable-timer` 开启每日凌晨 04:00 守护） | 并发无感热修复组件与系统安全补丁；若需加载新内核，严格按**单台串行滚动重启 + 异常熔断**执行，全网不断流 |
| **某台 VPS 到期不续费下线** | `singctl fl rm jp`（保留 DNS 加 `--keep-dns`） | 自动从 `fleet.yaml` 除名、从总订阅池删除 `fleet_jp`，并自动清理自动创建的 Cloudflare DNS 记录 |
| **看主控自己本机的状态/换密码** | `singctl sr doc` / `singctl sr top` / `singctl sr reset sb && singctl sr sync` | `fl` 管名下子节点，`sr` 管主控本机，职责分明 |

---

## 五、 软路由“无感自动热同步”背后的安全保障（为什么绝不断网？）

家里软路由上的 `singctl dm` 看门狗默认每 10 分钟（`sub_sync_interval: 600`）在后台做一次极轻量的节点指纹比对，遵循**四重不断网铁律**：

1. **平时节点没变（99.9% 的时间）**：提取代理出站列表计算规范化 SHA-256 指纹，发现与本机一致 → **零磁盘写入、零进程重启、游戏/视频连接零闪断**。
2. **主控维护中或订阅链接失效（如 404/502/返回 0 节点）**：直接静默跳过本次同步，**100% 保留软路由当前正在工作的 `config.json`**，绝不拿空配置覆盖好配置。
3. **节点真正变化时先过 `sing-box check` 门禁**：当你在主控新增了日本机（`6 → 8` 个节点）或执行了 `fl reset` 换了密码，软路由先在临时文件生成配置、绑定本地 46+ 规则集缓存并跑 `sing-box check` 语法检查，不通过绝不切换。
4. **保持你的手动分流选择 + 失败自动回滚**：重载前自动快照 Clash API 中你手动选定的策略组（如 `#VPS`、`AI`、`Game`），重载并探活通过后自动恢复原选择；若探活异常则秒级回滚上一份配置。

*(提示：如果你刚在主控加完新机器，不想等 10 分钟看门狗自动周期，想下一秒立刻在软路由体验新节点，随时在软路由面板 `http://192.168.1.1:8090` 点一下「生成配置 + 重启」，或跑 `singctl sb gen && singctl sb restart` 即可立即生效。)*

---

## 六、 进阶问答：主控换 IP、换机器或防盗刷换密钥怎么办？

1. **Q：如果 Master 主控 VPS 被墙换了机房 IP，甚至我换了一台新 VPS 当 Master，软路由和手机要改订阅链接吗？**
   **A：完全不用改！** 因为订阅链接绑定的是你的 Cloudflare 域名与 `/etc/sub-store/key`。换机器时只需把旧主控的 `/etc/singctl/` 与 `/etc/sub-store/` 打包迁到新主控，再把 Cloudflare 域名 A 记录切到新 IP，软路由与所有手机里的订阅 URL **一字不变**无缝接管。
2. **Q：什么情况下才需要去软路由改一次订阅链接？**
   **A：只有你在主控「防盗刷审计表」发现外人盗用订阅、主动点击「轮换密钥」踢人时**。出于安全设计，旧密钥作废后不会自动下发新密钥（否则盗刷者也会自动拿到新密钥）；此时软路由现有连接依然不会断网，你只需从容打开软路由内网面板 `http://192.168.1.1:8090`，把唯一那条订阅 URL 粘贴成新链接保存即可。
