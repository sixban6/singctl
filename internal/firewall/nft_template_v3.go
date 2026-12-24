// 文件职责：定义 nftables Template v3 渲染（含单 IP 每日 SSH 上限）、burst 计算、剩余 TTL 状态持久化与 systemd best-effort 加载单元。
package firewall

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"singctl/internal/common/fsx"
)

const (
	DefaultSSHDailyLimit = 64
	MinSSHDailyLimit     = 10
	MaxSSHDailyLimit     = 2000
	DefaultBansStatePath = "/etc/singctl/sec_bans_state.nft"
	MinPersistBanTTLSec  = 86400
)

// ComputeSSHDailyBurst 计算单 IP 每日 SSH 上限突发配额：clamp(limit*3/8, min(limit, 8), 32) 且 1 <= burst <= limit。
func ComputeSSHDailyBurst(limit int) int {
	if limit <= 0 {
		return 0
	}
	raw := (limit * 3) / 8
	lo := min(limit, 8)
	burst := min(32, max(lo, raw))
	return min(limit, max(1, burst))
}

// BuildDynamicBansStateNFT 生成仅包含剩余有效期 > 24h 的动态封禁恢复脚本，保留真实剩余 TTL。
func BuildDynamicBansStateNFT(dynamicV4, dynamicV6 []BanItem) string {
	var sb strings.Builder
	sb.WriteString("# Managed by SingCtl — dynamic bans snapshot (remaining TTL > 24h)\n")
	writeSet := func(setName string, items []BanItem) {
		var elems []string
		for _, it := range items {
			if it.ExpiresSec <= MinPersistBanTTLSec {
				continue
			}
			if net.ParseIP(strings.TrimSpace(it.Target)) == nil {
				continue
			}
			elems = append(elems, fmt.Sprintf("%s timeout %ds", strings.TrimSpace(it.Target), it.ExpiresSec))
		}
		for i := 0; i < len(elems); i += 400 {
			chunk := elems[i:min(len(elems), i+400)]
			fmt.Fprintf(&sb, "add element inet security %s { %s }\n", setName, strings.Join(chunk, ", "))
		}
	}
	writeSet("blocklist_ip4", dynamicV4)
	writeSet("blocklist_ip6", dynamicV6)
	return sb.String()
}

// SaveDynamicBansState 以 0600 权限原子持久化剩余 TTL > 24h 的动态封禁条目。
func SaveDynamicBansState(statePath string, dynamicV4, dynamicV6 []BanItem) error {
	cleanPath := strings.TrimSpace(statePath)
	if cleanPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0700); err != nil {
		return err
	}
	return fsx.WriteAtomic0600(cleanPath, []byte(BuildDynamicBansStateNFT(dynamicV4, dynamicV6)))
}

var (
	securityNFTV3Template = template.Must(template.New("security_nft_v3").Funcs(nftTemplateFuncs).Parse(`{{if not .MinimalBoot}}#!/usr/sbin/nft -f
{{end}}add table inet security
flush table inet security
# singctl-fw-template-version: 3
# singctl-fw-template-hash: {{.TemplateHash}}
table inet security {

    set blocklist_ip4_forever {
        type ipv4_addr
        flags interval
        auto-merge
        size 65535{{if .ForeverV4}}
        elements = {
          {{joinForever .ForeverV4}}
        }{{end}}
    }

    set blocklist_ip6_forever {
        type ipv6_addr
        flags interval
        auto-merge
        size 65535{{if .ForeverV6}}
        elements = {
          {{joinForever .ForeverV6}}
        }{{end}}
    }

    set blocklist_ip4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65535
        timeout {{.BanTimeoutDays}}d
    }

    set blocklist_ip6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65535
        timeout {{.BanTimeoutDays}}d
    }

    set whitelist_ip {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { {{joinStr .WhitelistV4 ", "}} }
    }

    set whitelist_ip6 {
        type ipv6_addr
        flags interval
        auto-merge{{if .WhitelistV6}}
        elements = { {{joinStr .WhitelistV6 ", "}} }{{end}}
    }
{{if and (or .EnableSSHRateLimit .EnableSSHDailyLimit) .SSHPorts}}
    set ssh_ports {
        type inet_service
        elements = { {{joinPortsInline .SSHPorts}} }
    }
{{end}}{{if and .EnableSSHRateLimit .SSHPorts}}
    set ssh_rate_v4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65535
        timeout 2h
    }

    set ssh_rate_v6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65535
        timeout 2h
    }
{{end}}{{if and .EnableSSHDailyLimit .SSHPorts}}
    set ssh_daily_v4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65535
        timeout 24h
    }

    set ssh_daily_v6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65535
        timeout 24h
    }
{{end}}{{if .EnableHoneypot}}
    set protected_ports {
        type inet_service
        flags interval
        elements = {
            {{joinPorts .ProtectedPorts}}
        }
    }
{{end}}
    chain input {
        type filter hook input priority 0; policy accept;

        ct state established,related counter accept
        iifname "lo" counter accept
        iifname "tailscale0" counter accept
        iifname "wg*" counter accept
        iifname "tun*" counter accept{{if not .MinimalBoot}}
        iifname "docker0" counter accept

        ip protocol icmp icmp type echo-request limit rate {{.PingLimitPerSec}}/second counter accept
        ip6 nexthdr icmpv6 icmpv6 type echo-request limit rate {{.PingLimitPerSec}}/second counter accept{{end}}

        ip saddr @whitelist_ip counter accept
        ip6 saddr @whitelist_ip6 counter accept

        ip saddr @blocklist_ip4_forever log prefix "[NFT] Ban Forever IPv4 (listed): " counter drop
        ip6 saddr @blocklist_ip6_forever log prefix "[NFT] Ban Forever IPv6: " counter drop
        ip saddr @blocklist_ip4 log prefix "[NFT] Blocked IPv4 (listed): " counter drop
        ip6 saddr @blocklist_ip6 log prefix "[NFT] Blocked IPv6 (listed): " counter drop{{if and .EnableSSHRateLimit .SSHPorts}}

        meta nfproto ipv4 meta l4proto tcp ct state new tcp flags & (fin|syn|rst|ack) == syn tcp dport @ssh_ports update @ssh_rate_v4 { ip saddr limit rate over {{.SSHRatePerHour}}/hour burst {{.SSHRateBurst}} packets } log prefix "[NFT] SSH RateLimit IPv4: " add @blocklist_ip4 { ip saddr } counter drop
        meta nfproto ipv6 meta l4proto tcp ct state new tcp flags & (fin|syn|rst|ack) == syn tcp dport @ssh_ports update @ssh_rate_v6 { ip6 saddr limit rate over {{.SSHRatePerHour}}/hour burst {{.SSHRateBurst}} packets } log prefix "[NFT] SSH RateLimit IPv6: " add @blocklist_ip6 { ip6 saddr } counter drop{{end}}{{if and .EnableSSHDailyLimit .SSHPorts}}

        meta nfproto ipv4 meta l4proto tcp ct state new tcp flags & (fin|syn|rst|ack) == syn tcp dport @ssh_ports update @ssh_daily_v4 { ip saddr limit rate over {{.SSHDailyLimit}}/day burst {{.SSHDailyBurst}} packets } log prefix "[NFT] SSH DailyLimit IPv4: " add @blocklist_ip4 { ip saddr } counter drop
        meta nfproto ipv6 meta l4proto tcp ct state new tcp flags & (fin|syn|rst|ack) == syn tcp dport @ssh_ports update @ssh_daily_v6 { ip6 saddr limit rate over {{.SSHDailyLimit}}/day burst {{.SSHDailyBurst}} packets } log prefix "[NFT] SSH DailyLimit IPv6: " add @blocklist_ip6 { ip6 saddr } counter drop{{end}}{{if .EnableHoneypot}}

        meta nfproto ipv4 meta l4proto tcp tcp dport @protected_ports log prefix "[NFT] Blocked IPv4 TCP: " add @blocklist_ip4 { ip saddr limit rate 5/minute } counter drop
        meta nfproto ipv4 meta l4proto udp udp dport @protected_ports log prefix "[NFT] Blocked IPv4 UDP: " add @blocklist_ip4 { ip saddr limit rate 5/minute } counter drop
        meta nfproto ipv6 meta l4proto tcp tcp dport @protected_ports log prefix "[NFT] Blocked IPv6 TCP: " add @blocklist_ip6 { ip6 saddr limit rate 5/minute } counter drop
        meta nfproto ipv6 meta l4proto udp udp dport @protected_ports log prefix "[NFT] Blocked IPv6 UDP: " add @blocklist_ip6 { ip6 saddr limit rate 5/minute } counter drop{{end}}
    }

}
`))
	firewallSystemdUnitV3Template = template.Must(template.New("firewall_systemd_unit_v3").Parse(`[Unit]
Description=Singctl Security NFTables Rules
After=network.target systemd-modules-load.service nftables.service firewalld.service ufw.service

[Service]
Type=oneshot
ExecStartPre=-/bin/sh -c 'modprobe nf_tables 2>/dev/null || /sbin/modprobe nf_tables 2>/dev/null || true'
ExecStart=/bin/sh -c 'i=0; while [ "$i" -lt 5 ]; do /usr/sbin/nft -f "{{.ScriptPath}}" && exit 0; modprobe nf_tables 2>/dev/null || /sbin/modprobe nf_tables 2>/dev/null || true; sleep 1; i=$((i + 1)); done; exec /usr/sbin/nft -f "{{.ScriptPath}}"'
ExecStartPost=-/bin/sh -c '[ -s "{{.StatePath}}" ] && /usr/sbin/nft -f "{{.StatePath}}" || true'
ExecStop=-/usr/sbin/nft delete table inet security
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
`))
)

// BuildFirewallSystemdUnitV3 渲染带动态封禁状态 best-effort 恢复（ExecStartPost=-）的 systemd 单元。
func BuildFirewallSystemdUnitV3(scriptPath, statePath string) string {
	if strings.TrimSpace(statePath) == "" {
		statePath = DefaultBansStatePath
	}
	return renderTemplateString(firewallSystemdUnitV3Template, struct{ ScriptPath, StatePath string }{scriptPath, statePath})
}
