cleanup() {
    cleanup_firewall_common
    cleanup_routes
}

error_exit() {
    echo_err "$1"
    cleanup
    exit 1
}

check_port() {
    local port=$1
    if is_port_listening "$port"; then
        echo_warn "端口 $port 已被占用，正在清理残留 sing-box..."
        stop_singbox_processes KILL
        sleep 1
        if is_port_listening "$port"; then
            error_exit "端口 $port 仍被其他进程占用，请先停止占用该端口的其他代理服务"
        fi
    fi
}

init_env() {
    if [ "$(id -u)" != "0" ]; then
        error_exit "此脚本需要 root 权限运行"
    fi

    echo_succ "停止现有 sing-box 服务..."
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop sing-box 2>/dev/null || true
        systemctl stop sing-box-temp 2>/dev/null || true
    fi
    stop_singbox_processes TERM
    sleep 1

    distro_check_prereqs

    if command -v nft >/dev/null 2>&1; then
        USE_NFTABLES=true
        echo_info "使用 nftables 防火墙"
    elif command -v iptables >/dev/null 2>&1; then
        USE_NFTABLES=false
        echo_info "使用 iptables 防火墙"
        check_command "iptables"
    else
        error_exit "未找到防火墙工具 (nftables/iptables)"
    fi

    check_network
    check_port "$TPROXY_PORT"

    mkdir -p /etc/sing-box
    distro_prepare_env

    if [ ! -f "$CONFIG_FILE" ]; then
        error_exit "配置文件不存在: $CONFIG_FILE"
    fi
    if ! sing-box check -c "$CONFIG_FILE"; then
        error_exit "配置文件验证失败"
    fi
    echo_succ "配置文件验证通过"
}

setup_nftables() {
    echo_succ "配置 nftables 防火墙规则 ($DISTRO_NAME)..."
    AGH_BYPASS_IPS="223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53"
    AGH_BYPASS_V6_IPS="2400:3200::1 2400:3200:baba::1"
    if [ -f /etc/AdGuardHome/AdGuardHome.yaml ]; then
        for extra_ip in $(sed -n 's#.*\(https\|tls\)://\([0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\).*#\2#p' /etc/AdGuardHome/AdGuardHome.yaml 2>/dev/null || true); do
            case " $AGH_BYPASS_IPS " in *" $extra_ip "*) ;; *) AGH_BYPASS_IPS="$AGH_BYPASS_IPS $extra_ip" ;; esac
        done
        for extra_v6 in $(sed -n 's#.*\(https\|tls\)://\[\([0-9a-fA-F:]\{2,\}\)\].*#\2#p' /etc/AdGuardHome/AdGuardHome.yaml 2>/dev/null || true); do
            case " $AGH_BYPASS_V6_IPS " in *" $extra_v6 "*) ;; *) AGH_BYPASS_V6_IPS="$AGH_BYPASS_V6_IPS $extra_v6" ;; esac
        done
    fi
    AGH_BYPASS_NFT=$(echo "$AGH_BYPASS_IPS" | sed 's/ /, /g')
    AGH_BYPASS_NFT6=$(echo "$AGH_BYPASS_V6_IPS" | sed 's/ /, /g')

    LAN_IPV6_PFXS=""
    for pfx in $(ip -6 route show proto kernel scope global 2>/dev/null | awk '$1 ~ /:/ && $1 !~ /^f[cd]/ && $0 !~ /tailscale|wg|tun/ {print $1}'); do
        case " $LAN_IPV6_PFXS " in *" $pfx "*) ;; *) LAN_IPV6_PFXS="$LAN_IPV6_PFXS $pfx" ;; esac
    done
    LOCAL_IPV6_ELEMS="::1/128, fc00::/7, fe80::/10, ff00::/8"
    for pfx in $LAN_IPV6_PFXS; do
        LOCAL_IPV6_ELEMS="$LOCAL_IPV6_ELEMS, $pfx"
    done

    cat > /etc/sing-box/singbox.nft << EOF
#!/usr/sbin/nft -f
# $DISTRO_NAME sing-box nftables 配置
add table inet sing-box
flush table inet sing-box
table inet sing-box {
    set LOCAL_IPV4_SET {
        type ipv4_addr
        flags interval
        auto-merge
        elements = $LOCAL_IPV4
    }

    set LOCAL_IPV6_SET {
        type ipv6_addr
        flags interval
        auto-merge
        elements = { $LOCAL_IPV6_ELEMS }
    }

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

        iifname "tailscale*" counter accept
        fib daddr type local meta l4proto { tcp, udp } th dport $TPROXY_PORT reject with icmpx type host-unreachable
        fib daddr type local accept
        iifname "lo" meta mark $PROXY_LOCAL_FWMARK meta l4proto { tcp, udp } tproxy to :$TPROXY_PORT meta mark set $PROXY_LOCAL_FWMARK accept

        ip daddr { 127.0.0.0/8, 100.64.0.0/10 } accept
        ip6 daddr { ::1, fd7a:115c:a1e0::/48 } accept
        ct status dnat accept comment "Allow forwarded traffic"
        meta l4proto { tcp, udp } th dport 53 tproxy to :$TPROXY_PORT meta mark set $PROXY_FWMARK accept comment "DNS transparent proxy"

        ip daddr @LOCAL_IPV4_SET accept
        ip6 daddr @LOCAL_IPV6_SET accept
        udp sport 41641 accept comment "Bypass downstream Tailscale UDP port"
        udp dport 41641 accept comment "Bypass downstream Tailscale UDP port"
        udp dport 123 accept comment "Bypass NTP UDP port"
        meta l4proto { tcp, udp } tproxy to :$TPROXY_PORT meta mark set $PROXY_FWMARK accept
    }

    chain output {
        type route hook output priority mangle; policy accept;

        meta mark $PROXY_FWMARK accept
        meta mark $PROXY_LOCAL_FWMARK accept
        meta mark 0x80000 accept comment "Bypass Tailscale fwmark"
        udp sport 41641 accept comment "Bypass Tailscale UDP port"
        udp dport 123 accept comment "Bypass outbound NTP UDP port"
        oifname "tailscale*" accept comment "Bypass outbound traffic to tailscale interface"

        ip daddr { $AGH_BYPASS_NFT } tcp dport { 443, 853 } accept comment "Bypass AdGuard Home encrypted DNS upstreams"
        ip6 daddr { $AGH_BYPASS_NFT6 } tcp dport { 443, 853 } accept comment "Bypass AdGuard Home IPv6 encrypted DNS upstreams"
        meta l4proto ipv6-icmp accept

        ip daddr { 127.0.0.0/8, 100.64.0.0/10 } accept
        ip6 daddr { ::1, fd7a:115c:a1e0::/48 } accept
        meta l4proto { tcp, udp } th dport 53 meta mark set $PROXY_LOCAL_FWMARK accept

        ip daddr @LOCAL_IPV4_SET accept
        ip6 daddr @LOCAL_IPV6_SET accept
        meta l4proto { tcp, udp } meta mark set $PROXY_LOCAL_FWMARK accept
    }
}
EOF

    chmod 644 /etc/sing-box/singbox.nft
    if ! nft -f /etc/sing-box/singbox.nft; then
        error_exit "应用 nftables 规则失败"
    fi
    distro_post_nftables
    echo_succ "nftables 规则配置完成"
}

setup_iptables() {
    echo_succ "配置 iptables 防火墙规则 ($DISTRO_NAME)..."
    iptables -t mangle -N SINGBOX 2>/dev/null || true
    iptables -t mangle -F SINGBOX
    iptables -t mangle -N SINGBOX_OUTPUT 2>/dev/null || true
    iptables -t mangle -F SINGBOX_OUTPUT
    while iptables -t mangle -D PREROUTING -j SINGBOX 2>/dev/null; do :; done
    while iptables -t mangle -D OUTPUT -j SINGBOX_OUTPUT 2>/dev/null; do :; done

    iptables -t mangle -A PREROUTING -j SINGBOX
    iptables -t mangle -A SINGBOX -i lo -m mark --mark $PROXY_LOCAL_FWMARK -p tcp -j TPROXY --tproxy-mark $PROXY_LOCAL_FWMARK --on-port $TPROXY_PORT
    iptables -t mangle -A SINGBOX -i lo -m mark --mark $PROXY_LOCAL_FWMARK -p udp -j TPROXY --tproxy-mark $PROXY_LOCAL_FWMARK --on-port $TPROXY_PORT
    iptables -t mangle -A SINGBOX -i tailscale+ -j RETURN
    iptables -t mangle -A SINGBOX -d 127.0.0.0/8 -j RETURN
    iptables -t mangle -A SINGBOX -d 100.64.0.0/10 -j RETURN
    iptables -t mangle -A SINGBOX -p tcp --dport 53 -j TPROXY --tproxy-mark $PROXY_FWMARK --on-port $TPROXY_PORT
    iptables -t mangle -A SINGBOX -p udp --dport 53 -j TPROXY --tproxy-mark $PROXY_FWMARK --on-port $TPROXY_PORT
    for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255/32; do
        iptables -t mangle -A SINGBOX -d "$cidr" -j RETURN
    done
    iptables -t mangle -A SINGBOX -p udp --sport 41641 -j RETURN
    iptables -t mangle -A SINGBOX -p udp --dport 41641 -j RETURN
    iptables -t mangle -A SINGBOX -p udp --dport 123 -j RETURN
    iptables -t mangle -A SINGBOX -p tcp -j TPROXY --tproxy-mark $PROXY_FWMARK --on-port $TPROXY_PORT
    iptables -t mangle -A SINGBOX -p udp -j TPROXY --tproxy-mark $PROXY_FWMARK --on-port $TPROXY_PORT

    iptables -t mangle -A SINGBOX_OUTPUT -m mark --mark $PROXY_FWMARK -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -m mark --mark $PROXY_LOCAL_FWMARK -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -m mark --mark 0x80000 -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -p udp --sport 41641 -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -p udp --dport 123 -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -o tailscale+ -j RETURN
    for agh_ip in 223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53; do
        iptables -t mangle -A SINGBOX_OUTPUT -d "$agh_ip" -p tcp --dport 443 -j RETURN
        iptables -t mangle -A SINGBOX_OUTPUT -d "$agh_ip" -p tcp --dport 853 -j RETURN
    done
    iptables -t mangle -A SINGBOX_OUTPUT -d 127.0.0.0/8 -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -d 100.64.0.0/10 -j RETURN
    iptables -t mangle -A SINGBOX_OUTPUT -p tcp --dport 53 -j MARK --set-mark $PROXY_LOCAL_FWMARK
    iptables -t mangle -A SINGBOX_OUTPUT -p udp --dport 53 -j MARK --set-mark $PROXY_LOCAL_FWMARK
    for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255/32; do
        iptables -t mangle -A SINGBOX_OUTPUT -d "$cidr" -j RETURN
    done
    iptables -t mangle -A SINGBOX_OUTPUT -p tcp -j MARK --set-mark $PROXY_LOCAL_FWMARK
    iptables -t mangle -A SINGBOX_OUTPUT -p udp -j MARK --set-mark $PROXY_LOCAL_FWMARK
    iptables -t mangle -A OUTPUT -j SINGBOX_OUTPUT
    echo_succ "iptables 规则配置完成"
}

setup_firewall() {
    if [ "$USE_NFTABLES" = "true" ]; then
        setup_nftables
    else
        setup_iptables
    fi
}

setup_route() {
    echo_succ "配置路由规则..."
    flush_ip_rules_for_table -4 "$PROXY_ROUTE_TABLE"
    flush_ip_rules_for_table -4 "$PROXY_LOCAL_ROUTE_TABLE"
    flush_ip_rules_for_table -6 "$PROXY_ROUTE_TABLE"
    flush_ip_rules_for_table -6 "$PROXY_LOCAL_ROUTE_TABLE"

    ip rule add fwmark $PROXY_FWMARK table $PROXY_ROUTE_TABLE
    ip rule add fwmark $PROXY_LOCAL_FWMARK table $PROXY_LOCAL_ROUTE_TABLE
    ip route flush table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip route add local default dev lo table $PROXY_ROUTE_TABLE
    for throw_cidr in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
        ip route replace throw "$throw_cidr" table $PROXY_ROUTE_TABLE 2>/dev/null || \
            ip route add throw "$throw_cidr" table $PROXY_ROUTE_TABLE 2>/dev/null || true
    done
    ip route flush table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
    ip route add local default dev lo table $PROXY_LOCAL_ROUTE_TABLE

    ip -6 rule add fwmark $PROXY_FWMARK table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip -6 rule add fwmark $PROXY_LOCAL_FWMARK table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
    ip -6 route flush table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip -6 route add local default dev lo table $PROXY_ROUTE_TABLE 2>/dev/null || true
    for throw_v6 in ::1/128 fc00::/7 fe80::/10 fd7a:115c:a1e0::/48 $LAN_IPV6_PFXS; do
        ip -6 route replace throw "$throw_v6" table $PROXY_ROUTE_TABLE 2>/dev/null || true
    done
    ip -6 route flush table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
    ip -6 route add local default dev lo table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
    echo_succ "路由规则配置完成"
}

setup_singbox_mem_env() {
    local mem_total_kb=0
    if [ -r /proc/meminfo ]; then
        mem_total_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)
    fi
    case "$mem_total_kb" in ''|*[!0-9]*) mem_total_kb=0 ;; esac
    if [ "${SINGCTL_LOW_MEMORY:-}" != "0" ] && [ -z "${GOMEMLIMIT:-}" ] && [ "$mem_total_kb" -gt 0 ]; then
        if [ "$mem_total_kb" -le 294912 ]; then
            if [ -f "${CONFIG_FILE:-}" ] && ! grep -qE '"type"[[:space:]]*:[[:space:]]*"(selector|urltest)"' "$CONFIG_FILE" 2>/dev/null; then
                GOMEMLIMIT="20MiB"; [ -z "${GOGC:-}" ] && GOGC="25"
            else
                GOMEMLIMIT="28MiB"; [ -z "${GOGC:-}" ] && GOGC="30"
            fi
        elif [ "$mem_total_kb" -le 524288 ]; then
            GOMEMLIMIT="44MiB"; [ -z "${GOGC:-}" ] && GOGC="50"
        elif [ "$mem_total_kb" -le 1048576 ]; then
            GOMEMLIMIT="160MiB"
        elif [ "$mem_total_kb" -le 2097152 ]; then
            GOMEMLIMIT="256MiB"
        else
            GOMEMLIMIT="512MiB"
        fi
    fi
    [ -n "${GOMEMLIMIT:-}" ] && export GOMEMLIMIT
    [ -n "${GOGC:-}" ] && export GOGC
}

setup_singbox_nofile_limit() {
    local cur_soft cur_hard
    cur_soft=$(ulimit -Sn 2>/dev/null || ulimit -n 2>/dev/null || echo 0)
    cur_hard=$(ulimit -Hn 2>/dev/null || echo 0)
    if [ "$cur_soft" = "unlimited" ] && [ "$cur_hard" = "unlimited" ]; then
        return 0
    fi
    case "$cur_soft" in ''|*[!0-9]*) cur_soft=0 ;; esac
    if [ "$cur_hard" = "unlimited" ]; then
        if [ "$cur_soft" -ge 65536 ]; then
            return 0
        fi
        ulimit -Sn 65536 2>/dev/null || ulimit -n 65536 2>/dev/null || ulimit -n 32768 2>/dev/null || true
        return 0
    fi
    case "$cur_hard" in ''|*[!0-9]*) cur_hard=0 ;; esac
    if [ "$cur_soft" -ge 65536 ] && [ "$cur_hard" -ge 65536 ]; then
        return 0
    fi
    if [ "$cur_hard" -ge 65536 ]; then
        ulimit -Sn 65536 2>/dev/null || ulimit -n 65536 2>/dev/null || ulimit -n 32768 2>/dev/null || true
        return 0
    fi
    ulimit -n 65536 2>/dev/null || ulimit -n 32768 2>/dev/null || true
}

start_singbox() {
    setup_singbox_nofile_limit
    setup_singbox_mem_env
    echo_succ "启动 sing-box 服务 ($DISTRO_NAME TProxy模式)..."
    local singbox_bin systemd_env_lines=""
    singbox_bin=$(command -v sing-box)
    mkdir -p /var/log
    [ -n "${GOMEMLIMIT:-}" ] && systemd_env_lines="${systemd_env_lines}Environment=\"GOMEMLIMIT=${GOMEMLIMIT}\"
"
    [ -n "${GOGC:-}" ] && systemd_env_lines="${systemd_env_lines}Environment=\"GOGC=${GOGC}\"
"

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        echo_info "使用 systemd 安全托管模式启动..."
        cat > /etc/systemd/system/sing-box-temp.service << EOF
[Unit]
Description=sing-box client TProxy service
After=network.target

[Service]
Type=simple
${systemd_env_lines}ExecStart=$singbox_bin run -c $CONFIG_FILE
Restart=no
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/sing-box /tmp /var/log
PrivateTmp=true
ProtectControlGroups=true
RestrictRealtime=true
PrivateNetwork=false
EOF
        systemctl daemon-reload
        if systemctl start sing-box-temp 2>/dev/null; then
            sleep 1
            if systemctl is-active --quiet sing-box-temp; then
                echo_succ "sing-box 启动成功 (systemd 安全模式)"
                return 0
            fi
        fi
        echo_warn "systemd 托管启动未就绪，回退后台守护模式..."
        systemctl stop sing-box-temp 2>/dev/null || true
    fi

    if distro_try_sandbox_start "$singbox_bin"; then
        return 0
    fi

    nohup "$singbox_bin" run -c "$CONFIG_FILE" </dev/null >/var/log/sing-box.log 2>&1 &
    sleep 1
    if live_singbox_pids | grep -q .; then
        echo_succ "sing-box 启动成功 (TProxy 守护模式)"
    else
        error_exit "sing-box 启动失败，请检查日志: /var/log/sing-box.log"
    fi
}

linux_start_main() {
    echo_info "开始配置 $DISTRO_NAME sing-box TProxy模式..."
    init_env
    if [ "${SINGCTL_GO_DATAPLANE:-0}" != "1" ]; then
        setup_firewall
        setup_route
    fi
    start_singbox
    echo_succ "$DISTRO_NAME sing-box TProxy模式 配置完成！"
    echo_info "配置文件: $CONFIG_FILE | 日志: /var/log/sing-box.log | 端口: $TPROXY_PORT"
}
