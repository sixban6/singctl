export PATH="/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin:$PATH"
DISTRO_NAME="Rocky/RHEL"
FIREWALLD_TPROXY_COMMENT="singctl-tproxy"

sync_firewalld_tproxy_passthrough() {
    local mode="${1:-disable}"
    command -v nft >/dev/null 2>&1 || return 0
    local out handle
    out=$(nft -a list chain inet firewalld filter_INPUT 2>/dev/null || true)
    printf '%s' "$out" | grep -q "chain filter_INPUT" || return 0
    for handle in $(printf '%s\n' "$out" | grep "$FIREWALLD_TPROXY_COMMENT" | sed -n 's/.*# handle \([0-9][0-9]*\).*/\1/p'); do
        nft delete rule inet firewalld filter_INPUT handle "$handle" 2>/dev/null || true
    done
    if [ "$mode" = "enable" ]; then
        nft insert rule inet firewalld filter_INPUT meta mark 0x1 accept comment "\"$FIREWALLD_TPROXY_COMMENT\"" 2>/dev/null || true
        nft insert rule inet firewalld filter_INPUT meta mark 0x2 accept comment "\"$FIREWALLD_TPROXY_COMMENT\"" 2>/dev/null || true
    fi
}

check_command() {
    local cmd=$1
    if ! command -v "$cmd" >/dev/null 2>&1; then
        if command -v dnf >/dev/null 2>&1; then
            error_exit "$cmd 未安装，请先安装: dnf install -y $cmd"
        elif command -v yum >/dev/null 2>&1; then
            error_exit "$cmd 未安装，请先安装: yum install -y $cmd"
        else
            error_exit "$cmd 未安装，请先安装对应软件包"
        fi
    fi
}

check_network() {
    if ! command -v ping >/dev/null 2>&1; then
        echo_info "Minimal 环境未预装 ping，跳过 ICMP 探测"
        return 0
    fi
    echo_succ "检查网络连接..."
    if ! ping -c 1 -W 1 223.5.5.5 >/dev/null 2>&1 && ! ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1; then
        echo_warn "ICMP 探测未响应（可能处于禁 Ping 环境），继续启动服务"
    fi
}

distro_check_prereqs() {
    check_command "sing-box"
    check_command "ip"
}

distro_prepare_env() {
    command -v restorecon >/dev/null 2>&1 || return 0
    restorecon -RF /etc/sing-box 2>/dev/null || true
    local sb_bin
    sb_bin=$(command -v sing-box || true)
    [ -n "$sb_bin" ] && restorecon -F "$sb_bin" 2>/dev/null || true
}

distro_try_sandbox_start() { return 1; }
distro_post_nftables() { sync_firewalld_tproxy_passthrough enable; }
distro_cleanup_firewall_extra() { sync_firewalld_tproxy_passthrough disable; }

trap 'error_exit "脚本被中断"' INT TERM
linux_start_main "$@"
