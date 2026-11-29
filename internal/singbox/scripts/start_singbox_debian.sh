export PATH="/usr/local/bin:/usr/bin:$PATH"
DISTRO_NAME="Debian"

check_command() {
    local cmd=$1
    if ! command -v "$cmd" >/dev/null 2>&1; then
        error_exit "$cmd 未安装，请先安装: apt install $cmd"
    fi
}

check_network() {
    echo_succ "检查网络连接..."
    if ! ping -c 1 -W 1 223.5.5.5 >/dev/null 2>&1 && ! ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1; then
        echo_warn "ICMP 探测未响应（可能处于禁 Ping 环境），继续启动服务"
    fi
}

distro_check_prereqs() {
    check_command "sing-box"
    check_command "ip"
    check_command "ping"
}

distro_prepare_env() {
    if ! command -v firejail >/dev/null 2>&1; then
        return 0
    fi
    echo_info "检测到已安装的 firejail，生成 TProxy 兼容沙盒配置..."
    cat > /etc/sing-box/sing-box.profile << 'EOF'
# Firejail profile for sing-box (TProxy compatible)
seccomp
nonewprivs
caps.keep net_admin,net_raw,net_bind_service,dac_read_search
disable-mnt
x11 none
read-only /usr
read-only /lib
read-only /lib64
read-only /bin
read-only /sbin
rlimit-nofile 65536
EOF
    chmod 0600 /etc/sing-box/sing-box.profile 2>/dev/null || true
}

distro_try_sandbox_start() {
    local singbox_bin="$1"
    if command -v firejail >/dev/null 2>&1 && [ -f /etc/sing-box/sing-box.profile ]; then
        echo_info "使用 firejail 沙盒模式启动..."
        nohup firejail --profile=/etc/sing-box/sing-box.profile \
            --name=sing-box \
            "$singbox_bin" run -c "$CONFIG_FILE" \
            </dev/null >/var/log/sing-box.log 2>&1 &
        sleep 1
        if live_singbox_pids | grep -q .; then
            echo_succ "sing-box 启动成功 (firejail 沙盒模式)"
            return 0
        fi
        echo_warn "firejail 沙盒启动失败，回退直接启动模式..."
    fi
    return 1
}

distro_post_nftables() { :; }
distro_cleanup_firewall_extra() { :; }

trap cleanup INT TERM
linux_start_main "$@"
