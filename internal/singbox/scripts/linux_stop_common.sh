error_exit() {
    echo_err "$1"
    exit "${2:-1}"
}

has_running_singbox() {
    if pgrep -f "firejail.*sing-box" >/dev/null 2>&1; then
        return 0
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box-temp 2>/dev/null; then
        return 0
    fi
    if live_singbox_pids | grep -q .; then
        return 0
    fi
    return 1
}

stop_singbox_all() {
    echo_info "停止 sing-box 进程与托管服务..."
    local stopped=1

    if pgrep -f "firejail.*sing-box" >/dev/null 2>&1; then
        echo_info "停止 firejail 沙盒进程..."
        pkill -TERM -f "firejail.*sing-box" 2>/dev/null || true
        sleep 2
        if pgrep -f "firejail.*sing-box" >/dev/null 2>&1; then
            pkill -KILL -f "firejail.*sing-box" 2>/dev/null || true
            sleep 1
        fi
        stopped=0
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box-temp 2>/dev/null; then
        echo_info "停止 systemd 临时服务..."
        systemctl stop sing-box-temp 2>/dev/null || true
        systemctl disable sing-box-temp 2>/dev/null || true
        rm -f /etc/systemd/system/sing-box-temp.service
        systemctl daemon-reload
        stopped=0
    fi

    if live_singbox_pids | grep -q .; then
        echo_info "停止 sing-box 守护进程..."
        stop_singbox_processes TERM
        sleep 1
        if live_singbox_pids | grep -q .; then
            stop_singbox_processes KILL
            sleep 1
        fi
        stopped=0
    fi
    return $stopped
}

cleanup_firewall() {
    echo_info "清理防火墙规则 ($DISTRO_NAME)..."
    cleanup_firewall_common
}

cleanup_configs() {
    echo_info "清理临时规则文件..."
    rm -f /etc/sing-box/singbox.nft
    if [ -f /var/log/sing-box.log ]; then
        : > /var/log/sing-box.log
    fi
    distro_cleanup_configs_extra
}

verify_cleanup() {
    echo_info "验证清理结果..."
    local issues=0
    if live_singbox_pids | grep -q . || pgrep -f "firejail.*sing-box" >/dev/null 2>&1; then
        echo_warn "警告: 仍有 sing-box 进程在运行"
        issues=$((issues + 1))
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box-temp 2>/dev/null; then
        echo_warn "警告: systemd 临时服务仍在运行"
        issues=$((issues + 1))
    fi
    if is_port_listening "$TPROXY_PORT"; then
        echo_warn "警告: 端口 $TPROXY_PORT 仍被占用"
        issues=$((issues + 1))
    fi
    if [ $issues -eq 0 ]; then
        echo_succ "所有清理操作完成，系统状态正常"
    else
        echo_warn "发现 $issues 个问题，可能需要手动检查"
    fi
    return $issues
}

linux_stop_main() {
    echo_info "开始停止 $DISTRO_NAME sing-box TProxy 服务..."
    if [ "$(id -u)" != "0" ]; then
        error_exit "此脚本需要 root 权限运行"
    fi

    if has_running_singbox; then
        stop_singbox_all || true
        echo_succ "sing-box 进程已停止"
    else
        echo_succ "没有运行中的 sing-box 服务"
    fi

    if [ "${SINGCTL_GO_DATAPLANE:-0}" != "1" ]; then
        cleanup_firewall
        cleanup_routes
    fi
    cleanup_configs

    verify_cleanup
    local cleanup_exit_code=$?
    echo_succ "$DISTRO_NAME sing-box TProxy 停止完成"
    exit $cleanup_exit_code
}
