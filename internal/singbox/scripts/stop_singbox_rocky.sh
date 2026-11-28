#!/bin/bash

#################################################
# 描述: Rocky/RHEL sing-box TProxy模式 停止脚本
# 用途: 停止 Rocky Linux / AlmaLinux / RHEL / CentOS / Fedora sing-box 服务并清理规则
# 系统: RHEL 系 (nftables/iptables + firewalld + systemd)
#################################################

export PATH="/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin:$PATH"

TPROXY_PORT=7895
PROXY_ROUTE_TABLE=100
PROXY_LOCAL_ROUTE_TABLE=101
FIREWALLD_TPROXY_COMMENT="singctl-tproxy"
CYAN='\033[0;36m'
YLW='\033[0;33m'
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

timestamp() {
    date +"%Y-%m-%d %H:%M:%S"
}

echo_succ() {
    printf "${CYAN}%s %s${NC}\n" "$(timestamp)" "$1"
}

echo_warn() {
    printf "${YLW}%s %s${NC}\n" "$(timestamp)" "$1"
}

echo_err() {
    printf "${RED}%s %s${NC}\n" "$(timestamp)" "$1"
}

echo_info() {
    printf "${GREEN}%s [INFO] %s${NC}\n" "$(timestamp)" "$1"
}

error_exit() {
    echo_err "$1"
    exit "${2:-1}"
}

live_singbox_pids() {
    local pid state
    for pid in $( { pgrep -x "sing-box" 2>/dev/null || true; pgrep -f "sing-box run" 2>/dev/null || true; } | sort -u ); do
        if [ -r "/proc/${pid}/status" ]; then
            state=$(awk '/^State:/ {print $2; exit}' "/proc/${pid}/status" 2>/dev/null || true)
            [ "$state" = "Z" ] && continue
        elif [ ! -d "/proc/${pid}" ]; then
            continue
        fi
        printf '%s\n' "$pid"
    done
}

has_running_singbox() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box-temp 2>/dev/null; then
        return 0
    fi
    if live_singbox_pids | grep -q .; then
        return 0
    fi
    return 1
}

stop_singbox_processes() {
    echo_info "停止 sing-box 进程与托管服务..."
    local stopped=1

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
        pkill -TERM -x "sing-box" 2>/dev/null || true
        pkill -TERM -f "sing-box run" 2>/dev/null || true
        sleep 1
        if live_singbox_pids | grep -q .; then
            pkill -KILL -x "sing-box" 2>/dev/null || true
            pkill -KILL -f "sing-box run" 2>/dev/null || true
            sleep 1
        fi
        stopped=0
    fi

    return $stopped
}

cleanup_firewalld_passthrough() {
    if ! command -v nft >/dev/null 2>&1; then
        return 0
    fi
    local out
    out=$(nft -a list chain inet firewalld filter_INPUT 2>/dev/null || true)
    if ! printf '%s' "$out" | grep -q "chain filter_INPUT"; then
        return 0
    fi
    local handle
    for handle in $(printf '%s\n' "$out" | grep "$FIREWALLD_TPROXY_COMMENT" | sed -n 's/.*# handle \([0-9][0-9]*\).*/\1/p'); do
        nft delete rule inet firewalld filter_INPUT handle "$handle" 2>/dev/null || true
    done
}

cleanup_firewall() {
    echo_info "清理防火墙规则 (Rocky/RHEL)..."

    if command -v nft >/dev/null 2>&1; then
        if nft list tables 2>/dev/null | grep -q "inet sing-box"; then
            nft delete table inet sing-box 2>/dev/null || true
            echo_succ "nftables inet sing-box 规则已清理"
        fi
        cleanup_firewalld_passthrough
    fi

    if command -v iptables >/dev/null 2>&1; then
        local ipt ch
        for ipt in iptables ip6tables; do
            command -v "$ipt" >/dev/null 2>&1 || continue
            while "$ipt" -t mangle -D PREROUTING -j SINGBOX 2>/dev/null; do :; done
            while "$ipt" -t mangle -D OUTPUT -j SINGBOX_OUTPUT 2>/dev/null; do :; done
            while "$ipt" -t mangle -D PREROUTING -j SING_BOX 2>/dev/null; do :; done
            while "$ipt" -t mangle -D OUTPUT -j SING_BOX_OUTPUT 2>/dev/null; do :; done
            for ch in SINGBOX SINGBOX_OUTPUT SING_BOX SING_BOX_OUTPUT; do
                "$ipt" -t mangle -F "$ch" 2>/dev/null || true
                "$ipt" -t mangle -X "$ch" 2>/dev/null || true
            done
        done
    fi
}

cleanup_routes() {
    echo_info "清理路由规则..."
    local n=0
    while [ $n -lt 16 ]; do ip rule del table $PROXY_ROUTE_TABLE 2>/dev/null || break; n=$((n + 1)); done
    n=0
    while [ $n -lt 16 ]; do ip rule del table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || break; n=$((n + 1)); done
    ip route flush table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip route flush table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
    n=0
    while [ $n -lt 16 ]; do ip -6 rule del table $PROXY_ROUTE_TABLE 2>/dev/null || break; n=$((n + 1)); done
    n=0
    while [ $n -lt 16 ]; do ip -6 rule del table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || break; n=$((n + 1)); done
    ip -6 route flush table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip -6 route flush table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
}

cleanup_configs() {
    echo_info "清理临时规则文件..."
    rm -f /etc/sing-box/singbox.nft
    if [ -f /var/log/sing-box.log ]; then
        : > /var/log/sing-box.log
    fi
}

is_port_still_listening() {
    local port=$1
    if command -v ss >/dev/null 2>&1; then
        ss -tuln 2>/dev/null | grep -Eq ":${port}([[:space:]]|\$)" && return 0
    fi
    if command -v netstat >/dev/null 2>&1; then
        netstat -tuln 2>/dev/null | grep -Eq ":${port}([[:space:]]|\$)" && return 0
    fi
    return 1
}

verify_cleanup() {
    echo_info "验证清理结果..."
    local issues=0

    if live_singbox_pids | grep -q .; then
        echo_warn "警告: 仍有 sing-box 进程在运行"
        issues=$((issues + 1))
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box-temp 2>/dev/null; then
        echo_warn "警告: systemd 临时服务仍在运行"
        issues=$((issues + 1))
    fi

    if is_port_still_listening "$TPROXY_PORT"; then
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

main() {
    echo_info "开始停止 Rocky/RHEL sing-box TProxy 服务..."

    if [ "$(id -u)" != "0" ]; then
        error_exit "此脚本需要 root 权限运行"
    fi

    if has_running_singbox; then
        stop_singbox_processes || true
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

    echo_succ "Rocky/RHEL sing-box TProxy 停止完成"
    exit $cleanup_exit_code
}

trap 'echo_warn "停止脚本被中断"; exit 130' INT TERM
main "$@"
