TPROXY_PORT=7895  # sing-box tproxy 端口，和配置文件里的端口一致！
PROXY_FWMARK=1
PROXY_ROUTE_TABLE=100
PROXY_LOCAL_FWMARK=2
PROXY_LOCAL_ROUTE_TABLE=101
CONFIG_FILE="/etc/sing-box/config.json"
CYAN='\033[0;36m'
YLW='\033[0;33m'
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

LOCAL_IPV4='{127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4, 255.255.255.255/32}'

timestamp() {
    date +"%Y-%m-%d %H:%M:%S"
}

echo_succ() { printf "${CYAN}%s %s${NC}\n" "$(timestamp)" "$1"; }
echo_warn() { printf "${YLW}%s %s${NC}\n" "$(timestamp)" "$1"; }
echo_err()  { printf "${RED}%s %s${NC}\n" "$(timestamp)" "$1"; }
echo_info() { printf "${GREEN}%s [INFO] %s${NC}\n" "$(timestamp)" "$1"; }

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

stop_singbox_processes() {
    local sig="${1:-TERM}"
    pkill "-$sig" -x "sing-box" 2>/dev/null || true
    pkill "-$sig" -f "sing-box run" 2>/dev/null || true
}

is_port_listening() {
    local port=$1
    if command -v ss >/dev/null 2>&1; then
        ss -tuln 2>/dev/null | grep -Eq ":${port}([[:space:]]|\$)" && return 0
    fi
    if command -v netstat >/dev/null 2>&1; then
        netstat -tuln 2>/dev/null | grep -Eq ":${port}([[:space:]]|\$)" && return 0
    fi
    local port_hex
    port_hex=$(printf '%04X' "$port" 2>/dev/null || echo "")
    if [ -n "$port_hex" ] && [ -r /proc/net/tcp ]; then
        awk -v p=":$port_hex" '
            FNR > 1 && toupper($2) ~ p"$" && $3 ~ /^0+:0+$/ { found = 1; exit }
            END { exit !found }
        ' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null && return 0
    fi
    return 1
}

flush_ip_rules_for_table() {
    local family="$1" tbl="$2" n=0
    while [ $n -lt 16 ]; do
        if [ "$family" = "-6" ]; then
            ip -6 rule del table "$tbl" 2>/dev/null || break
        else
            ip rule del table "$tbl" 2>/dev/null || break
        fi
        n=$((n + 1))
    done
}

cleanup_routes() {
    flush_ip_rules_for_table -4 "$PROXY_ROUTE_TABLE"
    flush_ip_rules_for_table -4 "$PROXY_LOCAL_ROUTE_TABLE"
    ip route flush table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip route flush table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
    flush_ip_rules_for_table -6 "$PROXY_ROUTE_TABLE"
    flush_ip_rules_for_table -6 "$PROXY_LOCAL_ROUTE_TABLE"
    ip -6 route flush table $PROXY_ROUTE_TABLE 2>/dev/null || true
    ip -6 route flush table $PROXY_LOCAL_ROUTE_TABLE 2>/dev/null || true
}

cleanup_iptables_chains() {
    local ipt ch
    for ipt in iptables ip6tables; do
        command -v "$ipt" >/dev/null 2>&1 || continue
        for ch in SINGBOX SING_BOX; do
            while "$ipt" -t mangle -D PREROUTING -j "$ch" 2>/dev/null; do :; done
            "$ipt" -t mangle -F "$ch" 2>/dev/null || true
            "$ipt" -t mangle -X "$ch" 2>/dev/null || true
        done
        for ch in SINGBOX_OUTPUT SING_BOX_OUTPUT; do
            while "$ipt" -t mangle -D OUTPUT -j "$ch" 2>/dev/null; do :; done
            "$ipt" -t mangle -F "$ch" 2>/dev/null || true
            "$ipt" -t mangle -X "$ch" 2>/dev/null || true
        done
    done
}

cleanup_firewall_common() {
    cleanup_iptables_chains
    distro_cleanup_firewall_extra
    nft delete table inet sing-box 2>/dev/null || true
}
