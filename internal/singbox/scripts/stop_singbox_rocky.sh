export PATH="/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin:$PATH"
DISTRO_NAME="Rocky/RHEL"
FIREWALLD_TPROXY_COMMENT="singctl-tproxy"

distro_cleanup_firewall_extra() {
    command -v nft >/dev/null 2>&1 || return 0
    local out handle
    out=$(nft -a list chain inet firewalld filter_INPUT 2>/dev/null || true)
    printf '%s' "$out" | grep -q "chain filter_INPUT" || return 0
    for handle in $(printf '%s\n' "$out" | grep "$FIREWALLD_TPROXY_COMMENT" | sed -n 's/.*# handle \([0-9][0-9]*\).*/\1/p'); do
        nft delete rule inet firewalld filter_INPUT handle "$handle" 2>/dev/null || true
    done
}

distro_cleanup_configs_extra() { :; }

trap 'echo_warn "停止脚本被中断"; exit 130' INT TERM
linux_stop_main "$@"
