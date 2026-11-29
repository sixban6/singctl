export PATH="/usr/local/bin:/usr/bin:$PATH"
DISTRO_NAME="Debian"

distro_cleanup_firewall_extra() { :; }

distro_cleanup_configs_extra() {
    if [ -f /etc/sing-box/sing-box.profile ]; then
        rm -f /etc/sing-box/sing-box.profile
        echo_info "firejail 配置文件已删除"
    fi
}

trap 'echo_warn "停止脚本被中断"; exit 130' INT TERM
linux_stop_main "$@"
