#!/bin/bash
set -e
set -o pipefail

echo "Starting Common deployment (Firewall, Sysctl BBR, SSH hardening)..."

SSH_PORT="${SSH_PORT:-2222}"
SKIP_SSH_PORT_CHANGE="${SKIP_SSH_PORT_CHANGE:-false}"
HY2_PORT="${HY2_PORT:-443}"
VLESS_PORT="${VLESS_PORT:-443}"

detect_os() {
    if [ -f /etc/openwrt_release ] || [ -f /etc/openwrt_version ]; then
        echo "openwrt"
        return
    fi

    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        case "${ID:-}" in
            ubuntu|debian)
                echo "${ID}"
                return
                ;;
            rocky|rhel|almalinux|centos|fedora)
                echo "rhel"
                return
                ;;
        esac
        case " ${ID_LIKE:-} " in
            *" rhel "*|*" centos "*|*" fedora "*)
                echo "rhel"
                return
                ;;
            *" debian "*|*" ubuntu "*)
                echo "debian"
                return
                ;;
        esac
    fi

    if [ -f /etc/rocky-release ] || [ -f /etc/redhat-release ] || [ -f /etc/almalinux-release ]; then
        echo "rhel"
        return
    fi

    echo "unknown"
}

configure_firewall_nftables() {
    echo "Configuring firewall via native nftables..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable nftables || true
        systemctl start nftables || true
    fi

    local extra_ports_v4_tcp="" extra_ports_v4_udp=""
    if [ "${SSH_PORT}" != "22" ] && [ "${SKIP_SSH_PORT_CHANGE}" != "true" ]; then
        extra_ports_v4_tcp="${SSH_PORT}"
    fi

    if nft list table inet filter 2>/dev/null | grep -q 'policy drop'; then
        nft list chain inet filter input 2>/dev/null | grep -Fq 'ct state' || nft add rule inet filter input ct state related,established accept 2>/dev/null || true
        nft list chain inet filter input 2>/dev/null | grep -Fq 'iifname "lo"' || nft add rule inet filter input iifname "lo" accept 2>/dev/null || true
        nft list chain inet filter input 2>/dev/null | grep -Fq 'tcp dport 22 ' || nft add rule inet filter input tcp dport 22 accept 2>/dev/null || true
        if [ -n "${extra_ports_v4_tcp}" ]; then
            nft list chain inet filter input 2>/dev/null | grep -Fq "tcp dport ${extra_ports_v4_tcp} " || nft add rule inet filter input tcp dport "${extra_ports_v4_tcp}" accept 2>/dev/null || true
        fi
        for port in 80 443; do
            nft list chain inet filter input 2>/dev/null | grep -Fq "tcp dport ${port} " || nft add rule inet filter input tcp dport "${port}" accept 2>/dev/null || true
            nft list chain inet filter input 2>/dev/null | grep -Fq "udp dport ${port} " || nft add rule inet filter input udp dport "${port}" accept 2>/dev/null || true
        done
        if [ "${VLESS_PORT}" != "443" ] && [ "${VLESS_PORT}" != "80" ]; then
            nft list chain inet filter input 2>/dev/null | grep -Fq "tcp dport ${VLESS_PORT} " || nft add rule inet filter input tcp dport "${VLESS_PORT}" accept 2>/dev/null || true
        fi
        if [ "${HY2_PORT}" != "443" ] && [ "${HY2_PORT}" != "80" ]; then
            nft list chain inet filter input 2>/dev/null | grep -Fq "udp dport ${HY2_PORT} " || nft add rule inet filter input udp dport "${HY2_PORT}" accept 2>/dev/null || true
        fi
        return 0
    fi

    # 使用独立幂等片段替代全表覆盖 /etc/nftables.conf，绝不破坏 inet security / inet f2b-table。
    mkdir -p /etc/nftables.d
    local tmp_nft
    tmp_nft="$(mktemp)"
    cat > "${tmp_nft}" <<EOF
add table inet singctl_ports
flush table inet singctl_ports
table inet singctl_ports {
    chain input {
        type filter hook input priority 0; policy accept;
        ct state related,established accept
        iifname "lo" accept
        tcp dport 22 accept
EOF
    if [ -n "${extra_ports_v4_tcp}" ]; then
        printf '        tcp dport %s accept\n' "${extra_ports_v4_tcp}" >> "${tmp_nft}"
    fi
    cat >> "${tmp_nft}" <<EOF
        tcp dport { 80, 443 } accept
        udp dport { 80, 443 } accept
EOF
    if [ "${VLESS_PORT}" != "443" ] && [ "${VLESS_PORT}" != "80" ]; then
        printf '        tcp dport %s accept\n' "${VLESS_PORT}" >> "${tmp_nft}"
    fi
    if [ "${HY2_PORT}" != "443" ] && [ "${HY2_PORT}" != "80" ]; then
        printf '        udp dport %s accept\n' "${HY2_PORT}" >> "${tmp_nft}"
    fi
    cat >> "${tmp_nft}" <<'EOF'
    }
}
EOF
    if nft -c -f "${tmp_nft}"; then
        mv "${tmp_nft}" /etc/nftables.d/10-singctl-ports.nft
        chmod 644 /etc/nftables.d/10-singctl-ports.nft
        nft -f /etc/nftables.d/10-singctl-ports.nft
        if [ -f /etc/nftables.conf ] && ! grep -Fq 'include "/etc/nftables.d/*.nft"' /etc/nftables.conf; then
            printf '\ninclude "/etc/nftables.d/*.nft"\n' >> /etc/nftables.conf
        fi
    else
        rm -f "${tmp_nft}"
        echo "WARN: nft syntax check failed for 10-singctl-ports.nft, skipped apply"
    fi
}

is_ssh_already_converged() {
    local target="$1"
    [ -n "${target}" ] && [ "${target}" != "22" ] || return 1
    [ -f /etc/ssh/sshd_config.d/00-singctl-hardening.conf ] || return 1
    grep -Eq "^[[:space:]]*Port[[:space:]]+${target}([[:space:]]|$)" /etc/ssh/sshd_config.d/00-singctl-hardening.conf && \
    ! grep -Eq "^[[:space:]]*Port[[:space:]]+22([[:space:]]|$)" /etc/ssh/sshd_config.d/00-singctl-hardening.conf
}

configure_firewall_debian_like() {
    # Check if native nftables is active or installed without UFW
    if systemctl is-active --quiet nftables 2>/dev/null || (command -v nft >/dev/null 2>&1 && ! command -v ufw >/dev/null 2>&1); then
        configure_firewall_nftables
        return
    fi

    echo "Configuring firewall via UFW (Debian/Ubuntu)..."

    if ! command -v ufw >/dev/null 2>&1; then
        apt-get update
        apt-get install -y ufw
    fi

    if is_ssh_already_converged "${SSH_PORT}"; then
        echo "SSH already converged to port ${SSH_PORT}; allowing ${SSH_PORT} and keeping port 22 closed..."
        ufw allow "${SSH_PORT}/tcp" >/dev/null 2>&1 || ufw allow "${SSH_PORT}" || true
        ufw --force delete allow 22 >/dev/null 2>&1 || true
        ufw --force delete allow 22/tcp >/dev/null 2>&1 || true
    else
        # Keep port 22 open during transition to prevent accidental lockout!
        ufw allow 22 || true
        if [ "${SSH_PORT}" != "22" ] && [ "${SKIP_SSH_PORT_CHANGE}" != "true" ]; then
            echo "Allowing SSH transition port ${SSH_PORT}..."
            ufw allow "${SSH_PORT}" || true
        fi
    fi

    ufw --force delete allow 8444 >/dev/null 2>&1 || true
    ufw --force delete allow 8448 >/dev/null 2>&1 || true

    for port in 80 443; do
        echo "Allowing port ${port}..."
        ufw allow "${port}" || true
    done
    if [ "${VLESS_PORT}" != "443" ] && [ "${VLESS_PORT}" != "80" ]; then
        echo "Allowing custom VLESS TCP port ${VLESS_PORT}..."
        ufw allow "${VLESS_PORT}/tcp" >/dev/null 2>&1 || ufw allow "${VLESS_PORT}" || true
    fi
    if [ "${HY2_PORT}" != "443" ] && [ "${HY2_PORT}" != "80" ]; then
        echo "Allowing custom Hysteria2 UDP port ${HY2_PORT}..."
        ufw allow "${HY2_PORT}/udp" >/dev/null 2>&1 || ufw allow "${HY2_PORT}" || true
    fi

    # Ensure iptables accepts port 80 if iptables is used
    if command -v iptables >/dev/null 2>&1; then
        iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || true
    fi

    echo "Enabling UFW..."
    ufw --force enable || true
}

ensure_openwrt_allow_rule() {
    local name="$1"
    local port="$2"
    local proto="$3"

    if uci show firewall | grep -q "name='${name}'"; then
        return 0
    fi

    local section
    section="$(uci add firewall rule)"
    uci -q set "firewall.${section}.name=${name}"
    uci -q set "firewall.${section}.src=wan"
    uci -q set "firewall.${section}.dest_port=${port}"
    uci -q set "firewall.${section}.proto=${proto}"
    uci -q set "firewall.${section}.target=ACCEPT"
}

configure_firewall_openwrt() {
    echo "Configuring firewall via UCI (OpenWrt)..."
    command -v uci >/dev/null 2>&1

    # Remove legacy allow rule for SSH 22 if it exists.
    local old_sections
    old_sections="$(uci show firewall | awk -F= '/name='\''Allow-SSH-22'\''/ {print $1}' | sed 's/\.name$//')"
    if [ -n "${old_sections}" ]; then
        local s
        for s in ${old_sections}; do
            uci -q delete "${s}" || true
        done
    fi

    ensure_openwrt_allow_rule "Allow-SSH-${SSH_PORT}" "${SSH_PORT}" "tcp"
    ensure_openwrt_allow_rule "Allow-HTTP-80" "80" "tcp"
    ensure_openwrt_allow_rule "Allow-HTTPS-443" "443" "tcp udp"
    if [ "${VLESS_PORT}" != "443" ] && [ "${VLESS_PORT}" != "80" ]; then
        ensure_openwrt_allow_rule "Allow-VLESS-${VLESS_PORT}" "${VLESS_PORT}" "tcp"
    fi
    if [ "${HY2_PORT}" != "443" ] && [ "${HY2_PORT}" != "80" ]; then
        ensure_openwrt_allow_rule "Allow-HY2-${HY2_PORT}" "${HY2_PORT}" "udp"
    fi

    uci -q commit firewall
    if [ -x /etc/init.d/firewall ]; then
        /etc/init.d/firewall restart
    fi
}

configure_firewall_rhel() {
    if command -v firewall-cmd >/dev/null 2>&1 && [ "$(firewall-cmd --state 2>/dev/null || true)" = "running" ]; then
        echo "Configuring firewall via firewalld (Rocky/RHEL)..."
        if is_ssh_already_converged "${SSH_PORT}"; then
            echo "SSH already converged to port ${SSH_PORT}; allowing ${SSH_PORT} and removing port 22..."
            firewall-cmd --permanent --add-port="${SSH_PORT}/tcp" >/dev/null 2>&1 || true
            firewall-cmd --permanent --remove-service=ssh >/dev/null 2>&1 || true
            firewall-cmd --permanent --remove-port=22/tcp >/dev/null 2>&1 || true
        else
            # Keep port 22 open during transition to prevent accidental lockout!
            firewall-cmd --permanent --add-port=22/tcp >/dev/null 2>&1 || true
            if [ "${SSH_PORT}" != "22" ] && [ "${SKIP_SSH_PORT_CHANGE}" != "true" ]; then
                echo "Allowing SSH transition port ${SSH_PORT}/tcp in firewalld..."
                firewall-cmd --permanent --add-port="${SSH_PORT}/tcp" >/dev/null 2>&1 || true
            fi
        fi

        firewall-cmd --permanent --add-port=80/tcp >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port=443/tcp >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port=443/udp >/dev/null 2>&1 || true
        if [ "${VLESS_PORT}" != "443" ] && [ "${VLESS_PORT}" != "80" ]; then
            firewall-cmd --permanent --add-port="${VLESS_PORT}/tcp" >/dev/null 2>&1 || true
        fi
        if [ "${HY2_PORT}" != "443" ] && [ "${HY2_PORT}" != "80" ]; then
            firewall-cmd --permanent --add-port="${HY2_PORT}/udp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null 2>&1 || true
        return
    fi

    if command -v nft >/dev/null 2>&1; then
        configure_firewall_nftables
        return
    fi

    echo "WARN: neither firewalld nor nftables is available on RHEL-family host; skipping firewall config."
}

configure_firewall() {
    local os_name="$1"
    case "${os_name}" in
        ubuntu|debian)
            configure_firewall_debian_like
            ;;
        rhel)
            configure_firewall_rhel
            ;;
        openwrt)
            configure_firewall_openwrt
            ;;
        *)
            echo "WARN: unsupported OS for firewall setup: ${os_name}, skipping firewall config."
            ;;
    esac
}

sysctl_set() {
    local key="$1"
    local value="$2"

    touch /etc/sysctl.conf
    if grep -q "^${key}" /etc/sysctl.conf; then
        sed -i "s/^${key}.*/${key}=${value}/" /etc/sysctl.conf
    else
        echo "${key}=${value}" >> /etc/sysctl.conf
    fi
}

configure_sysctl() {
    local os_name="${1:-}"
    echo "Configuring sysctl (TCP BBR, FQ, and kernel network security baseline)..."
    sysctl_set "net.core.default_qdisc" "fq"
    sysctl_set "net.ipv4.tcp_congestion_control" "bbr"
    if [ "${os_name}" != "openwrt" ]; then
        sysctl_set "net.ipv4.tcp_syncookies" "1"
        sysctl_set "net.ipv4.conf.all.rp_filter" "1"
        sysctl_set "net.ipv4.conf.default.rp_filter" "1"
        sysctl_set "net.ipv4.conf.all.accept_redirects" "0"
        sysctl_set "net.ipv4.conf.default.accept_redirects" "0"
        sysctl_set "net.ipv6.conf.all.accept_redirects" "0"
        sysctl_set "net.ipv4.conf.all.send_redirects" "0"
        sysctl_set "net.ipv4.conf.default.send_redirects" "0"
        sysctl_set "kernel.kptr_restrict" "2"
        sysctl_set "kernel.dmesg_restrict" "1"
    fi

    echo "Applying sysctl changes..."
    sysctl -p || true
}

has_authorized_key_openwrt() {
    [ -s /etc/dropbear/authorized_keys ] || [ -s /root/.ssh/authorized_keys ]
}

has_authorized_key_openssh() {
    if [ -s /root/.ssh/authorized_keys ]; then
        return 0
    fi

    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        local user_home
        user_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
        if [ -n "${user_home}" ] && [ -s "${user_home}/.ssh/authorized_keys" ]; then
            return 0
        fi
    fi

    return 1
}

configure_ssh_openwrt() {
    echo "Configuring SSH for OpenWrt (dropbear)..."

    if ! has_authorized_key_openwrt; then
        echo "ERROR: no authorized key found, refuse to disable password authentication."
        return 1
    fi

    local sections
    sections="$(uci show dropbear | awk -F= '/=dropbear$/ {print $1}' | sed 's/^dropbear\.//')"
    if [ -z "${sections}" ]; then
        sections="@dropbear[0]"
    fi

    local sec
    for sec in ${sections}; do
        uci -q set "dropbear.${sec}.Port=${SSH_PORT}"
        uci -q set "dropbear.${sec}.PasswordAuth=off"
        uci -q set "dropbear.${sec}.RootPasswordAuth=off"
    done

    uci -q commit dropbear
    /etc/init.d/dropbear restart
}

snapshot_sshd_config() {
    local snap
    snap="$(mktemp -d /tmp/singctl-sshd-bak.XXXXXX)"
    chmod 700 "${snap}"
    [ -f /etc/ssh/sshd_config ] && cp -a /etc/ssh/sshd_config "${snap}/sshd_config" || true
    [ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d "${snap}/sshd_config.d" || true
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh.socket 2>/dev/null; then
        : > "${snap}/ssh_socket_was_active"
    fi
    printf '%s' "${snap}"
}

restore_sshd_snapshot() {
    local snap="$1"
    [ -n "${snap}" ] && [ -d "${snap}" ] || return 0
    if [ -f "${snap}/sshd_config" ]; then
        cp -a "${snap}/sshd_config" /etc/ssh/sshd_config
    fi
    if [ -d "${snap}/sshd_config.d" ]; then
        rm -rf /etc/ssh/sshd_config.d
        cp -a "${snap}/sshd_config.d" /etc/ssh/sshd_config.d
    fi
    if [ -f "${snap}/ssh_socket_was_active" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now ssh.socket 2>/dev/null || true
    fi
    rm -rf "${snap}"
}

prepare_sshd_include_and_neutralize() {
    mkdir -p /etc/ssh/sshd_config.d
    rm -f /etc/ssh/sshd_config.d/99-singctl-hardening.conf
    rm -f /etc/ssh/sshd_config.d/99-ctrl.conf
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now ssh.socket 2>/dev/null || true
    fi
    if [ -f /etc/ssh/sshd_config ] && ! grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
        local tmp_cfg
        tmp_cfg="$(mktemp)"
        {
            printf 'Include /etc/ssh/sshd_config.d/*.conf\n'
            cat /etc/ssh/sshd_config
        } > "${tmp_cfg}"
        mv "${tmp_cfg}" /etc/ssh/sshd_config
        chmod 644 /etc/ssh/sshd_config
    fi
    local conf
    for conf in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [ -f "${conf}" ] || continue
        [ "${conf}" = "/etc/ssh/sshd_config.d/00-singctl-hardening.conf" ] && continue
        if sed --version >/dev/null 2>&1; then
            sed -i -E 's/^[[:space:]]*Port[[:space:]=]+[0-9]+/# &/I; s/^[[:space:]]*PermitRootLogin[[:space:]=]+yes/# &/I; s/^[[:space:]]*X11Forwarding[[:space:]=]+yes/# &/I; s/^[[:space:]]*PasswordAuthentication[[:space:]=]+yes/# &/I; s/^[[:space:]]*KbdInteractiveAuthentication[[:space:]=]+yes/# &/I; s/^[[:space:]]*ChallengeResponseAuthentication[[:space:]=]+yes/# &/I' "${conf}"
        else
            sed -i -E 's/^[[:space:]]*Port[[:space:]=]+[0-9]+/# &/g; s/^[[:space:]]*PermitRootLogin[[:space:]=]+yes/# &/g; s/^[[:space:]]*X11Forwarding[[:space:]=]+yes/# &/g; s/^[[:space:]]*PasswordAuthentication[[:space:]=]+yes/# &/g; s/^[[:space:]]*KbdInteractiveAuthentication[[:space:]=]+yes/# &/g; s/^[[:space:]]*ChallengeResponseAuthentication[[:space:]=]+yes/# &/g' "${conf}"
        fi
    done
}

verify_sshd_effective_or_restore() {
    local sshd_bin="$1"
    local snap="$2"
    local want_port="$3"
    if ! "${sshd_bin}" -t; then
        echo "ERROR: sshd -t syntax check failed, restoring snapshot..." >&2
        restore_sshd_snapshot "${snap}"
        return 1
    fi
    local eff
    eff="$("${sshd_bin}" -T 2>/dev/null || true)"
    if ! printf '%s\n' "${eff}" | grep -Eq "^port[[:space:]]+${want_port}$" || ! printf '%s\n' "${eff}" | grep -Eq '^pubkeyauthentication[[:space:]]+yes$'; then
        echo "ERROR: sshd -T missing expected port ${want_port} or pubkeyauthentication yes, restoring snapshot..." >&2
        restore_sshd_snapshot "${snap}"
        return 1
    fi
    rm -rf "${snap}"
    return 0
}

configure_ssh_debian_like() {
    echo "Configuring SSH for Debian/Ubuntu (OpenSSH)..."

    if ! has_authorized_key_openssh; then
        echo "ERROR: no authorized key found for root/current sudo user, refuse to disable password authentication."
        return 1
    fi

    local snap
    snap="$(snapshot_sshd_config)"
    prepare_sshd_include_and_neutralize

    local want_port="${SSH_PORT}"
    if [ "${SKIP_SSH_PORT_CHANGE}" = "true" ] || [ "${SSH_PORT}" = "22" ]; then
        want_port="22"
        echo "Keeping standard SSH Port 22..."
        cat > /etc/ssh/sshd_config.d/00-singctl-hardening.conf <<EOF
Port 22
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
LogLevel VERBOSE
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
    elif is_ssh_already_converged "${SSH_PORT}"; then
        echo "Preserving already-converged single-port SSH hardening on Port ${SSH_PORT}..."
        cat > /etc/ssh/sshd_config.d/00-singctl-hardening.conf <<EOF
Port ${SSH_PORT}
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
LogLevel VERBOSE
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
    else
        echo "Adopting dual-port transition (Port 22 and Port ${SSH_PORT}) to avoid lockout..."
        cat > /etc/ssh/sshd_config.d/00-singctl-hardening.conf <<EOF
Port 22
Port ${SSH_PORT}
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
LogLevel VERBOSE
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
        echo "[SAFETY NOTICE] SSH is listening on BOTH Port 22 and Port ${SSH_PORT}."
        echo "[SAFETY NOTICE] Please ensure your cloud provider's firewall/security group allows Port ${SSH_PORT}."
    fi

    local sshd_bin
    sshd_bin="$(command -v sshd || true)"
    if [ -z "${sshd_bin}" ]; then
        sshd_bin="/usr/sbin/sshd"
    fi

    verify_sshd_effective_or_restore "${sshd_bin}" "${snap}" "${want_port}"

    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart ssh || systemctl restart sshd
    else
        service ssh restart || /etc/init.d/ssh restart || /etc/init.d/sshd restart
    fi
}

configure_ssh_rhel() {
    echo "Configuring SSH for Rocky/RHEL (OpenSSH)..."

    if ! has_authorized_key_openssh; then
        echo "ERROR: no authorized key found for root/current sudo user, refuse to disable password authentication."
        return 1
    fi

    local snap
    snap="$(snapshot_sshd_config)"
    prepare_sshd_include_and_neutralize

    local want_port="${SSH_PORT}"
    if [ "${SKIP_SSH_PORT_CHANGE}" = "true" ] || [ "${SSH_PORT}" = "22" ]; then
        want_port="22"
        echo "Keeping standard SSH Port 22..."
        cat > /etc/ssh/sshd_config.d/00-singctl-hardening.conf <<EOF
Port 22
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
LogLevel VERBOSE
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
    elif is_ssh_already_converged "${SSH_PORT}"; then
        echo "Preserving already-converged single-port SSH hardening on Port ${SSH_PORT}..."
        cat > /etc/ssh/sshd_config.d/00-singctl-hardening.conf <<EOF
Port ${SSH_PORT}
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
LogLevel VERBOSE
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
    else
        echo "Adopting dual-port transition (Port 22 and Port ${SSH_PORT}) to avoid lockout..."
        cat > /etc/ssh/sshd_config.d/00-singctl-hardening.conf <<EOF
Port 22
Port ${SSH_PORT}
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
LogLevel VERBOSE
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
        echo "[SAFETY NOTICE] SSH is listening on BOTH Port 22 and Port ${SSH_PORT}."
        echo "[SAFETY NOTICE] Please ensure your cloud provider's firewall/security group allows Port ${SSH_PORT}."
    fi

    if command -v getenforce >/dev/null 2>&1; then
        local se_state
        se_state="$(getenforce 2>/dev/null || true)"
        if [ "${se_state}" = "Enforcing" ] || [ "${se_state}" = "Permissive" ]; then
            if command -v semanage >/dev/null 2>&1 && [ "${SSH_PORT}" != "22" ] && [ "${SKIP_SSH_PORT_CHANGE}" != "true" ]; then
                if ! semanage port -l | grep -w ssh_port_t | grep -qw "${SSH_PORT}"; then
                    semanage port -a -t ssh_port_t -p tcp "${SSH_PORT}" 2>/dev/null || \
                        semanage port -m -t ssh_port_t -p tcp "${SSH_PORT}" 2>/dev/null || true
                fi
            fi
            if command -v restorecon >/dev/null 2>&1; then
                restorecon -R /etc/ssh/sshd_config.d 2>/dev/null || true
            fi
        fi
    fi

    local sshd_bin
    sshd_bin="$(command -v sshd || true)"
    if [ -z "${sshd_bin}" ]; then
        sshd_bin="/usr/sbin/sshd"
    fi

    verify_sshd_effective_or_restore "${sshd_bin}" "${snap}" "${want_port}"

    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart sshd 2>/dev/null || systemctl restart ssh
    else
        /etc/init.d/sshd restart 2>/dev/null || service sshd restart
    fi
}

harden_ssh_access() {
    local os_name="$1"
    case "${os_name}" in
        openwrt)
            configure_ssh_openwrt
            ;;
        ubuntu|debian)
            configure_ssh_debian_like
            ;;
        rhel)
            configure_ssh_rhel
            ;;
        *)
            echo "WARN: unsupported OS for SSH hardening: ${os_name}, skipping SSH hardening."
            ;;
    esac
}

verify_ssh_settings() {
    local os_name="$1"
    echo "Verifying SSH settings..."

    case "${os_name}" in
        openwrt)
            uci show dropbear | grep -E "Port=|PasswordAuth=|RootPasswordAuth=" || true
            ;;
        ubuntu|debian|rhel)
            local sshd_bin
            sshd_bin="$(command -v sshd || true)"
            if [ -z "${sshd_bin}" ]; then
                sshd_bin="/usr/sbin/sshd"
            fi
            "${sshd_bin}" -T | grep -E "port|passwordauthentication|pubkeyauthentication" || true
            ;;
    esac
}

install_fail2ban() {
    local os_name="$1"
    case "${os_name}" in
        debian|ubuntu)
            if ! command -v fail2ban-client >/dev/null 2>&1; then
                echo "Installing fail2ban (server security baseline)..."
                DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban || echo "WARN: fail2ban install failed, nftables rate-limit still protects SSH."
            fi
            if [ ! -f /var/log/auth.log ] && command -v dpkg >/dev/null 2>&1 && ! dpkg -s python3-systemd >/dev/null 2>&1; then
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-systemd >/dev/null 2>&1 || true
            fi
            if command -v systemctl >/dev/null 2>&1 && command -v fail2ban-client >/dev/null 2>&1; then
                systemctl enable fail2ban >/dev/null 2>&1 || true
            fi
            ;;
        rhel)
            if ! command -v fail2ban-client >/dev/null 2>&1; then
                echo "Installing fail2ban (server security baseline)..."
                if command -v dnf >/dev/null 2>&1; then
                    dnf install -y -q fail2ban || true
                elif command -v yum >/dev/null 2>&1; then
                    yum install -y -q fail2ban || true
                fi
            fi
            if command -v systemctl >/dev/null 2>&1 && command -v fail2ban-client >/dev/null 2>&1; then
                systemctl enable fail2ban >/dev/null 2>&1 || true
            fi
            ;;
        *)
            ;;
    esac
}

OS_NAME="$(detect_os)"
echo "Detected OS: ${OS_NAME}"

configure_firewall "${OS_NAME}"
configure_sysctl "${OS_NAME}"
echo "Hardening SSH access..."
harden_ssh_access "${OS_NAME}"
verify_ssh_settings "${OS_NAME}"
install_fail2ban "${OS_NAME}"

echo "Common deployment completed successfully."
