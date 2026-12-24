// 文件职责：生成远端 sshd 全量配置快照、Line-1 Include、sshd -T 校验门禁、别名死人开关保险丝与下游服务联动脚本。
package ssh

import (
	"fmt"
	"strconv"
	"strings"
)

const restoreSshdSnapshotFunc = `restore_sshd_snapshot() {
    local snap="$1"
    [ -n "$snap" ] && [ -d "$snap" ] || return 0
    if [ -f "$snap/sshd_config" ]; then
        cp -a "$snap/sshd_config" /etc/ssh/sshd_config
    fi
    if [ -d "$snap/sshd_config.d" ]; then
        rm -rf /etc/ssh/sshd_config.d
        cp -a "$snap/sshd_config.d" /etc/ssh/sshd_config.d
    fi
    if [ -f "$snap/ssh_socket_was_active" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now ssh.socket 2>/dev/null || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
    elif command -v service >/dev/null 2>&1; then
        service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || service ssh restart 2>/dev/null || service sshd restart 2>/dev/null || true
    fi
}
`

// BuildPrepareSshdConfigScript 构建全量备份 /etc/ssh 配置、顶部插入 Include、大小写不敏感注释与停用 ssh.socket 的 POSIX 脚本。
func BuildPrepareSshdConfigScript(snapDir string) string {
	if strings.TrimSpace(snapDir) == "" {
		snapDir = "/tmp/singctl-sshd-bak"
	}
	return fmt.Sprintf(`set -e
SNAP_DIR=%s
if [ ! -d "$SNAP_DIR" ]; then
    mkdir -p "$SNAP_DIR"
    chmod 700 "$SNAP_DIR"
    [ -f /etc/ssh/sshd_config ] && cp -a /etc/ssh/sshd_config "$SNAP_DIR/sshd_config" || true
    [ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d "$SNAP_DIR/sshd_config.d" || true
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh.socket 2>/dev/null; then
        : > "$SNAP_DIR/ssh_socket_was_active"
    fi
fi
mkdir -p /etc/ssh/sshd_config.d
rm -f /etc/ssh/sshd_config.d/99-singctl-hardening.conf /etc/ssh/sshd_config.d/99-ctrl.conf
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now ssh.socket 2>/dev/null || true
fi
if [ -f /etc/ssh/sshd_config ]; then
    if ! grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
        tmp_cfg="$(mktemp)"
        {
            printf 'Include /etc/ssh/sshd_config.d/*.conf\n'
            cat /etc/ssh/sshd_config
        } > "$tmp_cfg"
        mv "$tmp_cfg" /etc/ssh/sshd_config
        chmod 644 /etc/ssh/sshd_config
    fi
    for conf in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [ -f "${conf}" ] || continue
        [ "${conf}" = "%s" ] && continue
        if sed --version >/dev/null 2>&1; then
            sed -i -E 's/^[[:space:]]*Port[[:space:]=]+[0-9]+/# &/I; s/^[[:space:]]*PasswordAuthentication[[:space:]=]+yes/# &/I; s/^[[:space:]]*KbdInteractiveAuthentication[[:space:]=]+yes/# &/I; s/^[[:space:]]*ChallengeResponseAuthentication[[:space:]=]+yes/# &/I; s/^[[:space:]]*PermitRootLogin[[:space:]=]+/# &/I; s/^[[:space:]]*X11Forwarding[[:space:]=]+yes/# &/I' "${conf}"
        else
            sed -i -E 's/^[[:space:]]*[Pp][Oo][Rr][Tt][[:space:]=]+[0-9]+/# &/g; s/^[[:space:]]*[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd][Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn][[:space:]=]+[Yy][Ee][Ss]/# &/g; s/^[[:space:]]*[Kk][Bb][Dd][Ii][Nn][Tt][Ee][Rr][Aa][Cc][Tt][Ii][Vv][Ee][Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn][[:space:]=]+[Yy][Ee][Ss]/# &/g; s/^[[:space:]]*[Cc][Hh][Aa][Ll][Ll][Ee][Nn][Gg][Ee][Rr][Ee][Ss][Pp][Oo][Nn][Ss][Ee][Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn][[:space:]=]+[Yy][Ee][Ss]/# &/g' "${conf}"
        fi
    done
fi
`, EscapeShellArg(snapDir), HardeningConfPath)
}

// BuildSyntaxCheckScript 生成写后 sshd -t 检查脚本；失败时立即还原配置快照。
func BuildSyntaxCheckScript(snapDir string) string {
	return restoreSshdSnapshotFunc + fmt.Sprintf(`set -e
sshd_bin="$(command -v sshd || echo '/usr/sbin/sshd')"
if [ -x "$sshd_bin" ] && ! "$sshd_bin" -t; then
    restore_sshd_snapshot %s
    exit 1
fi
`, EscapeShellArg(snapDir))
}

// BuildRestoreSnapshotScript 生成显式回滚脚本。
func BuildRestoreSnapshotScript(snapDir string) string {
	return restoreSshdSnapshotFunc + fmt.Sprintf("restore_sshd_snapshot %s\n", EscapeShellArg(snapDir))
}

// BuildReloadSshdScript 生成 reload/restart sshd 脚本。
func BuildReloadSshdScript() string {
	return `set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || systemctl restart sshd
elif command -v service >/dev/null 2>&1; then
    service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || service ssh restart 2>/dev/null || service sshd restart
else
    /etc/init.d/ssh reload 2>/dev/null || /etc/init.d/sshd reload 2>/dev/null || /etc/init.d/ssh restart 2>/dev/null || /etc/init.d/sshd restart
fi
`
}

// BuildArmDeadManRollbackScript 在别名模式切换前埋设脱离 SSH 会话的 30 秒自动回滚保险丝。
func BuildArmDeadManRollbackScript(snapDir, commitMarker string, delaySec int) string {
	if delaySec <= 0 {
		delaySec = 30
	}
	inner := restoreSshdSnapshotFunc + fmt.Sprintf(`sleep %d
if [ ! -f %s ]; then
    restore_sshd_snapshot %s
fi
rm -rf %s %s
`, delaySec, EscapeShellArg(commitMarker), EscapeShellArg(snapDir), EscapeShellArg(snapDir), EscapeShellArg(commitMarker))
	return fmt.Sprintf("COMMIT_MARKER=%s\nrm -f \"$COMMIT_MARKER\"\nnohup sh -c %s </dev/null >/dev/null 2>&1 &\n", EscapeShellArg(commitMarker), EscapeShellArg(inner))
}

// BuildDisarmDeadManScript 在外部拨测通过后写入 COMMIT_MARKER 解除保险丝并清理快照。
func BuildDisarmDeadManScript(snapDir, commitMarker string) string {
	return fmt.Sprintf(`touch %s
rm -rf %s
echo "DISARM_DEADMAN_OK"
`, EscapeShellArg(commitMarker), EscapeShellArg(snapDir))
}

// BuildDownstreamSyncScript 在 SSH 端口加固验证通过后同步 singctl.yaml、wstunnel.service、nft 防火墙与 fail2ban。
func BuildDownstreamSyncScript(targetPort int) string {
	p := strconv.Itoa(targetPort)
	return fmt.Sprintf(`if [ -f /etc/singctl/singctl.yaml ]; then
    if grep -Eq '^[[:space:]]*ssh_port:[[:space:]]*[0-9]+' /etc/singctl/singctl.yaml; then
        tmp_y="$(mktemp)"
        sed -E 's/^([[:space:]]*ssh_port:[[:space:]]*)[0-9]+/\1%s/' /etc/singctl/singctl.yaml > "$tmp_y"
        chmod 600 "$tmp_y"
        mv "$tmp_y" /etc/singctl/singctl.yaml
    fi
fi
if [ -f /etc/systemd/system/wstunnel.service ] && grep -q -- '127\.0\.0\.1:' /etc/systemd/system/wstunnel.service; then
    sed -i -E 's/(127\.0\.0\.1:)[0-9]+/\1%s/g' /etc/systemd/system/wstunnel.service
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
        systemctl restart wstunnel 2>/dev/null || true
    fi
fi
if command -v singctl >/dev/null 2>&1; then
    singctl fw reconcile --if-managed --persist-caller-ip 2>/dev/null || true
    singctl fw sync-f2b 2>/dev/null || true
elif command -v fail2ban-client >/dev/null 2>&1; then
    mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/fail2ban.d
    cat << 'F2BDBEOF' > /etc/fail2ban/fail2ban.d/99-singctl-db.local
[Definition]
dbpurgeage = 35d
F2BDBEOF
    F2B_BANACTION="iptables-multiport"
    if command -v nft >/dev/null 2>&1 && [ -f /etc/fail2ban/action.d/nftables.conf ]; then
        F2B_BANACTION="nftables[type=multiport, blocktype=drop, actionstart_on_demand=false]"
    fi
    F2B_BACKEND_LINE=""
    if [ ! -f /var/log/auth.log ] && command -v journalctl >/dev/null 2>&1; then
        F2B_BACKEND_LINE="backend = systemd"
    fi
    cat << F2BEOF > /etc/fail2ban/jail.d/99-singctl-sshd.local
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10 198.19.254.254

[sshd]
enabled = true
port = %s
mode = aggressive
findtime = 6h
maxretry = 5
bantime = 24h
banaction = ${F2B_BANACTION}
${F2B_BACKEND_LINE}
F2BEOF
    if fail2ban-client -t >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
        systemctl restart fail2ban 2>/dev/null || true
    fi
fi
`, p, p, p)
}
