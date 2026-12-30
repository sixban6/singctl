#!/bin/sh

#################################################
# SingCtl 自动安装脚本
# 功能：从GitHub自动下载最新版本并安装
# 兼容：POSIX sh (busybox, dash, ash等)
#################################################

set -e

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'    # 青色，比蓝色更清晰
NC='\033[0m' # No Color

# 配置变量
GITHUB_REPO="sixban6/singctl"
# OpenWrt 使用 /usr/bin，其他系统使用 /usr/local/bin
IS_OPENWRT="false"
if [ -f "/etc/openwrt_release" ] || [ -f "/etc/openwrt_version" ]; then
    IS_OPENWRT="true"
    INSTALL_DIR="/usr/bin"
else
    INSTALL_DIR="/usr/local/bin"
fi
CONFIG_DIR="/etc/singctl"
CONFIG_FILE="$CONFIG_DIR/singctl.yaml"
TEMP_DIR="/tmp/singctl-install"
IS_FIRST_INSTALL="false"
if [ ! -f "$INSTALL_DIR/singctl" ] && [ ! -f "$CONFIG_FILE" ]; then
    IS_FIRST_INSTALL="true"
fi
# 镜像亲和状态：任一联网步骤直连受阻并回退至镜像后自动记忆，避免后续步骤重复撞墙等待
PREFER_MIRROR="${SINGCTL_PREFER_MIRROR:-false}"
BOOTSTRAP_TMP_SCRIPT=""
SINGCTL_INSTALL_SCRIPT_URL="${SINGCTL_INSTALL_SCRIPT_URL:-https://raw.githubusercontent.com/$GITHUB_REPO/main/install.sh}"

# 获取当前时间
timestamp() {
    date "+%Y-%m-%d %H:%M:%S"
}

# 检测终端颜色支持
supports_color() {
    [ -t 1 ] && [ -n "$TERM" ] && [ "$TERM" != "dumb" ]
}

# 检测目标 TTY 路径当前是否真正可打开读取（排除无控制终端的 Docker / cron / systemd 等场景）
can_open_tty() {
    local p="${1:-/dev/tty}"
    [ -n "$p" ] && ( exec < "$p" ) 2>/dev/null
}

# 写入静默详细日志（自动创建并收口为 0600 权限）
log_detail() {
    local level="$1" msg="$2"
    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    [ -n "$log_file" ] || return 0
    {
        if [ ! -f "$log_file" ]; then
            : > "$log_file"
            chmod 600 "$log_file" 2>/dev/null || true
        fi
        printf "%s [%s] %s\n" "$(timestamp)" "$level" "$msg" >> "$log_file"
    } 2>/dev/null || true
}

# 输出函数 (POSIX兼容) — 默认归档至 0600 日志，仅在 -v / SINGCTL_VERBOSE=1 时实时回显
echo_info() {
    log_detail "INFO" "$1"
    [ "${SINGCTL_VERBOSE:-0}" = "1" ] || return 0
    if supports_color; then
        printf "\033[0;36m%s [INFO] %s\033[0m\n" "$(timestamp)" "$1"
    else
        printf "%s [INFO] %s\n" "$(timestamp)" "$1"
    fi
}

echo_success() {
    log_detail "SUCCESS" "$1"
    [ "${SINGCTL_VERBOSE:-0}" = "1" ] || return 0
    if supports_color; then
        printf "\033[0;32m%s [SUCCESS] %s\033[0m\n" "$(timestamp)" "$1"
    else
        printf "%s [SUCCESS] %s\n" "$(timestamp)" "$1"
    fi
}

echo_warning() {
    log_detail "WARNING" "$1"
    [ "${SINGCTL_VERBOSE:-0}" = "1" ] || return 0
    if supports_color; then
        printf "\033[0;33m%s [WARNING] %s\033[0m\n" "$(timestamp)" "$1"
    else
        printf "%s [WARNING] %s\n" "$(timestamp)" "$1"
    fi
}

echo_error() {
    log_detail "ERROR" "$1"
    if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
        printf "\r\033[2K"
    fi
    if supports_color; then
        printf "\033[2m│\033[0m  \033[1;91m✕ %s\033[0m\n" "$1"
    else
        printf "│  ✕ %s\n" "$1"
    fi
}

# Clack 风格现代终端步骤导轨输出（POSIX 兼容，非 TTY 自动退化）
ui_banner() {
    local title="$1" subtitle="${2:-}"
    if supports_color; then
        printf "\033[0;36m╭─\033[0m \033[1;97m%s\033[0m\n" "$title"
        if [ -n "$subtitle" ]; then
            printf "\033[2m│  %s\033[0m\n" "$subtitle"
        fi
        printf "\033[2m│\033[0m\n"
    else
        printf "╭─ %s\n" "$title"
        if [ -n "$subtitle" ]; then
            printf "│  %s\n" "$subtitle"
        fi
        printf "│\n"
    fi
}

ui_rail_blank() {
    if supports_color; then
        printf "\033[2m│\033[0m\n"
    else
        printf "│\n"
    fi
}

ui_rail_note() {
    if supports_color; then
        printf "\033[2m│\033[0m  \033[2m%s\033[0m\n" "$1"
    else
        printf "│  %s\n" "$1"
    fi
}

ui_step() {
    if supports_color; then
        printf "\033[0;36m◇\033[0m \033[1m%s\033[0m\n" "$1"
    else
        printf "◇ %s\n" "$1"
    fi
}

ui_done() {
    if supports_color; then
        printf "\033[0;32m◆\033[0m %s\n" "$1"
    else
        printf "◆ %s\n" "$1"
    fi
}

ui_warn() {
    if supports_color; then
        printf "\033[1;93m▲ %s\033[0m\n" "$1"
    else
        printf "▲ %s\n" "$1"
    fi
}

# 渲染简洁步骤进度条（真实终端下同轨单行原地刷新，完成后由 ui_step_done 折叠）
ui_progress() {
    local cur="$1" total="$2" label="$3"
    [ "$total" -gt 0 ] 2>/dev/null || total=1
    local pct=$((cur * 100 / total))
    local width=20
    local filled=$((cur * width / total))
    local empty=$((width - filled))
    local bar="" i=0
    while [ "$i" -lt "$filled" ]; do bar="${bar}█"; i=$((i + 1)); done
    i=0
    while [ "$i" -lt "$empty" ]; do bar="${bar}░"; i=$((i + 1)); done
    if [ -t 1 ] && [ "${TERM:-}" != "dumb" ] && [ "${SINGCTL_VERBOSE:-0}" != "1" ]; then
        if supports_color; then
            printf "\r\033[2K\033[2m│\033[0m  \033[1;96m[%d/%d]\033[0m %s  \033[0;36m[%s]\033[0m %3d%%" "$cur" "$total" "$label" "$bar" "$pct"
        else
            printf "\r\033[2K│  [%d/%d] %s  [%s] %3d%%" "$cur" "$total" "$label" "$bar" "$pct"
        fi
    else
        printf "│  [%d/%d] %s  [%s] %d%%\n" "$cur" "$total" "$label" "$bar" "$pct"
    fi
}

# 将进行中步骤折叠为干净一致的绿勾单行
ui_step_done() {
    local cur="$1" total="$2" label="$3"
    if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
        printf "\r\033[2K"
    fi
    if supports_color; then
        printf "\033[2m│\033[0m  \033[1;92m✓\033[0m [%d/%d] %s\n" "$cur" "$total" "$label"
    else
        printf "│  ✓ [%d/%d] %s\n" "$cur" "$total" "$label"
    fi
}

# 渲染阶段完成 100% 满格总进度
ui_finish_bar() {
    local label="$1"
    if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
        printf "\r\033[2K"
    fi
    if supports_color; then
        printf "\033[1;92m◆\033[0m \033[1m%s\033[0m  \033[1;92m[████████████████████]\033[0m \033[1;92m100%%\033[0m\n" "$label"
    else
        printf "◆ %s  [████████████████████] 100%%\n" "$label"
    fi
}

# 计算含东亚宽字符与全角标点的终端显示列宽（ASCII/2字节符号/U+2xxx=1，CJK/全角/Emoji=2）
ui_display_width() {
    printf '%s' "$1" | od -An -tu1 | awk '
        {
            for (i = 1; i <= NF; i++) {
                b = $i + 0
                if (b < 128) {
                    w += 1
                } else if (b >= 192 && b <= 226) {
                    w += 1
                } else if (b >= 227) {
                    w += 2
                }
            }
        }
        END { print w + 0 }
    '
}

ui_repeat_char() {
    local ch="$1" count="$2" out="" i=0
    while [ "$i" -lt "$count" ]; do
        out="${out}${ch}"
        i=$((i + 1))
    done
    printf "%s" "$out"
}

# 按真实终端显示列宽绘制挂在 Clack 导轨下的封闭圆角摘要卡（参数格式: "标签|内容"）
ui_summary_card() {
    local title="$1"
    shift

    local title_w=0 max_key_w=0 inner_w=56
    title_w=$(ui_display_width "$title")
    local min_title_w=$((title_w + 5))
    [ "$min_title_w" -gt "$inner_w" ] && inner_w="$min_title_w"

    local row="" k="" v="" kw=0 vw=0
    for row in "$@"; do
        k="${row%%|*}"
        kw=$(ui_display_width "$k")
        [ "$kw" -gt "$max_key_w" ] && max_key_w="$kw"
    done

    for row in "$@"; do
        v="${row#*|}"
        vw=$(ui_display_width "$v")
        local req=$((max_key_w + vw + 6))
        [ "$req" -gt "$inner_w" ] && inner_w="$req"
    done

    local top_dashes=$((inner_w - title_w - 3))
    local top_fill="" bot_fill=""
    top_fill=$(ui_repeat_char "─" "$top_dashes")
    bot_fill=$(ui_repeat_char "─" "$inner_w")

    if supports_color; then
        printf "\033[2m│\033[0m  \033[0;36m╭─\033[0m \033[1;97m%s\033[0m \033[0;36m%s╮\033[0m\n" "$title" "$top_fill"
    else
        printf "│  ╭─ %s %s╮\n" "$title" "$top_fill"
    fi

    for row in "$@"; do
        k="${row%%|*}"
        v="${row#*|}"
        kw=$(ui_display_width "$k")
        vw=$(ui_display_width "$v")
        local kpad="" vpad=""
        kpad=$(ui_repeat_char " " "$((max_key_w - kw))")
        vpad=$(ui_repeat_char " " "$((inner_w - 6 - max_key_w - vw))")
        if supports_color; then
            printf "\033[2m│\033[0m  \033[0;36m│\033[0m  \033[2m%s%s\033[0m  \033[1;97m%s\033[0m%s  \033[0;36m│\033[0m\n" "$k" "$kpad" "$v" "$vpad"
        else
            printf "│  │  %s%s  %s%s  │\n" "$k" "$kpad" "$v" "$vpad"
        fi
    done

    if supports_color; then
        printf "\033[2m│\033[0m  \033[0;36m╰%s╯\033[0m\n" "$bot_fill"
    else
        printf "│  ╰%s╯\n" "$bot_fill"
    fi
}

# 闭合 Clack 导轨尾笔
ui_outro() {
    if supports_color; then
        printf "\033[1;92m╰─ %s\033[0m\n\n" "$1"
    else
        printf "╰─ %s\n\n" "$1"
    fi
}

# 静默执行步骤命令（输出归档至 0600 日志；成功后折叠进度条为简洁勾号，失败时当场爆出最后 25 行错误明细）
ui_run_quiet() {
    local cur="$1" total="$2" label="$3"
    shift 3
    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    if [ "${SINGCTL_VERBOSE:-0}" = "1" ]; then
        ui_step "[$cur/$total] $label"
        "$@"
        return $?
    fi

    local step_tmp="${log_file}.step.$$"
    touch "$log_file" 2>/dev/null || true
    chmod 600 "$log_file" 2>/dev/null || true
    ui_progress "$cur" "$total" "$label"
    if "$@" > "$step_tmp" 2>&1; then
        cat "$step_tmp" >> "$log_file" 2>/dev/null || true
        rm -f "$step_tmp"
        ui_step_done "$cur" "$total" "$label"
        return 0
    else
        local rc=$?
        cat "$step_tmp" >> "$log_file" 2>/dev/null || true
        if supports_color; then
            printf "\r\033[2K\033[1;91m│  ✕ [%d/%d] %s 失败 (退出码: %d)\033[0m\n" "$cur" "$total" "$label" "$rc"
            printf "\033[1;91m│  ╭─ \033[1;41;97m[高危]\033[1;91m 安装失败 · 错误诊断 ───────────────────────────────────╮\033[0m\n"
            printf "\033[1;91m│  │  以下为失败前最后 25 行原始输出 (完整日志: %s)\033[0m\n" "$log_file"
        else
            printf "│  ✕ [%d/%d] %s 失败 (退出码: %d)\n" "$cur" "$total" "$label" "$rc"
            printf "│  ╭─ [高危] 安装失败 · 错误诊断 ───────────────────────────────────────╮\n"
            printf "│  │  以下为失败前最后 25 行原始输出 (完整日志: %s)\n" "$log_file"
        fi
        tail -n 25 "$step_tmp" 2>/dev/null | sed 's/^/│    /' || true
        printf "│  ╰────────────────────────────────────────────────────────────────────╯\n"
        rm -f "$step_tmp"
        return "$rc"
    fi
}

# 静默执行可选步骤（失败时不阻断整体安装，转为醒目告警行并记录日志）
ui_run_quiet_optional() {
    local cur="$1" total="$2" label="$3" warn_msg="$4"
    shift 4
    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    local step_tmp="${log_file}.step.$$"
    touch "$log_file" 2>/dev/null || true
    chmod 600 "$log_file" 2>/dev/null || true
    ui_progress "$cur" "$total" "$label"
    if "$@" > "$step_tmp" 2>&1; then
        cat "$step_tmp" >> "$log_file" 2>/dev/null || true
        rm -f "$step_tmp"
        ui_step_done "$cur" "$total" "$label"
    else
        cat "$step_tmp" >> "$log_file" 2>/dev/null || true
        rm -f "$step_tmp"
        if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
            printf "\r\033[2K"
        fi
        if supports_color; then
            printf "\033[2m│\033[0m  \033[1;93m▲\033[0m [%d/%d] %s\n" "$cur" "$total" "$warn_msg"
        else
            printf "│  ▲ [%d/%d] %s\n" "$cur" "$total" "$warn_msg"
        fi
    fi
    return 0
}

# 错误处理（失败时爆出最近 20 行详细日志诊断）
error_exit() {
    echo_error "$1"
    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    if [ -s "$log_file" ]; then
        if supports_color; then
            printf "\033[1;91m│  ╭─ \033[1;41;97m[高危]\033[1;91m 安装中断 · 错误诊断 ───────────────────────────────────╮\033[0m\n"
            printf "\033[1;91m│  │  %s (完整日志: %s)\033[0m\n" "$1" "$log_file"
        else
            printf "│  ╭─ [高危] 安装中断 · 错误诊断 ───────────────────────────────────────╮\n"
            printf "│  │  %s (完整日志: %s)\n" "$1" "$log_file"
        fi
        tail -n 20 "$log_file" 2>/dev/null | sed 's/^/│    /' || true
        printf "│  ╰────────────────────────────────────────────────────────────────────╯\n"
    fi
    cleanup
    exit 1
}

# 清理函数（静默回收临时目录，不破坏 Clack 尾笔排版）
cleanup() {
    if [ -n "${BOOTSTRAP_TMP_SCRIPT:-}" ] && [ -f "$BOOTSTRAP_TMP_SCRIPT" ]; then
        rm -f "$BOOTSTRAP_TMP_SCRIPT" 2>/dev/null || true
    fi
    if [ -d "$TEMP_DIR" ]; then
        rm -rf "$TEMP_DIR"
    fi
}

# 捕获退出信号进行清理（作为测试函数库加载时不注册全局 trap）
if [ "${SINGCTL_INSTALL_LIB_ONLY:-0}" != "1" ]; then
    trap cleanup EXIT
fi

# 获取当前有效 UID（支持单测通过 SINGCTL_MOCK_UID 注入）
current_uid() {
    if [ -n "${SINGCTL_MOCK_UID+x}" ]; then
        printf "%s" "$SINGCTL_MOCK_UID"
        return 0
    fi
    id -u
}

# POSIX 单引号安全转义，供 su -c 拼接子命令时防参数注入
sh_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# 判定 $0 是否为可读且带 shebang (#!) 的真实脚本文件（严防 curl | sh 下把 sh / /bin/sh 二进制传入 sudo sh）
is_reusable_script_file() {
    local candidate="${1:-}"
    [ -n "$candidate" ] || return 1
    case "$candidate" in
        /dev/*|/proc/*)
            return 1
            ;;
    esac
    local base=""
    base=$(basename "$candidate" 2>/dev/null || printf "%s" "$candidate")
    case "$base" in
        sh|-sh|dash|bash|ash|zsh|ksh)
            return 1
            ;;
    esac
    [ -f "$candidate" ] && [ -r "$candidate" ] || return 1
    local magic=""
    magic=$(dd if="$candidate" bs=2 count=1 2>/dev/null | tr -d '\0' || true)
    [ "$magic" = "#!" ]
}

# 管道模式 (curl | sh) 下物化 0600 临时引导脚本并校验 #! 头，官方源受阻时自动回退镜像
materialize_bootstrap_script() {
    local boot_dir="${SINGCTL_BOOTSTRAP_DIR:-/tmp}"
    mkdir -p "$boot_dir" 2>/dev/null || true
    local tmp_script=""
    local old_umask=""
    old_umask=$(umask)
    umask 077
    tmp_script=$(mktemp "$boot_dir/singctl-bootstrap.XXXXXX" 2>/dev/null || printf "%s/singctl-bootstrap.%s" "$boot_dir" "$$")
    : > "$tmp_script"
    chmod 600 "$tmp_script" 2>/dev/null || true
    umask "$old_umask"
    BOOTSTRAP_TMP_SCRIPT="$tmp_script"

    local fetched="false"
    if curl -fsSL --connect-timeout 6 --max-time 15 -o "$tmp_script" "$SINGCTL_INSTALL_SCRIPT_URL" 2>/dev/null; then
        fetched="true"
    else
        case "$SINGCTL_INSTALL_SCRIPT_URL" in
            https://*)
                local mp=""
                for mp in "https://ghfast.top" "https://gh-proxy.com"; do
                    if curl -fsSL --connect-timeout 6 --max-time 15 -o "$tmp_script" "${mp}/${SINGCTL_INSTALL_SCRIPT_URL}" 2>/dev/null; then
                        PREFER_MIRROR="true"
                        fetched="true"
                        break
                    fi
                done
                ;;
        esac
    fi

    local magic=""
    if [ "$fetched" = "true" ] && [ -s "$tmp_script" ]; then
        magic=$(dd if="$tmp_script" bs=2 count=1 2>/dev/null | tr -d '\0' || true)
    fi
    if [ "$fetched" != "true" ] || [ "$magic" != "#!" ]; then
        rm -f "$tmp_script" 2>/dev/null || true
        BOOTSTRAP_TMP_SCRIPT=""
        error_exit "下载安装引导脚本失败或内容校验异常，请检查网络连接"
    fi
}

# 按需原地自提权：root (OpenWrt/VPS) 0ms 直通；非 root (macOS/普通 Linux) 自动绑定 /dev/tty 并安全透传参数与变量
ensure_root() {
    local uid=""
    uid=$(current_uid)
    if [ "$uid" -eq 0 ] 2>/dev/null; then
        return 0
    fi
    if [ "${SINGCTL_ESCALATED:-0}" = "1" ]; then
        error_exit "提权后仍非 root 权限 (UID=${uid})，已中止运行"
    fi

    local tty_path="${SINGCTL_TTY_PATH:-/dev/tty}"
    local has_tty="false"
    if can_open_tty "$tty_path"; then
        has_tty="true"
    fi

    local escalator=""
    if command -v sudo >/dev/null 2>&1; then
        if sudo -n true >/dev/null 2>&1; then
            escalator="sudo-nopass"
        elif [ "$has_tty" = "true" ]; then
            escalator="sudo"
        else
            echo_error "当前为非 root 用户且无交互终端 (/dev/tty)，无法输入 sudo 密码"
            ui_rail_note "请切换 root 用户运行，或在交互终端执行: curl -fsSL https://raw.githubusercontent.com/$GITHUB_REPO/main/install.sh | sudo sh"
            exit 1
        fi
    elif [ "$has_tty" = "true" ] && command -v doas >/dev/null 2>&1; then
        escalator="doas"
    elif [ "$has_tty" = "true" ] && command -v su >/dev/null 2>&1; then
        escalator="su"
    else
        echo_error "此脚本需要管理员 (root) 权限运行，且当前环境未检测到可用的 sudo / doas"
        ui_rail_note "请切换至 root 用户后执行: curl -fsSL https://raw.githubusercontent.com/$GITHUB_REPO/main/install.sh | sh"
        exit 1
    fi

    for _arg in "$@"; do
        case "$_arg" in
            -v|--verbose)
                SINGCTL_VERBOSE=1
                ;;
        esac
    done

    local script_path=""
    if is_reusable_script_file "$0"; then
        case "$0" in
            /*)
                script_path="$0"
                ;;
            *)
                script_path="$(pwd)/$0"
                ;;
        esac
    else
        materialize_bootstrap_script
        script_path="$BOOTSTRAP_TMP_SCRIPT"
    fi

    local invoking_user="${SINGCTL_INVOKING_USER:-}"
    if [ -z "$invoking_user" ]; then
        invoking_user=$(id -un 2>/dev/null || printf "%s" "${USER:-}")
    fi
    case "$invoking_user" in
        *[!A-Za-z0-9._-]*)
            invoking_user=""
            ;;
    esac

    if [ "${SINGCTL_BANNER_SHOWN:-0}" != "1" ]; then
        ui_banner "SingCtl 一键安装向导" "自动识别平台与拓扑 · SHA-256 强校验 · 全程零摩擦引导"
        SINGCTL_BANNER_SHOWN="1"
    fi

    set -- "SINGCTL_ESCALATED=1" \
        ${SINGCTL_BANNER_SHOWN:+"SINGCTL_BANNER_SHOWN=$SINGCTL_BANNER_SHOWN"} \
        ${invoking_user:+"SINGCTL_INVOKING_USER=$invoking_user"} \
        ${PREFER_MIRROR:+"SINGCTL_PREFER_MIRROR=$PREFER_MIRROR"} \
        ${SINGCTL_VERBOSE:+"SINGCTL_VERBOSE=$SINGCTL_VERBOSE"} \
        ${SINGCTL_SKIP_CHECKSUM:+"SINGCTL_SKIP_CHECKSUM=$SINGCTL_SKIP_CHECKSUM"} \
        ${SINGCTL_FORCE_LITE:+"SINGCTL_FORCE_LITE=$SINGCTL_FORCE_LITE"} \
        ${SINGCTL_TTY_PATH:+"SINGCTL_TTY_PATH=$SINGCTL_TTY_PATH"} \
        ${SINGCTL_ROOT_PREFIX:+"SINGCTL_ROOT_PREFIX=$SINGCTL_ROOT_PREFIX"} \
        ${SINGCTL_INSTALL_LOG:+"SINGCTL_INSTALL_LOG=$SINGCTL_INSTALL_LOG"} \
        ${SINGCTL_BOOTSTRAP_DIR:+"SINGCTL_BOOTSTRAP_DIR=$SINGCTL_BOOTSTRAP_DIR"} \
        ${SINGCTL_CHECKSUMS_URL:+"SINGCTL_CHECKSUMS_URL=$SINGCTL_CHECKSUMS_URL"} \
        "sh" "$script_path" "$@"

    local rc=0
    case "$escalator" in
        sudo-nopass)
            ui_step "检测到当前为非 root 用户，已通过免密 sudo 自动提权继续安装..."
            if [ "$has_tty" = "true" ]; then
                sudo env "$@" < "$tty_path" || rc=$?
            else
                sudo env "$@" || rc=$?
            fi
            ;;
        sudo)
            ui_step "检测到当前为非 root 用户，正在请求管理员权限 (sudo)..."
            sudo env "$@" < "$tty_path" || rc=$?
            ;;
        doas)
            ui_step "检测到当前为非 root 用户，正在请求管理员权限 (doas)..."
            doas env "$@" < "$tty_path" || rc=$?
            ;;
        su)
            ui_step "检测到当前为非 root 用户，正在请求 root 密码 (su)..."
            local cmd_str="env" q_item="" item=""
            for item in "$@"; do
                q_item=$(sh_quote "$item")
                cmd_str="${cmd_str} ${q_item}"
            done
            su root -c "$cmd_str" < "$tty_path" || rc=$?
            ;;
    esac

    if [ -n "${BOOTSTRAP_TMP_SCRIPT:-}" ] && [ -f "$BOOTSTRAP_TMP_SCRIPT" ]; then
        rm -f "$BOOTSTRAP_TMP_SCRIPT" 2>/dev/null || true
        BOOTSTRAP_TMP_SCRIPT=""
    fi
    exit "$rc"
}

# 向后兼容旧函数名
check_permissions() {
    ensure_root "$@"
}

# 解析 macOS 桌面归属用户名（提权场景回溯到实际登录桌面账号）
resolve_macos_owner() {
    [ "${OS:-}" = "darwin" ] || return 1
    local owner="${SINGCTL_INVOKING_USER:-${SUDO_USER:-${DOAS_USER:-}}}"
    [ -n "$owner" ] && [ "$owner" != "root" ] || return 1
    case "$owner" in
        *[!A-Za-z0-9._-]*)
            return 1
            ;;
    esac
    id "$owner" >/dev/null 2>&1 || return 1
    printf "%s" "$owner"
}

# 在 macOS 提权安装后恢复配置目录归属权，保障日常免 sudo 使用并严守 0700/0600 权限
fix_macos_config_owner() {
    local owner=""
    owner=$(resolve_macos_owner) || return 0
    chown -R "$owner" "$CONFIG_DIR" 2>/dev/null || true
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true
    [ -f "$CONFIG_FILE" ] && chmod 600 "$CONFIG_FILE" 2>/dev/null || true
}

# 在 macOS 下以桌面登录用户身份执行客户端生成/WebUI 命令，避免配置或 HOME 落到 /var/root
run_as_client_user() {
    local owner=""
    if owner=$(resolve_macos_owner) && [ "$(current_uid)" -eq 0 ] 2>/dev/null && command -v sudo >/dev/null 2>&1; then
        local owner_home=""
        owner_home=$(eval echo "~$owner" 2>/dev/null || true)
        case "$owner_home" in
            ""|~*|*[\"\'\`\$]*)
                owner_home=""
                ;;
        esac
        if [ -n "$owner_home" ] && [ -d "$owner_home" ]; then
            sudo -u "$owner" env "HOME=$owner_home" "$@"
            return $?
        fi
        sudo -u "$owner" "$@"
        return $?
    fi
    "$@"
}

# 解析客户端 WebUI 兜底展示地址（兼容 macOS BSD hostname 无 -I 参数）
resolve_client_web_fallback_url() {
    local host="${DETECTED_LAN_IP:-}"
    if [ -z "$host" ] && command -v uci >/dev/null 2>&1; then
        host=$(uci -q get network.lan.ipaddr 2>/dev/null || true)
    fi
    if [ -z "$host" ] && command -v hostname >/dev/null 2>&1; then
        host=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
    fi
    [ -n "$host" ] || host="127.0.0.1"
    printf "http://%s:8090" "$host"
}

# 检查系统依赖
check_dependencies() {
    echo_info "检查系统依赖..."
    
    # POSIX兼容的依赖检查
    for dep in curl tar uname; do
        if ! command -v "$dep" >/dev/null 2>&1; then
            error_exit "缺少依赖: $dep，请先安装"
        fi
    done
    
    echo_success "系统依赖检查通过"
}

# 检测系统架构
detect_system() {
    echo_info "检测系统信息..."
    
    # 避免使用有问题的 tr 命令，改用 case 语句
    OS_RAW=$(uname -s)
    case $OS_RAW in
        "Linux"|"LINUX")
            OS="linux"
            ;;
        "Darwin"|"DARWIN")
            OS="darwin" 
            ;;
        *)
            OS=$(echo "$OS_RAW" | tr 'A-Z' 'a-z')
            ;;
    esac
    
    ARCH=$(uname -m)
    
    
    # 标准化架构名称
    case $ARCH in
        x86_64)
            ARCH="amd64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            ;;
        armv7l)
            ARCH="armv7"
            ;;
        *)
            error_exit "不支持的架构: $ARCH"
            ;;
    esac
    
    echo_info "系统: $OS, 架构: $ARCH"
    
    # 调试信息：显示实际的uname输出
    echo_info "调试 - uname -s: $(uname -s)"
    echo_info "调试 - uname -m: $(uname -m)"
}

# 获取最新版本（优先 GitHub API -> releases/latest 302 重定向防限流 -> 国内镜像兜底并记忆镜像亲和）
get_latest_version() {
    echo_info "获取最新版本信息..."
    
    local api_url="https://api.github.com/repos/$GITHUB_REPO/releases/latest"
    local latest_page="https://github.com/$GITHUB_REPO/releases/latest"
    local version=""
    
    if [ "$PREFER_MIRROR" != "true" ]; then
        # 1) 尝试 GitHub 官方 API（带短超时保护）
        version=$(curl -fsSL --connect-timeout 4 --max-time 8 "$api_url" 2>/dev/null | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/' | head -1 || true)
        
        # 2) 若 API 被限流 (403/429) 或失败，利用 GitHub Web 302 重定向 URL 提取 tag（零 API 配额消耗）
        if [ -z "$version" ]; then
            local effective_url
            effective_url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' --connect-timeout 4 --max-time 8 "$latest_page" 2>/dev/null || true)
            case "$effective_url" in
                */releases/tag/*)
                    version=$(echo "$effective_url" | sed -E 's|.*/releases/tag/([^/?#]+).*|\1|')
                    ;;
            esac
        fi
    fi

    # 3) 国内无代理环境：通过多镜像获取版本元数据并标记后续全程镜像优先
    if [ -z "$version" ]; then
        for mirror_prefix in "https://ghfast.top" "https://gh-proxy.com"; do
            version=$(curl -fsSL --connect-timeout 6 --max-time 12 "$mirror_prefix/$api_url" 2>/dev/null | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/' | head -1 || true)
            if [ -n "$version" ]; then
                PREFER_MIRROR="true"
                echo_info "已通过镜像 ($mirror_prefix) 获取最新版本信息"
                break
            fi
        done
    fi

    # 4) 若预设镜像优先但镜像均失败，兜底直连 GitHub
    if [ -z "$version" ] && [ "$PREFER_MIRROR" = "true" ]; then
        version=$(curl -fsSL --connect-timeout 6 --max-time 12 "$api_url" 2>/dev/null | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/' | head -1 || true)
    fi
    
    if [ -z "$version" ]; then
        error_exit "无法获取或解析最新版本信息，请检查网络连接"
    fi
    
    LATEST_VERSION="$version"
    echo_success "最新版本: $LATEST_VERSION"
}

# 探测安装目标挂载点可用空间（KiB，兼容 BusyBox df 与 POSIX df -Pk）
probe_install_avail_kb() {
    if [ -n "${SINGCTL_MOCK_DISK_AVAIL_KB:-}" ]; then
        echo "$SINGCTL_MOCK_DISK_AVAIL_KB"
        return 0
    fi
    local check_dir="${INSTALL_DIR:-/usr/bin}"
    while [ ! -d "$check_dir" ] && [ "$check_dir" != "/" ] && [ "$check_dir" != "." ] && [ -n "$check_dir" ]; do
        check_dir=$(dirname "$check_dir")
    done
    [ -d "$check_dir" ] || check_dir="/"
    local avail=""
    avail=$(df -Pk "$check_dir" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -z "$avail" ]; then
        avail=$(df -k "$check_dir" 2>/dev/null | awk 'END {if (NF>=4) print $(NF-2)}')
    fi
    echo "$avail"
}

# 判断是否优先下载 -lite 客户端精简包（OpenWrt 低内存 <=512MB / MemAvailable <=256MB / 闪存 <100MB 或显式 --lite）
should_use_lite_package() {
    [ "${OS:-}" = "linux" ] || return 1

    local force_lite="false"
    local force_full="false"
    local explicit_server="false"
    local explicit_client="false"
    local arg

    for arg in "$@"; do
        case "$arg" in
            --lite)
                force_lite="true"
                ;;
            --full|--no-lite)
                force_full="true"
                ;;
            --server|-s|server)
                explicit_server="true"
                ;;
            --client|-c|client)
                explicit_client="true"
                ;;
        esac
    done

    [ "${SINGCTL_FORCE_LITE:-0}" = "1" ] && force_lite="true"
    [ "$force_full" = "true" ] && return 1
    [ "$force_lite" = "true" ] && return 0
    if [ "$explicit_server" = "true" ] || [ "${PRE_EXISTING_ROLE:-}" = "server" ]; then
        return 1
    fi

    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    local is_owrt="false"
    if [ "${IS_OPENWRT:-false}" = "true" ] || [ -f "${root_prefix}/etc/openwrt_release" ] || [ -f "${root_prefix}/etc/openwrt_version" ]; then
        is_owrt="true"
    elif [ -r "${root_prefix}/etc/os-release" ] && grep -iq "openwrt" "${root_prefix}/etc/os-release" 2>/dev/null; then
        is_owrt="true"
    fi

    if [ "$is_owrt" != "true" ] && [ "$explicit_client" != "true" ]; then
        return 1
    fi

    local meminfo_path="${SINGCTL_MEMINFO_PATH:-${root_prefix}/proc/meminfo}"
    if [ -r "$meminfo_path" ]; then
        local mem_total_kb mem_avail_kb
        mem_total_kb=$(awk '/^MemTotal:/ {print $2; exit}' "$meminfo_path" 2>/dev/null || true)
        mem_avail_kb=$(awk '/^MemAvailable:/ {print $2; exit}' "$meminfo_path" 2>/dev/null || true)
        # MemTotal <= 512 MiB (524288 KiB) 或驱动预留后 MemAvailable <= 256 MiB (262144 KiB)
        if [ -n "$mem_total_kb" ] && [ "$mem_total_kb" -gt 0 ] 2>/dev/null && [ "$mem_total_kb" -le 524288 ] 2>/dev/null; then
            return 0
        fi
        if [ -n "$mem_avail_kb" ] && [ "$mem_avail_kb" -gt 0 ] 2>/dev/null && [ "$mem_avail_kb" -le 262144 ] 2>/dev/null; then
            return 0
        fi
    fi

    local avail_kb
    avail_kb=$(probe_install_avail_kb)
    # 目标分区可用空间 < 100 MiB (102400 KiB)
    if [ -n "$avail_kb" ] && [ "$avail_kb" -ge 0 ] 2>/dev/null && [ "$avail_kb" -lt 102400 ] 2>/dev/null; then
        return 0
    fi

    return 1
}

set_package_urls() {
    PACKAGE_FILENAME="$1"
    DIRECT_URL="https://github.com/$GITHUB_REPO/releases/download/$LATEST_VERSION/$PACKAGE_FILENAME"
    MIRROR_URL_1="https://ghfast.top/$DIRECT_URL"
    MIRROR_URL_2="https://gh-proxy.com/$DIRECT_URL"
    echo_info "目标安装包: $PACKAGE_FILENAME"
}

# 构建下载URL（OpenWrt 低内存/小闪存自动优先选择 -lite 精简包，不存在时回退标准包；全 Unix/macOS 统一采用 .tar.xz 并在旧版本缺失时平滑回退 .tar.gz）
build_download_url() {
    local std_pkg="singctl-${OS}-${ARCH}.tar.xz"
    FALLBACK_PACKAGE_FILENAME=""
    if should_use_lite_package "$@"; then
        FALLBACK_PACKAGE_FILENAME="$std_pkg"
        echo_info "检测到低内存/小闪存路由器环境或 --lite 参数，优先选择轻量精简包"
        set_package_urls "singctl-${OS}-${ARCH}-lite.tar.xz"
    else
        set_package_urls "$std_pkg"
    fi
}

# 计算文件 sha256（兼容 GNU sha256sum / macOS shasum）
compute_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo ""
    fi
}

# 下载和解压
# ------------------------------------------------------------
# 跨平台下载并解压 .tar.gz  
# 兼容：POSIX sh (busybox, dash, ash等)
# 安全：sha256 校验和必须从 GitHub 直连获取（不走镜像），校验失败一律中止
# ------------------------------------------------------------

download_archive_from_sources() {
    local out_file="$1"
    local curl_quiet="-sS"
    [ "${SINGCTL_VERBOSE:-0}" = "1" ] && curl_quiet=""
    local started_with_mirror="${PREFER_MIRROR:-false}"
    if [ "$started_with_mirror" != "true" ]; then
        echo_info "尝试从 GitHub 官方源直连下载: $DIRECT_URL"
        if curl -fL $curl_quiet --connect-timeout 5 --speed-limit 102400 --speed-time 5 -o "$out_file" "$DIRECT_URL"; then
            echo_success "GitHub 官方源直连下载完成"
            return 0
        fi
        PREFER_MIRROR="true"
        echo_warning "GitHub 直连低速(<100KB/s)或超时，自动熔断切换镜像 1 加速下载: $MIRROR_URL_1"
    else
        echo_info "已启用镜像加速优先策略，直接从镜像 1 下载: $MIRROR_URL_1"
    fi
    if curl -fL $curl_quiet --connect-timeout 8 --speed-limit 51200 --speed-time 10 --retry 2 -o "$out_file" "$MIRROR_URL_1"; then
        echo_success "镜像 1 (ghfast.top) 加速下载完成"
        return 0
    fi
    echo_warning "镜像 1 下载未成功，自动切换镜像 2 加速下载: $MIRROR_URL_2"
    if curl -fL $curl_quiet --connect-timeout 8 --speed-limit 51200 --speed-time 10 --retry 2 -o "$out_file" "$MIRROR_URL_2"; then
        echo_success "镜像 2 (gh-proxy.com) 加速下载完成"
        return 0
    fi
    if [ "$started_with_mirror" = "true" ]; then
        echo_warning "加速镜像暂不可用，回退尝试 GitHub 官方源直连: $DIRECT_URL"
        if curl -fL $curl_quiet --connect-timeout 8 --speed-limit 51200 --speed-time 10 -o "$out_file" "$DIRECT_URL"; then
            echo_success "GitHub 官方源直连下载完成"
            return 0
        fi
    fi
    return 1
}

# 跨平台解压 .tar.xz / .tar.gz（兼容 macOS bsdtar、GNU tar、OpenWrt BusyBox 与精简容器）
extract_archive() {
    local archive_path="$1"
    local dest_dir="$2"
    case "$archive_path" in
        *.tar.gz|*.tgz)
            tar -xzf "$archive_path" -C "$dest_dir"
            return $?
            ;;
        *.tar.xz|*.txz)
            if command -v xz >/dev/null 2>&1; then
                xz -dc "$archive_path" | tar -xf - -C "$dest_dir"
                return $?
            fi
            if command -v unxz >/dev/null 2>&1; then
                unxz -dc "$archive_path" | tar -xf - -C "$dest_dir"
                return $?
            fi
            if tar -xJf "$archive_path" -C "$dest_dir" 2>/dev/null; then
                return 0
            fi
            if command -v python3 >/dev/null 2>&1; then
                if python3 -c 'import sys,tarfile; tarfile.open(sys.argv[1],"r:xz").extractall(sys.argv[2])' "$archive_path" "$dest_dir" 2>/dev/null; then
                    return 0
                fi
            fi
            echo_warning "当前系统未内置 xz 解压器，尝试自动安装 xz 工具..."
            if command -v opkg >/dev/null 2>&1; then
                opkg update >/dev/null 2>&1 || true
                opkg install xz >/dev/null 2>&1 || opkg install xz-utils >/dev/null 2>&1 || true
            elif command -v apk >/dev/null 2>&1; then
                apk add --no-cache xz >/dev/null 2>&1 || true
            elif command -v apt-get >/dev/null 2>&1; then
                apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq xz-utils >/dev/null 2>&1 || true
            elif command -v dnf >/dev/null 2>&1; then
                dnf install -y -q xz >/dev/null 2>&1 || true
            elif command -v yum >/dev/null 2>&1; then
                yum install -y -q xz >/dev/null 2>&1 || true
            fi
            if command -v xz >/dev/null 2>&1; then
                xz -dc "$archive_path" | tar -xf - -C "$dest_dir"
                return $?
            fi
            if command -v unxz >/dev/null 2>&1; then
                unxz -dc "$archive_path" | tar -xf - -C "$dest_dir"
                return $?
            fi
            tar -xJf "$archive_path" -C "$dest_dir"
            return $?
            ;;
        *)
            tar -xf "$archive_path" -C "$dest_dir"
            return $?
            ;;
    esac
}

download_and_extract() {
    ui_progress 2 4 "下载官方安装包 ($PACKAGE_FILENAME)"

    # 1. 创建临时目录
    mkdir -p "$TEMP_DIR"
    tar_file="$TEMP_DIR/$PACKAGE_FILENAME"

    # 2. 下载（优先直连 GitHub 保障海外 VPS 满速稳定，失败回退多镜像；若 -lite 或 .tar.xz 不可用则平滑回退标准包与旧版 .tar.gz）
    if ! download_archive_from_sources "$tar_file"; then
        local downloaded="false"
        if [ -n "${FALLBACK_PACKAGE_FILENAME:-}" ] && [ "$PACKAGE_FILENAME" != "$FALLBACK_PACKAGE_FILENAME" ]; then
            echo_warning "轻量精简包 ($PACKAGE_FILENAME) 暂不可用，平滑回退下载标准安装包: $FALLBACK_PACKAGE_FILENAME"
            rm -f "$tar_file"
            local fallback_pkg="$FALLBACK_PACKAGE_FILENAME"
            FALLBACK_PACKAGE_FILENAME=""
            set_package_urls "$fallback_pkg"
            tar_file="$TEMP_DIR/$PACKAGE_FILENAME"
            if download_archive_from_sources "$tar_file"; then
                downloaded="true"
            fi
        fi
        if [ "$downloaded" != "true" ]; then
            case "$PACKAGE_FILENAME" in
                *.tar.xz)
                    local legacy_pkg="${PACKAGE_FILENAME%.tar.xz}.tar.gz"
                    echo_warning "归档包 ($PACKAGE_FILENAME) 暂不可用，尝试兼容回退旧版格式: $legacy_pkg"
                    rm -f "$tar_file"
                    set_package_urls "$legacy_pkg"
                    tar_file="$TEMP_DIR/$PACKAGE_FILENAME"
                    if download_archive_from_sources "$tar_file"; then
                        downloaded="true"
                    fi
                    ;;
            esac
        fi
        if [ "$downloaded" != "true" ]; then
            error_exit "下载失败，所有下载源均不可达，请检查主机网络连接"
        fi
    fi
    ui_step_done 2 4 "下载官方安装包 ($PACKAGE_FILENAME)"

    # 3. sha256 校验与解压修复权限
    ui_progress 3 4 "校验 SHA-256 签名完整性"
    verify_checksum

    if ! extract_archive "$tar_file" "$TEMP_DIR"; then
        error_exit "解压失败"
    fi
    rm -f "$tar_file"

    # 修复可执行权限（POSIX 写法）
    echo_info "修复可执行权限..."
    find "$TEMP_DIR" -type f | while IFS= read -r binary; do
        if [ -f "$binary" ] && [ -x "$binary" ]; then
            :
        elif [ -f "$binary" ]; then
            chmod +x "$binary"
        fi

        # macOS 移除 quarantine 属性（非 macOS 时静默失败）
        case "$(uname -s)" in
            Darwin*)
                xattr -d com.apple.quarantine "$binary" 2>/dev/null || true
                ;;
        esac
    done

    echo_success "权限修复完成"
    ui_step_done 3 4 "校验 SHA-256 签名完整性"
}

# 校验下载包的 sha256
verify_checksum() {
    local filename="$PACKAGE_FILENAME"
    local checksums_url="${SINGCTL_CHECKSUMS_URL:-https://github.com/$GITHUB_REPO/releases/download/$LATEST_VERSION/checksums.txt}"
    local expected actual

    if [ "$SINGCTL_SKIP_CHECKSUM" = "1" ]; then
        echo_warning "SINGCTL_SKIP_CHECKSUM=1 已设置，跳过 sha256 校验（自担风险）"
        return 0
    fi

    echo_info "获取官方 SHA256 校验和文件 (checksums.txt)..."
    case "$checksums_url" in
        file://*)
            if ! curl -fsSL --connect-timeout 5 --max-time 10 -o "$TEMP_DIR/checksums.txt" "$checksums_url"; then
                error_exit "无法读取本地校验和文件 ($checksums_url)"
            fi
            ;;
        *)
            if [ "$PREFER_MIRROR" = "true" ]; then
                if ! curl -fsSL --connect-timeout 5 --max-time 15 -o "$TEMP_DIR/checksums.txt" "https://ghfast.top/$checksums_url" && \
                   ! curl -fsSL --connect-timeout 5 --max-time 15 -o "$TEMP_DIR/checksums.txt" "https://gh-proxy.com/$checksums_url" && \
                   ! curl -fsSL --connect-timeout 5 --max-time 15 -o "$TEMP_DIR/checksums.txt" "$checksums_url"; then
                    error_exit "无法获取 checksums.txt，已中止安装。请检查网络后重试；确要跳过请设置 SINGCTL_SKIP_CHECKSUM=1"
                fi
            else
                if ! curl -fsSL --connect-timeout 5 --max-time 10 -o "$TEMP_DIR/checksums.txt" "$checksums_url"; then
                    PREFER_MIRROR="true"
                    echo_warning "GitHub 直连获取 checksums.txt 超时，尝试通过加速镜像获取..."
                    if ! curl -fsSL --connect-timeout 5 --max-time 15 -o "$TEMP_DIR/checksums.txt" "https://ghfast.top/$checksums_url" && \
                       ! curl -fsSL --connect-timeout 5 --max-time 15 -o "$TEMP_DIR/checksums.txt" "https://gh-proxy.com/$checksums_url"; then
                        error_exit "无法获取 checksums.txt，已中止安装。请检查网络后重试；确要跳过请设置 SINGCTL_SKIP_CHECKSUM=1"
                    fi
                fi
            fi
            ;;
    esac

    expected=$(awk -v f="$filename" '$2 == f || $2 == "*"f {print tolower($1)}' "$TEMP_DIR/checksums.txt")
    if [ -z "$expected" ]; then
        error_exit "checksums.txt 中没有 $filename 的记录，拒绝安装"
    fi

    actual=$(compute_sha256 "$tar_file")
    if [ -z "$actual" ]; then
        error_exit "系统缺少 sha256sum/shasum，无法校验。请安装后重试或设置 SINGCTL_SKIP_CHECKSUM=1"
    fi

    if [ "$expected" != "$actual" ]; then
        error_exit "sha256 校验失败（安装包可能被篡改或损坏），已中止安装: 期望 $expected, 实际 $actual"
    fi
    echo_success "sha256 校验通过 ($filename)"
}

# 安装文件
install_files() {
    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    echo_info "开始安装..."

    # ----------------------------------------------------------
    # 1) 简化的查找二进制文件方式（兼容 busybox）
    # ----------------------------------------------------------
    local binary_file
    binary_file=$(find "$TEMP_DIR" -type f -name "singctl" | head -1)
    
    # 如果没找到，尝试查找可执行文件 (POSIX兼容写法)
    if [ ! -f "$binary_file" ]; then
        binary_file=$(find "$TEMP_DIR" -type f -name "*singctl*" | head -1)
        if [ ! -f "$binary_file" ]; then
            binary_file=$(find "$TEMP_DIR" -type f | grep singctl | head -1)
        fi
    fi

    [ -f "$binary_file" ] || error_exit "在解压的文件中未找到 singctl 二进制文件"

    # ----------------------------------------------------------
    # 2) 原子安装二进制（不提前停止现有 sing-box，避免软路由网关升级时断网导致后续无法拉取组件与订阅）
    # ----------------------------------------------------------
    echo_info "安装二进制文件到 $INSTALL_DIR..."
    mkdir -p "$INSTALL_DIR"
    chmod 755 "$INSTALL_DIR" 2>/dev/null || true
    cp "$binary_file" "$INSTALL_DIR/singctl.new"
    chmod +x "$INSTALL_DIR/singctl.new"
    mv -f "$INSTALL_DIR/singctl.new" "$INSTALL_DIR/singctl"

    # 创建配置目录（严格收口 0700）
    echo_info "创建配置目录: $CONFIG_DIR"
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR" 2>/dev/null || true

    # 查找并安装配置目录
    configs_dir=$(find "$TEMP_DIR" -type d -name "configs" | head -1)

    if [ -d "$configs_dir" ]; then
        if [ -f "$CONFIG_FILE" ]; then
            backup_file="${CONFIG_FILE}.backup.$(date +%s)"
            echo_warning "主配置文件已存在，备份到: $backup_file"
            cp "$CONFIG_FILE" "$backup_file"

            echo_info "保留已有配置并执行配置合并迁移..."
            if ! "$INSTALL_DIR/singctl" internal-migrate --config "$CONFIG_FILE" --template "$configs_dir/singctl.yaml" >> "$log_file" 2>&1; then
                echo_warning "配置合并迁移失败，保留现有配置"
            fi

            # 仅复制不存在的其余默认配置文件，绝不覆盖已有文件
            for f in "$configs_dir"/*; do
                fname=$(basename "$f")
                if [ "$fname" != "singctl.yaml" ] && [ ! -e "$CONFIG_DIR/$fname" ]; then
                    cp -r "$f" "$CONFIG_DIR/"
                fi
            done
        else
            echo_info "复制所有配置文件到: $CONFIG_DIR"
            cp -r "$configs_dir"/* "$CONFIG_DIR/"
        fi

        # 600：主配置含订阅地址/tailscale auth_key/cloudflare token 等敏感信息
        find "$CONFIG_DIR" -type f -name "*.yaml" -exec chmod 600 {} \;
        find "$CONFIG_DIR" -type f ! -name "*.yaml" -exec chmod 644 {} \;
        fix_macos_config_owner
        echo_success "配置文件检查与安装完成"
    else
        fix_macos_config_owner
        echo_warning "未找到配置目录，请手动配置"
    fi

    # 如果使用的是 /usr/local/bin 且不在 PATH 中，添加 PATH 配置
    if [ "$INSTALL_DIR" = "/usr/local/bin" ] && ! echo "$PATH" | grep -q "/usr/local/bin"; then
        echo_info "将 /usr/local/bin 添加到 PATH..."
        setup_path
    fi

    echo_success "安装完成"
}

# 设置 PATH 环境变量
setup_path() {
    path_added=false
    
    # 尝试添加到各种可能的配置文件  
    profile_files="/etc/profile"
    
    for profile in $profile_files; do
        if [ -f "$profile" ] && [ -w "$profile" ]; then
            # 检查是否已经存在
            if ! grep -q "/usr/local/bin" "$profile" 2>/dev/null; then
                echo 'export PATH="/usr/local/bin:$PATH"' >> "$profile"
                echo_success "已添加 PATH 到 $profile"
                path_added=true
                break
            fi
        fi
    done
    
    if [ "$path_added" = "false" ]; then
        echo_warning "无法自动添加 PATH，请手动执行："
        echo "  export PATH=\"/usr/local/bin:\$PATH\""
        echo "  或将此命令添加到您的 shell 配置文件中"
    fi
}

# 校验合法单播 IPv4 地址（排除 0.x / 127.x / 组播 >=224 / 全广播）
is_valid_unicast_ipv4() {
    local ip="$1"
    case "$ip" in
        *[!0-9.]*|""|*..*|.*|*.)
            return 1
            ;;
    esac
    local o1 o2 o3 o4 extra
    IFS='.' read -r o1 o2 o3 o4 extra <<EOF
$ip
EOF
    [ -n "$o1" ] && [ -n "$o2" ] && [ -n "$o3" ] && [ -n "$o4" ] && [ -z "$extra" ] || return 1
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        [ "$oct" -ge 0 ] 2>/dev/null && [ "$oct" -le 255 ] 2>/dev/null || return 1
    done
    if [ "$o1" -eq 0 ] || [ "$o1" -eq 127 ] || [ "$o1" -ge 224 ]; then
        return 1
    fi
    if [ "$ip" = "255.255.255.255" ]; then
        return 1
    fi
    return 0
}

# 自动探测本机局域网 IP、网卡与推荐主路由网关 IP（若当前默认网关缺失或自环本机，自动回退同网段 .1 / .254）
detect_lan_ip_and_iface() {
    DETECTED_LAN_IP=""
    DETECTED_LAN_IFACE=""
    DETECTED_MAIN_GW=""

    if command -v ip >/dev/null 2>&1; then
        DETECTED_LAN_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
        DETECTED_MAIN_GW=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
        if [ -z "$DETECTED_LAN_IFACE" ]; then
            if ip link show br-lan >/dev/null 2>&1; then
                DETECTED_LAN_IFACE="br-lan"
            else
                DETECTED_LAN_IFACE=$(ip -o -4 addr show up scope global 2>/dev/null | awk '$2 !~ /^(lo|tailscale|tun|utun|wg|docker|veth)/ {print $2; exit}')
            fi
        fi
        if [ -n "$DETECTED_LAN_IFACE" ]; then
            DETECTED_LAN_IP=$(ip -o -4 addr show dev "$DETECTED_LAN_IFACE" scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}')
        fi
    elif [ "$OS" = "darwin" ] && command -v route >/dev/null 2>&1; then
        DETECTED_LAN_IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')
        DETECTED_MAIN_GW=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2; exit}')
        if [ -n "$DETECTED_LAN_IFACE" ] && command -v ipconfig >/dev/null 2>&1; then
            DETECTED_LAN_IP=$(ipconfig getifaddr "$DETECTED_LAN_IFACE" 2>/dev/null || true)
        fi
    fi

    if [ -z "$DETECTED_LAN_IP" ] && command -v uci >/dev/null 2>&1; then
        DETECTED_LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null || true)
        [ -z "$DETECTED_LAN_IFACE" ] && DETECTED_LAN_IFACE="br-lan"
    fi

    # 若默认网关为空或等于本机 IP（自环），自动推导同网段 .1（若本机即为 .1 则推导 .254）
    if [ -z "$DETECTED_MAIN_GW" ] || [ "$DETECTED_MAIN_GW" = "$DETECTED_LAN_IP" ]; then
        if [ -n "$DETECTED_LAN_IP" ]; then
            local prefix
            prefix=$(echo "$DETECTED_LAN_IP" | awk -F. '{print $1"."$2"."$3}')
            if [ "${prefix}.1" != "$DETECTED_LAN_IP" ]; then
                DETECTED_MAIN_GW="${prefix}.1"
            else
                DETECTED_MAIN_GW="${prefix}.254"
            fi
        fi
    fi
}

# 探测上级主路由二层连通性
probe_gateway_reachable() {
    local target_ip="$1"
    if command -v ping >/dev/null 2>&1; then
        ping -c 1 -W 1 "$target_ip" >/dev/null 2>&1
        return $?
    fi
    return 0
}

# 原子更新 singctl.yaml 中的 gateway 配置段（自动适配 2/4 空格缩进并自愈混排，严格保持 0600 权限）
write_gateway_config() {
    local gw_mode="$1"
    local main_gw_ip="$2"
    [ -f "$CONFIG_FILE" ] || return 0

    local gw_indent
    gw_indent=$(awk '
        BEGIN { sec = ""; found4 = 0 }
        /^[^[:space:]#]/ {
            sec = $0
            sub(/:.*/, "", sec)
            next
        }
        sec == "gateway" && /^    (# *)?(mode|work_mode|main_router_ip|lan_iface|ipv6_mode):/ { found4 = 1 }
        sec == "dns" && /^    (# *)?enabled:/ { found4 = 1 }
        sec == "hy2" && /^    (# *)?up:/ { found4 = 1 }
        sec == "github" && /^    (# *)?mirror_url:/ { found4 = 1 }
        sec == "watchdog" && /^    (# *)?interval:/ { found4 = 1 }
        END { print (found4 ? "    " : "  ") }
    ' "$CONFIG_FILE")

    local tmp_cfg="${CONFIG_FILE}.gw.tmp"
    if grep -Eq '^gateway:[[:space:]]*(#.*)?$' "$CONFIG_FILE"; then
        awk -v m="$gw_mode" -v ip="$main_gw_ip" -v indent="$gw_indent" '
            BEGIN { in_gw = 0; wrote_m = 0; wrote_ip = 0 }
            /^gateway:[[:space:]]*(#.*)?$/ {
                in_gw = 1
                sub(/\r$/, "")
                print
                next
            }
            in_gw && /^[^[:space:]#]/ {
                if (!wrote_m) { printf "%smode: \"%s\"\n", indent, m; wrote_m = 1 }
                if (!wrote_ip) { printf "%smain_router_ip: \"%s\"\n", indent, ip; wrote_ip = 1 }
                in_gw = 0
            }
            in_gw {
                sub(/\r$/, "")
                if ($0 ~ /^[[:space:]]*$/) {
                    print ""
                    next
                }
                if ($0 ~ /^[[:space:]]+mode:/) {
                    printf "%smode: \"%s\"\n", indent, m
                    wrote_m = 1
                    next
                }
                if ($0 ~ /^[[:space:]]+main_router_ip:/) {
                    printf "%smain_router_ip: \"%s\"\n", indent, ip
                    wrote_ip = 1
                    next
                }
                if ($0 ~ /^[[:space:]]+(#|(work_mode|lan_iface|ipv6_mode):)/) {
                    sub(/^[[:space:]]+/, "")
                    printf "%s%s\n", indent, $0
                    next
                }
                print
                next
            }
            { print }
            END {
                if (in_gw) {
                    if (!wrote_m) printf "%smode: \"%s\"\n", indent, m
                    if (!wrote_ip) printf "%smain_router_ip: \"%s\"\n", indent, ip
                }
            }
        ' "$CONFIG_FILE" > "$tmp_cfg"
    else
        cat "$CONFIG_FILE" > "$tmp_cfg"
        printf "\ngateway:\n%smode: \"%s\"\n%smain_router_ip: \"%s\"\n" "$gw_indent" "$gw_mode" "$gw_indent" "$main_gw_ip" >> "$tmp_cfg"
    fi
    chmod 600 "$tmp_cfg"
    mv -f "$tmp_cfg" "$CONFIG_FILE"
    fix_macos_config_owner
}

# 记录安装前是否已存在有效配置或系统服务（避免覆盖/模板拷贝后无法继承原角色）
PRE_EXISTING_ROLE=""
AUTO_YES="false"

# 检测运行安装前宿主机是否已有明确的服务端/客户端配置或系统服务
detect_existing_installed_role() {
    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    local cfg_file="$CONFIG_FILE"
    if [ -n "$root_prefix" ] && [ "$CONFIG_FILE" = "/etc/singctl/singctl.yaml" ]; then
        cfg_file="${root_prefix}/etc/singctl/singctl.yaml"
    fi

    if [ -f "$cfg_file" ]; then
        local clean_cfg
        clean_cfg=$(sed 's/#.*//' "$cfg_file" 2>/dev/null || true)
        local nd sbd cf_key
        nd=$(printf '%s\n' "$clean_cfg" | awk '/^[[:space:]]*node_domain:/{gsub(/["'\''[:space:]]/, "", $2); print $2; exit}')
        sbd=$(printf '%s\n' "$clean_cfg" | awk '/^[[:space:]]*sb_domain:/{gsub(/["'\''[:space:]]/, "", $2); print $2; exit}')
        cf_key=$(printf '%s\n' "$clean_cfg" | awk '/^[[:space:]]*cf_dns_key:/{gsub(/["'\''[:space:]]/, "", $2); print $2; exit}')

        if [ -n "$nd" ] && [ "$nd" != "node.example.com" ] && [ "$nd" != "node.yourdomain.com" ]; then
            echo "server"
            return 0
        fi
        if [ -n "$sbd" ] && [ "$sbd" != "sub.yourdomain.com" ] && [ "$sbd" != "node.example.com" ] && [ "$sbd" != "node.yourdomain.com" ]; then
            echo "server"
            return 0
        fi
        if [ -n "$cf_key" ] && [ "$cf_key" != "your_cloudflare_api_token" ]; then
            echo "server"
            return 0
        fi

        if printf '%s\n' "$clean_cfg" | grep -Eq '^[[:space:]]*url:[[:space:]]*["'"'"']?https?://' && \
           ! printf '%s\n' "$clean_cfg" | grep -Eq '^[[:space:]]*url:[[:space:]]*["'"'"']?https://example\.com/subscription["'"'"']?[[:space:]]*$'; then
            echo "client"
            return 0
        fi
    fi

    if [ -f "${root_prefix}/etc/systemd/system/singctl-sub.service" ] || [ -f "${root_prefix}/etc/systemd/system/singctl-ui.service" ]; then
        echo "server"
        return 0
    fi
    if [ -f "${root_prefix}/etc/init.d/singctl-firewall" ]; then
        echo "client"
        return 0
    fi

    echo ""
}

# 校验是否为合法公网单播 IPv4（排除 RFC1918 私网、100.64/10 CGNAT、169.254/16 链路本地与 198.18/15 基准测试网段）
is_public_unicast_ipv4() {
    local ip="$1"
    is_valid_unicast_ipv4 "$ip" || return 1
    local o1 o2 o3 o4
    IFS='.' read -r o1 o2 o3 o4 <<EOF
$ip
EOF
    # 10.0.0.0/8
    [ "$o1" -eq 10 ] && return 1
    # 172.16.0.0/12
    [ "$o1" -eq 172 ] && [ "$o2" -ge 16 ] && [ "$o2" -le 31 ] && return 1
    # 192.168.0.0/16
    [ "$o1" -eq 192 ] && [ "$o2" -eq 168 ] && return 1
    # 100.64.0.0/10 (Tailscale / CGNAT)
    [ "$o1" -eq 100 ] && [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] && return 1
    # 169.254.0.0/16 (Link-Local)
    [ "$o1" -eq 169 ] && [ "$o2" -eq 254 ] && return 1
    # 198.18.0.0/15 (Benchmarking)
    [ "$o1" -eq 198 ] && { [ "$o2" -eq 18 ] || [ "$o2" -eq 19 ]; } && return 1
    return 0
}

# 读取物理/主网络接口上的全局 IPv4 地址列表（支持通过 SINGCTL_MOCK_IPV4_LIST 在单测中注入）
list_global_ipv4_addrs() {
    if [ -n "${SINGCTL_MOCK_IPV4_LIST+x}" ]; then
        printf '%s\n' "$SINGCTL_MOCK_IPV4_LIST" | tr ', ' '\n\n' | grep -v '^$' || true
        return 0
    fi
    if command -v ip >/dev/null 2>&1; then
        ip -o -4 addr show up scope global 2>/dev/null | \
            awk '$2 !~ /^(lo|tailscale|tun|utun|wg|docker|veth|virbr|cni|flannel)/ {sub(/\/.*/, "", $4); print $4}'
    fi
}

# 检测是否运行在公有云 VPC（AWS/Oracle/GCP/Azure/阿里云/腾讯云/Vultr/DO/Linode/Hetzner 等）或 OpenVZ VPS
detect_cloud_vendor() {
    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    local cloud_regex='Amazon|EC2|Google Compute|GoogleCloud|OracleCloud|Alibaba Cloud|Aliyun|Tencent Cloud|Huawei Cloud|DigitalOcean|Vultr|Choopa|Linode|Akamai Connected Cloud|Hetzner|OVH|Scaleway|Contabo|RackNerd|CloudCone|DMIT|BHost|Microsoft Azure'

    local dmi_file dmi_val
    for dmi_file in \
        "${root_prefix}/sys/class/dmi/id/sys_vendor" \
        "${root_prefix}/sys/class/dmi/id/product_name" \
        "${root_prefix}/sys/class/dmi/id/bios_vendor" \
        "${root_prefix}/sys/class/dmi/id/board_vendor" \
        "${root_prefix}/sys/class/dmi/id/chassis_asset_tag"; do
        if [ -r "$dmi_file" ]; then
            dmi_val=$(cat "$dmi_file" 2>/dev/null || true)
            if printf '%s\n' "$dmi_val" | grep -Eiq "$cloud_regex"; then
                printf '%s\n' "$dmi_val" | head -n 1 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
                return 0
            fi
        fi
    done

    local ci_res="${root_prefix}/run/cloud-init/result.json"
    if [ -r "$ci_res" ]; then
        local ci_ds
        ci_ds=$(cat "$ci_res" 2>/dev/null || true)
        if printf '%s\n' "$ci_ds" | grep -Eiq 'DataSource(Ec2|GCE|Azure|Oracle|AliYun|TencentCloud|DigitalOcean|Vultr|Hetzner|Scaleway|OVH|OpenStack)'; then
            echo "Cloud-Init VPS"
            return 0
        fi
    fi

    if [ -d "${root_prefix}/proc/vz" ] && [ ! -d "${root_prefix}/proc/bc" ]; then
        echo "OpenVZ"
        return 0
    fi

    echo ""
}

# 五层零延迟环境角色自动识别（P1 历史继承 -> P2 客户端固件/桌面 -> P3 公网IP/云厂商VPC -> P4 私有局域网网关）
# 同步输出 DETECTED_ROLE_CONFIDENCE=high|ambiguous：高置信场景免打断直接采纳，仅歧义场景询问
detect_runtime_role() {
    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    DETECTED_ROLE=""
    DETECTED_ROLE_REASON=""
    DETECTED_ROLE_CONFIDENCE="ambiguous"

    if [ -n "${PRE_EXISTING_ROLE:-}" ]; then
        DETECTED_ROLE="$PRE_EXISTING_ROLE"
        DETECTED_ROLE_REASON="继承已有 SingCtl 配置角色"
        DETECTED_ROLE_CONFIDENCE="high"
        return 0
    fi

    if [ "$OS" = "darwin" ]; then
        DETECTED_ROLE="client"
        DETECTED_ROLE_REASON="macOS 桌面环境"
        DETECTED_ROLE_CONFIDENCE="high"
        return 0
    fi

    if [ "$IS_OPENWRT" = "true" ] || [ -f "${root_prefix}/etc/openwrt_release" ] || [ -f "${root_prefix}/etc/openwrt_version" ]; then
        DETECTED_ROLE="client"
        DETECTED_ROLE_REASON="OpenWrt / 软路由固件环境"
        DETECTED_ROLE_CONFIDENCE="high"
        return 0
    fi

    if [ -f "${root_prefix}/etc/armbian-release" ] || \
       { [ -r "${root_prefix}/proc/device-tree/model" ] && grep -Eiq 'Raspberry Pi|Orange Pi|NanoPi|FriendlyElec|Banana Pi|Rockchip' "${root_prefix}/proc/device-tree/model" 2>/dev/null; }; then
        DETECTED_ROLE="client"
        DETECTED_ROLE_REASON="Armbian / 开发板网关环境"
        DETECTED_ROLE_CONFIDENCE="high"
        return 0
    fi

    if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] || \
       { [ -d "${root_prefix}/usr/share/xsessions" ] && [ -n "$(ls "${root_prefix}/usr/share/xsessions" 2>/dev/null | head -n 1)" ]; }; then
        DETECTED_ROLE="client"
        DETECTED_ROLE_REASON="Linux 桌面图形环境"
        DETECTED_ROLE_CONFIDENCE="high"
        return 0
    fi

    local ip_addr
    for ip_addr in $(list_global_ipv4_addrs); do
        if is_public_unicast_ipv4 "$ip_addr"; then
            DETECTED_ROLE="server"
            DETECTED_ROLE_REASON="公网 IPv4 环境 (${ip_addr})"
            DETECTED_ROLE_CONFIDENCE="high"
            return 0
        fi
    done

    local cloud_vendor
    cloud_vendor=$(detect_cloud_vendor)
    if [ -n "$cloud_vendor" ]; then
        DETECTED_ROLE="server"
        DETECTED_ROLE_REASON="云主机 VPC 环境 ($cloud_vendor)"
        DETECTED_ROLE_CONFIDENCE="high"
        return 0
    fi

    if [ -n "$(list_global_ipv4_addrs | head -n 1)" ]; then
        DETECTED_ROLE="client"
        DETECTED_ROLE_REASON="局域网内网环境 (无公网 IP 且非云主机，可能为本地软路由或 NAT 映射 VPS)"
        DETECTED_ROLE_CONFIDENCE="ambiguous"
        return 0
    fi

    DETECTED_ROLE="server"
    DETECTED_ROLE_REASON="标准 Linux 服务端环境"
    DETECTED_ROLE_CONFIDENCE="ambiguous"
    return 0
}

# 智能推荐客户端网关拓扑模式（main 主路由 vs side 单臂旁路由）并评估置信度 (high / ambiguous)
detect_recommended_gateway_mode() {
    RECOMMENDED_GW_MODE="main"
    DETECTED_GW_CONFIDENCE="ambiguous"

    if [ -n "${SINGCTL_MOCK_GW_TOPOLOGY:-}" ]; then
        RECOMMENDED_GW_MODE="$SINGCTL_MOCK_GW_TOPOLOGY"
        DETECTED_GW_CONFIDENCE="${SINGCTL_MOCK_GW_CONFIDENCE:-high}"
        return 0
    fi
    if [ -n "${SINGCTL_MOCK_GW_CONFIDENCE:-}" ]; then
        DETECTED_GW_CONFIDENCE="$SINGCTL_MOCK_GW_CONFIDENCE"
    fi
    if [ "$OS" = "darwin" ]; then
        RECOMMENDED_GW_MODE="main"
        DETECTED_GW_CONFIDENCE="${SINGCTL_MOCK_GW_CONFIDENCE:-high}"
        return 0
    fi
    if [ "$IS_OPENWRT" = "true" ] && command -v uci >/dev/null 2>&1; then
        if uci -q get network.wan >/dev/null 2>&1; then
            RECOMMENDED_GW_MODE="main"
            DETECTED_GW_CONFIDENCE="${SINGCTL_MOCK_GW_CONFIDENCE:-high}"
            return 0
        fi
        if [ -n "$(uci -q get network.lan.gateway 2>/dev/null || true)" ]; then
            RECOMMENDED_GW_MODE="side"
            DETECTED_GW_CONFIDENCE="${SINGCTL_MOCK_GW_CONFIDENCE:-high}"
            return 0
        fi
    fi
    if command -v ip >/dev/null 2>&1; then
        local nic_count
        nic_count=$(ip -o -4 addr show up scope global 2>/dev/null | awk '$2 !~ /^(lo|tailscale|tun|utun|wg|docker|veth|virbr|cni|flannel|pppoe|wan)/ {print $2}' | sort -u | wc -l | tr -d ' ')
        local has_wan_if
        has_wan_if=$(ip -o link show up 2>/dev/null | awk -F': ' '$2 ~ /^(pppoe|wan)/ {print $2; exit}')
        if [ "$nic_count" = "1" ] && [ -z "$has_wan_if" ] && [ -n "$DETECTED_MAIN_GW" ] && [ -n "$DETECTED_LAN_IP" ] && [ "$DETECTED_MAIN_GW" != "$DETECTED_LAN_IP" ]; then
            local ip_prefix gw_prefix
            ip_prefix=$(echo "$DETECTED_LAN_IP" | awk -F. '{print $1"."$2"."$3}')
            gw_prefix=$(echo "$DETECTED_MAIN_GW" | awk -F. '{print $1"."$2"."$3}')
            if [ "$ip_prefix" = "$gw_prefix" ] && ! is_public_unicast_ipv4 "$DETECTED_LAN_IP"; then
                RECOMMENDED_GW_MODE="side"
                DETECTED_GW_CONFIDENCE="${SINGCTL_MOCK_GW_CONFIDENCE:-high}"
                return 0
            fi
        fi
    fi
    return 0
}

# 客户端网关部署角色选择（确定场景零确认直接采纳，仅二义性/缺失场景弹窗发问）
configure_gateway_mode() {
    SELECTED_GW_MODE="main"
    SELECTED_MAIN_ROUTER_IP=""

    local cli_gw_mode=""
    local cli_main_ip=""
    local gw_auto_yes="${AUTO_YES:-false}"
    while [ $# -gt 0 ]; do
        case "$1" in
            --side-router)
                cli_gw_mode="side"
                ;;
            --main-router)
                cli_gw_mode="main"
                ;;
            --yes|-y|--non-interactive)
                gw_auto_yes="true"
                ;;
            --main-router-ip)
                shift
                cli_main_ip="${1:-}"
                ;;
            --main-router-ip=*)
                cli_main_ip="${1#*=}"
                ;;
        esac
        shift
    done

    detect_lan_ip_and_iface
    detect_recommended_gateway_mode
    local recommended_gw_mode="$RECOMMENDED_GW_MODE"

    # macOS 为个人桌面客户端，默认直落 main 模式，无需向用户展示路由器术语
    if [ "${OS:-}" = "darwin" ] && [ -z "$cli_gw_mode" ]; then
        SELECTED_GW_MODE="main"
        write_gateway_config "main" ""
        log_detail "INFO" "macOS 桌面端默认保持 main 模式"
        return 0
    fi

    local tty_path="${SINGCTL_TTY_PATH:-/dev/tty}"
    local has_tty="false"
    if can_open_tty "$tty_path"; then
        has_tty="true"
    fi

    local tty_fd_open="false"
    if [ -n "$cli_gw_mode" ]; then
        SELECTED_GW_MODE="$cli_gw_mode"
    elif [ "$gw_auto_yes" = "true" ] || [ "$has_tty" != "true" ] || [ "$DETECTED_GW_CONFIDENCE" = "high" ]; then
        SELECTED_GW_MODE="$recommended_gw_mode"
    else
        exec 3< "$tty_path"
        tty_fd_open="true"
        ui_rail_blank
        ui_step "网关拓扑存在多种可能，请选择当前设备部署定位:"
        printf "│  [1] 主路由模式 (Main Router) — 设备接管拨号或处于网络出口\n"
        printf "│  [2] 旁路由模式 (Side Router) — 单臂接入现有主路由局域网 (${DETECTED_MAIN_GW:-自动探测})\n"
        if supports_color; then
            printf "\033[1;93m│  ➜ [必确认] 请选择 [1=主路由 / 2=旁路由，回车默认 1]: \033[0m"
        else
            printf "│  ➜ [必确认] 请选择 [1=主路由 / 2=旁路由，回车默认 1]: "
        fi
        local gw_choice=""
        read -r gw_choice <&3 || gw_choice=""
        case "$gw_choice" in
            2|side|Side|SIDE)
                SELECTED_GW_MODE="side"
                ;;
            *)
                SELECTED_GW_MODE="main"
                ;;
        esac
    fi

    if [ "$SELECTED_GW_MODE" = "main" ]; then
        if [ "$tty_fd_open" = "true" ]; then
            exec 3<&- 2>/dev/null || true
        fi
        write_gateway_config "main" ""
        ui_done "网关拓扑: 主路由模式 (main)"
        return 0
    fi

    log_detail "INFO" "旁路由本机局域网地址: ${DETECTED_LAN_IP:-未知} (网卡: ${DETECTED_LAN_IFACE:-未知})"

    if [ -n "$cli_main_ip" ]; then
        if ! is_valid_unicast_ipv4 "$cli_main_ip"; then
            error_exit "指定的 --main-router-ip ($cli_main_ip) 不是合法的 IPv4 单播地址"
        fi
        if [ -n "$DETECTED_LAN_IP" ] && [ "$cli_main_ip" = "$DETECTED_LAN_IP" ]; then
            error_exit "上级主路由 IP 不能等于旁路由本机 IP ($DETECTED_LAN_IP)，否则会导致路由死循环"
        fi
        SELECTED_MAIN_ROUTER_IP="$cli_main_ip"
    elif [ -n "$DETECTED_MAIN_GW" ] && is_valid_unicast_ipv4 "$DETECTED_MAIN_GW" && [ "$DETECTED_MAIN_GW" != "$DETECTED_LAN_IP" ] && probe_gateway_reachable "$DETECTED_MAIN_GW"; then
        SELECTED_MAIN_ROUTER_IP="$DETECTED_MAIN_GW"
    elif [ "$gw_auto_yes" != "true" ] && [ "$has_tty" = "true" ]; then
        if [ "$tty_fd_open" != "true" ]; then
            exec 3< "$tty_path"
            tty_fd_open="true"
        fi
        while :; do
            if [ -n "$DETECTED_MAIN_GW" ]; then
                printf "│  ➜ 暂未探测到主路由 ICMP 响应，请确认上级主路由(网关) IP [回车使用: %s / 输入新 IP 修改]: " "$DETECTED_MAIN_GW"
            else
                printf "│  ➜ 未探测到默认网关，请输入上级主路由(网关) IP (如 192.168.1.1): "
            fi
            local input_gw=""
            if ! read -r input_gw <&3; then
                input_gw=""
            fi
            input_gw=$(printf "%s" "$input_gw" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
            if [ -z "$input_gw" ]; then
                input_gw="$DETECTED_MAIN_GW"
            fi
            if [ -z "$input_gw" ]; then
                echo_error "上级主路由 IP 不能为空，请重新输入！"
                continue
            fi
            if ! is_valid_unicast_ipv4 "$input_gw"; then
                echo_error "输入的 IP ($input_gw) 格式无效，请输入合法的局域网 IPv4 地址！"
                continue
            fi
            if [ -n "$DETECTED_LAN_IP" ] && [ "$input_gw" = "$DETECTED_LAN_IP" ]; then
                echo_error "上级主路由 IP 不能等于旁路由本机 IP ($DETECTED_LAN_IP)，否则会造成路由死循环，请重新输入！"
                continue
            fi
            if ! probe_gateway_reachable "$input_gw"; then
                ui_warn "暂未收到主路由 $input_gw 的 Ping 响应（若主路由开启了禁 Ping 可忽略）"
            fi
            SELECTED_MAIN_ROUTER_IP="$input_gw"
            break
        done
    else
        if [ -z "$DETECTED_MAIN_GW" ]; then
            error_exit "非交互旁路由安装未能自动探测到默认网关，请通过 --main-router-ip <IP> 指定主路由地址"
        fi
        SELECTED_MAIN_ROUTER_IP="$DETECTED_MAIN_GW"
    fi

    if [ "$tty_fd_open" = "true" ]; then
        exec 3<&- 2>/dev/null || true
    fi

    write_gateway_config "side" "$SELECTED_MAIN_ROUTER_IP"
    ui_done "网关拓扑: 旁路由模式 (side · 上级主路由 $SELECTED_MAIN_ROUTER_IP)"
}

# 打印旁路由专属终端/主路由 DHCP 接入指引（封闭圆角卡）
show_side_router_guide() {
    [ "$SELECTED_GW_MODE" = "side" ] || return 0
    local side_ip="${DETECTED_LAN_IP:-<旁路由IP>}"
    local main_ip="${SELECTED_MAIN_ROUTER_IP:-<主路由IP>}"
    ui_rail_blank
    ui_summary_card "旁路由 DHCP 接入指引" \
        "单设备接入|网关与 DNS 均设为 $side_ip" \
        "全屋自动生效|主路由 ($main_ip) LAN DHCP 网关/DNS 指向 $side_ip" \
        "防绕流提示|建议固定旁路由静态 IP 并关闭主路由 LAN IPv6 通告"
}

# 配置订阅
configure_subscription() {
    local sub_auto_yes="${AUTO_YES:-false}"
    for arg in "$@"; do
        case "$arg" in
            --yes|-y|--non-interactive)
                sub_auto_yes="true"
                ;;
        esac
    done

    if [ -f "$CONFIG_FILE" ] && sed 's/#.*//' "$CONFIG_FILE" | grep -Eq 'url:[[:space:]]*["'"'"']?https?://' && \
       ! sed 's/#.*//' "$CONFIG_FILE" | grep -Eq 'url:[[:space:]]*["'"'"']?https://example\.com/subscription["'"'"']?[[:space:]]*$'; then
        ui_rail_note "已保留现有订阅配置 ($CONFIG_FILE)"
        return 0
    fi

    if [ "$sub_auto_yes" = "true" ]; then
        ui_rail_note "无人值守模式已跳过订阅输入 (稍后可在 :8090 Web 面板导入)"
        return 0
    fi

    ui_step "配置客户端订阅链接 (直接回车跳过，稍后可在 :8090 Web 面板填写)"

    printf "│  ➜ 订阅 URL: "

    # 直接从 /dev/tty 读取，绕过管道限制
    local tty_path="${SINGCTL_TTY_PATH:-/dev/tty}"
    if can_open_tty "$tty_path"; then
        read -r sub_url < "$tty_path" || sub_url=""
    else
        ui_rail_note "无法获取终端输入，稍后可在 :8090 Web 面板填写订阅"
        return 0
    fi

    [ -z "$sub_url" ] && { ui_rail_note "已跳过订阅输入 (稍后可在 :8090 Web 面板填写)"; return 0; }

    if [ -f "$CONFIG_FILE" ]; then
        # OSX sed syntax compat
        sed -i.bak "s|url: \"\"|url: \"$sub_url\"|g" "$CONFIG_FILE"
        rm -f "${CONFIG_FILE}.bak"
        chmod 600 "$CONFIG_FILE" 2>/dev/null || true
        fix_macos_config_owner
        ui_done "订阅链接已安全写入配置 (0600)"
    else
        echo_error "配置文件不存在，无法设置订阅，请手动编辑。"
    fi
}

# 验证安装
verify_installation() {
    echo_info "验证安装..."
    
    # 检查二进制文件
    if [ ! -f "$INSTALL_DIR/singctl" ]; then
        error_exit "二进制文件未安装"
    fi
    
    # 检查可执行性
    if ! "$INSTALL_DIR/singctl" version >/dev/null 2>&1; then
        error_exit "二进制文件无法执行"
    fi
    
    echo_success "安装验证通过"
}

# 显示完成信息（Clack 摘要卡风格）
show_completion_info() {
    printf "\n"
    printf "╭─ SingCtl 客户端安装总览 ─────────────────────────────╮\n"
    printf "│  二进制位置 : %-38s │\n" "$INSTALL_DIR/singctl"
    printf "│  配置文件   : %-38s │\n" "$CONFIG_FILE"
    printf "│  网关拓扑   : %-38s │\n" "${SELECTED_GW_MODE:-auto}"
    printf "╰──────────────────────────────────────────────────────╯\n"
    printf "\n"
    ui_done "常用运维命令"
    echo "│  singctl version          - 查看版本信息"
    echo "│  singctl dns status       - 查看本地 AdGuard Home 状态与管理密码"
    echo "│  singctl sb gen           - 生成配置到默认位置，并备份原始配置"
    echo "│  singctl sb start         - 启动 sing-box 与看门狗守护进程"
    echo "│  singctl sb stop          - 停止 sing-box 与看门狗守护进程"
    echo "│  singctl sb install       - 安装 sing-box"

    if [ ! -f "$CONFIG_FILE" ]; then
        ui_warn "请手动创建并配置 $CONFIG_FILE"
    fi
    printf "\n"
}

# 检查 sing-box 是否已安装并获取版本
get_singbox_version() {
    if command -v sing-box >/dev/null 2>&1; then
        local version_output
        version_output=$(sing-box version 2>/dev/null | head -1)
        
        # 从输出中提取版本号，处理不同的版本格式
        # 例如: "sing-box version 1.12.0" 或 "1.12.0"
        local version
        version=$(echo "$version_output" | sed -n 's/.*\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
        
        if [ -n "$version" ]; then
            echo "$version"
            return 0
        fi
    fi
    return 1
}

# 比较版本号，检查是否大于等于指定版本
version_ge() {
    local current_version="$1"
    local required_version="$2"
    
    # 将版本号分解为主版本、次版本、修订版本
    local current_major current_minor current_patch
    local required_major required_minor required_patch
    
    current_major=$(echo "$current_version" | cut -d. -f1)
    current_minor=$(echo "$current_version" | cut -d. -f2)
    current_patch=$(echo "$current_version" | cut -d. -f3)
    
    required_major=$(echo "$required_version" | cut -d. -f1)
    required_minor=$(echo "$required_version" | cut -d. -f2)
    required_patch=$(echo "$required_version" | cut -d. -f3)
    
    # 比较主版本号
    if [ "$current_major" -gt "$required_major" ]; then
        return 0
    elif [ "$current_major" -lt "$required_major" ]; then
        return 1
    fi
    
    # 主版本号相同，比较次版本号
    if [ "$current_minor" -gt "$required_minor" ]; then
        return 0
    elif [ "$current_minor" -lt "$required_minor" ]; then
        return 1
    fi
    
    # 次版本号相同，比较修订版本号
    if [ "$current_patch" -ge "$required_patch" ]; then
        return 0
    else
        return 1
    fi
}

# 首次安装 SingCtl 时若检测到系统已有旧版/第三方 sing-box，自动停止服务并彻底删除，避免版本不兼容或双进程冲突
purge_existing_singbox() {
    if [ "$IS_FIRST_INSTALL" != "true" ]; then
        return 0
    fi

    # macOS 客户端使用图形版 SFM.app 托管，不触碰系统/Homebrew 安装的 sing-box
    if [ "$OS" != "linux" ]; then
        return 0
    fi

    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    local sb_bin=""
    sb_bin=$(command -v sing-box 2>/dev/null || true)
    if [ -z "$sb_bin" ] && [ ! -f "${root_prefix}/usr/bin/sing-box" ] && [ ! -f "${root_prefix}/usr/local/bin/sing-box" ] && [ ! -x "${root_prefix}/etc/init.d/sing-box" ]; then
        return 0
    fi

    echo_warning "首次安装检测到系统已存在旧的 sing-box 环境，正在清理以避免内核版本冲突..."

    # 1) 停止并禁用原有自启服务（兼容 OpenWrt procd 与 Linux systemd）
    if [ -x "${root_prefix}/etc/init.d/sing-box" ]; then
        "${root_prefix}/etc/init.d/sing-box" stop >/dev/null 2>&1 || true
        "${root_prefix}/etc/init.d/sing-box" disable >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop sing-box >/dev/null 2>&1 || true
        systemctl disable sing-box >/dev/null 2>&1 || true
    fi
    killall sing-box >/dev/null 2>&1 || pkill -x sing-box >/dev/null 2>&1 || true

    # 清理旧版/第三方脚本可能残留的 TProxy 透明代理表与策略路由，防止停止旧进程后本机出站断网
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet sing-box >/dev/null 2>&1 || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        iptables -t mangle -D PREROUTING -j SING_BOX >/dev/null 2>&1 || true
        iptables -t mangle -D OUTPUT -j SING_BOX >/dev/null 2>&1 || true
        iptables -t mangle -F SING_BOX >/dev/null 2>&1 || true
        iptables -t mangle -X SING_BOX >/dev/null 2>&1 || true
    fi
    if command -v ip >/dev/null 2>&1; then
        local rule_iter=0
        while [ $rule_iter -lt 16 ]; do
            ip rule del fwmark 1 table 100 >/dev/null 2>&1 || ip rule del table 100 >/dev/null 2>&1 || break
            rule_iter=$((rule_iter + 1))
        done
        rule_iter=0
        while [ $rule_iter -lt 16 ]; do
            ip rule del fwmark 2 table 101 >/dev/null 2>&1 || ip rule del table 101 >/dev/null 2>&1 || break
            rule_iter=$((rule_iter + 1))
        done
        ip route flush table 100 >/dev/null 2>&1 || true
        ip route flush table 101 >/dev/null 2>&1 || true
        rule_iter=0
        while [ $rule_iter -lt 16 ]; do
            ip -6 rule del fwmark 1 table 100 >/dev/null 2>&1 || ip -6 rule del table 100 >/dev/null 2>&1 || break
            rule_iter=$((rule_iter + 1))
        done
        rule_iter=0
        while [ $rule_iter -lt 16 ]; do
            ip -6 rule del fwmark 2 table 101 >/dev/null 2>&1 || ip -6 rule del table 101 >/dev/null 2>&1 || break
            rule_iter=$((rule_iter + 1))
        done
        ip -6 route flush table 100 >/dev/null 2>&1 || true
        ip -6 route flush table 101 >/dev/null 2>&1 || true
    fi
    rm -f "${root_prefix}/etc/sing-box/singbox.nft" 2>/dev/null || true

    if [ -z "$root_prefix" ]; then
        # 2) 尝试通过包管理器卸载（OpenWrt opkg/apk、Debian/Ubuntu apt）
        if command -v opkg >/dev/null 2>&1 && opkg status sing-box 2>/dev/null | grep -q "Status:.*installed"; then
            echo_info "正在通过 opkg 卸载系统自带 sing-box..."
            opkg remove sing-box >/dev/null 2>&1 || true
        fi
        if command -v apk >/dev/null 2>&1 && apk info -e sing-box >/dev/null 2>&1; then
            echo_info "正在通过 apk 卸载系统自带 sing-box..."
            apk del sing-box >/dev/null 2>&1 || true
        fi
        if command -v dpkg >/dev/null 2>&1 && dpkg -s sing-box >/dev/null 2>&1; then
            echo_info "正在通过 apt-get 卸载系统已有 sing-box..."
            DEBIAN_FRONTEND=noninteractive apt-get remove -y sing-box >/dev/null 2>&1 || true
        elif command -v rpm >/dev/null 2>&1 && rpm -q sing-box >/dev/null 2>&1; then
            echo_info "正在通过 dnf/yum 卸载系统已有 sing-box..."
            if command -v dnf >/dev/null 2>&1; then
                dnf remove -y sing-box >/dev/null 2>&1 || true
            elif command -v yum >/dev/null 2>&1; then
                yum remove -y sing-box >/dev/null 2>&1 || true
            fi
        fi
    fi

    # 3) 兜底清理残留二进制与旧配置文件，后续将由 singctl 安装匹配的官方内核
    if [ -n "$sb_bin" ] && [ -f "$sb_bin" ]; then
        rm -f "$sb_bin" 2>/dev/null || true
    fi
    rm -f "${root_prefix}/usr/bin/sing-box" "${root_prefix}/usr/local/bin/sing-box" "${root_prefix}/etc/sing-box/config.json" 2>/dev/null || true
    hash -r 2>/dev/null || true

    echo_success "已清理原有 sing-box，后续将自动安装 SingCtl 匹配的官方最新版内核"
}

# 检查 sing-box 是否需要安装或更新
check_singbox_installation() {
    local required_version="1.14.0"
    local current_version
    
    echo_info "检查 sing-box 安装状态..."
    
    if current_version=$(get_singbox_version); then
        echo_info "检测到已安装的 sing-box 版本: $current_version"
        
        if version_ge "$current_version" "$required_version"; then
            echo_success "sing-box 版本 $current_version >= $required_version，无需重新安装"
            return 1  # 不需要安装
        else
            echo_warning "sing-box 版本 $current_version < $required_version，需要更新"
            return 0  # 需要安装/更新
        fi
    else
        echo_info "未检测到 sing-box 或无法获取版本信息，需要安装"
        return 0  # 需要安装
    fi
}

init_singbox_config() {
  # === 仅 Linux/OpenWrt 创建 /etc/sing-box 目录，但不创建空配置文件 ===
  # 脚本开头已确保 root 权限，避免 OpenWrt 无 sudo 命令报错
  if [ "${OS:-}" = "linux" ]; then
    mkdir -p /etc/sing-box
    echo_info "已创建 /etc/sing-box 目录，配置文件将在首次启动时生成"
  fi
}

# 根据运行环境自动判定安装角色；高置信直接采纳，仅二义性环境询问用户
resolve_install_mode() {
    SELECTED_INSTALL_MODE=""
    AUTO_YES="false"
    local explicit_mode=""

    for arg in "$@"; do
        case "$arg" in
            --server|-s|server)
                explicit_mode="server"
                ;;
            --client|-c|client)
                explicit_mode="client"
                ;;
            --yes|-y|--non-interactive)
                AUTO_YES="true"
                ;;
        esac
    done

    if [ -n "$explicit_mode" ]; then
        SELECTED_INSTALL_MODE="$explicit_mode"
        ui_done "使用命令行指定角色: $SELECTED_INSTALL_MODE"
        return 0
    fi

    detect_runtime_role
    SELECTED_INSTALL_MODE="$DETECTED_ROLE"

    local role_label="☁️ 服务端模式 (Server)"
    local switch_hint="如需切换客户端请输入 c"
    if [ "$DETECTED_ROLE" = "client" ]; then
        role_label="🏠 客户端模式 (Client)"
        switch_hint="如需切换服务端请输入 s"
    fi

    local tty_path="${SINGCTL_TTY_PATH:-/dev/tty}"
    local has_tty="false"
    if can_open_tty "$tty_path"; then
        has_tty="true"
    fi

    if [ "$AUTO_YES" = "true" ] || [ "$has_tty" != "true" ] || [ "$DETECTED_ROLE_CONFIDENCE" = "high" ]; then
        ui_done "自动识别角色: ${role_label} — ${DETECTED_ROLE_REASON}"
        return 0
    fi

    ui_rail_blank
    ui_step "环境自动识别 (存在二义性): ${role_label} — ${DETECTED_ROLE_REASON}"

    exec 3< "$tty_path"
    if supports_color; then
        printf "\033[1;93m│  ➜ [必确认] 按 [回车] 确认 (%s): \033[0m" "$switch_hint"
    else
        printf "│  ➜ [必确认] 按 [回车] 确认 (%s): " "$switch_hint"
    fi

    local choice=""
    read -r choice <&3 || choice=""
    exec 3<&- 2>/dev/null || true

    choice=$(printf "%s" "$choice" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    if [ "$DETECTED_ROLE" = "client" ]; then
        case "$choice" in
            s|S|server|Server|SERVER|2)
                SELECTED_INSTALL_MODE="server"
                ;;
        esac
    else
        case "$choice" in
            c|C|client|Client|CLIENT|2)
                SELECTED_INSTALL_MODE="client"
                ;;
        esac
    fi
    ui_done "已确认安装角色: ${SELECTED_INSTALL_MODE}"
}

# 启动/重启客户端 WebUI 管理后台
start_client_webui() {
    run_as_client_user "$INSTALL_DIR/singctl" web stop >/dev/null 2>&1 || true
    run_as_client_user "$INSTALL_DIR/singctl" web start --config "$CONFIG_FILE"
}

# 格式化客户端 WebUI 展示地址（macOS 突出本机直连入口并附带局域网访问地址）
format_client_web_display() {
    local web_url="$1"
    if [ "${OS:-}" = "darwin" ]; then
        if [ -n "$web_url" ] && [ "$web_url" != "http://127.0.0.1:8090" ]; then
            printf "http://127.0.0.1:8090 (局域网: %s)" "$web_url"
        else
            printf "http://127.0.0.1:8090"
        fi
        return 0
    fi
    printf "%s" "$web_url"
}

# 判断是否为 OpenWrt/ImmortalWrt 固件环境（支持测试通过 SINGCTL_ROOT_PREFIX 隔离探测）
is_openwrt_env() {
    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    if [ "${IS_OPENWRT:-false}" = "true" ] || [ -f "${root_prefix}/etc/openwrt_release" ] || [ -f "${root_prefix}/etc/openwrt_version" ]; then
        return 0
    fi
    return 1
}

# 检测内核模块是否已内置或已加载（兼容 /sys/module 与 /proc/modules）
is_linux_kmod_loaded() {
    local mod="$1"
    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    [ -n "$mod" ] || return 1
    [ -d "${root_prefix}/sys/module/${mod}" ] && return 0
    if [ -r "${root_prefix}/proc/modules" ] && awk -v m="$mod" '$1 == m { found=1; exit } END { exit !found }' "${root_prefix}/proc/modules" 2>/dev/null; then
        return 0
    fi
    return 1
}

# 检查单个 OpenWrt 客户端前置包是否已就绪（严禁对 ip-full 使用 command -v ip，避免误判 BusyBox ip）
is_openwrt_client_pkg_ready() {
    local pm="$1" pkg="$2"
    local root_prefix="${SINGCTL_ROOT_PREFIX:-}"
    if [ "$pm" = "apk" ]; then
        apk info -e "$pkg" >/dev/null 2>&1 && return 0
    elif [ "$pm" = "opkg" ]; then
        if opkg status "$pkg" 2>/dev/null | grep -Eq '^Status:.*[[:space:]]installed([[:space:]]|$)'; then
            return 0
        fi
    fi
    case "$pkg" in
        kmod-nft-tproxy) is_linux_kmod_loaded "nft_tproxy" && return 0 ;;
        kmod-nft-socket) is_linux_kmod_loaded "nft_socket" && return 0 ;;
        kmod-inet-diag)  is_linux_kmod_loaded "inet_diag" && return 0 ;;
        ip-full)         [ -e "${root_prefix}/usr/libexec/ip-full" ] && return 0 ;;
        kmod-tun)
            if [ -e "${root_prefix}/dev/net/tun" ] || [ -d "${root_prefix}/sys/class/misc/tun" ] || is_linux_kmod_loaded "tun"; then
                return 0
            fi
            ;;
    esac
    return 1
}

# 检查通用 Linux 发行版客户端前置包是否已安装
is_std_linux_pkg_ready() {
    local pm="$1" pkg="$2"
    case "$pm" in
        apt-get)
            if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
                return 0
            fi
            ;;
        dnf|yum)
            if command -v rpm >/dev/null 2>&1 && rpm -q "$pkg" >/dev/null 2>&1; then
                return 0
            fi
            ;;
        apk)
            apk info -e "$pkg" >/dev/null 2>&1 && return 0
            ;;
    esac
    case "$pkg" in
        iproute2|iproute) command -v ip >/dev/null 2>&1 && return 0 ;;
        nftables)         command -v nft >/dev/null 2>&1 && return 0 ;;
    esac
    return 1
}

# Linux/OpenWrt 客户端安装前置依赖预检与优先安装（单项独立安装，防止单个 kmod vermagic 不匹配拖垮其余包）
ensure_client_linux_prereqs() {
    CLIENT_PREREQS_INSTALLED=""
    CLIENT_PREREQS_FAILED=""
    [ "${OS:-}" = "linux" ] || return 0

    local pm="" pkg="" missing="" failed_list="" installed_list=""
    if is_openwrt_env; then
        if command -v apk >/dev/null 2>&1; then
            pm="apk"
        elif command -v opkg >/dev/null 2>&1; then
            pm="opkg"
        fi
        local ow_pkgs="kmod-nft-tproxy kmod-nft-socket kmod-inet-diag ip-full kmod-tun"
        for pkg in $ow_pkgs; do
            if ! is_openwrt_client_pkg_ready "$pm" "$pkg"; then
                missing="${missing}${missing:+ }$pkg"
            fi
        done
        if [ -z "$missing" ]; then
            echo_success "OpenWrt 客户端前置依赖均已就绪"
            return 0
        fi
        if [ -z "$pm" ]; then
            CLIENT_PREREQS_FAILED="$missing"
            echo_warning "未检测到 apk/opkg 包管理器，缺少前置依赖: $missing"
            return 1
        fi
        echo_info "正在优先安装 OpenWrt 客户端前置依赖 ($pm): $missing"
        if [ "$pm" = "apk" ]; then
            apk update || echo_warning "apk update 失败，将继续尝试安装前置依赖"
        else
            opkg update || echo_warning "opkg update 失败，将继续尝试安装前置依赖"
        fi
        for pkg in $missing; do
            if { [ "$pm" = "apk" ] && apk add --no-cache "$pkg"; } || { [ "$pm" = "opkg" ] && opkg install "$pkg"; }; then
                installed_list="${installed_list}${installed_list:+ }$pkg"
                if [ "$pkg" = "kmod-tun" ] && command -v modprobe >/dev/null 2>&1; then
                    modprobe tun >/dev/null 2>&1 || true
                fi
            else
                failed_list="${failed_list}${failed_list:+ }$pkg"
                echo_warning "安装前置依赖失败: $pkg"
            fi
        done
        CLIENT_PREREQS_INSTALLED="$installed_list"
        CLIENT_PREREQS_FAILED="$failed_list"
        if [ -n "$failed_list" ]; then
            if [ "$pm" = "apk" ]; then
                echo_warning "部分前置依赖安装失败，请手动执行: apk add --no-cache $failed_list（定制固件请确认 kmod vermagic 与内核一致）"
            else
                echo_warning "部分前置依赖安装失败，请手动执行: opkg install $failed_list（定制固件请确认 kmod vermagic 与内核一致）"
            fi
            return 1
        fi
        echo_success "OpenWrt 客户端前置依赖安装完成: $installed_list"
        return 0
    fi

    local std_pkgs=""
    if command -v apt-get >/dev/null 2>&1; then
        pm="apt-get"
        std_pkgs="iproute2 nftables"
    elif command -v dnf >/dev/null 2>&1; then
        pm="dnf"
        std_pkgs="iproute nftables"
    elif command -v yum >/dev/null 2>&1; then
        pm="yum"
        std_pkgs="iproute nftables"
    elif command -v apk >/dev/null 2>&1; then
        pm="apk"
        std_pkgs="iproute2 nftables"
    fi
    if [ -n "$pm" ]; then
        for pkg in $std_pkgs; do
            if ! is_std_linux_pkg_ready "$pm" "$pkg"; then
                missing="${missing}${missing:+ }$pkg"
            fi
        done
        if [ -n "$missing" ]; then
            echo_info "正在优先安装 Linux 客户端前置依赖 ($pm): $missing"
            case "$pm" in
                apt-get) DEBIAN_FRONTEND=noninteractive apt-get update -qq || echo_warning "apt-get update 失败，继续尝试安装" ;;
                apk)     apk update || echo_warning "apk update 失败，继续尝试安装" ;;
            esac
            for pkg in $missing; do
                local ok_inst="false"
                case "$pm" in
                    apt-get)
                        if DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$pkg"; then
                            ok_inst="true"
                        fi
                        ;;
                    dnf)
                        if dnf install -y "$pkg"; then
                            ok_inst="true"
                        fi
                        ;;
                    yum)
                        if yum install -y "$pkg"; then
                            ok_inst="true"
                        fi
                        ;;
                    apk)
                        if apk add --no-cache "$pkg"; then
                            ok_inst="true"
                        fi
                        ;;
                esac
                if [ "$ok_inst" = "true" ]; then
                    installed_list="${installed_list}${installed_list:+ }$pkg"
                else
                    failed_list="${failed_list}${failed_list:+ }$pkg"
                    echo_warning "安装前置依赖失败: $pkg"
                fi
            done
        fi
    fi
    if command -v modprobe >/dev/null 2>&1; then
        local mod=""
        for mod in nft_tproxy nft_socket inet_diag tun; do
            if ! is_linux_kmod_loaded "$mod"; then
                modprobe "$mod" >/dev/null 2>&1 || true
            fi
        done
    fi
    CLIENT_PREREQS_INSTALLED="$installed_list"
    CLIENT_PREREQS_FAILED="$failed_list"
    [ -z "$failed_list" ]
}

# 在当前 shell 执行前置依赖步骤（保留 CLIENT_PREREQS_FAILED 供终端告警回显），日志归档至 0600 文件
run_client_linux_prereqs_step() {
    local cur="$1" total="$2"
    local label="检查并安装客户端前置依赖 (TProxy/Socket/InetDiag/ip-full/TUN)"
    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    local step_tmp="${log_file}.step.$$"
    touch "$log_file" 2>/dev/null || true
    chmod 600 "$log_file" 2>/dev/null || true
    ui_progress "$cur" "$total" "$label"
    if ensure_client_linux_prereqs > "$step_tmp" 2>&1; then
        cat "$step_tmp" >> "$log_file" 2>/dev/null || true
        rm -f "$step_tmp"
        ui_step_done "$cur" "$total" "$label"
    else
        cat "$step_tmp" >> "$log_file" 2>/dev/null || true
        rm -f "$step_tmp"
        if [ -t 1 ] && [ "${TERM:-}" != "dumb" ]; then
            printf "\r\033[2K"
        fi
        local warn_msg="部分前置依赖未自动安装 (${CLIENT_PREREQS_FAILED:-详情见日志})，将继续安装流程"
        if supports_color; then
            printf "\033[2m│\033[0m  \033[1;93m▲\033[0m [%d/%d] %s\n" "$cur" "$total" "$warn_msg"
        else
            printf "│  ▲ [%d/%d] %s\n" "$cur" "$total" "$warn_msg"
        fi
    fi
    return 0
}

# 客户端安装模式部署与服务编排
setup_client_mode() {
    ui_step "进入【客户端模式】部署流程"
    configure_gateway_mode "$@"
    configure_subscription "$@"
    init_singbox_config

    local tty_path="${SINGCTL_TTY_PATH:-/dev/tty}"
    local web_url=""
    web_url=$(run_as_client_user "$INSTALL_DIR/singctl" web status 2>/dev/null | grep -oE 'https?://[^[:space:]]+' | head -n 1 || true)
    [ -z "$web_url" ] && web_url=$(resolve_client_web_fallback_url)

    local has_sub="false"
    if [ -f "$CONFIG_FILE" ] && sed 's/#.*//' "$CONFIG_FILE" | grep -Eq 'url:[[:space:]]*["'"'"']?https?://' && \
       ! sed 's/#.*//' "$CONFIG_FILE" | grep -Eq 'url:[[:space:]]*["'"'"']?https://example\.com/subscription["'"'"']?[[:space:]]*$'; then
        has_sub="true"
    fi

    local step=0 total=4
    if [ "$has_sub" = "true" ]; then
        [ "$OS" = "linux" ] && total=6

        if [ "$OS" = "linux" ]; then
            step=$((step + 1))
            run_client_linux_prereqs_step "$step" "$total"

            step=$((step + 1))
            if can_open_tty "$tty_path" && [ "$AUTO_YES" != "true" ]; then
                ui_progress "$step" "$total" "初始化客户端防劫持 DNS (AdGuard Home)"
                if "$INSTALL_DIR/singctl" dns install --config "$CONFIG_FILE" < "$tty_path" >> "${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}" 2>&1; then
                    ui_step_done "$step" "$total" "初始化客户端防劫持 DNS (AdGuard Home)"
                else
                    ui_warn "[$step/$total] AdGuard Home 自动安装未完成 (稍后可运行 singctl dns install)"
                fi
            else
                ui_run_quiet_optional "$step" "$total" "初始化客户端防劫持 DNS (AdGuard Home)" \
                    "AdGuard Home 自动安装未完成 (稍后可运行 singctl dns install)" \
                    "$INSTALL_DIR/singctl" dns install --config "$CONFIG_FILE" --non-interactive
            fi
        fi

        step=$((step + 1))
        if check_singbox_installation; then
            ui_run_quiet "$step" "$total" "安装/更新 sing-box 核心" env SINGCTL_CLIENT_PREREQS_CHECKED=1 "$INSTALL_DIR/singctl" sb install --config "$CONFIG_FILE"
        else
            local sb_ver=""
            sb_ver=$(get_singbox_version || true)
            ui_step_done "$step" "$total" "检查 sing-box 核心 (${sb_ver:+v${sb_ver} }已就绪)"
        fi

        step=$((step + 1))
        ui_run_quiet "$step" "$total" "生成 sing-box 路由与 DNS 配置" run_as_client_user "$INSTALL_DIR/singctl" sb gen --config "$CONFIG_FILE"

        step=$((step + 1))
        ui_run_quiet "$step" "$total" "启动并重载代理核心服务" run_as_client_user "$INSTALL_DIR/singctl" sb restart --config "$CONFIG_FILE"

        step=$((step + 1))
        ui_run_quiet "$step" "$total" "启动客户端 WebUI 管理后台" start_client_webui

        ui_finish_bar "客户端服务部署完成"
    else
        total=2
        [ "$OS" = "linux" ] && total=4

        if [ "$OS" = "linux" ]; then
            step=$((step + 1))
            run_client_linux_prereqs_step "$step" "$total"

            step=$((step + 1))
            if can_open_tty "$tty_path" && [ "$AUTO_YES" != "true" ]; then
                ui_progress "$step" "$total" "初始化客户端防劫持 DNS (AdGuard Home)"
                if "$INSTALL_DIR/singctl" dns install --config "$CONFIG_FILE" < "$tty_path" >> "${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}" 2>&1; then
                    ui_step_done "$step" "$total" "初始化客户端防劫持 DNS (AdGuard Home)"
                else
                    ui_warn "[$step/$total] AdGuard Home 自动安装未完成 (稍后可运行 singctl dns install)"
                fi
            else
                ui_run_quiet_optional "$step" "$total" "初始化客户端防劫持 DNS (AdGuard Home)" \
                    "AdGuard Home 自动安装未完成 (稍后可运行 singctl dns install)" \
                    "$INSTALL_DIR/singctl" dns install --config "$CONFIG_FILE" --non-interactive
            fi
        fi

        step=$((step + 1))
        if check_singbox_installation; then
            ui_run_quiet_optional "$step" "$total" "预安装 sing-box 核心组件" \
                "sing-box 预安装未完成 (稍后可运行 singctl sb install)" \
                env SINGCTL_CLIENT_PREREQS_CHECKED=1 "$INSTALL_DIR/singctl" sb install --config "$CONFIG_FILE"
        else
            local sb_ver=""
            sb_ver=$(get_singbox_version || true)
            ui_step_done "$step" "$total" "检查 sing-box 核心 (${sb_ver:+v${sb_ver} }已就绪)"
        fi

        step=$((step + 1))
        ui_run_quiet "$step" "$total" "启动客户端 WebUI 管理后台" start_client_webui

        ui_finish_bar "客户端基础环境就绪 (待导入订阅)"
    fi

    local latest_web_url=""
    latest_web_url=$(run_as_client_user "$INSTALL_DIR/singctl" web status 2>/dev/null | grep -oE 'https?://[^[:space:]]+' | head -n 1 || true)
    [ -n "$latest_web_url" ] && web_url="$latest_web_url"
    local web_display=""
    web_display=$(format_client_web_display "$web_url")

    ui_rail_blank
    if [ "$has_sub" = "true" ]; then
        ui_done "🎉 SingCtl 客户端部署完成！"
    else
        ui_done "🎉 SingCtl 客户端已安装就绪！"
    fi

    if [ "$OS" = "darwin" ]; then
        ui_summary_card "本地管理控制台 (客户端 Web 入口)" \
            "访问链接|$web_display" \
            "运行形态|macOS 桌面客户端 (SFM.app + 本地控制台)" \
            "配置文件|$CONFIG_FILE (权限 0600, 已归属当前用户)" \
            "常用命令|singctl w status / singctl sb gen / singctl u s"
    else
        ui_summary_card "本地管理控制台 (客户端 Web 入口)" \
            "访问链接|$web_display" \
            "网关拓扑|${SELECTED_GW_MODE:-main}" \
            "配置文件|$CONFIG_FILE (权限 0600)" \
            "常用命令|singctl doctor / singctl dns status / singctl u s"
    fi

    show_side_router_guide
    ui_rail_blank
    if [ "$has_sub" = "true" ]; then
        ui_outro "全部操作已完成，打开上方管理链接即可开始使用！"
    else
        ui_outro "基础环境已就绪，打开上方管理后台导入订阅即可启动！"
    fi
}

# 模式选择与后续引导
select_mode_and_setup() {
    resolve_install_mode "$@"
    local mode="$SELECTED_INSTALL_MODE"

    local tty_path="${SINGCTL_TTY_PATH:-/dev/tty}"
    if [ "$mode" = "server" ]; then
        ui_outro "基础核心就绪，正在移交服务端部署向导..."
        if [ "$AUTO_YES" = "true" ]; then
            exec "$INSTALL_DIR/singctl" sr init --deploy -y
        elif can_open_tty "$tty_path"; then
            exec "$INSTALL_DIR/singctl" sr init --deploy < "$tty_path"
        else
            exec "$INSTALL_DIR/singctl" sr init --deploy
        fi
    fi

    setup_client_mode "$@"
}

# 第一阶段核心安装引导（静默进度条 + 0600 日志归档 + 失败诊断）
run_core_bootstrap() {
    local arg=""
    for arg in "$@"; do
        case "$arg" in
            -v|--verbose)
                SINGCTL_VERBOSE=1
                ;;
        esac
    done

    local log_file="${SINGCTL_INSTALL_LOG:-/tmp/singctl-install.log}"
    touch "$log_file" 2>/dev/null || true
    chmod 600 "$log_file" 2>/dev/null || true

    if [ "${SINGCTL_BANNER_SHOWN:-0}" != "1" ]; then
        ui_banner "SingCtl 一键安装向导" "自动识别平台与拓扑 · SHA-256 强校验 · 全程零摩擦引导"
        SINGCTL_BANNER_SHOWN="1"
    else
        ui_rail_blank
    fi

    ui_step "正在准备 SingCtl 核心组件 (详细日志: $log_file)"
    ui_progress 1 4 "环境预检与最新版本探测"
    check_dependencies
    detect_system
    PRE_EXISTING_ROLE=$(detect_existing_installed_role)
    get_latest_version
    build_download_url "$@"
    ui_step_done 1 4 "环境预检与版本探测 (${OS}/${ARCH} · ${LATEST_VERSION})"

    download_and_extract

    ui_progress 4 4 "安装核心二进制与迁移配置"
    install_files
    purge_existing_singbox
    verify_installation
    ui_step_done 4 4 "安装核心二进制与配置就绪 ($INSTALL_DIR/singctl)"

    ui_finish_bar "SingCtl 核心组件就绪"
    ui_rail_blank
}

# 主函数
main() {
    ensure_root "$@"
    run_core_bootstrap "$@"
    select_mode_and_setup "$@"
}

# 执行主函数（支持测试按库加载）
if [ "${SINGCTL_INSTALL_LIB_ONLY:-0}" != "1" ]; then
    main "$@"
fi