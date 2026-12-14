#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# 确定性解析 dijun 内核构建时间戳（锚定 Git HEAD 提交时间，消除 1970-01-01 纪元零点）。
#
# 解析优先级（100% 确定性可复现，不受宿主机本地时区/locale/墙钟影响）：
#   1. SOURCE_DATE_EPOCH：
#      - 若调用方已显式传入有效非负整数（无多位数前导零，且 <= 253402300799 即 9999-12-31），原样保留；
#      - 否则优先读取仓库根（$1）Git HEAD 提交时间戳（git log -1 --format=%ct HEAD）；
#      - 次选读取内核源码树（$2，若为 Git 仓库）HEAD 提交时间戳；
#      - 脱离 Git 的归档源码包兜底至固定仓库锚点时间戳（绝不回落 1970 纪元零点或墙钟）。
#   2. KBUILD_BUILD_TIMESTAMP：
#      - 若调用方已显式传入非空白单行安全 ASCII 字符串（禁止引号/反斜杠/$/反引号/控制字符/非 ASCII，
#        长度 <= 41 字节，确保即使在 #1 SMP PREEMPT_DYNAMIC 下 UTS_VERSION 仍严格 <= 64 字节），原样保留；
#      - 否则在 LC_ALL=C TZ=UTC 下将 SOURCE_DATE_EPOCH 格式化为标准 Linux uname -v 格式：
#        "%a %b %e %H:%M:%S UTC %Y"（恒定 28 字节，与 scripts/mkcompile_h 原生格式完全一致）。
#
# 用法：
#   1) 作为库 source：
#      source "$ROOT/scripts/resolve-build-timestamp.sh"
#      resolve_dijun_build_timestamp "$ROOT" "$SOURCE"
#   2) 作为独立命令：
#      scripts/resolve-build-timestamp.sh --repo <repo_dir> [--source <kernel_src>] [--print-exports]

DIJUN_FALLBACK_SOURCE_DATE_EPOCH="1796521312"  # 2026-12-06 01:41:52 UTC (hmos-dev anchor)
DIJUN_MAX_VALID_EPOCH="253402300799"           # 9999-12-31 23:59:59 UTC

_dijun_validate_epoch() {
    local val="$1"
    if [[ ! "$val" =~ ^(0|[1-9][0-9]*)$ ]]; then
        echo "错误: SOURCE_DATE_EPOCH 必须是非负十进制整数（不允许前导零或非数字）: '$val'" >&2
        return 2
    fi
    if [ "${#val}" -gt 12 ] || [ "$val" -gt "$DIJUN_MAX_VALID_EPOCH" ]; then
        echo "错误: SOURCE_DATE_EPOCH 超出合法范围 (0..$DIJUN_MAX_VALID_EPOCH): '$val'" >&2
        return 2
    fi
    return 0
}

_dijun_git_head_epoch() {
    local dir="${1:-}"
    [ -n "$dir" ] && [ -d "$dir" ] || return 1
    command -v git >/dev/null 2>&1 || return 1
    local ct
    ct=$(git -C "$dir" log -1 --format=%ct HEAD 2>/dev/null || true)
    if [[ "$ct" =~ ^(0|[1-9][0-9]*)$ ]] && [ "${#ct}" -le 12 ] && [ "$ct" -gt 0 ] && [ "$ct" -le "$DIJUN_MAX_VALID_EPOCH" ]; then
        printf '%s\n' "$ct"
        return 0
    fi
    return 1
}

_dijun_format_epoch_utc() {
    local epoch="$1"
    local formatted=""
    # 1. GNU coreutils date
    if formatted=$(LC_ALL=C TZ=UTC date -u -d "@$epoch" '+%a %b %e %H:%M:%S UTC %Y' 2>/dev/null); then
        if [ -n "$formatted" ]; then
            printf '%s\n' "$formatted"
            return 0
        fi
    fi
    # 2. BSD / macOS date
    if formatted=$(LC_ALL=C TZ=UTC date -u -r "$epoch" '+%a %b %e %H:%M:%S UTC %Y' 2>/dev/null); then
        if [ -n "$formatted" ]; then
            printf '%s\n' "$formatted"
            return 0
        fi
    fi
    # 3. Portable Python 3 fallback (locale-independent)
    if command -v python3 >/dev/null 2>&1; then
        formatted=$(python3 -B - "$epoch" <<'PY'
import datetime, sys
epoch = int(sys.argv[1])
dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
wds = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
mos = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
print(f"{wds[dt.weekday()]} {mos[dt.month]} {dt.day:2d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} UTC {dt.year:04d}")
PY
        ) || return 1
        printf '%s\n' "$formatted"
        return 0
    fi
    echo "错误: 无法将 SOURCE_DATE_EPOCH=$epoch 格式化为 UTC 时间字符串（缺少 date/python3）" >&2
    return 1
}

resolve_dijun_build_timestamp() {
    local repo_dir="${1:-}"
    local src_dir="${2:-}"
    local epoch=""
    local ts=""

    if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
        _dijun_validate_epoch "$SOURCE_DATE_EPOCH" || return 2
        epoch="$SOURCE_DATE_EPOCH"
    elif epoch=$(_dijun_git_head_epoch "$repo_dir"); then
        :
    elif epoch=$(_dijun_git_head_epoch "$src_dir"); then
        :
    else
        epoch="$DIJUN_FALLBACK_SOURCE_DATE_EPOCH"
    fi

    if [ -n "${KBUILD_BUILD_TIMESTAMP:-}" ]; then
        ts="$KBUILD_BUILD_TIMESTAMP"
        if [[ "$ts" == *$'\n'* ]] || [[ "$ts" == *$'\r'* ]]; then
            echo "错误: KBUILD_BUILD_TIMESTAMP 不允许包含换行符" >&2
            return 2
        fi
        if [[ ! "$ts" =~ [^[:space:]] ]]; then
            echo "错误: KBUILD_BUILD_TIMESTAMP 不允许为空白字符串" >&2
            return 2
        fi
        # init/Makefile 将 build-timestamp 置入双引号 shell 与 C 字符串字面量，禁止引号/反斜杠/$/反引号/控制字符/非 ASCII
        local ts_unsafe
        ts_unsafe=$(LC_ALL=C printf '%s' "$ts" | LC_ALL=C tr -d ' !#%&'\''()*+,-./0-9:;<=>?@A-Z[]^_a-z{|}~')
        if [ -n "$ts_unsafe" ]; then
            echo "错误: KBUILD_BUILD_TIMESTAMP 包含非法字符（仅允许安全可打印 ASCII，禁止引号/反斜杠/\$/反引号/控制字符/非 ASCII）: '$ts'" >&2
            return 2
        fi
        # Linux init/Makefile 将 "#<ver> SMP PREEMPT_DYNAMIC <ts>" 严格截断至 64 字节（最宽前缀 23 字节 -> 上限 41 字节）
        local ts_bytes
        ts_bytes=$(LC_ALL=C printf '%s' "$ts" | wc -c | tr -d ' ')
        if [ "$ts_bytes" -gt 41 ]; then
            echo "错误: KBUILD_BUILD_TIMESTAMP 长度 ${ts_bytes} 字节超过 41 字节安全上限（会触发 UTS_VERSION 64 字节截断）: '$ts'" >&2
            return 2
        fi
    else
        ts=$(_dijun_format_epoch_utc "$epoch") || return 1
    fi

    export SOURCE_DATE_EPOCH="$epoch"
    export KBUILD_BUILD_TIMESTAMP="$ts"
    return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -euo pipefail
    _cli_repo=""
    _cli_src=""
    _cli_mode="kv"
    while [ $# -gt 0 ]; do
        case "$1" in
            --repo)
                [ $# -ge 2 ] || { echo "错误: --repo 缺少路径参数" >&2; exit 2; }
                _cli_repo="$2"; shift 2;;
            --source)
                [ $# -ge 2 ] || { echo "错误: --source 缺少路径参数" >&2; exit 2; }
                _cli_src="$2"; shift 2;;
            --print-exports) _cli_mode="exports"; shift;;
            -h|--help)
                sed -n '2,22p' "$0"
                exit 0
                ;;
            *) echo "未知参数: $1" >&2; exit 2;;
        esac
    done
    if [ -z "$_cli_repo" ]; then
        _cli_repo=$(cd "$(dirname "$0")/.." && pwd)
    fi
    resolve_dijun_build_timestamp "$_cli_repo" "$_cli_src"
    if [ "$_cli_mode" = "exports" ]; then
        printf 'export SOURCE_DATE_EPOCH=%q\nexport KBUILD_BUILD_TIMESTAMP=%q\n' \
            "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP"
    else
        printf 'SOURCE_DATE_EPOCH=%s\nKBUILD_BUILD_TIMESTAMP=%s\n' \
            "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP"
    fi
fi
