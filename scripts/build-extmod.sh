#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# dijun 6.18 外部内核模块安全构建 SDK（零源树污染 + 基线参数化 + 五重自动门禁）。
#
# 功能：
#   1. 只读引用 --kernel-src 与 --mod-src，将模块源码干净复制到隔离工作区编译；
#   2. 按选定基线 .env 参数化锁死 LOCALVERSION、CONFIG_LOCALVERSION_AUTO=n、CONFIG_HZ、
#      PAHOLE_VERSION 与 KBUILD_GENDWARFKSYMS_STABLE=1，杜绝 "+/-dirty" 导致的 vermagic ENOEXEC；
#   3. 支持 pure / os4-ultra / hmos-opt4（均自动对齐合并 k1-bbml2-docker-podman.config）
#      以及 6.18-lts-hmos（6.18.67-4k / KMI=6）等多基线切换；
#   4. 产出的每个 .ko 必须通过五重门禁（vermagic 逐字匹配、module_layout CRC 匹配、
#      .gnu.linkonce.this_module==0x680、ARM64 GOT 重定位==0、abi-gate.py 0 漂移）。
#
# 用法：
#   CLANG_BIN=<clang/bin> [BASELINE=os4.0.5.0|6.18-lts-hmos] scripts/build-extmod.sh \
#     --kernel-src <内核源码树> --mod-src <模块源码目录> --out <输出目录> \
#     [--baseline os4.0.5.0|os4.0.4.0|6.18-lts-hmos|<env路径>] [--baseline-env <file>] \
#     [--profile pure|os4-ultra|hmos-opt4] [--localversion -4k] \
#     [--expected-uts <uts>] [--expected-vermagic <vm>] [--expected-layout-crc <crc|auto>] \
#     [--pahole <path>] [--strict-toolchain] [--allow-version-mismatch] \
#     [--vendor-symvers] [--vmlinux-symvers <file>] [--extra-symvers <file>]... \
#     [--make-arg KEY=VAL]... [--prep-cache <dir>] \
#     [--sign-key <pem> --sign-cert <x509>] [--jobs 16]
set -euo pipefail
unset PYTHONHOME PYTHONPATH PAHOLE_VERSION
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${GKI_SDK_TOOLS:-}" ]; then
    for _cand in "$ROOT/.gki-sdk/gki_porting_sdk/tools" "$ROOT/../../PaeoniaOS/gki-sdk/gki_porting_sdk/tools" "$ROOT/../gki-sdk/gki_porting_sdk/tools"; do
        if [ -f "$_cand/mkdtboimg.py" ]; then GKI_SDK_TOOLS="$_cand"; break; fi
    done
fi
# shellcheck source=scripts/lib-baseline.sh
source "$ROOT/scripts/lib-baseline.sh"

KERNEL_SRC=""
MOD_SRC=""
OUT=""
BASELINE="${BASELINE:-os4.0.5.0}"
BASELINE_ENV=""
PROFILE=""
PROFILE_SET=0
LOCALVER=""
LOCALVER_SET=0
USE_VENDOR_SYMVERS=0
VMLINUX_SYMVERS_OVERRIDE=""
EXTRA_SYMVERS=()
EXTRA_MAKE_ARGS=()
PREP_CACHE=""
SIGN_KEY=""
SIGN_CERT=""
PAHOLE_BIN="${PAHOLE:-}"
PAHOLE_EXPLICIT=0
[ -n "$PAHOLE_BIN" ] && PAHOLE_EXPLICIT=1
STRICT_TOOLCHAIN="${STRICT_TOOLCHAIN_VERSION:-0}"
ALLOW_VERSION_MISMATCH=0
JOBS=$(nproc 2>/dev/null || echo 8)

EXPECTED_VERMAGIC=""
EXPECTED_UTS=""
EXPECTED_LAYOUT_CRC=""

while [ $# -gt 0 ]; do
    case "$1" in
        --kernel-src) KERNEL_SRC=${2:?}; shift 2;;
        --mod-src) MOD_SRC=${2:?}; shift 2;;
        --out) OUT=${2:?}; shift 2;;
        --baseline) BASELINE=${2:?}; shift 2;;
        --baseline-env) BASELINE_ENV=${2:?}; shift 2;;
        --profile) PROFILE=${2:?}; PROFILE_SET=1; shift 2;;
        --localversion) LOCALVER=${2:?}; LOCALVER_SET=1; shift 2;;
        --expected-uts) EXPECTED_UTS=${2:?}; shift 2;;
        --expected-vermagic) EXPECTED_VERMAGIC=${2:?}; shift 2;;
        --expected-layout-crc) EXPECTED_LAYOUT_CRC=${2:?}; shift 2;;
        --pahole) PAHOLE_BIN=${2:?}; PAHOLE_EXPLICIT=1; shift 2;;
        --strict-toolchain) STRICT_TOOLCHAIN=1; shift;;
        --allow-version-mismatch) ALLOW_VERSION_MISMATCH=1; shift;;
        --vendor-symvers) USE_VENDOR_SYMVERS=1; shift;;
        --vmlinux-symvers) VMLINUX_SYMVERS_OVERRIDE=${2:?}; shift 2;;
        --extra-symvers) EXTRA_SYMVERS+=("${2:?}"); shift 2;;
        --make-arg) EXTRA_MAKE_ARGS+=("${2:?}"); shift 2;;
        --prep-cache) PREP_CACHE=${2:?}; shift 2;;
        --sign-key) SIGN_KEY=${2:?}; shift 2;;
        --sign-cert) SIGN_CERT=${2:?}; shift 2;;
        --jobs) JOBS=${2:?}; shift 2;;
        -h|--help) sed -n '2,25p' "$0"; exit 0;;
        *) echo "未知参数: $1" >&2; exit 2;;
    esac
done

[ -n "$KERNEL_SRC" ] && [ -d "$KERNEL_SRC" ] || { echo "需要有效 --kernel-src <目录>" >&2; exit 2; }
[ -n "$MOD_SRC" ] && [ -d "$MOD_SRC" ] || { echo "需要有效 --mod-src <目录>" >&2; exit 2; }
[ -n "$OUT" ] || { echo "需要 --out <输出目录>" >&2; exit 2; }
[ -n "${CLANG_BIN:-}" ] && [ -x "$CLANG_BIN/clang" ] || { echo "需要环境变量 CLANG_BIN=<clang/bin>" >&2; exit 2; }
if [ -n "$SIGN_KEY" ] || [ -n "$SIGN_CERT" ]; then
    [ -r "$SIGN_KEY" ] && [ -r "$SIGN_CERT" ] || { echo "--sign-key 与 --sign-cert 必须同时有效" >&2; exit 2; }
fi

# 按选定基线与显式 --profile 精确锚定基线 .env，禁止跨基线隐式混用 profile
RESOLVED_ENV=$(dijun_resolve_baseline_env "$ROOT" "${BASELINE_ENV:-$BASELINE}" "$([ "$PROFILE_SET" -eq 1 ] && printf '%s' "$PROFILE" || printf '')")
dijun_load_baseline_env "$RESOLVED_ENV"

EFFECTIVE_BL_PROFILE="${BL_PROFILE:-pure}"
if [ "$PROFILE_SET" -eq 0 ]; then
    PROFILE="$EFFECTIVE_BL_PROFILE"
elif [ "$PROFILE" != "$EFFECTIVE_BL_PROFILE" ]; then
    echo "错误: 请求的 --profile '$PROFILE' 与基线 '${BL_BASELINE_ID:-$BASELINE}' ($RESOLVED_ENV) 声明的 profile '$EFFECTIVE_BL_PROFILE' 不匹配，禁止跨基线隐式混用 profile" >&2
    exit 2
fi

if [ "$LOCALVER_SET" -eq 0 ]; then
    LOCALVER="${BL_CONFIG_LOCALVERSION:--4k}"
fi

SRC_KVER=$(dijun_read_kernel_makefile_version "$KERNEL_SRC")
if [ -n "$BL_KERNEL_VERSION" ] && [ "$SRC_KVER" != "$BL_KERNEL_VERSION" ] && [ "$ALLOW_VERSION_MISMATCH" -eq 0 ]; then
    echo "错误: 内核源码树版本 '$SRC_KVER' 与基线 '${BL_BASELINE_ID:-$BASELINE}' 期望版本 '$BL_KERNEL_VERSION' 不一致（若确认跨小版本试编请传 --allow-version-mismatch）" >&2
    exit 2
fi
dijun_check_source_commit "$KERNEL_SRC" "$BL_SOURCE_COMMIT" "${BL_BASELINE_ID:-$BASELINE}" "$ALLOW_VERSION_MISMATCH"

if [ -z "$EXPECTED_UTS" ]; then
    if [ "$LOCALVER_SET" -eq 0 ] && [ -n "$BL_UTS_RELEASE" ] && [ "$ALLOW_VERSION_MISMATCH" -eq 0 ]; then
        EXPECTED_UTS="$BL_UTS_RELEASE"
    else
        EXPECTED_UTS="${SRC_KVER}${LOCALVER}"
    fi
fi

if [ -z "$EXPECTED_VERMAGIC" ]; then
    if [ "$LOCALVER_SET" -eq 0 ] && [ -n "$BL_VERMAGIC" ] && [[ "$BL_VERMAGIC" == "${EXPECTED_UTS} "* ]] && [ "$ALLOW_VERSION_MISMATCH" -eq 0 ]; then
        EXPECTED_VERMAGIC="$BL_VERMAGIC"
    else
        EXPECTED_VERMAGIC="${EXPECTED_UTS} SMP preempt mod_unload modversions aarch64"
    fi
fi

FRAGMENTS=()
VMLINUX_SYMVERS=$(dijun_resolve_repo_path "$ROOT" "$BL_VMLINUX_SYMVERS")
WHITELIST=$(dijun_resolve_repo_path "$ROOT" "$BL_WHITELIST")
case "$PROFILE" in
    pure)
        if [ -n "$BL_FRAGMENTS" ]; then
            _frag_items=()
            read -r -a _frag_items <<< "$BL_FRAGMENTS"
            for item in "${_frag_items[@]}"; do
                p=$(dijun_resolve_repo_path "$ROOT" "$item")
                [ -f "$p" ] && [ -r "$p" ] && [ -s "$p" ] || {
                    echo "错误: 基线 '${BL_BASELINE_ID:-$BASELINE}' 必需配置片段缺失或为空: $p" >&2
                    exit 2
                }
                FRAGMENTS+=("$p")
            done
        fi
        ;;
    os4-ultra|hmos-opt4)
        if [ -z "$BL_FRAGMENTS" ]; then
            echo "错误: 基线 '${BL_BASELINE_ID:-$BASELINE}' (profile=$PROFILE) 未声明必需 FRAGMENTS，禁止隐式拼接默认值" >&2
            exit 2
        fi
        _frag_items=()
        read -r -a _frag_items <<< "$BL_FRAGMENTS"
        for item in "${_frag_items[@]}"; do
            p=$(dijun_resolve_repo_path "$ROOT" "$item")
            [ -f "$p" ] && [ -r "$p" ] && [ -s "$p" ] || {
                echo "错误: 基线 '${BL_BASELINE_ID:-$BASELINE}' 必需配置片段缺失或为空: $p" >&2
                exit 2
            }
            FRAGMENTS+=("$p")
        done
        if [ "${#FRAGMENTS[@]}" -eq 0 ]; then
            echo "错误: 基线 '${BL_BASELINE_ID:-$BASELINE}' (profile=$PROFILE) 配置片段为空" >&2
            exit 2
        fi
        ;;
    *) echo "未知 --profile: $PROFILE（可选 pure / os4-ultra / hmos-opt4）" >&2; exit 2;;
esac
if [ -n "$VMLINUX_SYMVERS_OVERRIDE" ]; then
    VMLINUX_SYMVERS="$VMLINUX_SYMVERS_OVERRIDE"
fi

BASE_CONFIG=$(dijun_resolve_repo_path "$ROOT" "$BL_CONFIG")
VENDOR_SYMVERS=$(dijun_resolve_repo_path "$ROOT" "$BL_VENDOR_SYMVERS")
for req in "$VMLINUX_SYMVERS" "$WHITELIST" "$BASE_CONFIG"; do
    [ -n "$req" ] && [ -r "$req" ] || { echo "缺少仓库基线文件: ${req:-<未定义>}（基线 ${BL_BASELINE_ID:-$BASELINE}；若尚未入仓请用 --vmlinux-symvers 显式指定）" >&2; exit 2; }
done

if [ -z "$EXPECTED_LAYOUT_CRC" ]; then
    if [ -n "$BL_MODULE_LAYOUT_CRC" ] && [ "$BL_MODULE_LAYOUT_CRC" != "auto" ]; then
        EXPECTED_LAYOUT_CRC="$BL_MODULE_LAYOUT_CRC"
    else
        EXPECTED_LAYOUT_CRC=$(dijun_symvers_get_crc "$VMLINUX_SYMVERS" "module_layout" "vmlinux") || {
            echo "错误: 无法从 $VMLINUX_SYMVERS 解析 module_layout CRC" >&2
            exit 2
        }
    fi
elif [ "$EXPECTED_LAYOUT_CRC" = "auto" ]; then
    EXPECTED_LAYOUT_CRC=$(dijun_symvers_get_crc "$VMLINUX_SYMVERS" "module_layout" "vmlinux") || {
        echo "错误: 无法从 $VMLINUX_SYMVERS 解析 module_layout CRC" >&2
        exit 2
    }
fi

CLANG_VER_LINE=$("$CLANG_BIN/clang" --version 2>/dev/null | head -n 1 || true)
dijun_check_toolchain_version "CLANG" "$BL_CLANG_VERSION" "$CLANG_VER_LINE" "$STRICT_TOOLCHAIN" "$CLANG_BIN/clang"
dijun_check_toolchain_version "CLANG_FULL" "$BL_CLANG_FULL" "$CLANG_VER_LINE" "$STRICT_TOOLCHAIN" "$CLANG_BIN/clang"

if [ "$USE_VENDOR_SYMVERS" -eq 1 ]; then
    [ -n "$VENDOR_SYMVERS" ] && [ -r "$VENDOR_SYMVERS" ] || { echo "缺少 $VENDOR_SYMVERS" >&2; exit 2; }
    EXTRA_SYMVERS+=("$VENDOR_SYMVERS")
fi

ABS_EXTRA_SYMVERS=()
for sym in "${EXTRA_SYMVERS[@]}"; do
    [ -r "$sym" ] || { echo "extra-symvers 不存在: $sym" >&2; exit 2; }
    ABS_EXTRA_SYMVERS+=("$(readlink -f "$sym")")
done

CLANG_ROOT=$(cd "$CLANG_BIN/.." && pwd)
export LIBCLANG_PATH="${LIBCLANG_PATH:-$CLANG_ROOT/lib}"
export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-builder}"
export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-dijun-build}"
export KBUILD_BUILD_VERSION="${KBUILD_BUILD_VERSION:-1}"
# shellcheck source=scripts/resolve-build-timestamp.sh
source "$ROOT/scripts/resolve-build-timestamp.sh"
resolve_dijun_build_timestamp "$ROOT" "$KERNEL_SRC"
export KBUILD_GENDWARFKSYMS_STABLE=1
echo "== KBUILD_BUILD_TIMESTAMP = $KBUILD_BUILD_TIMESTAMP (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"

HAVE_RUST=0
RUSTC_VER_LINE=""
BINDGEN_VER_LINE=""
if [ -n "${BINDGEN:-}" ] && [ ! -x "${BINDGEN:-}" ]; then
    echo "错误: 指定的 BINDGEN 不可执行: $BINDGEN" >&2
    exit 2
fi
if [ -n "${RUSTC:-}" ] && [ -x "${RUSTC:-}" ] && [ -n "${RUST_LIB_SRC:-}" ] && [ -d "${RUST_LIB_SRC:-}" ] && [ -n "${BINDGEN:-}" ] && [ -x "${BINDGEN:-}" ]; then
    HAVE_RUST=1
    RUSTC_VER_LINE=$("$RUSTC" --version 2>/dev/null | head -n 1 || true)
    BINDGEN_VER_LINE=$("$BINDGEN" --version 2>/dev/null | head -n 1 || true)
    dijun_check_toolchain_version "RUSTC" "$BL_RUST_VERSION" "$RUSTC_VER_LINE" "$STRICT_TOOLCHAIN" "$RUSTC"
    dijun_check_toolchain_version "RUST_BUILD" "$BL_RUST_BUILD" "$RUSTC_VER_LINE" "$STRICT_TOOLCHAIN" "$RUSTC"
    dijun_check_toolchain_version "BINDGEN" "$BL_BINDGEN_VERSION" "$BINDGEN_VER_LINE" "$STRICT_TOOLCHAIN" "$BINDGEN"
    export PATH="$(dirname "$RUSTC"):$CLANG_BIN:$PATH"
    export RUSTC RUST_LIB_SRC BINDGEN
    export HOSTRUSTC="$RUSTC"
else
    if [ -n "${BINDGEN:-}" ] && [ -x "${BINDGEN:-}" ]; then
        BINDGEN_VER_LINE=$("$BINDGEN" --version 2>/dev/null | head -n 1 || true)
        dijun_check_toolchain_version "BINDGEN" "$BL_BINDGEN_VERSION" "$BINDGEN_VER_LINE" "$STRICT_TOOLCHAIN" "$BINDGEN"
    fi
    export PATH="$CLANG_BIN:$PATH"
fi
echo "== 工具链版本清单: clang='${CLANG_VER_LINE}' | rustc='${RUSTC_VER_LINE:-disabled}' | bindgen='${BINDGEN_VER_LINE:-disabled}'"

TMP_BASE="${TMPDIR:-${XDG_CACHE_HOME:-$HOME/.cache}/paeonia-tmp}"
mkdir -p "$TMP_BASE"
WORK=$(mktemp -d -p "$TMP_BASE" extmod-sdk.XXXXXX)
cleanup() {
    if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
        chmod -R u+w "$WORK" 2>/dev/null || true
        find "$WORK" -depth -delete
    fi
}
trap cleanup EXIT
export TMPDIR="$WORK/tmp"
mkdir -p "$WORK/o" "$WORK/mod" "$WORK/tmp" "$WORK/out_kos" "$OUT"

KERNEL_SRC=$(readlink -f "$KERNEL_SRC")
MOD_SRC=$(readlink -f "$MOD_SRC")
OUT=$(readlink -f "$OUT")

if [ "$PAHOLE_EXPLICIT" -eq 1 ]; then
    [ -x "$PAHOLE_BIN" ] || { echo "错误: 指定的 --pahole / PAHOLE 不可执行: $PAHOLE_BIN" >&2; exit 2; }
elif [ -z "$PAHOLE_BIN" ]; then
    PAHOLE_BIN=$(command -v pahole 2>/dev/null || true)
fi
MAKE_TOOL_ARGS=()
if [ -n "$PAHOLE_BIN" ] && [ -x "$PAHOLE_BIN" ]; then
    MAKE_TOOL_ARGS+=("PAHOLE=$PAHOLE_BIN")
fi

read -r EXPECTED_WANT_BTF EXPECTED_WANT_RUST < <(
    dijun_expected_btf_rust_flags "$BASE_CONFIG" "$BL_REQUIRED_KCONFIGS" "$HAVE_RUST" \
        ${FRAGMENTS[@]+"${FRAGMENTS[@]}"}
)

verify_prepared_config() {
    local target_o=$1
    local ctx_label=${2:-准备树}
    local require_artifacts=${3:-0}
    local cfg="$target_o/.config"
    local expect_hz="${BL_CONFIG_HZ:-250}"

    if [ ! -r "$cfg" ]; then
        echo "错误: ${ctx_label} 缺少内核配置文件: $cfg" >&2
        exit 1
    fi
    if ! grep -Fqx "CONFIG_HZ=${expect_hz}" "$cfg"; then
        echo "错误: ${ctx_label} CONFIG_HZ 必须保持 ${expect_hz}！" >&2
        exit 1
    fi
    if ! grep -Fqx "CONFIG_LOCALVERSION=\"${LOCALVER}\"" "$cfg"; then
        echo "错误: ${ctx_label} CONFIG_LOCALVERSION 必须为 \"${LOCALVER}\"！" >&2
        exit 1
    fi
    if ! grep -Fqx "# CONFIG_LOCALVERSION_AUTO is not set" "$cfg"; then
        echo "错误: ${ctx_label} 必须保持 CONFIG_LOCALVERSION_AUTO=n！" >&2
        exit 1
    fi
    if [ "${BL_CONFIG_MODVERSIONS:-y}" = "y" ] && ! grep -Fqx "CONFIG_MODVERSIONS=y" "$cfg"; then
        echo "错误: ${ctx_label} 必须保持 CONFIG_MODVERSIONS=y！" >&2
        exit 1
    fi
    dijun_verify_required_kconfigs "$cfg" "$BL_REQUIRED_KCONFIGS" "${BL_BASELINE_ID:-$BASELINE}"
    dijun_check_config_pahole "$cfg" "${BL_PAHOLE_VERSION_MIN:-124}" "$EXPECTED_WANT_BTF" "$EXPECTED_WANT_RUST"
    if [ "$EXPECTED_WANT_BTF" -eq 1 ] || [ "$EXPECTED_WANT_RUST" -eq 1 ]; then
        if [[ ! "${PAHOLE_DETECTED_VER:-}" =~ ^[1-9][0-9]*$ ]]; then
            echo "错误: ${ctx_label} 要求开启 BTF/Rust（btf=${EXPECTED_WANT_BTF}, rust=${EXPECTED_WANT_RUST}），但当前工具链未能探测到有效 PAHOLE_VERSION（detected='${PAHOLE_DETECTED_VER:-MISSING}'）；请检查 --pahole / PAHOLE 路径" >&2
            exit 1
        fi
        local cfg_pahole
        cfg_pahole=$(sed -n 's/^CONFIG_PAHOLE_VERSION=\([0-9][0-9]*\)$/\1/p' "$cfg" | head -n 1)
        if [ "$cfg_pahole" != "$PAHOLE_DETECTED_VER" ]; then
            echo "错误: ${ctx_label} CONFIG_PAHOLE_VERSION='${cfg_pahole:-MISSING}' 与当前工具链 PAHOLE_VERSION='${PAHOLE_DETECTED_VER}' 不一致" >&2
            exit 1
        fi
    fi
    if [ "$require_artifacts" -eq 1 ]; then
        if [ ! -r "$target_o/include/config/kernel.release" ]; then
            echo "错误: ${ctx_label} 缺少 $target_o/include/config/kernel.release" >&2
            exit 1
        fi
        if [ "$NEED_SIGN_SCRIPTS" -eq 1 ] && [ ! -x "$target_o/scripts/sign-file" ]; then
            echo "错误: ${ctx_label} 缺少可执行签名工具 $target_o/scripts/sign-file" >&2
            exit 1
        fi
    fi
}

prepare_build_tree() {
    local target_o=$1
    cp "$BASE_CONFIG" "$target_o/.config"
    for frag in "${FRAGMENTS[@]}"; do
        printf '\n# merged fragment: %s\n' "$(basename "$frag")" >> "$target_o/.config"
        cat "$frag" >> "$target_o/.config"
    done
    "$KERNEL_SRC/scripts/config" --file "$target_o/.config" \
        --set-str LOCALVERSION "$LOCALVER" \
        --disable LOCALVERSION_AUTO \
        --set-str UNUSED_KSYMS_WHITELIST "$(readlink -f "$WHITELIST")"
    dijun_apply_required_kconfigs "$KERNEL_SRC" "$target_o/.config" "$BL_REQUIRED_KCONFIGS"
    if [ "$HAVE_RUST" -eq 0 ]; then
        echo "== 未提供 Android RUSTC 工具链，在隔离配置中关闭 CONFIG_RUST（纯 C 外部模块模式）"
        "$KERNEL_SRC/scripts/config" --file "$target_o/.config" --disable RUST --disable ANDROID_BINDER_IPC_RUST
    fi
    make -C "$KERNEL_SRC" O="$target_o" ARCH=arm64 LLVM=1 LOCALVERSION="" ${MAKE_TOOL_ARGS[@]+"${MAKE_TOOL_ARGS[@]}"} olddefconfig >/dev/null
    verify_prepared_config "$target_o" "新建准备树(olddefconfig)" 0
    make -C "$KERNEL_SRC" O="$target_o" ARCH=arm64 LLVM=1 LOCALVERSION="" ${MAKE_TOOL_ARGS[@]+"${MAKE_TOOL_ARGS[@]}"} -j"$JOBS" modules_prepare
    if [ -n "$SIGN_KEY" ] && [ ! -x "$target_o/scripts/sign-file" ]; then
        make -C "$KERNEL_SRC" O="$target_o" ARCH=arm64 LLVM=1 LOCALVERSION="" ${MAKE_TOOL_ARGS[@]+"${MAKE_TOOL_ARGS[@]}"} -j"$JOBS" scripts
    fi
    verify_prepared_config "$target_o" "新建准备树(modules_prepare)" 1
}

PAHOLE_DETECTED_VER=$(dijun_detect_pahole_version "$KERNEL_SRC" "$PAHOLE_BIN")
NEED_SIGN_SCRIPTS=0
[ -n "$SIGN_KEY" ] && NEED_SIGN_SCRIPTS=1
TOOLCHAIN_JSON=$(dijun_format_toolchain_manifest_json \
    "$CLANG_VER_LINE" "$RUSTC_VER_LINE" "${RUSTC:-}" "$BINDGEN_VER_LINE" \
    "$PAHOLE_DETECTED_VER" "$HAVE_RUST" "$STRICT_TOOLCHAIN")
python3 -B - "$TOOLCHAIN_JSON" <<'PY'
import json
import sys

tc = json.loads(sys.argv[1])
print(
    "== 工具链解析摘要: clang_rev=%s clang_build=%s clang_ver=%s rustc_ver=%s rust_build=%s bindgen_ver=%s pahole=%s"
    % (
        tc["clang"]["rev"] or "NONE",
        tc["clang"]["build"] or "NONE",
        tc["clang"]["version"] or "NONE",
        tc["rustc"]["version"] or "NONE",
        tc["rustc"]["build"] or "NONE",
        tc["bindgen"]["version"] or "NONE",
        tc["pahole_version"],
    )
)
PY

echo "== 准备内核构建头文件 (baseline=${BL_BASELINE_ID:-$BASELINE}, profile=$PROFILE, uts=$EXPECTED_UTS, layout=$EXPECTED_LAYOUT_CRC, rust=$HAVE_RUST, sign_scripts=$NEED_SIGN_SCRIPTS, pahole=${PAHOLE_DETECTED_VER})"
if [ -n "$PREP_CACHE" ]; then
    PREP_TAG=$(dijun_compute_extmod_prep_tag \
        "$KERNEL_SRC" "${BL_BASELINE_ID:-$BASELINE}" "$PROFILE" \
        "$BASE_CONFIG" "$WHITELIST" "$LOCALVER" "$EXPECTED_UTS" \
        "$BL_REQUIRED_KCONFIGS" "${BL_CONFIG_HZ:-250}" "${BL_PAHOLE_VERSION_MIN:-124}" \
        "$PAHOLE_DETECTED_VER" "$CLANG_VER_LINE" "$RUSTC_VER_LINE" "$BINDGEN_VER_LINE" \
        "$HAVE_RUST" "$NEED_SIGN_SCRIPTS" \
        ${FRAGMENTS[@]+"${FRAGMENTS[@]}"})
    if [ -f "$PREP_CACHE/.prep_ok" ] && [ "$(cat "$PREP_CACHE/.prep_ok")" = "$PREP_TAG" ]; then
        echo "   复用准备缓存: $PREP_CACHE (key=$PREP_TAG)"
        CACHE_HIT=1
    else
        echo "   重建准备缓存: $PREP_CACHE (key=$PREP_TAG)"
        CACHE_HIT=0
        mkdir -p "$PREP_CACHE"
        chmod -R u+w "$PREP_CACHE" 2>/dev/null || true
        find "$PREP_CACHE" -mindepth 1 -depth -delete
        prepare_build_tree "$PREP_CACHE"
        printf '%s\n' "$PREP_TAG" > "$PREP_CACHE/.prep_ok"
    fi
    cp -a "$PREP_CACHE/." "$WORK/o/"
    if [ "$CACHE_HIT" -eq 1 ]; then
        verify_prepared_config "$WORK/o" "命中准备缓存" 1
        echo "   缓存命中配置一致性复核 PASS (required_kconfigs + pahole=${PAHOLE_DETECTED_VER})"
    fi
    if [ -f "$WORK/o/Makefile" ]; then
        python3 -B - "$WORK/o/Makefile" "$WORK/o" "$KERNEL_SRC" <<'PY'
import sys
mf, out_dir, src_dir = sys.argv[1:4]
txt = open(mf, encoding='utf-8').read()
lines = []
for line in txt.splitlines(True):
    if line.startswith('export KBUILD_OUTPUT ='):
        lines.append('export KBUILD_OUTPUT = %s\n' % out_dir)
    elif line.startswith('MAKEARGS := -C '):
        lines.append('MAKEARGS := -C %s\n' % src_dir)
    else:
        lines.append(line)
open(mf, 'w', encoding='utf-8').write(''.join(lines))
PY
        ln -sfn "$KERNEL_SRC" "$WORK/o/source"
    fi
else
    prepare_build_tree "$WORK/o"
fi

KREL=$(cat "$WORK/o/include/config/kernel.release")
if [ "$KREL" != "$EXPECTED_UTS" ]; then
    echo "错误: kernel.release='$KREL' != 期望 '$EXPECTED_UTS'" >&2
    exit 1
fi

rm -f "$WORK/o/Module.symvers"
cp "$VMLINUX_SYMVERS" "$WORK/o/Module.symvers"
chmod 0444 "$WORK/o/Module.symvers"

echo "== 复制模块源码到隔离目录（原目录只读不动）"
python3 -B - "$MOD_SRC" "$WORK/mod" <<'PY'
import os
import shutil
import sys

src, dst = sys.argv[1:3]
skip_dirs = {'.git', '.tmp_versions', '__pycache__'}
skip_suffixes = ('.ko', '.o', '.o.d', '.o.cmd', '.mod', '.mod.c', '.mod.cmd', '.a', '.order', '.symvers')
skip_names = {'Module.symvers', 'modules.order'}

for root, dirs, files in os.walk(src):
    dirs[:] = [d for d in dirs if d not in skip_dirs]
    rel = os.path.relpath(root, src)
    out_dir = dst if rel == '.' else os.path.join(dst, rel)
    os.makedirs(out_dir, exist_ok=True)
    for fn in files:
        if fn in skip_names or (fn.startswith('.') and fn.endswith('.cmd')) or fn.endswith(skip_suffixes):
            continue
        shutil.copy2(os.path.join(root, fn), os.path.join(out_dir, fn))
PY

EXTRA_STR=""
if [ ${#ABS_EXTRA_SYMVERS[@]} -gt 0 ]; then
    EXTRA_STR="${ABS_EXTRA_SYMVERS[*]}"
fi

echo "== 编译外部模块 (LOCALVERSION='', KBUILD_GENDWARFKSYMS_STABLE=1)"
make -C "$KERNEL_SRC" O="$WORK/o" ARCH=arm64 LLVM=1 \
    LOCALVERSION="" KBUILD_GENDWARFKSYMS_STABLE=1 \
    ${MAKE_TOOL_ARGS[@]+"${MAKE_TOOL_ARGS[@]}"} \
    M="$WORK/mod" \
    ${EXTRA_STR:+KBUILD_EXTRA_SYMBOLS="$EXTRA_STR"} \
    ${EXTRA_MAKE_ARGS[@]+"${EXTRA_MAKE_ARGS[@]}"} \
    -j"$JOBS" modules

mapfile -t BUILT_KOS < <(find "$WORK/mod" -name '*.ko' | sort)
if [ ${#BUILT_KOS[@]} -eq 0 ]; then
    echo "错误: 构建结束但未产出任何 .ko 文件" >&2
    exit 1
fi

declare -A SEEN_KO_SRC=()
for ko in "${BUILT_KOS[@]}"; do
    ko_bn=$(basename "$ko")
    ko_rel="${ko#"$WORK/mod/"}"
    if [ -n "${SEEN_KO_SRC[$ko_bn]:-}" ]; then
        echo "错误: 检测到重名 .ko 平铺覆盖冲突: '$ko_bn' 同时产出自 '${SEEN_KO_SRC[$ko_bn]}' 与 '${ko_rel}'，拒绝覆盖" >&2
        exit 1
    fi
    SEEN_KO_SRC["$ko_bn"]="$ko_rel"
    if [ -n "$SIGN_KEY" ]; then
        "$WORK/o/scripts/sign-file" sha512 "$SIGN_KEY" "$SIGN_CERT" "$ko"
        echo "   signed: $ko_bn"
    fi
    cp "$ko" "$WORK/out_kos/$ko_bn"
done

echo "== 执行五重门禁验收 (vermagic + module_layout + .this_module=0x680 + GOT=0 + abi-gate)"
python3 -B - "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}" "$WORK/out_kos" "$EXPECTED_VERMAGIC" "$EXPECTED_LAYOUT_CRC" <<'PY'
import glob
import os
import sys

tools_dir, ko_dir, exp_vm, exp_layout = sys.argv[1:5]
sys.path.insert(0, tools_dir)
from _elfmod import KoElf

exp_crc = int(exp_layout, 16)
kos = sorted(glob.glob(os.path.join(ko_dir, '*.ko')))
if not kos:
    raise SystemExit('门禁失败: 没有 .ko')
for p in kos:
    e = KoElf(p)
    vm = e.modinfo_first('vermagic')
    if vm != exp_vm:
        raise SystemExit('门禁失败 [%s]: vermagic=%r != %r' % (os.path.basename(p), vm, exp_vm))
    vers = e.versions()
    if vers.get('module_layout') != exp_crc:
        got = vers.get('module_layout')
        raise SystemExit('门禁失败 [%s]: module_layout=%s != %s' % (
            os.path.basename(p), hex(got) if got is not None else 'MISSING', exp_layout))
    print('CHECK OK %-28s vermagic="%s" module_layout=%s' % (os.path.basename(p), vm, exp_layout))
PY

python3 -B "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}/kcfi-ko-gate.py" --dir "$WORK/out_kos" --json "$OUT/kcfi-ko-gate.json"

GATE_ARGS=(--our-symvers "$VMLINUX_SYMVERS" --modules "$WORK/out_kos" --expect-vermagic "$EXPECTED_VERMAGIC" --out "$OUT/abi-gate.md" --json "$OUT/abi-gate.json")
for sym in "${ABS_EXTRA_SYMVERS[@]}"; do
    GATE_ARGS+=(--extra-symvers "$sym")
done
python3 -B "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}/abi-gate.py" "${GATE_ARGS[@]}"

GATED_KO_NAMES=()
for ko in "$WORK"/out_kos/*.ko; do
    bn=$(basename "$ko")
    cp "$ko" "$OUT/$bn"
    GATED_KO_NAMES+=("$bn")
done
[ -r "$WORK/mod/Module.symvers" ] && cp "$WORK/mod/Module.symvers" "$OUT/Module.symvers"

python3 -B - "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}" "$OUT" "$PROFILE" "$VMLINUX_SYMVERS" "${BL_BASELINE_ID:-$BASELINE}" "$SRC_KVER" "$EXPECTED_UTS" "$EXPECTED_LAYOUT_CRC" "$TOOLCHAIN_JSON" "${PREP_TAG:-}" "${GATED_KO_NAMES[@]}" <<'PY'
import hashlib
import json
import os
import sys

tools_dir, out_dir, profile, vmlinux_sym, baseline_id, kver, exp_uts, exp_crc, tc_json, prep_tag, *ko_names = sys.argv[1:]
sys.path.insert(0, tools_dir)
from _elfmod import KoElf

items = []
for bn in sorted(ko_names):
    p = os.path.join(out_dir, bn)
    blob = open(p, 'rb').read()
    e = KoElf(p)
    items.append({
        'name': bn,
        'size': len(blob),
        'sha256': hashlib.sha256(blob).hexdigest(),
        'vermagic': e.modinfo_first('vermagic'),
        'module_layout_crc': '0x%08x' % e.versions()['module_layout'],
        'depends': e.modinfo_first('depends') or '',
        'exports': {k: {'crc': '0x%08x' % c, 'type': t} for k, (c, t, _ns) in sorted(e.export_details().items())},
        'signed': b'~Module signature appended~' in blob,
    })

manifest = {
    'baseline': baseline_id,
    'kernel_version': kver,
    'expected_uts': exp_uts,
    'expected_layout_crc': exp_crc,
    'profile': profile,
    'vmlinux_symvers': os.path.basename(vmlinux_sym),
    'prep_cache_key': prep_tag or None,
    'toolchain': json.loads(tc_json),
    'modules': items,
}
with open(os.path.join(out_dir, 'build-manifest.json'), 'w', encoding='utf-8') as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
    f.write('\n')
print('写出清单: %s (%d 个模块)' % (os.path.join(out_dir, 'build-manifest.json'), len(items)))
PY
