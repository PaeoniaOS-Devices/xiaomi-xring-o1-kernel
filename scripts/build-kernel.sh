#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# 构建 dijun 6.18 内核（按选定基线 .env 参数化锁定 vermagic、CONFIG_HZ、PAHOLE_VERSION 与 KMI/KCFI 零漂移）。
#
# 支持三级级联分支对应的三档 Profile：
#   - stock-abi : 纯净 OS4.0.5.0 KMI 基线（main 分支可用）
#   - os4-ultra : 通用澎湃 OS4 / AOSP 17 极限硅片加速内核（需检出 main 或 main）
#   - hmos-opt4 : HarmonyOS NEXT 专属增强内核（需检出 main 或 6.18-lts-hmos 基线）
#
# 用法：
#   CLANG_BIN=<clang/bin> RUSTC=<rustc> RUST_LIB_SRC=<rustlib/src/rust/library> \
#   BINDGEN=<bindgen> [BASELINE=os4.0.5.0|6.18-lts-hmos] scripts/build-kernel.sh \
#     --source <clean aosp 6.18 tree copy> --out <build dir> \
#     [--profile stock-abi|os4-ultra|hmos-opt4] \
#     [--baseline os4.0.5.0|os4.0.4.0|os4.0.0.19|6.18-lts-hmos|<env路径>] \
#     [--baseline-env <file>] [--expected-release <uts>] [--pahole <path>] \
#     [--whitelist <file>] [--extra-whitelist <file>]... \
#     [--apply-patches] [--lto] [--frozen-symvers <Module.symvers>] \
#     [--localversion -4k] [--strict-toolchain] [--allow-version-mismatch] \
#     [--sign <module.ko>]... [--gate-modules <dir>]... [--jobs 16]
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

SOURCE=""
OUT=""
PROFILE="stock-abi"
PROFILE_SET=0
BASELINE="${BASELINE:-os4.0.5.0}"
BASELINE_ENV=""
CONFIG=""
WHITELIST=""
EXTRA_WHITELISTS=()
LOCALVER="-4k"
LOCALVER_SET=0
EXPECTED_UTS=""
PAHOLE_BIN="${PAHOLE:-}"
PAHOLE_EXPLICIT=0
[ -n "$PAHOLE_BIN" ] && PAHOLE_EXPLICIT=1
STRICT_TOOLCHAIN="${STRICT_TOOLCHAIN_VERSION:-0}"
ALLOW_VERSION_MISMATCH=0
APPLY_PATCHES=0
ENABLE_LTO=0
FROZEN_SYMVERS=""
BUILD_USER="${KBUILD_BUILD_USER:-builder}"
BUILD_HOST="${KBUILD_BUILD_HOST:-dijun-build}"
JOBS=$(nproc 2>/dev/null || echo 8)
SIGN_MODULES=()
GATE_DIRS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --source) SOURCE=${2:?}; shift 2;;
        --out) OUT=${2:?}; shift 2;;
        --profile) PROFILE=${2:?}; PROFILE_SET=1; shift 2;;
        --baseline) BASELINE=${2:?}; shift 2;;
        --baseline-env) BASELINE_ENV=${2:?}; shift 2;;
        --config) CONFIG=${2:?}; shift 2;;
        --whitelist) WHITELIST=${2:?}; shift 2;;
        --extra-whitelist) EXTRA_WHITELISTS+=("${2:?}"); shift 2;;
        --localversion) LOCALVER=${2:?}; LOCALVER_SET=1; shift 2;;
        --expected-release) EXPECTED_UTS=${2:?}; shift 2;;
        --pahole) PAHOLE_BIN=${2:?}; PAHOLE_EXPLICIT=1; shift 2;;
        --strict-toolchain) STRICT_TOOLCHAIN=1; shift;;
        --allow-version-mismatch) ALLOW_VERSION_MISMATCH=1; shift;;
        --apply-patches) APPLY_PATCHES=1; shift;;
        --lto) ENABLE_LTO=1; shift;;
        --frozen-symvers) FROZEN_SYMVERS=${2:?}; shift 2;;
        --sign) SIGN_MODULES+=("${2:?}"); shift 2;;
        --gate-modules) GATE_DIRS+=("${2:?}"); shift 2;;
        --jobs) JOBS=${2:?}; shift 2;;
        -h|--help) sed -n '2,22p' "$0"; exit 0;;
        *) echo "未知参数: $1" >&2; exit 2;;
    esac
done

[ -n "$SOURCE" ] && [ -d "$SOURCE" ] || { echo "需要 --source <内核源码树>" >&2; exit 2; }
[ -n "$OUT" ] || { echo "需要 --out <构建目录>" >&2; exit 2; }
for v in CLANG_BIN RUSTC RUST_LIB_SRC BINDGEN; do
    [ -n "${!v:-}" ] || { echo "需要环境变量 $v" >&2; exit 2; }
done
[ -x "$CLANG_BIN/clang" ] || { echo "无效 CLANG_BIN: 缺少可执行 $CLANG_BIN/clang" >&2; exit 2; }
[ -x "$RUSTC" ] || { echo "无效 RUSTC: 不可执行 $RUSTC" >&2; exit 2; }
[ -d "$RUST_LIB_SRC" ] || { echo "无效 RUST_LIB_SRC: 目录不存在 $RUST_LIB_SRC" >&2; exit 2; }
[ -x "$BINDGEN" ] || { echo "无效 BINDGEN: 不可执行 $BINDGEN" >&2; exit 2; }

RESOLVED_ENV=$(dijun_resolve_baseline_env "$ROOT" "${BASELINE_ENV:-$BASELINE}" "$([ "$PROFILE_SET" -eq 1 ] && printf '%s' "$PROFILE" || printf '')")
dijun_load_baseline_env "$RESOLVED_ENV"

EFFECTIVE_BL_PROFILE="${BL_PROFILE:-stock-abi}"
if [ "$PROFILE_SET" -eq 0 ]; then
    PROFILE="$EFFECTIVE_BL_PROFILE"
elif [ "$PROFILE" != "$EFFECTIVE_BL_PROFILE" ]; then
    echo "错误: 请求的 --profile '$PROFILE' 与基线 '${BL_BASELINE_ID:-$BASELINE}' ($RESOLVED_ENV) 声明的 profile '$EFFECTIVE_BL_PROFILE' 不匹配，禁止跨基线隐式混用 profile" >&2
    exit 2
fi
if [ "$LOCALVER_SET" -eq 0 ] && [ -n "$BL_CONFIG_LOCALVERSION" ]; then
    LOCALVER="$BL_CONFIG_LOCALVERSION"
fi

SRC_KVER=$(dijun_read_kernel_makefile_version "$SOURCE")
if [ -n "$BL_KERNEL_VERSION" ] && [ "$SRC_KVER" != "$BL_KERNEL_VERSION" ] && [ "$ALLOW_VERSION_MISMATCH" -eq 0 ]; then
    echo "错误: 内核源码树版本 '$SRC_KVER' 与基线 '${BL_BASELINE_ID:-$BASELINE}' 期望版本 '$BL_KERNEL_VERSION' 不一致（若确认跨小版本试编请传 --allow-version-mismatch）" >&2
    exit 2
fi
dijun_check_source_commit "$SOURCE" "$BL_SOURCE_COMMIT" "${BL_BASELINE_ID:-$BASELINE}" "$ALLOW_VERSION_MISMATCH"

if [ -z "$EXPECTED_UTS" ]; then
    if [ "$LOCALVER_SET" -eq 0 ] && [ -n "$BL_UTS_RELEASE" ] && [ "$ALLOW_VERSION_MISMATCH" -eq 0 ]; then
        EXPECTED_UTS="$BL_UTS_RELEASE"
    else
        EXPECTED_UTS="${SRC_KVER}${LOCALVER}"
    fi
fi

if [ -z "$CONFIG" ]; then
    if [ -n "$BL_CONFIG" ]; then
        CONFIG=$(dijun_resolve_repo_path "$ROOT" "$BL_CONFIG")
    else
        echo "错误: 基线 $RESOLVED_ENV 未定义 CONFIG 且未传 --config" >&2
        exit 2
    fi
fi

FRAGMENTS=()
PATCH_DIRS=()
PATCH_FILES=()
DEFAULT_WL=0
if [ -z "$WHITELIST" ]; then
    DEFAULT_WL=1
    if [ -n "$BL_WHITELIST" ]; then
        WHITELIST=$(dijun_resolve_repo_path "$ROOT" "$BL_WHITELIST")
    fi
fi

_add_env_fragments_or_default() {
    local def_list=("$@")
    local items=() item p
    if [ -n "$BL_FRAGMENTS" ]; then
        read -r -a items <<< "$BL_FRAGMENTS"
        for item in "${items[@]}"; do
            p=$(dijun_resolve_repo_path "$ROOT" "$item")
            [ -f "$p" ] && [ -r "$p" ] && [ -s "$p" ] || {
                echo "错误: 基线 '${BL_BASELINE_ID:-$BASELINE}' 必需配置片段缺失或为空: $p" >&2
                exit 2
            }
            FRAGMENTS+=("$p")
        done
    else
        for p in "${def_list[@]}"; do
            [ -f "$p" ] && [ -r "$p" ] && [ -s "$p" ] || {
                echo "错误: 必需配置片段缺失或为空: $p" >&2
                exit 2
            }
            FRAGMENTS+=("$p")
        done
    fi
    if [ "${#FRAGMENTS[@]}" -eq 0 ]; then
        echo "错误: profile '$PROFILE' 未解析到任何有效配置片段" >&2
        exit 2
    fi
}

_add_env_patch_files_strict() {
    local def_dirs=$1
    if [ -n "$BL_PATCH_MANIFEST" ]; then
        dijun_collect_manifest_patches "$ROOT" "$BL_PATCH_MANIFEST"
        PATCH_FILES=("${DIJUN_RESOLVED_PATCHES[@]}")
    elif [ -n "$BL_PATCH_DIR_LIST" ]; then
        dijun_collect_dir_patches "$ROOT" "$BL_PATCH_DIR_LIST"
        PATCH_FILES=("${DIJUN_RESOLVED_PATCHES[@]}")
    else
        dijun_collect_dir_patches "$ROOT" "$def_dirs"
        PATCH_FILES=("${DIJUN_RESOLVED_PATCHES[@]}")
    fi
}

CUSTOM_CMDLINE=""
case "$PROFILE" in
    stock-abi) ;;
    os4-ultra)
        _add_env_patch_files_strict "patches/00-upstream-lts patches/10-xring-opt"
        _add_env_fragments_or_default \
            "$ROOT/configs/6.18/fragments/os4-ultra-v331.config" \
            "$ROOT/configs/6.18/fragments/k1-bbml2-docker-podman.config"
        CUSTOM_CMDLINE="console=ttynull stack_depot_disable=on rcutree.enable_rcu_lazy=1 kasan.stacktrace=off kvm-arm.mode=protected bootconfig"
        ;;
    hmos-opt4)
        _add_env_patch_files_strict "patches/00-upstream-lts patches/10-xring-opt patches/20-hmos"
        _add_env_fragments_or_default \
            "$ROOT/configs/6.18/fragments/os4-ultra-v331.config" \
            "$ROOT/configs/6.18/fragments/k1-bbml2-docker-podman.config" \
            "$ROOT/configs/6.18/fragments/hmos-opt4-v331.config"
        CUSTOM_CMDLINE="console=ttynull stack_depot_disable=on rcutree.enable_rcu_lazy=1 kasan.stacktrace=off kvm-arm.mode=protected bootconfig"
        ;;
    *)
        echo "未知 --profile: $PROFILE（可选 stock-abi / os4-ultra / hmos-opt4）" >&2
        exit 2
        ;;
esac

[ -r "$CONFIG" ] || { echo "配置不存在: $CONFIG" >&2; exit 2; }
[ -r "$WHITELIST" ] || { echo "白名单不存在: $WHITELIST" >&2; exit 2; }
WHITELIST=$(readlink -f "$WHITELIST")
RESOLVED_EXTRA_WHITELISTS=()
if [ "${#EXTRA_WHITELISTS[@]}" -gt 0 ]; then
    for xwl in "${EXTRA_WHITELISTS[@]}"; do
        xwl_p=$(dijun_resolve_repo_path "$ROOT" "$xwl")
        [ -f "$xwl_p" ] && [ -r "$xwl_p" ] && [ -s "$xwl_p" ] || {
            echo "可选增量白名单不存在或为空: $xwl ($xwl_p)" >&2
            exit 2
        }
        RESOLVED_EXTRA_WHITELISTS+=("$(readlink -f "$xwl_p")")
    done
fi

CLANG_VER_LINE=$("$CLANG_BIN/clang" --version 2>/dev/null | head -n 1 || true)
RUSTC_VER_LINE=$("$RUSTC" --version 2>/dev/null | head -n 1 || true)
BINDGEN_VER_LINE=$("$BINDGEN" --version 2>/dev/null | head -n 1 || true)
dijun_check_toolchain_version "CLANG" "$BL_CLANG_VERSION" "$CLANG_VER_LINE" "$STRICT_TOOLCHAIN" "$CLANG_BIN/clang"
dijun_check_toolchain_version "CLANG_FULL" "$BL_CLANG_FULL" "$CLANG_VER_LINE" "$STRICT_TOOLCHAIN" "$CLANG_BIN/clang"
dijun_check_toolchain_version "RUSTC" "$BL_RUST_VERSION" "$RUSTC_VER_LINE" "$STRICT_TOOLCHAIN" "$RUSTC"
dijun_check_toolchain_version "RUST_BUILD" "$BL_RUST_BUILD" "$RUSTC_VER_LINE" "$STRICT_TOOLCHAIN" "$RUSTC"
dijun_check_toolchain_version "BINDGEN" "$BL_BINDGEN_VERSION" "$BINDGEN_VER_LINE" "$STRICT_TOOLCHAIN" "$BINDGEN"
echo "== 工具链版本清单: clang='${CLANG_VER_LINE}' | rustc='${RUSTC_VER_LINE}' | bindgen='${BINDGEN_VER_LINE}'"

if [ "$APPLY_PATCHES" -eq 1 ]; then
    if [ "$PROFILE" != "stock-abi" ] && [ "${#PATCH_FILES[@]}" -eq 0 ]; then
        echo "错误: --apply-patches 在 profile '$PROFILE' 下未解析到任何补丁" >&2
        exit 2
    fi
    APPLIED_CNT=0
    SRC_ABS=$(readlink -f "$SOURCE")
    GIT_APPLY_ENV=()
    if [ ! -e "$SRC_ABS/.git" ]; then
        GIT_APPLY_ENV=(env "GIT_CEILING_DIRECTORIES=$(dirname "$SRC_ABS")")
    fi
    for p in "${PATCH_FILES[@]}"; do
        [ -f "$p" ] && [ -r "$p" ] && [ -s "$p" ] || { echo "错误: 补丁文件缺失或为空: $p" >&2; exit 2; }
        echo "== 应用补丁 $(basename "$p") -> $SOURCE"
        if ! "${GIT_APPLY_ENV[@]}" git -C "$SRC_ABS" apply --check "$p"; then
            echo "错误: 补丁严格匹配校验失败（已禁用模糊 patch 回退）: $p" >&2
            exit 1
        fi
        if ! "${GIT_APPLY_ENV[@]}" git -C "$SRC_ABS" apply "$p"; then
            echo "错误: 补丁严格应用失败: $p" >&2
            exit 1
        fi
        APPLIED_CNT=$((APPLIED_CNT + 1))
    done
    if [ "$APPLIED_CNT" -ne "${#PATCH_FILES[@]}" ]; then
        echo "错误: 实际应用补丁数 ($APPLIED_CNT) != 期望补丁数 (${#PATCH_FILES[@]})" >&2
        exit 2
    fi
fi

CLANG_ROOT=$(cd "$CLANG_BIN/.." && pwd)
export PATH="$(dirname "$RUSTC"):$CLANG_BIN:$PATH"
export LIBCLANG_PATH="${LIBCLANG_PATH:-$CLANG_ROOT/lib}"
export RUSTC RUST_LIB_SRC BINDGEN
export HOSTRUSTC="$RUSTC"
export KBUILD_BUILD_USER="$BUILD_USER"
export KBUILD_BUILD_HOST="$BUILD_HOST"
export KBUILD_BUILD_VERSION="${KBUILD_BUILD_VERSION:-1}"
# shellcheck source=scripts/resolve-build-timestamp.sh
source "$ROOT/scripts/resolve-build-timestamp.sh"
resolve_dijun_build_timestamp "$ROOT" "$SOURCE"
echo "== KBUILD_BUILD_TIMESTAMP = $KBUILD_BUILD_TIMESTAMP (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"

mkdir -p "$OUT"
cp "$CONFIG" "$OUT/.config"
for frag in "${FRAGMENTS[@]}"; do
    [ -r "$frag" ] || { echo "缺少配置片段: $frag" >&2; exit 2; }
    printf '\n# merged fragment: %s\n' "$(basename "$frag")" >> "$OUT/.config"
    cat "$frag" >> "$OUT/.config"
done

EFFECTIVE_WHITELIST="$WHITELIST"
if [ "${#RESOLVED_EXTRA_WHITELISTS[@]}" -gt 0 ]; then
    MERGED_WL="$OUT/.ksym-whitelist.merged"
    python3 -B - "$WHITELIST" "$MERGED_WL" "${RESOLVED_EXTRA_WHITELISTS[@]}" <<'PY'
import re
import sys

base_path, out_path = sys.argv[1], sys.argv[2]
extras = sys.argv[3:]
rx_sym = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
syms = set()
base_cnt = 0
for idx, p in enumerate([base_path] + extras):
    with open(p, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            if not rx_sym.match(ln):
                raise SystemExit(f"非法符号名 {p}:{lineno}: {ln!r}")
            syms.add(ln)
    if idx == 0:
        base_cnt = len(syms)
ordered = sorted(syms)
with open(out_path, "w", encoding="utf-8") as f:
    for s in ordered:
        f.write(s + "\n")
print(f"== 合并可选增量白名单: base={base_cnt} -> merged={len(ordered)} (+{len(ordered) - base_cnt}) -> {out_path}")
PY
    EFFECTIVE_WHITELIST=$(readlink -f "$MERGED_WL")
fi

"$SOURCE/scripts/config" --file "$OUT/.config" \
    --set-str LOCALVERSION "$LOCALVER" \
    --disable LOCALVERSION_AUTO \
    --set-str UNUSED_KSYMS_WHITELIST "$EFFECTIVE_WHITELIST"

if [ -n "$CUSTOM_CMDLINE" ]; then
    "$SOURCE/scripts/config" --file "$OUT/.config" --set-str CMDLINE "$CUSTOM_CMDLINE"
fi

dijun_apply_required_kconfigs "$SOURCE" "$OUT/.config" "$BL_REQUIRED_KCONFIGS"
dijun_apply_required_kconfigs "$SOURCE" "$OUT/.config" "$BL_KERNEL_REQUIRED_KCONFIGS"

if [ "$PAHOLE_EXPLICIT" -eq 1 ]; then
    [ -x "$PAHOLE_BIN" ] || { echo "错误: 指定的 --pahole / PAHOLE 不可执行: $PAHOLE_BIN" >&2; exit 2; }
elif [ -z "$PAHOLE_BIN" ]; then
    PAHOLE_BIN=$(command -v pahole 2>/dev/null || true)
fi
PAHOLE_DETECTED_VER=$(dijun_detect_pahole_version "$SOURCE" "$PAHOLE_BIN")
MAKE_TOOL_ARGS=()
if [ -n "$PAHOLE_BIN" ] && [ -x "$PAHOLE_BIN" ]; then
    MAKE_TOOL_ARGS+=("PAHOLE=$PAHOLE_BIN")
fi

TOOLCHAIN_JSON=$(dijun_format_toolchain_manifest_json \
    "$CLANG_VER_LINE" "$RUSTC_VER_LINE" "$RUSTC" "$BINDGEN_VER_LINE" \
    "$PAHOLE_DETECTED_VER" "1" "$STRICT_TOOLCHAIN")
python3 -B - "$OUT/toolchain-manifest.json" "${BL_BASELINE_ID:-$BASELINE}" "$PROFILE" "$SRC_KVER" "$EXPECTED_UTS" "$TOOLCHAIN_JSON" <<'PY'
import json
import sys

out_path, baseline_id, profile, kver, exp_uts, tc_json = sys.argv[1:7]
tc = json.loads(tc_json)
doc = {
    "baseline": baseline_id,
    "profile": profile,
    "kernel_version": kver,
    "expected_uts": exp_uts,
    "toolchain": tc,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=2)
    f.write("\n")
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
echo "== 工具链清单已写入: $OUT/toolchain-manifest.json (pahole=${PAHOLE_DETECTED_VER})"

EXTRA_MAKE_ARGS=()
if [ "$ENABLE_LTO" -eq 1 ]; then
    if [ -z "$FROZEN_SYMVERS" ] && [ -n "$BL_VMLINUX_SYMVERS" ]; then
        cand_sym=$(dijun_resolve_repo_path "$ROOT" "$BL_VMLINUX_SYMVERS")
        if [ -r "$cand_sym" ]; then
            FROZEN_SYMVERS="$cand_sym"
        fi
    fi
    [ -n "$FROZEN_SYMVERS" ] && [ -r "$FROZEN_SYMVERS" ] || {
        echo "开启 --lto 需要 --frozen-symvers <Pass-1 Module.symvers>（当前基线 '${BL_BASELINE_ID:-$BASELINE}' 未就位默认 symvers，拒绝静默回落旧基线）" >&2
        exit 2
    }
    export KBUILD_FROZEN_SYMVERS="$(readlink -f "$FROZEN_SYMVERS")"
    "$SOURCE/scripts/config" --file "$OUT/.config" \
        --disable GENDWARFKSYMS \
        --enable GENKSYMS \
        --disable LTO_NONE \
        --enable LTO_CLANG_THIN \
        --enable AUTOFDO_CLANG
    if [ -r "$SOURCE/gki/aarch64/afdo/kernel.afdo" ]; then
        EXTRA_MAKE_ARGS+=("CLANG_AUTOFDO_PROFILE=$SOURCE/gki/aarch64/afdo/kernel.afdo")
    fi
else
    export KBUILD_GENDWARFKSYMS_STABLE=1
    EXTRA_MAKE_ARGS+=("KBUILD_GENDWARFKSYMS_STABLE=1")
fi

[ -e "$SOURCE/protected_module_names_list" ] || : > "$SOURCE/protected_module_names_list"

WANT_BTF=0
WANT_RUST=0
grep -q '^CONFIG_DEBUG_INFO_BTF=y$' "$OUT/.config" && WANT_BTF=1
grep -q '^CONFIG_RUST=y$' "$OUT/.config" && WANT_RUST=1

echo "== olddefconfig (baseline=${BL_BASELINE_ID:-$BASELINE} profile=$PROFILE kver=$SRC_KVER expected_uts=$EXPECTED_UTS pahole=${PAHOLE_BIN:-none}:${PAHOLE_DETECTED_VER} lto=$ENABLE_LTO)"
make -C "$SOURCE" O="$OUT" ARCH=arm64 LLVM=1 LOCALVERSION="" ${MAKE_TOOL_ARGS[@]+"${MAKE_TOOL_ARGS[@]}"} olddefconfig

EXPECT_HZ="${BL_CONFIG_HZ:-250}"
if ! grep -q "^CONFIG_HZ=${EXPECT_HZ}\$" "$OUT/.config"; then
    echo "错误: CONFIG_HZ 必须保持 ${EXPECT_HZ}！" >&2
    exit 1
fi
dijun_verify_required_kconfigs "$OUT/.config" "$BL_REQUIRED_KCONFIGS" "${BL_BASELINE_ID:-$BASELINE}"
dijun_verify_required_kconfigs "$OUT/.config" "$BL_KERNEL_REQUIRED_KCONFIGS" "${BL_BASELINE_ID:-$BASELINE}"
dijun_check_config_pahole "$OUT/.config" "${BL_PAHOLE_VERSION_MIN:-124}" "$WANT_BTF" "$WANT_RUST"

echo "== 构建内核与模块 (LOCALVERSION='', expected_uts=$EXPECTED_UTS)"
make -C "$SOURCE" O="$OUT" ARCH=arm64 LLVM=1 LOCALVERSION="" -j"$JOBS" ${MAKE_TOOL_ARGS[@]+"${MAKE_TOOL_ARGS[@]}"} ${EXTRA_MAKE_ARGS[@]+"${EXTRA_MAKE_ARGS[@]}"}

KREL=$(cat "$OUT/include/config/kernel.release")
echo "== kernel.release = $KREL"
if [ "$KREL" != "$EXPECTED_UTS" ]; then
    echo "错误: kernel.release ('$KREL') 必须严格等于期望基线 '$EXPECTED_UTS'！" >&2
    exit 1
fi

# 自动对同源产品模块（rust_binder.ko、ntsync.ko）执行 SHA-512 签名与 KCFI 门禁（满足 CONFIG_MODULE_SIG_PROTECT=y）
if grep -q '^CONFIG_NTSYNC=m$' "$OUT/.config" && [ ! -r "$OUT/drivers/misc/ntsync.ko" ]; then
    echo "错误: .config 已开启 CONFIG_NTSYNC=m，但缺少构建产物: $OUT/drivers/misc/ntsync.ko" >&2
    exit 1
fi
AUTO_SIGN_MODULES=(
    "$OUT/drivers/android/binder/rust_binder.ko"
    "$OUT/drivers/misc/ntsync.ko"
)
NEED_SIGN_PREP=1
for _m in "${AUTO_SIGN_MODULES[@]}"; do
    if [ -r "$_m" ]; then
        if [ "$NEED_SIGN_PREP" -eq 1 ]; then
            [ -x "$OUT/scripts/sign-file" ] || make -C "$SOURCE" O="$OUT" ARCH=arm64 LLVM=1 scripts/sign-file
            [ -f "$OUT/certs/signing_key.x509" ] || "$OUT/certs/extract-cert" "$OUT/certs/signing_key.pem" "$OUT/certs/signing_key.x509"
            NEED_SIGN_PREP=0
        fi
        "$OUT/scripts/sign-file" sha512 "$OUT/certs/signing_key.pem" "$OUT/certs/signing_key.x509" "$_m"
        python3 -B "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}/kcfi-ko-gate.py" --ko "$_m"
    fi
done

if [ ${#SIGN_MODULES[@]} -gt 0 ]; then
    echo "== 签名附加模块"
    for m in "${SIGN_MODULES[@]}"; do
        [ -r "$m" ] || { echo "模块不存在: $m" >&2; exit 1; }
        "$OUT/scripts/sign-file" sha512 "$OUT/certs/signing_key.pem" "$OUT/certs/signing_key.x509" "$m"
        echo "   signed: $m"
    done
fi

if [ ${#GATE_DIRS[@]} -gt 0 ]; then
    echo "== ABI 门（严格模式）"
    args=()
    for d in "${GATE_DIRS[@]}"; do args+=(--modules "$d"); done
    if [ -r "$OUT/drivers/android/binder/rust_binder.ko" ]; then
        args+=(--replace "rust_binder.ko=$OUT/drivers/android/binder/rust_binder.ko")
    fi
    python3 -B "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}/abi-gate.py" \
        --our-symvers "$OUT/Module.symvers" \
        "${args[@]}" \
        --allow-unresolved-prefix mtk_pwrctl_slt_gpio_ \
        --allow-dead-module xr_pmonitor.ko
fi

echo "== 完成: $OUT"
sha256sum "$OUT/arch/arm64/boot/Image" "$OUT/Module.symvers"
