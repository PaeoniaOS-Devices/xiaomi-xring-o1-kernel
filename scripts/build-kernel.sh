#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# 构建 dijun 6.18 内核（严格锁死 vermagic="6.18.32-4k ..."、CONFIG_HZ=250 与 KMI/KCFI 零漂移）。
#
# 支持三级级联分支对应的三档 Profile：
#   - stock-abi : 纯净 OS4.0.5.0 KMI 基线（main 分支可用）
#   - os4-ultra : 通用澎湃 OS4 / AOSP 17 极限硅片加速内核（main 分支可用）
#   - hmos-opt4 : HarmonyOS NEXT 专属增强内核（main 分支可用）
#
# 用法：
#   CLANG_BIN=<llvm/bin> RUSTC=<rustc> RUST_LIB_SRC=<rustlib/src/rust/library> \
#   BINDGEN=<bindgen> scripts/build-kernel.sh \
#     --source <clean aosp 6.18 tree copy> --out <build dir> \
#     [--profile stock-abi|os4-ultra|hmos-opt4] \
#     [--baseline os4.0.5.0|os4.0.4.0|os4.0.0.19] \
#     [--apply-patches] [--lto] [--frozen-symvers <Module.symvers>] \
#     [--localversion -4k] [--sign <module.ko>]... [--gate-modules <dir>]... [--jobs 16]
set -euo pipefail
unset PYTHONHOME PYTHONPATH
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${GKI_SDK_TOOLS:-}" ]; then
    for _cand in "$ROOT/.gki-sdk/gki_porting_sdk/tools" "$ROOT/../../UniOHOS/gki-sdk/gki_porting_sdk/tools" "$ROOT/../gki-sdk/gki_porting_sdk/tools"; do
        if [ -f "$_cand/mkdtboimg.py" ]; then GKI_SDK_TOOLS="$_cand"; break; fi
    done
fi
SOURCE=""
OUT=""
PROFILE="stock-abi"
BASELINE="os4.0.5.0"
CONFIG=""
WHITELIST=""
LOCALVER="-4k"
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
        --profile) PROFILE=${2:?}; shift 2;;
        --baseline) BASELINE=${2:?}; shift 2;;
        --config) CONFIG=${2:?}; shift 2;;
        --whitelist) WHITELIST=${2:?}; shift 2;;
        --localversion) LOCALVER=${2:?}; shift 2;;
        --apply-patches) APPLY_PATCHES=1; shift;;
        --lto) ENABLE_LTO=1; shift;;
        --frozen-symvers) FROZEN_SYMVERS=${2:?}; shift 2;;
        --sign) SIGN_MODULES+=("${2:?}"); shift 2;;
        --gate-modules) GATE_DIRS+=("${2:?}"); shift 2;;
        --jobs) JOBS=${2:?}; shift 2;;
        -h|--help) sed -n '2,20p' "$0"; exit 0;;
        *) echo "未知参数: $1" >&2; exit 2;;
    esac
done

[ -n "$SOURCE" ] && [ -d "$SOURCE" ] || { echo "需要 --source <内核源码树>" >&2; exit 2; }
[ -n "$OUT" ] || { echo "需要 --out <构建目录>" >&2; exit 2; }
for v in CLANG_BIN RUSTC RUST_LIB_SRC BINDGEN; do
    [ -n "${!v:-}" ] || { echo "需要环境变量 $v" >&2; exit 2; }
done

if [ -z "$CONFIG" ]; then
    case "$BASELINE" in
        os4.0.5.0) CONFIG="$ROOT/configs/6.18/dijun-os4.0.5.0.config";;
        os4.0.4.0) CONFIG="$ROOT/configs/6.18/dijun-os4.0.4.0.config";;
        os4.0.0.19) CONFIG="$ROOT/configs/6.18/dijun-os4.config";;
        *) echo "未知 --baseline: $BASELINE（可选 os4.0.5.0 / os4.0.4.0 / os4.0.0.19）" >&2; exit 2;;
    esac
fi

FRAGMENTS=()
PATCH_DIRS=()
DEFAULT_WL=0
if [ -z "$WHITELIST" ]; then
    DEFAULT_WL=1
    case "$BASELINE" in
        os4.0.5.0) WHITELIST="$ROOT/configs/6.18/ksym-whitelist-os4.0.5.0.txt";;
        os4.0.4.0) WHITELIST="$ROOT/configs/6.18/ksym-whitelist-os4.0.4.0.txt";;
        os4.0.0.19) WHITELIST="$ROOT/configs/6.18/ksym-whitelist-os4.0.0.19.txt";;
    esac
fi

CUSTOM_CMDLINE=""
case "$PROFILE" in
    stock-abi) ;;
    os4-ultra)
        [ -d "$ROOT/patches/10-xring-opt" ] || {
            echo "当前分支未包含 patches/10-xring-opt；请先 git checkout main" >&2
            exit 2
        }
        PATCH_DIRS+=("$ROOT/patches/00-upstream-lts" "$ROOT/patches/10-xring-opt")
        FRAGMENTS+=("$ROOT/configs/6.18/fragments/os4-ultra-v331.config" "$ROOT/configs/6.18/fragments/k1-bbml2-docker-podman.config")
        if [ "$DEFAULT_WL" -eq 1 ]; then
            WHITELIST="$ROOT/configs/6.18/ksym-whitelist-os4-ultra.txt"
        fi
        CUSTOM_CMDLINE="console=ttynull stack_depot_disable=on rcutree.enable_rcu_lazy=1 kasan.stacktrace=off kvm-arm.mode=protected bootconfig"
        ;;
    hmos-opt4)
        [ -d "$ROOT/patches/20-hmos" ] || {
            echo "当前分支未包含 patches/20-hmos；请先 git checkout main" >&2
            exit 2
        }
        PATCH_DIRS+=("$ROOT/patches/00-upstream-lts" "$ROOT/patches/10-xring-opt" "$ROOT/patches/20-hmos")
        FRAGMENTS+=("$ROOT/configs/6.18/fragments/os4-ultra-v331.config" "$ROOT/configs/6.18/fragments/k1-bbml2-docker-podman.config" "$ROOT/configs/6.18/fragments/hmos-opt4-v331.config")
        if [ "$DEFAULT_WL" -eq 1 ]; then
            WHITELIST="$ROOT/configs/6.18/ksym-whitelist-hmos-opt4.txt"
        fi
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

if [ ${#PATCH_DIRS[@]} -gt 0 ] && [ "$APPLY_PATCHES" -eq 1 ]; then
    for pdir in "${PATCH_DIRS[@]}"; do
        [ -d "$pdir" ] || continue
        for p in "$pdir"/*.patch; do
            [ -r "$p" ] || continue
            echo "== 应用补丁 $(basename "$p") -> $SOURCE"
            git -C "$SOURCE" apply "$p" 2>/dev/null || patch -d "$SOURCE" -p1 < "$p"
        done
    done
fi

CLANG_ROOT=$(cd "$CLANG_BIN/.." && pwd)
export PATH="$(dirname "$RUSTC"):$CLANG_BIN:$PATH"
export LIBCLANG_PATH="${LIBCLANG_PATH:-$CLANG_ROOT/lib}"
export RUSTC RUST_LIB_SRC BINDGEN
export HOSTRUSTC="$RUSTC"
export KBUILD_BUILD_USER="$BUILD_USER"
export KBUILD_BUILD_HOST="$BUILD_HOST"
export KBUILD_BUILD_TIMESTAMP="${KBUILD_BUILD_TIMESTAMP:-Thu Jan  1 00:00:00 UTC 1970}"
export KBUILD_BUILD_VERSION="${KBUILD_BUILD_VERSION:-1}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"

mkdir -p "$OUT"
cp "$CONFIG" "$OUT/.config"
for frag in "${FRAGMENTS[@]}"; do
    [ -r "$frag" ] || { echo "缺少配置片段: $frag" >&2; exit 2; }
    printf '\n# merged fragment: %s\n' "$(basename "$frag")" >> "$OUT/.config"
    cat "$frag" >> "$OUT/.config"
done

"$SOURCE/scripts/config" --file "$OUT/.config" \
    --set-str LOCALVERSION "$LOCALVER" \
    --disable LOCALVERSION_AUTO \
    --set-str UNUSED_KSYMS_WHITELIST "$WHITELIST"

if [ -n "$CUSTOM_CMDLINE" ]; then
    "$SOURCE/scripts/config" --file "$OUT/.config" --set-str CMDLINE "$CUSTOM_CMDLINE"
fi

EXTRA_MAKE_ARGS=()
if [ "$ENABLE_LTO" -eq 1 ]; then
    if [ -z "$FROZEN_SYMVERS" ] && [ -r "$ROOT/symvers/vmlinux-hmos-opt4-v331.symvers" ]; then
        FROZEN_SYMVERS="$ROOT/symvers/vmlinux-hmos-opt4-v331.symvers"
    fi
    [ -n "$FROZEN_SYMVERS" ] && [ -r "$FROZEN_SYMVERS" ] || {
        echo "开启 --lto 需要 --frozen-symvers <Pass-1 Module.symvers>" >&2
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

echo "== olddefconfig (profile=$PROFILE baseline=$BASELINE lto=$ENABLE_LTO)"
make -C "$SOURCE" O="$OUT" ARCH=arm64 LLVM=1 LOCALVERSION="" olddefconfig

if ! grep -q '^CONFIG_HZ=250$' "$OUT/.config"; then
    echo "错误: CONFIG_HZ 必须保持 250 以兼容 332 个原厂预编译驱动模块！" >&2
    exit 1
fi

echo "== 构建内核与模块 (LOCALVERSION='')"
make -C "$SOURCE" O="$OUT" ARCH=arm64 LLVM=1 LOCALVERSION="" -j"$JOBS" "${EXTRA_MAKE_ARGS[@]}"

KREL=$(cat "$OUT/include/config/kernel.release")
echo "== kernel.release = $KREL"
if [ "$KREL" != "6.18.32-4k" ]; then
    echo "错误: kernel.release ('$KREL') 必须严格等于 '6.18.32-4k'！" >&2
    exit 1
fi

# 自动对同源 rust_binder.ko 执行 SHA-512 签名（满足 CONFIG_MODULE_SIG_PROTECT=y）
if [ -r "$OUT/drivers/android/binder/rust_binder.ko" ]; then
    [ -x "$OUT/scripts/sign-file" ] || make -C "$SOURCE" O="$OUT" ARCH=arm64 LLVM=1 scripts/sign-file
    [ -f "$OUT/certs/signing_key.x509" ] || "$OUT/certs/extract-cert" "$OUT/certs/signing_key.pem" "$OUT/certs/signing_key.x509"
    "$OUT/scripts/sign-file" sha512 "$OUT/certs/signing_key.pem" "$OUT/certs/signing_key.x509" "$OUT/drivers/android/binder/rust_binder.ko"
    python3 -B "${GKI_SDK_TOOLS:-$ROOT/.gki-sdk/gki_porting_sdk/tools}/kcfi-ko-gate.py" --ko "$OUT/drivers/android/binder/rust_binder.ko"
fi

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
