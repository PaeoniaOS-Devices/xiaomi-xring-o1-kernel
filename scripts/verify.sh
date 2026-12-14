#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Standalone pure-source offline verification for UniOHOS-Devices/xiaomi-xring-o1-kernel
set -euo pipefail
unset PYTHONHOME PYTHONPATH
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ -r "$ROOT/scripts/lib-baseline.sh" ]; then
    # shellcheck source=scripts/lib-baseline.sh
    source "$ROOT/scripts/lib-baseline.sh"
fi

VERIFY_BASELINE="${BASELINE:-}"
VERIFY_BASELINE_ENV=""
while [ $# -gt 0 ]; do
    case "$1" in
        --baseline) VERIFY_BASELINE=${2:?}; shift 2;;
        --baseline-env) VERIFY_BASELINE_ENV=${2:?}; shift 2;;
        -h|--help)
            echo "Usage: bash scripts/verify.sh [--baseline <id>] [--baseline-env <path>]"
            exit 0
            ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 2;;
    esac
done

ACTIVE_VERIFY_ENV=""
if [ -n "$VERIFY_BASELINE_ENV" ] || [ -n "$VERIFY_BASELINE" ]; then
    if declare -F dijun_resolve_baseline_env >/dev/null 2>&1; then
        if ! ACTIVE_VERIFY_ENV=$(dijun_resolve_baseline_env "$ROOT" "${VERIFY_BASELINE_ENV:-$VERIFY_BASELINE}" ""); then
            echo "FAIL  无法解析指定校验基线: ${VERIFY_BASELINE_ENV:-$VERIFY_BASELINE}"
            exit 1
        fi
    fi
elif [ -r "$ROOT/configs/6.18/baseline.env" ]; then
    ACTIVE_VERIFY_ENV="$ROOT/configs/6.18/baseline.env"
fi

# Fail-closed explicit KERNEL_AUDIT_SRC / KERNEL_AUDIT_REF cascade patch verification
# Runs before optional GKI_SDK_TOOLS lookup so invalid refs or missing source dirs
# always fail closed instead of silently skipping or falling back to HEAD.
if [ -n "${KERNEL_AUDIT_SRC:-}" ]; then
    if [ ! -d "${KERNEL_AUDIT_SRC}" ]; then
        echo "FAIL  显式传入的 KERNEL_AUDIT_SRC 目录不存在: ${KERNEL_AUDIT_SRC}（拒绝静默跳过级联补丁校验）"
        exit 1
    fi
    if [ ! -d "$ROOT/patches" ]; then
        echo "FAIL  显式传入了 KERNEL_AUDIT_SRC 但当前仓库缺少 patches/ 目录"
        exit 1
    fi
    EXPLICIT_AUDIT_REF="${KERNEL_AUDIT_REF:-}"
    AUDIT_REF=""
    AUDIT_PATCH_DIRS="patches/00-upstream-lts patches/10-xring-opt patches/20-hmos"
    AUDIT_PATCH_MANIFEST=""
    if [ -n "${ACTIVE_VERIFY_ENV:-}" ] && [ -r "${ACTIVE_VERIFY_ENV:-}" ] && declare -F dijun_load_baseline_env >/dev/null 2>&1; then
        if dijun_load_baseline_env "$ACTIVE_VERIFY_ENV"; then
            [ -z "$EXPLICIT_AUDIT_REF" ] && [ -n "${BL_SOURCE_COMMIT:-}" ] && EXPLICIT_AUDIT_REF="$BL_SOURCE_COMMIT"
            [ -n "${BL_PATCH_MANIFEST:-}" ] && AUDIT_PATCH_MANIFEST="$BL_PATCH_MANIFEST"
            [ -n "${BL_PATCH_DIR_LIST:-}" ] && AUDIT_PATCH_DIRS="$BL_PATCH_DIR_LIST"
        fi
    fi

    if [ -n "$EXPLICIT_AUDIT_REF" ]; then
        if git -C "$KERNEL_AUDIT_SRC" cat-file -e "${EXPLICIT_AUDIT_REF}^{commit}" 2>/dev/null; then
            AUDIT_REF="$EXPLICIT_AUDIT_REF"
        else
            echo "FAIL  KERNEL_AUDIT_SRC 无法解析显式参考提交 '${EXPLICIT_AUDIT_REF}'（拒绝静默回退 HEAD）"
            exit 1
        fi
    else
        if git -C "$KERNEL_AUDIT_SRC" rev-parse --verify HEAD >/dev/null 2>&1; then
            AUDIT_REF="HEAD"
        else
            echo "FAIL  KERNEL_AUDIT_SRC 不是有效 Git 仓库且无法解析 HEAD"
            exit 1
        fi
    fi

    collect_ok=0
    if [ -n "$AUDIT_PATCH_MANIFEST" ]; then
        dijun_collect_manifest_patches "$ROOT" "$AUDIT_PATCH_MANIFEST" && collect_ok=1
    else
        dijun_collect_dir_patches "$ROOT" "$AUDIT_PATCH_DIRS" && collect_ok=1
    fi
    if [ "$collect_ok" -ne 1 ] || [ "${#DIJUN_RESOLVED_PATCHES[@]}" -eq 0 ]; then
        echo "FAIL  patches/ 补丁集合解析失败或为空 (${AUDIT_PATCH_MANIFEST:-$AUDIT_PATCH_DIRS})"
        exit 1
    fi

    expected_cnt="${#DIJUN_RESOLVED_PATCHES[@]}"
    mkdir -p "$ROOT/build"
    TMP_APPLY=$(mktemp -d -p "$ROOT/build" kpatch-audit.XXXXXX)
    applied_cnt=0
    apply_ok=0
    if git -C "$KERNEL_AUDIT_SRC" archive "$AUDIT_REF" | tar -x -C "$TMP_APPLY" \
       && git -C "$TMP_APPLY" init -q; then
        apply_ok=1
        for pf in "${DIJUN_RESOLVED_PATCHES[@]}"; do
            if ! git -C "$TMP_APPLY" apply --check "$pf" || ! git -C "$TMP_APPLY" apply "$pf"; then
                echo "APPLY_FAIL: $pf" >&2
                apply_ok=0
                break
            fi
            applied_cnt=$((applied_cnt + 1))
        done
    fi
    find "$TMP_APPLY" -depth -delete
    if [ "$apply_ok" -eq 1 ] && [ "$applied_cnt" -eq "$expected_cnt" ] && [ "$applied_cnt" -gt 0 ]; then
        echo "PASS  patches/ (${AUDIT_PATCH_MANIFEST:-$AUDIT_PATCH_DIRS}) 对 KERNEL_AUDIT_SRC@${AUDIT_REF} 级联 git apply --check & apply PASS (applied=${applied_cnt}/${expected_cnt})"
    else
        echo "FAIL  patches/ 级联 git apply 校验失败 (applied=${applied_cnt}/${expected_cnt})"
        exit 1
    fi
fi

resolve_gki_sdk_tools() {
    if [ -n "${GKI_SDK_TOOLS:-}" ] && [ -d "${GKI_SDK_TOOLS}" ]; then
        printf '%s' "${GKI_SDK_TOOLS}"
        return 0
    fi
    for cand in \
        "${ROOT}/.gki-sdk/gki_porting_sdk/tools" \
        "${ROOT}/../../UniOHOS/gki-sdk/gki_porting_sdk/tools" \
        "${ROOT}/../gki-sdk/gki_porting_sdk/tools"; do
        if [ -f "${cand}/mkdtboimg.py" ]; then
            printf '%s' "${cand}"
            return 0
        fi
    done
    python3 -B -c "import gki_porting_sdk, os; print(os.path.join(os.path.dirname(gki_porting_sdk.__file__), 'tools'))" 2>/dev/null || true
}

GKI_SDK_TOOLS="$(resolve_gki_sdk_tools)"
export GKI_SDK_TOOLS
if [ -z "${GKI_SDK_TOOLS}" ] || [ ! -f "${GKI_SDK_TOOLS}/dtbo-extract.py" ]; then
    echo "ERROR: UniOHOS/gki-sdk not found. Clone https://github.com/UniOHOS/gki-sdk into .gki-sdk or set GKI_SDK_TOOLS=/path/to/gki_porting_sdk/tools" >&2
    exit 1
fi

if command -v dtc >/dev/null 2>&1; then
    mkdir -p build
    make -s -B overlays
    echo "PASS  HarmonyOS incremental DTBO overlays compiled"
    for dt_cand in "${DIJUN_DT_DIR:-}" "${ROOT}/.devicetree" "${ROOT}/../xiaomi-dijun-devicetree"; do
        if [ -n "$dt_cand" ] && [ -d "$dt_cand/dts-reconstructed/6.18.21-os4.0.5.0/dtbo" ]; then
            DIJUN_DT_DIR="$dt_cand" make -s dtboimg-hmos
            python3 -B "${GKI_SDK_TOOLS}/dtbo-extract.py" --img build/dtbo-os4050-hmos.img --info | grep -q "entries=8"
            echo "PASS  dtbo-os4050-hmos.img merged with upstream xiaomi-dijun-devicetree (8 entries)"
            break
        fi
    done
else
    echo "SKIP  dtc not installed; skipping DTB compilation"
fi

if declare -F dijun_load_baseline_env >/dev/null 2>&1; then
    env_parse_cnt=0
    for envf in configs/6.18/baseline.env configs/6.18/baselines/*.env; do
        [ -r "$envf" ] || continue
        dijun_load_baseline_env "$envf"
        test -n "${BL_KERNEL_VERSION:-}"
        test -n "${BL_UTS_RELEASE:-}"
        test -n "${BL_VERMAGIC:-}"
        if [ -n "${BL_PATCH_MANIFEST:-}" ]; then
            dijun_collect_manifest_patches "$ROOT" "$BL_PATCH_MANIFEST"
        fi
        env_parse_cnt=$((env_parse_cnt + 1))
    done
    if [ "$env_parse_cnt" -gt 0 ]; then
        echo "PASS  baseline env & ordered patch manifests verified (count=${env_parse_cnt})"
    fi
fi

test -s vendor-modules.symvers
python3 -B "${GKI_SDK_TOOLS}/module-inventory.py" --help >/dev/null
python3 -B "${GKI_SDK_TOOLS}/kcfi-ko-gate.py" --help >/dev/null
bash scripts/audit-public-ready.sh --check-history
echo "VERIFY PASS"
