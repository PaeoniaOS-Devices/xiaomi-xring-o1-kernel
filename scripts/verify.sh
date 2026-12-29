#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Standalone pure-source offline verification for PaeoniaOS-Devices/xiaomi-xring-o1-kernel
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
        "${ROOT}/../../PaeoniaOS/gki-sdk/gki_porting_sdk/tools" \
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
    echo "ERROR: PaeoniaOS/gki-sdk not found. Clone https://github.com/PaeoniaOS/gki-sdk into .gki-sdk or set GKI_SDK_TOOLS=<gki-sdk>/gki_porting_sdk/tools" >&2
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

_verify_symvers_for_env() {
    local env_path=$1
    local require_files=${2:-1}
    if ! dijun_load_baseline_env "$env_path"; then
        echo "FAIL  baseline env parse failed: $env_path" >&2
        return 1
    fi
    local bl_id="${BL_BASELINE_ID:-$(basename "$env_path" .env)}"
    local vm_sym="" vd_sym="" got_crc="" got_ipc="" got_anchor=""

    [ -n "${BL_VMLINUX_SYMVERS:-}" ] && vm_sym=$(dijun_resolve_repo_path "$ROOT" "$BL_VMLINUX_SYMVERS")
    [ -n "${BL_VENDOR_SYMVERS:-}" ] && vd_sym=$(dijun_resolve_repo_path "$ROOT" "$BL_VENDOR_SYMVERS")

    if [ -n "$vm_sym" ]; then
        if [ ! -s "$vm_sym" ]; then
            if [ "$require_files" -eq 1 ]; then
                echo "FAIL  baseline ${bl_id} missing vmlinux symvers: ${BL_VMLINUX_SYMVERS}" >&2
                return 1
            fi
            echo "SKIP  baseline ${bl_id} symvers not present (${BL_VMLINUX_SYMVERS})"
            return 0
        fi
        if [ -n "${BL_VMLINUX_SYMVERS_SHA256:-}" ]; then
            local act_sha
            act_sha=$(sha256sum "$vm_sym" | cut -d' ' -f1)
            if [ "$act_sha" != "$BL_VMLINUX_SYMVERS_SHA256" ]; then
                echo "FAIL  baseline ${bl_id} ${BL_VMLINUX_SYMVERS} SHA-256 mismatch ($act_sha != $BL_VMLINUX_SYMVERS_SHA256)" >&2
                return 1
            fi
        fi
        got_crc=$(dijun_symvers_get_crc "$vm_sym" "module_layout" "vmlinux" || true)
        if [ -z "$got_crc" ]; then
            echo "FAIL  baseline ${bl_id} ${BL_VMLINUX_SYMVERS} missing module_layout" >&2
            return 1
        fi
        if [ -n "${BL_MODULE_LAYOUT_CRC:-}" ] && [ "$BL_MODULE_LAYOUT_CRC" != "auto" ] && [ "$got_crc" != "$BL_MODULE_LAYOUT_CRC" ]; then
            echo "FAIL  baseline ${bl_id} module_layout CRC mismatch ($got_crc != $BL_MODULE_LAYOUT_CRC)" >&2
            return 1
        fi
        if [ -n "${BL_HMOS_IPC_API_V2_CRC:-}" ]; then
            got_ipc=$(dijun_symvers_get_crc "$vm_sym" "dijun_hmos_ipc_api_v2" "vmlinux" || true)
            if [ "$BL_HMOS_IPC_API_V2_CRC" = "auto" ]; then
                if [ -z "$got_ipc" ]; then
                    echo "FAIL  baseline ${bl_id} ${BL_VMLINUX_SYMVERS} missing dijun_hmos_ipc_api_v2" >&2
                    return 1
                fi
            elif [ "$got_ipc" != "$BL_HMOS_IPC_API_V2_CRC" ]; then
                echo "FAIL  baseline ${bl_id} dijun_hmos_ipc_api_v2 CRC mismatch (${got_ipc:-MISSING} != $BL_HMOS_IPC_API_V2_CRC)" >&2
                return 1
            fi
        fi
    fi

    if [ -n "$vd_sym" ] && [ -n "${BL_VENDOR_ANCHOR_SYMBOL:-}" ] && [ -n "${BL_VENDOR_ANCHOR_CRC:-}" ]; then
        if [ -s "$vd_sym" ]; then
            got_anchor=$(dijun_symvers_get_crc "$vd_sym" "$BL_VENDOR_ANCHOR_SYMBOL" "" || true)
            if [ "$got_anchor" != "$BL_VENDOR_ANCHOR_CRC" ]; then
                echo "FAIL  baseline ${bl_id} ${BL_VENDOR_SYMVERS} anchor ${BL_VENDOR_ANCHOR_SYMBOL} CRC mismatch (${got_anchor:-MISSING} != $BL_VENDOR_ANCHOR_CRC)" >&2
                return 1
            fi
        elif [ "$require_files" -eq 1 ]; then
            echo "FAIL  baseline ${bl_id} missing vendor symvers: ${BL_VENDOR_SYMVERS}" >&2
            return 1
        fi
    fi
    echo "PASS  baseline ${bl_id} (${BL_UTS_RELEASE:-unknown}, KMI=${BL_KMI_GENERATION:-?}) symvers contract verified (module_layout=${got_crc:-deferred})"
    return 0
}

if declare -F dijun_load_baseline_env >/dev/null 2>&1; then
    env_parse_cnt=0
    manifest_cnt=0
    for envf in configs/6.18/baseline.env configs/6.18/baselines/*.env; do
        [ -r "$envf" ] || continue
        dijun_load_baseline_env "$envf"
        test -n "${BL_KERNEL_VERSION:-}"
        test -n "${BL_UTS_RELEASE:-}"
        test -n "${BL_VERMAGIC:-}"
        if [ -n "${BL_PATCH_MANIFEST:-}" ]; then
            dijun_collect_manifest_patches "$ROOT" "$BL_PATCH_MANIFEST"
            manifest_cnt=$((manifest_cnt + 1))
            if [ "${BL_KMI_GENERATION:-5}" != "5" ]; then
                for mp in "${DIJUN_RESOLVED_PATCHES[@]}"; do
                    case "$(basename "$mp")" in
                        0012-cgroup-devices-kabi-zero-drift.patch|0001-opt4-mptcp-kabi-zero-drift.patch|0009-docker-podman-net-sysvipc-kabi-fused-with-mptcp.patch)
                            echo "FAIL  KMI=${BL_KMI_GENERATION} baseline ${BL_BASELINE_ID:-$envf} must not include KMI-5 shim: $(basename "$mp")" >&2
                            exit 1
                            ;;
                    esac
                done
            fi
        fi
        env_parse_cnt=$((env_parse_cnt + 1))
    done
    if [ "$env_parse_cnt" -lt 5 ]; then
        echo "FAIL  insufficient baseline .env count (${env_parse_cnt} < 5)" >&2
        exit 1
    fi
    echo "PASS  baseline env & ordered patch manifests verified (envs=${env_parse_cnt}, manifests=${manifest_cnt}, zero KMI-5 shim leak)"

    if [ -n "$VERIFY_BASELINE_ENV" ] || [ -n "$VERIFY_BASELINE" ]; then
        dijun_load_baseline_env "$ACTIVE_VERIFY_ENV"
        req_flag=1
        if [ -z "${BL_MODULE_LAYOUT_CRC:-}" ] || [ "${BL_MODULE_LAYOUT_CRC:-}" = "auto" ]; then
            req_flag=0
        fi
        _verify_symvers_for_env "$ACTIVE_VERIFY_ENV" "$req_flag"
    else
        test -s vendor-modules.symvers
        if [ -r "$ROOT/configs/6.18/baselines/os4.0.4.0-pure.env" ]; then
            _verify_symvers_for_env "$ROOT/configs/6.18/baselines/os4.0.4.0-pure.env" 0
        fi
        _verify_symvers_for_env "$ROOT/configs/6.18/baselines/os4.0.5.0-pure.env" 1
        dijun_load_baseline_env "$ROOT/configs/6.18/baseline.env"
        root_anchor=$(dijun_symvers_get_crc "vendor-modules.symvers" "$BL_VENDOR_ANCHOR_SYMBOL" "" || true)
        if [ "$root_anchor" != "$BL_VENDOR_ANCHOR_CRC" ]; then
            echo "FAIL  root vendor-modules.symvers anchor mismatch (${root_anchor:-MISSING} != ${BL_VENDOR_ANCHOR_CRC})" >&2
            exit 1
        fi
        echo "PASS  root vendor-modules.symvers anchor verified (${BL_VENDOR_ANCHOR_SYMBOL}=${root_anchor})"

        if [ -r "$ROOT/configs/6.18/baselines/os4.0.5.0-hmos-opt4.env" ]; then
            _verify_symvers_for_env "$ROOT/configs/6.18/baselines/os4.0.5.0-hmos-opt4.env" 1
            dijun_load_baseline_env "$ROOT/configs/6.18/baselines/os4.0.5.0-hmos-opt4.env"
            hmos_sym=$(dijun_resolve_repo_path "$ROOT" "$BL_VMLINUX_SYMVERS")
            python3 -B "${GKI_SDK_TOOLS}/kmi-check.py" \
                --stock-symvers "$ROOT/symvers/6.18.32-os4.0.5.0/vmlinux-pure.symvers" \
                --our-symvers "$hmos_sym" \
                --strict-full-table \
                --expect-count 4082 \
                --require-symbol module_layout=0x60801db3 \
                --require-symbol dijun_hmos_ipc_api_v2=0xcf4c0200 \
                --require-symbol dijun_register_proc_sched_fops=0x17750956 \
                --require-symbol dijun_unregister_proc_sched_fops=0xd272d446 \
                --require-symbol init_ipc_ns=0xd7012f93 \
                --require-symbol put_ipc_ns=0xcc4a9ee8 >/dev/null
            python3 -B "${GKI_SDK_TOOLS}/kmi-check.py" \
                --stock-symvers "$ROOT/symvers/vmlinux-hmos-opt4-v332.symvers" \
                --our-symvers "$hmos_sym" \
                --strict-full-table \
                --expect-count 4082 >/dev/null
            echo "PASS  HMOS v338 strict full-table symvers gate passed (4,082 exports, 0 drift vs pure & v332)"
        fi

        if [ -r "$ROOT/configs/6.18/baselines/6.18-lts-hmos.env" ]; then
            _verify_symvers_for_env "$ROOT/configs/6.18/baselines/6.18-lts-hmos.env" 1
        fi
    fi
fi

if [ -d tests/xpm ]; then
    for xf in tests/xpm/*.sh; do
        [ -f "$xf" ] || continue
        bash -n "$xf"
    done
    if [ -f tests/xpm/verify_5part_kmi_gate.py ]; then
        xpm_pyc=$(mktemp "${TMPDIR:-$ROOT/build}/xpm_gate_XXXXXX.pyc")
        python3 -B -c "import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)" \
            tests/xpm/verify_5part_kmi_gate.py "$xpm_pyc"
        rm -f "$xpm_pyc"
        python3 -B tests/xpm/verify_5part_kmi_gate.py --help >/dev/null
    fi
fi
bash -n scripts/lib-baseline.sh scripts/build-kernel.sh scripts/build-extmod.sh scripts/verify.sh
echo "PASS  core build, gate, and XPM scripts syntax & CLI verified"

broken_links=$(find . \( -path ./.git -o -path ./build \) -prune -o -type l ! -exec test -e {} \; -print)
if [ -n "$broken_links" ]; then
    echo "FAIL  broken relative symlinks detected: $broken_links" >&2
    exit 1
fi
echo "PASS  all relative symlinks intact"

test -s vendor-modules.symvers
python3 -B "${GKI_SDK_TOOLS}/module-inventory.py" --help >/dev/null
python3 -B "${GKI_SDK_TOOLS}/kcfi-ko-gate.py" --help >/dev/null
audit_args=()
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    audit_args+=(--check-history)
fi
bash scripts/audit-public-ready.sh "${audit_args[@]}"
echo "VERIFY PASS"
